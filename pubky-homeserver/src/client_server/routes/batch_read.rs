//! Batch read: many small public files in one request.
//!
//! `QUERY /storage` takes one `pubky://<user>/pub/<path>` URI per line of its
//! body and returns each file with its content, for any users on this
//! homeserver. Every file reports its own outcome, so one that is missing or
//! too large does not fail the others.
//!
//! `QUERY` is the safe method that carries a body, so the number of files is
//! not capped by the URL length a proxy accepts.
//!
//! Each file is authorized on its own. Only `/pub/` is readable for now, and
//! any other path is reported as `forbidden`.

use std::collections::HashSet;

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use pubky_common::storage_path::MAX_STORAGE_PATH_TOTAL_LENGTH;
use serde::Serialize;

use crate::{
    client_server::{auth::has_read_permission, AppState},
    persistence::files::BatchReadOutcome,
    shared::{content_hash_base64, webdav::EntryPath, HttpError, HttpResult},
};

/// Compared by name: `http` has the method as a constant only from 1.5 on,
/// which only the tests rely on.
const QUERY: &str = "QUERY";
const URI_SCHEME: &str = "pubky://";
const PUBLIC_KEY_Z32_LENGTH: usize = 52;
/// The longest line a valid file URI takes, with a line break of either kind.
const MAX_URI_LINE_BYTES: usize =
    URI_SCHEME.len() + PUBLIC_KEY_Z32_LENGTH + MAX_STORAGE_PATH_TOTAL_LENGTH + "\r\n".len();

#[derive(Serialize)]
struct BatchReadResponse {
    items: Vec<Item>,
}

#[derive(Serialize)]
struct Item {
    uri: String,
    #[serde(flatten)]
    result: ItemResult,
}

/// New statuses may be added, so clients treat one they do not know as a
/// failure of that item.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ItemResult {
    Ok {
        content_hash: String,
        content_type: String,
        size: u64,
        /// Base64, as files are not always text.
        body: String,
    },
    NotFound,
    TooLarge {
        /// Absent when the recorded hash is known not to be the file's.
        #[serde(skip_serializing_if = "Option::is_none")]
        content_hash: Option<String>,
        size: u64,
    },
    Deferred,
    Forbidden,
    Error,
}

impl From<BatchReadOutcome> for ItemResult {
    fn from(outcome: BatchReadOutcome) -> Self {
        match outcome {
            BatchReadOutcome::Found {
                content_hash,
                content_type,
                content,
            } => Self::Ok {
                content_hash: content_hash_base64(&content_hash),
                content_type,
                size: content.len() as u64,
                body: STANDARD.encode(&content),
            },
            BatchReadOutcome::NotFound => Self::NotFound,
            BatchReadOutcome::TooLarge {
                content_hash,
                content_length,
            } => Self::TooLarge {
                content_hash: content_hash.as_ref().map(content_hash_base64),
                size: content_length,
            },
            BatchReadOutcome::Failed => Self::Error,
        }
    }
}

/// Serves `QUERY`, which axum's method filters do not know, and answers 405 to
/// anything else. The body of another method is not read.
pub async fn dispatch(
    State(state): State<AppState>,
    method: Method,
    body: Body,
) -> HttpResult<Response> {
    if method.as_str() != QUERY {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, QUERY)]).into_response());
    }
    let limits = &state.context.config_toml.drive.batch_read;
    let body = read_request_body(body, limits.max_items).await?;
    let paths = requested_paths(&body)?;

    let readable: Vec<EntryPath> = paths
        .iter()
        .take(limits.max_items)
        .filter(|path| is_readable(path))
        .cloned()
        .collect();
    let outcomes = state
        .context
        .file_service
        .read_batch(&readable, limits.max_item_bytes)
        .await?;
    // One outcome per readable path, in the same order.
    let mut outcomes = outcomes.into_iter();
    let items = paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let result = if index >= limits.max_items {
                ItemResult::Deferred
            } else if !is_readable(path) {
                ItemResult::Forbidden
            } else {
                // A missing outcome cannot happen; it would be the read's fault.
                outcomes.next().map_or(ItemResult::Error, ItemResult::from)
            };
            item(path, result)
        })
        .collect();

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(BatchReadResponse { items }),
    )
        .into_response())
}

/// The body may be as long as `max_items` of the longest URIs, so a client
/// that keeps to the item limit is never refused for the size of its request.
async fn read_request_body(body: Body, max_items: usize) -> HttpResult<Bytes> {
    let max_request_bytes = max_items.saturating_mul(MAX_URI_LINE_BYTES);
    axum::body::to_bytes(body, max_request_bytes)
        .await
        .map_err(|_| {
            HttpError::new_with_message(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large")
        })
}

/// The distinct files the lines of the body name, in the order first given.
/// Empty lines are skipped.
fn requested_paths(body: &[u8]) -> HttpResult<Vec<EntryPath>> {
    let body = std::str::from_utf8(body)
        .map_err(|_| HttpError::bad_request("The request body is not UTF-8"))?;
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for (index, uri) in body.lines().enumerate() {
        if uri.is_empty() {
            continue;
        }
        let path = parse_file_uri(uri).map_err(|reason| {
            HttpError::bad_request(format!("Invalid URI on line {}: {reason}", index + 1))
        })?;
        if seen.insert(path.clone()) {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn parse_file_uri(uri: &str) -> Result<EntryPath, String> {
    let path: EntryPath = uri
        .strip_prefix(URI_SCHEME)
        .ok_or_else(|| format!("must start with `{URI_SCHEME}`"))?
        .parse()
        .map_err(|error| format!("{error}"))?;
    if path.path().is_directory() {
        return Err("names a directory, not a file".to_string());
    }
    // Parsing accepts other spellings of a file, such as a key written as
    // `pk:<key>` or `label.<key>`. A response names each file by the URI it
    // was asked for, so only the one spelling is taken.
    if path.pubky_uri() != uri {
        return Err(format!(
            "must be `{URI_SCHEME}<user>/<path>` with the bare z32 key and a normalized path"
        ));
    }
    Ok(path)
}

/// Whether the request may read `path`. Every file is read anonymously, which
/// leaves `/pub/`.
fn is_readable(path: &EntryPath) -> bool {
    has_read_permission(None, Some(path.pubkey()), path.path()).is_ok()
}

fn item(path: &EntryPath, result: ItemResult) -> Item {
    Item {
        uri: path.pubky_uri(),
        result,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{header, Method, StatusCode};
    use axum_test::{TestRequest, TestServer};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use futures_util::future::join_all;
    use pubky_common::{
        capabilities::Capability,
        crypto::{hash, Keypair},
    };
    use serde_json::{json, Value};

    use crate::{
        app_context::AppContext,
        client_server::{test_utils::signup_cookie, ClientServer},
        ConfigToml,
    };

    /// A user on a homeserver whose config `configure` has adjusted.
    struct Environment {
        context: Arc<AppContext>,
        server: TestServer,
        user: String,
        cookie: String,
    }

    impl Environment {
        async fn new(configure: impl FnOnce(&mut ConfigToml)) -> Self {
            let context = AppContext::test_with_config(configure).await;
            let server = TestServer::new(ClientServer::create_router(context.clone()).unwrap());
            let keypair = Keypair::random();
            let cookie = signup_cookie(&server, &keypair, vec![Capability::root()]).await;
            Self {
                context,
                server,
                user: keypair.public_key().z32(),
                cookie,
            }
        }

        fn uri(&self, path: &str) -> String {
            format!("pubky://{}{path}", self.user)
        }

        async fn put(&self, path: &str, content: &[u8]) {
            self.server
                .put(&format!("/storage/{}{path}", self.user))
                .add_header(header::COOKIE, self.cookie.clone())
                .bytes(content.to_vec().into())
                .expect_success()
                .await;
        }

        fn query(&self, body: impl Into<String>) -> TestRequest {
            self.server
                .method(Method::QUERY, "/storage")
                .text(body.into())
        }

        async fn batch_read(&self, uris: &[String]) -> Value {
            let response = self.query(uris.join("\n")).await;
            response.assert_status_ok();
            response.assert_header(header::CACHE_CONTROL, "no-store");
            response.json()
        }
    }

    fn encoded_hash(content: &[u8]) -> String {
        STANDARD.encode(hash(content).as_bytes())
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn each_file_reports_its_own_outcome_in_request_order() {
        let env = Environment::new(|_| {}).await;
        let small = br#"{"name":"small"}"#;
        let large = vec![b'x'; 4097];
        env.put("/pub/small.json", small).await;
        env.put("/pub/large.txt", &large).await;
        env.put("/priv/secret.txt", b"secret").await;
        let stranger = format!("pubky://{}/pub/file", Keypair::random().public_key().z32());

        let uris = [
            env.uri("/pub/missing.txt"),
            env.uri("/pub/small.json"),
            env.uri("/priv/secret.txt"),
            env.uri("/pub/large.txt"),
            stranger.clone(),
            // A repeated file is answered once.
            env.uri("/pub/small.json"),
        ];
        // The owner's session does not open `/priv/`.
        let response = env
            .query(uris.join("\n"))
            .add_header(header::COOKIE, env.cookie.clone())
            .await;

        response.assert_status_ok();
        response.assert_json(&json!({
            "items": [
                { "uri": env.uri("/pub/missing.txt"), "status": "not_found" },
                {
                    "uri": env.uri("/pub/small.json"),
                    "status": "ok",
                    "content_hash": encoded_hash(small),
                    "content_type": "application/json",
                    "size": small.len(),
                    "body": STANDARD.encode(small),
                },
                { "uri": env.uri("/priv/secret.txt"), "status": "forbidden" },
                {
                    "uri": env.uri("/pub/large.txt"),
                    "status": "too_large",
                    "content_hash": encoded_hash(&large),
                    "size": large.len(),
                },
                { "uri": stranger, "status": "not_found" },
            ]
        }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn one_batch_reads_files_of_several_users() {
        let env = Environment::new(|_| {}).await;
        let other = Keypair::random();
        let other_cookie = signup_cookie(&env.server, &other, vec![Capability::root()]).await;
        let other = other.public_key().z32();
        // The same path holds different content for each user.
        env.put("/pub/file.txt", b"mine").await;
        env.server
            .put(&format!("/storage/{other}/pub/file.txt"))
            .add_header(header::COOKIE, other_cookie)
            .bytes(b"theirs".to_vec().into())
            .expect_success()
            .await;

        let response = env
            .batch_read(&[
                format!("pubky://{other}/pub/file.txt"),
                env.uri("/pub/file.txt"),
            ])
            .await;

        assert_eq!(response["items"][0]["body"], STANDARD.encode(b"theirs"));
        assert_eq!(response["items"][1]["body"], STANDARD.encode(b"mine"));
    }

    /// More files than are read from the backend at a time.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn many_files_come_back_in_request_order() {
        let env = Environment::new(|_| {}).await;
        let names: Vec<String> = (0..40).map(|number| format!("/pub/{number}.txt")).collect();
        for name in &names {
            env.put(name, name.as_bytes()).await;
        }
        let uris: Vec<String> = names.iter().rev().map(|name| env.uri(name)).collect();

        let response = env.batch_read(&uris).await;

        let bodies: Vec<&Value> = response["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| &item["body"])
            .collect();
        let expected: Vec<String> = names
            .iter()
            .rev()
            .map(|name| STANDARD.encode(name))
            .collect();
        assert_eq!(bodies, expected.iter().collect::<Vec<_>>());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn no_uri_is_an_empty_batch() {
        let env = Environment::new(|_| {}).await;

        assert_eq!(env.batch_read(&[]).await, json!({ "items": [] }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn empty_lines_and_either_line_ending_are_accepted() {
        let env = Environment::new(|_| {}).await;
        let (a, b) = (env.uri("/pub/a.txt"), env.uri("/pub/b.txt"));

        let response = env.query(format!("\r\n{a}\r\n\n{b}\n")).await;

        response.assert_json(&json!({
            "items": [
                { "uri": a, "status": "not_found" },
                { "uri": b, "status": "not_found" },
            ]
        }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn an_oversized_or_non_text_body_is_refused() {
        let env = Environment::new(|config| config.drive.batch_read.max_items = 2).await;
        // A path of the full 972 bytes, in segments short enough to be valid.
        let longest_uri = env.uri(&format!(
            "/pub{}",
            format!("/{}", "a".repeat(241)).repeat(4)
        ));
        assert_eq!(longest_uri.len() + 2, super::MAX_URI_LINE_BYTES);

        // As many of the longest URIs as the item limit allows fit.
        env.query(format!("{longest_uri}\r\n{longest_uri}\r\n"))
            .await
            .assert_status_ok();
        env.query("\n".repeat(2 * super::MAX_URI_LINE_BYTES + 1))
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        env.server
            .method(Method::QUERY, "/storage")
            .bytes(vec![0xff].into())
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_malformed_uri_fails_the_request_and_is_named() {
        let env = Environment::new(|_| {}).await;
        let valid = env.uri("/pub/file.txt");

        for (malformed, reason) in [
            (format!("{}/pub/file.txt", env.user), "must start with"),
            ("pubky://not-a-key/pub/file.txt".to_string(), "pubkey"),
            (env.uri("/pub/../file.txt"), "storage path"),
            (env.uri("/pub/folder/"), "names a directory"),
            (
                format!("pubky://pk:{}/pub/file.txt", env.user),
                "bare z32 key",
            ),
            (
                format!("pubky://label.{}/pub/file.txt", env.user),
                "bare z32 key",
            ),
        ] {
            let response = env.query(format!("{valid}\n{malformed}")).await;

            response.assert_status(StatusCode::BAD_REQUEST);
            let message = response.text();
            assert!(message.contains("line 2:"), "{message}");
            assert!(message.contains(reason), "{message}");
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn files_over_the_item_limit_are_deferred() {
        let env = Environment::new(|config| config.drive.batch_read.max_items = 2).await;
        env.put("/pub/c.txt", b"c").await;

        let response = env
            .batch_read(&[
                env.uri("/pub/a.txt"),
                env.uri("/priv/b.txt"),
                env.uri("/pub/c.txt"),
            ])
            .await;

        assert_eq!(
            response,
            json!({
                "items": [
                    { "uri": env.uri("/pub/a.txt"), "status": "not_found" },
                    { "uri": env.uri("/priv/b.txt"), "status": "forbidden" },
                    { "uri": env.uri("/pub/c.txt"), "status": "deferred" },
                ]
            })
        );
    }

    /// A crash between publishing a blob and committing its row leaves the row
    /// describing older content. The hash must be of the body that is served.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_content_hash_is_of_the_served_body_when_the_row_is_stale() {
        let env = Environment::new(|_| {}).await;
        env.put("/pub/state.bin", b"the new body").await;
        sqlx::query("UPDATE entries SET content_hash = $1 WHERE path = '/pub/state.bin'")
            .bind(hash(b"the old body").as_bytes().to_vec())
            .execute(env.context.sql_db.pool())
            .await
            .unwrap();

        let response = env.batch_read(&[env.uri("/pub/state.bin")]).await;

        let item = &response["items"][0];
        assert_eq!(item["body"], STANDARD.encode(b"the new body"));
        assert_eq!(item["content_hash"], encoded_hash(b"the new body"));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_file_of_exactly_the_size_limit_is_served() {
        let env = Environment::new(|config| config.drive.batch_read.max_item_bytes = 4).await;
        env.put("/pub/four.txt", b"four").await;
        env.put("/pub/five.txt", b"fives").await;

        let response = env
            .batch_read(&[env.uri("/pub/four.txt"), env.uri("/pub/five.txt")])
            .await;

        assert_eq!(response["items"][0]["body"], STANDARD.encode(b"four"));
        assert_eq!(response["items"][1]["status"], "too_large");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn an_empty_file_is_served() {
        let env = Environment::new(|_| {}).await;
        env.put("/pub/empty.txt", b"").await;

        let response = env.batch_read(&[env.uri("/pub/empty.txt")]).await;

        assert_eq!(response["items"][0]["status"], "ok");
        assert_eq!(response["items"][0]["size"], 0);
        assert_eq!(response["items"][0]["body"], "");
    }

    /// A path is looked up for the user it is asked for only.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn another_users_file_at_the_same_path_is_not_found() {
        let env = Environment::new(|_| {}).await;
        env.put("/pub/file.txt", b"mine").await;
        let other = Keypair::random();
        signup_cookie(&env.server, &other, vec![Capability::root()]).await;
        let others_uri = format!("pubky://{}/pub/file.txt", other.public_key().z32());

        let response = env
            .batch_read(&[others_uri, env.uri("/pub/file.txt")])
            .await;

        assert_eq!(response["items"][0]["status"], "not_found");
        assert_eq!(response["items"][1]["status"], "ok");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_blob_that_outgrew_its_row_is_too_large() {
        let env = Environment::new(|config| config.drive.batch_read.max_item_bytes = 4).await;
        env.put("/pub/grown.bin", b"longer than four").await;
        sqlx::query("UPDATE entries SET content_length = 3 WHERE path = '/pub/grown.bin'")
            .execute(env.context.sql_db.pool())
            .await
            .unwrap();

        let response = env.batch_read(&[env.uri("/pub/grown.bin")]).await;

        // The size is the blob's. The row's hash is not the blob's, so none
        // is reported.
        assert_eq!(
            response["items"][0],
            json!({
                "uri": env.uri("/pub/grown.bin"),
                "status": "too_large",
                "size": 16,
            })
        );
    }

    /// The row describes a shorter file that the blob begins with, as after an
    /// append the row missed: the whole blob is served, not that beginning.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_blob_that_extends_what_its_row_describes_is_served_whole() {
        let env = Environment::new(|config| config.drive.batch_read.max_item_bytes = 6).await;
        for path in ["/pub/whole.txt", "/pub/large.txt"] {
            let content = if path == "/pub/whole.txt" {
                "abcdef"
            } else {
                "abcdefg"
            };
            env.put(path, content.as_bytes()).await;
            sqlx::query("UPDATE entries SET content_length = 3, content_hash = $1 WHERE path = $2")
                .bind(hash(b"abc").as_bytes().to_vec())
                .bind(path)
                .execute(env.context.sql_db.pool())
                .await
                .unwrap();
        }

        let response = env
            .batch_read(&[env.uri("/pub/whole.txt"), env.uri("/pub/large.txt")])
            .await;

        let whole = &response["items"][0];
        assert_eq!(whole["body"], STANDARD.encode(b"abcdef"));
        assert_eq!(whole["content_hash"], encoded_hash(b"abcdef"));
        assert_eq!(whole["size"], 6);
        assert_eq!(response["items"][1]["status"], "too_large");
    }

    /// A delete removes the row before the blob, so a blob can be missing
    /// only when the row is on its way out or was left behind.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_row_without_a_blob_is_not_found() {
        let env = Environment::new(|_| {}).await;
        sqlx::query(
            "INSERT INTO entries (\"user\", path, content_hash, content_length, content_type)
             SELECT id, '/pub/ghost.txt', $1, 5, 'text/plain' FROM users WHERE public_key = $2",
        )
        .bind(hash(b"ghost").as_bytes().to_vec())
        .bind(&env.user)
        .execute(env.context.sql_db.pool())
        .await
        .unwrap();

        let response = env.batch_read(&[env.uri("/pub/ghost.txt")]).await;

        assert_eq!(response["items"][0]["status"], "not_found");
    }

    /// Reading stays possible for a disabled user, as a plain `GET` does.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_disabled_users_public_file_is_served() {
        let env = Environment::new(|_| {}).await;
        env.put("/pub/file.txt", b"content").await;
        let user = env.user.parse().unwrap();
        env.context.user_service.admin_disable(&user).await.unwrap();

        let response = env.batch_read(&[env.uri("/pub/file.txt")]).await;

        assert_eq!(response["items"][0]["status"], "ok");
    }

    /// The legacy route matches any path, and reads its owner from the `Host`.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_route_is_the_batch_read_whatever_the_host() {
        let env = Environment::new(|_| {}).await;

        let response = env.query("").add_header("host", env.user.clone()).await;
        response.assert_status_ok();
        response.assert_json(&json!({ "items": [] }));

        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::POST,
        ] {
            let response = env
                .server
                .method(method, "/storage")
                .add_header("host", env.user.clone())
                .await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers()[header::ALLOW], "QUERY");
        }

        env.server
            .get("/storage/")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    /// The default limit matches the batch read only: a single file's request
    /// is matched by its storage path, which never is `/storage`.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_default_rate_limit_applies_to_the_batch_read_only() {
        // The test config has no rate limits, so put the built-in ones back.
        let context = AppContext::test_with_config(|config| {
            config.drive.rate_limits = ConfigToml::default().drive.rate_limits;
        })
        .await;
        let server = ClientServer::start(context).await.unwrap();
        let base = server.icann_http_url_string();
        let client = reqwest::Client::new();
        let file = format!(
            "{base}/storage/{}/pub/file.txt",
            Keypair::random().public_key().z32()
        );

        // Sent together, so that the refill of 10 a second adds little to
        // the burst of 20 before the last of them arrives.
        let requests = (0..100).map(|_| {
            client
                .request(Method::QUERY, format!("{base}/storage"))
                .send()
        });
        let statuses: Vec<StatusCode> = join_all(requests)
            .await
            .into_iter()
            .map(|response| response.unwrap().status())
            .collect();
        assert!(statuses.contains(&StatusCode::OK));
        assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS));

        // The same method on a file's route is refused as unsupported, not
        // as limited.
        let single = client.request(Method::QUERY, file).send().await.unwrap();
        assert_eq!(single.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
