//! The authenticated user's own account.

use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};

use pubky_common::capabilities::Action;
use pubky_common::StoragePath;

use crate::client_server::auth::AuthSession;
use crate::client_server::cache_policy::CACHE_CONTROL_NO_STORE;
use crate::client_server::AppState;
use crate::services::user_service::DeleteAccountError;
use crate::shared::{HttpError, HttpResult, UserItem};

/// The response depends on the bearer alone: cookie sessions are rejected.
const VARY_AUTHORIZATION: HeaderValue = HeaderValue::from_static("Authorization");

/// `GET /account` — the caller's account in the same shape as the admin
/// `GET /users/{pubkey}` item.
///
/// Grant sessions only: a cookie session gets `401`. The client server's CORS
/// policy is fully permissive and session cookies are `SameSite=None`, so a
/// cookie-authenticated read would let any origin fetch the signed-in user's
/// account with the browser's cookie.
///
/// Requires read permission on the root scope (`/:r`, `/:rw`, ...): account
/// state is not scoped to any path, so a scoped app has no claim to it, and a
/// read needs no write access. Disabled users can still read it, which is
/// where they learn why their writes are refused.
pub async fn get(
    State(state): State<AppState>,
    auth: AuthSession,
) -> HttpResult<impl IntoResponse> {
    let AuthSession::Grant(_) = &auth else {
        return Err(HttpError::unauthorized());
    };
    if !auth
        .capabilities()
        .permits(&StoragePath::root(), Action::Read)
    {
        return Err(HttpError::forbidden_with_message(
            "Read access to all storage required",
        ));
    }
    let user = state
        .context
        .user_service
        .get_or_http_error(auth.user_key(), false)
        .await?;
    Ok((
        [
            (header::CACHE_CONTROL, CACHE_CONTROL_NO_STORE),
            (header::VARY, VARY_AUTHORIZATION),
        ],
        Json(UserItem::new(&user, &state.context.config_toml)),
    ))
}

/// `DELETE /account`: remove the caller's account once it holds no files.
///
/// The homeserver never purges files on the user's behalf: one request that
/// deletes every file is bounded by the request timeout, so some account is
/// always too large. The client deletes its files with the per-file `DELETE`
/// first, then calls this; a file left anywhere, `/priv/` included, gets `409`
/// and changes nothing.
///
/// Grant sessions only, for the same reason as [`get`]: a cookie-authenticated
/// delete could be triggered by any origin. Requires write permission on the
/// root scope (`/:rw`), since it ends every app's access to the account.
/// Disabled users may delete their account: they can already delete files, and
/// an operator must not be able to block a user's exit.
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthSession,
) -> HttpResult<impl IntoResponse> {
    let AuthSession::Grant(_) = &auth else {
        return Err(HttpError::unauthorized());
    };
    if !auth
        .capabilities()
        .permits(&StoragePath::root(), Action::Write)
    {
        return Err(HttpError::forbidden_with_message(
            "Write access to all storage required",
        ));
    }
    match state
        .context
        .user_service
        .delete_account(auth.user_key())
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(DeleteAccountError::NotFound) => Err(HttpError::not_found()),
        Err(DeleteAccountError::HasFiles) => Err(HttpError::conflict(
            "The account still has files. Delete them first.",
        )),
        Err(DeleteAccountError::Database(e)) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::Request;
    use axum::http::{header, StatusCode};
    use axum::middleware::{from_fn, Next};
    use axum::routing::get;
    use axum::Router;
    use axum_test::TestServer;
    use pubky_common::auth::jws::GrantId;
    use pubky_common::capabilities::{Capabilities, Capability};
    use pubky_common::crypto::{Keypair, PublicKey};

    use super::*;
    use crate::app_context::AppContext;
    use crate::client_server::auth::cookie::persistence::SessionRepository;
    use crate::client_server::auth::grant::session::GrantSession;
    use crate::client_server::test_utils::signup_cookie;
    use crate::client_server::ClientServer;
    use crate::shared::webdav::{EntryPath, StoragePath as WebDavPath};

    /// A server for `/account` alone, with a grant session holding
    /// `capabilities` already resolved, as the auth middleware would leave it.
    async fn grant_server(
        context: &Arc<AppContext>,
        capabilities: Capabilities,
    ) -> (TestServer, PublicKey) {
        let pubkey = Keypair::random().public_key();
        context.user_service.create(&pubkey).await.unwrap();
        let expires_at = time::Timestamp::now().as_seconds() as u64 + 3600;
        let session = AuthSession::Grant(GrantSession::test(
            pubkey.clone(),
            capabilities,
            GrantId::generate(),
            expires_at,
        ));
        let router = Router::new()
            .route("/account", get(super::get).delete(super::delete))
            .layer(from_fn(move |mut request: Request, next: Next| {
                let session = session.clone();
                async move {
                    request.extensions_mut().insert(session);
                    next.run(request).await
                }
            }))
            .with_state(AppState::new(Arc::clone(context)));
        (TestServer::new(router), pubkey)
    }

    /// A context for requests through the full router. The default IP rate
    /// limit on `/account` needs the client address a real connection carries,
    /// which `TestServer` requests do not have.
    async fn full_router_context() -> Arc<AppContext> {
        AppContext::test_with_config(|config| config.drive.rate_limits.clear()).await
    }

    fn root() -> Capabilities {
        Capabilities::builder().cap(Capability::root()).finish()
    }

    /// Read access to all storage is the bar, so `/:r` is enough and `/:rw`
    /// passes too.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn root_read_grant_sessions_get_their_own_account() {
        let context = AppContext::test().await;
        let read_only = Capabilities::builder().read("/").unwrap().finish();

        for capabilities in [root(), read_only] {
            let (server, pubkey) = grant_server(&context, capabilities).await;

            let response = server.get("/account").await;
            response.assert_status(StatusCode::OK);
            response.assert_header(header::CACHE_CONTROL, "no-store");
            response.assert_header(header::VARY, "Authorization");
            let body: serde_json::Value = response.json();
            assert_eq!(body["pubky"], pubkey.z32());
            assert!(body["created_at"].is_string());
            assert_eq!(body["disabled"], false);
            assert_eq!(body["used_bytes"], 0);
            assert_eq!(body["quota"]["overrides"], serde_json::json!({}));
            // The test config sets no storage default, so the effective quota is unlimited.
            assert_eq!(body["quota"]["effective"]["storage_quota_mb"], "unlimited");
            let mut keys: Vec<_> = body.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(
                keys,
                ["created_at", "disabled", "pubky", "quota", "used_bytes"]
            );
        }
    }

    /// Neither a path-scoped session nor one that can only write may read
    /// account-wide state.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn session_without_root_read_is_forbidden() {
        let context = AppContext::test().await;
        let scoped = Capabilities::builder()
            .read_write("/pub/scoped.app/")
            .unwrap()
            .finish();
        let write_only = Capabilities::builder().write("/").unwrap().finish();
        let keys_only = Capabilities::builder()
            .encryption_keys("/")
            .unwrap()
            .finish();

        for capabilities in [scoped, write_only, keys_only] {
            let (server, _pubkey) = grant_server(&context, capabilities).await;
            server
                .get("/account")
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn disabled_user_can_still_read_account() {
        let context = AppContext::test().await;
        let (server, pubkey) = grant_server(&context, root()).await;
        context.user_service.admin_disable(&pubkey).await.unwrap();

        let response = server.get("/account").await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        assert_eq!(body["disabled"], true);
    }

    /// Cookie sessions must never reach the account: with permissive CORS and
    /// `SameSite=None` cookies, any origin could read it with the browser's cookie.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn cookie_session_is_unauthorized() {
        let context = full_router_context().await;
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);
        let keypair = Keypair::random();
        let cookie = signup_cookie(&server, &keypair, vec![Capability::root()]).await;

        server
            .get("/account")
            .add_header("host", keypair.public_key().z32())
            .add_header(header::COOKIE, cookie)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn no_session_is_unauthorized() {
        let context = full_router_context().await;
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);

        server
            .get("/account")
            .add_header("host", Keypair::random().public_key().z32())
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    /// Rows referencing `pubkey`'s account across the tables account deletion
    /// must clear: users, sessions, grants, grant sessions and WebDAV locks.
    async fn account_rows(context: &AppContext, pubkey: &PublicKey) -> [i64; 5] {
        let pool = context.sql_db.pool();
        let z32 = pubkey.z32();
        let count = |query: &'static str| {
            let z32 = z32.clone();
            async move {
                sqlx::query_scalar::<_, i64>(query)
                    .bind(z32)
                    .fetch_one(pool)
                    .await
                    .unwrap()
            }
        };
        [
            count("SELECT count(*) FROM users WHERE public_key = $1").await,
            count(
                "SELECT count(*) FROM sessions s JOIN users u ON s.\"user\" = u.id \
                 WHERE u.public_key = $1",
            )
            .await,
            count(
                "SELECT count(*) FROM grants g JOIN users u ON g.\"user\" = u.id \
                 WHERE u.public_key = $1",
            )
            .await,
            count(
                "SELECT count(*) FROM grant_sessions gs JOIN grants g ON gs.grant_id = g.id \
                 JOIN users u ON g.\"user\" = u.id WHERE u.public_key = $1",
            )
            .await,
            count("SELECT count(*) FROM entry_locks WHERE path LIKE $1 || '/%'").await,
        ]
    }

    /// Give `pubkey` a cookie session, a grant with a grant session and a
    /// WebDAV lock, so deletion has something to clear in every table.
    async fn seed_account_rows(context: &AppContext, pubkey: &PublicKey) {
        let pool = context.sql_db.pool();
        let user_id = context.user_service.get_id(pubkey).await.unwrap();
        let grant_id = GrantId::generate().to_string();
        SessionRepository::create(user_id, &root(), &mut pool.into())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO grants (id, \"user\", client_id, client_cnf_key, capabilities, \
             issued_at, expires_at) VALUES ($1, $2, 'test.app', $3, '/:rw', 0, 9999999999)",
        )
        .bind(&grant_id)
        .bind(user_id)
        .bind(Keypair::random().public_key().z32())
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO grant_sessions (token_hash, grant_id, expires_at) \
             VALUES ($1, $2, 9999999999)",
        )
        .bind(rand::random::<[u8; 32]>().to_vec())
        .bind(&grant_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO entry_locks (path, token, expires_at) VALUES ($1, $2, 9999999999)",
        )
        .bind(format!("{}/pub/locked.txt", pubkey.z32()))
        .bind(grant_id)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn write_file(context: &AppContext, pubkey: &PublicKey, path: &str) {
        let entry_path = EntryPath::new(pubkey.clone(), WebDavPath::new(path).unwrap());
        context
            .file_service
            .write(&entry_path, opendal::Buffer::from(vec![1u8; 10]))
            .await
            .unwrap();
    }

    /// Deletion ends every app's access, so it needs write access to all
    /// storage: a path-scoped session and a read-only root session are refused.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_without_root_write_is_forbidden() {
        let context = AppContext::test().await;
        let scoped = Capabilities::builder()
            .read_write("/pub/x/")
            .unwrap()
            .finish();
        let read_only = Capabilities::builder().read("/").unwrap().finish();

        for capabilities in [scoped, read_only] {
            let (server, pubkey) = grant_server(&context, capabilities).await;
            server
                .delete("/account")
                .await
                .assert_status(StatusCode::FORBIDDEN);
            assert_eq!(account_rows(&context, &pubkey).await[0], 1);
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_empty_account_removes_every_row() {
        let context = AppContext::test().await;
        let (server, pubkey) = grant_server(&context, root()).await;
        seed_account_rows(&context, &pubkey).await;
        assert_eq!(account_rows(&context, &pubkey).await, [1, 1, 1, 1, 1]);
        // Another user's lock whose key shares no prefix must survive.
        let other = Keypair::random().public_key();
        context.user_service.create(&other).await.unwrap();
        seed_account_rows(&context, &other).await;

        server
            .delete("/account")
            .await
            .assert_status(StatusCode::NO_CONTENT);

        assert_eq!(account_rows(&context, &pubkey).await, [0; 5]);
        assert_eq!(account_rows(&context, &other).await, [1, 1, 1, 1, 1]);
        // A second delete finds no account.
        server
            .delete("/account")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }

    /// A file anywhere, `/priv/` included, blocks deletion and changes nothing.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_with_files_is_conflict() {
        for path in ["/pub/app/file.txt", "/priv/app/secret.txt"] {
            let context = AppContext::test().await;
            let (server, pubkey) = grant_server(&context, root()).await;
            seed_account_rows(&context, &pubkey).await;
            write_file(&context, &pubkey, path).await;

            server
                .delete("/account")
                .await
                .assert_status(StatusCode::CONFLICT);

            assert_eq!(account_rows(&context, &pubkey).await, [1, 1, 1, 1, 1]);
            let entry_path = EntryPath::new(pubkey.clone(), WebDavPath::new(path).unwrap());
            context.file_service.get_info(&entry_path).await.unwrap();
        }
    }

    /// An operator's disable must not block a user's exit.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn disabled_user_can_delete_empty_account() {
        let context = AppContext::test().await;
        let (server, pubkey) = grant_server(&context, root()).await;
        context.user_service.admin_disable(&pubkey).await.unwrap();

        server
            .delete("/account")
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(account_rows(&context, &pubkey).await[0], 0);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_with_cookie_or_no_session_is_unauthorized() {
        let context = full_router_context().await;
        let router = ClientServer::create_router(Arc::clone(&context)).unwrap();
        let server = TestServer::new(router);
        let keypair = Keypair::random();
        let cookie = signup_cookie(&server, &keypair, vec![Capability::root()]).await;

        server
            .delete("/account")
            .add_header("host", keypair.public_key().z32())
            .add_header(header::COOKIE, cookie)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        server
            .delete("/account")
            .add_header("host", keypair.public_key().z32())
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(account_rows(&context, &keypair.public_key()).await[0], 1);
    }
}
