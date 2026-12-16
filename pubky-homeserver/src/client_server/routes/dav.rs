//! Read-only WebDAV access to every user's public folder.
//!
//! Mounted at `/dav/{user_z32}/pub/...`, this serves the same files as
//! `/storage/{user_z32}/pub/...` to standard WebDAV clients (GNOME Files,
//! Finder, rclone, browsers). It is off unless `[drive] webdav` is
//! set; without it the client server has no `/dav` route. The endpoint itself
//! — `dav-server`, the verb policy and CORS — is [`DavEndpoint`], shared with
//! the admin server; what this module adds is the policy for *who sees what*.
//!
//! Nothing here is authenticated. `/pub/` is world-readable over REST, and this
//! endpoint exposes exactly that and no more:
//!
//! - The share is [`DavAccess::ReadOnly`]: anything that would write gets
//!   `405`, which is what tells a file manager to mount it read-only.
//! - Only paths under `/pub/` exist. Everything else — the drive root
//!   included — is `404`, so the endpoint never confirms that `/priv/` is there.
//!
//! `/dav/{user_z32}/...` is addressed like `/storage/{user_z32}/...`, and
//! [`RequestTenant::resolve_dav`](crate::client_server::middleware::request_tenant::RequestTenant::resolve_dav)
//! resolves both the same way before any other middleware runs. Rate limits
//! and logs therefore see the storage path a request reads, so a limit on
//! `/pub/a.txt` covers the file on either route.
//!
//! Reads are gated on the database as `/storage` reads are: a path with no
//! entry recorded at or beneath it is `404`, whatever the blob store holds.
//! The one exception is a user's `/pub/` itself, which always exists so that
//! a user with no public files yet can mount it, as an empty folder.
//!
//! dav-server is then asked for the path that was checked, not for the URL as
//! it was sent, so it never reads the request's path a second way.
//!
//! The confinement to `/pub/` is enforced twice: the handler refuses any
//! resolved path outside the public folder, and the operator the endpoint is
//! built on is scoped to that folder at the storage boundary, so a mistake in
//! the first cannot reach a private folder or the storage root.
use axum::{
    body::Body,
    extract::{Request, State},
    http::Method,
    response::Response,
    Router,
};

use crate::client_server::AppState;
use crate::constants::PUBLIC_ROOT;
use crate::persistence::files::RecordedAs;
use crate::shared::{
    quota::PathLimit,
    webdav::{
        endpoint::{self as dav_endpoint, DavAccess, DavEndpoint},
        EntryPath, StoragePath,
    },
    HttpError, HttpResult,
};

/// What the share lets its callers do.
pub(crate) const ACCESS: DavAccess = DavAccess::ReadOnly;

/// The `/dav` routes.
pub(crate) fn router(state: AppState) -> Router {
    dav_endpoint::router(dav_handler).with_state(state)
}

/// Whether `limits` apply to listings of public folders: `PROPFIND` rules
/// whose paths cover the folder a client mounts and the folders beneath it. A
/// rule for some other path, or for the top folder alone, does not count.
pub(crate) fn limits_listings(limits: &[PathLimit]) -> bool {
    [PUBLIC_ROOT, "/pub/folder/", "/pub/folder/nested/"]
        .iter()
        .all(|folder| {
            limits
                .iter()
                .any(|limit| limit.method.0.as_str() == "PROPFIND" && limit.path.is_match(folder))
        })
}

async fn dav_handler(
    State(state): State<AppState>,
    target: EntryPath,
    req: Request<Body>,
) -> HttpResult<Response> {
    // `OPTIONS` is a capability probe, so it is answered anywhere a drive is
    // named: a client may well send it above the folder it is about to mount.
    let is_probe = req.method() == Method::OPTIONS;
    let in_public_folder = target.path().as_str().starts_with(PUBLIC_ROOT);
    if !in_public_folder && !is_probe {
        // Not 403: a refusal would confirm there is something there to
        // refuse.
        return Err(HttpError::not_found());
    }

    // A verb the share refuses reads nothing. dav-server answers it `405`,
    // which is what tells a file manager the share is read-only.
    if !ACCESS.allows(req.method()) {
        return serve(&state, &target, req).await;
    }

    // dav-server reads the blob store, which can hold what the database no
    // longer records: a blob whose delete committed but whose removal failed.
    // `/storage` serves only recorded entries, so a read here does the same.
    let mut recorded = None;
    if in_public_folder {
        recorded = state.context.file_service.recorded_as(&target).await?;
        if recorded.is_none() && is_public_folder_of_a_user(&state, &target).await? {
            recorded = Some(RecordedAs::Folder);
        }
    }
    match recorded {
        Some(RecordedAs::File) => serve(&state, &target, req).await,
        // Asked of dav-server with its trailing slash, however the request
        // named it. Without the slash dav-server looks for a file first, and
        // an object store can still hold the blob of a deleted file that had
        // the folder's name.
        Some(RecordedAs::Folder) => serve(&state, &as_folder(&target)?, req).await,
        // A probe of a path with nothing recorded is asked of the drive root
        // instead. The operator refuses that, so every such probe gets the
        // one answer, whatever the blob store holds at the path.
        None if is_probe => {
            let drive_root = EntryPath::new(target.pubkey().clone(), StoragePath::root());
            serve(&state, &drive_root, req).await
        }
        None => Err(HttpError::not_found()),
    }
}

/// `path` named as a folder, with its trailing slash.
fn as_folder(path: &EntryPath) -> HttpResult<EntryPath> {
    if path.path().is_directory() {
        return Ok(path.clone());
    }
    let folder = StoragePath::new(&format!("{}/", path.path().as_str()))
        .map_err(|_| HttpError::bad_request("Invalid storage path"))?;
    Ok(EntryPath::new(path.pubkey().clone(), folder))
}

/// Whether `target` is the public folder itself, on the drive of a user this
/// homeserver has. That folder always exists, so a user with no public files
/// yet can still mount it; the operator serves it as an empty folder.
async fn is_public_folder_of_a_user(state: &AppState, target: &EntryPath) -> HttpResult<bool> {
    if target.path().as_str() != PUBLIC_ROOT {
        return Ok(false);
    }
    match state.context.user_service.get(target.pubkey()).await {
        Ok(_) => Ok(true),
        Err(sqlx::Error::RowNotFound) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Hand `req` to dav-server as a request for `path`, whatever URL it came
/// with, over an operator confined to the public folder of `path`'s drive.
async fn serve(state: &AppState, path: &EntryPath, mut req: Request<Body>) -> HttpResult<Response> {
    *req.uri_mut() = dav_endpoint::uri_of(path.as_str())
        .map_err(|_| HttpError::bad_request("Invalid storage path"))?;

    // Built per request rather than shared, because the confinement is the
    // point: the operator is scoped to this drive's public folder.
    let operator = state
        .context
        .file_service
        .opendal
        .public_folder_operator(path.pubkey());
    Ok(DavEndpoint::new(operator, ACCESS).handle(req).await)
}

#[cfg(test)]
mod tests {
    //! These drive the whole client server the way a file manager would, so
    //! the path policy in this module is exercised together with the CORS,
    //! rate limits and bandwidth limits it is merged beside. How a URL names
    //! a drive is pinned in `request_tenant.rs`; the endpoint's own
    //! behaviour in `endpoint.rs`.
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use axum::http::{header, StatusCode};
    use axum_test::{TestRequest, TestServer};
    use pubky_common::{
        capabilities::Capability,
        crypto::{Keypair, PublicKey},
    };

    use super::*;
    use crate::client_server::client_identity::with_http_header_identity;
    use crate::client_server::test_utils::signup_cookie;
    use crate::persistence::sql::entry::EntryRepository;
    use crate::shared::webdav::StoragePath;
    use crate::{app_context::AppContext, client_server::ClientServer, ConfigToml};

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn serves_a_public_file_anonymously_exactly_as_rest_does() {
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        share
            .server
            .get(&share.dav("/pub/dav.txt"))
            .await
            .assert_text("hello");
        share
            .server
            .get(&share.storage("/pub/dav.txt"))
            .await
            .assert_text("hello");
        // A website `Host` does not turn `/dav` into a site folder.
        share
            .server
            .get(&share.dav("/pub/dav.txt"))
            .add_header(header::HOST, share.public_key.clone())
            .await
            .assert_text("hello");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_name_that_needs_encoding_is_read_and_listed_under_that_name() {
        // The handler hands dav-server a URL it encodes itself from the path
        // it checked. dav-server must decode that back to the same key, or
        // the file checked is not the file served.
        let share = Share::new().await;
        let name = "a b%#?é.txt";
        let encoded = "a%20b%25%23%3F%C3%A9.txt";
        share.put(encoded, b"hello").await;
        share.put("other.txt", b"not this one").await;

        share
            .server
            .get(&share.dav(&format!("/pub/{encoded}")))
            .await
            .assert_text("hello");
        let response = propfind(&share.server, &share.dav(&format!("/pub/{encoded}"))).await;
        response.assert_status(StatusCode::MULTI_STATUS);
        assert_eq!(response.text().matches("<D:response>").count(), 1);

        // The folder lists it at a URL that reads it back.
        let listing = propfind(&share.server, &share.dav("/pub/")).await.text();
        let href = listing
            .split("<D:href>")
            .filter_map(|rest| rest.split_once("</D:href>"))
            .map(|(href, _)| href.to_string())
            .find(|href| !href.ends_with('/') && !href.ends_with("other.txt"))
            .unwrap_or_else(|| panic!("{name} is not listed: {listing}"));
        share.server.get(&href).await.assert_text("hello");
    }

    #[test]
    fn only_a_propfind_rule_covering_the_public_folder_limits_listings() {
        let rule = |path: &str, method: &str| -> PathLimit {
            toml::from_str(&format!(
                "path = \"{path}\"\nmethod = \"{method}\"\nquota = \"1r/m\"\nkey = \"ip\""
            ))
            .unwrap()
        };

        assert!(limits_listings(&ConfigToml::default().drive.rate_limits));
        assert!(limits_listings(&[rule("/pub/**", "PROPFIND")]));
        assert!(limits_listings(&[rule("/**", "PROPFIND")]));
        // Neither another verb nor another path limits a listing of `/pub/`.
        assert!(!limits_listings(&[rule("/pub/**", "GET")]));
        assert!(!limits_listings(&[rule("/session", "PROPFIND")]));
        // Nor does a rule that leaves the folders beneath it unlimited.
        assert!(!limits_listings(&[rule("/pub/", "PROPFIND")]));
        assert!(!limits_listings(&[rule("/pub/*", "PROPFIND")]));
        assert!(!limits_listings(&[]));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_blob_the_database_does_not_record_is_not_served() {
        // A delete removes the entry row and then the blob. When the second
        // step fails the blob is left behind; `/storage` no longer serves
        // it, so neither may `/dav`.
        let share = Share::new().await;
        share.put("gone/file.txt", b"deleted").await;
        let owner = PublicKey::try_from_z32(&share.public_key).unwrap();
        let entry = EntryPath::new(owner, StoragePath::new("/pub/gone/file.txt").unwrap());
        EntryRepository::delete_by_path(&entry, &mut share.context.sql_db.pool().into())
            .await
            .unwrap();
        share
            .context
            .file_service
            .opendal
            .operator
            .stat(entry.as_str())
            .await
            .expect("the blob is still in storage");

        let nothing_here = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/nothing-here"))
            .await;
        for path in ["/pub/gone/file.txt", "/pub/gone/", "/pub/gone"] {
            share
                .server
                .get(&share.dav(path))
                .await
                .assert_status(StatusCode::NOT_FOUND);
            propfind(&share.server, &share.dav(path))
                .await
                .assert_status(StatusCode::NOT_FOUND);
            // A probe does not confirm the blob either.
            let probe = share.server.method(Method::OPTIONS, &share.dav(path)).await;
            assert_eq!(
                probe.header("allow"),
                nothing_here.header("allow"),
                "{path}"
            );
        }
        share
            .server
            .get(&share.storage("/pub/gone/file.txt"))
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_user_with_no_public_files_can_mount_an_empty_folder() {
        // Storage has no `pub/` until the first file is written. The share
        // answers for it anyway, which also shows the handler serves from
        // the confined operator: no other operator has this folder.
        let share = Share::new().await;

        for path in ["/pub/", "/pub"] {
            let response = propfind(&share.server, &share.dav(path)).await;
            response.assert_status(StatusCode::MULTI_STATUS);
            let listing = response.text();
            assert_eq!(listing.matches("<D:response>").count(), 1, "{listing}");
            assert!(listing.contains("<D:collection"), "{listing}");
        }
        // A file manager names the properties it wants. The folder has no
        // modification time to report, and is listed all the same.
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
            <D:propfind xmlns:D="DAV:">
              <D:prop><D:resourcetype/><D:getlastmodified/><D:getcontentlength/></D:prop>
            </D:propfind>"#;
        let response = propfind(&share.server, &share.dav("/pub/"))
            .bytes(body.into())
            .await;
        response.assert_status(StatusCode::MULTI_STATUS);
        let listing = response.text();
        assert_eq!(listing.matches("<D:response>").count(), 1, "{listing}");
        assert!(listing.contains("<D:collection"), "{listing}");

        // Only the folder itself: nothing beneath it is made up.
        propfind(&share.server, &share.dav("/pub/docs/"))
            .await
            .assert_status(StatusCode::NOT_FOUND);

        // A key this homeserver has no user for has no folder to mount, and
        // a probe of it is answered as for any path that holds nothing.
        let stranger = Keypair::random().public_key().z32();
        let strangers_folder = format!("/dav/{stranger}/pub/");
        propfind(&share.server, &strangers_folder)
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let probe = |path: String| share.server.method(Method::OPTIONS, &path);
        assert_eq!(
            probe(strangers_folder).await.header("allow"),
            probe(share.dav("/pub/nothing-here")).await.header("allow"),
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_read_is_answered_the_same_whatever_credentials_it_carries() {
        // The share runs behind the REST routes' authentication layer, and
        // has no use for what it finds: a session neither helps nor hinders.
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;
        let path = share.dav("/pub/dav.txt");

        for (name, value) in [
            (header::COOKIE, share.cookie.clone()),
            (
                header::COOKIE,
                format!("{}=not-a-session", share.public_key),
            ),
            (header::AUTHORIZATION, "Bearer not-a-token".to_string()),
            (header::AUTHORIZATION, "Basic YWRtaW46YWRtaW4=".to_string()),
        ] {
            let response = share
                .server
                .get(&path)
                .add_header(name.clone(), value)
                .await;
            response.assert_status_ok();
            response.assert_text("hello");
            response.assert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
            assert!(
                response.maybe_header(header::SET_COOKIE).is_none(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_deleted_file_is_not_served_under_the_name_of_a_folder_that_replaced_it() {
        // An object store can hold a file and a folder of one name. When a
        // file's blob outlives its delete and a folder then takes the name,
        // the folder is what is recorded, so the folder is what is served.
        let share = Share::new().await;
        share.put("docs", b"deleted").await;
        let owner = PublicKey::try_from_z32(&share.public_key).unwrap();
        let file = EntryPath::new(owner, StoragePath::new("/pub/docs").unwrap());
        EntryRepository::delete_by_path(&file, &mut share.context.sql_db.pool().into())
            .await
            .unwrap();
        share.put("docs/a.txt", b"kept").await;
        let blob = (share.context.file_service.opendal.operator)
            .read(file.as_str())
            .await
            .expect("the deleted file's blob is still in storage");
        assert_eq!(blob.to_vec(), b"deleted");

        for path in ["/pub/docs", "/pub/docs/"] {
            // A folder has no index page; the leftover file is not sent.
            let response = share.server.get(&share.dav(path)).await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            let listing = propfind(&share.server, &share.dav(path)).await;
            listing.assert_status(StatusCode::MULTI_STATUS);
            assert!(listing.text().contains("a.txt"), "{}", listing.text());
        }
        share
            .server
            .get(&share.dav("/pub/docs/a.txt"))
            .await
            .assert_text("kept");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_share_is_not_served_unless_the_config_enables_it() {
        // Off is the default, so this is what a deployment that never heard
        // of `webdav` serves: `/dav` is a path like any other the
        // server has no route for, while REST carries on.
        let share = Share::with_config(|c| {
            c.drive.webdav = ConfigToml::default().drive.webdav;
        })
        .await;
        share.put("dav.txt", b"hello").await;
        let unrouted = format!("/no-such-route/{}/pub/dav.txt", share.public_key);

        for method in [
            Method::GET,
            Method::OPTIONS,
            Method::from_bytes(b"PROPFIND").unwrap(),
        ] {
            let request = |path: &str| share.server.method(method.clone(), path);
            let response = request(&share.dav("/pub/dav.txt")).await;

            assert_eq!(
                response.status_code(),
                request(&unrouted).await.status_code(),
                "{method} is answered as a route of its own"
            );
            // `CorsLayer` still answers the OPTIONS, but without the header
            // a file manager decides to mount from.
            assert!(response.maybe_header("dav").is_none(), "{method}");
        }

        share
            .server
            .get(&share.storage("/pub/dav.txt"))
            .await
            .assert_text("hello");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_share_is_served_from_an_operator_confined_to_the_public_folder() {
        // Every request above is stopped by the handler's path check before
        // storage is reached. This pins the second line on its own: the
        // operator the handler serves from cannot reach outside the folder
        // even when asked to directly.
        let context = AppContext::test().await;
        let owner = Keypair::random().public_key();
        let operator = context.file_service.opendal.public_folder_operator(&owner);
        let z32 = owner.z32();

        for path in [format!("{z32}/priv/secret.txt"), format!("{z32}/")] {
            let error = operator.stat(&path).await.unwrap_err();
            assert_eq!(error.kind(), opendal::ErrorKind::PermissionDenied, "{path}");
        }
        let error = operator
            .stat(&format!("{z32}/pub/a.txt"))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), opendal::ErrorKind::NotFound);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn head_describes_a_file_without_sending_it() {
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        let response = share
            .server
            .method(Method::HEAD, &share.dav("/pub/dav.txt"))
            .await;

        response.assert_status_ok();
        response.assert_header(header::CONTENT_LENGTH, "5");
        assert!(response.as_bytes().is_empty(), "HEAD must carry no body");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_ranged_get_resumes_a_download() {
        // `EXPOSE_HEADERS` promises `content-range` and `accept-ranges`; this
        // is the request they exist for.
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        let response = share
            .server
            .get(&share.dav("/pub/dav.txt"))
            .add_header(header::RANGE, "bytes=1-3")
            .await;

        response.assert_status(StatusCode::PARTIAL_CONTENT);
        response.assert_header(header::CONTENT_RANGE, "bytes 1-3/5");
        response.assert_header(header::ACCEPT_RANGES, "bytes");
        response.assert_text("ell");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn mounting_starts_with_a_propfind_of_the_folder() {
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        let response = propfind(&share.server, &share.dav("/pub/")).await;

        response.assert_status(StatusCode::MULTI_STATUS);
        assert!(response.text().contains("dav.txt"), "{}", response.text());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn nothing_outside_the_public_folder_exists_even_to_its_owner() {
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        // 404 rather than 401 or 403, so nothing is confirmed. The owner's own
        // session changes nothing: this share has no notion of who is asking.
        for path in ["/", "/priv/", "/pub/../priv/secret.txt", "/.DS_Store"] {
            propfind(&share.server, &share.dav(path))
                .add_header(header::COOKIE, share.cookie.clone())
                .await
                .assert_status(StatusCode::NOT_FOUND);
            share
                .server
                .get(&share.dav(path))
                .add_header(header::COOKIE, share.cookie.clone())
                .await
                .assert_status(StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn options_is_answered_anywhere_a_drive_is_named_and_confirms_nothing() {
        // A client may probe above the folder it is about to mount. The probe
        // touches nothing, so it is answered — and answered identically
        // wherever it lands, so the answer says nothing about what is there.
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;
        share.put_at("/priv/secret.txt", b"shh").await;
        // Whatever the answer for a public path that does not exist is, every
        // path outside the public folder must get the same one — whether or
        // not something is really there.
        let reference = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/nothing-here"))
            .await;
        let reference = (reference.header("dav"), reference.header("allow"));

        for path in ["/", "/priv/", "/priv/secret.txt", "/priv/nothing-here"] {
            let response = share.server.method(Method::OPTIONS, &share.dav(path)).await;
            response.assert_status_ok();
            assert_eq!(
                (response.header("dav"), response.header("allow")),
                reference,
                "{path} answers differently from a missing public path"
            );
        }

        // A path that names no drive at all cannot be answered for one.
        for path in ["/dav/", "/dav/not-a-public-key/pub/"] {
            share
                .server
                .method(Method::OPTIONS, path)
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_write_is_refused_with_an_allow_a_file_manager_can_read() {
        let share = Share::new().await;
        share.put("dav.txt", b"hello").await;

        // A file manager writes with no session, and must be told the share
        // is read-only rather than asked to sign in. The owner, with a valid
        // session, is told the same: this share does not write. dav-server's
        // own 405 would carry no `Allow`.
        let anonymous = share.server.put(&share.dav("/pub/dav.txt"));
        let owner = share
            .server
            .put(&share.dav("/pub/dav.txt"))
            .add_header(header::COOKIE, share.cookie.clone());
        let lock = share
            .server
            .method(Method::from_bytes(b"LOCK").unwrap(), &share.dav("/pub/"));
        for request in [anonymous, owner, lock] {
            let response = request.bytes(b"overwritten".to_vec().into()).await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            response.assert_header(header::ALLOW, "OPTIONS, GET, HEAD, PROPFIND");
        }
        share
            .server
            .get(&share.storage("/pub/dav.txt"))
            .await
            .assert_text("hello");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn options_advertises_dav_compliance_while_storage_keeps_cors() {
        let share = Share::new().await;

        // `CorsLayer` answers every OPTIONS request itself, so a `/dav` route
        // sitting under it returns a bare 200. Clients read the `DAV:` header
        // off this response to decide whether the share is mountable at all —
        // without it, nothing mounts. dav-server's own answer would offer
        // MKCOL, PUT and LOCK unless told the share is read-only.
        let response = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/"))
            .await;
        response.assert_status_ok();
        response.assert_header("dav", "1");
        let allow = response.header("allow");
        let mut allow: Vec<&str> = allow.to_str().unwrap().split(',').map(str::trim).collect();
        allow.sort_unstable();
        assert_eq!(allow, ["OPTIONS", "PROPFIND"]);

        // The REST routes still need their CORS preflight answered.
        share
            .server
            .method(Method::OPTIONS, &share.storage("/pub/x"))
            .add_header(header::ORIGIN, "https://app.example")
            .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .await
            .assert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "https://app.example");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_preflight_is_answered_for_any_origin_without_credentials() {
        let share = Share::new().await;

        let response = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/"))
            .add_header(header::ORIGIN, "https://webdav.example")
            .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "PROPFIND")
            // A listing, a resumed download and a conditional fetch each need
            // a header the browser must ask permission for.
            .add_header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "depth, range, if-none-match",
            )
            .await;

        response.assert_status(StatusCode::NO_CONTENT);
        response.assert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        response.assert_header(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "OPTIONS, GET, HEAD, PROPFIND",
        );
        response.assert_header(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "depth, range, if-none-match",
        );
        // Nothing here is authenticated, so nothing should ever invite the
        // browser to attach the session cookie.
        assert!(
            response
                .maybe_header(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none(),
            "credentials must never be allowed cross-origin on /dav"
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn cors_is_left_to_the_reverse_proxy_when_cors_headers_is_off() {
        let share = Share::with_config(|c| c.drive.cors_headers = false).await;

        let response = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/"))
            .add_header(header::ORIGIN, "https://webdav.example")
            .await;
        let preflight = share
            .server
            .method(Method::OPTIONS, &share.dav("/pub/"))
            .add_header(header::ORIGIN, "https://webdav.example")
            .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "PROPFIND")
            .await;

        // A proxy that adds its own headers would otherwise double them, and
        // a browser rejects a response that carries one twice.
        for response in [response, preflight] {
            let headers = response.headers();
            assert!(
                headers
                    .keys()
                    .all(|name| !name.as_str().starts_with("access-control-")),
                "no CORS header may be sent with cors_headers = false: {headers:?}"
            );
            // The preflight is no longer short-circuited, so it reaches
            // dav-server as the capability probe it also is.
            response.assert_header("dav", "1");
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn propfind_depth_is_finite_by_default() {
        // dav-server refuses `Depth: infinity` outright, and serves a request
        // with no `Depth` as a one-level listing, so no single PROPFIND walks
        // a whole tree.
        let share = Share::new().await;
        share.put("depth.txt", b"x").await;
        let folder = share.dav("/pub/");
        let request = || {
            share
                .server
                .method(Method::from_bytes(b"PROPFIND").unwrap(), &folder)
        };

        let response = request().add_header("depth", "infinity").await;
        response.assert_status(StatusCode::NOT_IMPLEMENTED);
        assert!(
            response.text().contains("propfind-finite-depth"),
            "{}",
            response.text()
        );

        let response = request().await;
        response.assert_status(StatusCode::MULTI_STATUS);
        assert!(response.text().contains("depth.txt"), "{}", response.text());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn the_content_type_is_guessed_from_the_name() {
        // REST serves the type a file was stored with; dav-server serves what
        // the extension suggests. A file with no extension is octet-stream
        // over WebDAV whatever it holds — a known limitation.
        let share = Share::new().await;
        for name in ["picture", "picture.png"] {
            share
                .server
                .put(&share.storage(&format!("/pub/{name}")))
                .add_header(header::COOKIE, share.cookie.clone())
                .content_type("image/png")
                .bytes(b"\x89PNG".to_vec().into())
                .expect_success()
                .await;
        }

        share
            .server
            .get(&share.storage("/pub/picture"))
            .await
            .assert_header(header::CONTENT_TYPE, "image/png");
        share
            .server
            .get(&share.dav("/pub/picture"))
            .await
            .assert_header(header::CONTENT_TYPE, "application/octet-stream");
        share
            .server
            .get(&share.dav("/pub/picture.png"))
            .await
            .assert_header(header::CONTENT_TYPE, "image/png");
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn listings_are_rate_limited_by_default() {
        // One PROPFIND lists a whole folder, so the default configuration
        // limits them per client. Send well past the limit: tokens refill
        // while the loop runs, so the exact request that is refused varies.
        let share = Share::new().await;
        let path = share.dav("/pub/");

        let mut statuses = Vec::new();
        for _ in 0..180 {
            statuses.push(propfind(&share.server, &path).await.status_code());
        }

        assert_eq!(statuses[0], StatusCode::MULTI_STATUS);
        assert!(
            statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
            "no listing was refused: {statuses:?}"
        );
        propfind_from(&share.server, &path, "203.0.113.10")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn an_operator_can_rate_limit_propfind_per_client() {
        // A stricter limit than the default, at one request so the test can
        // reach it exactly. The pattern is the storage path, as for REST:
        // `/dav/{key}` is not part of it.
        let share = Share::with_config(|c| {
            let limit = toml::from_str(
                r#"
                path = "/pub/**"
                method = "PROPFIND"
                quota = "1r/m"
                key = "ip"
                "#,
            )
            .unwrap();
            c.drive.rate_limits.push(limit);
        })
        .await;
        let path = share.dav("/pub/");

        // The second request from the same client is refused, and one from
        // a different client is not.
        propfind(&share.server, &path)
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        // The folder named without its slash is the same folder, not a way
        // around the limit.
        for path in [path.as_str(), path.trim_end_matches('/')] {
            propfind(&share.server, path)
                .await
                .assert_status(StatusCode::TOO_MANY_REQUESTS);
        }
        propfind_from(&share.server, &path, "203.0.113.10")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_read_limit_on_a_storage_path_covers_the_same_file_over_dav() {
        // One budget for the file, whichever route reads it and however the
        // URL spells it. Otherwise `/dav` would be a way around every limit
        // an operator wrote for `/storage`.
        let share = Share::with_config(|c| {
            let limit = toml::from_str(
                r#"
                path = "/pub/limited.txt"
                method = "GET"
                quota = "2r/m"
                key = "ip"
                "#,
            )
            .unwrap();
            c.drive.rate_limits.push(limit);
        })
        .await;
        share.put("limited.txt", b"x").await;
        share.put("other.txt", b"x").await;

        share
            .server
            .get(&share.storage("/pub/limited.txt"))
            .await
            .assert_status_ok();
        share
            .server
            .get(&share.dav("/pub/limited.txt"))
            .await
            .assert_status_ok();
        for path in ["/pub/limited.txt", "/%70ub/./limited%2etxt"] {
            share
                .server
                .get(&share.dav(path))
                .await
                .assert_status(StatusCode::TOO_MANY_REQUESTS);
        }
        share
            .server
            .get(&share.dav("/pub/other.txt"))
            .await
            .assert_status_ok();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_limit_keyed_by_user_counts_against_the_drive_read() {
        // The user of an anonymous read is the drive's owner, as it is for
        // an anonymous REST read. Without a resolved drive this limit could
        // not be keyed at all and every request would be a 400.
        let share = Share::with_config(|c| {
            let limit = toml::from_str(
                r#"
                path = "/pub/**"
                method = "GET"
                quota = "1r/m"
                key = "user"
                "#,
            )
            .unwrap();
            c.drive.rate_limits.push(limit);
        })
        .await;
        share.put("a.txt", b"x").await;

        share
            .server
            .get(&share.dav("/pub/a.txt"))
            .await
            .assert_status_ok();
        share
            .server
            .get(&share.dav("/pub/a.txt"))
            .await
            .assert_status(StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn anonymous_reads_obey_the_configured_bandwidth_limit() {
        // The bandwidth quotas configured for REST apply here too. For an
        // anonymous read that is the per-IP limit; a 3 kB file at 1 kB/s
        // cannot finish in under a second if the limit is really in the path.
        let share = Share::with_config(|c| {
            c.default_quotas.unauthenticated_ip_rate_read = Some("1kb/s".parse().unwrap());
        })
        .await;
        share.put("big.bin", &vec![7u8; 3 * 1024]).await;

        let start = Instant::now();
        let response = share.server.get(&share.dav("/pub/big.bin")).await;
        let elapsed = start.elapsed();

        response.assert_status_ok();
        assert_eq!(response.as_bytes().len(), 3 * 1024);
        assert!(
            elapsed > Duration::from_secs(1),
            "3 kB at 1 kB/s finished in {elapsed:?}: the bandwidth limit is not applied to /dav"
        );
    }

    // ── Fixtures ────────────────────────────────────────────────────────

    /// The header the fixture reads the client address from. Rate and
    /// bandwidth limits are keyed by IP and `TestServer` carries no peer
    /// address, so requests say who they are the way a reverse proxy would.
    const CLIENT_IP_HEADER: &str = "x-real-ip";

    /// The address every request carries unless it names another.
    const CLIENT_IP: &str = "203.0.113.9";

    /// One signed-up user's drive, seen through the whole client server.
    struct Share {
        server: TestServer,
        cookie: String,
        public_key: String,
        context: Arc<AppContext>,
    }

    impl Share {
        async fn new() -> Self {
            Self::with_config(|_| {}).await
        }

        /// A share is off unless the config turns it on, so every fixture
        /// does, before `configure` has its say.
        async fn with_config(configure: impl FnOnce(&mut ConfigToml)) -> Self {
            let context = AppContext::test_with_config(|c| {
                c.drive.webdav = true;
                configure(c);
            })
            .await;
            let router = ClientServer::create_router(context.clone()).unwrap();
            let router = with_http_header_identity(router, CLIENT_IP_HEADER).unwrap();
            let mut server = TestServer::new(router);
            server.add_header(CLIENT_IP_HEADER, CLIENT_IP);
            let user = Keypair::random();
            let cookie = signup_cookie(&server, &user, vec![Capability::root()]).await;
            Self {
                server,
                cookie,
                public_key: user.public_key().z32(),
                context,
            }
        }

        /// `path` on this drive over WebDAV, e.g. `/pub/a.txt`.
        fn dav(&self, path: &str) -> String {
            format!("/dav/{}{path}", self.public_key)
        }

        /// `path` on this drive over REST.
        fn storage(&self, path: &str) -> String {
            format!("/storage/{}{path}", self.public_key)
        }

        /// Write a file into the public folder over REST, the way an app does.
        async fn put(&self, name: &str, body: &[u8]) {
            self.put_at(&format!("/pub/{name}"), body).await;
        }

        /// Write a file at `path` on this drive over REST, as its owner.
        async fn put_at(&self, path: &str, body: &[u8]) {
            self.server
                .put(&self.storage(path))
                .add_header(header::COOKIE, self.cookie.clone())
                .bytes(body.to_vec().into())
                .expect_success()
                .await;
        }
    }

    fn propfind(server: &TestServer, path: &str) -> TestRequest {
        propfind_from(server, path, CLIENT_IP)
    }

    fn propfind_from(server: &TestServer, path: &str, client_ip: &str) -> TestRequest {
        server
            .method(Method::from_bytes(b"PROPFIND").unwrap(), path)
            // Replace the server's default address rather than add a second.
            .clear_headers()
            .add_header("depth", "1")
            .add_header(CLIENT_IP_HEADER, client_ip)
    }
}
