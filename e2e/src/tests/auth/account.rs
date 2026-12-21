use super::*;
use pubky_testnet::pubky::StoragePath;
use pubky_testnet::pubky_common::storage_path::MAX_STORAGE_PATH_SEGMENT_LENGTH;

/// `GET /account` on the homeserver's ICANN URL with an optional bearer.
async fn get_account(
    client: &PubkyHttpClient,
    url: &str,
    bearer: Option<&str>,
) -> reqwest::Response {
    let mut rb = client.request(Method::GET, &url);
    if let Some(bearer) = bearer {
        rb = rb.header("Authorization", format!("Bearer {bearer}"));
    }
    rb.send().await.unwrap()
}

#[tokio::test]
#[pubky_testnet::test]
async fn account_requires_root_read_grant_and_survives_disable() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let pubky = testnet.sdk().unwrap();

    let keypair = Keypair::random();
    let signer = pubky.signer(keypair.clone());
    signer.signup(&server.public_key(), None).await.unwrap();
    let root_session = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();

    let read_only_caps = Capabilities::builder().read("/").unwrap().finish();
    let read_only_session = grant_session(&testnet, &signer, read_only_caps, "readonly.app").await;
    let scoped_caps = Capabilities::builder()
        .read_write("/pub/scoped.app/")
        .unwrap()
        .finish();
    let scoped_session = grant_session(&testnet, &signer, scoped_caps, "scoped.app").await;

    let url = format!("{}account", server.icann_http_url());

    // Root grant session: the caller's own account.
    let root_bearer = root_session.as_grant().unwrap().current_bearer().await;
    let response = get_account(pubky.client(), &url, Some(&root_bearer)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["pubky"], keypair.public_key().z32());
    assert_eq!(body["disabled"], false);
    assert_eq!(body["used_bytes"], 0);
    assert!(body["quota"]["effective"].is_object());
    assert!(body["quota"]["overrides"].is_object());

    // The SDK reads the same item.
    let account = root_session.as_grant().unwrap().account().await.unwrap();
    assert_eq!(account.pubky, keypair.public_key());
    assert!(!account.disabled);
    assert_eq!(account.used_bytes, 0);
    assert_eq!(serde_json::to_value(&account).unwrap(), body);

    // Read access to all storage is enough: no write capability needed.
    let account = read_only_session
        .as_grant()
        .unwrap()
        .account()
        .await
        .unwrap();
    assert_eq!(account.pubky, keypair.public_key());

    let err = scoped_session
        .as_grant()
        .unwrap()
        .account()
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Request(RequestError::Server { status, .. }) if status == StatusCode::FORBIDDEN),
        "scoped as_grant().account() must be forbidden, got {err:?}"
    );

    // Scoped grant session: forbidden.
    let scoped_bearer = scoped_session.as_grant().unwrap().current_bearer().await;
    let response = get_account(pubky.client(), &url, Some(&scoped_bearer)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // No session: unauthorized.
    let response = get_account(pubky.client(), &url, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A disabled user can still read their account, and sees why writes fail.
    admin_disable_user(server, &keypair.public_key()).await;
    let response = get_account(pubky.client(), &url, Some(&root_bearer)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["disabled"], true);
}

/// Fill a compact quota patch with as many single-segment paths as it can hold.
fn near_limit_quota_patch() -> (Vec<u8>, Vec<StoragePath>) {
    const MAX_PATCH_BYTES: usize = 2 * 1024 * 1024;
    let width = MAX_STORAGE_PATH_SEGMENT_LENGTH;
    let path = |id: usize| StoragePath::new(&format!("/{id:0width$}")).unwrap();
    let bytes_per_entry = serde_json::to_vec(&path(0)).unwrap().len() + 1; // Includes the comma.
    let list_budget = MAX_PATCH_BYTES - br#"{"allowed_write_paths":[]}"#.len();
    // The final entry needs no trailing comma.
    let path_count = (list_budget + 1) / bytes_per_entry;
    let paths: Vec<_> = (0..path_count).map(path).collect();
    let patch = serde_json::to_vec(&serde_json::json!({ "allowed_write_paths": paths })).unwrap();
    assert!(patch.len() <= MAX_PATCH_BYTES && patch.len() + bytes_per_entry > MAX_PATCH_BYTES);
    (patch, paths)
}

#[tokio::test]
#[pubky_testnet::test]
async fn account_reads_both_path_lists_from_a_near_limit_quota_patch() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&server.public_key(), None).await.unwrap();
    let session = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();

    let (patch, expected_paths) = near_limit_quota_patch();
    let admin_socket = server.admin_server().unwrap().listen_socket();
    let user = signer.public_key().z32();
    let response = pubky
        .client()
        .request(
            Method::PATCH,
            &format!("http://{admin_socket}/users/{user}/quota"),
        )
        .header("X-Admin-Password", "admin")
        .header("Content-Type", "application/json")
        .body(patch)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let quota = session.as_grant().unwrap().account().await.unwrap().quota;
    assert!(quota.effective.allowed_write_paths.as_ref() == Some(&expected_paths));
    assert!(quota.overrides.allowed_write_paths.as_ref() == Some(&expected_paths));
}

/// `DELETE /account` on the homeserver's ICANN URL with an optional bearer.
async fn delete_account(
    client: &PubkyHttpClient,
    url: &str,
    bearer: Option<&str>,
) -> reqwest::Response {
    let mut rb = client.request(Method::DELETE, &url);
    if let Some(bearer) = bearer {
        rb = rb.header("Authorization", format!("Bearer {bearer}"));
    }
    rb.send().await.unwrap()
}

fn assert_status(err: &Error, expected: StatusCode) {
    assert!(
        matches!(err, Error::Request(RequestError::Server { status, .. }) if *status == expected),
        "expected {expected}, got {err:?}"
    );
}

#[tokio::test]
#[pubky_testnet::test]
async fn delete_empty_account_ends_every_session() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&server.public_key(), None).await.unwrap();
    let session = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();
    let other = signer
        .signin(ClientId::new("app.other").unwrap())
        .await
        .unwrap();
    let bearer = session.as_grant().unwrap().current_bearer().await;
    let url = format!("{}account", server.icann_http_url());

    session.as_grant().unwrap().delete_account().await.unwrap();

    let response = delete_account(pubky.client(), &url, Some(&bearer)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = get_account(pubky.client(), &url, Some(&bearer)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // The other session's bearer is gone too, and refreshing it finds no user.
    let err = other.as_grant().unwrap().account().await.unwrap_err();
    assert!(
        matches!(err, Error::CredentialRefresh(_)),
        "expected a failed refresh, got {err:?}"
    );
    signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .expect_err("signin must fail once the account is gone");
}

#[tokio::test]
#[pubky_testnet::test]
async fn delete_account_needs_every_file_gone() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&server.public_key(), None).await.unwrap();
    let session = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();
    let scoped_caps = Capabilities::builder()
        .read_write("/pub/scoped.app/")
        .unwrap()
        .finish();
    let scoped = grant_session(&testnet, &signer, scoped_caps, "scoped.app").await;

    let paths = ["/pub/app/a.txt", "/pub/app/nested/b.txt", "/priv/app/c.txt"];
    for path in paths {
        session.storage().put(path, b"data".to_vec()).await.unwrap();
    }

    let err = scoped
        .as_grant()
        .unwrap()
        .delete_account()
        .await
        .unwrap_err();
    assert_status(&err, StatusCode::FORBIDDEN);

    for path in &paths[..2] {
        session.storage().delete(*path).await.unwrap();
    }
    // One private file left: refused, and the account is unchanged.
    let err = session
        .as_grant()
        .unwrap()
        .delete_account()
        .await
        .unwrap_err();
    assert_status(&err, StatusCode::CONFLICT);
    let account = session.as_grant().unwrap().account().await.unwrap();
    assert!(account.used_bytes > 0);
    session.storage().get(paths[2]).await.unwrap();

    session.storage().delete(paths[2]).await.unwrap();
    session.as_grant().unwrap().delete_account().await.unwrap();
}

#[tokio::test]
#[pubky_testnet::test]
async fn signup_after_delete_starts_a_fresh_account() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let pubky = testnet.sdk().unwrap();
    let signer = pubky.signer(Keypair::random());
    signer.signup(&server.public_key(), None).await.unwrap();
    let session = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();
    let fresh_default = session.as_grant().unwrap().account().await.unwrap().quota;
    let old = grant_session(
        &testnet,
        &signer,
        Capabilities::builder().cap(Capability::root()).finish(),
        "old.app",
    )
    .await;

    // A quota override that must not survive into the next account.
    let admin_socket = server.admin_server().unwrap().listen_socket();
    let response = pubky
        .client()
        .request(
            Method::PATCH,
            &format!(
                "http://{admin_socket}/users/{}/quota",
                signer.public_key().z32()
            ),
        )
        .header("X-Admin-Password", "admin")
        .header("Content-Type", "application/json")
        .body(r#"{"storage_quota_mb": 1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(
        session.as_grant().unwrap().account().await.unwrap().quota,
        fresh_default
    );

    session.as_grant().unwrap().delete_account().await.unwrap();
    signer.signup(&server.public_key(), None).await.unwrap();
    let renewed = signer
        .signin(ClientId::new("app.root").unwrap())
        .await
        .unwrap();

    let account = renewed.as_grant().unwrap().account().await.unwrap();
    assert_eq!(account.used_bytes, 0);
    assert_eq!(account.quota, fresh_default);
    // Grants are signed by the key, not the account, and the delete removed
    // their rows and revocations. An unexpired grant of the old account is
    // registered again on first use, so the old app signs back in. Refusing it
    // would also need to refuse grants after a move to another homeserver.
    let account = old.as_grant().unwrap().account().await.unwrap();
    assert_eq!(account.used_bytes, 0);
}

#[tokio::test]
#[pubky_testnet::test]
async fn info_advertises_account_deletion() {
    let testnet = build_full_testnet().await;
    let server = testnet.homeserver_app();
    let info: serde_json::Value = PubkyHttpClient::new()
        .unwrap()
        .request(Method::GET, &format!("{}info", server.icann_http_url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info["features"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("account-deletion")));
}
