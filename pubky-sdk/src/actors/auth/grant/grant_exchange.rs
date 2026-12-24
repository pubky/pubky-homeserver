//! grant-mode session construction functions.
//!
//! This module is the SDK's gateway to the homeserver's grant-based auth flow:
//! - [`credential_from_grant_exchange`] turns a fresh user-signed grant
//!   into a ready-to-use grant credential.
//! - [`signup_account_from_grant`] creates a user via grant + `PoP` without
//!   minting a session.
//!
//! Current grant-session operations (`current_bearer`, `force_refresh`,
//! `grant_id`) live on [`super::view::GrantSessionView`].

use pubky_common::{
    auth::{grant::GrantClaims, grant_session_responses::GrantSessionResponse},
    crypto::PublicKey,
};
use reqwest::{Method, Response};

use super::{
    credential::{GrantChain, GrantCredential, sign_pop_for_grant},
    pop_signer::GrantPopSigner,
};
use crate::PubkyHttpClient;
use crate::errors::{CredentialRefreshError, Error, RequestError, Result};
use crate::util::{diagnostic_url, read_json_body, retry_after};

/// Maximum size, inclusive, of a `/auth/grant/session` response body: a
/// session id, expiry and capabilities, the same shape as a cookie session
/// record. A client-side bound; the server does not cap the response.
pub(super) const MAX_GRANT_SESSION_BYTES: usize = 64 * 1024;

/// Decode a refreshed grant session response, redacting every read or decode
/// failure to its secret-safe refresh category.
async fn decode_refreshed_grant_session(response: Response) -> Result<GrantSessionResponse> {
    let status = response.status();
    read_json_body(response, MAX_GRANT_SESSION_BYTES, "grant session response")
        .await
        .map_err(|error| match error {
            Error::Request(RequestError::Oversized { limit, .. }) => {
                CredentialRefreshError::Oversized { limit }.into()
            }
            _ => CredentialRefreshError::Request {
                status: Some(status),
                retry_after: None,
            }
            .into(),
        })
}

/// Establish a grant-backed session by exchanging a user-signed grant for
/// an opaque bearer at the user's homeserver.
///
/// Used by [`PubkyGrantAuthFlow`](crate::PubkyGrantAuthFlow) once the signer (Ring)
/// has delivered an encrypted grant via the relay channel.
///
/// A child grant also sends its parent. The session must match the child.
///
/// # Errors
/// - Propagates HTTP transport / server errors from `POST /auth/grant/session`.
/// - Returns [`crate::errors::Error::Authentication`] if the session does not
///   match the grant or the homeserver.
pub(crate) async fn credential_from_grant_exchange(
    client: &PubkyHttpClient,
    grant_jws: String,
    grant_claims: GrantClaims,
    client_signer: GrantPopSigner,
    homeserver_pubkey: PublicKey,
    chain: GrantChain,
) -> Result<GrantCredential> {
    let response = post_grant_session(
        client,
        &grant_jws,
        chain.parent_jws(),
        &grant_claims,
        &client_signer,
        &homeserver_pubkey,
    )
    .await?;
    GrantCredential::from_response(
        response,
        grant_jws,
        grant_claims,
        client_signer,
        homeserver_pubkey,
        chain,
    )
}

/// Create a user via `POST /auth/grant/signup` without minting a session.
pub(crate) async fn signup_account_from_grant(
    client: &PubkyHttpClient,
    grant_jws: &str,
    grant_claims: &GrantClaims,
    client_signer: &GrantPopSigner,
    homeserver_pk: &PublicKey,
    signup_token: Option<&str>,
) -> Result<()> {
    let pop_jws = sign_pop_for_grant(client_signer, homeserver_pk, &grant_claims.jti).await?;
    let body = serde_json::json!({ "grant": grant_jws, "pop": pop_jws });
    let mut url = url::Url::parse(&format!(
        "https://{}/auth/grant/signup",
        homeserver_pk.z32()
    ))
    .map_err(|e| RequestError::Validation {
        message: format!("invalid signup url: {e}"),
    })?;
    if let Some(token) = signup_token {
        url.query_pairs_mut().append_pair("signup_token", token);
    }
    let resp = client
        .cross_request(Method::POST, url)
        .await?
        .json(&body)
        .send()
        .await
        .map_err(|mut error| {
            if let Some(url) = error.url_mut() {
                *url = diagnostic_url(url);
            }
            error
        })?;
    client.check_http_status(resp).await?;
    Ok(())
}

/// `POST` a grant + `PoP` proof to `/auth/grant/session`.
async fn post_grant_session(
    client: &PubkyHttpClient,
    grant_jws: &str,
    parent_jws: Option<&str>,
    grant_claims: &GrantClaims,
    client_signer: &GrantPopSigner,
    homeserver_pk: &PublicKey,
) -> Result<GrantSessionResponse> {
    let resp = post_grant_session_response(
        client,
        grant_jws,
        parent_jws,
        grant_claims,
        client_signer,
        homeserver_pk,
    )
    .await?;
    let resp = client.check_http_status(resp).await?;
    read_json_body(resp, MAX_GRANT_SESSION_BYTES, "grant session response").await
}

/// Refresh a grant session while redacting HTTP request diagnostics.
///
/// HTTP request errors are replaced with their secret-safe refresh category.
/// Other error categories pass through unchanged.
pub(crate) async fn refresh_grant_session(
    client: &PubkyHttpClient,
    grant_jws: &str,
    parent_jws: Option<&str>,
    grant_claims: &GrantClaims,
    client_signer: &GrantPopSigner,
    homeserver_pk: &PublicKey,
) -> Result<GrantSessionResponse> {
    let response = post_grant_session_response(
        client,
        grant_jws,
        parent_jws,
        grant_claims,
        client_signer,
        homeserver_pk,
    )
    .await
    .map_err(redact_refresh_request_error)?;
    let status = response.status();
    if !status.is_success() {
        let retry_after = retry_after(response.headers());
        // Acquiring then dropping the body stream cancels the unread browser
        // `ReadableStream`; native transports also release the response here.
        drop(response.bytes_stream());
        return Err(CredentialRefreshError::Request {
            status: Some(status),
            retry_after,
        }
        .into());
    }
    decode_refreshed_grant_session(response).await
}

/// The JSON body that proves possession of a grant. A child grant carries its parent.
pub(crate) fn grant_proof_body(
    grant_jws: &str,
    parent_jws: Option<&str>,
    pop_jws: &str,
) -> serde_json::Value {
    match parent_jws {
        Some(parent) => serde_json::json!({ "parent": parent, "grant": grant_jws, "pop": pop_jws }),
        None => serde_json::json!({ "grant": grant_jws, "pop": pop_jws }),
    }
}

fn redact_refresh_request_error(error: Error) -> Error {
    match error {
        Error::Request(RequestError::Server {
            status,
            retry_after,
            ..
        }) => CredentialRefreshError::Request {
            status: Some(status),
            retry_after,
        }
        .into(),
        Error::Request(_) => CredentialRefreshError::Request {
            status: None,
            retry_after: None,
        }
        .into(),
        error => error,
    }
}

async fn post_grant_session_response(
    client: &PubkyHttpClient,
    grant_jws: &str,
    parent_jws: Option<&str>,
    grant_claims: &GrantClaims,
    client_signer: &GrantPopSigner,
    homeserver_pk: &PublicKey,
) -> Result<Response> {
    let pop_jws = sign_pop_for_grant(client_signer, homeserver_pk, &grant_claims.jti).await?;
    let body = grant_proof_body(grant_jws, parent_jws, &pop_jws);

    Ok(client
        .cross_request_via_homeserver(
            Method::POST,
            homeserver_pk,
            &grant_claims.iss,
            "/auth/grant/session",
        )
        .await?
        .json(&body)
        .send()
        .await?)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod redaction_tests {
    use std::time::Duration;

    use super::*;
    use crate::util::tests::serve_response;

    #[tokio::test]
    async fn refreshed_grant_session_failures_stay_redacted() {
        let body = b"not json";
        // Undecodable, and truncated mid-body (connection dropped).
        for (framing, wire, drop_connection) in [
            (
                format!("Content-Length: {}\r\n", body.len()),
                body.as_slice(),
                false,
            ),
            (
                "Content-Length: 100\r\n".to_string(),
                b"partial".as_slice(),
                true,
            ),
        ] {
            let (response, connection) = serve_response(200, &framing, wire).await;
            if drop_connection {
                drop(connection);
            }
            let error = decode_refreshed_grant_session(response).await.unwrap_err();
            assert!(matches!(
                error,
                Error::CredentialRefresh(CredentialRefreshError::Request {
                    status: Some(reqwest::StatusCode::OK),
                    retry_after: None,
                })
            ));
        }
    }

    #[test]
    fn redacted_server_error_keeps_status_and_retry_after() {
        let retry_after = Some(Duration::from_secs(7));
        let error = redact_refresh_request_error(
            RequestError::Server {
                status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                message: "sensitive".to_string(),
                retry_after,
            }
            .into(),
        );
        assert!(!format!("{error:?}").contains("sensitive"));
        assert!(matches!(
            error,
            Error::CredentialRefresh(CredentialRefreshError::Request {
                status: Some(reqwest::StatusCode::TOO_MANY_REQUESTS),
                retry_after: actual,
            }) if actual == retry_after
        ));
    }

    #[tokio::test]
    async fn oversized_refreshed_grant_session_reports_the_limit() {
        let declared = MAX_GRANT_SESSION_BYTES + 1;
        let (response, _connection) =
            serve_response(200, &format!("Content-Length: {declared}\r\n"), b"").await;
        let error = decode_refreshed_grant_session(response).await.unwrap_err();
        assert!(matches!(
            error,
            Error::CredentialRefresh(CredentialRefreshError::Oversized {
                limit: MAX_GRANT_SESSION_BYTES
            })
        ));
    }
}
