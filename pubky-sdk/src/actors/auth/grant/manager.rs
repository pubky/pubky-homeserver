//! Account-level grant management.
//!
//! [`GrantManager`] is authenticated by a [`PubkySession`], but is not tied to
//! grant-backed sessions. The homeserver decides whether the session has the
//! root capability required to list and revoke grants.

use std::collections::HashSet;

use pubky_common::auth::{
    grant_session_responses::{
        GRANT_LIST_CURSOR_HEADER, GRANT_LIST_LIMIT_HEADER, GrantInfo, GrantKind,
        MAX_GRANT_LIST_PAGE_SIZE,
    },
    jws::GrantId,
};
use reqwest::Method;

use crate::PubkySession;
use crate::errors::{Error, RequestError, Result};
use crate::util::{decode_json_body, read_json_body, read_response_body};

/// Maximum response size per page, including on homeservers that return a single array.
const MAX_GRANT_LIST_PAGE_BYTES: usize = 1024 * 1024;
const MAX_GRANT_LIST_BYTES: usize = 16 * MAX_GRANT_LIST_PAGE_BYTES;

/// Account-level grant management for a signed-in user.
///
/// Use this to list and revoke grants (app permissions) for your account.
/// Requires a session with the **root capability**; non-root sessions get
/// `403 Forbidden` from the homeserver.
///
/// # Example
///
/// ```no_run
/// use pubky::GrantManager;
///
/// # async fn example(session: pubky::PubkySession) -> pubky::Result<()> {
/// let manager = GrantManager::new(&session);
///
/// // List all active grants
/// let grants = manager.list().await?;
/// for grant in &grants {
///     println!("grant {} from client {}", grant.grant_id, grant.client_id);
/// }
///
/// // Revoke a specific grant
/// if let Some(grant) = grants.first() {
///     manager.revoke(&grant.grant_id).await?;
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct GrantManager {
    session: PubkySession,
}

impl GrantManager {
    /// Construct a grant manager authenticated by `session`.
    #[must_use]
    pub fn new(session: &PubkySession) -> Self {
        Self {
            session: session.clone(),
        }
    }

    /// List all active grants for this user.
    ///
    /// Calls `GET /auth/grant/sessions`. Requires a root-capability session;
    /// non-root sessions get `403 Forbidden` from the homeserver. Each child
    /// grant's `parent_id` identifies a parent in the returned list.
    /// Reads up to 1 MiB per response and collects up to 16 MiB across pages.
    ///
    /// # Errors
    /// - Propagates HTTP errors from the homeserver (`401`/`403` for invalid
    ///   auth or missing root capability).
    /// - Returns [`RequestError::Oversized`] if either limit is exceeded. Request individual
    ///   pages from the HTTP endpoint for larger accounts.
    pub async fn list(&self) -> Result<Vec<GrantInfo>> {
        let mut grants = Vec::new();
        let mut cursor: Option<GrantId> = None;
        let mut limit = MAX_GRANT_LIST_PAGE_SIZE;
        let mut total_bytes = 0;
        loop {
            let mut path = format!("/auth/grant/sessions?limit={limit}");
            if let Some(id) = &cursor {
                path.push_str("&cursor=");
                path.push_str(id.as_str());
            }
            let resp = self
                .session
                .send_account_request(Method::GET, &path)
                .await?;
            if !resp.headers().contains_key(GRANT_LIST_LIMIT_HEADER) {
                // A legacy node ignores the cursor and returns the whole list.
                return read_json_body(resp, MAX_GRANT_LIST_PAGE_BYTES, "grant list page").await;
            }
            let next = resp.headers().get(GRANT_LIST_CURSOR_HEADER).cloned();
            let body = match read_response_body(resp, MAX_GRANT_LIST_PAGE_BYTES, "grant list page")
                .await
            {
                // Direct grants can be larger than delegated grants.
                Err(Error::Request(RequestError::Oversized { .. })) if limit > 1 => {
                    limit /= 2;
                    continue;
                }
                result => result?,
            };
            total_bytes += body.len();
            if total_bytes > MAX_GRANT_LIST_BYTES {
                return Err(RequestError::Oversized {
                    limit: MAX_GRANT_LIST_BYTES,
                    label: "grant list".into(),
                }
                .into());
            }
            let page: Vec<GrantInfo> = decode_json_body(&body, "grant list page")?;
            if let Some(next) = &next {
                let last = page
                    .last()
                    .map(|g| &g.grant_id)
                    .filter(|id| {
                        id.as_str().as_bytes() == next.as_bytes()
                            && cursor
                                .as_ref()
                                .is_none_or(|previous| previous.as_str() < id.as_str())
                    })
                    .ok_or_else(|| RequestError::DecodeJson {
                        message: "invalid grant list continuation cursor".into(),
                    })?;
                cursor = Some(last.clone());
                if body.len() <= MAX_GRANT_LIST_PAGE_BYTES / 2 {
                    limit = (limit * 2).min(MAX_GRANT_LIST_PAGE_SIZE);
                }
            }
            grants.extend(page);
            if next.is_none() {
                break;
            }
        }
        if cursor.is_some() {
            // A parent may have expired or been revoked between pages.
            let parents: HashSet<_> = grants
                .iter()
                .filter(|grant| grant.kind == GrantKind::Parent)
                .map(|grant| grant.grant_id.clone())
                .collect();
            grants.retain(|grant| {
                grant
                    .parent_id
                    .as_ref()
                    .is_none_or(|id| parents.contains(id))
            });
        }
        Ok(grants)
    }

    /// Revoke a specific grant by id, killing all of its sessions.
    ///
    /// Revoking a parent grant also revokes its children. Revoking a child
    /// also blocks that app under its parent until the parent app reconnects it.
    ///
    /// An ID the homeserver hasn't seen yet, such as a parent that has never
    /// signed in an app, is recorded as revoked and refused on first use. Only
    /// that ID is affected: an unseen child's app isn't blocked. A mistyped ID
    /// also succeeds.
    ///
    /// Calls `DELETE /auth/grant/session/{gid}`. Requires a root-capability
    /// session.
    ///
    /// # Errors
    /// - Propagates HTTP errors from the homeserver (`401`/`403` for invalid
    ///   auth or missing root capability).
    pub async fn revoke(&self, grant_id: &GrantId) -> Result<()> {
        let path = format!("/auth/grant/session/{}", grant_id.as_str());
        self.session
            .send_account_request(Method::DELETE, &path)
            .await?;
        Ok(())
    }
}
