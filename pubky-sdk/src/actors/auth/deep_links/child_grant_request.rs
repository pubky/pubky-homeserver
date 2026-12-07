use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pubky_common::{
    auth::{grant::parse_exact_callback, jws::ClientId},
    capabilities::Capabilities,
    crypto::PublicKey,
};
use url::{Url, form_urlencoded};

use super::{
    DeepLinkParseError,
    query_params::{
        invalid_query_input, parse_capabilities, parse_client_id, parse_client_pk,
        parse_optional_channel_key, reject_repeated_query, required_query,
    },
};
use crate::errors::RedirectDenial;

const MAX_STATE_LENGTH: usize = 128;

/// An app's redirect request for a child grant, as received by the parent holder.
///
/// Use [`Self::parse`] with the ID and callback from the holder's app
/// catalog, then check [`Self::capabilities`] before issuing a child grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildGrantRequest {
    capabilities: Capabilities,
    client_id: ClientId,
    callback: Url,
    client_pk: PublicKey,
    ephemeral_public_key: [u8; 32],
    state: String,
}

impl ChildGrantRequest {
    pub(crate) const QUERY_PARAMETERS: [&str; 6] =
        ["cid", "redirect_uri", "caps", "cpk", "epk", "state"];

    pub(crate) const fn new(
        capabilities: Capabilities,
        client_id: ClientId,
        callback: Url,
        client_pk: PublicKey,
        ephemeral_public_key: [u8; 32],
        state: String,
    ) -> Self {
        Self {
            capabilities,
            client_id,
            callback,
            client_pk,
            ephemeral_public_key,
            state,
        }
    }

    /// Parse a request for a catalog entry selected by its `cid`.
    ///
    /// # Errors
    /// Rejects malformed requests and any ID or callback that differs from the
    /// registered values. On error, show an error on the holder's own page.
    pub fn parse(url: &Url, client_id: &str, callback: &str) -> Result<Self, DeepLinkParseError> {
        let request = Self::from_url(url)?;
        if request.client_id.as_str() != client_id {
            return Err(invalid_query_input(
                "cid",
                "client ID does not match the registered app",
            ));
        }
        if request.callback.as_str() != callback {
            return Err(invalid_query_input(
                "redirect_uri",
                "callback does not match the registered app",
            ));
        }
        Ok(request)
    }

    pub(crate) fn from_url(url: &Url) -> Result<Self, DeepLinkParseError> {
        reject_repeated_query(url, &Self::QUERY_PARAMETERS)?;
        let client_id = parse_client_id(url)?;
        let callback =
            parse_exact_callback(&required_query(url, "redirect_uri")?).ok_or_else(|| {
                invalid_query_input(
                    "redirect_uri",
                    "child grants require an exact HTTPS callback URL",
                )
            })?;
        let state = required_query(url, "state")?;
        if state.is_empty() || state.len() > MAX_STATE_LENGTH {
            return Err(invalid_query_input(
                "state",
                "state must be 1 to 128 bytes long",
            ));
        }
        Ok(Self::new(
            parse_capabilities(url)?,
            client_id,
            callback,
            parse_client_pk(url)?,
            parse_optional_channel_key(url, "epk")?
                .ok_or(DeepLinkParseError::MissingQueryParameter("epk"))?,
            state,
        ))
    }

    pub(crate) fn authorization_url(&self, parent_app_url: &Url) -> Url {
        let mut url = parent_app_url.clone();
        url.query_pairs_mut()
            .append_pair("cid", self.client_id().as_str())
            .append_pair("redirect_uri", self.callback().as_str())
            .append_pair("caps", &self.capabilities().to_string())
            .append_pair("cpk", &self.client_pk().z32())
            .append_pair("epk", &URL_SAFE_NO_PAD.encode(self.ephemeral_public_key()))
            .append_pair("state", self.state());
        url
    }

    /// Capabilities requested by the app.
    pub const fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// The app identifier that the parent signs into the child grant.
    #[must_use]
    pub const fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// The app's exact HTTPS return URL.
    #[must_use]
    pub const fn callback(&self) -> &Url {
        &self.callback
    }

    /// The app's public key, bound by the child's `cnf` claim.
    #[must_use]
    pub const fn client_pk(&self) -> &PublicKey {
        &self.client_pk
    }

    /// Temporary HPKE public key the approval is encrypted to.
    #[must_use]
    pub const fn ephemeral_public_key(&self) -> &[u8; 32] {
        &self.ephemeral_public_key
    }

    /// Single-use value that binds the response to this request.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Build the callback URL that returns an encrypted approval to the app.
    ///
    /// The fragment isn't sent to servers, but it is visible to the app's page.
    pub(crate) fn approved_url(&self, sealed_approval: &[u8]) -> Url {
        self.callback_url("approval", &URL_SAFE_NO_PAD.encode(sealed_approval))
    }

    /// Build the callback URL that tells the app no child grant was issued.
    ///
    /// Use [`Self::parse`] to verify the destination against the catalog
    /// before sending a denial or cancellation.
    #[must_use]
    pub fn declined_url(&self, reason: RedirectDenial) -> Url {
        self.callback_url("error", reason.as_str())
    }

    fn callback_url(&self, key: &str, value: &str) -> Url {
        let mut url = self.callback.clone();
        let fragment = form_urlencoded::Serializer::new(String::new())
            .append_pair(key, value)
            .append_pair("state", &self.state)
            .finish();
        url.set_fragment(Some(&fragment));
        url
    }
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::Keypair;

    use super::*;

    const CALLBACK: &str = "https://chat.example/auth/callback";

    fn request() -> ChildGrantRequest {
        ChildGrantRequest::new(
            "/pub/chat/:rwe".parse().unwrap(),
            ClientId::new("chat").unwrap(),
            Url::parse(CALLBACK).unwrap(),
            Keypair::random().public_key(),
            [7; 32],
            "state-1".into(),
        )
    }

    fn request_url(request: &ChildGrantRequest) -> Url {
        request.authorization_url(&Url::parse("https://parent.example/authorize").unwrap())
    }

    #[test]
    fn accepts_only_the_registered_app_and_callback() {
        let request = request();
        let url = request_url(&request);
        assert_eq!(
            ChildGrantRequest::parse(&url, "chat", CALLBACK).unwrap(),
            request
        );
        ChildGrantRequest::parse(&url, "shop", CALLBACK).unwrap_err();
        ChildGrantRequest::parse(&url, "chat", "https://chat.example/other").unwrap_err();
    }

    #[test]
    fn rejects_malformed_or_ambiguous_requests() {
        let url = request_url(&request());
        for (from, to) in [
            ("https%3A", "http%3A"),
            ("chat.example", "CHAT.example"),
            ("chat.example", "user%40chat.example"),
            ("callback&", "callback%23section&"),
            ("redirect_uri=", "missing="),
            ("redirect_uri=", "redirect_uri=extra&redirect_uri="),
            ("cid=chat", "cid=chat&cid=shop"),
            ("state=state-1", "state="),
            ("state=state-1", &format!("state={}", "s".repeat(129))),
        ] {
            let invalid = Url::parse(&url.as_str().replace(from, to)).unwrap();
            ChildGrantRequest::from_url(&invalid).unwrap_err();
        }
    }

    #[test]
    fn responses_only_use_the_fragment_of_the_exact_callback() {
        let request = request();
        for url in [
            request.approved_url(b"sealed"),
            request.declined_url(RedirectDenial::AccessDenied),
        ] {
            assert_eq!(
                url.as_str().split('#').next(),
                Some(CALLBACK),
                "response data must stay out of the path and query"
            );
            assert!(url.fragment().unwrap().contains("state=state-1"));
        }
    }
}
