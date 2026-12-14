use zeroize::Zeroizing;

use pubky_common::{
    auth::{
        AuthToken,
        grant::{GrantClaims, caps_within, check_delegated_caps},
        jws::{ClientId, GRANT_JWS_TYP, GrantId},
    },
    crypto::{PublicKey, encrypt},
};

use crate::{
    Capabilities, HttpRelayInboxChannel,
    actors::auth::{
        deep_links::{
            DeepLink, DeepLinkParseError, GrantApprovalFormat, GrantRelayChannel, ParentGrantParams,
        },
        grant::approval_encryption,
        grant::{
            approval_envelope::{GrantApprovalEnvelope, ParentApprovalEnvelope},
            constants::DEFAULT_GRANT_LIFETIME_SECS,
        },
    },
    cross_log,
    errors::{AuthError, Result},
};

use super::PubkySigner;

/// Details of an auth approval accepted by the relay.
///
/// The requesting app exchanges a direct grant separately. A signer with a root
/// session can confirm that exchange by finding `grant_id` in [`crate::GrantManager::list`].
/// A parent grant appears there after a child exchange or reconnect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthApproval {
    /// ID of the signed grant, or `None` for legacy cookie signin and signup.
    pub grant_id: Option<GrantId>,
    /// Client ID from the signed grant, or `None` for legacy cookie approvals.
    pub client_id: Option<ClientId>,
    /// Capabilities the signer approved, including an explicitly empty selection.
    pub capabilities: Capabilities,
}

impl AuthApproval {
    fn from_grant(claims: GrantClaims) -> Self {
        Self {
            grant_id: Some(claims.jti),
            client_id: Some(claims.client_id),
            capabilities: claims.caps.into(),
        }
    }
}

impl PubkySigner {
    /// Approve all requested capabilities from another app (wallet / signer side).
    ///
    /// Returns the [`AuthApproval`] once the relay accepts the payload.
    /// Use [`Self::approve_auth_with_capabilities`] to approve fewer capabilities.
    ///
    /// Parent grant links receive a signed approval with the parent grant and
    /// keys for the approved `e` scopes. Parent grants require at least one
    /// capability and allow up to 4,096 bytes of comma-separated capabilities.
    ///
    /// Signed approval links use a domain-separated hash of `epk` as the relay
    /// channel ID and encrypt the approval directly with HPKE. Legacy links
    /// keep shared-secret relay encryption.
    /// Grant requests with `af=v1` receive a signed envelope with the grant
    /// and keys only for approved `e` scopes. Requests without that opt-in
    /// retain the bare grant format. Only legacy links contain a relay secret.
    ///
    /// # Typical usage
    ///
    /// 1. The **requesting app** constructs a [`PubkyGrantAuthFlow`](crate::PubkyGrantAuthFlow)
    ///    and displays `authorization_url()` as a QR code or deep link.
    /// 2. The **signer app** (e.g. Pubky Ring) scans the QR and calls `approve_auth`
    ///    with the scanned URL.
    /// 3. The requesting app receives the approval and obtains a session.
    ///
    /// Use [`Self::handle_deeplink`] instead if the URL might be a `direct_signup` link.
    ///
    /// # Errors
    /// - Returns [`crate::errors::Error::Authentication`] if the `pubkyauth://`
    ///   URL is malformed or addresses an intent that `approve_auth` does not
    ///   handle (e.g. `secret_export`).
    /// - Propagates transport failures when posting to the relay or if the
    ///   relay responds with a non-success status.
    pub async fn approve_auth(&self, pubkyauth_url: impl AsRef<str>) -> Result<AuthApproval> {
        self.approve_auth_deeplink(self.parse_deeplink(pubkyauth_url)?, None)
            .await
    }

    /// Approve an auth request with capabilities selected by the user.
    ///
    /// Approved scopes and actions must be covered by the request. Scopes can
    /// be narrowed and actions removed. Separate requested capabilities can
    /// cover different actions of one approval. Direct grants and legacy
    /// signin/signup requests allow an empty set.
    /// Signed V1 approvals include keys only for approved `e` scopes.
    /// The request URL and its client identity, relay, and format are preserved.
    /// Returns the [`AuthApproval`] with the selected capabilities after relay delivery.
    ///
    /// # Errors
    /// Returns [`crate::errors::Error::Authentication`] for malformed or
    /// unsupported links, or capabilities exceeding the request, before
    /// posting an approval. Propagates approval construction and relay errors.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn approve(signer: &pubky::PubkySigner, url: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// // The app requested `/pub/example.app/:rwe`; approve only read access.
    /// let approved = pubky::Capabilities::builder()
    ///     .read("/pub/example.app/")?
    ///     .finish();
    /// let approval = signer.approve_auth_with_capabilities(url, &approved).await?;
    /// assert_eq!(approval.capabilities, approved);
    /// # Ok(()) }
    /// ```
    pub async fn approve_auth_with_capabilities(
        &self,
        pubkyauth_url: impl AsRef<str>,
        approved_capabilities: &Capabilities,
    ) -> Result<AuthApproval> {
        self.approve_auth_deeplink(
            self.parse_deeplink(pubkyauth_url)?,
            Some(approved_capabilities),
        )
        .await
    }

    /// Executes the action represented by a `pubkyauth://` deep link.
    ///
    /// Authentication links are approved through the relay, while a
    /// [`DeepLink::DirectSignup`] creates the signer's account directly on the
    /// target homeserver.
    /// Auth links return `Some(approval)` and direct signup returns `None`.
    ///
    /// # Errors
    /// - Returns [`crate::errors::Error::Authentication`] if the URL is malformed
    ///   or the signer does not handle its intent.
    /// - Propagates signup or authentication-delivery failures for the handled intent.
    pub async fn handle_deeplink(
        &self,
        pubkyauth_url: impl AsRef<str>,
    ) -> Result<Option<AuthApproval>> {
        match self.parse_deeplink(pubkyauth_url)? {
            DeepLink::DirectSignup(d) => {
                let params = d.params();
                self.signup(&params.homeserver, params.signup_token.as_deref())
                    .await?;
                Ok(None)
            }
            DeepLink::SeedExport(_) => Err(AuthError::Validation(
                "handle_deeplink does not handle seed_export deep links".into(),
            )
            .into()),
            deep_link => self.approve_auth_deeplink(deep_link, None).await.map(Some),
        }
    }

    /// Parse a link for this signer, refusing a grant sign-in that names
    /// another key (`spk`) before anything is signed.
    fn parse_deeplink(&self, pubkyauth_url: impl AsRef<str>) -> Result<DeepLink> {
        let deep_link = pubkyauth_url
            .as_ref()
            .parse()
            .map_err(|e: DeepLinkParseError| {
                AuthError::Validation(format!("invalid pubkyauth URL: {e}"))
            })?;
        if let DeepLink::SigninGrant(link) = &deep_link
            && link
                .params()
                .expected_signer
                .as_ref()
                .is_some_and(|expected| expected != &self.keypair.public_key())
        {
            return Err(AuthError::Validation(
                "this sign-in request is for a different key".into(),
            )
            .into());
        }
        Ok(deep_link)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "A flat match with one arm per link type"
    )]
    async fn approve_auth_deeplink(
        &self,
        deep_link: DeepLink,
        approved: Option<&Capabilities>,
    ) -> Result<AuthApproval> {
        // Keep one match arm per link type.
        let (relay, relay_channel, payload) =
            match &deep_link {
                DeepLink::Signin(d) => {
                    let params = d.params();
                    let caps = select_capabilities(&params.capabilities, approved)?;
                    cross_log!(
                        info,
                        "Approving legacy signin via relay {} (caps={:?})",
                        params.relay,
                        caps
                    );
                    (
                        &params.relay,
                        GrantRelayChannel::SharedSecret(params.secret),
                        self.build_encrypted_token(caps.clone(), &params.secret),
                    )
                }
                DeepLink::Signup(d) => {
                    let params = d.params();
                    let caps = select_capabilities(&params.capabilities, approved)?;
                    cross_log!(
                        info,
                        "Approving legacy signup via relay {} (caps={:?})",
                        params.relay,
                        caps
                    );
                    (
                        &params.relay,
                        GrantRelayChannel::SharedSecret(params.secret),
                        self.build_encrypted_token(caps.clone(), &params.secret),
                    )
                }
                DeepLink::DirectSignup(_) => return Err(AuthError::Validation(
                    "direct_signup links create an account; use handle_deeplink or signup instead"
                        .into(),
                )
                .into()),
                DeepLink::SigninGrant(d) => {
                    let params = d.params();
                    let caps = select_capabilities(&params.capabilities, approved)?;
                    cross_log!(
                        info,
                        "Approving grant signin via relay {} (client_id={}, caps={:?})",
                        params.relay,
                        params.client_id,
                        caps
                    );
                    let payload = self.build_encrypted_grant(
                        caps,
                        params.client_id.clone(),
                        params.client_pk.clone(),
                        params.approval_format,
                        params.relay_channel,
                    )?;
                    (&params.relay, params.relay_channel, payload)
                }
                DeepLink::SignupGrant(d) => {
                    let params = d.params();
                    let caps = select_capabilities(&params.capabilities, approved)?;
                    cross_log!(
                        info,
                        "Approving grant signup via relay {} (client_id={}, caps={:?})",
                        params.relay,
                        params.client_id,
                        caps
                    );
                    let payload = self.build_encrypted_grant(
                        caps,
                        params.client_id.clone(),
                        params.client_pk.clone(),
                        params.approval_format,
                        params.relay_channel,
                    )?;
                    (&params.relay, params.relay_channel, payload)
                }
                DeepLink::ParentGrant(d) => {
                    let params = d.params();
                    let caps = select_capabilities(&params.capabilities, approved)?;
                    cross_log!(
                        info,
                        "Approving parent grant via relay {} (client_id={}, caps={:?})",
                        params.relay,
                        params.client_id,
                        caps
                    );
                    let payload = self.build_encrypted_parent_approval(caps, params)?;
                    (&params.relay, params.relay_channel(), payload)
                }
                DeepLink::SeedExport(_) => {
                    return Err(AuthError::Validation(
                        "approve_auth does not handle seed_export deep links".into(),
                    )
                    .into());
                }
            };

        let (encrypted_payload, approval) = payload;
        let channel = HttpRelayInboxChannel::new(relay.clone(), relay_channel.http_channel_id())?;
        cross_log!(
            info,
            "Posting encrypted auth payload to relay channel {}",
            channel
        );
        channel.produce(&self.client, &encrypted_payload).await?;
        cross_log!(info, "Auth payload delivered successfully");
        Ok(approval)
    }

    fn build_encrypted_grant(
        &self,
        capabilities: &Capabilities,
        client_id: ClientId,
        client_pk: PublicKey,
        format: GrantApprovalFormat,
        relay_channel: GrantRelayChannel,
    ) -> Result<(Vec<u8>, AuthApproval)> {
        format.validate_capabilities(capabilities)?;
        let claims = self.approved_claims(capabilities, client_id, client_pk);
        let payload = match format {
            GrantApprovalFormat::BareGrant => {
                Zeroizing::new(claims.sign(&self.keypair, GRANT_JWS_TYP))
            }
            GrantApprovalFormat::SignedApprovalV1 => {
                GrantApprovalEnvelope::sign(&self.keypair, &claims)
            }
        };
        let encrypted = match relay_channel {
            GrantRelayChannel::SharedSecret(secret) => encrypt(payload.as_bytes(), &secret),
            GrantRelayChannel::Hpke {
                ephemeral_public_key,
            } => approval_encryption::seal(&ephemeral_public_key, payload.as_bytes())?,
        };
        Ok((encrypted, AuthApproval::from_grant(claims)))
    }

    /// The holder can decrypt existing and future data under the approved `e`
    /// scopes and share narrower keys, so ask the user to consent to `e` separately.
    fn build_encrypted_parent_approval(
        &self,
        capabilities: &Capabilities,
        params: &ParentGrantParams,
    ) -> Result<(Vec<u8>, AuthApproval)> {
        check_delegated_caps(capabilities.as_slice())
            .map_err(|error| AuthError::Validation(error.to_string()))?;
        let claims = self.approved_claims(
            capabilities,
            params.client_id.clone(),
            params.client_pk.clone(),
        );
        let payload =
            ParentApprovalEnvelope::sign(&self.keypair, &claims, &params.ephemeral_public_key);
        let encrypted =
            approval_encryption::seal(&params.ephemeral_public_key, payload.as_bytes())?;
        Ok((encrypted, AuthApproval::from_grant(claims)))
    }

    /// Claims for a new grant of the approved capabilities and default lifetime.
    fn approved_claims(
        &self,
        capabilities: &Capabilities,
        client_id: ClientId,
        client_pk: PublicKey,
    ) -> GrantClaims {
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        GrantClaims {
            iss: self.keypair.public_key(),
            client_id,
            caps: capabilities.to_vec(),
            cnf: client_pk,
            jti: GrantId::generate(),
            iat: now,
            exp: now + DEFAULT_GRANT_LIFETIME_SECS,
        }
    }

    fn build_encrypted_token(
        &self,
        capabilities: Capabilities,
        client_secret: &[u8; 32],
    ) -> (Vec<u8>, AuthApproval) {
        let token = AuthToken::sign(&self.keypair, capabilities);
        let approval = AuthApproval {
            grant_id: None,
            client_id: None,
            capabilities: token.capabilities().clone(),
        };
        (encrypt(&token.serialize(), client_secret), approval)
    }
}

fn select_capabilities<'a>(
    requested: &'a Capabilities,
    approved: Option<&'a Capabilities>,
) -> Result<&'a Capabilities> {
    let Some(approved) = approved else {
        return Ok(requested);
    };
    // Checked per action, so split read/write requests can cover one approval.
    if !caps_within(requested, approved.as_slice()) {
        return Err(AuthError::Validation(
            "approved capabilities exceed the pending request".into(),
        )
        .into());
    }
    Ok(approved)
}

#[cfg(test)]
mod tests {
    use crate::actors::auth::deep_links::{
        DeepLinkScheme, SigninGrantDeepLink, SigninGrantParams, SignupGrantDeepLink,
        SignupGrantParams,
    };
    use crate::actors::auth::grant::approval::GrantApproval;
    use crate::actors::auth::grant::approval_encryption::ApprovalRecipientSecret;
    use crate::{Error, Keypair};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use httpmock::{HttpMockResponse, Method::POST, MockServer};
    use pubky_common::crypto::decrypt;
    use std::sync::mpsc;
    use url::Url;

    use super::*;

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "The test covers both formats, relay paths, and signup modes."
    )]
    async fn grant_approvals_deliver_selected_capabilities_and_keys_in_the_negotiated_format() {
        let signer = PubkySigner::new(Keypair::random()).unwrap();
        let client_pk = Keypair::random().public_key();
        let secret = [42; 32];
        for approval_format in [
            GrantApprovalFormat::BareGrant,
            GrantApprovalFormat::SignedApprovalV1,
        ] {
            let (approval_recipient, relay_channel) =
                if approval_format == GrantApprovalFormat::SignedApprovalV1 {
                    let (secret, public_key) = ApprovalRecipientSecret::generate();
                    (
                        Some(secret),
                        GrantRelayChannel::Hpke {
                            ephemeral_public_key: public_key,
                        },
                    )
                } else {
                    (None, GrantRelayChannel::SharedSecret(secret))
                };
            let requested = match approval_format {
                GrantApprovalFormat::BareGrant => "/priv/chat/:rw",
                GrantApprovalFormat::SignedApprovalV1 => {
                    "/priv/chat/:rw,/priv/chat/:e,/priv/backup/:r"
                }
            };
            let caps: Capabilities = requested.parse().unwrap();
            let approvals: &[Option<&str>] = match approval_format {
                GrantApprovalFormat::BareGrant => &[None, Some("/priv/chat/file:r"), Some("")],
                GrantApprovalFormat::SignedApprovalV1 => &[
                    None,
                    Some("/priv/chat/file:r"),
                    Some(""),
                    Some("/priv/chat/selected/:e"),
                ],
            };
            for relay_path in ["inbox", "link"] {
                for signup in [false, true] {
                    for &approved in approvals {
                        let approved = approved.map(|caps| caps.parse::<Capabilities>().unwrap());
                        let server = MockServer::start_async().await;
                        let relay = Url::parse(&server.url(format!("/{relay_path}/"))).unwrap();
                        let channel_id = relay_channel.http_channel_id();
                        let link = if signup {
                            SignupGrantDeepLink::new(
                                DeepLinkScheme::PubkyAuth,
                                SignupGrantParams {
                                    capabilities: caps.clone(),
                                    relay,
                                    relay_channel,
                                    homeserver: Keypair::random().public_key(),
                                    signup_token: None,
                                    client_id: ClientId::new("test.app").unwrap(),
                                    client_pk: client_pk.clone(),
                                    approval_format,
                                },
                            )
                            .to_string()
                        } else {
                            SigninGrantDeepLink::new(
                                DeepLinkScheme::PubkyAuth,
                                SigninGrantParams {
                                    capabilities: caps.clone(),
                                    relay,
                                    relay_channel,
                                    client_id: ClientId::new("test.app").unwrap(),
                                    client_pk: client_pk.clone(),
                                    approval_format,
                                    expected_signer: Some(signer.public_key()),
                                },
                            )
                            .to_string()
                        };
                        let (posted, received) = mpsc::channel();
                        let delivery = server
                            .mock_async(move |when, then| {
                                when.method(POST)
                                    .path(format!("/{relay_path}/{channel_id}"));
                                then.respond_with(move |request| {
                                    posted.send(request.body_ref().to_vec()).unwrap();
                                    HttpMockResponse::builder().status(200).build()
                                });
                            })
                            .await;
                        let approval = if let Some(approved) = &approved {
                            signer.approve_auth_with_capabilities(link, approved).await
                        } else {
                            signer.approve_auth(link).await
                        }
                        .unwrap();
                        delivery.assert_async().await;
                        let body = received.try_recv().unwrap();
                        let plaintext = match &approval_recipient {
                            Some(recipient) => recipient.open(&body).unwrap(),
                            None => Zeroizing::new(decrypt(&body, &secret).unwrap()),
                        };
                        let claims = GrantApproval::decode_text(
                            std::str::from_utf8(&plaintext).unwrap(),
                            approval_format,
                        )
                        .unwrap()
                        .claims;
                        assert_eq!(claims.iss, signer.public_key());
                        assert_eq!(claims.cnf, client_pk);
                        assert_eq!(claims.client_id.as_str(), "test.app");
                        assert_eq!(approval.grant_id, Some(claims.jti));
                        assert_eq!(approval.client_id, Some(claims.client_id));
                        assert_eq!(approval.capabilities.as_slice(), claims.caps);
                        assert_eq!(&approval.capabilities, approved.as_ref().unwrap_or(&caps));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn selective_approval_validates_all_auth_intents_before_delivery() {
        let server = MockServer::start_async().await;
        let secret = [42; 32];
        let signer = PubkySigner::new(Keypair::random()).unwrap();
        for intent in ["signin", "signup", "signin_grant", "signup_grant"] {
            let mut url = Url::parse(&format!("pubkyauth://{intent}")).unwrap();
            url.query_pairs_mut()
                .append_pair("caps", "/pub/app/:r,/pub/app/:w")
                .append_pair("relay", &server.url("/inbox"))
                .append_pair("secret", &URL_SAFE_NO_PAD.encode(secret))
                .append_pair("cid", "test.app")
                .append_pair("cpk", &Keypair::random().public_key().to_z32())
                .append_pair("hs", &Keypair::random().public_key().to_z32());
            let issuer = signer.public_key();
            let selected: Capabilities = "/pub/app/file:rw".parse().unwrap();
            let expected = selected.clone();
            let delivery = server
                .mock_async(move |when, then| {
                    when.method(POST).is_true(move |request| {
                        let Ok(plaintext) = decrypt(request.body_ref(), &secret) else {
                            return false;
                        };
                        if intent.ends_with("_grant") {
                            let Ok(text) = std::str::from_utf8(&plaintext) else {
                                return false;
                            };
                            GrantClaims::decode(text).is_ok_and(|claims| {
                                claims.iss == issuer && claims.caps == expected.to_vec()
                            })
                        } else {
                            AuthToken::verify(&plaintext).is_ok_and(|token| {
                                token.public_key() == &issuer && token.capabilities() == &expected
                            })
                        }
                    });
                    then.status(200);
                })
                .await;
            for caps in ["/:r", "/pub/other/:r", "/pub/application/:r", "/pub/app/:e"] {
                let error = signer
                    .approve_auth_with_capabilities(url.as_str(), &caps.parse().unwrap())
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, Error::Authentication(AuthError::Validation(message))
                    if message == "approved capabilities exceed the pending request")
                );
            }
            delivery.assert_calls_async(0).await;
            // Separate requested read and write actions can cover one approval.
            let approval = signer
                .approve_auth_with_capabilities(url.as_str(), &selected)
                .await
                .unwrap();
            assert_eq!(approval.capabilities, selected);
            if !intent.ends_with("_grant") {
                assert_eq!(approval.grant_id, None);
                assert_eq!(approval.client_id, None);
            }
            delivery.assert_calls_async(1).await;
            delivery.delete_async().await;
        }
    }

    #[tokio::test]
    async fn grant_signin_for_another_key_is_refused_before_delivery() {
        let server = MockServer::start_async().await;
        let signer = PubkySigner::new(Keypair::random()).unwrap();
        let delivery = server
            .mock_async(|when, then| {
                when.method(POST);
                then.status(200);
            })
            .await;
        let mut params = SigninGrantParams::new(
            "/pub/app/:rw".parse().unwrap(),
            Url::parse(&server.url("/inbox/")).unwrap(),
            [42; 32],
            ClientId::new("test.app").unwrap(),
            Keypair::random().public_key(),
        );
        params.expected_signer = Some(Keypair::random().public_key());
        let link = SigninGrantDeepLink::new(DeepLinkScheme::PubkyAuth, params).to_string();

        for error in [
            signer.approve_auth(&link).await.unwrap_err(),
            signer
                .approve_auth_with_capabilities(&link, &"/pub/app/:r".parse().unwrap())
                .await
                .unwrap_err(),
            signer.handle_deeplink(&link).await.unwrap_err(),
        ] {
            assert!(matches!(
                error,
                Error::Authentication(AuthError::Validation(message))
                    if message == "this sign-in request is for a different key"
            ));
        }
        delivery.assert_calls_async(0).await;
    }

    #[tokio::test]
    async fn selective_approval_rejects_malformed_and_non_auth_links() {
        let signer = PubkySigner::new(Keypair::random()).unwrap();
        for url in [
            "not a URL",
            "pubkyauth://direct_signup?hs=5jsjx1o6fzu6aeeo697r3i5rx15zq41kikcye8wtwdqm4nb4tryo",
            "pubkyauth://secret_export?secret=kqnceEMgrNQM_xi06oQXjA3cJHX_RQmw1BY6JE1bse8",
        ] {
            let error = signer
                .approve_auth_with_capabilities(url, &Capabilities::default())
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                Error::Authentication(AuthError::Validation(_))
            ));
        }
    }

    #[test]
    fn unversioned_grant_clients_keep_the_bare_jws_payload() {
        let signer = PubkySigner::new(Keypair::random()).unwrap();
        let (payload, _) = signer
            .build_encrypted_grant(
                &Capabilities::default(),
                ClientId::new("test.app").unwrap(),
                Keypair::random().public_key(),
                GrantApprovalFormat::BareGrant,
                GrantRelayChannel::SharedSecret([42; 32]),
            )
            .unwrap();
        let plaintext = decrypt(&payload, &[42; 32]).unwrap();
        let claims = GrantClaims::decode(std::str::from_utf8(&plaintext).unwrap()).unwrap();
        assert_eq!(claims.iss, signer.public_key());
    }

    #[tokio::test]
    async fn approve_auth_rejects_direct_signup_links() {
        let signer = PubkySigner::new(Keypair::random()).unwrap();

        let error = signer
            .approve_auth(
                "pubkyauth://direct_signup?hs=5jsjx1o6fzu6aeeo697r3i5rx15zq41kikcye8wtwdqm4nb4tryo",
            )
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            Error::Authentication(AuthError::Validation(message)) if message.contains("handle_deeplink")
        ));
    }
}
