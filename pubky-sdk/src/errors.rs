//! Unified error types for the `pubky` crate.
//!
//! This module centralizes all failures that can occur while using the SDK and
//! provides a single top-level [`enum@Error`] enum plus the convenient [`Result`] alias.
//! Errors from lower layers (`reqwest`, `pkarr`, `pubky_common`, URL parsing) are
//! mapped into structured variants so callers can handle them precisely.

use std::time::Duration;

use pubky_common::{homeserver::InvalidHomeserverTarget, inbox::ErrorResponse};
use thiserror::Error;

// --- Client Configuration and Build Errors ---

/// Errors that can occur while configuring or building a [`crate::PubkyHttpClient`].
#[derive(Debug, Error)]
pub enum BuildError {
    /// A supplied root certificate bundle contained no certificates.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("Root certificate bundle contained no certificates")]
    EmptyRootCertificates,

    /// A supplied root certificate bundle contains invalid PEM.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("Failed to parse root certificate PEM: {0}")]
    RootCertificatePem(#[from] rustls::pki_types::pem::Error),

    /// A supplied root certificate cannot be used as a trust anchor.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("Invalid root certificate: {0}")]
    RootCertificate(#[from] rustls::Error),

    /// Failed to construct the underlying pkarr client (DHT/relay configuration).
    #[error("Failed to build the Pkarr client: {0}")]
    Pkarr(#[from] pkarr::errors::BuildError),

    /// Failed to build the HTTP client (reqwest configuration).
    #[error("Failed to build the HTTP client: {0}")]
    Http(#[from] reqwest::Error),

    /// The configured request timeout is longer than browser timers accept; see
    /// [`PubkyHttpClientBuilder::MAX_REQUEST_TIMEOUT`](crate::PubkyHttpClientBuilder::MAX_REQUEST_TIMEOUT).
    #[error("request_timeout {0:?} exceeds the maximum of {max:?}", max = crate::PubkyHttpClientBuilder::MAX_REQUEST_TIMEOUT)]
    RequestTimeoutTooLong(Duration),
}

// --- The Main Operational Error Enum ---

/// The crate’s top-level error type.
///
/// It groups failures into high-level categories:
/// - [`Error::Request`] — HTTP transport/server/validation issues
/// - [`Error::CredentialRefresh`] — automatic grant credential refresh failed
/// - [`Error::Pkarr`] — PKARR/DHT resolution and publishing issues
/// - [`Error::Parse`] — URL parsing failures
/// - [`Error::Authentication`] — auth/session/token/crypto issues
/// - [`Error::Build`] — construction of the client failed
///
/// Most lower-level errors automatically convert into this enum via `From`.
#[derive(Debug, Error)]
pub enum Error {
    /// HTTP request/response failed (transport, server, validation, JSON).
    #[error("Request failed: {0}")]
    Request(#[from] RequestError),

    /// Automatic grant credential refresh failed while preparing or retrying a request.
    #[error("Credential refresh failed: {0}")]
    CredentialRefresh(#[from] CredentialRefreshError),

    /// PKARR/DHT operation failed.
    #[error("Pkarr operation failed: {0}")]
    Pkarr(#[from] PkarrError),

    /// URL parsing failed while preparing a request or path.
    #[error("Failed to parse URL: {0}")]
    Parse(#[from] url::ParseError),

    /// Authentication flow failed (token, session, crypto, or validation).
    #[error("Authentication error: {0}")]
    Authentication(#[from] AuthError),

    /// Building the client failed (reqwest or pkarr configuration).
    #[error("Client build failed: {0}")]
    Build(#[from] BuildError),
}

/// Secret-safe provenance for a failed grant credential refresh request.
///
/// This deliberately omits request URLs, response bodies, grants, proofs, and
/// bearer values from both [`std::fmt::Display`] and [`std::fmt::Debug`]. A
/// request status, and the wait a `Retry-After` header asked for, are retained
/// when the refresh server returned them, except for [`Self::Oversized`],
/// which reports the exceeded limit instead.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CredentialRefreshError {
    /// The refresh HTTP request failed. `status` is `None` for transport failures.
    #[error("Grant credential refresh request failed")]
    Request {
        /// HTTP status returned by the refresh endpoint, when available.
        status: Option<reqwest::StatusCode>,
        /// How long the refresh endpoint asked the client to wait before
        /// retrying, as in [`RequestError::Server`].
        retry_after: Option<Duration>,
    },

    /// The refresh response body exceeded the client's limit.
    #[error("Grant credential refresh response exceeds the {limit}-byte limit")]
    Oversized {
        /// The byte limit, inclusive, that the response exceeded.
        limit: usize,
    },
}

impl CredentialRefreshError {
    /// The wait before retrying that a [`Self::Request`] error carries. The SDK
    /// never retries on its own; the caller decides whether to wait.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Request { retry_after, .. } => *retry_after,
            Self::Oversized { .. } => None,
        }
    }
}

// --- Pkarr Operational Errors ---

/// Runtime errors produced while resolving or publishing PKARR records.
#[derive(Debug, Error)]
pub enum PkarrError {
    /// Low-level DNS encoding/decoding failure.
    #[error("DNS operation failed: {0}")]
    Dns(#[from] pkarr::dns::SimpleDnsError),

    /// Failed to construct or sign a PKARR DNS packet locally.
    #[error("Failed to build or sign DNS packet: {0}")]
    SignPacket(#[from] pkarr::errors::SignedPacketBuildError),

    /// DHT publish operation failed (often transient).
    #[error("Failed to publish record to the DHT: {0}")]
    Publish(#[from] pkarr::errors::PublishError),

    /// DHT resolution failed (often transient).
    #[error("Failed to resolve the DHT record: {0}")]
    Resolve(#[from] pkarr::errors::ResolveError),

    /// Record was present but malformed or missing required fields.
    #[error("Pkarr record is malformed or missing required data: {0}")]
    InvalidRecord(String),
}

impl PkarrError {
    /// Returns true if the error is from a DHT operation that might succeed by simply retrying.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Publish(_) | Self::Resolve(_))
    }
}

// --- Consolidated Authentication Error ---

/// Errors originating from authentication flows (sessions, tokens, crypto).
#[derive(Debug, Error)]
pub enum AuthError {
    /// Cookie session record (de)serialization or validation failed.
    #[error("Cookie session record handling failed: {0}")]
    CookieSessionRecord(#[from] pubky_common::session::Error),

    /// Auth token failed signature verification or was otherwise invalid.
    #[error("Token verification failed: {0}")]
    VerificationFailed(#[from] pubky_common::auth::Error),

    /// Failure to decrypt/verify an encrypted auth payload.
    #[error("Cryptography error: {0}")]
    DecryptError(#[from] pubky_common::crypto::DecryptError),

    /// Caller or input validation error (e.g., missing parameter, bad URL).
    #[error("General authentication error: {0}")]
    Validation(String),

    /// The auth/relay request expired or was canceled before completion.
    #[error("The provided auth request has expired or was cancelled.")]
    RequestExpired,

    /// A parent grant holder declined a redirect sign-in, so no grant was issued.
    #[error("Redirect sign-in was declined: {}", .0.as_str())]
    RedirectDeclined(RedirectDenial),
}

/// Why a parent grant holder declined a redirect sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectDenial {
    /// The user or the holder refused the request.
    AccessDenied,
    /// The user abandoned the request.
    Cancelled,
    /// The request exceeds the parent grant, such as keys the user declined to share.
    InsufficientPermissions,
}

impl RedirectDenial {
    /// The code carried in the callback URL.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::Cancelled => "cancelled",
            Self::InsufficientPermissions => "insufficient_permissions",
        }
    }
}

impl std::str::FromStr for RedirectDenial {
    type Err = ();

    fn from_str(code: &str) -> std::result::Result<Self, ()> {
        match code {
            "access_denied" => Ok(Self::AccessDenied),
            "cancelled" => Ok(Self::Cancelled),
            "insufficient_permissions" => Ok(Self::InsufficientPermissions),
            _ => Err(()),
        }
    }
}

// --- Consolidated Request Error ---

/// A request failure category without URLs, response bodies or credentials.
///
/// Categories describe the observed failure, not whether retrying is safe. A
/// timeout or connection failure does not prove that a write was not committed.
/// Browser transports may expose less detail and return [`Self::Other`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum RequestErrorKind {
    /// The server answered with a status outside the 2xx range.
    Http {
        /// The received HTTP response status code, always within `100..=999`
        /// (the range the HTTP status parser accepts; codes above 599 are
        /// non-standard but possible).
        status: u16,
    },
    /// A transport deadline expired, including during response-body consumption.
    Timeout,
    /// The native transport identified a connection failure, including a TLS
    /// handshake that failed for a reason other than [`Self::TlsVerification`].
    Connection,
    /// The server certificate was rejected during the TLS handshake: by the
    /// `PubkyTLS` verifier for pkarr hosts, or by the X.509 verifier for ICANN hosts.
    ///
    /// For a pkarr host, the presented key is not in the HTTPS or SVCB records
    /// the client holds for that host. A stale cache after a legitimate key
    /// rotation looks the same as interception, so this alone does not prove
    /// tampering. Retrying without re-resolving the record is unlikely to help.
    TlsVerification,
    /// Sending or receiving an HTTP body failed; the transport does not say why.
    /// Response reads report their failures as [`Self::Decode`], so in practice
    /// this covers request-body (upload) failures.
    Body,
    /// Response decoding failed, including incomplete HTTP framing. This does
    /// not establish that the stored application payload is corrupt.
    Decode,
    /// The request could not be constructed or its arguments were invalid.
    InvalidRequest,
    /// A response body or event exceeded a client-side byte limit. The server
    /// answered, so this says nothing about the session or the stored data.
    Oversized,
    /// No more specific category is available from the transport.
    Other,
}

impl RequestErrorKind {
    /// Classifies a transport error without retaining its potentially sensitive context.
    ///
    /// Timeout takes precedence when the transport also identifies a connection
    /// or body failure. reqwest's kind records where the failure was noticed,
    /// while the timeout is the underlying cause in the error's source chain; a
    /// response body that stalls past the deadline would otherwise be reported
    /// as [`Self::Decode`]. A rejected server certificate is reported as
    /// [`Self::TlsVerification`] even though reqwest files it as a connection
    /// failure. Browser errors are not parsed to guess native causes, with one
    /// exception: a browser response body cut short by the request deadline is
    /// recognised by reqwest's own abort reason and reported as [`Self::Timeout`].
    pub fn from_transport(error: &reqwest::Error) -> Self {
        if error.is_timeout() {
            return Self::Timeout;
        }
        #[cfg(target_arch = "wasm32")]
        if is_browser_body_timeout(error) {
            return Self::Timeout;
        }
        if let Some(status) = error.status() {
            return Self::Http {
                status: status.as_u16(),
            };
        }
        #[cfg(not(target_arch = "wasm32"))]
        if is_certificate_rejection(error) {
            return Self::TlsVerification;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if error.is_connect() {
            return Self::Connection;
        }
        if error.is_body() {
            Self::Body
        } else if error.is_decode() {
            Self::Decode
        } else if error.is_builder() {
            Self::InvalidRequest
        } else {
            Self::Other
        }
    }
}

/// Whether a browser response body read failed because the request deadline expired.
///
/// reqwest enforces the deadline by aborting the fetch with a fixed reason. It
/// turns that reason into a typed timeout only while awaiting the response
/// headers; a body read that is aborted later surfaces as a decode error whose
/// source is the formatted reason, so `is_timeout` misses it.
#[cfg(target_arch = "wasm32")]
fn is_browser_body_timeout(error: &reqwest::Error) -> bool {
    /// Debug form of the abort reason in reqwest's `wasm::AbortGuard::timeout`.
    const TIMEOUT_ABORT_REASON: &str = "JsValue(\"reqwest::errors::TimedOut\")";

    error.is_decode()
        && std::error::Error::source(error)
            .is_some_and(|source| source.to_string() == TIMEOUT_ABORT_REASON)
}

/// Whether the transport error was caused by the server certificate being rejected.
///
/// tokio-rustls and hyper-rustls each wrap the handshake error in an `io::Error`,
/// and `io::Error::source` skips its own payload, so the walk descends through
/// `io::Error::get_ref` as well as `source` to reach the rustls error.
#[cfg(not(target_arch = "wasm32"))]
fn is_certificate_rejection(error: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = cause {
        if matches!(
            current.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_))
        ) {
            return true;
        }
        cause = match current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(payload) => Some(payload),
            None => current.source(),
        };
    }
    false
}

/// Transport and server-side HTTP errors.
#[derive(Debug, Error)]
pub enum RequestError {
    /// Network/protocol failure from reqwest (timeouts, TLS, I/O, etc.).
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// The server returned a non-success status. Includes status and bounded diagnostics.
    #[error("Server responded with an error: {status} - {message}")]
    Server {
        /// The HTTP status code returned by the server.
        status: reqwest::StatusCode,
        /// Status reason or text decoded from the captured response bytes.
        /// The client's error-body limit caps raw bytes; decoded text can be up to
        /// three times larger, plus a truncation marker when the body exceeds the limit.
        message: String,
        /// How long the server asked the client to wait before retrying, from a
        /// `Retry-After` header, usually on a 429 or 503. `None` when the header
        /// is missing, uses the HTTP-date form, or isn't a whole number of seconds.
        retry_after: Option<Duration>,
    },

    /// Caller supplied an invalid URL/path/argument for this API.
    #[error("Invalid request/URI: {message}")]
    Validation {
        /// Human-readable explanation of what was invalid.
        message: String,
    },

    /// JSON decoding failed when parsing a server response.
    #[error("JSON decode error: {message}")]
    DecodeJson {
        /// Error message from the JSON deserializer (with context if available).
        message: String,
    },

    /// A response body or event exceeded a client-side byte limit.
    #[error("{label} exceeds the {limit}-byte limit")]
    Oversized {
        /// The byte limit, inclusive, that was exceeded.
        limit: usize,
        /// What was being read, for example `Session response`.
        label: String,
    },
}

impl RequestError {
    /// Returns bounded failure metadata without inferring retry safety.
    pub fn kind(&self) -> RequestErrorKind {
        match self {
            Self::Transport(error) => RequestErrorKind::from_transport(error),
            Self::Server { status, .. } => RequestErrorKind::Http {
                status: status.as_u16(),
            },
            Self::Validation { .. } => RequestErrorKind::InvalidRequest,
            Self::DecodeJson { .. } => RequestErrorKind::Decode,
            Self::Oversized { .. } => RequestErrorKind::Oversized,
        }
    }

    /// The wait before retrying that a [`Self::Server`] error carries. The SDK
    /// never retries on its own; the caller decides whether to wait.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Server { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// The stable code a [`Self::Server`] error carries in a JSON body of the
    /// form `{"error": {"code": …}}`, such as `inbox_full`. The inbox routes
    /// answer in this form; branch on the code instead of the message.
    ///
    /// `None` for a body in another form, and for a client that captures no
    /// error bodies because its
    /// [`max_error_body_bytes`](crate::PubkyHttpClientBuilder::max_error_body_bytes)
    /// is 0.
    pub fn error_code(&self) -> Option<String> {
        let Self::Server { message, .. } = self else {
            return None;
        };
        let body: ErrorResponse = serde_json::from_str(message).ok()?;
        Some(body.error.code)
    }
}

/// A specialized `Result` type for `pubky` operations.
pub type Result<T> = std::result::Result<T, Error>;

// Ergonomic "Staircase" From Implementations ---
// A macro to reduce boilerplate for converting base errors into the top-level Error.
macro_rules! impl_from_for_error {
    ($from_type:ty, $to_variant:path) => {
        impl From<$from_type> for Error {
            fn from(err: $from_type) -> Self {
                $to_variant(err.into())
            }
        }
    };
}

// Pkarr Errors
impl_from_for_error!(pkarr::errors::SignedPacketBuildError, Error::Pkarr);
impl_from_for_error!(pkarr::errors::PublishError, Error::Pkarr);
impl_from_for_error!(pkarr::errors::ResolveError, Error::Pkarr);
impl_from_for_error!(pkarr::dns::SimpleDnsError, Error::Pkarr);

impl From<InvalidHomeserverTarget> for Error {
    fn from(error: InvalidHomeserverTarget) -> Self {
        Self::Pkarr(PkarrError::InvalidRecord(error.to_string()))
    }
}

// Auth Errors
impl_from_for_error!(pubky_common::session::Error, Error::Authentication);
impl_from_for_error!(pubky_common::auth::Error, Error::Authentication);
impl_from_for_error!(pubky_common::crypto::DecryptError, Error::Authentication);

// Request Errors
impl_from_for_error!(reqwest::Error, Error::Request);

#[cfg(test)]
mod tests {
    use super::{RequestError, RequestErrorKind};

    fn server_error(message: &str) -> RequestError {
        RequestError::Server {
            status: reqwest::StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
            retry_after: None,
        }
    }

    #[test]
    fn a_server_error_with_a_json_error_body_has_its_code() {
        let error = server_error(
            r#"{"error":{"code":"inbox_full","message":"The recipient inbox has reached its capacity."}}"#,
        );

        assert_eq!(error.error_code().as_deref(), Some("inbox_full"));
    }

    #[test]
    fn an_error_without_a_json_error_body_has_no_code() {
        // A plain-text body, and what a client that captures no bodies reports.
        for message in ["Too many requests", "Too Many Requests", ""] {
            assert_eq!(server_error(message).error_code(), None, "{message:?}");
        }
        let not_from_the_server = RequestError::Validation {
            message: r#"{"error":{"code":"inbox_full","message":"m"}}"#.into(),
        };
        assert_eq!(not_from_the_server.error_code(), None);
    }

    #[test]
    fn request_categories_do_not_contain_diagnostics() {
        for (error, expected) in [
            (
                RequestError::Server {
                    status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    message: "private response".into(),
                    retry_after: None,
                },
                RequestErrorKind::Http { status: 503 },
            ),
            (
                RequestError::Validation {
                    message: "private path".into(),
                },
                RequestErrorKind::InvalidRequest,
            ),
            (
                RequestError::DecodeJson {
                    message: "private payload".into(),
                },
                RequestErrorKind::Decode,
            ),
            (
                RequestError::Oversized {
                    limit: 16,
                    label: "private label".into(),
                },
                RequestErrorKind::Oversized,
            ),
        ] {
            assert_eq!(error.kind(), expected);
            assert!(!format!("{:?}", error.kind()).contains("private"));
        }
    }
}
