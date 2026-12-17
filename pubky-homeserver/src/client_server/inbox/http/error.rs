//! The inbox API's JSON error envelope, and which error each failure of a
//! use case becomes.
//!
//! The inbox keeps its own envelope, `{"error": {"code", "message"}}`, instead
//! of the homeserver's plain-text errors: clients branch on the codes, for
//! example to tell a full inbox from a rate limit.

use std::time::Duration;

use axum::{
    http::{header::RETRY_AFTER, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use pubky_common::inbox::{ErrorDetail, ErrorResponse};

use crate::client_server::inbox::{
    capacity::CapacityExceeded,
    error::{AcknowledgeError, FetchError, InvalidPing, SendError},
    limits::{
        CAPACITY_RETRY_AFTER_SECONDS, PATH_MAX_BYTES, PAYLOAD_MAX_BYTES, SEND_QUEUE_RETRY_AFTER,
        STORAGE_RETRY_AFTER_SECONDS,
    },
    ping_proof::PingProofError,
    query_slots::NoQuerySlot,
    send_queue::NoSendTurn,
    types::InvalidPingPayload,
};

// The messages below spell these limits out.
const _: () = assert!(PATH_MAX_BYTES == 255 && PAYLOAD_MAX_BYTES == 512);

/// An error response: an HTTP status, a stable machine-readable `code`, and a
/// human-readable `message`.
///
/// Messages are fixed strings. They never echo request data, so they can't
/// leak credentials or reveal which authentication check failed.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    /// Sent as `Retry-After` on errors that a later retry can overcome.
    retry_after_seconds: Option<u32>,
}

impl ApiError {
    const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    /// An error caused by full capacity, which a later retry can overcome. It
    /// carries `Retry-After`.
    const fn retryable_after_capacity_frees(
        status: StatusCode,
        code: &'static str,
        message: &'static str,
    ) -> Self {
        Self {
            retry_after_seconds: Some(CAPACITY_RETRY_AFTER_SECONDS),
            ..Self::new(status, code, message)
        }
    }

    pub(super) const fn invalid_request() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request is malformed.",
        )
    }

    const fn invalid_recipient() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_recipient",
            "The recipient is not a valid Pubky public key.",
        )
    }

    pub(super) const fn invalid_path() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_path",
            "The path must be the path of a .inbox file under /pub/ or /priv/, at most 255 bytes.",
        )
    }

    pub(super) const fn method_not_allowed() -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "This route doesn't support this method.",
        )
    }

    const fn path_not_permitted() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "path_not_permitted",
            "The grant's capabilities don't allow this for this path.",
        )
    }

    const fn invalid_payload() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_payload",
            "The payload, if present, must be a non-empty string without NUL characters.",
        )
    }

    const fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "The payload exceeds 512 UTF-8 bytes.",
        )
    }

    const fn invalid_ttl() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_ttl",
            "The TTL must be at least one second.",
        )
    }

    const fn inbox_not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "inbox_not_found",
            "This homeserver has no inbox at this path for the recipient.",
        )
    }

    pub(super) const fn unauthenticated() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "A valid grant session is required.",
        )
    }

    const fn invalid_authentication() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_authentication",
            "The authentication credentials were rejected.",
        )
    }

    pub(super) const fn request_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "The request body is too large.",
        )
    }

    const fn credential_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "credential_too_large",
            "An authentication credential is too large.",
        )
    }

    pub(super) const fn unsupported_media_type() -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "The request body must be application/json.",
        )
    }

    const fn sender_limit() -> Self {
        Self::retryable_after_capacity_frees(
            StatusCode::TOO_MANY_REQUESTS,
            "sender_limit",
            "You have the maximum number of pending pings.",
        )
    }

    const fn ip_limit() -> Self {
        Self::retryable_after_capacity_frees(
            StatusCode::TOO_MANY_REQUESTS,
            "ip_limit",
            "The network this request comes from has the maximum number of pending pings, \
             in total or in this inbox.",
        )
    }

    const fn inbox_full() -> Self {
        Self::retryable_after_capacity_frees(
            StatusCode::TOO_MANY_REQUESTS,
            "inbox_full",
            "The recipient inbox has reached its capacity.",
        )
    }

    /// Too many requests from one client. `Retry-After` says when the next
    /// one is allowed, rounded up to whole seconds.
    pub(super) fn rate_limited(retry_after: Duration) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Retry after the delay in Retry-After.",
        )
        .with_retry_after(retry_after)
    }

    /// Too many sends from the network the request comes from.
    /// `Retry-After` says when the next one is allowed, rounded up to whole
    /// seconds.
    pub(super) fn ip_rate_limited(retry_after: Duration) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "ip_rate_limited",
            "The network this request comes from sends too often.",
        )
        .with_retry_after(retry_after)
    }

    fn with_retry_after(self, retry_after: Duration) -> Self {
        let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
        Self {
            retry_after_seconds: Some(u32::try_from(seconds.max(1)).unwrap_or(u32::MAX)),
            ..self
        }
    }

    /// A request waited too long for the database, or the database failed.
    /// It carries `Retry-After`, so that clients don't retry at once and
    /// keep a busy database busy.
    pub(super) const fn storage_unavailable() -> Self {
        Self {
            retry_after_seconds: Some(STORAGE_RETRY_AFTER_SECONDS),
            ..Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_unavailable",
                "The service is temporarily unavailable. Retry after the delay in Retry-After.",
            )
        }
    }

    const fn service_capacity_exceeded() -> Self {
        Self::retryable_after_capacity_frees(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_capacity_exceeded",
            "The service has reached its capacity.",
        )
    }
}

impl From<SendError> for ApiError {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Proof(PingProofError::CredentialTooLarge) => Self::credential_too_large(),
            SendError::Proof(PingProofError::Invalid) => Self::invalid_authentication(),
            SendError::Proof(PingProofError::InvalidHostClock) => {
                tracing::error!("host clock is before the Unix epoch");
                Self::storage_unavailable()
            }
            SendError::InvalidPing(invalid) => match invalid {
                InvalidPing::Malformed => Self::invalid_request(),
                InvalidPing::Path => Self::invalid_path(),
                InvalidPing::Recipient => Self::invalid_recipient(),
                InvalidPing::Payload(
                    InvalidPingPayload::Empty | InvalidPingPayload::ContainsNul,
                ) => Self::invalid_payload(),
                InvalidPing::Payload(InvalidPingPayload::TooLarge) => Self::payload_too_large(),
                InvalidPing::Ttl => Self::invalid_ttl(),
            },
            SendError::SenderRateLimited(limited) => Self::rate_limited(limited.retry_after),
            SendError::InboxNotPermitted => Self::path_not_permitted(),
            SendError::NoInbox => Self::inbox_not_found(),
            SendError::CapacityExceeded(limit) => match limit {
                CapacityExceeded::Sender => Self::sender_limit(),
                // Clients react to all three the same way: by switching
                // networks.
                CapacityExceeded::OriginNetwork
                | CapacityExceeded::OriginSite
                | CapacityExceeded::OriginInInbox => Self::ip_limit(),
                // A sender can't tell one full inbox from all of the
                // recipient's inboxes together, and needn't: both clear as
                // the recipient acknowledges pings.
                CapacityExceeded::Recipient | CapacityExceeded::Inbox => Self::inbox_full(),
                CapacityExceeded::Service => Self::service_capacity_exceeded(),
            },
            SendError::NoTurn(NoSendTurn::QueueFull) => Self::rate_limited(SEND_QUEUE_RETRY_AFTER),
            SendError::NoTurn(NoSendTurn::TimedOut) => {
                tracing::warn!(
                    "an inbox send didn't get its turn in time; the database may be overloaded"
                );
                Self::storage_unavailable()
            }
            SendError::Storage(error) => Self::from(error),
        }
    }
}

impl From<FetchError> for ApiError {
    fn from(error: FetchError) -> Self {
        match error {
            FetchError::InvalidQuery => Self::invalid_request(),
            FetchError::InboxNotPermitted => Self::path_not_permitted(),
            FetchError::TooManyLongPolls(rejected) => Self::rate_limited(rejected.retry_after),
            FetchError::NoQuerySlot(no_slot) => Self::from(no_slot),
            FetchError::Storage(error) => Self::from(error),
        }
    }
}

impl From<AcknowledgeError> for ApiError {
    fn from(error: AcknowledgeError) -> Self {
        match error {
            AcknowledgeError::InvalidBatch => Self::invalid_request(),
            AcknowledgeError::NoQuerySlot(no_slot) => Self::from(no_slot),
            AcknowledgeError::Storage(error) => Self::from(error),
        }
    }
}

impl From<NoQuerySlot> for ApiError {
    fn from(_: NoQuerySlot) -> Self {
        tracing::warn!(
            "an inbox fetch or acknowledgment got no query slot in time; the database may be \
             overloaded"
        );
        Self::storage_unavailable()
    }
}

/// Converts a database failure into `503 storage_unavailable`. The response
/// hides the cause, so this logs it.
impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "inbox database operation failed");
        Self::storage_unavailable()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorResponse {
            error: ErrorDetail {
                code: self.code.to_owned(),
                message: self.message.to_owned(),
            },
        };
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after_seconds {
            response.headers_mut().insert(RETRY_AFTER, seconds.into());
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_overload_and_storage_failure_tells_the_client_when_to_retry() {
        let errors = [
            ApiError::from(FetchError::NoQuerySlot(NoQuerySlot)),
            ApiError::from(AcknowledgeError::NoQuerySlot(NoQuerySlot)),
            ApiError::from(SendError::NoTurn(NoSendTurn::TimedOut)),
            ApiError::from(SendError::Storage(sqlx::Error::PoolTimedOut)),
            ApiError::from(FetchError::Storage(sqlx::Error::PoolTimedOut)),
            ApiError::from(AcknowledgeError::Storage(sqlx::Error::PoolTimedOut)),
        ];

        for error in errors {
            assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error.code, "storage_unavailable");
            assert_eq!(error.retry_after_seconds, Some(STORAGE_RETRY_AFTER_SECONDS));
        }
    }
}
