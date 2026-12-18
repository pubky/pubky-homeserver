//! Custom proofs signed by a grant's client key, with offline verification.
//!
//! A grant session signs application-defined JSON with its client key. The
//! resulting [`CustomPop`] carries the root-signed grant too, so any service
//! can check the identity chain without contacting the homeserver.
//!
//! Applications define the JSON data and validate its meaning, including any
//! audience, challenge, freshness, replay protection, and authorization rules.

mod proof;
mod verifier;

pub use proof::{CustomPop, CustomPopClaims, CUSTOM_POP_JWS_TYP};
pub use verifier::{
    verify_custom_grant_pop, CustomPopVerificationError, VerifiedCustomPop,
    DEFAULT_CUSTOM_POP_CLOCK_SKEW,
};
