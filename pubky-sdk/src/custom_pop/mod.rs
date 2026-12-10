//! Custom proofs signed by a grant's client key, with offline verification.
//!
//! Applications define the JSON data and validate its meaning, including any
//! audience, challenge, freshness, replay protection, and authorization rules.
//! Create a proof with
//! [`GrantSessionView::create_custom_pop`](crate::GrantSessionView::create_custom_pop).

pub use crate::actors::CustomPopError;
pub(crate) use pubky_common::auth::custom_pop::CustomPopClaims;
pub use pubky_common::auth::custom_pop::{
    CUSTOM_POP_JWS_TYP, CustomPop, CustomPopVerificationError, DEFAULT_CUSTOM_POP_CLOCK_SKEW,
    VerifiedCustomPop, verify_custom_grant_pop,
};
