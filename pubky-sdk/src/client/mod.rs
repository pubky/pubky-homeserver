pub mod core;
mod http_targets;

pub(crate) use http_targets::{homeserver_url, user_endpoint_url};

pub use http_targets::FeatureSupport;
