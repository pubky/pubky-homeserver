//! Server data directory and configuration.
//!
//! Manages the on-disk data directory (default `~/.pubky/`) which contains the
//! server keypair, `config.toml`, and file storage. [`ConfigToml`] is loaded by
//! merging embedded defaults with user overrides and controls all server behavior
//! (listen addresses, signup mode, storage backend, rate limits, logging, etc.).

mod config_toml;
mod inbox_toml;
mod persistent_data_dir;
/// Opendal config for the TomlConfig.
pub mod storage_config;

mod log_level;
pub(crate) use config_toml::PkdnsToml;
pub use config_toml::{
    AdminToml, ClientIdentityToml, ConfigReadError, ConfigToml, LoggingToml, MetricsToml,
};
pub use inbox_toml::{InboxToml, InvalidInboxToml};
pub use persistent_data_dir::PersistentDataDir;
