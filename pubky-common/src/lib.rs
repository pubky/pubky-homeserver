#![doc = include_str!("../README.md")]
//!

#![warn(unused_crate_dependencies)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg_attr(any(), deny(clippy::unwrap_used))]

pub mod account;
pub mod auth;
pub mod capabilities;
pub mod constants;
pub mod crypto;
pub mod encryption_keys;
pub mod events;
pub mod homeserver;
pub mod inbox;
mod keys;
pub mod namespaces;
pub mod recovery_file;
pub mod session;

pub mod timestamp {
    //! Timestamp used across Pubky crates.
    pub use pubky_timestamp::*;
}

pub mod storage_path;
pub use storage_path::{url_encode_path, StoragePath, StoragePathError};
