//! File storage and associated middleware.
//!
//! Blob I/O is handled by [`opendal`] (supporting filesystem, in-memory, and GCS
//! backends). Operations pass through a layered middleware stack (outermost first):
//!
//! 1. **[`write_path_layer`]** — enforces per-user allowed write paths (outermost, runs first).
//! 2. **[`write_finalization_layer`]** — atomically finalizes collision checks,
//!    entry metadata, events, and quota accounting around backend writes,
//!    deletes, copies and renames.
//! 3. **[`staged_publish_layer`]** (object store backends only) — stages the
//!    upload and publishes it by a copy conditional on the object's
//!    generation, so a stale publish, copy or delete is refused by the
//!    backend.
//! 4. **OpenDAL base** — physical storage I/O.
//!
//! # Write lifecycle
//!
//! A write never touches the existing blob before it is finalized: every
//! backend publishes on close, and the filesystem backend does so by staging
//! the upload in `data/files-tmp` and renaming it into place. An upload that is
//! rejected by quota or a collision, breaks mid-stream, or loses its client is
//! aborted instead, leaving the existing blob untouched. On Google Cloud
//! Storage the upload is staged under `.staging/` in the bucket and published
//! by a copy; lifecycle rules deleting that prefix, and aborting incomplete
//! multipart uploads, after a day sweep what a crash leaves there.
//!
//! Finalizing a write publishes the blob and then commits the entry row;
//! finalizing a delete commits the row removal and then removes the blob,
//! unless a write has put the file back in between. Blob
//! storage cannot join the database transaction, so the two can diverge if the
//! database update fails after publication or the process dies between the
//! steps: the blob then holds new content while the entry describes the old,
//! or no entry exists, or an unreferenced blob remains after a delete. The
//! same first divergence follows a publish the object store executes late,
//! after its finalization was reported failed and rolled back, on a path
//! nothing has written to since: the blob holds the failed write's bytes
//! under the old entry, with no event. The next write on the path heals it.
//! A client disconnect cannot cause any of this: the finalization layer runs
//! every finalization on its own task, so dropping the request, or any other
//! user of the operator, cannot stop it halfway. A writer dropped before it
//! closes, as a disconnect mid-upload does, discards its staged bytes the
//! same way.
//!
//! A disconnect also drops the request's lock keep-alive, so a lock can expire
//! before its write is finalized. The finalization then refuses the write,
//! see [`write_finalization_layer::write_lock`]. A publish the backend
//! executes late, after the lock has moved on, is refused by the backend's
//! own condition unless nothing has been written since, see
//! [`staged_publish_layer`]: a locked write is never replaced by one that
//! was prepared against an older file.
//!
//! One limit of that task: a runtime shutdown that cancels it leaves the
//! staged upload neither published nor aborted.
//!
//! # Copy and rename
//!
//! Only WebDAV copies and renames, through the admin share. Both take one
//! file: a folder is copied or moved a file at a time by its caller. They
//! follow the write's ordering, on a task of their own like it: lock the
//! users, check the paths and the quota, change the blob store, then commit
//! the entries, events and usage of both paths in one transaction. A copy is
//! a `PUT` in the event feed, and a rename a `PUT` of the new path followed by
//! a `DEL` of the old. A rename within a drive changes no usage, so a user
//! over their quota can still rename. Like every change made through the
//! admin share, they run under no lock and are not refused by one.
//!
//! The entry is what is transferred, with its hash and content type, so a
//! file the database does not know is refused rather than copied into a
//! second untracked file. The destination must have no file: WebDAV's
//! `Overwrite` deletes one first, as a delete of its own. That delete stands
//! when the transfer is then refused, for an untracked source or the quota:
//! the destination is gone and the source has not moved.
//!
//! How the blob gets there depends on the backend. The filesystem renames,
//! which is atomic. An object store has no rename, and copies on its side:
//! under the generation of the destination, as a write is published, with
//! the old blob of a rename removed once the entries are committed, as a
//! delete removes one. Elsewhere, and for a copy on the filesystem, whose
//! own copy writes straight onto its destination, the blob is read into a
//! staged upload and published whole, as a write is. That copy runs with
//! the user row held, so the user's other writes wait for it.
//!
//! They can diverge from the database as a write can: a commit that fails
//! after the blob store was changed leaves a blob without an entry at the
//! destination, and after a filesystem rename also the old entry without its
//! blob. One more is their own: an old blob the object store would not
//! remove stays, unreferenced, until the next write or delete on its path.
//!
//! [`file`] provides the high-level [`FileService`](file::file_service::FileService)
//! used by route handlers.

mod file;
mod layer_domain_error;
mod opendal;
mod write_check;

pub(crate) mod staged_publish_layer;
mod storage_repair;
pub(crate) mod tenant_scope_layer;
pub(crate) mod write_finalization_layer;
pub(crate) mod write_path_layer;

pub use file::batch_read::BatchReadOutcome;
pub use file::file_io_error::{FileIoError, WriteStreamError};
pub(crate) use file::file_metadata::{FileMetadata, FileMetadataBuilder};
pub use file::file_service::{FileService, RecordedAs};
pub use file::file_stream_type::FileStream;
pub use opendal::opendal_service::OpendalService;
#[cfg(test)]
pub(crate) use opendal::test_support;
pub(crate) use storage_repair::StorageRepair;
