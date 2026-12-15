//! Reading many small files in one call.

use std::collections::HashMap;

use bytes::Bytes;
use futures_util::{future::BoxFuture, stream, FutureExt, StreamExt};
use pubky_common::crypto::{hash, Hash};

use crate::{
    persistence::sql::entry::{EntryEntity, EntryRepository},
    shared::webdav::EntryPath,
};

use super::{file_io_error::FileIoError, file_service::FileService};

/// How many blobs one batch reads from the backend at a time.
const CONCURRENT_BLOB_READS: usize = 16;

/// What a batch read found at one path.
#[derive(Debug)]
pub enum BatchReadOutcome {
    Found {
        /// The hash of `content`, not the one the entry records: the two
        /// differ when the entry has fallen behind the blob, see the
        /// [`files`](crate::persistence::files) module docs.
        content_hash: Hash,
        content_type: String,
        content: Bytes,
    },
    NotFound,
    /// The file is over `max_item_bytes`. The hash and length are the ones
    /// the entry records.
    TooLarge {
        content_hash: Hash,
        content_length: u64,
    },
    /// The blob could not be read.
    Failed,
}

impl FileService {
    /// Read the files at `paths`, with one outcome per path, in the same
    /// order. One file's failure does not fail the batch; only a failure to
    /// look the entries up does.
    ///
    /// The entries are looked up together and settle every path that needs no
    /// blob. The remaining blobs are read a few at a time.
    pub async fn read_batch(
        &self,
        paths: &[EntryPath],
        max_item_bytes: u64,
    ) -> Result<Vec<BatchReadOutcome>, FileIoError> {
        let entries = EntryRepository::get_many_by_paths(paths, &mut self.db.pool().into()).await?;
        let entries: HashMap<&EntryPath, &EntryEntity> =
            entries.iter().map(|entry| (&entry.path, entry)).collect();

        // The reads are boxed: a closure over the borrowed entries, passed to
        // `buffered`, is not general enough for a `Send` handler.
        let mut reads: Vec<BoxFuture<BatchReadOutcome>> = Vec::with_capacity(paths.len());
        for path in paths {
            let entry = entries.get(path).copied();
            reads.push(self.read_item(entry, max_item_bytes).boxed());
        }

        let outcomes = stream::iter(reads)
            .buffered(CONCURRENT_BLOB_READS)
            .collect()
            .await;
        Ok(outcomes)
    }

    async fn read_item(
        &self,
        entry: Option<&EntryEntity>,
        max_item_bytes: u64,
    ) -> BatchReadOutcome {
        let Some(entry) = entry else {
            return BatchReadOutcome::NotFound;
        };
        if entry.content_length > max_item_bytes {
            return too_large(entry);
        }
        match self.read_blob(entry, max_item_bytes).await {
            Ok(Some(content)) => BatchReadOutcome::Found {
                content_hash: hash(&content),
                content_type: entry.content_type.clone(),
                content,
            },
            // The blob has outgrown its entry.
            Ok(None) => too_large(entry),
            // Deleted since the entries were read.
            Err(FileIoError::NotFound) => BatchReadOutcome::NotFound,
            Err(error) => {
                tracing::warn!(path = %entry.path, %error, "Batch read failed to read a file");
                BatchReadOutcome::Failed
            }
        }
    }

    /// The blob of `entry`, or `None` when it is longer than `max_item_bytes`.
    ///
    /// A read of exactly the length the entry records is the cheapest one a
    /// backend serves, and its hash tells whether the entry still describes
    /// the blob. When it does not, or that read fails, the blob is read
    /// without relying on the entry.
    async fn read_blob(
        &self,
        entry: &EntryEntity,
        max_item_bytes: u64,
    ) -> Result<Option<Bytes>, FileIoError> {
        // A read of no bytes would not notice a blob that is missing or has
        // grown.
        if entry.content_length > 0 {
            let recorded = self
                .opendal
                .read_prefix(&entry.path, entry.content_length)
                .await;
            if let Ok(content) = recorded {
                if hash(&content) == entry.content_hash {
                    return Ok(Some(content));
                }
            }
        }
        self.opendal.read_up_to(&entry.path, max_item_bytes).await
    }
}

fn too_large(entry: &EntryEntity) -> BatchReadOutcome {
    BatchReadOutcome::TooLarge {
        content_hash: entry.content_hash,
        content_length: entry.content_length,
    }
}
