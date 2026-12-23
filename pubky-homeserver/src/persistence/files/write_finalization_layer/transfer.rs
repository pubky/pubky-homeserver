//! Finalizes a copy or rename of one file: the blob, and in one transaction
//! the entries, events and usage of both paths. What it promises, and where
//! it can still leave the blob store and the database apart, is in the
//! [`files`](crate::persistence::files) module docs.

use std::fmt;

use crate::persistence::sql::{
    entry::{EntryEntity, EntryRepository},
    events::EventType,
    user::UserEntity,
    UnifiedExecutor,
};
use crate::shared::webdav::EntryPath;
use futures_util::StreamExt;
use opendal::{Operator, Result, Writer};
use pubky_common::crypto::PublicKey;

use super::{
    layer::{
        check_no_path_collision, generation_under_lock, quota_exceeded_error, under_generation,
        unexpected, Finalizer,
    },
    would_exceed_quota, write_bytes_delta,
};

/// A copy or rename of one file, asked of the layer.
#[derive(Debug)]
pub(super) struct Transfer {
    pub(super) kind: TransferKind,
    pub(super) from: EntryPath,
    pub(super) to: EntryPath,
}

/// Both give a tracked blob an entry at a new path. A rename also removes
/// the entry it had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransferKind {
    Copy,
    Rename,
}

impl fmt::Display for TransferKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Copy => "copy",
            Self::Rename => "rename",
        })
    }
}

/// The users of a transfer, row-locked for its transaction.
struct LockedUsers {
    source: UserEntity,
    /// `None` when the destination is in the source user's own drive.
    destination: Option<UserEntity>,
}

/// A locked user and what the transfer does to their used bytes.
struct UserUsage {
    user: UserEntity,
    bytes_delta: i64,
}

struct PreparedTransfer {
    source_entry: EntryEntity,
    source: UserUsage,
    /// `None` when the destination is in the source user's own drive.
    destination: Option<UserUsage>,
}

impl PreparedTransfer {
    fn new(kind: TransferKind, users: LockedUsers, source_entry: EntryEntity) -> Self {
        let gained = write_bytes_delta(None, source_entry.content_length);
        let released = match kind {
            TransferKind::Copy => 0,
            TransferKind::Rename => gained,
        };
        let usage = |user, bytes_delta| UserUsage { user, bytes_delta };
        let (source, destination) = match users.destination {
            Some(user) => (usage(users.source, -released), Some(usage(user, gained))),
            None => (usage(users.source, gained - released), None),
        };

        Self {
            source_entry,
            source,
            destination,
        }
    }

    /// The usage of the user whose drive the destination is in.
    fn receiving(&self) -> &UserUsage {
        self.destination.as_ref().unwrap_or(&self.source)
    }

    /// A transfer that does not grow a user's usage is allowed even when they
    /// are over quota: a rename within a drive must stay possible.
    fn ensure_within_quota(&self, default_storage_mb: Option<u64>) -> Result<()> {
        let UserUsage { user, bytes_delta } = self.receiving();
        if *bytes_delta > 0 && would_exceed_quota(user, *bytes_delta, default_storage_mb) {
            return Err(quota_exceeded_error());
        }
        Ok(())
    }
}

/// What became of the source blob of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceBlob {
    /// Still at its path: it was copied.
    Kept,
    /// Gone: the backend renamed it.
    Moved,
}

async fn find_entry(
    path: &EntryPath,
    executor: &mut UnifiedExecutor<'_>,
) -> Result<Option<EntryEntity>> {
    match EntryRepository::get_by_path(path, executor).await {
        Ok(entry) => Ok(Some(entry)),
        Err(sqlx::Error::RowNotFound) => Ok(None),
        Err(error) => Err(unexpected(format!("Failed to load entry {path}"), error)),
    }
}

/// A transfer only lands on a path with no file: replacing one is a delete
/// first, which is the caller's to ask for, as WebDAV's `Overwrite` does.
fn destination_occupied_error(to: &EntryPath) -> opendal::Error {
    opendal::Error::new(
        opendal::ErrorKind::AlreadyExists,
        format!("{to} already has a file"),
    )
}

impl Finalizer {
    /// Copy or rename the blob and commit the entries, events and usage of
    /// both paths together. The blob is only touched once the transfer is
    /// known to be allowed, and nothing is committed if the backend fails.
    ///
    /// Returns the length of the file transferred.
    pub(super) async fn finalize_transfer(
        &self,
        backend: &Operator,
        transfer: &Transfer,
    ) -> Result<u64> {
        let Transfer { kind, from, to } = transfer;
        let mut tx = self.sql_db.pool().begin().await.map_err(|error| {
            unexpected(
                format!("Failed to begin {kind} finalization transaction"),
                error,
            )
        })?;

        let result = {
            let mut executor = UnifiedExecutor::from_tx(&mut tx);
            self.transfer_in_transaction(backend, transfer, &mut executor)
                .await
        };

        let (length, source_blob) = match result {
            Ok(transferred) => {
                tx.commit().await.map_err(|error| {
                    unexpected(format!("Failed to commit {kind} finalization"), error)
                })?;
                transferred
            }
            Err(error) => {
                // WebDAV reports a refusal as a bare status, so the reason
                // would otherwise be lost to the operator.
                tracing::warn!(%from, %to, %error, "Refused or failed to {kind}");
                if let Err(rollback_error) = tx.rollback().await {
                    tracing::error!(
                        %from,
                        %to,
                        error = %rollback_error,
                        "Failed to roll back {kind} finalization transaction"
                    );
                }
                return Err(error);
            }
        };

        self.notify_event();
        if *kind == TransferKind::Rename && source_blob == SourceBlob::Kept {
            // The rename is committed by now, so a failure here is not the
            // rename's: it leaves an unreferenced blob, which the next write
            // or delete on the path clears.
            if let Err(error) = self.remove_blob_left_at(backend, from).await {
                tracing::error!(
                    path = %from,
                    %error,
                    "Failed to remove the blob a rename left at its old path"
                );
            }
        }
        Ok(length)
    }

    async fn transfer_in_transaction(
        &self,
        backend: &Operator,
        transfer: &Transfer,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<(u64, SourceBlob)> {
        let prepared = self.prepare_transfer(transfer, executor).await?;
        let length = prepared.source_entry.content_length;
        let source_blob = transfer_blob(backend, transfer, executor).await?;
        self.apply_transfer_effects(prepared, transfer, executor)
            .await?;
        Ok((length, source_blob))
    }

    async fn prepare_transfer(
        &self,
        transfer: &Transfer,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<PreparedTransfer> {
        let Transfer { kind, from, to } = transfer;
        let users = self.lock_transfer_users(transfer, executor).await?;
        // A file the database does not know is refused, not handed to the
        // backend: transferring it would make a second untracked file.
        let Some(source_entry) = find_entry(from, executor).await? else {
            return Err(opendal::Error::new(
                opendal::ErrorKind::NotFound,
                format!("No entry for {from}, refusing to {kind} an untracked file"),
            ));
        };
        if find_entry(to, executor).await?.is_some() {
            return Err(destination_occupied_error(to));
        }
        if self.collision_policy.enforces_collisions() {
            check_no_path_collision(to, executor).await?;
        }

        let prepared = PreparedTransfer::new(*kind, users, source_entry);
        prepared.ensure_within_quota(self.default_storage_mb)?;
        Ok(prepared)
    }

    /// Row-lock the users of both paths. Two users are locked in key order,
    /// so transfers crossing between the same pair cannot deadlock.
    async fn lock_transfer_users(
        &self,
        transfer: &Transfer,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<LockedUsers> {
        let (from, to) = (transfer.from.pubkey(), transfer.to.pubkey());
        if from == to {
            let source = self.lock_user(from, executor).await?;
            return Ok(LockedUsers {
                source,
                destination: None,
            });
        }

        let (source, destination) = if from.z32() < to.z32() {
            let source = self.lock_user(from, executor).await?;
            (source, self.lock_user(to, executor).await?)
        } else {
            let destination = self.lock_user(to, executor).await?;
            (self.lock_user(from, executor).await?, destination)
        };
        Ok(LockedUsers {
            source,
            destination: Some(destination),
        })
    }

    async fn lock_user(
        &self,
        pubkey: &PublicKey,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<UserEntity> {
        match self
            .user_service
            .get_for_no_key_update(pubkey, executor)
            .await
        {
            Ok(user) => Ok(user),
            Err(sqlx::Error::RowNotFound) => Err(opendal::Error::new(
                opendal::ErrorKind::NotFound,
                format!("No user {pubkey}"),
            )),
            Err(error) => Err(unexpected(format!("Failed to lock user {pubkey}"), error)),
        }
    }

    async fn apply_transfer_effects(
        &self,
        prepared: PreparedTransfer,
        transfer: &Transfer,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let destination_user_id = prepared.receiving().user.id;
        let PreparedTransfer {
            source_entry,
            source,
            destination,
        } = prepared;

        self.record_arrival(destination_user_id, &source_entry, &transfer.to, executor)
            .await?;
        if transfer.kind == TransferKind::Rename {
            self.record_departure(&source_entry, executor).await?;
        }

        self.apply_usage(source, executor).await?;
        if let Some(destination) = destination {
            self.apply_usage(destination, executor).await?;
        }
        Ok(())
    }

    /// Give the destination its entry, a copy of the source's, and report it
    /// to the event feed as a `PUT`.
    async fn record_arrival(
        &self,
        user_id: i32,
        source_entry: &EntryEntity,
        to: &EntryPath,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        EntryRepository::create(
            user_id,
            to.path(),
            &source_entry.content_hash,
            source_entry.content_length,
            &source_entry.content_type,
            executor,
        )
        .await
        .map_err(|error| {
            unexpected(
                format!(
                    "Failed to write entry {to} after the backend operation; \
                     potential orphaned file"
                ),
                error,
            )
        })?;
        self.events_service
            .create_event(
                user_id,
                EventType::Put {
                    content_hash: source_entry.content_hash,
                },
                to,
                executor,
            )
            .await
            .map_err(|error| unexpected(format!("Failed to create event {to}"), error))?;

        Ok(())
    }

    /// Remove the entry of a renamed file and report it to the event feed as
    /// a `DEL`.
    async fn record_departure(
        &self,
        source_entry: &EntryEntity,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let from = &source_entry.path;
        EntryRepository::delete(source_entry.id, executor)
            .await
            .map_err(|error| unexpected(format!("Failed to delete entry {from}"), error))?;
        self.events_service
            .create_event(source_entry.user_id, EventType::Delete, from, executor)
            .await
            .map_err(|error| {
                unexpected(format!("Failed to create delete event for {from}"), error)
            })?;

        Ok(())
    }

    async fn apply_usage(
        &self,
        usage: UserUsage,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let UserUsage {
            mut user,
            bytes_delta,
        } = usage;
        if bytes_delta == 0 {
            return Ok(());
        }
        user.used_bytes = user.used_bytes.saturating_add_signed(bytes_delta);
        self.user_service
            .update_in_tx(&user, executor)
            .await
            .map_err(|error| {
                unexpected(
                    format!("Failed to update quota for {}", user.public_key),
                    error,
                )
            })?;
        Ok(())
    }
}

/// Put the blob at its destination, by the safest means the backend has.
async fn transfer_blob(
    backend: &Operator,
    transfer: &Transfer,
    executor: &mut UnifiedExecutor<'_>,
) -> Result<SourceBlob> {
    let Transfer { kind, from, to } = transfer;
    let capability = backend.info().capability();
    // The backend's own rename is atomic and moves no bytes.
    if *kind == TransferKind::Rename && capability.rename {
        backend.rename(from.as_str(), to.as_str()).await?;
        return Ok(SourceBlob::Moved);
    }
    // An object store copies on its side, and the copy is a publish like any
    // other: it carries the generation the destination has now, so one
    // executed late cannot replace a newer write.
    if capability.copy_with_if_version_match {
        let generation = generation_under_lock(backend, to, executor).await?;
        under_generation(generation, backend.copy(from.as_str(), to.as_str())).await?;
        return Ok(SourceBlob::Kept);
    }
    copy_through_staged_upload(backend, transfer, executor).await?;
    Ok(SourceBlob::Kept)
}

/// Copy the blob as a write would store it: into a staged upload that is
/// published whole. The filesystem backend's own copy writes straight onto
/// the destination, where one that stops partway leaves part of the file.
async fn copy_through_staged_upload(
    backend: &Operator,
    transfer: &Transfer,
    executor: &mut UnifiedExecutor<'_>,
) -> Result<()> {
    let Transfer { from, to, .. } = transfer;
    let mut upload = backend.writer(to.as_str()).await?;
    let published = async {
        stage_blob(backend, from, &mut upload).await?;
        // As for a write, the transaction is proven alive just before the
        // publish: the bytes may have taken long to copy.
        let generation = generation_under_lock(backend, to, executor).await?;
        under_generation(generation, upload.close()).await?;
        Ok(())
    }
    .await;
    if published.is_err() {
        if let Err(error) = upload.abort().await {
            tracing::warn!(path = %to, %error, "Failed to abort the staged copy");
        }
    }
    published
}

/// Read the blob at `from` into `upload`.
async fn stage_blob(backend: &Operator, from: &EntryPath, upload: &mut Writer) -> Result<()> {
    let mut chunks = backend
        .reader(from.as_str())
        .await?
        .into_bytes_stream(..)
        .await?;
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|error| unexpected(format!("Failed to read {from}"), error))?;
        upload.write(chunk).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use opendal::Operator;
    use pubky_common::crypto::Keypair;
    use tempfile::TempDir;

    use crate::persistence::files::staged_publish_layer::ExpectedGeneration;
    use crate::persistence::files::test_support::Versioned;
    use crate::persistence::files::FileIoError;
    use crate::persistence::sql::SqlDb;
    use crate::services::user_service::FILE_METADATA_SIZE;
    use crate::shared::webdav::StoragePath;

    use super::super::layer::test_support::{
        all_events, create_user, install_slow_event_insert, staged_count, staged_operator,
        test_admin_fs_operator, test_fs_operator, test_user_service, user_usage,
        wait_for_slow_event_insert, wait_until,
    };
    use super::*;

    fn entry_path(pubkey: &PublicKey, path: &str) -> EntryPath {
        EntryPath::new(pubkey.clone(), StoragePath::new(path).unwrap())
    }

    async fn entry(db: &SqlDb, path: &EntryPath) -> Option<EntryEntity> {
        find_entry(path, &mut db.pool().into()).await.unwrap()
    }

    async fn read(operator: &Operator, path: &EntryPath) -> Vec<u8> {
        operator.read(path.as_str()).await.unwrap().to_vec()
    }

    /// The type and path of every event, in feed order.
    async fn event_log(db: &SqlDb) -> Vec<(&'static str, String)> {
        all_events(db)
            .await
            .into_iter()
            .map(|event| (event.event_type.as_str(), event.path.to_string()))
            .collect()
    }

    /// Put a file in the backend behind the layer's back, as a rename or copy
    /// through the admin share did before they were finalized.
    fn write_untracked(tmp_dir: &TempDir, path: &EntryPath, content: &[u8]) {
        let file = tmp_dir.path().join("files").join(path.as_str());
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rename_moves_the_entry_and_reports_it_to_the_event_feed() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        let written = entry(&db, &old).await.unwrap();

        operator.rename(old.as_str(), new.as_str()).await.unwrap();

        assert_eq!(entry(&db, &old).await, None);
        let renamed = entry(&db, &new).await.unwrap();
        assert_eq!(renamed.content_hash, written.content_hash);
        assert_eq!(renamed.content_length, 10);
        assert_eq!(renamed.content_type, written.content_type);
        assert_eq!(read(&operator, &new).await, vec![1; 10]);
        assert!(!operator.exists(old.as_str()).await.unwrap());
        assert_eq!(user_usage(&db, &pubkey).await, 10 + FILE_METADATA_SIZE);
        assert_eq!(
            event_log(&db).await,
            vec![
                ("PUT", old.to_string()),
                ("PUT", new.to_string()),
                ("DEL", old.to_string()),
            ]
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn copy_gives_the_copy_an_entry_and_counts_it_as_usage() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let original = entry_path(&pubkey, "/pub/original.txt");
        let copy = entry_path(&pubkey, "/pub/copy.txt");
        operator
            .write(original.as_str(), vec![1; 10])
            .await
            .unwrap();

        let copied = operator
            .copy(original.as_str(), copy.as_str())
            .await
            .unwrap();

        assert_eq!(copied.content_length(), 10);
        let original_entry = entry(&db, &original).await.unwrap();
        let copy_entry = entry(&db, &copy).await.unwrap();
        assert_eq!(copy_entry.content_hash, original_entry.content_hash);
        assert_eq!(copy_entry.content_length, 10);
        assert_eq!(copy_entry.content_type, original_entry.content_type);
        assert_eq!(read(&operator, &copy).await, vec![1; 10]);
        assert_eq!(
            user_usage(&db, &pubkey).await,
            2 * (10 + FILE_METADATA_SIZE)
        );
        assert_eq!(
            event_log(&db).await,
            vec![("PUT", original.to_string()), ("PUT", copy.to_string())]
        );

        // The copy is a file like any other, so deleting it is accounted for.
        operator.delete(copy.as_str()).await.unwrap();
        assert_eq!(user_usage(&db, &pubkey).await, 10 + FILE_METADATA_SIZE);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn copy_beyond_the_quota_is_refused_before_any_bytes_are_copied() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = Keypair::random().public_key();
        test_user_service(&db)
            .create_with_quota_mb(&pubkey, 1)
            .await;
        let original = entry_path(&pubkey, "/pub/original.bin");
        let copy = entry_path(&pubkey, "/pub/copy.bin");
        operator
            .write(original.as_str(), vec![1; 600 * 1024])
            .await
            .unwrap();
        let usage_before = user_usage(&db, &pubkey).await;

        let rejection = operator
            .copy(original.as_str(), copy.as_str())
            .await
            .expect_err("the copy should exceed the quota");

        assert!(matches!(
            FileIoError::from(rejection),
            FileIoError::DiskSpaceQuotaExceeded
        ));
        assert!(!operator.exists(copy.as_str()).await.unwrap());
        assert_eq!(entry(&db, &copy).await, None);
        assert_eq!(user_usage(&db, &pubkey).await, usage_before);
        assert_eq!(event_log(&db).await.len(), 1);
    }

    /// A user over their quota can still rename: it does not grow their usage.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rename_within_a_drive_is_allowed_over_quota() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = Keypair::random().public_key();
        let user_service = test_user_service(&db);
        let mut user = user_service.create_with_quota_mb(&pubkey, 1).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        user.used_bytes = 2 * 1024 * 1024;
        user_service
            .update_in_tx(&user, &mut db.pool().into())
            .await
            .unwrap();

        operator.rename(old.as_str(), new.as_str()).await.unwrap();

        assert!(entry(&db, &new).await.is_some());
        assert_eq!(user_usage(&db, &pubkey).await, 2 * 1024 * 1024);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn untracked_files_are_neither_copied_nor_renamed() {
        let db = SqlDb::test().await;
        let (operator, tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let untracked = entry_path(&pubkey, "/pub/untracked.txt");
        let destination = entry_path(&pubkey, "/pub/destination.txt");
        write_untracked(&tmp_dir, &untracked, b"unknown to the database");

        let copy_refusal = operator
            .copy(untracked.as_str(), destination.as_str())
            .await
            .expect_err("copying an untracked file should be refused");
        let rename_refusal = operator
            .rename(untracked.as_str(), destination.as_str())
            .await
            .expect_err("renaming an untracked file should be refused");

        assert_eq!(copy_refusal.kind(), opendal::ErrorKind::NotFound);
        assert_eq!(rename_refusal.kind(), opendal::ErrorKind::NotFound);
        assert!(operator.exists(untracked.as_str()).await.unwrap());
        assert!(!operator.exists(destination.as_str()).await.unwrap());
        assert_eq!(entry(&db, &destination).await, None);
        assert!(all_events(&db).await.is_empty());
    }

    /// A copy whose source blob is gone fails before anything is published:
    /// nothing is left at the destination or staged for it.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_copy_that_fails_leaves_nothing_at_the_destination() {
        let db = SqlDb::test().await;
        let (operator, tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let original = entry_path(&pubkey, "/pub/original.txt");
        let copy = entry_path(&pubkey, "/pub/copy.txt");
        operator
            .write(original.as_str(), vec![1; 10])
            .await
            .unwrap();
        std::fs::remove_file(tmp_dir.path().join("files").join(original.as_str())).unwrap();

        operator
            .copy(original.as_str(), copy.as_str())
            .await
            .expect_err("there is no blob to copy");

        assert!(!operator.exists(copy.as_str()).await.unwrap());
        assert_eq!(staged_count(&tmp_dir), 0);
        assert_eq!(entry(&db, &copy).await, None);
        assert_eq!(event_log(&db).await.len(), 1);
    }

    /// A copy into another drive is the receiver's to pay for, and refused
    /// when it does not fit their quota.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn copy_into_another_drive_is_charged_to_the_receiver() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let giver = create_user(&db).await;
        let receiver = Keypair::random().public_key();
        test_user_service(&db)
            .create_with_quota_mb(&receiver, 1)
            .await;
        let small = entry_path(&giver, "/pub/small.bin");
        let large = entry_path(&giver, "/pub/large.bin");
        operator.write(small.as_str(), vec![1; 10]).await.unwrap();
        operator
            .write(large.as_str(), vec![1; 2 * 1024 * 1024])
            .await
            .unwrap();
        let giver_usage = user_usage(&db, &giver).await;

        operator
            .copy(
                small.as_str(),
                entry_path(&receiver, "/pub/small.bin").as_str(),
            )
            .await
            .unwrap();
        let rejection = operator
            .copy(
                large.as_str(),
                entry_path(&receiver, "/pub/large.bin").as_str(),
            )
            .await
            .expect_err("the copy should exceed the receiver's quota");

        assert!(matches!(
            FileIoError::from(rejection),
            FileIoError::DiskSpaceQuotaExceeded
        ));
        assert_eq!(user_usage(&db, &giver).await, giver_usage);
        assert_eq!(user_usage(&db, &receiver).await, 10 + FILE_METADATA_SIZE);
    }

    /// A folder has no entry of its own, so it is not renamed as one file:
    /// whoever moves a folder moves the files in it.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_folder_is_not_renamed_as_a_file() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let inside = entry_path(&pubkey, "/pub/folder/a.txt");
        operator.write(inside.as_str(), vec![1; 10]).await.unwrap();

        let refusal = operator
            .rename(
                entry_path(&pubkey, "/pub/folder").as_str(),
                entry_path(&pubkey, "/pub/moved").as_str(),
            )
            .await
            .expect_err("a folder is not a file to rename");

        assert_eq!(refusal.kind(), opendal::ErrorKind::NotFound);
        assert_eq!(read(&operator, &inside).await, vec![1; 10]);
        assert!(entry(&db, &inside).await.is_some());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_destination_that_has_a_file_is_refused_and_keeps_it() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let source = entry_path(&pubkey, "/pub/source.txt");
        let occupied = entry_path(&pubkey, "/pub/occupied.txt");
        operator.write(source.as_str(), vec![1; 10]).await.unwrap();
        operator
            .write(occupied.as_str(), vec![2; 30])
            .await
            .unwrap();
        let events_before = event_log(&db).await;
        let usage_before = user_usage(&db, &pubkey).await;

        let copy_refusal = operator
            .copy(source.as_str(), occupied.as_str())
            .await
            .expect_err("a copy onto a file should be refused");
        let rename_refusal = operator
            .rename(source.as_str(), occupied.as_str())
            .await
            .expect_err("a rename onto a file should be refused");

        assert_eq!(copy_refusal.kind(), opendal::ErrorKind::AlreadyExists);
        assert_eq!(rename_refusal.kind(), opendal::ErrorKind::AlreadyExists);
        assert_eq!(entry(&db, &occupied).await.unwrap().content_length, 30);
        assert_eq!(read(&operator, &occupied).await, vec![2; 30]);
        assert_eq!(read(&operator, &source).await, vec![1; 10]);
        assert_eq!(event_log(&db).await, events_before);
        assert_eq!(user_usage(&db, &pubkey).await, usage_before);
    }

    /// The admin operator spans every drive, so a transfer can cross users.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rename_into_another_drive_moves_the_usage_with_it() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let giver = create_user(&db).await;
        let receiver = create_user(&db).await;
        let given = entry_path(&giver, "/pub/file.txt");
        let received = entry_path(&receiver, "/pub/file.txt");
        operator.write(given.as_str(), vec![1; 10]).await.unwrap();

        operator
            .rename(given.as_str(), received.as_str())
            .await
            .unwrap();

        assert_eq!(entry(&db, &given).await, None);
        assert_eq!(entry(&db, &received).await.unwrap().content_length, 10);
        assert_eq!(user_usage(&db, &giver).await, 0);
        assert_eq!(user_usage(&db, &receiver).await, 10 + FILE_METADATA_SIZE);
        assert_eq!(
            event_log(&db).await[1..],
            [("PUT", received.to_string()), ("DEL", given.to_string())]
        );
    }

    /// Try a file onto a folder that has entries, by copy and by rename.
    /// Whatever refuses them, nothing may have changed. Returns the refusals
    /// in that order.
    async fn refusals_of_a_file_onto_a_folder(
        db: &SqlDb,
        operator: &Operator,
    ) -> [opendal::Error; 2] {
        const PATHS: [&str; 2] = ["/pub/file.txt", "/pub/folder/a.txt"];
        let pubkey = create_user(db).await;
        let file = entry_path(&pubkey, "/pub/file.txt");
        let folder = entry_path(&pubkey, "/pub/folder");
        for path in PATHS {
            let path = entry_path(&pubkey, path);
            operator.write(path.as_str(), vec![1; 10]).await.unwrap();
        }
        let events_before = event_log(db).await;

        let refusals = [
            operator.copy(file.as_str(), folder.as_str()).await.err(),
            operator.rename(file.as_str(), folder.as_str()).await.err(),
        ]
        .map(|refusal| refusal.expect("a colliding destination should be refused"));

        assert_eq!(event_log(db).await, events_before);
        for path in PATHS {
            let path = entry_path(&pubkey, path);
            assert_eq!(entry(db, &path).await.unwrap().content_length, 10);
            assert_eq!(read(operator, &path).await, vec![1; 10]);
        }
        refusals
    }

    fn is_path_collision(error: opendal::Error) -> bool {
        matches!(FileIoError::from(error), FileIoError::PathCollision)
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn colliding_destinations_are_refused_and_change_nothing() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);

        let refusals = refusals_of_a_file_onto_a_folder(&db, &operator).await;

        for refusal in refusals {
            assert!(is_path_collision(refusal));
        }
    }

    /// The admin operator, the one WebDAV copies and renames through, does not
    /// enforce collisions: a file onto a folder is left for the backend to
    /// refuse.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn colliding_destinations_change_nothing_under_the_admin_policy() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_admin_fs_operator(&db);

        let refusals = refusals_of_a_file_onto_a_folder(&db, &operator).await;

        for refusal in refusals {
            assert!(!is_path_collision(refusal));
        }
    }

    /// What the admin policy is for: a file entry left by legacy data makes
    /// every path beneath it a collision, and repairing that means writing
    /// there anyway.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn admin_policy_transfers_past_a_legacy_collision() {
        let db = SqlDb::test().await;
        let (admin_operator, _tmp_dir) = test_admin_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let user = test_user_service(&db).get(&pubkey).await.unwrap();
        let file = entry_path(&pubkey, "/pub/file.txt");
        let legacy = entry_path(&pubkey, "/pub/legacy");
        let copied = entry_path(&pubkey, "/pub/legacy/copied.txt");
        let renamed = entry_path(&pubkey, "/pub/legacy/renamed.txt");
        admin_operator
            .write(file.as_str(), vec![1; 10])
            .await
            .unwrap();
        EntryRepository::create(
            user.id,
            legacy.path(),
            &pubky_common::crypto::Hash::from_bytes([0; 32]),
            0,
            "text/plain",
            &mut db.pool().into(),
        )
        .await
        .unwrap();

        // The app-facing policy refuses before its backend is asked, so it
        // does not matter that this one has a backend of its own.
        let (enforcing_operator, _enforcing_tmp_dir) = test_fs_operator(&db);
        let refusal = enforcing_operator
            .copy(file.as_str(), copied.as_str())
            .await
            .expect_err("the app-facing policy should refuse the collision");
        assert!(is_path_collision(refusal));

        admin_operator
            .copy(file.as_str(), copied.as_str())
            .await
            .unwrap();
        admin_operator
            .rename(file.as_str(), renamed.as_str())
            .await
            .unwrap();

        assert_eq!(entry(&db, &file).await, None);
        for path in [&copied, &renamed] {
            assert_eq!(entry(&db, path).await.unwrap().content_length, 10);
            assert_eq!(read(&admin_operator, path).await, vec![1; 10]);
        }
    }

    /// A caller that disconnects while the rename is being finalized drops
    /// its future. The entry must still follow the blob that already moved.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rename_finalization_completes_after_the_caller_is_dropped() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        install_slow_event_insert(&db).await;

        let rename = {
            let (operator, old, new) = (operator.clone(), old.clone(), new.clone());
            tokio::spawn(async move { operator.rename(old.as_str(), new.as_str()).await })
        };
        wait_for_slow_event_insert(&db).await;
        rename.abort();
        assert!(rename.await.unwrap_err().is_cancelled());

        wait_until(
            || async { entry(&db, &new).await.is_some() && entry(&db, &old).await.is_none() },
            "the dropped rename never completed",
        )
        .await;
        assert_eq!(read(&operator, &new).await, vec![1; 10]);
        assert_eq!(all_events(&db).await.len(), 3);
    }

    /// The same for a copy, whose finalization only starts when the copier
    /// the layer hands out is driven.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn copy_finalization_completes_after_the_caller_is_dropped() {
        let db = SqlDb::test().await;
        let (operator, _tmp_dir) = test_fs_operator(&db);
        let pubkey = create_user(&db).await;
        let original = entry_path(&pubkey, "/pub/original.txt");
        let copy = entry_path(&pubkey, "/pub/copy.txt");
        operator
            .write(original.as_str(), vec![1; 10])
            .await
            .unwrap();
        install_slow_event_insert(&db).await;

        let copying = {
            let (operator, original, copy) = (operator.clone(), original.clone(), copy.clone());
            tokio::spawn(async move { operator.copy(original.as_str(), copy.as_str()).await })
        };
        wait_for_slow_event_insert(&db).await;
        copying.abort();
        assert!(copying.await.unwrap_err().is_cancelled());

        wait_until(
            || async { entry(&db, &copy).await.is_some() },
            "the dropped copy never completed",
        )
        .await;
        assert_eq!(read(&operator, &copy).await, vec![1; 10]);
    }

    // ── On an object store: no rename, and every change under a generation ──

    /// The conditions the backend saw on the requests since `seen_before`.
    fn conditions_since(
        versioned: &Versioned,
        seen_before: usize,
    ) -> Vec<Option<ExpectedGeneration>> {
        versioned.seen.lock().unwrap()[seen_before..].to_vec()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn copy_on_an_object_store_is_published_under_the_destinations_generation() {
        let db = SqlDb::test().await;
        let (operator, _backend, versioned, _tmp_dir) = staged_operator(&db);
        let pubkey = create_user(&db).await;
        let original = entry_path(&pubkey, "/pub/original.txt");
        let copy = entry_path(&pubkey, "/pub/copy.txt");
        operator
            .write(original.as_str(), vec![1; 10])
            .await
            .unwrap();
        let seen_before = versioned.seen.lock().unwrap().len();

        operator
            .copy(original.as_str(), copy.as_str())
            .await
            .unwrap();

        assert_eq!(
            conditions_since(&versioned, seen_before),
            vec![Some(ExpectedGeneration::Absent)],
            "one copy, which must create its destination"
        );
        assert_eq!(read(&operator, &copy).await, vec![1; 10]);
        assert_eq!(entry(&db, &copy).await.unwrap().content_length, 10);
        assert_eq!(
            user_usage(&db, &pubkey).await,
            2 * (10 + FILE_METADATA_SIZE)
        );
    }

    /// An object store cannot rename. The blob is copied under the
    /// destination's generation, and the old one removed under its own once
    /// the entries have moved.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn rename_on_an_object_store_copies_the_blob_and_removes_the_old_one() {
        let db = SqlDb::test().await;
        let (operator, backend, versioned, _tmp_dir) = staged_operator(&db);
        let pubkey = create_user(&db).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        let seen_before = versioned.seen.lock().unwrap().len();

        operator.rename(old.as_str(), new.as_str()).await.unwrap();

        assert_eq!(
            conditions_since(&versioned, seen_before),
            vec![
                Some(ExpectedGeneration::Absent),
                Some(ExpectedGeneration::Known(7))
            ],
            "the copy must create its destination; the delete names the old blob's generation"
        );
        assert_eq!(entry(&db, &old).await, None);
        assert_eq!(entry(&db, &new).await.unwrap().content_length, 10);
        assert_eq!(read(&operator, &new).await, vec![1; 10]);
        assert!(!backend.exists(old.as_str()).await.unwrap());
        assert_eq!(user_usage(&db, &pubkey).await, 10 + FILE_METADATA_SIZE);
        assert_eq!(
            event_log(&db).await,
            vec![
                ("PUT", old.to_string()),
                ("PUT", new.to_string()),
                ("DEL", old.to_string()),
            ]
        );
    }

    /// The backend refuses the copy: something else is at the destination
    /// than the transfer was prepared against. Nothing is recorded.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_copy_the_object_store_refuses_changes_nothing() {
        let db = SqlDb::test().await;
        let (operator, backend, versioned, _tmp_dir) = staged_operator(&db);
        let pubkey = create_user(&db).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        let events_before = event_log(&db).await;
        versioned.refuse_copies.store(true, Ordering::SeqCst);

        let refusal = operator
            .rename(old.as_str(), new.as_str())
            .await
            .expect_err("the backend refused the copy");

        assert!(matches!(
            FileIoError::from(refusal),
            FileIoError::PublishConflict
        ));
        assert!(entry(&db, &old).await.is_some());
        assert_eq!(entry(&db, &new).await, None);
        assert!(backend.exists(old.as_str()).await.unwrap());
        assert_eq!(event_log(&db).await, events_before);
    }

    /// The old blob could not be removed. The rename is committed all the
    /// same: the file is at its new path, and the old blob is unreferenced.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn a_rename_stands_when_the_object_store_keeps_the_old_blob() {
        let db = SqlDb::test().await;
        let (operator, backend, versioned, _tmp_dir) = staged_operator(&db);
        let pubkey = create_user(&db).await;
        let old = entry_path(&pubkey, "/pub/old.txt");
        let new = entry_path(&pubkey, "/pub/new.txt");
        operator.write(old.as_str(), vec![1; 10]).await.unwrap();
        versioned.refuse_deletes.store(true, Ordering::SeqCst);

        operator.rename(old.as_str(), new.as_str()).await.unwrap();

        assert_eq!(entry(&db, &old).await, None);
        assert_eq!(entry(&db, &new).await.unwrap().content_length, 10);
        assert_eq!(read(&operator, &new).await, vec![1; 10]);
        assert!(backend.exists(old.as_str()).await.unwrap());
    }
}
