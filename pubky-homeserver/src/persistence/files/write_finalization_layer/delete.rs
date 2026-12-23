use std::{mem::take, sync::Arc};

use crate::persistence::sql::events::EventType;
use crate::persistence::sql::{
    entry::{EntryEntity, EntryRepository},
    user::UserEntity,
    UnifiedExecutor,
};
use crate::services::user_service::FILE_METADATA_SIZE;
use crate::shared::webdav::EntryPath;
use opendal::raw::{oio, OpDelete, Service as _};
use opendal::{Error, Operator, Result};

use super::layer::{
    already_closed, generation_under_lock, spawn_finalization, under_generation, unexpected,
    Finalizer,
};
use super::write_lock;
use crate::persistence::files::layer_domain_error::LayerDomainError;
use crate::persistence::files::staged_publish_layer::ExpectedGeneration;

struct StagedDelete {
    user: UserEntity,
    deleted_entry: EntryEntity,
}

struct PendingDelete {
    entry_path: EntryPath,
    args: OpDelete,
}

#[derive(Default)]
struct DeleteQueueOutcome {
    should_notify: bool,
    first_error: Option<Error>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteOutcome {
    Deleted,
    NotFound,
}

/// Deleter that commits entry deletion, its event, and quota accounting together.
///
/// Closing finalizes on a task of its own, so a caller dropped mid-close (a
/// client disconnect) cannot stop a finalization halfway.
pub struct WriteFinalizationDeleter<R> {
    /// `None` while a close runs on its finalization task, and for good if
    /// that close was dropped.
    queued: Option<QueuedDeletes<R>>,
}

impl<R> WriteFinalizationDeleter<R> {
    pub(super) fn new(inner: R, backend: Operator, finalizer: Arc<Finalizer>) -> Self {
        Self {
            queued: Some(QueuedDeletes {
                inner,
                backend,
                finalizer,
                delete_queue: Vec::new(),
            }),
        }
    }
}

/// The deleter's working state, moved whole onto the finalization task.
struct QueuedDeletes<R> {
    inner: R,
    /// The backend, to read the blob's generation from before removing it.
    backend: Operator,
    finalizer: Arc<Finalizer>,
    delete_queue: Vec<PendingDelete>,
}

impl<R: oio::Delete> QueuedDeletes<R> {
    async fn close(&mut self) -> Result<()> {
        let outcome = self.process_delete_queue().await;

        if outcome.should_notify {
            self.finalizer.notify_event();
        }

        outcome.first_error.map_or(Ok(()), Err)
    }

    async fn process_delete_queue(&mut self) -> DeleteQueueOutcome {
        let mut outcome = DeleteQueueOutcome::default();
        let mut failed_deletes = Vec::new();

        for pending in take(&mut self.delete_queue) {
            match self.finalize_and_remove_blob(&pending).await {
                Ok(DeleteOutcome::Deleted) => outcome.should_notify = true,
                Ok(DeleteOutcome::NotFound) => {}
                Err(error) => {
                    failed_deletes.push(pending);
                    outcome.first_error.get_or_insert(error);
                }
            }
        }
        self.delete_queue = failed_deletes;

        outcome
    }

    async fn finalize_and_remove_blob(&mut self, pending: &PendingDelete) -> Result<DeleteOutcome> {
        // Only remove the blob after its database finalization succeeds.
        let outcome = match self.finalizer.finalize_delete(&pending.entry_path).await {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::error!(
                    path = %pending.entry_path,
                    error = %error,
                    "Failed to finalize deleted path"
                );
                return Err(error);
            }
        };

        self.finalizer
            .remove_blob_if_unreferenced(&mut self.inner, &self.backend, pending)
            .await
            .map_err(|error| {
                tracing::error!(
                    path = %pending.entry_path,
                    error = %error,
                    "Failed to remove the blob of a finalized delete"
                );
                error
            })?;

        Ok(outcome)
    }
}

impl<R: oio::Delete + 'static> oio::Delete for WriteFinalizationDeleter<R> {
    async fn delete(&mut self, path: &str, args: OpDelete) -> Result<()> {
        let queued = self
            .queued
            .as_mut()
            .ok_or_else(|| already_closed("Deleter"))?;
        let entry_path = EntryPath::parse_opendal(path)?;
        queued.delete_queue.push(PendingDelete { entry_path, args });
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        let mut queued = self
            .queued
            .take()
            .ok_or_else(|| already_closed("Deleter"))?;
        let (queued, result) = spawn_finalization(async move {
            let result = queued.close().await;
            Ok((queued, result))
        })
        .await?;
        // Deletes that failed to finalize stay queued for a later close.
        self.queued = Some(queued);
        result
    }
}

impl Finalizer {
    async fn finalize_delete(&self, entry_path: &EntryPath) -> Result<DeleteOutcome> {
        let mut tx = self.sql_db.pool().begin().await.map_err(|error| {
            unexpected("Failed to begin delete finalization transaction", error)
        })?;

        let result = {
            let mut executor = UnifiedExecutor::from_tx(&mut tx);
            self.delete_in_transaction(entry_path, &mut executor).await
        };

        match result {
            Ok(DeleteOutcome::Deleted) => {
                tx.commit()
                    .await
                    .map_err(|error| unexpected("Failed to commit delete finalization", error))?;
                Ok(DeleteOutcome::Deleted)
            }
            Ok(DeleteOutcome::NotFound) => {
                tx.rollback()
                    .await
                    .map_err(|error| unexpected("Failed to roll back empty delete", error))?;
                Ok(DeleteOutcome::NotFound)
            }
            Err(error) => {
                if let Err(rollback_error) = tx.rollback().await {
                    tracing::error!(
                        path = %entry_path,
                        error = %rollback_error,
                        "Failed to roll back delete finalization transaction"
                    );
                }
                Err(error)
            }
        }
    }

    /// Remove the blob of a path whose entry row is gone, unless a write has
    /// put the file back since.
    ///
    /// The row removal is committed before the blob goes, so a failure leaves
    /// an unreferenced blob rather than a row without one. That opens a gap in
    /// which a write can land. Holding the user row closes it: every write to
    /// the path commits its row under that lock, so a path that still has no
    /// row has no file anyone wrote since. A backend that refuses the removal
    /// because the blob is not the one it was prepared against has seen a
    /// late publish land there; the blob stays, unreferenced, for the next
    /// write or delete on the path to clear. The delete itself is done.
    async fn remove_blob_if_unreferenced<R: oio::Delete>(
        &self,
        backend_deleter: &mut R,
        backend: &Operator,
        pending: &PendingDelete,
    ) -> Result<()> {
        let mut tx = self
            .sql_db
            .pool()
            .begin()
            .await
            .map_err(|error| unexpected("Failed to begin blob removal transaction", error))?;

        let result = {
            let mut executor = UnifiedExecutor::from_tx(&mut tx);
            self.remove_blob_in_transaction(backend_deleter, backend, pending, &mut executor)
                .await
        };

        // The transaction wrote nothing: it only held the user row.
        if let Err(rollback_error) = tx.rollback().await {
            tracing::error!(
                path = %pending.entry_path,
                error = %rollback_error,
                "Failed to end blob removal transaction"
            );
        }
        result
    }

    async fn remove_blob_in_transaction<R: oio::Delete>(
        &self,
        backend_deleter: &mut R,
        backend: &Operator,
        pending: &PendingDelete,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let entry_path = &pending.entry_path;
        match self
            .user_service
            .get_for_no_key_update(entry_path.pubkey(), executor)
            .await
        {
            // Without a user there is nobody whose write could put the file back.
            Ok(_) | Err(sqlx::Error::RowNotFound) => {}
            Err(error) => {
                return Err(unexpected(
                    format!("Failed to lock user {}", entry_path.pubkey()),
                    error,
                ));
            }
        }
        match EntryRepository::get_by_path(entry_path, executor).await {
            Ok(_) => return Ok(()),
            Err(sqlx::Error::RowNotFound) => {}
            Err(error) => {
                return Err(unexpected(
                    format!("Failed to load entry {entry_path}"),
                    error,
                ));
            }
        }

        self.remove_blob_under_its_generation(backend_deleter, backend, pending, executor)
            .await
    }

    /// Remove the blob a rename by copy left at `entry_path`, whose entry row
    /// the rename has removed. The same removal as a delete's, with the same
    /// guards.
    pub(super) async fn remove_blob_left_at(
        &self,
        backend: &Operator,
        entry_path: &EntryPath,
    ) -> Result<()> {
        let mut backend_deleter = backend.service().delete(backend.context())?;
        let pending = PendingDelete {
            entry_path: entry_path.clone(),
            args: OpDelete::new(),
        };
        self.remove_blob_if_unreferenced(&mut backend_deleter, backend, &pending)
            .await
    }

    /// Remove the blob under the generation it has now. A removal the backend
    /// refuses on that condition is done with: the blob is left, see
    /// [`Self::remove_blob_if_unreferenced`].
    async fn remove_blob_under_its_generation<R: oio::Delete>(
        &self,
        backend_deleter: &mut R,
        backend: &Operator,
        pending: &PendingDelete,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let entry_path = &pending.entry_path;
        let generation = generation_under_lock(backend, entry_path, executor).await?;
        if generation == Some(ExpectedGeneration::Absent) {
            return Ok(());
        }
        let removed = under_generation(generation, async {
            backend_deleter
                .delete(entry_path.as_str(), pending.args.clone())
                .await?;
            // Flushed here: a backend that batches would otherwise remove the
            // blob after the user row is released.
            backend_deleter.close().await
        })
        .await;
        match removed {
            Err(error)
                if matches!(
                    LayerDomainError::of(&error),
                    Some(LayerDomainError::PublishConflict)
                ) =>
            {
                tracing::warn!(
                    path = %entry_path,
                    %error,
                    "Leaving an unreferenced blob: it changed since the delete was prepared"
                );
                Ok(())
            }
            removed => removed,
        }
    }

    async fn delete_in_transaction(
        &self,
        entry_path: &EntryPath,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<DeleteOutcome> {
        let Some(staged) = self.stage_delete(entry_path, executor).await? else {
            return Ok(DeleteOutcome::NotFound);
        };
        self.apply_delete_effects(staged, entry_path, executor)
            .await?;
        Ok(DeleteOutcome::Deleted)
    }

    async fn stage_delete(
        &self,
        entry_path: &EntryPath,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<Option<StagedDelete>> {
        let user = match self
            .user_service
            .get_for_no_key_update(entry_path.pubkey(), executor)
            .await
        {
            Ok(user) => user,
            Err(sqlx::Error::RowNotFound) => return Ok(None),
            Err(error) => {
                return Err(unexpected(
                    format!("Failed to lock user {}", entry_path.pubkey()),
                    error,
                ));
            }
        };

        write_lock::hold(entry_path, executor).await?;

        let deleted_entry = match EntryRepository::get_by_path(entry_path, executor).await {
            Ok(entry) => entry,
            Err(sqlx::Error::RowNotFound) => return Ok(None),
            Err(error) => {
                return Err(unexpected(
                    format!("Failed to delete entry {entry_path}"),
                    error,
                ));
            }
        };
        EntryRepository::delete(deleted_entry.id, executor)
            .await
            .map_err(|error| unexpected(format!("Failed to delete entry {entry_path}"), error))?;

        Ok(Some(StagedDelete {
            user,
            deleted_entry,
        }))
    }

    async fn apply_delete_effects(
        &self,
        staged: StagedDelete,
        entry_path: &EntryPath,
        executor: &mut UnifiedExecutor<'_>,
    ) -> Result<()> {
        let StagedDelete {
            mut user,
            deleted_entry,
        } = staged;
        self.events_service
            .create_event(user.id, EventType::Delete, entry_path, executor)
            .await
            .map_err(|error| {
                unexpected(
                    format!("Failed to create delete event for {entry_path}"),
                    error,
                )
            })?;

        let bytes_delta = deleted_entry
            .content_length
            .saturating_add(FILE_METADATA_SIZE);
        user.used_bytes = user.used_bytes.saturating_sub(bytes_delta);
        self.user_service
            .update_in_tx(&user, executor)
            .await
            .map_err(|error| {
                unexpected(
                    format!("Failed to update quota for {}", entry_path.pubkey()),
                    error,
                )
            })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use opendal::raw::oio::Delete;
    use tokio::sync::Barrier;

    use crate::persistence::files::FileIoError;
    use crate::persistence::sql::events::EventType;
    use crate::persistence::sql::{entry::EntryRepository, entry_lock::EntryLockRepository, SqlDb};
    use crate::services::user_service::FILE_METADATA_SIZE;
    use crate::shared::webdav::{EntryPath, StoragePath};

    use super::super::layer::test_support::{
        all_events, backend_throttle, create_user, install_events_insert_trigger,
        install_slow_event_insert, test_finalizer, test_operator, test_operator_with_backend,
        user_usage, wait_for_slow_event_insert, wait_until,
    };
    use super::*;

    /// A caller that disconnects while the delete is being finalized drops the
    /// close future. The row removal must still commit and the blob must go.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_finalization_completes_after_the_caller_is_dropped() {
        let db = SqlDb::test().await;
        let operator = test_operator(&db);
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey, StoragePath::new("/test.txt").unwrap());
        operator
            .write(entry_path.as_str(), b"doomed".to_vec())
            .await
            .unwrap();
        install_slow_event_insert(&db).await;

        let delete = {
            let (operator, path) = (operator.clone(), entry_path.as_str().to_string());
            tokio::spawn(async move { operator.delete(&path).await })
        };
        wait_for_slow_event_insert(&db).await;
        delete.abort();
        assert!(delete.await.unwrap_err().is_cancelled());

        wait_until(
            || async {
                let row_gone = EntryRepository::get_by_path(&entry_path, &mut db.pool().into())
                    .await
                    .is_err();
                row_gone && !operator.exists(entry_path.as_str()).await.unwrap()
            },
            "the dropped delete never completed",
        )
        .await;
        assert_eq!(all_events(&db).await.len(), 2);
    }

    /// A delete under a lock that has changed hands must not remove the file
    /// the new holder is working on. Under the live lock it goes through.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_under_a_lost_lock_is_refused() {
        let db = SqlDb::test().await;
        let operator = test_operator(&db);
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey, StoragePath::new("/test.txt").unwrap());
        operator
            .write(entry_path.as_str(), b"kept".to_vec())
            .await
            .unwrap();
        EntryLockRepository::acquire(&entry_path, "token-b", 60, &mut db.pool().into())
            .await
            .unwrap()
            .expect("the lock should be free");

        let rejection = write_lock::run_under(
            Some("token-a".to_string()),
            operator.delete(entry_path.as_str()),
        )
        .await
        .expect_err("the delete should be refused under a lock it does not hold");

        assert!(matches!(
            FileIoError::from(rejection),
            FileIoError::LockLost
        ));
        assert_eq!(
            operator.read(entry_path.as_str()).await.unwrap().to_vec(),
            b"kept"
        );
        EntryRepository::get_by_path(&entry_path, &mut db.pool().into())
            .await
            .expect("a refused delete must preserve the entry");
        assert_eq!(all_events(&db).await.len(), 1);

        write_lock::run_under(
            Some("token-b".to_string()),
            operator.delete(entry_path.as_str()),
        )
        .await
        .expect("a delete under its live lock should land");
        assert!(!operator.exists(entry_path.as_str()).await.unwrap());
    }

    #[derive(Default)]
    struct BatchDelete {
        queued_paths: Vec<String>,
        closed_paths: Vec<String>,
    }

    impl oio::Delete for BatchDelete {
        async fn delete(&mut self, path: &str, _args: OpDelete) -> Result<()> {
            self.queued_paths.push(path.to_string());
            Ok(())
        }

        async fn close(&mut self) -> Result<()> {
            let queued_paths = std::mem::take(&mut self.queued_paths);
            self.closed_paths.extend(queued_paths);
            Ok(())
        }
    }

    /// A backend deleter whose blob deletion is throttled.
    struct ThrottledDelete;

    impl oio::Delete for ThrottledDelete {
        async fn delete(&mut self, _path: &str, _args: OpDelete) -> Result<()> {
            Ok(())
        }

        async fn close(&mut self) -> Result<()> {
            Err(backend_throttle())
        }
    }

    /// The finalization must hand a backend throttle on unchanged, or the
    /// client is told the server broke instead of to retry. The row removal
    /// commits before the blob delete, so it has already happened by then.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn throttled_blob_delete_stays_rate_limited_after_the_row_is_removed() {
        let db = SqlDb::test().await;
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey.clone(), StoragePath::new("/test.txt").unwrap());
        let (operator, backend) = test_operator_with_backend(&db);
        operator
            .write(entry_path.as_str(), vec![1; 10])
            .await
            .unwrap();

        let mut deleter =
            WriteFinalizationDeleter::new(ThrottledDelete, backend, Arc::new(test_finalizer(&db)));
        deleter
            .delete(entry_path.as_str(), OpDelete::default())
            .await
            .unwrap();
        let throttled = deleter
            .close()
            .await
            .expect_err("the backend throttled the blob delete");

        assert!(matches!(
            FileIoError::from(throttled),
            FileIoError::BackendRateLimited(_)
        ));
        EntryRepository::get_by_path(&entry_path, &mut db.pool().into())
            .await
            .expect_err("the row removal commits before the blob delete");
        assert_eq!(user_usage(&db, &pubkey).await, 0);
        assert_eq!(all_events(&db).await.len(), 2);
    }

    /// A backend deleter that refuses the blob deletion: the blob is not the
    /// one the delete was prepared against.
    struct RefusingDelete;

    impl oio::Delete for RefusingDelete {
        async fn delete(&mut self, _path: &str, _args: OpDelete) -> Result<()> {
            Ok(())
        }

        async fn close(&mut self) -> Result<()> {
            Err(opendal::Error::new(
                opendal::ErrorKind::ConditionNotMatch,
                "412 Precondition Failed",
            )
            .set_source(LayerDomainError::PublishConflict))
        }
    }

    /// A blob removal the backend refused leaves the blob, unreferenced, and
    /// the delete is still done: the entry and its event are gone, and the
    /// client is not told otherwise.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn refused_blob_removal_leaves_the_blob_and_the_delete_done() {
        let db = SqlDb::test().await;
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey.clone(), StoragePath::new("/test.txt").unwrap());
        let (operator, backend) = test_operator_with_backend(&db);
        operator
            .write(entry_path.as_str(), vec![1; 10])
            .await
            .unwrap();

        let mut deleter =
            WriteFinalizationDeleter::new(RefusingDelete, backend, Arc::new(test_finalizer(&db)));
        deleter
            .delete(entry_path.as_str(), OpDelete::default())
            .await
            .unwrap();
        deleter
            .close()
            .await
            .expect("a refused blob removal does not fail the delete");

        EntryRepository::get_by_path(&entry_path, &mut db.pool().into())
            .await
            .expect_err("the entry is gone");
        assert_eq!(user_usage(&db, &pubkey).await, 0);
        assert_eq!(all_events(&db).await.len(), 2);
    }

    /// A write can land between a delete's commit and its blob removal. The
    /// removal must then leave the blob alone: it is the new file's.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn blob_removal_spares_a_file_written_since_the_delete() {
        let db = SqlDb::test().await;
        let (operator, store) = test_operator_with_backend(&db);
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey, StoragePath::new("/test.txt").unwrap());
        let finalizer = test_finalizer(&db);
        let pending = PendingDelete {
            entry_path: entry_path.clone(),
            args: OpDelete::default(),
        };
        operator
            .write(entry_path.as_str(), b"old".to_vec())
            .await
            .unwrap();

        let outcome = finalizer.finalize_delete(&entry_path).await.unwrap();
        assert_eq!(outcome, DeleteOutcome::Deleted);
        operator
            .write(entry_path.as_str(), b"new".to_vec())
            .await
            .unwrap();
        let mut backend = BatchDelete::default();
        finalizer
            .remove_blob_if_unreferenced(&mut backend, &store, &pending)
            .await
            .unwrap();
        assert!(
            backend.closed_paths.is_empty(),
            "the blob of a file written since must not be removed"
        );

        // With the row gone and nothing written since, the blob goes.
        finalizer.finalize_delete(&entry_path).await.unwrap();
        finalizer
            .remove_blob_if_unreferenced(&mut backend, &store, &pending)
            .await
            .unwrap();
        assert_eq!(backend.closed_paths, vec![entry_path.as_str().to_string()]);
    }

    async fn fail_all_delete_event_inserts(db: &SqlDb) {
        install_events_insert_trigger(
            db,
            "fail_delete_event_insert",
            "IF NEW.type = 'DEL' THEN \
                RAISE EXCEPTION 'forced delete event insert failure'; \
             END IF;",
        )
        .await;
    }

    async fn fail_delete_event_inserts_for_failing_path(db: &SqlDb) {
        install_events_insert_trigger(
            db,
            "fail_selected_delete_event",
            "IF NEW.type = 'DEL' AND NEW.path = '/failing.txt' THEN \
                RAISE EXCEPTION 'forced selected delete event failure'; \
             END IF;",
        )
        .await;
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn deleting_without_an_entry_does_not_emit_an_event() {
        let db = SqlDb::test().await;
        let operator = test_operator(&db);
        let pubkey = create_user(&db).await;
        let missing_path =
            EntryPath::new(pubkey.clone(), StoragePath::new("/missing.txt").unwrap());

        operator.delete(missing_path.as_str()).await.unwrap();

        assert_eq!(user_usage(&db, &pubkey).await, 0);
        assert!(all_events(&db).await.is_empty());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn concurrent_delete_finalizations_account_for_an_entry_once() {
        let db = SqlDb::test().await;
        let operator = test_operator(&db);
        let pubkey = create_user(&db).await;
        let deleted_path =
            EntryPath::new(pubkey.clone(), StoragePath::new("/deleted.txt").unwrap());
        let retained_path =
            EntryPath::new(pubkey.clone(), StoragePath::new("/retained.txt").unwrap());

        operator
            .write(deleted_path.as_str(), vec![1; 10])
            .await
            .unwrap();
        operator
            .write(retained_path.as_str(), vec![2; 20])
            .await
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let first_barrier = barrier.clone();
        let second_barrier = barrier.clone();
        let first_finalizer = test_finalizer(&db);
        let second_finalizer = test_finalizer(&db);
        let first_path = deleted_path.clone();
        let second_path = deleted_path.clone();

        let first = async move {
            first_barrier.wait().await;
            first_finalizer.finalize_delete(&first_path).await
        };
        let second = async move {
            second_barrier.wait().await;
            second_finalizer.finalize_delete(&second_path).await
        };
        let (first_result, second_result) = tokio::join!(first, second);

        assert_ne!(first_result.unwrap(), second_result.unwrap());
        assert_eq!(user_usage(&db, &pubkey).await, 20 + FILE_METADATA_SIZE);
        EntryRepository::get_by_path(&deleted_path, &mut db.pool().into())
            .await
            .expect_err("entry should be deleted exactly once");
        EntryRepository::get_by_path(&retained_path, &mut db.pool().into())
            .await
            .expect("unrelated entry should remain");
        let events = all_events(&db).await;
        assert_eq!(events.len(), 3);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.event_type == EventType::Delete)
                .count(),
            1
        );
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_finalization_failure_preserves_blob_and_database_state() {
        let db = SqlDb::test().await;
        let operator = test_operator(&db);
        let pubkey = create_user(&db).await;
        let entry_path = EntryPath::new(pubkey.clone(), StoragePath::new("/test.txt").unwrap());
        let content = vec![1; 10];

        operator
            .write(entry_path.as_str(), content.clone())
            .await
            .unwrap();
        let usage_before_delete = user_usage(&db, &pubkey).await;

        fail_all_delete_event_inserts(&db).await;

        operator
            .delete(entry_path.as_str())
            .await
            .expect_err("forced event failure should fail the delete");

        assert_eq!(
            operator.read(entry_path.as_str()).await.unwrap().to_vec(),
            content,
            "failed delete finalization must preserve the blob"
        );
        EntryRepository::get_by_path(&entry_path, &mut db.pool().into())
            .await
            .expect("failed delete finalization must preserve the entry");
        assert_eq!(user_usage(&db, &pubkey).await, usage_before_delete);
        let events = all_events(&db).await;
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0].event_type, EventType::Put { .. }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn batched_delete_continues_finalization_after_error() {
        let db = SqlDb::test().await;
        let (operator, backend) = test_operator_with_backend(&db);
        let pubkey = create_user(&db).await;
        let failing_path =
            EntryPath::new(pubkey.clone(), StoragePath::new("/failing.txt").unwrap());
        let succeeding_path =
            EntryPath::new(pubkey.clone(), StoragePath::new("/succeeding.txt").unwrap());

        operator
            .write(failing_path.as_str(), vec![1; 10])
            .await
            .unwrap();
        operator
            .write(succeeding_path.as_str(), vec![2; 20])
            .await
            .unwrap();

        fail_delete_event_inserts_for_failing_path(&db).await;

        let mut deleter = WriteFinalizationDeleter::new(
            BatchDelete::default(),
            backend,
            Arc::new(test_finalizer(&db)),
        );
        deleter
            .delete(failing_path.as_str(), OpDelete::default())
            .await
            .unwrap();
        deleter
            .delete(succeeding_path.as_str(), OpDelete::default())
            .await
            .unwrap();

        deleter
            .close()
            .await
            .expect_err("the batch should report the first finalization error");

        EntryRepository::get_by_path(&failing_path, &mut db.pool().into())
            .await
            .expect("the failed finalization should roll back");
        EntryRepository::get_by_path(&succeeding_path, &mut db.pool().into())
            .await
            .expect_err("later paths should still be finalized");
        assert_eq!(user_usage(&db, &pubkey).await, 10 + FILE_METADATA_SIZE);
        let events = all_events(&db).await;
        assert_eq!(events.len(), 3);
        assert_eq!(events.last().unwrap().event_type, EventType::Delete);
        assert_eq!(events.last().unwrap().path, succeeding_path);
        assert_eq!(
            deleter.queued.as_ref().unwrap().inner.closed_paths,
            vec![succeeding_path.as_str().to_string()],
            "successfully finalized paths should still be deleted from the backend"
        );
    }
}
