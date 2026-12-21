//! Service layer for user operations.
//!
//! Pure user CRUD + quota cache. No config — callers that need
//! default quotas (storage, bandwidth) own them directly.

use pubky_common::crypto::PublicKey;

use crate::persistence::sql::entities::entry_lock::EntryLockRepository;
use crate::persistence::sql::entry::EntryRepository;
use crate::persistence::sql::user::{
    UserEntity, UserListPage, UserListQuery, UserOverview, UserRepository,
};
use crate::persistence::sql::{uexecutor, SqlDb, UnifiedExecutor};
use crate::shared::quota::{UserQuota, UserQuotaPatch};
use crate::shared::{HttpError, HttpResult};

use super::quota_cache::{CachedEntry, QuotaCache};

/// A rough estimate of the size of the file metadata stored alongside every file.
/// Added to quota accounting so that zero-byte files still count against the quota.
pub const FILE_METADATA_SIZE: u64 = 256;

/// Coordinates user lookups, creation, and quota caching.
///
/// Wraps the database and quota cache. Does not hold any config —
/// callers that need default quota values own them directly.
#[derive(Clone, Debug)]
pub struct UserService {
    /// Database connection pool.
    sql_db: SqlDb,
    /// In-memory TTL cache for resolved per-user quotas.
    quota_cache: QuotaCache,
}

impl UserService {
    /// Create a new service with its own quota cache.
    pub fn new(sql_db: SqlDb) -> Self {
        let quota_cache = QuotaCache::new();
        Self {
            sql_db,
            quota_cache,
        }
    }

    // ── Reads (use internal pool) ──────────────────────────────────

    /// Get a user by their public key.
    pub async fn get(&self, pubkey: &PublicKey) -> Result<UserEntity, sqlx::Error> {
        UserRepository::get(pubkey, &mut self.sql_db.pool().into()).await
    }

    /// Look up a user by public key, returning HTTP-appropriate errors.
    /// - User not found → 404
    /// - User disabled (when `err_if_disabled` is true) → 403
    // TODO: Replace HttpError return with a domain error enum and map to HTTP in route handlers.
    pub async fn get_or_http_error(
        &self,
        pubkey: &PublicKey,
        err_if_disabled: bool,
    ) -> HttpResult<UserEntity> {
        let user = match self.get(pubkey).await {
            Ok(user) => user,
            Err(sqlx::Error::RowNotFound) => {
                tracing::warn!("User {} not found. Forbid access.", pubkey);
                return Err(HttpError::not_found());
            }
            Err(e) => return Err(e.into()),
        };

        if err_if_disabled && user.disabled {
            tracing::warn!("User {} is disabled. Forbid access.", pubkey);
            return Err(HttpError::forbidden_with_message("User is disabled"));
        }

        Ok(user)
    }

    /// Get the id of a user by their public key.
    pub async fn get_id(&self, pubkey: &PublicKey) -> Result<i32, sqlx::Error> {
        UserRepository::get_id(pubkey, &mut self.sql_db.pool().into()).await
    }

    /// Get the ids of several users by public key, in the given order.
    /// Fails with [`sqlx::Error::RowNotFound`] if any of them is unknown.
    pub async fn get_ids(&self, pubkeys: &[PublicKey]) -> Result<Vec<i32>, sqlx::Error> {
        let mut ids = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            ids.push(self.get_id(pubkey).await?);
        }
        Ok(ids)
    }

    /// Get all user entities.
    pub async fn get_all(&self) -> Result<Vec<UserEntity>, sqlx::Error> {
        UserRepository::get_all(&mut self.sql_db.pool().into()).await
    }

    /// Get an overview of all users (counts, total disk usage).
    pub async fn get_overview(&self) -> Result<UserOverview, sqlx::Error> {
        UserRepository::get_overview(&mut self.sql_db.pool().into()).await
    }

    /// List users page by page.
    ///
    /// Fails with [`sqlx::Error::RowNotFound`] when the cursor names an unknown user.
    pub async fn list(&self, query: UserListQuery) -> Result<UserListPage, sqlx::Error> {
        UserRepository::list(query, &mut self.sql_db.pool().into()).await
    }

    // ── Reads (caller-owned transaction) ──────────────────────────

    /// Get a user by public key inside an existing transaction (no row lock).
    pub async fn get_in_tx<'a>(
        &self,
        pubkey: &PublicKey,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<UserEntity, sqlx::Error> {
        UserRepository::get(pubkey, executor).await
    }

    /// Fetch a user with a `FOR NO KEY UPDATE` row lock within an existing transaction.
    pub async fn get_for_no_key_update<'a>(
        &self,
        pubkey: &PublicKey,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<UserEntity, sqlx::Error> {
        UserRepository::get_for_no_key_update(pubkey, executor).await
    }

    // ── Writes ─────────────────────────────────────────────────────

    /// Create a new user inside an existing transaction.
    pub async fn create_in_tx<'a>(
        &self,
        pubkey: &PublicKey,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<UserEntity, sqlx::Error> {
        UserRepository::create(pubkey, executor).await
    }

    /// Persist an updated user entity within an existing transaction.
    pub async fn update_in_tx<'a>(
        &self,
        user: &UserEntity,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<UserEntity, sqlx::Error> {
        UserRepository::update(user, executor).await
    }

    /// Set per-user quota inside an existing transaction.
    pub async fn set_quota_in_tx<'a>(
        &self,
        user_id: i32,
        config: &UserQuota,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<UserEntity, sqlx::Error> {
        UserRepository::set_quota(user_id, config, executor).await
    }

    // ── Admin operations ─────────────────────────────────────────

    /// Disable a user account.
    pub async fn admin_disable(&self, pubkey: &PublicKey) -> HttpResult<()> {
        self.set_disabled(pubkey, true).await
    }

    /// Enable a user account.
    pub async fn admin_enable(&self, pubkey: &PublicKey) -> HttpResult<()> {
        self.set_disabled(pubkey, false).await
    }

    async fn set_disabled(&self, pubkey: &PublicKey, disabled: bool) -> HttpResult<()> {
        let mut tx = self.sql_db.pool().begin().await?;
        let mut user = match UserRepository::get_for_update(pubkey, uexecutor!(tx)).await {
            Ok(user) => user,
            Err(sqlx::Error::RowNotFound) => return Err(HttpError::not_found()),
            Err(e) => return Err(e.into()),
        };
        user.disabled = disabled;
        UserRepository::update(&user, uexecutor!(tx)).await?;
        tx.commit().await?;
        Ok(())
    }

    // ── Quota ──────────────────────────────────────────────────────

    /// Resolve the effective quota for a user, checking the cache first and
    /// falling back to the database on a miss.
    ///
    /// Returns `Ok(Some(config))` for known users, `Ok(None)` for unknown users,
    /// or `Err` if the DB query fails.
    pub async fn resolve_quota(
        &self,
        pubkey: &PublicKey,
    ) -> Result<Option<UserQuota>, sqlx::Error> {
        if let Some(cached) = self.quota_cache.get(pubkey) {
            return Ok(cached);
        }

        // Cache miss or expired — remove stale entry and query DB.
        self.quota_cache.remove(pubkey);
        self.quota_cache.make_room();

        match self.get(pubkey).await {
            Ok(user) => {
                let resolved = user.quota();
                self.quota_cache
                    .insert(pubkey.clone(), CachedEntry::found(resolved.clone()));
                Ok(Some(resolved))
            }
            Err(sqlx::Error::RowNotFound) => {
                self.quota_cache
                    .insert(pubkey.clone(), CachedEntry::not_found());
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Populate the quota cache after a user has been committed.
    pub(crate) fn cache_user_quota(&self, user: &UserEntity) {
        self.quota_cache
            .insert(user.public_key.clone(), CachedEntry::found(user.quota()));
    }

    /// Apply a partial quota update.
    ///
    /// The cached entry is actively invalidated after commit so downstream
    /// layers (rate limiter, etc.) pick up the new values on their next request.
    pub async fn patch_quota(
        &self,
        pubkey: &PublicKey,
        patch: &UserQuotaPatch,
    ) -> HttpResult<UserEntity> {
        let mut tx = self.sql_db.pool().begin().await?;

        let user = match UserRepository::get_for_update(pubkey, uexecutor!(tx)).await {
            Ok(user) => user,
            Err(sqlx::Error::RowNotFound) => return Err(HttpError::not_found()),
            Err(e) => return Err(e.into()),
        };

        let mut config = user.quota();
        config.merge(patch);

        // Validate the merged config (e.g. burst requires a corresponding rate Value).
        config.validate().map_err(|e| {
            HttpError::new_with_message(axum::http::StatusCode::UNPROCESSABLE_ENTITY, e)
        })?;

        let updated = UserRepository::set_quota(user.id, &config, uexecutor!(tx)).await?;
        tx.commit().await?;

        // Evict cached entry so the rate limiter sees the change immediately.
        self.quota_cache.remove(pubkey);

        Ok(updated)
    }

    // ── Account deletion ───────────────────────────────────────────

    /// Delete the account of `pubkey` if it holds no files.
    ///
    /// The server never purges files on the user's behalf: the client deletes
    /// them one by one first, so every request stays bounded. The user row is
    /// locked `FOR UPDATE`, which waits for any write or delete finalizing on
    /// it (they hold `FOR NO KEY UPDATE`) and blocks any that starts later, so
    /// no entry can appear between the check and the delete.
    ///
    /// Deleting the row cascades to sessions, grants, grant sessions, events
    /// and every other table that references the user. WebDAV lock rows hold
    /// the key only as a path prefix, so they are removed here explicitly.
    pub async fn delete_account(&self, pubkey: &PublicKey) -> Result<(), DeleteAccountError> {
        let mut tx = self.sql_db.pool().begin().await?;
        let user = match UserRepository::get_for_update(pubkey, uexecutor!(tx)).await {
            Ok(user) => user,
            Err(sqlx::Error::RowNotFound) => return Err(DeleteAccountError::NotFound),
            Err(e) => return Err(e.into()),
        };
        if EntryRepository::user_has_entries(user.id, uexecutor!(tx)).await? {
            return Err(DeleteAccountError::HasFiles);
        }
        EntryLockRepository::delete_for_user(pubkey, uexecutor!(tx)).await?;
        UserRepository::delete(user.id, uexecutor!(tx)).await?;
        tx.commit().await?;

        // A cached quota would otherwise outlive the account, and be served to
        // a new signup with the same key until it expires.
        self.quota_cache.remove(pubkey);
        Ok(())
    }
}

/// Why [`UserService::delete_account`] refused.
#[derive(Debug, thiserror::Error)]
pub enum DeleteAccountError {
    /// No user with this key, for example after a racing delete.
    #[error("User not found")]
    NotFound,
    /// The account still holds at least one file, under any path.
    #[error("The account still has files; delete them first")]
    HasFiles,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[cfg(test)]
impl UserService {
    /// Create a new user using the internal pool.
    ///
    /// Test-only: production signup must go through [`SignupService::create_new_user`]
    /// to enforce token validation and assign initial quota from the signup code.
    pub async fn create(&self, pubkey: &PublicKey) -> Result<UserEntity, sqlx::Error> {
        UserRepository::create(pubkey, &mut self.sql_db.pool().into()).await
    }

    /// Test helper: create a user with a storage quota in MB.
    pub async fn create_with_quota_mb(&self, pubkey: &PublicKey, quota_mb: u64) -> UserEntity {
        use crate::shared::quota::user_quota::QuotaOverride;
        let user = self.create(pubkey).await.unwrap();
        let config = UserQuota {
            storage_quota_mb: QuotaOverride::Value(quota_mb),
            ..Default::default()
        };
        self.set_quota_in_tx(user.id, &config, &mut self.sql_db.pool().into())
            .await
            .unwrap();
        self.get(pubkey).await.unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::sql::SqlDb;
    use pubky_common::crypto::Keypair;

    async fn service() -> UserService {
        UserService::new(SqlDb::test().await)
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_create_and_get() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        let created = svc.create(&pubkey).await.unwrap();
        assert_eq!(created.public_key, pubkey);
        assert!(!created.disabled);

        let fetched = svc.get(&pubkey).await.unwrap();
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.public_key, pubkey);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_nonexistent_returns_row_not_found() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        let err = svc.get(&pubkey).await.unwrap_err();
        assert!(matches!(err, sqlx::Error::RowNotFound));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_id() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        let created = svc.create(&pubkey).await.unwrap();
        let id = svc.get_id(&pubkey).await.unwrap();
        assert_eq!(id, created.id);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_or_http_error_not_found() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        assert!(svc.get_or_http_error(&pubkey, false).await.is_err());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_or_http_error_disabled() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();
        svc.create(&pubkey).await.unwrap();
        svc.admin_disable(&pubkey).await.unwrap();

        // err_if_disabled = false → still returns the user
        let user = svc.get_or_http_error(&pubkey, false).await.unwrap();
        assert!(user.disabled);

        // err_if_disabled = true → error
        assert!(svc.get_or_http_error(&pubkey, true).await.is_err());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_disable_and_enable() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();
        svc.create(&pubkey).await.unwrap();

        svc.admin_disable(&pubkey).await.unwrap();
        assert!(svc.get(&pubkey).await.unwrap().disabled);

        svc.admin_enable(&pubkey).await.unwrap();
        assert!(!svc.get(&pubkey).await.unwrap().disabled);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_admin_disable_nonexistent_returns_error() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        assert!(svc.admin_disable(&pubkey).await.is_err());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_all_and_get_overview() {
        let svc = service().await;

        // Empty initially
        let all = svc.get_all().await.unwrap();
        assert!(all.is_empty());
        let overview = svc.get_overview().await.unwrap();
        assert_eq!(overview.count, 0);

        // Create two users, disable one
        let pk1 = Keypair::random().public_key();
        let pk2 = Keypair::random().public_key();
        svc.create(&pk1).await.unwrap();
        svc.create(&pk2).await.unwrap();
        svc.admin_disable(&pk2).await.unwrap();

        let all = svc.get_all().await.unwrap();
        assert_eq!(all.len(), 2);

        let overview = svc.get_overview().await.unwrap();
        assert_eq!(overview.count, 2);
        assert_eq!(overview.disabled_count, 1);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_list_pages_and_rejects_unknown_cursor() {
        let svc = service().await;
        let pk1 = Keypair::random().public_key();
        let pk2 = Keypair::random().public_key();
        svc.create(&pk1).await.unwrap();
        svc.create(&pk2).await.unwrap();

        let page = svc
            .list(UserListQuery {
                limit: Some(1),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].public_key, pk1);
        assert_eq!(page.next_cursor, Some(pk1));

        let err = svc
            .list(UserListQuery {
                cursor: Some(Keypair::random().public_key()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, sqlx::Error::RowNotFound));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_resolve_quota_unknown_user_returns_none() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();

        let quota = svc.resolve_quota(&pubkey).await.unwrap();
        assert!(quota.is_none());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_resolve_quota_known_user_returns_some() {
        let svc = service().await;
        let pubkey = Keypair::random().public_key();
        svc.create(&pubkey).await.unwrap();

        let quota = svc.resolve_quota(&pubkey).await.unwrap();
        assert!(quota.is_some());

        // Second call should hit cache and still return Some
        let quota2 = svc.resolve_quota(&pubkey).await.unwrap();
        assert!(quota2.is_some());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_patch_quota_invalidates_cache() {
        use crate::shared::quota::user_quota::QuotaOverride;
        use crate::shared::quota::UserQuotaPatch;

        let svc = service().await;
        let pubkey = Keypair::random().public_key();
        svc.create(&pubkey).await.unwrap();

        // Populate cache
        let before = svc.resolve_quota(&pubkey).await.unwrap().unwrap();
        assert!(before.storage_quota_mb.is_default());

        // Patch quota
        let patch = UserQuotaPatch {
            storage_quota_mb: Some(QuotaOverride::Value(42)),
            ..Default::default()
        };
        svc.patch_quota(&pubkey, &patch).await.unwrap();

        // Cache should be invalidated — next resolve must return the new value
        let after = svc.resolve_quota(&pubkey).await.unwrap().unwrap();
        assert_eq!(after.storage_quota_mb, QuotaOverride::Value(42));
    }

    /// Wait until some connection of `db` is blocked on a row lock.
    async fn wait_for_lock_waiter(db: &SqlDb) {
        for _ in 0..500 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(db.pool())
            .await
            .unwrap();
            if waiting > 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no connection ever waited on the user row");
    }

    /// A write finalizing while the delete starts: the delete waits for the
    /// write's user lock, then sees its entry and refuses.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn delete_account_waits_for_a_finalizing_write() {
        let context = crate::AppContext::test().await;
        let db = context.sql_db.clone();
        let pubkey = Keypair::random().public_key();
        let user = context.user_service.create(&pubkey).await.unwrap();

        let mut holder = db.pool().begin().await.unwrap();
        context
            .user_service
            .get_for_no_key_update(&pubkey, uexecutor!(holder))
            .await
            .unwrap();

        let svc = context.user_service.clone();
        let key = pubkey.clone();
        let delete = tokio::spawn(async move { svc.delete_account(&key).await });
        wait_for_lock_waiter(&db).await;

        let path = crate::shared::webdav::StoragePath::new("/pub/late.txt").unwrap();
        EntryRepository::create(
            user.id,
            &path,
            &pubky_common::crypto::Hash::from_bytes([0; 32]),
            1,
            "text/plain",
            uexecutor!(holder),
        )
        .await
        .unwrap();
        holder.commit().await.unwrap();

        let result = delete.await.unwrap();
        assert!(
            matches!(result, Err(DeleteAccountError::HasFiles)),
            "got {result:?}"
        );
        assert!(context.user_service.get(&pubkey).await.is_ok());
    }

    /// A write finalizing after the delete took the user lock: it waits, then
    /// finds no user and fails before publication, so no entry and no blob.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn write_after_delete_finds_no_user() {
        let context = crate::AppContext::test().await;
        let db = context.sql_db.clone();
        let pubkey = Keypair::random().public_key();
        let user = context.user_service.create(&pubkey).await.unwrap();

        // The same steps as `delete_account`, held open across the write.
        let mut holder = db.pool().begin().await.unwrap();
        UserRepository::get_for_update(&pubkey, uexecutor!(holder))
            .await
            .unwrap();

        let ctx = context.clone();
        let entry_path = crate::shared::webdav::EntryPath::new(
            pubkey.clone(),
            crate::shared::webdav::StoragePath::new("/pub/late.txt").unwrap(),
        );
        let path = entry_path.clone();
        let write = tokio::spawn(async move {
            ctx.file_service
                .write(&path, opendal::Buffer::from(vec![1u8; 10]))
                .await
        });
        wait_for_lock_waiter(&db).await;

        UserRepository::delete(user.id, uexecutor!(holder))
            .await
            .unwrap();
        holder.commit().await.unwrap();

        assert!(write.await.unwrap().is_err());
        let entries: i64 = sqlx::query_scalar("SELECT count(*) FROM entries")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(entries, 0);
        assert!(
            context.file_service.blob_length(&entry_path).await.is_err(),
            "the staged upload must not be published"
        );
    }
}
