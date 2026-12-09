use async_trait::async_trait;
use sqlx::{Postgres, Transaction};

use crate::persistence::sql::migration::MigrationTrait;

/// An app may sign out before its parent or child has been registered.
/// Its proof revokes only that child under the signed parent and user.
pub struct M20261202CreateChildGrantRevocationsMigration;

#[async_trait]
impl MigrationTrait for M20261202CreateChildGrantRevocationsMigration {
    async fn up(&self, tx: &mut Transaction<'static, Postgres>) -> anyhow::Result<()> {
        sqlx::query(
            r#"CREATE TABLE child_grant_revocations (
                "user" INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
                parent_id VARCHAR(36) NOT NULL,
                grant_id VARCHAR(36) NOT NULL,
                revoked_at BIGINT NOT NULL,
                PRIMARY KEY ("user", parent_id, grant_id)
            )"#,
        )
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            r#"CREATE INDEX idx_grants_active_user_id ON grants ("user", id COLLATE "C")
               WHERE revoked_at IS NULL"#,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    fn name(&self) -> &str {
        "m20261202_create_child_grant_revocations"
    }
}
