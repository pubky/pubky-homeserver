use async_trait::async_trait;
use sqlx::Transaction;

use crate::persistence::sql::migration::MigrationTrait;

/// Records grant IDs a user revoked before the homeserver first saw them.
///
/// Keyed by user, so one user's revocation never affects another user's grant
/// with the same client-chosen ID. Reads of a grant's revocation state join
/// this table, so a grant first used after its ID was revoked is still revoked.
/// Rows are kept, because the homeserver can't know when an unseen grant expires.
pub struct M20261201CreateGrantRevocationsMigration;

#[async_trait]
impl MigrationTrait for M20261201CreateGrantRevocationsMigration {
    async fn up(&self, tx: &mut Transaction<'static, sqlx::Postgres>) -> anyhow::Result<()> {
        sqlx::query(
            r#"CREATE TABLE grant_revocations (
                "user" INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
                grant_id VARCHAR(36) NOT NULL,
                revoked_at BIGINT NOT NULL,
                PRIMARY KEY ("user", grant_id)
            )"#,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    fn name(&self) -> &str {
        "m20261201_create_grant_revocations"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::sql::{
        migrations::{
            M20250806CreateUserMigration, M20260325CreateGrantSessionsMigration,
            M20261103AddGrantDelegationMigration,
        },
        migrator::Migrator,
        SqlDb,
    };
    use pubky_common::crypto::Keypair;

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn existing_grants_stay_active_and_revocations_are_per_user() {
        let db = SqlDb::test_without_migrations().await;
        let migrator = Migrator::new(&db);
        migrator
            .run_migrations(vec![
                Box::new(M20250806CreateUserMigration),
                Box::new(M20260325CreateGrantSessionsMigration),
                Box::new(M20261103AddGrantDelegationMigration),
            ])
            .await
            .unwrap();
        let new_user = || async {
            sqlx::query_scalar::<_, i32>("INSERT INTO users (public_key) VALUES ($1) RETURNING id")
                .bind(Keypair::random().public_key().z32())
                .fetch_one(db.pool())
                .await
                .unwrap()
        };
        let user_id = new_user().await;
        sqlx::query(
            r#"INSERT INTO grants (id, "user", client_id, client_cnf_key, capabilities, issued_at, expires_at)
               VALUES ('old', $1, 'old.app', 'key', '/:rw', 1, 2)"#,
        )
        .bind(user_id)
        .execute(db.pool())
        .await
        .unwrap();

        migrator
            .run_migrations(vec![Box::new(M20261201CreateGrantRevocationsMigration)])
            .await
            .unwrap();

        let revoked_at: Option<i64> =
            sqlx::query_scalar("SELECT revoked_at FROM grants WHERE id = 'old'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(revoked_at, None);

        // The same ID can be recorded once per user, and a user's rows go with it.
        let other_user_id = new_user().await;
        for user in [user_id, user_id, other_user_id] {
            sqlx::query(
                r#"INSERT INTO grant_revocations ("user", grant_id, revoked_at) VALUES ($1, 'unseen', 1)
                   ON CONFLICT DO NOTHING"#,
            )
            .bind(user)
            .execute(db.pool())
            .await
            .unwrap();
        }
        let count = || async {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM grant_revocations")
                .fetch_one(db.pool())
                .await
                .unwrap()
        };
        assert_eq!(count().await, 2);
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(other_user_id)
            .execute(db.pool())
            .await
            .unwrap();
        assert_eq!(count().await, 1);
    }
}
