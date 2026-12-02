use async_trait::async_trait;
use sqlx::Transaction;

use crate::persistence::sql::migration::MigrationTrait;

const INDEX_NAME: &str = "idx_events_user_id";

/// Lets an event stream read one user's next page of events in id order.
///
/// `idx_events_user_path_id` orders a user's events by path before id, so the
/// per-user stream query had to read and sort everything after the cursor to
/// return one page. With this index each user's branch of that query stops
/// after a page; the older index still serves a narrow path filter over a long
/// history. Which of the two the planner picks depends on the data; that was
/// checked by hand on a 3M-event table, for active users and recent joiners,
/// with and without a path filter.
pub struct M20261202EventsUserIdIndexMigration;

#[async_trait]
impl MigrationTrait for M20261202EventsUserIdIndexMigration {
    async fn up(&self, tx: &mut Transaction<'static, sqlx::Postgres>) -> anyhow::Result<()> {
        sqlx::query(&format!(
            r#"CREATE INDEX {INDEX_NAME} ON events ("user", id)"#
        ))
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    fn name(&self) -> &str {
        "m20261202_events_user_id_index"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::sql::{
        migrations::{M20250806CreateUserMigration, M20250814CreateEventMigration},
        migrator::Migrator,
        SqlDb,
    };

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_creates_the_user_id_index() {
        let db = SqlDb::test_without_migrations().await;
        Migrator::new(&db)
            .run_migrations(vec![
                Box::new(M20250806CreateUserMigration),
                Box::new(M20250814CreateEventMigration),
                Box::new(M20261202EventsUserIdIndexMigration),
            ])
            .await
            .expect("Should run successfully");

        let definition: String =
            sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE indexname = $1")
                .bind(INDEX_NAME)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert!(
            definition.ends_with(r#"ON public.events USING btree ("user", id)"#),
            "unexpected index: {definition}"
        );
    }
}
