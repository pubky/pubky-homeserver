use pubky_common::events::{EventCursor, EventType};
use sea_query::{
    Condition, Expr, ExprTrait, Func, Iden, Order, PostgresQueryBuilder, Query, SimpleExpr,
};
use sea_query_sqlx::SqlxBinder;
use sqlx::{postgres::PgRow, Row};
use time::PlainDateTime;

use crate::{
    constants::PUBLIC_ROOT,
    persistence::sql::{
        events::EventEntity,
        like_pattern,
        user::{UserIden, USER_TABLE},
        UnifiedExecutor,
    },
    shared::{effective_list_limit, timestamp, webdav::EntryPath},
};

use super::PathFilter;

pub const EVENT_TABLE: &str = "events";

/// Selects which events a cursor query returns, by storage-root visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventVisibility {
    /// Only public (`/pub/...`) events.
    Public,
    /// All events, includes `/priv/...` events.
    All,
}

/// Repository that handles all the queries regarding the EventEntity.
pub struct EventRepository;

impl EventRepository {
    /// Advisory lock ID used to serialize event inserts.
    /// Ensures auto-increment IDs are always committed in order.
    const EVENT_INSERT_LOCK_ID: i64 = 0x6576656e_74730000; // "events"

    /// How far the latest event's time may be ahead of the clock before a new
    /// event that repeats it is logged as a warning.
    const EVENT_TIME_AHEAD_OF_CLOCK_WARNING: time::Duration = time::Duration::minutes(1);

    /// Get the maximum event ID in the database.
    /// Returns 0 if no events exist.
    pub async fn get_max_id<'a>(executor: &mut UnifiedExecutor<'a>) -> Result<u64, sqlx::Error> {
        let (query, values) = Query::select()
            .expr(Expr::col((EVENT_TABLE, EventIden::Id)).max())
            .from(EVENT_TABLE)
            .build_sqlx(PostgresQueryBuilder);
        let con = executor.get_con().await?;
        let row: PgRow = sqlx::query_with(&query, values).fetch_one(con).await?;
        let max_id: Option<i64> = row.try_get(0)?;
        let max_id = max_id.unwrap_or(0);
        Ok(u64::try_from(max_id).unwrap_or(0))
    }

    /// Create a new event.
    /// The executor can either be db.pool() or a transaction. Only a transaction
    /// keeps event times in id order when events are created concurrently.
    pub async fn create<'a>(
        user_id: i32,
        event_type: EventType,
        path: &EntryPath,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<EventEntity, sqlx::Error> {
        // Event times never decrease as ids increase, which lets a client reading
        // newest-first stop at the first event older than the window it wants. The
        // clock alone does not give that: it is read before the wait for the insert
        // lock below, and it can be set back. So an event is never recorded as older
        // than the latest one. The cost is that after a clock that ran ahead, new
        // events repeat the latest time until the clock catches up.
        let latest_event_time = Query::select()
            .column(EventIden::CreatedAt)
            .from(EVENT_TABLE)
            .order_by(EventIden::Id, Order::Desc)
            .limit(1)
            .to_owned();
        let now = timestamp::now_naive_utc();
        let created_at = Func::greatest([
            Expr::val(now),
            SimpleExpr::SubQuery(None, Box::new(latest_event_time.into())),
        ]);
        let mut columns = vec![
            EventIden::Type,
            EventIden::User,
            EventIden::Path,
            EventIden::CreatedAt,
        ];
        let mut values = vec![
            SimpleExpr::Value(event_type.to_string().into()),
            SimpleExpr::Value(user_id.into()),
            SimpleExpr::Value(path.path().as_str().into()),
            created_at.into(),
        ];

        if let Some(hash) = event_type.content_hash() {
            columns.push(EventIden::ContentHash);
            values.push(SimpleExpr::Value(hash.as_bytes().to_vec().into()));
        }

        let statement = Query::insert()
            .into_table(EVENT_TABLE)
            .columns(columns)
            .values(values)
            .expect("Failed to build insert statement")
            .returning(Query::returning().columns([EventIden::Id, EventIden::CreatedAt]))
            .to_owned();

        let (query, values) = statement.build_sqlx(PostgresQueryBuilder);

        let con = executor.get_con().await?;

        // Serialize event creation so that auto-increment IDs are committed in
        // order. Without this, concurrent transactions can commit out of sequence
        // order, creating a window where a later ID is visible before an earlier
        // one, causing the poll-based event broadcaster to skip events.
        // It also means the latest event the insert reads is the one just before
        // it, which is what keeps event times in id order.
        // The lock is transaction-scoped and auto-releases on commit/rollback.
        // In autocommit mode (bare pool connection) the lock is harmless: the
        // implicit transaction covers the entire statement, so there is no
        // interleaving window to begin with. It is released before the insert
        // runs, though, so it does not order the times of concurrent inserts.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(Self::EVENT_INSERT_LOCK_ID)
            .execute(&mut *con)
            .await?;
        let ret_row: PgRow = sqlx::query_with(&query, values).fetch_one(con).await?;
        let event_id: i64 = ret_row.try_get(EventIden::Id.to_string().as_str())?;
        let created_at: PlainDateTime =
            ret_row.try_get(EventIden::CreatedAt.to_string().as_str())?;
        if created_at - now > Self::EVENT_TIME_AHEAD_OF_CLOCK_WARNING {
            // Nothing else tells an operator that an earlier event was recorded with
            // a clock that ran ahead, and that event times stand still until then.
            tracing::warn!(
                "Event {event_id} repeats the latest event time {created_at}, which is ahead of the clock ({now})"
            );
        }
        Ok(EventEntity {
            id: event_id as u64,
            user_id,
            user_pubkey: path.pubkey().clone(),
            event_type,
            path: path.clone(),
            created_at,
        })
    }

    /// Get a list of events with per-user cursors.
    /// The limit is the maximum total number of events to return across all users.
    /// The executor can either be db.pool() or a transaction.
    pub async fn get_by_user_cursors<'a>(
        user_cursors: Vec<(i32, Option<EventCursor>)>,
        limit: Option<u16>,
        reverse: bool,
        allowed_paths: &[PathFilter],
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<Vec<EventEntity>, sqlx::Error> {
        if user_cursors.is_empty() {
            return Ok(Vec::new());
        }

        // Build a UNION query for each user with their individual cursor
        // This ensures we get events after each user's last seen position
        let order = if reverse {
            sea_query::Order::Desc
        } else {
            sea_query::Order::Asc
        };

        let mut union_queries = Vec::new();

        for (user_id, cursor) in user_cursors {
            let mut statement = Query::select()
                .columns([
                    (EVENT_TABLE, EventIden::Id),
                    (EVENT_TABLE, EventIden::User),
                    (EVENT_TABLE, EventIden::Type),
                    (EVENT_TABLE, EventIden::Path),
                    (EVENT_TABLE, EventIden::CreatedAt),
                    (EVENT_TABLE, EventIden::ContentHash),
                ])
                .column((USER_TABLE, UserIden::PublicKey))
                .from(EVENT_TABLE)
                .left_join(
                    USER_TABLE,
                    Expr::col((EVENT_TABLE, EventIden::User))
                        .eq(Expr::col((USER_TABLE, UserIden::Id))),
                )
                .and_where(Expr::col((EVENT_TABLE, EventIden::User)).eq(user_id))
                .to_owned();

            // Restrict results to events whose path matches at least one
            // authorized path. The list is non-empty in practice (the route
            // defaults to `/pub/`), an empty list applies no path restriction.
            // Paths are stored without the user pubkey prefix
            // (e.g. "/pub/files/doc.txt").
            if !allowed_paths.is_empty() {
                let mut path_condition = Condition::any();
                for filter in allowed_paths {
                    path_condition = path_condition.add(filter.to_condition());
                }
                statement = statement.cond_where(path_condition).to_owned();
            }

            if let Some(cursor) = cursor {
                if reverse {
                    statement = statement
                        .and_where(Expr::col((EVENT_TABLE, EventIden::Id)).lt(cursor.id()))
                        .to_owned();
                } else {
                    statement = statement
                        .and_where(Expr::col((EVENT_TABLE, EventIden::Id)).gt(cursor.id()))
                        .to_owned();
                }
            }

            union_queries.push(statement);
        }

        // Combine all user queries with UNION ALL and wrap in subquery
        let mut combined_query = union_queries[0].clone();
        for query in union_queries.iter().skip(1) {
            combined_query = combined_query
                .union(sea_query::UnionType::All, query.clone())
                .to_owned();
        }

        // Wrap the UNION in a subquery and apply ordering and limit
        // This is necessary because we can't order UNION results directly
        let subquery_alias = sea_query::Alias::new("union_result");
        combined_query = Query::select()
            .from_subquery(combined_query, subquery_alias.clone())
            .column((subquery_alias.clone(), EventIden::Id))
            .column((subquery_alias.clone(), EventIden::User))
            .column((subquery_alias.clone(), EventIden::Type))
            .column((subquery_alias.clone(), EventIden::Path))
            .column((subquery_alias.clone(), EventIden::CreatedAt))
            .column((subquery_alias.clone(), EventIden::ContentHash))
            .column((subquery_alias.clone(), UserIden::PublicKey))
            .order_by((subquery_alias, EventIden::Id), order)
            .limit(effective_list_limit(limit) as u64)
            .to_owned();

        let (query, values) = combined_query.build_sqlx(PostgresQueryBuilder);
        let con = executor.get_con().await?;
        let events: Vec<EventEntity> = sqlx::query_as_with(&query, values).fetch_all(con).await?;
        Ok(events)
    }

    /// Get a list of events by the cursor.
    /// The limit is the maximum number of events to return.
    /// `visibility` selects which storage roots are returned (see [`EventVisibility`]).
    /// The executor can either be db.pool() or a transaction.
    pub async fn get_by_cursor<'a>(
        cursor: Option<EventCursor>,
        limit: Option<u16>,
        visibility: EventVisibility,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<Vec<EventEntity>, sqlx::Error> {
        let cursor = cursor.unwrap_or(EventCursor::new(0));
        let limit = effective_list_limit(limit);

        let mut statement = Query::select()
            .columns([
                (EVENT_TABLE, EventIden::Id),
                (EVENT_TABLE, EventIden::User),
                (EVENT_TABLE, EventIden::Type),
                (EVENT_TABLE, EventIden::Path),
                (EVENT_TABLE, EventIden::CreatedAt),
                (EVENT_TABLE, EventIden::ContentHash),
            ])
            .column((USER_TABLE, UserIden::PublicKey))
            .from(EVENT_TABLE)
            .left_join(
                USER_TABLE,
                Expr::col((EVENT_TABLE, EventIden::User)).eq(Expr::col((USER_TABLE, UserIden::Id))),
            )
            .and_where(Expr::col((EVENT_TABLE, EventIden::Id)).gt(cursor.id()))
            .order_by((EVENT_TABLE, EventIden::Id), Order::Asc)
            .limit(limit as u64)
            .to_owned();

        // `All` adds no predicate; `Public` restricts to the public root.
        if let EventVisibility::Public = visibility {
            statement = statement
                .and_where(
                    Expr::col((EVENT_TABLE, EventIden::Path))
                        .like(like_pattern::starts_with(PUBLIC_ROOT)),
                )
                .to_owned();
        }

        let (query, values) = statement.build_sqlx(PostgresQueryBuilder);
        let con = executor.get_con().await?;
        let events: Vec<EventEntity> = sqlx::query_as_with(&query, values).fetch_all(con).await?;
        Ok(events)
    }

    /// Get **all** events (public and private) by a single global cursor, with optional reverse,
    /// path, and user-id filters. `path_filters` is a union — an event is returned if it matches
    /// **any** of them (empty = no path restriction); each uses [`PathFilter`] file-vs-directory
    /// matching. Backs the admin events stream.
    pub async fn get_all_filtered_by_cursor<'a>(
        cursor: Option<EventCursor>,
        limit: Option<u16>,
        reverse: bool,
        path_filters: &[PathFilter],
        user_ids: Option<&[i32]>,
        executor: &mut UnifiedExecutor<'a>,
    ) -> Result<Vec<EventEntity>, sqlx::Error> {
        // An explicit empty user filter matches nothing; short-circuit before querying.
        if matches!(user_ids, Some(ids) if ids.is_empty()) {
            return Ok(Vec::new());
        }

        let limit = effective_list_limit(limit);
        let order = if reverse { Order::Desc } else { Order::Asc };

        let mut statement = Query::select()
            .columns([
                (EVENT_TABLE, EventIden::Id),
                (EVENT_TABLE, EventIden::User),
                (EVENT_TABLE, EventIden::Type),
                (EVENT_TABLE, EventIden::Path),
                (EVENT_TABLE, EventIden::CreatedAt),
                (EVENT_TABLE, EventIden::ContentHash),
            ])
            .column((USER_TABLE, UserIden::PublicKey))
            .from(EVENT_TABLE)
            .left_join(
                USER_TABLE,
                Expr::col((EVENT_TABLE, EventIden::User)).eq(Expr::col((USER_TABLE, UserIden::Id))),
            )
            .order_by((EVENT_TABLE, EventIden::Id), order)
            .limit(limit as u64)
            .to_owned();

        if let Some(cursor) = cursor {
            let id_col = Expr::col((EVENT_TABLE, EventIden::Id));
            statement = statement
                .and_where(if reverse {
                    id_col.lt(cursor.id())
                } else {
                    id_col.gt(cursor.id())
                })
                .to_owned();
        }

        // Union of path filters: an event matches if it satisfies ANY of them.
        if !path_filters.is_empty() {
            let mut path_condition = Condition::any();
            for filter in path_filters {
                path_condition = path_condition.add(filter.to_condition());
            }
            statement = statement.cond_where(path_condition).to_owned();
        }

        if let Some(ids) = user_ids {
            statement = statement
                .and_where(Expr::col((EVENT_TABLE, EventIden::User)).is_in(ids.iter().copied()))
                .to_owned();
        }

        let (query, values) = statement.build_sqlx(PostgresQueryBuilder);
        let con = executor.get_con().await?;
        let events: Vec<EventEntity> = sqlx::query_as_with(&query, values).fetch_all(con).await?;
        Ok(events)
    }
}

#[derive(Iden)]
pub enum EventIden {
    Id,
    Type,
    User,
    Path,
    CreatedAt,
    ContentHash,
}

#[cfg(test)]
mod tests {
    use pubky_common::crypto::{Hash, Keypair};

    use crate::{
        persistence::sql::SqlDb, services::user_service::UserService, shared::webdav::StoragePath,
    };

    use super::*;

    fn pf(s: &str) -> PathFilter {
        StoragePath::new(s).unwrap().into()
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_create_list_event() {
        let db = SqlDb::test().await;
        let user_service = UserService::new(db.clone());
        let user_pubkey = Keypair::random().public_key();

        // Create user
        let user = user_service.create(&user_pubkey).await.unwrap();

        // Create events
        for _ in 0..10 {
            let path = EntryPath::new(user_pubkey.clone(), StoragePath::new("/test").unwrap());
            let _ = EventRepository::create(
                user.id,
                EventType::Put {
                    content_hash: Hash::from_bytes([0; 32]),
                },
                &path,
                &mut db.pool().into(),
            )
            .await
            .unwrap();
        }

        // Test get events by cursor
        let events = EventRepository::get_by_cursor(
            Some(EventCursor::new(5)),
            Some(4),
            EventVisibility::All,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].id, 6);
        assert_eq!(events[0].user_id, user.id);
        assert_eq!(
            events[0].path,
            EntryPath::new(user_pubkey, StoragePath::new("/test").unwrap())
        );
        assert!(matches!(events[0].event_type, EventType::Put { .. }));
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_by_cursor_public_visibility_excludes_private() {
        let db = SqlDb::test().await;
        let user_service = UserService::new(db.clone());
        let user_pubkey = Keypair::random().public_key();
        let user = user_service.create(&user_pubkey).await.unwrap();

        // Interleave public, private, and look-alike roots that must NOT match
        // the `/pub/` prefix (`/public/...` and `/pub` without a trailing slash).
        let paths = [
            "/pub/a",       // 1: public
            "/priv/x",      // 2: private  -> excluded
            "/pub/b",       // 3: public
            "/public/evil", // 4: not the public root -> excluded
            "/priv/y",      // 5: private  -> excluded
            "/pub/c",       // 6: public
            "/pub",         // 7: bare root, not under `/pub/` -> excluded
        ];
        for p in paths {
            let path = EntryPath::new(user_pubkey.clone(), StoragePath::new(p).unwrap());
            EventRepository::create(
                user.id,
                EventType::Put {
                    content_hash: Hash::from_bytes([0; 32]),
                },
                &path,
                &mut db.pool().into(),
            )
            .await
            .unwrap();
        }

        // Public-only view: only the three `/pub/<scope>/...` events.
        let public = EventRepository::get_by_cursor(
            None,
            None,
            EventVisibility::Public,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let public_paths: Vec<&str> = public.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(public_paths, vec!["/pub/a", "/pub/b", "/pub/c"]);

        // The internal all-events view is unchanged (regression guard for the
        // broadcaster / quota / admin callers).
        let all =
            EventRepository::get_by_cursor(None, None, EventVisibility::All, &mut db.pool().into())
                .await
                .unwrap();
        assert_eq!(all.len(), 7);

        // Pagination stays correct across filtered-out private events: a limit of
        // 2 returns a full page (ids 1 and 3) and the next cursor resumes after it.
        let page = EventRepository::get_by_cursor(
            None,
            Some(2),
            EventVisibility::Public,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        assert_eq!(page.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1, 3]);
        let next = page.last().unwrap().cursor();
        let page = EventRepository::get_by_cursor(
            Some(next),
            Some(2),
            EventVisibility::Public,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        assert_eq!(page.iter().map(|e| e.id).collect::<Vec<_>>(), vec![6]);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_by_user_cursors_multi_path_union_and_boundaries() {
        let db = SqlDb::test().await;
        let user_service = UserService::new(db.clone());
        let user_pubkey = Keypair::random().public_key();
        let user = user_service.create(&user_pubkey).await.unwrap();

        // ids 1..=6
        let paths = [
            "/pub/a",           // 1 public
            "/priv/app/x",      // 2 under /priv/app/
            "/priv/app",        // 3 the file /priv/app itself
            "/priv/app-evil/y", // 4 sibling-prefix (must NOT match /priv/app/)
            "/priv/other/z",    // 5 other private scope
            "/pub/b",           // 6 public
        ];
        for p in paths {
            let path = EntryPath::new(user_pubkey.clone(), StoragePath::new(p).unwrap());
            EventRepository::create(
                user.id,
                EventType::Put {
                    content_hash: Hash::from_bytes([0; 32]),
                },
                &path,
                &mut db.pool().into(),
            )
            .await
            .unwrap();
        }

        // Union of `/pub/` (dir) and `/priv/app/` (dir): pub/a, priv/app/x,
        // pub/b. The dir filter must NOT match the parent file `/priv/app` nor
        // the sibling `/priv/app-evil/y`, and `/priv/other/z` is out of scope.
        let filters = vec![pf("/pub/"), pf("/priv/app/")];
        let events = EventRepository::get_by_user_cursors(
            vec![(user.id, None)],
            None,
            false,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/pub/a", "/priv/app/x", "/pub/b"]);

        // A file filter matches only the exact file, not its would-be children.
        let filters = vec![pf("/priv/app")];
        let events = EventRepository::get_by_user_cursors(
            vec![(user.id, None)],
            None,
            false,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/priv/app"]);

        // Reverse ordering over the `/pub/` filter.
        let filters = vec![pf("/pub/")];
        let events = EventRepository::get_by_user_cursors(
            vec![(user.id, None)],
            None,
            true,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/pub/b", "/pub/a"]);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_by_user_cursors_escapes_like_metacharacters() {
        let db = SqlDb::test().await;
        let user_service = UserService::new(db.clone());
        let user_pubkey = Keypair::random().public_key();
        let user = user_service.create(&user_pubkey).await.unwrap();

        for p in ["/priv/a_b/x", "/priv/axb/y", "/priv/a%/m", "/priv/apct/n"] {
            let path = EntryPath::new(user_pubkey.clone(), StoragePath::new(p).unwrap());
            EventRepository::create(
                user.id,
                EventType::Put {
                    content_hash: Hash::from_bytes([0; 32]),
                },
                &path,
                &mut db.pool().into(),
            )
            .await
            .unwrap();
        }

        // `_` must be matched literally: `/priv/a_b/` matches `a_b` but not `axb`.
        let filters = vec![pf("/priv/a_b/")];
        let events = EventRepository::get_by_user_cursors(
            vec![(user.id, None)],
            None,
            false,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/priv/a_b/x"]);

        // `%` must be matched literally: `/priv/a%/` matches `a%` but not `apct`.
        let filters = vec![pf("/priv/a%/")];
        let events = EventRepository::get_by_user_cursors(
            vec![(user.id, None)],
            None,
            false,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/priv/a%/m"]);
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn test_get_by_user_cursors_multi_user_public_filter_excludes_private() {
        let db = SqlDb::test().await;
        let user_service = UserService::new(db.clone());
        let ka = Keypair::random().public_key();
        let kb = Keypair::random().public_key();
        let ua = user_service.create(&ka).await.unwrap();
        let ub = user_service.create(&kb).await.unwrap();

        for (k, uid) in [(&ka, ua.id), (&kb, ub.id)] {
            for p in ["/pub/x", "/priv/secret"] {
                let path = EntryPath::new(k.clone(), StoragePath::new(p).unwrap());
                EventRepository::create(
                    uid,
                    EventType::Put {
                        content_hash: Hash::from_bytes([0; 32]),
                    },
                    &path,
                    &mut db.pool().into(),
                )
                .await
                .unwrap();
            }
        }

        // Public filter across two users returns both users' `/pub/x` and
        // never their `/priv/secret`.
        let filters = vec![pf("/pub/")];
        let events = EventRepository::get_by_user_cursors(
            vec![(ua.id, None), (ub.id, None)],
            None,
            false,
            &filters,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        let got: Vec<&str> = events.iter().map(|e| e.path.path().as_str()).collect();
        assert_eq!(got, vec!["/pub/x", "/pub/x"]);
        assert!(events
            .iter()
            .all(|e| !e.path.path().as_str().starts_with("/priv/")));
    }

    /// A clock set back, or read before a wait for the insert lock, must not
    /// give a later event an earlier time.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn event_time_never_precedes_the_latest_event() {
        let db = SqlDb::test().await;
        let user_pubkey = Keypair::random().public_key();
        let user = UserService::new(db.clone())
            .create(&user_pubkey)
            .await
            .unwrap();
        let path = EntryPath::new(user_pubkey, StoragePath::new("/pub/file").unwrap());

        let first =
            EventRepository::create(user.id, EventType::Delete, &path, &mut db.pool().into())
                .await
                .unwrap();
        let ahead_of_the_clock = first.created_at + time::Duration::hours(1);
        sqlx::query("UPDATE events SET created_at = $1 WHERE id = $2")
            .bind(ahead_of_the_clock)
            .bind(first.id as i64)
            .execute(db.pool())
            .await
            .unwrap();

        let second =
            EventRepository::create(user.id, EventType::Delete, &path, &mut db.pool().into())
                .await
                .unwrap();

        assert_eq!(second.created_at, ahead_of_the_clock);
        let stored = EventRepository::get_by_cursor(
            Some(first.cursor()),
            None,
            EventVisibility::All,
            &mut db.pool().into(),
        )
        .await
        .unwrap();
        assert_eq!(stored, vec![second]);
    }

    /// Production inserts run in transactions, where the clock is read before the
    /// wait for the insert lock and the event before it commits during that wait.
    #[tokio::test]
    #[pubky_test_utils::test]
    async fn event_time_follows_an_event_committed_during_the_lock_wait() {
        let db = SqlDb::test().await;
        let user_pubkey = Keypair::random().public_key();
        let user = UserService::new(db.clone())
            .create(&user_pubkey)
            .await
            .unwrap();
        let path = EntryPath::new(user_pubkey, StoragePath::new("/pub/file").unwrap());

        let mut first_tx = db.pool().begin().await.unwrap();
        let first = EventRepository::create(
            user.id,
            EventType::Delete,
            &path,
            &mut UnifiedExecutor::from_tx(&mut first_tx),
        )
        .await
        .unwrap();
        let ahead_of_the_clock = first.created_at + time::Duration::hours(1);
        sqlx::query("UPDATE events SET created_at = $1 WHERE id = $2")
            .bind(ahead_of_the_clock)
            .bind(first.id as i64)
            .execute(&mut *first_tx)
            .await
            .unwrap();

        let second = tokio::spawn({
            let db = db.clone();
            async move {
                let mut second_tx = db.pool().begin().await.unwrap();
                let second = EventRepository::create(
                    user.id,
                    EventType::Delete,
                    &path,
                    &mut UnifiedExecutor::from_tx(&mut second_tx),
                )
                .await
                .unwrap();
                second_tx.commit().await.unwrap();
                second
            }
        });
        // Let the second insert reach the lock the first transaction holds.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!second.is_finished());
        first_tx.commit().await.unwrap();

        assert_eq!(second.await.unwrap().created_at, ahead_of_the_clock);
    }
}
