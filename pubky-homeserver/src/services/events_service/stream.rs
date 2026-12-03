//! The two-phase event stream shared by the client and admin routes: replay
//! history from the database in batches, then (in live mode) tail the
//! broadcast channel. A request resumes in one of two shapes
//! ([`StreamCursor`]); the routes differ only in whether the credential is
//! re-checked while the stream is open ([`StreamGuard`]).

use std::{
    collections::HashMap,
    future::{self, Future},
    time::Instant,
};

use futures_util::Stream;
use tokio::sync::broadcast;

use super::{EventsService, Mode};
use crate::{
    observability::ConnectionGuard,
    persistence::sql::events::{EventCursor, EventEntity, PathFilter},
};

/// Re-checks a stream's credential while the stream is open. The client stream
/// binds private subscriptions to a session; the admin stream has nothing to
/// re-check.
pub(crate) trait StreamGuard: Send + 'static {
    /// Whether the stream may continue. Called before each batch and each event.
    fn is_valid(&mut self) -> impl Future<Output = bool> + Send;

    /// Waits for the next credential signal, then returns the check that must
    /// complete once this future has won a `select!`. Keeping the slow part in
    /// the returned future stops a ready event from cancelling it.
    fn next_check(&mut self) -> impl Future<Output = impl Future<Output = bool> + Send> + Send;
}

/// A guard for streams with nothing to re-check.
pub(crate) struct NoGuard;

impl StreamGuard for NoGuard {
    fn is_valid(&mut self) -> impl Future<Output = bool> + Send {
        future::ready(true)
    }

    fn next_check(&mut self) -> impl Future<Output = impl Future<Output = bool> + Send> + Send {
        future::pending::<future::Ready<bool>>()
    }
}

/// Where a stream has got to, in the two shapes a request resumes from.
pub(crate) enum StreamCursor {
    /// Only these users, each resuming from its own cursor.
    PerUser(HashMap<i32, Option<EventCursor>>),
    /// One cursor over the whole feed, optionally restricted to some users
    /// (`None` = every user).
    Global {
        last: Option<EventCursor>,
        user_ids: Option<Vec<i32>>,
    },
}

impl StreamCursor {
    /// The next batch of history after this cursor.
    async fn fetch(
        &self,
        service: &EventsService,
        limit: Option<u16>,
        reverse: bool,
        paths: &[PathFilter],
    ) -> Result<Vec<EventEntity>, sqlx::Error> {
        match self {
            Self::PerUser(cursors) => {
                let user_cursors = cursors.iter().map(|(id, cursor)| (*id, *cursor)).collect();
                service
                    .get_by_user_cursors(user_cursors, limit, reverse, paths)
                    .await
            }
            Self::Global { last, user_ids } => {
                service
                    .get_all_events(*last, limit, reverse, paths, user_ids.as_deref())
                    .await
            }
        }
    }

    /// Record an event as sent so the live tail does not repeat it.
    fn advance(&mut self, event: &EventEntity) {
        match self {
            Self::PerUser(cursors) => {
                cursors.insert(event.user_id, Some(event.cursor()));
            }
            Self::Global { last, .. } => *last = Some(event.cursor()),
        }
    }

    /// Whether a live broadcast event belongs in this stream: from a streamed
    /// user, not already sent, and under `paths` (empty = every path).
    fn accepts_live(&self, event: &EventEntity, paths: &[PathFilter]) -> bool {
        let last = match self {
            Self::PerUser(cursors) => match cursors.get(&event.user_id) {
                Some(last) => *last,
                None => return false,
            },
            Self::Global { last, user_ids } => {
                if user_ids
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(&event.user_id))
                {
                    return false;
                }
                *last
            }
        };
        if last.is_some_and(|last| event.cursor() <= last) {
            return false;
        }
        let path = event.path.path();
        paths.is_empty() || paths.iter().any(|filter| filter.matches(path.as_str()))
    }
}

/// A resolved stream request: the route has mapped `user=` keys to ids and
/// authorized the path filters.
pub(crate) struct EventStreamFilter {
    pub cursor: StreamCursor,
    /// Path filters (union). Empty = every path.
    pub paths: Vec<PathFilter>,
    pub mode: Mode,
    /// Maximum total events to send before closing.
    pub limit: Option<u16>,
}

impl EventsService {
    /// Replay history after the filter's cursor in batches, then tail the
    /// broadcast channel in live mode. Closes after `limit` events, when caught
    /// up in batch mode, when the guard fails, when the client falls behind the
    /// channel, or when the service closes its live streams. A failed history
    /// query is yielded as the last item, so the caller can fail the response
    /// instead of ending it as if the feed had run out. Yields domain
    /// [`EventEntity`]s for the caller to frame (e.g. SSE); visibility is the
    /// caller's path filters.
    pub(crate) fn stream(
        &self,
        filter: EventStreamFilter,
        mut guard: impl StreamGuard,
    ) -> impl Stream<Item = Result<EventEntity, sqlx::Error>> {
        let service = self.clone();
        let half_capacity = self.channel_capacity() / 2;
        let EventStreamFilter {
            mut cursor,
            paths,
            mode,
            limit,
        } = filter;
        let reverse = mode.reverse();
        let live = mode.live();
        let metrics = self.metrics().clone();

        async_stream::stream! {
            // Connection metrics on any exit path.
            let _connection = ConnectionGuard::new(metrics.clone());
            // Subscribe before the first query so events committed during replay are buffered.
            let mut rx = service.subscribe();
            let mut total_sent: usize = 0;

            // Phase 1: replay history.
            loop {
                if !guard.is_valid().await {
                    return;
                }
                // Drain buffered events; this or a later query covers them.
                while rx.try_recv().is_ok() {}

                // Only fetch the events still owed under `limit`; the per-event
                // check below returns before `total_sent` can reach it.
                let batch_limit = limit.map(|max| max - total_sent as u16);

                let query_start = Instant::now();
                let events = match cursor.fetch(&service, batch_limit, reverse, &paths).await {
                    Ok(events) => events,
                    Err(e) => {
                        // A clean end here would read as "no more events", and a
                        // client paging through history would stop early. The
                        // error makes the response fail, so the client retries
                        // from its last cursor.
                        tracing::error!("Database error while fetching events: {}", e);
                        yield Err(e);
                        return;
                    }
                };
                metrics.record_event_stream_db_query(query_start.elapsed().as_millis());

                // An empty batch means everything up to the cursor has been replayed.
                let caught_up = events.is_empty();
                for event in events {
                    if !guard.is_valid().await {
                        return;
                    }
                    cursor.advance(&event);
                    yield Ok(event);
                    total_sent += 1;
                    if limit.is_some_and(|max| total_sent >= max as usize) {
                        return;
                    }
                }
                if caught_up {
                    if !live {
                        return;
                    }
                    break;
                }
            }

            // Phase 2: live tail.
            if live {
                loop {
                    // Wait outside the `match`: the pending check borrows the
                    // guard, which the event arm needs again.
                    let received = tokio::select! {
                        biased;
                        () = service.live_streams_closed() => return,
                        check = guard.next_check() => {
                            if !check.await {
                                return;
                            }
                            continue;
                        }
                        received = rx.recv() => received,
                    };
                    match received {
                        Ok(event) => {
                            // Early warning of a slow client.
                            if rx.len() >= half_capacity {
                                metrics.record_broadcast_half_full();
                            }
                            if !cursor.accepts_live(&event, &paths) {
                                continue;
                            }
                            // `next_check` waits on a timer set when the wait
                            // began, so it can miss an expiry after the wall
                            // clock steps forward. Check again before sending.
                            if !guard.is_valid().await {
                                return;
                            }
                            cursor.advance(&event);
                            yield Ok(event);
                            total_sent += 1;
                            if limit.is_some_and(|max| total_sent >= max as usize) {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            metrics.record_broadcast_lagged();
                            tracing::warn!(
                                "Slow client detected: broadcast channel lagged by {} events. Closing connection.",
                                skipped
                            );
                            return;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    use futures_util::StreamExt;
    use pubky_common::crypto::Keypair;
    use tokio::time::timeout;

    use super::*;
    use crate::{
        observability::Metrics,
        persistence::sql::{events::EventType, SqlDb},
        shared::webdav::{EntryPath, StoragePath},
    };

    /// A guard that never signals, so only `is_valid` can close the stream.
    struct SilentGuard(Arc<AtomicBool>);

    impl StreamGuard for SilentGuard {
        fn is_valid(&mut self) -> impl Future<Output = bool> + Send {
            future::ready(self.0.load(Ordering::Relaxed))
        }

        fn next_check(&mut self) -> impl Future<Output = impl Future<Output = bool> + Send> + Send {
            future::pending::<future::Ready<bool>>()
        }
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn live_event_is_not_sent_once_the_guard_is_invalid() {
        let service = EventsService::new(SqlDb::test().await, Metrics::new().unwrap(), 100);
        let valid = Arc::new(AtomicBool::new(true));
        let mut stream = Box::pin(service.stream(
            EventStreamFilter {
                cursor: StreamCursor::PerUser(HashMap::from([(1, None)])),
                paths: public(),
                mode: Mode::ForwardLive,
                limit: None,
            },
            SilentGuard(valid.clone()),
        ));

        // Finish the empty replay, so the events below arrive live.
        assert!(timeout(Duration::from_millis(100), stream.next())
            .await
            .is_err());

        service.broadcast_event(event(1, 1, "/pub/a"));
        assert_eq!(stream.next().await.unwrap().unwrap().id, 1);

        valid.store(false, Ordering::Relaxed);
        service.broadcast_event(event(1, 2, "/pub/b"));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn live_stream_ends_when_the_service_closes_its_live_streams() {
        let service = EventsService::new(SqlDb::test().await, Metrics::new().unwrap(), 100);
        let mut stream = Box::pin(service.stream(
            EventStreamFilter {
                cursor: StreamCursor::PerUser(HashMap::from([(1, None)])),
                paths: public(),
                mode: Mode::ForwardLive,
                limit: None,
            },
            NoGuard,
        ));

        // Finish the empty replay, so the stream is waiting for live events.
        assert!(timeout(Duration::from_millis(100), stream.next())
            .await
            .is_err());

        service.close_live_streams();

        let end = timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("a closed live stream should end");
        assert!(end.is_none());
    }

    #[tokio::test]
    #[pubky_test_utils::test]
    async fn failed_history_query_is_yielded_before_the_stream_ends() {
        let db = SqlDb::test().await;
        let service = EventsService::new(db.clone(), Metrics::new().unwrap(), 100);
        db.pool().close().await;

        let mut stream = Box::pin(service.stream(
            EventStreamFilter {
                cursor: StreamCursor::Global {
                    last: None,
                    user_ids: None,
                },
                paths: public(),
                mode: Mode::Forward,
                limit: None,
            },
            NoGuard,
        ));
        assert!(matches!(stream.next().await, Some(Err(_))));
        assert!(stream.next().await.is_none());
    }

    fn event(user_id: i32, id: u64, path: &str) -> EventEntity {
        let user_pubkey = Keypair::random().public_key();
        EventEntity {
            id,
            user_id,
            user_pubkey: user_pubkey.clone(),
            event_type: EventType::Delete,
            path: EntryPath::new(user_pubkey, StoragePath::new(path).unwrap()),
            created_at: time::UtcDateTime::UNIX_EPOCH.date().midnight(),
        }
    }

    fn public() -> Vec<PathFilter> {
        vec![StoragePath::new("/pub/").unwrap().into()]
    }

    #[test]
    fn per_user_accepts_streamed_users_after_their_cursor_under_paths() {
        let cursor =
            StreamCursor::PerUser(HashMap::from([(1, Some(EventCursor::new(10))), (2, None)]));
        assert!(!cursor.accepts_live(&event(1, 10, "/pub/a"), &public()));
        assert!(cursor.accepts_live(&event(1, 11, "/pub/a"), &public()));
        assert!(cursor.accepts_live(&event(2, 1, "/pub/a"), &public()));
        assert!(!cursor.accepts_live(&event(3, 99, "/pub/a"), &public()));
        assert!(!cursor.accepts_live(&event(2, 1, "/priv/a"), &public()));
    }

    #[test]
    fn global_accepts_after_last_cursor_within_user_filter() {
        let filtered = StreamCursor::Global {
            last: Some(EventCursor::new(5)),
            user_ids: Some(vec![1]),
        };
        assert!(!filtered.accepts_live(&event(1, 5, "/priv/a"), &[]));
        assert!(filtered.accepts_live(&event(1, 6, "/priv/a"), &[]));
        assert!(!filtered.accepts_live(&event(2, 6, "/priv/a"), &[]));

        let firehose = StreamCursor::Global {
            last: None,
            user_ids: None,
        };
        assert!(firehose.accepts_live(&event(2, 1, "/priv/a"), &[]));
        assert!(!firehose.accepts_live(&event(2, 1, "/priv/a"), &public()));
    }

    #[test]
    fn advance_records_the_sent_event() {
        let mut per_user = StreamCursor::PerUser(HashMap::from([(1, None)]));
        per_user.advance(&event(1, 7, "/pub/a"));
        assert!(!per_user.accepts_live(&event(1, 7, "/pub/a"), &public()));
        assert!(per_user.accepts_live(&event(1, 8, "/pub/a"), &public()));

        let mut global = StreamCursor::Global {
            last: None,
            user_ids: None,
        };
        global.advance(&event(1, 7, "/pub/a"));
        assert!(!global.accepts_live(&event(2, 7, "/pub/a"), &[]));
        assert!(global.accepts_live(&event(2, 8, "/pub/a"), &[]));
    }
}
