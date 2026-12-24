//! Let HTTP/1 clients hear a response that is sent before their upload is read.
//!
//! When a response is sent with the request body unread, for example when a
//! `PUT` is rejected before its upload is read, hyper closes the HTTP/1
//! connection unless the rest of the body has already arrived. That fails the
//! client in two ways:
//!
//! - A client still sending the body gets a write error and may never read
//!   the response.
//! - hyper decides to close after writing the response head, so the response
//!   doesn't say so. A client that had sent the whole body reuses the
//!   connection, and its next request is lost on it.
//!
//! hyper keeps reading a request body for as long as something holds it, also
//! after the response. So this middleware holds on to an unread body and
//! discards it in the background, which lets the client finish its upload,
//! read the response and reuse the connection. Where it can't promise to
//! discard the whole body, it adds `Connection: close` to the response, which
//! tells the client not to reuse the connection.

use std::{
    future::poll_fn,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{ready, Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{
        header::{CONNECTION, EXPECT},
        HeaderValue, StatusCode, Version,
    },
    middleware::{self, Next},
    response::Response,
    Router,
};
use http_body::{Frame, SizeHint};
use tokio::time::timeout;

/// The most unread body discarded for one request. A larger body is discarded
/// up to here, which gives the client time to read the response before the
/// connection closes.
const DISCARD_BYTE_LIMIT: u64 = 16 * 1024 * 1024;

/// How long discarding waits for more of a body, so that a client that stops
/// sending can't hold its connection open. Shorter than the wait for an
/// accepted upload, because nothing is lost when a refused one is cut off.
const DISCARD_IDLE_LIMIT: Duration = Duration::from_secs(5);

/// Discard the request body that an HTTP/1 response of `router` leaves unread,
/// and add `Connection: close` to the response unless the whole body is sure
/// to be discarded.
pub(crate) fn with_unread_body_discarded(router: Router) -> Router {
    router.layer(middleware::from_fn(discard_unread_body))
}

async fn discard_unread_body(request: Request, next: Next) -> Response {
    // HTTP/2 ends only the stream, which the client survives.
    if request.version() > Version::HTTP_11 {
        return next.run(request).await;
    }
    // No body, so nothing can be left unread.
    if request.body().is_end_stream() {
        return next.run(request).await;
    }

    // Reading the body of such a request is what asks the client to send it.
    let awaits_continue = request.headers().contains_key(EXPECT);
    let (parts, body) = request.into_parts();
    let body = RequestBody::shared(body);
    let tracked = Body::new(TrackedBody(Arc::clone(&body)));
    let mut response = next.run(Request::from_parts(parts, tracked)).await;
    if lock(&body).read_to_end {
        return response;
    }

    // A rate-limited client must not get to upload anyway.
    let discards = !awaits_continue && response.status() != StatusCode::TOO_MANY_REQUESTS;
    // A body of unknown length may turn out to exceed the limit.
    let unread = lock(&body).inner.size_hint().upper();
    let discards_all = discards && unread.is_some_and(|unread| unread <= DISCARD_BYTE_LIMIT);
    if discards {
        tokio::spawn(discard(body));
    }
    if !discards_all {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// Read `body` and drop what it yields, until its end or a limit. Dropping
/// the body at a limit makes hyper close the connection.
async fn discard(body: Arc<Mutex<RequestBody>>) {
    let mut discarded = 0;
    while discarded <= DISCARD_BYTE_LIMIT {
        let next_frame = poll_fn(|cx| lock(&body).poll_frame(cx));
        match timeout(DISCARD_IDLE_LIMIT, next_frame).await {
            Ok(Some(Ok(frame))) => {
                discarded += frame.data_ref().map_or(0, |data| data.len() as u64);
            }
            Ok(Some(Err(_)) | None) | Err(_) => return,
        }
    }
}

/// A panic while the body is polled poisons the lock. The body is still safe
/// to poll or drop after that, so the poison is ignored.
fn lock(body: &Mutex<RequestBody>) -> MutexGuard<'_, RequestBody> {
    body.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request body and whether it has been read to the end.
struct RequestBody {
    inner: Body,
    read_to_end: bool,
}

impl RequestBody {
    fn shared(body: Body) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            inner: body,
            read_to_end: false,
        }))
    }

    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        // A body of known length ends with its last frame; a chunked one only
        // when the read after it finds nothing.
        if frame.is_none() || self.inner.is_end_stream() {
            self.read_to_end = true;
        }
        Poll::Ready(frame)
    }
}

/// The handler's side of a [`RequestBody`], which the middleware can still
/// read once the handler has dropped this.
struct TrackedBody(Arc<Mutex<RequestBody>>);

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        lock(&self.0).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        lock(&self.0).inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        lock(&self.0).inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use axum::{body::to_bytes, http::Method, routing::put};
    use futures_util::{stream, StreamExt};
    use http_body_util::BodyExt;
    use tokio::time::Instant;
    use tower::ServiceExt;

    use super::*;

    const MEBIBYTE: usize = 1024 * 1024;

    fn router() -> Router {
        let router = Router::new()
            .route("/read", put(|body: Bytes| async move { body }))
            .route("/unread", put(|| async { StatusCode::UNAUTHORIZED }))
            .route(
                "/read-in-part",
                put(|body: Body| async move {
                    body.into_data_stream().next().await;
                    StatusCode::PAYLOAD_TOO_LARGE
                }),
            )
            .route(
                "/rate-limited",
                put(|| async { StatusCode::TOO_MANY_REQUESTS }),
            );
        with_unread_body_discarded(router)
    }

    /// A body of unknown length made of `chunks` chunks of one mebibyte.
    fn chunked_body(chunks: usize) -> Body {
        let chunk = Bytes::from(vec![0; MEBIBYTE]);
        Body::from_stream(stream::iter(0..chunks).map(move |_| Ok::<_, Infallible>(chunk.clone())))
    }

    fn stalled_body() -> Body {
        Body::from_stream(stream::pending::<Result<Bytes, Infallible>>())
    }

    /// A body of three small chunks, and how many of them have been read.
    fn counted_body() -> (Body, Arc<AtomicUsize>) {
        let read = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&read);
        let chunks = stream::iter(0..3).map(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            Ok::<_, Infallible>("chunk")
        });
        (Body::from_stream(chunks), read)
    }

    /// Let the background task that discards a body run until it has to wait.
    async fn let_discard_run() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    fn request(path: &str, body: Body) -> Request {
        Request::builder()
            .method(Method::PUT)
            .uri(path)
            .body(body)
            .unwrap()
    }

    async fn closes_connection(request: Request) -> bool {
        let response = router().oneshot(request).await.unwrap();
        response
            .headers()
            .get(CONNECTION)
            .is_some_and(|v| v == "close")
    }

    #[tokio::test]
    async fn unread_body_within_the_limit_keeps_the_connection() {
        assert!(!closes_connection(request("/unread", Body::from("hello"))).await);
    }

    #[tokio::test]
    async fn unread_body_not_sure_to_be_discarded_closes_the_connection() {
        let over_the_limit = usize::try_from(DISCARD_BYTE_LIMIT).unwrap() + 1;
        for body in [Body::from(vec![0; over_the_limit]), chunked_body(1)] {
            assert!(closes_connection(request("/unread", body)).await);
        }
    }

    #[tokio::test]
    async fn body_read_in_part_is_discarded_to_its_end() {
        let (body, read) = counted_body();
        assert!(closes_connection(request("/read-in-part", body)).await);
        let_discard_run().await;
        assert_eq!(read.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn rate_limited_body_is_not_read() {
        let (body, read) = counted_body();
        assert!(closes_connection(request("/rate-limited", body)).await);
        let_discard_run().await;
        assert_eq!(read.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn body_awaiting_continue_is_not_read() {
        let (body, read) = counted_body();
        let mut request = request("/unread", body);
        let expect = HeaderValue::from_static("100-continue");
        request.headers_mut().insert(EXPECT, expect);
        assert!(closes_connection(request).await);
        let_discard_run().await;
        assert_eq!(read.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn read_body_keeps_the_connection() {
        for body in [Body::from("hello"), chunked_body(1)] {
            let response = router().oneshot(request("/read", body)).await.unwrap();
            assert!(!response.headers().contains_key(CONNECTION));
            let echoed = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert!(!echoed.is_empty());
        }
    }

    #[tokio::test]
    async fn http2_body_is_left_alone() {
        let mut request = request("/unread", chunked_body(1));
        *request.version_mut() = Version::HTTP_2;
        assert!(!closes_connection(request).await);
    }

    #[tokio::test(start_paused = true)]
    async fn response_does_not_wait_for_the_body() {
        let start = Instant::now();
        assert!(closes_connection(request("/unread", stalled_body())).await);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn discard_reads_a_body_to_its_end() {
        for body in [Body::from(vec![0; MEBIBYTE]), chunked_body(16)] {
            let body = RequestBody::shared(body);
            discard(Arc::clone(&body)).await;
            assert!(lock(&body).read_to_end);
        }
    }

    #[tokio::test]
    async fn discard_stops_at_the_byte_limit() {
        let body = RequestBody::shared(chunked_body(32));
        discard(Arc::clone(&body)).await;
        assert!(!lock(&body).read_to_end);
        let unread = std::mem::take(&mut lock(&body).inner);
        let unread = to_bytes(unread, usize::MAX).await.unwrap();
        assert_eq!(unread.len(), 15 * MEBIBYTE);
    }

    #[tokio::test(start_paused = true)]
    async fn discard_stops_when_the_body_stalls() {
        let start = Instant::now();
        discard(RequestBody::shared(stalled_body())).await;
        assert_eq!(start.elapsed(), DISCARD_IDLE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn discard_outlasts_a_slow_body() {
        let chunks = stream::iter(0..20).then(|_| async {
            tokio::time::sleep(DISCARD_IDLE_LIMIT / 2).await;
            Ok::<_, Infallible>("chunk")
        });
        let body = RequestBody::shared(Body::from_stream(chunks));
        discard(Arc::clone(&body)).await;
        assert!(lock(&body).read_to_end);
    }

    #[tokio::test]
    async fn tracked_body_reports_the_inner_size_and_end() {
        let body = RequestBody::shared(Body::from("hello"));
        let mut tracked = TrackedBody(Arc::clone(&body));
        assert_eq!(tracked.size_hint().exact(), Some(5));
        assert!(!tracked.is_end_stream());

        tracked.frame().await.unwrap().unwrap();
        assert!(tracked.is_end_stream());
        assert!(lock(&body).read_to_end);
    }
}
