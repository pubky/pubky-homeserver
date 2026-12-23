//! Tell HTTP/1 clients when a response ends their connection.
//!
//! When a response is sent with the request body unread, for example when a
//! `PUT` is rejected before its upload is read, hyper closes the HTTP/1
//! connection unless the rest of the body has already arrived. It decides that
//! after writing the response head, so the response doesn't say so. A client
//! that had already sent the whole body then reuses the connection, and its
//! next request is lost on it.
//!
//! The middleware can't tell which way hyper will decide, so it closes the
//! connection in both cases.

use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::Request,
    http::{header::CONNECTION, HeaderValue, Version},
    middleware::{self, Next},
    response::Response,
    Router,
};
use http_body::{Frame, SizeHint};

/// Add `Connection: close` to every HTTP/1 response of `router` that is sent
/// while its request body is unread.
pub(crate) fn with_close_after_unread_body(router: Router) -> Router {
    router.layer(middleware::from_fn(close_after_unread_body))
}

async fn close_after_unread_body(request: Request, next: Next) -> Response {
    // HTTP/2 ends only the stream, and forbids the header.
    if request.version() > Version::HTTP_11 {
        return next.run(request).await;
    }
    // No body, so nothing can be left unread.
    if request.body().is_end_stream() {
        return next.run(request).await;
    }

    let read_to_end = Arc::new(AtomicBool::new(false));
    let request = request.map(|body| {
        Body::new(TrackedBody {
            inner: body,
            read_to_end: Arc::clone(&read_to_end),
        })
    });
    let mut response = next.run(request).await;
    if !read_to_end.load(Ordering::Relaxed) {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// A request body that records when it has been read to the end.
struct TrackedBody {
    inner: Body,
    read_to_end: Arc<AtomicBool>,
}

impl HttpBody for TrackedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        // A body of known length ends with its last frame; a chunked one only
        // when the read after it finds nothing.
        if frame.is_none() || self.inner.is_end_stream() {
            self.read_to_end.store(true, Ordering::Relaxed);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use axum::{
        body::to_bytes,
        http::{Method, StatusCode},
        routing::put,
    };
    use futures_util::stream;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    fn router() -> Router {
        let router = Router::new()
            .route("/read", put(|body: Bytes| async move { body }))
            .route("/unread", put(|| async { StatusCode::UNAUTHORIZED }));
        with_close_after_unread_body(router)
    }

    fn chunked_body() -> Body {
        Body::from_stream(stream::iter([Ok::<_, Infallible>("hello")]))
    }

    async fn respond(path: &str, version: Version, body: Body) -> Response {
        let request = Request::builder()
            .method(Method::PUT)
            .uri(path)
            .version(version)
            .body(body)
            .unwrap();
        router().oneshot(request).await.unwrap()
    }

    fn closes_connection(response: &Response) -> bool {
        response
            .headers()
            .get(CONNECTION)
            .is_some_and(|v| v == "close")
    }

    #[tokio::test]
    async fn unread_body_closes_the_connection() {
        for body in [Body::from("hello"), chunked_body()] {
            let response = respond("/unread", Version::HTTP_11, body).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(closes_connection(&response));
        }
    }

    #[tokio::test]
    async fn read_body_keeps_the_connection() {
        for body in [Body::from("hello"), chunked_body()] {
            let response = respond("/read", Version::HTTP_11, body).await;
            assert!(!closes_connection(&response));
            let echoed = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&echoed[..], b"hello");
        }
    }

    #[tokio::test]
    async fn empty_body_keeps_the_connection() {
        let response = respond("/unread", Version::HTTP_11, Body::empty()).await;
        assert!(!closes_connection(&response));
    }

    #[tokio::test]
    async fn http2_responses_never_carry_the_header() {
        let response = respond("/unread", Version::HTTP_2, Body::from("hello")).await;
        assert!(!closes_connection(&response));
    }

    #[tokio::test]
    async fn tracked_body_reports_the_inner_size_and_end() {
        let mut body = TrackedBody {
            inner: Body::from("hello"),
            read_to_end: Arc::default(),
        };
        assert_eq!(body.size_hint().exact(), Some(5));
        assert!(!body.is_end_stream());

        body.frame().await.unwrap().unwrap();
        assert!(body.is_end_stream());
        assert!(body.read_to_end.load(Ordering::Relaxed));
    }
}
