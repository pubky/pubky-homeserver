use super::{diagnostic_url, parse_retry_after, read_json_body, read_response_body};
use crate::{
    Error, PubkyHttpClient,
    errors::{RequestError, RequestErrorKind},
};
use reqwest::{Response, StatusCode};
use std::{fmt::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
};
use url::Url;

#[test]
fn diagnostic_url_only_keeps_the_masked_signup_parameter() {
    let mut url = Url::parse("https://example.com/path?other=secret#fragment").unwrap();
    assert_eq!(diagnostic_url(&url).as_str(), "https://example.com/path");

    url.query_pairs_mut().append_pair("signup_token", "a&b=c");
    assert_eq!(
        diagnostic_url(&url).as_str(),
        "https://example.com/path?signup_token=REDACTED"
    );
}

fn client(limit: Option<usize>) -> PubkyHttpClient {
    let mut builder = PubkyHttpClient::builder();
    builder.isolated_pkarr_test();
    if let Some(limit) = limit {
        builder.max_error_body_bytes(limit);
    }
    builder.build().unwrap()
}

/// Server side of a [`serve_response`] connection.
///
/// The body is written in the background, so the client can read it while it
/// is sent. Writing it before returning would deadlock once the body outgrows
/// the loopback socket buffers. Holding this value keeps the connection open;
/// dropping it closes the connection after the body is written.
pub(crate) struct ServedConnection(JoinHandle<TcpStream>);

impl ServedConnection {
    /// Waits until the whole body is written, then returns the server socket.
    pub(crate) async fn into_socket(self) -> TcpStream {
        self.0.await.unwrap()
    }
}

// Keep the server socket alive after returning headers/body. Tests decide when
// EOF happens, so a response reader cannot pass by waiting for the whole body.
pub(crate) async fn serve_response(
    status: u16,
    framing: &str,
    body: &[u8],
) -> (Response, ServedConnection) {
    let listener_socket = TcpSocket::new_v4().unwrap();
    // Limit buffering so Linux also exercises backpressure on large bodies.
    // Linux doubles this requested size to account for kernel overhead.
    listener_socket.set_send_buffer_size(64 * 1024).unwrap();
    listener_socket
        .bind("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let listener = listener_socket.listen(1).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = reqwest::Client::new();
    let send = client.get(url).send();
    let serve = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        loop {
            let byte = socket.read_u8().await.unwrap();
            request.push(byte);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(request.len() < 16 * 1024);
        }
        socket
            .write_all(format!("HTTP/1.1 {status} Test\r\n{framing}\r\n").as_bytes())
            .await
            .unwrap();
        socket
    };
    let (response, mut socket) =
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(send, serve) })
            .await
            .expect("serve_response must return before the client consumes the body");
    let body = body.to_vec();
    let connection = ServedConnection(tokio::spawn(async move {
        socket.write_all(&body).await.unwrap();
        socket
    }));
    (response.unwrap(), connection)
}

async fn server_error(response: Response, client: PubkyHttpClient) -> (StatusCode, String) {
    let error = tokio::time::timeout(Duration::from_secs(2), client.check_http_status(response))
        .await
        .expect("status handling must not wait for the rest of an oversized body")
        .unwrap_err();
    let Error::Request(RequestError::Server {
        status, message, ..
    }) = error
    else {
        panic!("unexpected error: {error:?}");
    };
    (status, message)
}

#[tokio::test]
async fn request_categories_preserve_transport_causes() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let invalid = client.get("not a URL").build().unwrap_err();
    assert_eq!(
        RequestErrorKind::from_transport(&invalid),
        RequestErrorKind::InvalidRequest
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let refused = client
        .get(format!("http://{address}/"))
        .send()
        .await
        .unwrap_err();
    assert_eq!(
        RequestErrorKind::from_transport(&refused),
        RequestErrorKind::Connection
    );

    // A TLS handshake that fails before any certificate is checked, here
    // against a plain-HTTP listener, is still a connection failure.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request = client.get(format!("https://{address}/")).send();
    let (error, _socket) = tokio::join!(request, async {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
        socket
    });
    assert_eq!(
        RequestErrorKind::from_transport(&error.unwrap_err()),
        RequestErrorKind::Connection
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request = client.get(format!("http://{address}/")).send();
    let (error, accepted) = tokio::join!(request, listener.accept());
    let _socket = accepted.unwrap();
    assert_eq!(
        RequestErrorKind::from_transport(&error.unwrap_err()),
        RequestErrorKind::Timeout
    );

    let (response, socket) = serve_response(200, "Content-Length: 10\r\n", b"x").await;
    drop(socket);
    let error = response.bytes().await.unwrap_err();
    assert_eq!(
        RequestErrorKind::from_transport(&error),
        RequestErrorKind::Decode
    );
}

#[tokio::test]
async fn oversized_error_stops_before_eof() {
    let body = format!("1001\r\n{}\r\n", "x".repeat(4097));
    let (response, _connection) =
        serve_response(500, "Transfer-Encoding: chunked\r\n", body.as_bytes()).await;
    let (status, message) = server_error(response, client(None)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        format!(
            "{}\n[response body truncated at 4096 bytes]",
            "x".repeat(4096)
        )
    );
}

#[tokio::test]
async fn error_body_limits_follow_client_configuration() {
    for setting in [None, Some(16), Some(8192)] {
        let client = client(setting);
        let limit = setting.unwrap_or(4096);
        for size in [0, 3, limit - 1, limit, limit + 1] {
            let body = vec![b'x'; size];
            let (response, _connection) =
                serve_response(429, &format!("Content-Length: {size}\r\n"), &body).await;
            let (status, message) = server_error(response, client.clone()).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            let mut expected = "x".repeat(size.min(limit));
            if size > limit {
                write!(expected, "\n[response body truncated at {limit} bytes]").unwrap();
            }
            assert_eq!(message, expected, "limit {limit}, body size {size}");
        }
    }
}

#[tokio::test]
async fn clients_keep_independent_limits_when_cloned() {
    let small = client(Some(3));
    let larger = client(Some(5));
    for (client, limit) in [(small.clone(), 3), (larger, 5), (small, 3)] {
        let (response, _connection) =
            serve_response(500, "Content-Length: 10\r\n", b"xxxxxxxxxx").await;
        let (_, message) = server_error(response, client).await;
        assert_eq!(
            message,
            format!(
                "{}\n[response body truncated at {limit} bytes]",
                "x".repeat(limit)
            )
        );
    }
}

#[tokio::test]
async fn zero_limit_does_not_wait_for_error_bodies() {
    for (status, reason) in [
        (404, "Not Found"),
        (410, "Gone"),
        (500, "Internal Server Error"),
        (599, "Unknown Error"),
    ] {
        let (response, _connection) =
            serve_response(status, "Content-Length: 1000000000\r\n", b"").await;
        let (actual, message) = server_error(response, client(Some(0))).await;
        assert_eq!(actual.as_u16(), status);
        assert_eq!(message, reason);
    }
}

#[tokio::test]
async fn large_limit_does_not_require_a_large_allocation() {
    let (response, _connection) = serve_response(500, "Content-Length: 5\r\n", b"short").await;
    let (_, message) = server_error(response, client(Some(usize::MAX))).await;
    assert_eq!(message, "short");
}

#[tokio::test]
async fn error_limit_is_independent_of_framing_and_chunk_boundaries() {
    for framing in ["", "Content-Length: 1000000000000\r\n"] {
        let (response, _connection) = serve_response(503, framing, &vec![b'x'; 4097]).await;
        let (_, message) = server_error(response, client(None)).await;
        assert_eq!(
            message,
            format!(
                "{}\n[response body truncated at 4096 bytes]",
                "x".repeat(4096)
            )
        );
    }

    let (response, connection) = serve_response(500, "Transfer-Encoding: chunked\r\n", b"").await;
    let mut socket = connection.into_socket().await;
    let read = tokio::spawn(server_error(response, client(None)));
    for _ in 0..4096 {
        socket.write_all(b"1\r\nx\r\n").await.unwrap();
    }
    // Reaching the limit alone is not truncation; the next byte proves overflow.
    socket.write_all(b"1\r\ny\r\n").await.unwrap();
    let (_, message) = read.await.unwrap();
    assert_eq!(
        message,
        format!(
            "{}\n[response body truncated at 4096 bytes]",
            "x".repeat(4096)
        )
    );
}

#[tokio::test]
async fn checked_success_does_not_consume_the_body() {
    let (response, connection) = serve_response(200, "Content-Length: 5\r\n", b"").await;
    let mut socket = connection.into_socket().await;
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        client(Some(0)).check_http_status(response),
    )
    .await
    .unwrap()
    .unwrap();
    socket.write_all(b"hello").await.unwrap();
    assert_eq!(response.text().await.unwrap(), "hello");
}

#[tokio::test]
async fn error_text_decoding_and_read_failure() {
    for (body, expected) in [
        (b"\xef\xbb\xbfhello".as_slice(), "hello"),
        (b"\xef\xbb\xbf", ""),
        ("hello\u{FEFF}".as_bytes(), "hello\u{FEFF}"),
        (b"bad\xfftext", "bad\u{fffd}text"),
        ("caf\u{e9}".as_bytes(), "caf\u{e9}"),
    ] {
        let (response, _connection) =
            serve_response(400, &format!("Content-Length: {}\r\n", body.len()), body).await;
        let (_, message) = server_error(response, client(None)).await;
        assert_eq!(message, expected);
    }
    let mut body = vec![b'x'; 4095];
    body.extend_from_slice("\u{20ac}".as_bytes());
    let (response, _connection) =
        serve_response(400, &format!("Content-Length: {}\r\n", body.len()), &body).await;
    let (_, message) = server_error(response, client(None)).await;
    assert_eq!(
        message,
        format!(
            "{}\u{fffd}\n[response body truncated at 4096 bytes]",
            "x".repeat(4095)
        )
    );

    for (status, fallback) in [(500, "Internal Server Error"), (599, "Unknown Error")] {
        let (response, connection) =
            serve_response(status, "Content-Length: 100\r\n", b"partial").await;
        drop(connection);
        let (actual, message) = server_error(response, client(None)).await;
        assert_eq!(actual.as_u16(), status);
        assert_eq!(message, fallback);
    }
}

#[tokio::test]
async fn small_head_does_not_protect_against_oversized_get_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        for method in ["HEAD", "GET"] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
                assert!(request.len() < 16 * 1024);
            }
            assert!(request.starts_with(method.as_bytes()));
            if method == "HEAD" {
                socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
            } else {
                socket.write_all(format!("HTTP/1.1 500 Error\r\nTransfer-Encoding: chunked\r\n\r\n1001\r\n{}\r\n", "x".repeat(4097)).as_bytes()).await.unwrap();
                return socket; // Withhold EOF until the checked GET has returned.
            }
        }
        unreachable!()
    });
    let http = reqwest::Client::new();
    let head = http.head(&url).send().await.unwrap();
    assert_eq!(head.headers()["content-length"], "16");
    let response = http.get(&url).send().await.unwrap();
    let _socket = peer.await.unwrap();
    let (status, message) = server_error(response, client(None)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        message,
        format!(
            "{}\n[response body truncated at 4096 bytes]",
            "x".repeat(4096)
        )
    );
}

#[tokio::test]
async fn json_bodies_are_bounded_then_decoded() {
    let body = b"[1, 2]";
    let (response, _connection) =
        serve_response(200, &format!("Content-Length: {}\r\n", body.len()), body).await;
    let numbers: Vec<u32> = read_json_body(response, 16, "numbers").await.unwrap();
    assert_eq!(numbers, vec![1, 2]);

    let (response, _connection) = serve_response(200, "Content-Length: 17\r\n", b"").await;
    let error = read_json_body::<Vec<u32>>(response, 16, "numbers")
        .await
        .unwrap_err();
    let Error::Request(RequestError::Oversized { limit, label }) = error else {
        panic!("unexpected error: {error:?}");
    };
    assert_eq!((limit, label.as_str()), (16, "numbers"));

    let body = b"nope";
    let (response, _connection) =
        serve_response(200, &format!("Content-Length: {}\r\n", body.len()), body).await;
    let error = read_json_body::<Vec<u32>>(response, 16, "numbers")
        .await
        .unwrap_err();
    let Error::Request(RequestError::DecodeJson { message }) = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(message.starts_with("decoding numbers: "));
}

#[tokio::test]
async fn body_limit_is_inclusive_under_both_framings() {
    const LIMIT: usize = 16;
    for size in [0, LIMIT - 1, LIMIT, LIMIT + 1] {
        let body = vec![b'x'; size];
        let mut chunked = Vec::new();
        if size > 0 {
            chunked.extend_from_slice(format!("{size:x}\r\n").as_bytes());
            chunked.extend_from_slice(&body);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        for (framing, wire) in [
            (format!("Content-Length: {size}\r\n"), body.as_slice()),
            (
                "Transfer-Encoding: chunked\r\n".to_string(),
                chunked.as_slice(),
            ),
        ] {
            let (response, _connection) = serve_response(200, &framing, wire).await;
            let result = read_response_body(response, LIMIT, "body").await;
            if size <= LIMIT {
                assert_eq!(result.unwrap(), body, "{framing} size {size}");
            } else {
                assert!(
                    matches!(
                        result,
                        Err(Error::Request(RequestError::Oversized { limit: LIMIT, .. }))
                    ),
                    "{framing} size {size}"
                );
            }
        }
    }
}

#[test]
fn retry_after_accepts_only_delta_seconds() {
    for (value, expected) in [
        ("7", Some(7)),
        ("0", Some(0)),
        (" 7\t", Some(7)),
        ("18446744073709551615", Some(u64::MAX)),
        ("18446744073709551616", None),
        ("", None),
        ("+7", None),
        ("-1", None),
        ("1.5", None),
        ("7, 8", None),
        ("\u{0663}", None),
        ("Wed, 21 Oct 2015 07:28:00 GMT", None),
    ] {
        assert_eq!(
            parse_retry_after(value),
            expected.map(Duration::from_secs),
            "{value:?}"
        );
    }
}

#[tokio::test]
async fn server_errors_keep_retry_after() {
    for (status, headers, expected) in [
        (429, "Retry-After: 7\r\n", Some(7)),
        (503, "Retry-After: 2\r\n", Some(2)),
        (429, "", None),
        (429, "Retry-After: soon\r\n", None),
        (429, "Retry-After: 7\r\nRetry-After: 8\r\n", None),
    ] {
        let (response, _connection) =
            serve_response(status, &format!("{headers}Content-Length: 0\r\n"), b"").await;
        let error = client(None).check_http_status(response).await.unwrap_err();
        let expected = expected.map(Duration::from_secs);
        assert!(
            matches!(&error, Error::Request(error @ RequestError::Server { .. }) if error.retry_after() == expected),
            "{headers:?}: {error:?}"
        );
    }
}
