//! One WebDAV endpoint, shared by the admin and client servers.
//!
//! Both servers put `dav-server` in front of an OpenDAL operator at `/dav`.
//! What differs between them is policy — who may call, over which slice of
//! storage, and whether writes are allowed — and that stays at the call site:
//! each server authenticates its own way, scopes an operator to what the
//! caller may see, and hands it here as a [`DavEndpoint`]. Everything the two
//! endpoints must agree on lives in this module, so they cannot drift: how the
//! handler is built, which verbs a share answers, and how `OPTIONS` is told
//! apart from a CORS preflight.
//!
//! dav-server was written for trusted callers, so the endpoint also guards it:
//! [`DavEndpoint::handle`] screens each request before dav-server parses it,
//! and [`router`] turns a panic into a `500`. The screen is an allowance, not
//! a list of known attacks: a request body must fit a [`BodyBudget`], and a
//! read-only share drops the headers a read has no use for.
//!
//! A server assembles its endpoint from [`router`] for the routes and its own
//! middleware around them. The client server adds [`with_cors`] outermost. The
//! admin server has no CORS: it refuses any request with an `Origin`.
//!
//! | | admin | client |
//! |---|---|---|
//! | auth | Basic `admin:<password>`, in its handler | none |
//! | operator | `admin_operator`, every drive | app operator scoped to `{key}/pub/` |
//! | access | `ReadWrite`, `FakeLs` | `ReadOnly` |
//!
//! The client endpoint is off unless `[drive] webdav` is set. The admin
//! one has no switch of its own: it comes and goes with the whole admin server.
//!
//! # Why `dav-server` with `OpendalFs`
//!
//! Storage policy lives in the OpenDAL layer stack, so the stock adapter
//! inherits it and the admin operator is covered by the same code. Only file
//! reads and folder listings are replaced, see
//! [`DavFs`](super::dav_fs::DavFs). Whether writes stay on `dav-server` at all
//! is open; see
//! <https://github.com/pubky/pubky-homeserver/issues/656>.
use std::{error::Error, time::Duration};

use axum::{
    body::{self, Body, Bytes},
    extract::{Request, State},
    handler::Handler,
    http::{header, uri::InvalidUri, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self as axum_middleware, Next},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use dav_server::{davpath::DavPath, fakels::FakeLs, DavHandler, DavMethodSet};
use http_body_util::LengthLimitError;
use opendal::Operator;
use pubky_common::url_encode_path;
use tower_http::catch_panic::CatchPanicLayer;
use xml::reader::{EventReader, ParserConfig, XmlEvent};

use super::dav_fs::{exceeds_listing_cap, DavFs, LISTING_CAP};

/// URL prefix stripped before a path is resolved against storage.
const DAV_PREFIX: &str = "/dav";

/// The axum routes for a `/dav` endpoint: the root, and everything beneath
/// it. Two because a catch-all must match at least one character, and `/dav/`
/// itself is the storage root an operator lists.
const DAV_ROOT_ROUTE: &str = "/dav/";
const DAV_ROUTE: &str = "/dav/{*path}";

/// The header a client reads to learn what the share supports.
const DAV_COMPLIANCE_HEADER: &str = "dav";

/// What a read-only share reports in `DAV:` — compliance class 1, no locking.
///
/// dav-server claims `1,2,3` unconditionally, whether or not a lock system is
/// attached, so the header is rewritten. Class 2 would tell Finder the share
/// takes locks, and it would then try to mount writable.
const READ_ONLY_DAV_CLASSES: &str = "1";

/// What a folder on a read-only share answers to: it can be probed and
/// listed, but there is no index page to `GET`.
const READ_ONLY_COLLECTION_ALLOW: &str = "OPTIONS, PROPFIND";

/// A header dav-server reads for its own test suite. With it present,
/// `PROPFIND` honours `Depth: infinity` instead of refusing it, so it is
/// removed from every request.
const LITMUS_HEADER: &str = "x-litmus";

/// How much of a tree a `PROPFIND` lists.
const DEPTH_HEADER: &str = "depth";

/// The WebDAV `If` header: lock tokens and ETags a write is conditional on.
/// dav-server stats storage once per ETag it names, with no limit on their
/// number, so a read-only share, which has no use for it, removes it.
const IF_HEADER: &str = "if";

/// What a request body may contain for dav-server to be allowed to parse it.
///
/// dav-server builds an XML tree from every body except a `PUT` or `PATCH`
/// upload. The tree is built recursively, and each element keeps a copy of
/// every namespace in scope, so the work grows with depth and with elements
/// times namespaces. Capping each of those bounds what any body can cost: at
/// worst, about `elements` copies of the body.
#[derive(Clone, Copy, Debug)]
struct BodyBudget {
    /// The body's size. Past it the answer is `413`.
    bytes: usize,
    /// How deep elements may nest.
    depth: usize,
    /// How many elements the body may hold.
    elements: usize,
    /// How many namespace mappings may be in scope on one element, counting
    /// the three XML always defines.
    namespaces: usize,
}

/// A `PROPFIND` body, the only one a read-only share parses: a list of
/// property names, three deep. File managers and sync clients send well under
/// 2 KiB, around twenty elements and four namespaces.
const READ_ONLY_BODY_BUDGET: BodyBudget = BodyBudget {
    bytes: 8 * 1024,
    depth: 8,
    elements: 128,
    namespaces: 16,
};

/// A read-write share also takes `PROPPATCH` and `LOCK`, whose bodies carry
/// values a client chose. The size is dav-server's own limit.
const READ_WRITE_BODY_BUDGET: BodyBudget = BodyBudget {
    bytes: 64 * 1024,
    depth: 16,
    elements: 512,
    namespaces: 32,
};

/// How long a client may take to send a request body, uploads aside. Past it
/// the answer is `408`. The largest is 64 KiB, so only a stalled client or one
/// holding the request open on purpose takes this long.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a browser may cache a preflight result.
const PREFLIGHT_MAX_AGE: &str = "600";

/// Response headers a browser client has to be able to read. Without `dav`
/// here a client cannot detect compliance; without `lock-token` it cannot
/// unlock; without `content-range` it cannot resume a download.
const EXPOSE_HEADERS: &str = "dav, allow, etag, last-modified, content-length, content-type, \
                              content-range, accept-ranges, lock-token, ms-author-via";

/// What a share lets its callers do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DavAccess {
    /// `GET`, `HEAD`, `OPTIONS` and `PROPFIND`. Any other WebDAV verb is
    /// `405`; a verb dav-server does not know at all is `501`.
    ///
    /// The share reports `DAV: 1`, and a bare `OPTIONS` lists only those
    /// verbs in `Allow`. Between them, that is what tells a file manager to
    /// mount it read-only rather than report it broken.
    ///
    /// Folders have no directory index: a `GET` on one is `405`. Listing is
    /// `PROPFIND`'s job, so that is the one verb an operator has to rate
    /// limit. An index page would do the same work through another.
    ReadOnly,
    /// Every WebDAV verb, with the `LOCK` handshake macOS needs before it will
    /// mount writable. The locks are [`FakeLs`]: well-formed tokens that lock
    /// nothing.
    ReadWrite,
}

impl DavAccess {
    /// The verbs served, as dav-server and the `Allow` header both name them.
    /// One list, so what is refused and what is advertised cannot disagree.
    fn methods(self) -> &'static [&'static str] {
        match self {
            Self::ReadOnly => &["OPTIONS", "GET", "HEAD", "PROPFIND"],
            Self::ReadWrite => &[
                "OPTIONS",
                "GET",
                "HEAD",
                "PROPFIND",
                "PROPPATCH",
                "PUT",
                "PATCH",
                "DELETE",
                "MKCOL",
                "COPY",
                "MOVE",
                "LOCK",
                "UNLOCK",
            ],
        }
    }

    /// The most entries a folder may hold and still be listed. Only a share
    /// anyone can read has one: the admin password already buys every other
    /// request the backend takes, and its root folder names every drive.
    fn listing_cap(self) -> Option<usize> {
        match self {
            Self::ReadOnly => Some(LISTING_CAP),
            Self::ReadWrite => None,
        }
    }

    /// Whether the share serves `method` at all.
    pub(crate) fn allows(self, method: &Method) -> bool {
        self.methods().contains(&method.as_str())
    }

    fn method_set(self) -> DavMethodSet {
        DavMethodSet::from_vec(self.methods().to_vec())
            .expect("every verb listed is one dav-server knows")
    }

    fn allow_header(self) -> HeaderValue {
        HeaderValue::from_str(&self.methods().join(", "))
            .expect("verb names are valid header characters")
    }

    fn body_budget(self) -> BodyBudget {
        match self {
            Self::ReadOnly => READ_ONLY_BODY_BUDGET,
            Self::ReadWrite => READ_WRITE_BODY_BUDGET,
        }
    }
}

/// Mount `handler` at `/dav/` and everything beneath it. A panic in the
/// handler is answered with `500`.
pub(crate) fn router<H, T, S>(handler: H) -> Router<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(DAV_ROOT_ROUTE, any(handler.clone()))
        .route(DAV_ROUTE, any(handler))
        // dav-server's header parsers can panic on malformed input. Answer
        // `500` rather than drop the connection.
        .layer(CatchPanicLayer::new())
}

/// The URL at which a [`DavEndpoint`] serves the object `key`, with or
/// without a leading slash.
///
/// dav-server resolves a request's URL itself. A caller that has checked a
/// path sets the request's URL to this before handing it over, so the path
/// served is the one it checked and not a second reading of what was sent.
pub(crate) fn uri_of(key: &str) -> Result<Uri, InvalidUri> {
    let key = url_encode_path(key.trim_start_matches('/'));
    format!("{DAV_PREFIX}/{key}").parse()
}

/// Wrap a server's `/dav` routes in the endpoint's own CORS.
///
/// This goes outermost, around whatever middleware the server puts on the
/// routes, so a preflight is answered before any of it runs and a refusal
/// from any of it reaches a browser readable.
///
/// A server merges the result *beside* its other routes, not under its
/// blanket `CorsLayer`: that layer answers every `OPTIONS` itself, which
/// strips the `DAV:` header a file manager reads before it will mount
/// anything. The CORS here answers only real preflights and lets a bare
/// `OPTIONS` through to dav-server.
pub(crate) fn with_cors<S>(dav_routes: Router<S>, access: DavAccess) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    dav_routes.layer(axum_middleware::from_fn_with_state(access, cors))
}

/// `dav-server` over an operator that has already been scoped to what the
/// caller may see.
#[derive(Clone)]
pub(crate) struct DavEndpoint {
    handler: DavHandler,
    access: DavAccess,
    operator: Operator,
}

impl DavEndpoint {
    /// Only [`DAV_PREFIX`] is stripped from the URL, so whatever follows it
    /// is resolved as an object key on `operator` unchanged. A caller that
    /// wants to confine the share does so by scoping the operator.
    pub(crate) fn new(operator: Operator, access: DavAccess) -> Self {
        let builder = DavHandler::builder()
            .filesystem(DavFs::new(operator.clone(), access.listing_cap()))
            .strip_prefix(DAV_PREFIX)
            // Refuses anything else with 405, and keeps a bare OPTIONS from
            // offering MKCOL, PUT and LOCK on an unmapped path.
            .methods(access.method_set());
        let builder = match access {
            // No index page on the anonymous share: it lists a folder as
            // PROPFIND does, but through a verb that neither a PROPFIND rate
            // limit nor the listing cap ever sees.
            DavAccess::ReadOnly => builder.autoindex(false),
            DavAccess::ReadWrite => builder.autoindex(true).locksystem(FakeLs::new()),
        };
        Self {
            handler: builder.build_handler(),
            access,
            operator,
        }
    }

    /// Screen `req`, serve it, then correct two headers dav-server gets wrong.
    ///
    /// A request that fails [`screen`] never reaches dav-server.
    ///
    /// Its 405 carries no `Allow`, which RFC 7231 requires and a file manager
    /// reads to decide the share is read-only rather than broken. And its
    /// `DAV:` claims locking whether or not a lock system is attached.
    pub(crate) async fn handle(&self, req: Request<Body>) -> Response {
        let method = req.method().clone();
        let req = match screen(req, self.access).await {
            Ok(req) => req,
            Err(status) => return status.into_response(),
        };
        // Refused here because dav-server cannot refuse it: see `dav_fs`.
        if let (Some(cap), Some(path)) = (self.access.listing_cap(), listed_path(&req)) {
            match exceeds_listing_cap(&self.operator, &path, cap).await {
                Ok(false) => {}
                Ok(true) => return StatusCode::INSUFFICIENT_STORAGE.into_response(),
                Err(error) => {
                    tracing::warn!(%error, "Refused a /dav listing: the folder could not be counted");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
        }
        let mut response = self.handler.handle(req).await.into_response();

        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            if !self.access.allows(&method) {
                // The share refused the verb: say what it does take.
                response
                    .headers_mut()
                    .insert(header::ALLOW, self.access.allow_header());
            } else if self.access == DavAccess::ReadOnly {
                // The share takes the verb but this resource does not. On a
                // read-only share that is a GET or HEAD of a folder, which
                // has no index page to serve.
                response.headers_mut().insert(
                    header::ALLOW,
                    HeaderValue::from_static(READ_ONLY_COLLECTION_ALLOW),
                );
            }
        }
        if self.access == DavAccess::ReadOnly
            && response.headers().contains_key(DAV_COMPLIANCE_HEADER)
        {
            response.headers_mut().insert(
                DAV_COMPLIANCE_HEADER,
                HeaderValue::from_static(READ_ONLY_DAV_CLASSES),
            );
        }
        response
    }
}

/// The path whose children `req` asks to have listed, if it asks that.
///
/// Read as dav-server reads it, or the folder counted would not be the
/// one listed: the path percent-decoded, and the children left out only
/// for a single `Depth: 0`. dav-server lists them when the header is
/// repeated, as when it is missing.
fn listed_path(req: &Request<Body>) -> Option<DavPath> {
    if req.method().as_str() != "PROPFIND" {
        return None;
    }
    let mut depths = req.headers().get_all(DEPTH_HEADER).iter();
    let asks_for_the_folder_alone =
        depths.next().map(HeaderValue::as_bytes) == Some(b"0") && depths.next().is_none();
    if asks_for_the_folder_alone {
        return None;
    }
    let mut path = DavPath::new(req.uri().path()).ok()?;
    path.set_prefix(DAV_PREFIX).ok()?;
    Some(path)
}

/// Make `req` safe to hand to dav-server, or say why it is refused.
///
/// dav-server parses a request body into an XML tree with no limit on nesting
/// or on namespaces, and with `DOCTYPE` entity definitions honoured. A small
/// hostile body can overflow the stack, which aborts the whole process, or
/// take gigabytes of memory. Only the verbs in [`parses_xml_body`] reach that
/// parser, so only their body is checked here: it must carry no `DOCTYPE` and
/// fit the share's [`BodyBudget`], or it is `400`. No WebDAV client sends one
/// that does not. dav-server reads the body of every other verb but an upload
/// too, so all of those are read here, within [`read_body`]'s limits.
async fn screen(mut req: Request<Body>, access: DavAccess) -> Result<Request<Body>, StatusCode> {
    let headers = req.headers_mut();
    headers.remove(LITMUS_HEADER);
    if access == DavAccess::ReadOnly {
        headers.remove(IF_HEADER);
        // dav-server streams the file once per range, with no limit on their
        // number. Without the header the answer is the whole file, once. A
        // single range, which resumes a download, is left alone.
        if names_several_ranges(headers) {
            headers.remove(header::RANGE);
        }
    }

    // dav-server lists a folder's children for a `PROPFIND` with no `Depth`,
    // but leaves out the resource asked for, so a file gets an empty answer.
    // Only `PROPFIND`: without the header, `COPY` and `DELETE` act on a whole
    // tree.
    if req.method().as_str() == "PROPFIND" && !req.headers().contains_key(DEPTH_HEADER) {
        req.headers_mut()
            .insert(DEPTH_HEADER, HeaderValue::from_static("1"));
    }

    // A conditional header can ride on any verb, including a read, so this is
    // checked before the verb gate below.
    if names_an_unparseable_etag(req.headers()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    // dav-server refuses a verb the share does not take before it reads a
    // body, and its `405` is what tells a file manager the share is
    // read-only. An upload is streamed to storage.
    let is_upload = matches!(*req.method(), Method::PUT | Method::PATCH);
    if !access.allows(req.method()) || is_upload {
        return Ok(req);
    }

    let budget = access.body_budget();
    let (parts, body) = req.into_parts();
    let body = read_body(body, budget.bytes).await?;
    // The `DOCTYPE` check reads the raw bytes, before the parser, because the
    // parser does its damage while it reads: see `declares_a_doctype`.
    if parses_xml_body(&parts.method)
        && (declares_a_doctype(&body) || !is_within_budget(&body, budget))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Request::from_parts(parts, Body::from(body)))
}

/// Read a whole body of at most `limit` bytes: `413` past that, `408` when it
/// takes longer than [`BODY_READ_TIMEOUT`], and `400` when it breaks off.
async fn read_body(body: Body, limit: usize) -> Result<Bytes, StatusCode> {
    tokio::time::timeout(BODY_READ_TIMEOUT, body::to_bytes(body, limit))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        .map_err(|error| match error.source() {
            Some(source) if source.is::<LengthLimitError>() => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })
}

/// Whether `Range` asks for more than one byte range.
fn names_several_ranges(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::RANGE).iter();
    let first = values.next();
    values.next().is_some() || first.is_some_and(|range| range.as_bytes().contains(&b','))
}

/// Whether any entity-tag header holds a value that panics dav-server's parser.
///
/// dav-server reads `If-Match`, `If-None-Match` and `If-Range` as entity tags
/// (`If-Range` after trying a date first). A lone `"` is refused before it
/// reaches that parser: see [`etag_from_str_would_panic`]. `CatchPanicLayer`
/// would otherwise turn the panic into a `500`, and a `panic = "abort"` build
/// into a process crash, either reachable by an anonymous caller at will.
///
/// The tokenising matches dav-server: it splits `If-Match` and `If-None-Match`
/// on commas and trims each tag, but hands the whole `If-Range` value to the
/// parser, so a comma inside an `If-Range` tag is not a token boundary.
fn names_an_unparseable_etag(headers: &HeaderMap) -> bool {
    let list_tags = [&header::IF_MATCH, &header::IF_NONE_MATCH]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim);
    let range_tags = headers
        .get_all(header::IF_RANGE)
        .into_iter()
        .filter_map(|value| value.to_str().ok());
    list_tags.chain(range_tags).any(etag_from_str_would_panic)
}

/// Whether dav-server's `ETag::from_str` panics on `token` rather than
/// returning an error.
///
/// It slices `s[1..s.len() - 1]` once a value both starts and ends with a
/// quote, having first stripped a `W/` prefix. A lone `"` does both, so the
/// slice runs from 1 to 0 and panics. This mirrors that condition so the panic
/// is refused before dav-server is handed the value.
fn etag_from_str_would_panic(token: &str) -> bool {
    let tag = token.strip_prefix("W/").unwrap_or(token);
    tag.starts_with('"') && tag.ends_with('"') && tag.len() < 2
}

/// Whether dav-server reads an XML request body for `method`.
///
/// dav-server 0.11 builds an XML tree only for these verbs. A body on any
/// other verb goes unparsed: a non-empty one is dav-server's own `415`, and
/// `PUT`/`PATCH` stream to storage. So these are the only verbs whose body is
/// checked against the budget, and `GET`, `HEAD` and `OPTIONS` never reach the
/// parser.
///
/// dav-server also parses `REPORT`, `MKCALENDAR` and `MKADDRESSBOOK`, but only
/// under its `caldav`/`carddav` features, which are off here; without them
/// those verbs are `501` and never parse a body. Enabling either feature
/// would need those verbs added to this list, or their bodies would reach the
/// parser unscreened.
fn parses_xml_body(method: &Method) -> bool {
    matches!(method.as_str(), "PROPFIND" | "PROPPATCH" | "LOCK")
}

/// The bytes that open a document type declaration.
const DOCTYPE: &[u8] = b"<!DOCTYPE";

/// Whether `body` opens a `DOCTYPE`, read from the raw bytes before parsing.
///
/// A `DOCTYPE` internal subset can define entities that reference one another.
/// dav-server's parser (`xml` 1.4) appends a parameter entity's value to its
/// buffer the moment it reads a reference to it, and no length or depth limit
/// applies on that path. A few nested definitions, each ten times the last,
/// expand to gigabytes while the subset is still being read — before the
/// `Doctype` event by which [`is_within_budget`] could refuse it. So the only
/// safe check is one that never parses.
///
/// `xml` reads a body with no NUL byte as UTF-8, ISO-8859-1 or US-ASCII, and
/// an `encoding=` declaration can only choose among those; in all three
/// `<!DOCTYPE` is these same bytes. It reads UTF-16, in which they are not,
/// only on finding a byte-order mark, and UTF-16 puts a NUL beside every
/// ASCII byte. So a NUL byte is refused, which rules UTF-16 out, and the rest
/// is scanned for the literal.
fn declares_a_doctype(body: &[u8]) -> bool {
    body.contains(&0) || body.windows(DOCTYPE.len()).any(|window| window == DOCTYPE)
}

/// Whether dav-server can build an XML tree from `body` within `budget`.
///
/// This reads the body with the parser dav-server uses, configured as
/// `xmltree` configures it, so the two cannot disagree about where an element
/// starts. It reads events one at a time and keeps only counts, and it stops
/// at the first element over budget. A `DOCTYPE` never reaches here: it does
/// its damage as the parser reads it, so [`declares_a_doctype`] refuses one
/// from the raw bytes before this runs. Refusing it on the parser's `Doctype`
/// event would be too late, which is why that is not done here.
fn is_within_budget(body: &[u8], budget: BodyBudget) -> bool {
    let config = ParserConfig::new().ignore_comments(false);
    let mut depth = 0usize;
    let mut elements = 0usize;
    for event in EventReader::new_with_config(body, config) {
        match event {
            Ok(XmlEvent::StartElement { namespace, .. }) => {
                depth += 1;
                elements += 1;
                if depth > budget.depth
                    || elements > budget.elements
                    || namespace.0.len() > budget.namespaces
                {
                    return false;
                }
            }
            Ok(XmlEvent::EndElement { .. }) => depth = depth.saturating_sub(1),
            Ok(_) => {}
            // Not XML, or malformed. dav-server's parser stops at the same
            // place, so it goes no further than this did, and it answers with
            // its own error.
            Err(_) => break,
        }
    }
    true
}

/// Cross-origin support for the `/dav` routes, hand-rolled because the two kinds
/// of `OPTIONS` request must be told apart.
///
/// `tower_http::cors::CorsLayer` answers *every* `OPTIONS` itself. That
/// breaks native clients: a bare `OPTIONS` is a WebDAV capability probe, and
/// only `dav-server` can answer it with the `DAV:` header that Finder and
/// GNOME Files read before they will mount a share. So only a real preflight —
/// one carrying `Access-Control-Request-Method` — is short-circuited here; a
/// bare `OPTIONS` falls through to the handler.
///
/// The origin is `*` and credentials are never allowed, so a browser will not
/// attach the server's `SameSite=None` session cookie. A browser client
/// authenticates the way every other client does, with an `Authorization`
/// header it already holds.
///
/// Whatever request headers the browser asks for are allowed. Enumerating
/// them is a losing game — `Range`, `If-None-Match` and `If-Modified-Since`
/// all need naming or a ranged or conditional `GET` fails its preflight —
/// and there is nothing to protect by refusing: with no credentials in play,
/// any header a browser could send, `curl` already can.
async fn cors(State(access): State<DavAccess>, req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        let requested = req.headers().get(header::ACCESS_CONTROL_REQUEST_HEADERS);
        return preflight(access, requested);
    }

    let mut response = next.run(req).await;

    // On every response, not only those to a request with an `Origin`: the
    // answer is the same for all of them, so a cache may hand one request's
    // response to another without a `Vary`.
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(EXPOSE_HEADERS),
    );

    response
}

/// The preflight answer. No `Allow-Credentials`, so cookies stay unusable.
/// The headers the browser asked for are mirrored back, when it asked.
fn preflight(access: DavAccess, requested_headers: Option<&HeaderValue>) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, access.allow_header());
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static(PREFLIGHT_MAX_AGE),
    );
    if let Some(requested) = requested_headers {
        headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::files::test_support::{get_memory_operator, CountingReads, Versioned};
    use axum_test::TestServer;
    use futures_util::stream;
    use tempfile::TempDir;

    #[test]
    fn a_read_only_share_advertises_only_read_verbs() {
        let allow = DavAccess::ReadOnly.allow_header();
        assert_eq!(allow.to_str().unwrap(), "OPTIONS, GET, HEAD, PROPFIND");
    }

    #[test]
    fn a_read_write_share_advertises_the_locking_verbs() {
        let allow = DavAccess::ReadWrite.allow_header();
        let allow = allow.to_str().unwrap();
        for verb in ["PUT", "LOCK", "UNLOCK", "MOVE"] {
            assert!(allow.contains(verb), "{verb} missing from {allow}");
        }
    }

    #[test]
    fn every_listed_verb_is_one_dav_server_knows() {
        // `method_set` panics on a name dav-server does not recognise, which
        // would otherwise only surface when a server starts.
        DavAccess::ReadOnly.method_set();
        DavAccess::ReadWrite.method_set();
    }

    // ── Through the router ──────────────────────────────────────────────
    //
    // The admin and client servers each wrap this endpoint in their own
    // policy. These tests pin what the endpoint does on its own, with a
    // handler that adds nothing, so a regression in shared behaviour fails
    // here rather than in one server's tests.

    /// The smallest possible caller: no auth, no scoping, straight through.
    async fn serve(State(endpoint): State<DavEndpoint>, req: Request<Body>) -> Response {
        endpoint.handle(req).await
    }

    /// A fresh filesystem operator holding `pub/a.txt`.
    async fn fs_operator() -> (Operator, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let backend = opendal::services::Fs::default().root(dir.path().to_str().unwrap());
        let operator = Operator::new(backend).unwrap();
        operator.write("pub/a.txt", "hello").await.unwrap();
        (operator, dir)
    }

    /// The endpoint over [`fs_operator`], for a test that needs the request
    /// or response body itself.
    async fn endpoint_over_fs(access: DavAccess) -> (DavEndpoint, TempDir) {
        let (operator, dir) = fs_operator().await;
        (DavEndpoint::new(operator, access), dir)
    }

    /// A request for `pub/a.txt`.
    fn request(method: &str, body: Body) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri("/dav/pub/a.txt")
            .body(body)
            .unwrap()
    }

    /// A share over [`fs_operator`].
    async fn share(access: DavAccess) -> (TestServer, TempDir) {
        let (endpoint, dir) = endpoint_over_fs(access).await;
        let routes = router(serve).with_state(endpoint);
        let app = with_cors(routes, access);
        (TestServer::new(app), dir)
    }

    fn propfind() -> Method {
        Method::from_bytes(b"PROPFIND").unwrap()
    }

    /// The verbs in an `Allow` header, however dav-server spells the list.
    fn allow_set(response: &axum_test::TestResponse) -> std::collections::BTreeSet<String> {
        verbs(&header_str(response, "allow").split(',').collect::<Vec<_>>())
    }

    fn verbs(list: &[&str]) -> std::collections::BTreeSet<String> {
        list.iter().map(|v| v.trim().to_string()).collect()
    }

    fn header_str(response: &axum_test::TestResponse, name: &str) -> String {
        response
            .maybe_header(name)
            .unwrap_or_else(|| panic!("{name} header missing"))
            .to_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_key_has_one_url_whatever_it_holds() {
        for (key, expected) in [
            ("pub/a.txt", "/dav/pub/a.txt"),
            ("/pub/", "/dav/pub/"),
            ("pub/a b?#%.txt", "/dav/pub/a%20b%3F%23%25.txt"),
            ("", "/dav/"),
        ] {
            assert_eq!(uri_of(key).unwrap().path(), expected, "{key}");
        }
    }

    #[tokio::test]
    async fn a_bare_options_on_a_read_only_share_reports_class_one_and_read_verbs() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        // dav-server tailors `Allow` to the resource; the method set keeps
        // every write verb out of it, and the endpoint rewrites `DAV:` from
        // the `1,2,3,…` dav-server claims regardless.
        for (path, expected) in [
            ("/dav/pub/", &["OPTIONS", "PROPFIND"][..]),
            (
                "/dav/pub/a.txt",
                &["OPTIONS", "GET", "HEAD", "PROPFIND"][..],
            ),
            ("/dav/pub/missing", &["OPTIONS"][..]),
        ] {
            let response = server.method(Method::OPTIONS, path).await;
            response.assert_status_ok();
            response.assert_header("dav", "1");
            assert_eq!(allow_set(&response), verbs(expected), "{path}");
            // A bare OPTIONS is not a preflight: dav-server answered it.
            assert!(response
                .maybe_header(header::ACCESS_CONTROL_ALLOW_METHODS)
                .is_none());
        }
    }

    #[tokio::test]
    async fn a_bare_options_on_a_read_write_share_keeps_locking() {
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        let response = server.method(Method::OPTIONS, "/dav/pub/").await;

        response.assert_status_ok();
        let dav = header_str(&response, "dav");
        assert!(
            dav.starts_with("1,2"),
            "read-write share must offer locks: {dav}"
        );
        let allow = allow_set(&response);
        for verb in ["COPY", "LOCK", "UNLOCK"] {
            assert!(allow.contains(verb), "{verb} missing from {allow:?}");
        }
    }

    #[tokio::test]
    async fn a_preflight_is_answered_before_dav_server_sees_it() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = server
            .method(Method::OPTIONS, "/dav/pub/")
            .add_header(header::ORIGIN, "https://webdav.example")
            .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "PROPFIND")
            .add_header(header::ACCESS_CONTROL_REQUEST_HEADERS, "depth, range")
            .await;

        response.assert_status(StatusCode::NO_CONTENT);
        response.assert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        response.assert_header(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            "OPTIONS, GET, HEAD, PROPFIND",
        );
        response.assert_header(header::ACCESS_CONTROL_ALLOW_HEADERS, "depth, range");
        response.assert_header(header::ACCESS_CONTROL_MAX_AGE, PREFLIGHT_MAX_AGE);
        // Never credentials: `*` plus credentials is refused by browsers, and
        // the anonymous share must not invite the session cookie anyway.
        assert!(response
            .maybe_header(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .is_none());
        // dav-server did not run.
        assert!(response.maybe_header("dav").is_none());
    }

    #[tokio::test]
    async fn a_preflight_asking_for_no_headers_is_granted_none() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = server
            .method(Method::OPTIONS, "/dav/pub/")
            .add_header(header::ORIGIN, "https://webdav.example")
            .add_header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .await;

        response.assert_status(StatusCode::NO_CONTENT);
        assert!(response
            .maybe_header(header::ACCESS_CONTROL_ALLOW_HEADERS)
            .is_none());
    }

    #[tokio::test]
    async fn every_response_carries_the_same_cors_headers() {
        // With or without an `Origin`, so a response cached from a direct
        // visit still works when a web app fetches the same URL.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let cross_origin = server
            .get("/dav/pub/a.txt")
            .add_header(header::ORIGIN, "https://webdav.example");
        for request in [cross_origin, server.get("/dav/pub/a.txt")] {
            let response = request.await;
            response.assert_status_ok();
            response.assert_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*");
            response.assert_header(header::ACCESS_CONTROL_EXPOSE_HEADERS, EXPOSE_HEADERS);
        }
    }

    #[tokio::test]
    async fn a_verb_the_share_refuses_gets_an_allow_listing_the_share() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        for method in ["PUT", "DELETE", "MKCOL", "LOCK", "PROPPATCH"] {
            let response = server
                .method(
                    Method::from_bytes(method.as_bytes()).unwrap(),
                    "/dav/pub/a.txt",
                )
                .await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            // dav-server's own 405 carries no Allow at all.
            response.assert_header("allow", "OPTIONS, GET, HEAD, PROPFIND");
        }
    }

    #[tokio::test]
    async fn a_verb_the_share_refuses_is_refused_whatever_its_body() {
        // The body is never parsed, so it is not screened: the answer is the
        // `405` a file manager reads, not a complaint about the body.
        let (server, _dir) = share(DavAccess::ReadOnly).await;
        let too_large = " ".repeat(READ_ONLY_BODY_BUDGET.bytes + 1);
        let too_deep = "<a>".repeat(READ_ONLY_BODY_BUDGET.depth + 1);

        for body in [too_large, too_deep] {
            let response = server
                .method(Method::from_bytes(b"LOCK").unwrap(), "/dav/pub/a.txt")
                .bytes(body.into())
                .await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            response.assert_header("allow", "OPTIONS, GET, HEAD, PROPFIND");
        }
        server.get("/dav/pub/a.txt").await.assert_text("hello");
    }

    #[tokio::test]
    async fn a_folder_on_a_read_only_share_has_no_index_page() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        for method in [Method::GET, Method::HEAD] {
            let response = server.method(method.clone(), "/dav/pub/").await;
            response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
            // The share takes GET; this resource does not. Say what it does.
            response.assert_header("allow", READ_ONLY_COLLECTION_ALLOW);
        }

        // Listing is PROPFIND's job, and the files themselves still serve.
        server
            .method(propfind(), "/dav/pub/")
            .add_header("depth", "1")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        server.get("/dav/pub/a.txt").await.assert_text("hello");
    }

    #[tokio::test]
    async fn a_folder_on_a_read_write_share_is_an_index_page() {
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        let response = server.get("/dav/pub/").await;

        response.assert_status_ok();
        assert!(
            header_str(&response, "content-type").starts_with("text/html"),
            "an index page is HTML"
        );
        assert!(response.text().contains("a.txt"), "{}", response.text());
    }

    #[tokio::test]
    async fn a_folder_named_without_its_slash_is_redirected_to_it() {
        // Browsers follow this; file managers never ask.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = server.get("/dav/pub").await;

        response.assert_status(StatusCode::FOUND);
        response.assert_header(header::LOCATION, "/dav/pub/");
    }

    /// On an object store every stat is a billed request, and anyone may ask
    /// for a listing: one that stats each entry lets a single request cost as
    /// many as the folder has files.
    #[tokio::test]
    async fn a_listing_costs_no_backend_request_per_entry() {
        const FILES: usize = 40;
        let (operator, _dir) = fs_operator().await;
        for i in 0..FILES {
            operator
                .write(&format!("pub/big/{i}.txt"), "four")
                .await
                .unwrap();
        }
        operator.write("pub/big/sub/x.txt", "x").await.unwrap();
        let counting = CountingReads::default();
        let endpoint = DavEndpoint::new(operator.layer(counting.clone()), DavAccess::ReadOnly);
        let server = TestServer::new(router(serve).with_state(endpoint));

        let response = server
            .method(propfind(), "/dav/pub/big/")
            .add_header(DEPTH_HEADER, "1")
            .await;

        response.assert_status(StatusCode::MULTI_STATUS);
        let listing = response.text();
        // The folder itself, its files and its subfolder, each with what the
        // list response said about it.
        assert_eq!(
            listing.matches("<D:response>").count(),
            FILES + 2,
            "{listing}"
        );
        assert_eq!(
            listing
                .matches("<D:getcontentlength>4</D:getcontentlength>")
                .count(),
            FILES,
            "{listing}"
        );
        assert_eq!(
            listing.matches("<D:getlastmodified>").count(),
            FILES + 2,
            "{listing}"
        );
        assert!(listing.contains("/dav/pub/big/sub/</D:href>"), "{listing}");
        // dav-server asks about the folder itself a few times over.
        assert!(
            counting.stats() < 5,
            "{} stats to list {FILES} files",
            counting.stats()
        );
    }

    /// The same on the backend the cost matters for, where a list response
    /// has to carry each file's length, date and ETag for this to hold, and
    /// where a folder is only a key prefix with no date of its own.
    // Multi-threaded for the bucket cleaner, which blocks on its async drop.
    #[cfg(feature = "storage-gcs")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs GCS_BUCKET and GOOGLE_APPLICATION_CREDENTIALS"]
    #[pubky_test_utils::test]
    async fn gcs_lists_a_folder_without_a_request_per_entry() {
        use crate::persistence::files::test_support::TestStorage;

        const FILES: usize = 20;
        let storage = TestStorage::gcs().await;
        for i in 0..FILES {
            let file = storage.path(&format!("/pub/big/{i}.txt"));
            storage.service.write(&file, "four").await.unwrap();
        }
        let nested = storage.path("/pub/big/sub/x.txt");
        storage.service.write(&nested, "x").await.unwrap();
        let user = nested.pubkey();
        let counting = CountingReads::default();
        let operator = storage
            .service
            .public_folder_operator(user)
            .layer(counting.clone());
        let endpoint = DavEndpoint::new(operator, DavAccess::ReadOnly);
        let server = TestServer::new(router(serve).with_state(endpoint));
        let folder = format!("/dav/{}/pub/big/", user.z32());

        let response = server
            .method(propfind(), &folder)
            .add_header(DEPTH_HEADER, "1")
            .await;

        response.assert_status(StatusCode::MULTI_STATUS);
        let listing = response.text();
        let entries: Vec<&str> = listing.split("<D:response>").skip(1).collect();
        assert_eq!(entries.len(), FILES + 2, "{listing}");
        let files: Vec<&&str> = entries
            .iter()
            .filter(|entry| entry.contains(".txt</D:href>"))
            .collect();
        assert_eq!(files.len(), FILES, "{listing}");
        for file in files {
            assert!(
                file.contains("<D:getcontentlength>4</D:getcontentlength>"),
                "{file}"
            );
            assert!(file.contains("<D:getlastmodified>"), "{file}");
            assert!(file.contains("<D:getetag>"), "{file}");
        }
        let subfolder = entries
            .iter()
            .find(|entry| entry.contains("/pub/big/sub/</D:href>"))
            .unwrap_or_else(|| panic!("the subfolder is not listed: {listing}"));
        assert!(subfolder.contains("<D:collection"), "{subfolder}");
        // dav-server asks about the folder itself a few times over.
        assert!(
            counting.stats() < 5,
            "{} stats to list {FILES} files",
            counting.stats()
        );
    }

    /// The in-memory backend's own list response names entries and nothing
    /// more. A listing built from it alone would give every file a length of
    /// zero.
    #[tokio::test]
    async fn a_backend_that_lists_names_alone_still_lists_lengths() {
        let operator = get_memory_operator();
        operator.write("pub/a.txt", "hello").await.unwrap();
        operator.write("pub/sub/b.txt", "b").await.unwrap();
        let endpoint = DavEndpoint::new(operator, DavAccess::ReadOnly);
        let server = TestServer::new(router(serve).with_state(endpoint));

        let response = server
            .method(propfind(), "/dav/pub/")
            .add_header(DEPTH_HEADER, "1")
            .await;

        response.assert_status(StatusCode::MULTI_STATUS);
        let listing = response.text();
        assert!(
            listing.contains("<D:getcontentlength>5</D:getcontentlength>"),
            "{listing}"
        );
        assert!(listing.contains("/dav/pub/sub/</D:href>"), "{listing}");
    }

    /// dav-server would answer a listing it cut short as a complete one, and
    /// a sync client would delete what is missing from it.
    #[tokio::test]
    async fn a_folder_over_the_listing_cap_is_refused_not_cut_short() {
        let (operator, _dir) = fs_operator().await;
        for i in 0..=LISTING_CAP {
            // A name that is percent-encoded in a URL: the folder counted
            // has to be the folder dav-server lists.
            operator
                .write(&format!("pub/big dir/{i}"), "")
                .await
                .unwrap();
        }
        operator.write("pub/full/sub/x", "").await.unwrap();
        for i in 1..LISTING_CAP {
            operator.write(&format!("pub/full/{i}"), "").await.unwrap();
        }
        let admin = DavEndpoint::new(operator.clone(), DavAccess::ReadWrite);
        let admin = TestServer::new(router(serve).with_state(admin));
        let endpoint = DavEndpoint::new(operator, DavAccess::ReadOnly);
        let server = TestServer::new(router(serve).with_state(endpoint));
        let list = |path: &'static str, depth: &'static str| {
            server
                .method(propfind(), path)
                .add_header(DEPTH_HEADER, depth)
        };

        list("/dav/pub/big%20dir/", "1")
            .await
            .assert_status(StatusCode::INSUFFICIENT_STORAGE);
        // dav-server lists the children when `Depth` is sent twice.
        list("/dav/pub/big%20dir/", "0")
            .add_header(DEPTH_HEADER, "0")
            .await
            .assert_status(StatusCode::INSUFFICIENT_STORAGE);
        // Its files are still served, and so is the folder asked about alone.
        server.get("/dav/pub/big%20dir/7").await.assert_status_ok();
        list("/dav/pub/big%20dir/", "0")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        list("/dav/pub/big%20dir/7", "1")
            .await
            .assert_status(StatusCode::MULTI_STATUS);

        // A folder holding exactly the cap is listed whole.
        let full = list("/dav/pub/full/", "1").await;
        full.assert_status(StatusCode::MULTI_STATUS);
        assert_eq!(full.text().matches("<D:response>").count(), LISTING_CAP + 1);

        // The admin share is not anonymous and lists everything.
        let all = admin
            .method(propfind(), "/dav/pub/big%20dir/")
            .add_header(DEPTH_HEADER, "1")
            .await;
        all.assert_status(StatusCode::MULTI_STATUS);
        assert_eq!(all.text().matches("<D:response>").count(), LISTING_CAP + 2);
    }

    #[tokio::test]
    async fn a_verb_dav_server_has_never_heard_of_is_not_implemented() {
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        server
            .method(Method::from_bytes(b"FROBNICATE").unwrap(), "/dav/pub/a.txt")
            .await
            .assert_status(StatusCode::NOT_IMPLEMENTED);
    }

    // `DavFs` passes these on to `OpendalFs` one by one, and the trait answers
    // "not implemented" for any it leaves out.

    #[tokio::test]
    async fn a_read_write_share_makes_and_removes_folders() {
        let (server, dir) = share(DavAccess::ReadWrite).await;
        let folder = dir.path().join("pub/docs");

        server
            .method(Method::from_bytes(b"MKCOL").unwrap(), "/dav/pub/docs/")
            .await
            .assert_status(StatusCode::CREATED);
        assert!(folder.is_dir());

        server
            .put("/dav/pub/docs/b.txt")
            .bytes("hi".into())
            .await
            .assert_status(StatusCode::CREATED);
        server
            .delete("/dav/pub/docs/")
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert!(!folder.exists());
        assert_still_serving(&server).await;
    }

    #[tokio::test]
    async fn a_read_write_share_copies_and_moves_files() {
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        server
            .method(Method::from_bytes(b"COPY").unwrap(), "/dav/pub/a.txt")
            .add_header("destination", "/dav/pub/copied.txt")
            .await
            .assert_status(StatusCode::CREATED);
        server.get("/dav/pub/copied.txt").await.assert_text("hello");
        assert_still_serving(&server).await;

        server
            .method(Method::from_bytes(b"MOVE").unwrap(), "/dav/pub/copied.txt")
            .add_header("destination", "/dav/pub/moved.txt")
            .await
            .assert_status(StatusCode::CREATED);
        server.get("/dav/pub/moved.txt").await.assert_text("hello");
        server
            .get("/dav/pub/copied.txt")
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }

    /// A folder moved on the real bucket, where there is no rename, and a
    /// folder is a key prefix, or an empty marker object when a file manager
    /// made it: every file arrives with its entry, and nothing is left at the
    /// old path.
    // Multi-threaded for the bucket cleaner, which blocks on its async drop.
    #[cfg(feature = "storage-gcs")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs GCS_BUCKET and GOOGLE_APPLICATION_CREDENTIALS"]
    #[pubky_test_utils::test]
    async fn gcs_moves_a_folder_a_file_at_a_time() {
        use crate::persistence::files::test_support::TestStorage;

        let storage = TestStorage::gcs().await;
        let old = ["/pub/docs/a.txt", "/pub/docs/sub/b c.txt"].map(|path| storage.path(path));
        let new = ["/pub/notes/a.txt", "/pub/notes/sub/b c.txt"].map(|path| storage.path(path));
        for file in &old {
            storage.service.write(file, "hello").await.unwrap();
        }
        let user = old[0].pubkey().z32();
        let endpoint =
            DavEndpoint::new(storage.service.admin_operator.clone(), DavAccess::ReadWrite);
        let server = TestServer::new(router(serve).with_state(endpoint));
        server
            .method(
                Method::from_bytes(b"MKCOL").unwrap(),
                &format!("/dav/{user}/pub/docs/made/"),
            )
            .await
            .assert_status(StatusCode::CREATED);

        server
            .method(
                Method::from_bytes(b"MOVE").unwrap(),
                &format!("/dav/{user}/pub/docs/"),
            )
            .add_header("destination", format!("/dav/{user}/pub/notes/"))
            .await
            .assert_status(StatusCode::CREATED);

        server
            .method(propfind(), &format!("/dav/{user}/pub/notes/made/"))
            .add_header(DEPTH_HEADER, "0")
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        server
            .method(propfind(), &format!("/dav/{user}/pub/docs/"))
            .add_header(DEPTH_HEADER, "0")
            .await
            .assert_status(StatusCode::NOT_FOUND);
        for file in &new {
            assert_eq!(storage.service.get(file).await.unwrap(), "hello");
            storage.assert_entry_matches_file(file).await;
        }
        for file in &old {
            assert!(!storage.service.exists(file).await.unwrap());
            storage.assert_entry_matches_file(file).await;
        }
        assert!(storage.staging_is_empty().await);
    }

    // ── Guards around dav-server ────────────────────────────────────────

    /// A `PROPFIND` of `pub/a.txt` carrying `body`.
    async fn propfind_with_body(server: &TestServer, body: String) -> axum_test::TestResponse {
        server
            .method(propfind(), "/dav/pub/a.txt")
            .add_header("depth", "0")
            .bytes(body.into())
            .await
    }

    /// The share still serves, so the request before it did no lasting harm.
    async fn assert_still_serving(server: &TestServer) {
        server.get("/dav/pub/a.txt").await.assert_text("hello");
    }

    #[tokio::test]
    async fn an_ordinary_propfind_body_is_served() {
        // What a file manager sends: the guard must not get in its way.
        let (server, _dir) = share(DavAccess::ReadOnly).await;
        let body = r#"<?xml version="1.0" encoding="utf-8"?>
            <D:propfind xmlns:D="DAV:">
              <D:prop><D:getcontentlength/><D:getlastmodified/><D:resourcetype/></D:prop>
            </D:propfind>"#;

        let response = propfind_with_body(&server, body.to_string()).await;

        response.assert_status(StatusCode::MULTI_STATUS);
        assert!(response.text().contains("a.txt"), "{}", response.text());
    }

    #[tokio::test]
    async fn a_deeply_nested_body_is_refused_before_dav_server_parses_it() {
        // GHSA-jj29-x8v4-w733: dav-server 0.11 builds the tree recursively,
        // and this body overflows the stack and aborts the process. On the
        // read-write share, whose budget is the looser one.
        let (server, _dir) = share(DavAccess::ReadWrite).await;
        let body = format!(r#"<?xml version="1.0"?>{}"#, "<a>".repeat(3000));

        let response = propfind_with_body(&server, body).await;

        response.assert_status(StatusCode::BAD_REQUEST);
        assert_still_serving(&server).await;
    }

    #[test]
    fn nesting_is_allowed_up_to_the_limit_and_no_further() {
        let nested = |depth: usize| {
            format!(
                r#"<D:propfind xmlns:D="DAV:"><D:prop>{}{}</D:prop></D:propfind>"#,
                "<x>".repeat(depth - 2),
                "</x>".repeat(depth - 2),
            )
        };

        for budget in [READ_ONLY_BODY_BUDGET, READ_WRITE_BODY_BUDGET] {
            assert!(is_within_budget(nested(budget.depth).as_bytes(), budget));
            assert!(!is_within_budget(
                nested(budget.depth + 1).as_bytes(),
                budget
            ));
        }
    }

    #[test]
    fn elements_are_allowed_up_to_the_limit_and_no_further() {
        // `count` elements in all: the root, `prop`, and the names in it.
        let listing = |count: usize| {
            format!(
                r#"<D:propfind xmlns:D="DAV:"><D:prop>{}</D:prop></D:propfind>"#,
                "<D:x/>".repeat(count - 2),
            )
        };

        for budget in [READ_ONLY_BODY_BUDGET, READ_WRITE_BODY_BUDGET] {
            assert!(is_within_budget(
                listing(budget.elements).as_bytes(),
                budget
            ));
            assert!(!is_within_budget(
                listing(budget.elements + 1).as_bytes(),
                budget
            ));
        }
    }

    /// A `PROPFIND` for one property, declaring `count` namespaces it does
    /// not use on its root. dav-server answers it `207`.
    fn body_declaring_namespaces(count: usize) -> String {
        let declarations: String = (0..count).map(|i| format!(r#" xmlns:n{i}="u""#)).collect();
        format!(
            r#"<D:propfind xmlns:D="DAV:"{declarations}><D:prop><D:getcontentlength/></D:prop></D:propfind>"#
        )
    }

    #[test]
    fn namespaces_are_allowed_up_to_the_limit_and_no_further() {
        // XML defines three mappings itself and the body declares `DAV:`.
        const ALWAYS_IN_SCOPE: usize = 4;

        for budget in [READ_ONLY_BODY_BUDGET, READ_WRITE_BODY_BUDGET] {
            let spare = budget.namespaces - ALWAYS_IN_SCOPE;
            assert!(is_within_budget(
                body_declaring_namespaces(spare).as_bytes(),
                budget
            ));
            assert!(!is_within_budget(
                body_declaring_namespaces(spare + 1).as_bytes(),
                budget
            ));
        }
    }

    #[tokio::test]
    async fn a_body_declaring_many_namespaces_is_refused() {
        // dav-server copies every namespace in scope onto every element, so
        // a body of many declarations and many elements, under 64 KiB and
        // three deep, builds a tree of over a gigabyte. The declarations
        // alone are refused: dav-server would serve this request.
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        propfind_with_body(&server, body_declaring_namespaces(1))
            .await
            .assert_status(StatusCode::MULTI_STATUS);
        propfind_with_body(&server, body_declaring_namespaces(1000))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_read_only_share_takes_a_smaller_body_than_a_read_write_one() {
        // An ordinary request, padded past the read-only limit.
        let body = format!(
            r#"<D:propfind xmlns:D="DAV:">{}<D:allprop/></D:propfind>"#,
            " ".repeat(READ_ONLY_BODY_BUDGET.bytes)
        );

        let (server, _dir) = share(DavAccess::ReadOnly).await;
        propfind_with_body(&server, body.clone())
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);

        let (server, _dir) = share(DavAccess::ReadWrite).await;
        propfind_with_body(&server, body)
            .await
            .assert_status(StatusCode::MULTI_STATUS);
    }

    /// A `DOCTYPE` whose parameter entities reference one another, each four
    /// times the last. dav-server's parser expands these as it reads the
    /// internal subset, so each line multiplies the memory the last asked for.
    /// This is the attack `declares_a_doctype` refuses before any parsing
    /// begins; the factor is kept small so the body stays harmless even to a
    /// parser that was handed it by mistake.
    fn nested_entity_doctype() -> String {
        let mut dtd = String::from(r#"<!ENTITY % e0 "aaaa">"#);
        for level in 1..=6 {
            let references = format!("%e{};", level - 1).repeat(4);
            dtd += &format!(r#"<!ENTITY % e{level} "{references}">"#);
        }
        format!(
            r#"<?xml version="1.0"?><!DOCTYPE d [{dtd}]><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#
        )
    }

    #[test]
    fn a_doctype_is_refused_from_its_bytes_whatever_it_would_cost() {
        // `declares_a_doctype` never parses, so it costs the same whatever the
        // entities inside would expand to: the amplifying body is refused as
        // cheaply as a bare one.
        assert!(declares_a_doctype(nested_entity_doctype().as_bytes()));
        assert!(declares_a_doctype(
            br#"<?xml version="1.0"?><!DOCTYPE d []><d/>"#
        ));
        // UTF-16 spells the literal across NUL bytes; the NUL check refuses it.
        assert!(declares_a_doctype(b"<\0!\0D\0O\0C\0T\0Y\0P\0E\0"));
        // An ordinary PROPFIND body has neither a DOCTYPE nor a NUL.
        assert!(!declares_a_doctype(
            br#"<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#
        ));
    }

    #[tokio::test]
    async fn a_body_with_a_doctype_is_refused() {
        // The amplifying body reaches `screen`, which refuses it from its raw
        // bytes before the parser runs, and the share keeps serving.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = propfind_with_body(&server, nested_entity_doctype()).await;

        response.assert_status(StatusCode::BAD_REQUEST);
        assert_still_serving(&server).await;
    }

    #[tokio::test]
    async fn a_read_verbs_body_is_left_to_dav_server_unparsed() {
        // GET is not one of `parses_xml_body`'s verbs, so the screen does not
        // parse its body: a DOCTYPE here is never expanded.
        // dav-server answers a body it will not read with `415`, not the `400`
        // of a parsed-and-refused one, which shows the screen let it through.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = server
            .method(Method::GET, "/dav/pub/a.txt")
            .bytes(nested_entity_doctype().into())
            .await;

        response.assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_still_serving(&server).await;
    }

    #[tokio::test]
    async fn a_body_that_breaks_off_is_a_bad_request_and_not_too_large() {
        let (endpoint, _dir) = endpoint_over_fs(DavAccess::ReadOnly).await;
        let broken = Body::from_stream(stream::iter([
            Ok(Bytes::from_static(b"<D:propfind")),
            Err(std::io::Error::other("connection reset")),
        ]));

        let response = endpoint.handle(request("PROPFIND", broken)).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_never_ends_times_out_whichever_verb_carries_it() {
        // dav-server reads a GET's body too, if only to refuse it, so a
        // stalled one would hold the request open there.
        let (endpoint, _dir) = endpoint_over_fs(DavAccess::ReadOnly).await;

        for method in ["PROPFIND", "GET", "OPTIONS"] {
            let stalled = Body::from_stream(stream::pending::<std::io::Result<Bytes>>());
            let response = endpoint.handle(request(method, stalled)).await;
            assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT, "{method}");
        }
    }

    #[tokio::test]
    async fn a_propfind_without_depth_is_answered_as_depth_one() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        for (path, entries) in [("/dav/pub/a.txt", 1), ("/dav/pub/", 2)] {
            let response = server.method(propfind(), path).await;
            response.assert_status(StatusCode::MULTI_STATUS);
            let listing = response.text();
            assert_eq!(
                listing.matches("<D:response>").count(),
                entries,
                "{path}: {listing}"
            );
        }
    }

    #[tokio::test]
    async fn a_file_that_shrinks_after_it_was_sized_is_not_padded() {
        // The response promises the old length. dav-server would make up the
        // difference with zeros; the transfer must fail instead.
        let (operator, _dir) = fs_operator().await;
        let endpoint = DavEndpoint::new(operator.clone(), DavAccess::ReadOnly);

        let response = endpoint.handle(request("GET", Body::empty())).await;
        assert_eq!(response.status(), StatusCode::OK);
        operator.write("pub/a.txt", "hi").await.unwrap();

        assert!(body::to_bytes(response.into_body(), usize::MAX)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_file_replaced_after_it_was_sized_is_not_served_from_the_new_version() {
        // On a backend with ETags even a replacement of the same length is
        // caught, for a whole read and for a range.
        for range in [None, Some("bytes=1-3")] {
            let (operator, _dir) = fs_operator().await;
            let versioned = Versioned::new("7");
            let endpoint = DavEndpoint::new(operator.layer(versioned.clone()), DavAccess::ReadOnly);
            let get = || {
                let mut get = request("GET", Body::empty());
                if let Some(range) = range {
                    get.headers_mut()
                        .insert(header::RANGE, HeaderValue::from_static(range));
                }
                get
            };

            let unchanged = endpoint.handle(get()).await;
            assert!(body::to_bytes(unchanged.into_body(), usize::MAX)
                .await
                .is_ok());

            let response = endpoint.handle(get()).await;
            assert!(response.status().is_success());
            versioned.set_generation("8");
            assert!(
                body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .is_err(),
                "{range:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_body_dav_server_would_not_read_whole_is_too_large() {
        let (server, _dir) = share(DavAccess::ReadWrite).await;
        let body = " ".repeat(READ_WRITE_BODY_BUDGET.bytes + 1);

        let response = propfind_with_body(&server, body).await;

        response.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        assert_still_serving(&server).await;
    }

    #[tokio::test]
    async fn an_upload_larger_than_a_parsed_body_is_not_screened() {
        // The size limit is for bodies dav-server parses. A file is streamed
        // to storage, however large.
        let (server, _dir) = share(DavAccess::ReadWrite).await;
        let file = vec![b'x'; READ_WRITE_BODY_BUDGET.bytes + 1];

        server
            .put("/dav/pub/big.bin")
            .bytes(file.clone().into())
            .await
            .assert_status(StatusCode::CREATED);

        assert_eq!(server.get("/dav/pub/big.bin").await.as_bytes(), &file[..]);
    }

    #[tokio::test]
    async fn the_litmus_header_does_not_unlock_an_infinite_depth_listing() {
        // dav-server 0.11 refuses `Depth: infinity` only when `X-Litmus` is
        // absent, so anyone could ask for a whole tree by sending it.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let response = server
            .method(propfind(), "/dav/pub/")
            .add_header("depth", "infinity")
            .add_header(LITMUS_HEADER, "props: 3")
            .await;

        response.assert_status(StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn a_read_only_share_ignores_the_if_header() {
        // Each ETag in `If` costs a stat of storage. A read has no use for
        // the header, and this value would make dav-server's parser panic.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        server
            .get("/dav/pub/a.txt")
            .add_header(IF_HEADER, "<")
            .await
            .assert_text("hello");
    }

    #[test]
    fn a_lone_quote_is_the_only_etag_the_parser_panics_on() {
        // The panic is dav-server's slice `s[1..s.len() - 1]`, reached only
        // when a value both opens and closes with a quote.
        assert!(etag_from_str_would_panic("\""));
        assert!(etag_from_str_would_panic("W/\""));
        // A well-formed tag, the empty tag and a bare `W/` are all safe.
        assert!(!etag_from_str_would_panic("\"abc\""));
        assert!(!etag_from_str_would_panic("W/\"abc\""));
        assert!(!etag_from_str_would_panic("\"\""));
        assert!(!etag_from_str_would_panic("W/"));
        assert!(!etag_from_str_would_panic("*"));
    }

    #[test]
    fn an_if_range_tag_is_not_split_on_its_commas() {
        // dav-server hands the whole If-Range value to the parser, so a comma
        // inside the tag is not a token boundary and must not be read as a
        // lone quote. If-Match and If-None-Match, which it does split, still
        // catch the lone quote.
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_RANGE, HeaderValue::from_static(r#"",x""#));
        assert!(!names_an_unparseable_etag(&headers));

        for name in [header::IF_MATCH, header::IF_NONE_MATCH, header::IF_RANGE] {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_static("\""));
            assert!(names_an_unparseable_etag(&headers));
        }
    }

    #[tokio::test]
    async fn a_conditional_header_that_would_panic_the_parser_is_refused() {
        // dav-server reads each of these as an entity tag, and a lone `"`
        // panics its parser. The guard refuses it, and the share keeps serving.
        for header in ["if-match", "if-none-match", "if-range"] {
            let (server, _dir) = share(DavAccess::ReadOnly).await;

            server
                .get("/dav/pub/a.txt")
                .add_header(header, "\"")
                .await
                .assert_status(StatusCode::BAD_REQUEST);
            assert_still_serving(&server).await;
        }
    }

    #[tokio::test]
    async fn a_valid_conditional_header_is_served() {
        // The guard refuses only the panicking value, not conditional reads a
        // browser makes: a well-formed `If-None-Match` still reaches the file.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        server
            .get("/dav/pub/a.txt")
            .add_header("if-none-match", "\"nomatch\"")
            .await
            .assert_text("hello");
    }

    #[tokio::test]
    async fn a_file_unchanged_since_the_last_read_is_not_sent_again() {
        let (server, _dir) = share(DavAccess::ReadOnly).await;
        let first = server.get("/dav/pub/a.txt").await;

        let response = server
            .get("/dav/pub/a.txt")
            .add_header(
                header::IF_MODIFIED_SINCE,
                header_str(&first, "last-modified"),
            )
            .await;

        response.assert_status(StatusCode::NOT_MODIFIED);
        assert!(response.as_bytes().is_empty());
    }

    #[tokio::test]
    async fn a_read_only_share_serves_several_ranges_as_the_whole_file_once() {
        // dav-server would send the file once per range named.
        let (server, _dir) = share(DavAccess::ReadOnly).await;

        let one_header = server
            .get("/dav/pub/a.txt")
            .add_header(header::RANGE, "bytes=0-,0-,0-");
        let two_headers = server
            .get("/dav/pub/a.txt")
            .add_header(header::RANGE, "bytes=0-1")
            .add_header(header::RANGE, "bytes=2-3");
        for request in [one_header, two_headers] {
            let response = request.await;
            response.assert_status_ok();
            response.assert_text("hello");
        }

        // One range still resumes a download.
        let response = server
            .get("/dav/pub/a.txt")
            .add_header(header::RANGE, "bytes=1-3")
            .await;
        response.assert_status(StatusCode::PARTIAL_CONTENT);
        response.assert_text("ell");
    }

    #[tokio::test]
    async fn a_panic_in_dav_server_is_a_500_and_the_next_request_is_served() {
        // The read-write share keeps the `If` header, whose parser panics on
        // this value.
        let (server, _dir) = share(DavAccess::ReadWrite).await;

        server
            .get("/dav/pub/a.txt")
            .add_header(IF_HEADER, "<")
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        assert_still_serving(&server).await;
    }

    #[tokio::test]
    async fn a_panic_in_the_handler_is_a_500_and_the_next_request_is_served() {
        // Stands in for a panic inside dav-server, whose header parsers can
        // be made to index out of bounds.
        async fn panics_on_request(req: Request<Body>) -> Response {
            assert!(!req.headers().contains_key("x-panic"), "asked to panic");
            StatusCode::OK.into_response()
        }
        let server = TestServer::new(router(panics_on_request));

        server
            .get("/dav/pub/a.txt")
            .add_header("x-panic", "1")
            .await
            .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
        server.get("/dav/pub/a.txt").await.assert_status_ok();
    }
}
