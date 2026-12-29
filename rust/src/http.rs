//! RFC 8484 service. Use the same resolver, concurrency budget and cache
//! as the DNS listeners, and keep path and client metadata per request.
mod deadlines;
mod line;
mod pattern;
use crate::{
    config::{Listener, Rule},
    engine,
    wire::{Meta, Query},
};
use anyhow::{Result, ensure};
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Incoming},
    header::{ACCEPT, CONTENT_TYPE, HeaderName},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use pattern::Choice;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::{collections::HashMap, io, net::IpAddr, ops::ControlFlow, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, timeout_at},
};

const MEDIA: &str = "application/dns-message";
const MAX: usize = 65535;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub(crate) path: String,
    pub(crate) exec: String,
}

pub struct Routes {
    header: Option<HeaderName>,
    entries: HashMap<String, Arc<Vec<Rule>>>,
    patterns: pattern::Index,
    subtrees: std::collections::HashSet<String>,
    uploads: tokio::sync::Semaphore,
}

impl Routes {
    pub fn new(
        entries: Vec<Entry>,
        header: &str,
        resolve: impl Fn(&str) -> Result<Arc<Vec<Rule>>>,
    ) -> Result<Self> {
        let header = (!header.is_empty())
            .then(|| HeaderName::from_bytes(header.as_bytes()))
            .transpose()?;
        let mut routes = HashMap::new();
        let patterns = if entries.iter().all(|e| {
            e.path.starts_with('/')
                && !e.path.contains("//")
                && !e.path.contains(['{', '%', ' ', '\t'])
        }) {
            // Preserve direct lookup for common literal paths and subtrees.
            for entry in entries {
                ensure!(
                    routes.insert(entry.path, resolve(&entry.exec)?).is_none(),
                    "duplicate HTTP path"
                );
            }
            pattern::Index::default()
        } else {
            pattern::compile(entries, resolve)?
        };
        let subtrees = routes
            .keys()
            .filter_map(|p| p.strip_suffix('/').map(str::to_owned))
            .collect();
        Ok(Self {
            patterns,
            subtrees,
            uploads: tokio::sync::Semaphore::new(512),
            header,
            entries: routes,
        })
    }

    fn lookup(&self, path: &str) -> Option<&Arc<Vec<Rule>>> {
        self.entries.get(path).or_else(|| {
            path.rmatch_indices('/')
                .find_map(|(i, _)| self.entries.get(&path[..=i]))
        })
    }
}

// ServeMux cleans the escaped path first, then unescapes each segment.
// A slash encoded inside a segment cannot introduce a new routing boundary.
fn clean(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains("//") && !raw.split('/').any(|s| matches!(s, "." | "..")) {
        return raw.into();
    }
    let mut segments = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "." | "" => (),
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let mut path = format!("/{}", segments.join("/"));
    if raw.ends_with('/') && path.len() > 1 {
        path.push('/');
    }
    path.into()
}

pub fn valid_encoding(s: &str) -> bool {
    s.match_indices('%').all(|(i, _)| {
        s.as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|bytes| bytes.iter().all(u8::is_ascii_hexdigit))
    })
}

fn route_key(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains('%') {
        return path.into();
    }
    let mut key = String::with_capacity(path.len());
    for part in path.split('/').skip(1) {
        key.push('/');
        // No configured literal segment can contain '%' or invalid UTF-8.
        // Keep a nonmatching segment so a parent subtree can still match.
        match percent_decode_str(part).decode_utf8() {
            Ok(decoded) if !decoded.contains('/') => key.push_str(&decoded),
            _ => key.push('%'),
        }
    }
    key.into()
}

// Match net/url.Query().Get("dns") and encoding/base64.RawURLEncoding.
// URL syntax errors discard just that pair. Once selected, even an empty
// or malformed base64 value takes precedence over subsequent duplicates.
fn get_wire(query: &str) -> Option<Vec<u8>> {
    use base64::{
        alphabet,
        engine::general_purpose::{GeneralPurpose, NO_PAD},
    };
    const RAW: GeneralPurpose = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        NO_PAD.with_decode_allow_trailing_bits(true),
    );
    // floor(3 * n / 4) <= MAX before removing encoded newlines.
    const MAX_ENCODED: usize = ((MAX + 1) * 4 - 1) / 3;
    // Go's default URL query limit includes empty fields.
    if query.len() >= 10_000 && query.matches('&').count() >= 10_000 {
        return None;
    }
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if (key != "dns" && !percent_decode_str(key).eq(b"dns".iter().copied()))
            || pair.contains(';')
        {
            continue;
        }
        // No copying or UTF-8 conversion on ordinary base64url requests.
        // Neither '+' nor its form-decoded space is a base64url character.
        if !value.contains('%') {
            if value.len() > MAX_ENCODED {
                return None;
            }
            return RAW.decode(value).ok();
        }
        if !valid_encoding(value) {
            continue;
        }
        let mut decoded = percent_decode_str(value).decode_utf8().ok()?.into_owned();
        // Go bounds DecodedLen before ignoring escaped CR and LF.
        if decoded.len() > MAX_ENCODED {
            return None;
        }
        decoded.retain(|c| !matches!(c, '\r' | '\n'));
        return RAW.decode(decoded).ok();
    }
    None
}

#[test]
fn get_wire_limits_before_decode() {
    let field = "dns=YQ";
    assert_eq!(
        get_wire(&format!("{field}{}", "&".repeat(9999))),
        Some(vec![b'a'])
    );
    assert!(get_wire(&format!("{field}{}", "&".repeat(10000))).is_none());
    let max = format!("dns={}", "AAAA".repeat(MAX / 3));
    assert_eq!(get_wire(&max).unwrap().len(), MAX);
    assert_eq!(get_wire(&format!("{max}%0A")).unwrap().len(), MAX);
    assert!(get_wire(&format!("{max}%0D%0A")).is_none());
    assert!(get_wire(&format!("{max}AA")).is_none());
}

fn route_host(req: &Request<Incoming>) -> Result<&str, StatusCode> {
    const BAD: StatusCode = StatusCode::BAD_REQUEST;
    let mut hosts = req.headers().get_all("host").iter();
    let host = hosts.next();
    if hosts.next().is_some()
        || (host.is_none()
            && req.version() == hyper::Version::HTTP_11
            && req.method() != Method::CONNECT)
    {
        return Err(BAD);
    }
    let host = host
        .map(|h| h.to_str())
        .transpose()
        .map_err(|_| BAD)?
        .unwrap_or("");
    if !host
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&c))
    {
        return Err(BAD);
    }
    let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or(host);
    if req.method() == Method::CONNECT {
        return Ok(authority);
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Ok(authority);
    };
    if port.contains(['[', ']']) {
        return Ok(authority);
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'))
        && !ip.contains(['[', ']'])
    {
        return Ok(ip);
    }
    Ok(if host.contains(['[', ']', ':']) {
        authority
    } else {
        host
    })
}

// Go net/url preserves existing escapes when the entire RawPath is
// valid. Otherwise it recomputes EscapedPath from the decoded bytes,
// including percent-encoded octets next to a raw special character.
fn escaped_path(path: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write;
    if path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-._~%:@!$&'()*+,;=[]".contains(&b))
    {
        return path.into();
    }
    let mut out = String::with_capacity(path.len());
    for c in percent_decode_str(path) {
        if c.is_ascii_alphanumeric() || b"/-._~:@$&+,;=".contains(&c) {
            out.push(char::from(c));
        } else {
            write!(&mut out, "%{c:02X}").unwrap();
        }
    }
    out.into()
}

// ServeMux writes an HTML link for GET only. The raw query in Location
// must be escaped in the HTML attribute even when the path is already encoded.
fn redirect(method: &Method, location: String) -> Result<Response<Full<Bytes>>, StatusCode> {
    let mut response = Response::builder().status(StatusCode::TEMPORARY_REDIRECT);
    if matches!(*method, Method::GET | Method::HEAD) {
        response = response.header(CONTENT_TYPE, "text/html; charset=utf-8");
    }
    let body = if *method == Method::GET {
        let mut html = String::from("<a href=\"");
        for c in location.chars() {
            match c {
                '&' => html.push_str("&amp;"),
                '"' => html.push_str("&#34;"),
                '\'' => html.push_str("&#39;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                _ => html.push(c),
            }
        }
        html.push_str("\">Temporary Redirect</a>.\n\n");
        Full::new(Bytes::from(html))
    } else {
        Full::default()
    };
    // net/http percent-encodes raw UTF-8 in the header only. The path
    // was already escaped above, but the query may contain non-ASCII.
    let location = if location.is_ascii() {
        location
    } else {
        use std::fmt::Write;
        let mut escaped = String::with_capacity(location.len());
        for byte in location.bytes() {
            if byte.is_ascii() {
                escaped.push(char::from(byte));
            } else {
                write!(&mut escaped, "%{byte:02x}").unwrap();
            }
        }
        escaped
    };
    response
        .header("location", location)
        .body(body)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

fn route_error(method: &Method, allow: String) -> Result<Response<Full<Bytes>>, StatusCode> {
    let (builder, message) = if allow.is_empty() {
        (
            Response::builder().status(StatusCode::NOT_FOUND),
            "404 page not found\n",
        )
    } else {
        (
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header("allow", allow),
            "Method Not Allowed\n",
        )
    };
    builder
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("content-length", message.len())
        .body(if *method == Method::HEAD {
            Full::default()
        } else {
            Full::new(Bytes::from_static(message.as_bytes()))
        })
        .map_err(|_| StatusCode::BAD_REQUEST)
}

fn has_token(value: &hyper::header::HeaderValue, token: &[u8]) -> bool {
    value
        .as_bytes()
        .split(|b| matches!(b, b',' | b' ' | b'\t'))
        .any(|v| v.eq_ignore_ascii_case(token))
}

// Match the Go handler's io.LimitReader. The limit is on the input to
// DNS decoding, not the HTTP transport. Never collect an unbounded body.
async fn post_wire(body: &mut Incoming) -> Result<(Bytes, u64), hyper::Error> {
    let mut data = Vec::new();
    let mut discarded = 0;
    while data.len() < MAX {
        let Some(frame) = body.frame().await else {
            break;
        };
        let Ok(mut chunk) = frame?.into_data() else {
            continue;
        };
        // Hyper can deliver a frame spanning the limit. Its suffix
        // already counts toward the HTTP/1 reuse budget.
        discarded = chunk.len().saturating_sub(MAX - data.len()) as u64;
        chunk.truncate(MAX - data.len());
        if data.is_empty() && (body.is_end_stream() || chunk.len() == MAX) {
            return Ok((chunk, discarded));
        }
        data.extend_from_slice(&chunk);
    }
    Ok((Bytes::from(data), discarded))
}

// Drain small leftover uploads like net/http before reusing an HTTP/1
// socket. Consume frames without retaining their contents and under the
// original read deadline. HTTP/2 streams have independent framing.
async fn drain_http1(req: &mut Request<Incoming>, deadline: Instant, discarded: u64) -> bool {
    const LIMIT: u64 = 256 << 10;
    if discarded > LIMIT {
        return false;
    }
    let expect = req
        .headers()
        .get(hyper::header::EXPECT)
        .is_some_and(|v| !v.is_empty());
    if req.body().is_end_stream() {
        // Go's Expect reader must have reached EOF itself. A frame
        // ending past the DNS limit leaves bytes unread by the handler.
        return !expect || discarded == 0;
    }
    if req.version() != hyper::Version::HTTP_11 {
        return false;
    }
    let skip = req
        .body()
        .size_hint()
        .exact()
        .is_some_and(|n| n >= LIMIT - discarded)
        || req.method() == Method::CONNECT
        || req
            .headers()
            .get_all(hyper::header::CONNECTION)
            .iter()
            .any(|v| has_token(v, b"close"))
        || expect;
    let drain = async {
        let mut total = discarded;
        while let Some(frame) = req.body_mut().frame().await {
            let Ok(frame) = frame else { return false };
            if let Some(data) = frame.data_ref() {
                total += data.len() as u64;
                if total > LIMIT {
                    return false;
                }
            }
        }
        true
    };
    !skip && timeout_at(deadline, drain).await.unwrap_or(false)
}

async fn finish_route(
    mut req: Request<Incoming>,
    deadline: Instant,
    mut reply: Response<Full<Bytes>>,
    consumed: &mut bool,
) -> Response<Full<Bytes>> {
    *consumed = drain_http1(&mut req, deadline, 0).await;
    if !*consumed && req.version() == hyper::Version::HTTP_11 {
        reply.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
    }
    reply
}

async fn handle(
    mut req: Request<Incoming>,
    original: Option<String>,
    deadline: Instant,
    listener: Arc<Listener>,
    peer: Option<IpAddr>,
    meta: Option<Arc<Meta>>,
    consumed: &mut bool,
) -> Result<Response<Full<Bytes>>, StatusCode> {
    const BAD: StatusCode = StatusCode::BAD_REQUEST;
    let routes = listener.http.as_ref().unwrap();
    let host = route_host(&req)?;
    let (raw, query) = if let Some(target) = original.as_deref() {
        target
            .split_once('?')
            .map_or((target, None), |(p, q)| (p, Some(q)))
    } else {
        (req.uri().path(), req.uri().query())
    };
    if req.version() != hyper::Version::HTTP_2
        && req
            .headers()
            .get(hyper::header::EXPECT)
            .is_some_and(|v| !v.is_empty() && !has_token(v, b"100-continue"))
    {
        return Response::builder()
            .status(StatusCode::EXPECTATION_FAILED)
            .header("connection", "close")
            .body(Full::default())
            .map_err(|_| BAD);
    }
    if raw == "*" {
        if req.method() == Method::OPTIONS {
            return Response::builder()
                .header("content-length", "0")
                .body(Full::default())
                .map_err(|_| BAD);
        }
        return Err(BAD);
    }
    let escaped = escaped_path(raw);
    let cleaned = if req.method() == Method::CONNECT {
        std::borrow::Cow::Borrowed(escaped.as_ref())
    } else {
        clean(&escaped)
    };
    let choice = if routes.patterns.is_empty() {
        let key = route_key(&cleaned);
        if !routes.entries.contains_key(key.as_ref()) && routes.subtrees.contains(key.as_ref()) {
            Choice::Redirect
        } else if let Some(rules) = routes.lookup(&key) {
            Choice::Rules(rules)
        } else {
            Choice::Missing(String::new())
        }
    } else {
        pattern::select(&routes.patterns, req.method(), host, &cleaned)?
    };
    let slash = matches!(choice, Choice::Redirect);
    if slash || cleaned != escaped {
        // Never emit a scheme-relative Location, even for CONNECT.
        let mut location = clean(&cleaned).into_owned();
        if slash && !location.ends_with('/') {
            location.push('/');
        }
        if let Some(query) = query.filter(|q| !q.is_empty()) {
            location.push('?');
            location.push_str(query);
        }
        let reply = redirect(req.method(), location)?;
        return Ok(finish_route(req, deadline, reply, consumed).await);
    }
    let rules = match choice {
        Choice::Rules(rules) => rules,
        Choice::Missing(allow) => {
            let reply = route_error(req.method(), allow)?;
            return Ok(finish_route(req, deadline, reply, consumed).await);
        }
        Choice::Redirect => unreachable!("handled above"),
    };
    let path = std::borrow::Cow::<[u8]>::from(percent_decode_str(raw)).into_owned();
    // Keep a header error until the POST branch has accounted for
    // the unread body. Invalid addresses must never fall back to peer.
    let client = routes
        .header
        .as_ref()
        .and_then(|header| req.headers().get(header))
        .filter(|v| !v.is_empty())
        .map_or(Ok(peer), |value| {
            let raw = value.to_str().map_err(|_| BAD)?;
            raw.split(',')
                .next()
                .unwrap()
                .parse()
                .map(Some)
                .map_err(|_| BAD)
        });
    let data = match *req.method() {
        Method::GET if req.headers().get(ACCEPT).is_some_and(|v| v == MEDIA) => {
            Bytes::from(get_wire(query.unwrap_or_default()).ok_or(BAD)?)
        }
        Method::POST => {
            // Read even a rejected small POST before replying. Otherwise a
            // client reusing HTTP/1.1 may write into an already closed socket.
            let valid = req.headers().get(CONTENT_TYPE).is_some_and(|v| v == MEDIA);
            let _slot = routes
                .uploads
                .try_acquire()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if !valid || client.is_err() {
                // No bytes were used by DNS. The whole body counts toward
                // the reuse budget and must not trigger a 100 response.
                *consumed = drain_http1(&mut req, deadline, 0).await;
                return Err(BAD);
            }
            let (body, discarded) = timeout_at(deadline, post_wire(req.body_mut()))
                .await
                .map_err(|_| BAD)?
                .map_err(|_| BAD)?;
            // Below the limit post_wire already read through EOF, even
            // for chunked bodies whose size hint remains unknown.
            *consumed = body.len() < MAX || drain_http1(&mut req, deadline, discarded).await;
            body
        }
        _ => return Err(BAD),
    };
    let mut q = Query::parse_stream(&data).ok_or(BAD)?;
    q.client = client?.map(|ip| ip.to_canonical());
    q.meta = Some(Arc::new(Meta {
        server_name: meta
            .as_ref()
            .map(|m| m.server_name.clone())
            .unwrap_or_default(),
        url_path: path,
    }));
    let reply = match engine::resolve_at(&listener, q, rules) {
        ControlFlow::Break(reply) => reply,
        // Dropping a handler must not cancel a shared upstream lookup.
        ControlFlow::Continue(future) => tokio::spawn(future)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    };
    if reply.is_empty() {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(Response::builder()
        .header(CONTENT_TYPE, MEDIA)
        .body(Full::new(Bytes::from(reply)))
        .unwrap())
}

// Idle time starts after the last active stream finishes, including when
// the peer cancels an HTTP/2 stream before DNS resolution completes.
struct Activity {
    headers: Option<deadlines::Headers>,
    busy: usize,
    header_deadline: Option<Instant>,
}
struct Active(watch::Sender<Activity>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|state| {
            state.busy -= 1;
            if state
                .headers
                .as_ref()
                .is_some_and(deadlines::Headers::buffered)
            {
                state.header_deadline = Some(Instant::now() + Duration::from_secs(1));
            }
        });
    }
}

// Malformed request targets and excess leading lines fail in net/http
// before a request (including its method) reaches the handler.
#[derive(Debug)]
struct InvalidTarget(Option<h2::Error>);

impl std::fmt::Display for InvalidTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid HTTP request line")
    }
}
impl std::error::Error for InvalidTarget {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.as_ref().map(|err| err as &dyn std::error::Error)
    }
}

pub async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    listener: Arc<Listener>,
    peer: Option<IpAddr>,
    meta: Option<Arc<Meta>>,
    h2: bool,
    idle: Duration,
) -> io::Result<()> {
    let (active, mut rx) = watch::channel(Activity {
        busy: 0,
        headers: (!h2).then(deadlines::Headers::default),
        // Go's ReadTimeout applies immediately to the first HTTP/1
        // request. Subsequent headers get a deadline on the first byte.
        header_deadline: Some(if h2 {
            deadlines::Preface::deadline()
        } else {
            Instant::now() + Duration::from_secs(1)
        }),
    });
    let reads = active.clone();
    let read_deadline = || Instant::now() + Duration::from_secs(1);
    let mut preface = h2.then(deadlines::Preface::default);
    let mut stream = line::Inspect::new(stream, move |data: &mut [u8]| {
        let mut accepted = data.len();
        if let Some(p) = preface.as_mut() {
            let mut complete = false;
            reads.send_if_modified(|state| {
                let changed = p.read(data, &mut state.header_deadline);
                complete = state.header_deadline.is_none();
                changed
            });
            if complete {
                preface = None;
            }
        } else if !h2 && !data.is_empty() {
            reads.send_if_modified(|state| {
                let headers = state.headers.as_mut().unwrap();
                accepted = headers.receive(data);
                if headers.buffered() && state.busy == 0 && state.header_deadline.is_none() {
                    state.header_deadline = Some(read_deadline());
                    true
                } else {
                    false
                }
            });
        }
        accepted
    });
    let service = service_fn(move |req: Request<Incoming>| {
        let mut deadline = read_deadline();
        let mut premature = false;
        let mut original = Ok(None);
        active.send_modify(|state| {
            state.busy += 1;
            if let Some(headers) = &mut state.headers {
                let uri = req.uri().path_and_query().map_or("", |v| v.as_str());
                original = headers.start(
                    req.body().size_hint().exact(),
                    uri,
                    req.method() == Method::POST,
                );
                if let Some(limit) = state.header_deadline.take() {
                    deadline = limit;
                }
            } else {
                premature = state.header_deadline.is_some();
            }
        });
        let guard = Active(active.clone());
        let head = req.method() == Method::HEAD;
        let close_connect = !h2 && req.method() == Method::CONNECT;
        let invalid_path = !valid_encoding(req.uri().path());
        let listener = listener.clone();
        let meta = meta.clone();
        let chunked = !h2 && req.body().size_hint().exact().is_none();
        let needs_drain =
            chunked || (!h2 && req.method() == Method::POST && !req.body().is_end_stream());
        async move {
            let _guard = guard;
            if premature {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::default())
                    .unwrap());
            }
            // Go rejects invalid percent escapes before dispatching the
            // HTTP/2 stream. Hyper propagates the reason as RST_STREAM.
            if invalid_path {
                return Err(InvalidTarget(
                    h2.then(|| h2::Error::from(h2::Reason::PROTOCOL_ERROR)),
                ));
            }
            let mut consumed = false;
            let target = original.map_err(|_| InvalidTarget(None))?;
            let response = handle(req, target, deadline, listener, peer, meta, &mut consumed).await;
            if chunked && consumed {
                _guard.0.send_modify(|state| {
                    if let Some(headers) = &mut state.headers {
                        headers.body_complete();
                    }
                });
            }
            let mut reply = response.unwrap_or_else(|status| {
                Response::builder()
                    .status(status)
                    .body(Full::default())
                    .unwrap()
            });
            if close_connect || needs_drain && !consumed {
                reply.headers_mut().insert(
                    hyper::header::CONNECTION,
                    hyper::header::HeaderValue::from_static("close"),
                );
            }
            if h2 && !head && reply.body().is_end_stream() {
                reply
                    .headers_mut()
                    .entry(hyper::header::CONTENT_LENGTH)
                    .or_insert(hyper::header::HeaderValue::from_static("0"));
            }
            Ok(reply)
        }
    });
    let connection = async {
        if h2 {
            http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .initial_connection_window_size(65535)
                .initial_stream_window_size(65535)
                .max_header_list_size(4608)
                .max_concurrent_streams(128)
                .max_frame_size(16384)
                .serve_connection(TokioIo::new(&mut stream), service)
                .await
                .map(|()| false)
                .map_err(io::Error::other)
        } else {
            let result = http1::Builder::new()
                // No speculative read of the next request while the service
                // is still completing a chunked upload.
                .half_close(true)
                .timer(TokioTimer::new())
                // Activity tracks both partial headers and idle connections.
                .header_read_timeout(None)
                .max_buf_size(8192)
                .serve_connection(TokioIo::new(&mut stream), service)
                .await;
            match result {
                // This service error occurs before Hyper writes a response.
                // Match the fixed, close-delimited parse error, including for
                // HEAD. Never append a response on other service or I/O errors.
                Err(ref e)
                    if std::error::Error::source(e)
                        .is_some_and(|cause| cause.is::<InvalidTarget>()) =>
                {
                    Ok(true)
                }
                other => other.map(|()| false).map_err(io::Error::other),
            }
        }
    };
    let expiry = async move {
        loop {
            let deadline = {
                let state = rx.borrow_and_update();
                if state.busy == 0 {
                    state
                        .header_deadline
                        .or_else(|| (!idle.is_zero()).then(|| Instant::now() + idle))
                } else {
                    None
                }
            };
            if let Some(deadline) = deadline {
                match timeout_at(deadline, rx.changed()).await {
                    Err(_) => {
                        let state = rx.borrow();
                        return state.busy == 0
                            && state.header_deadline == Some(deadline)
                            && state
                                .headers
                                .as_ref()
                                .is_some_and(deadlines::Headers::incomplete_line);
                    }
                    Ok(Err(_)) => return false,
                    Ok(Ok(())) => (),
                }
            } else if rx.changed().await.is_err() {
                return false;
            }
        }
    };
    let bad_request = tokio::select! {
        result = connection => result?,
        bad_request = expiry => bad_request,
    };
    if bad_request && !stream.unflushed() {
        timeout_at(read_deadline(), async {
            stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request").await?;
            stream.shutdown().await
        }).await??;
    }
    Ok(())
}
