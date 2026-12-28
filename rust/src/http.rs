//! RFC 8484 service. Use the same resolver, concurrency budget and cache
//! as the DNS listeners, and keep path and client metadata per request.
use crate::{
    config::{Listener, Rule},
    engine,
    wire::{Meta, Query},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{ACCEPT, CONTENT_TYPE, HeaderName},
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use std::{
    collections::HashMap, convert::Infallible, io, net::IpAddr, ops::ControlFlow, sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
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
        for entry in entries {
            let path = entry.path;
            ensure!(
                path.starts_with('/')
                    && !path.contains(['{', '}', '?', '#', '%'])
                    && !path.contains(char::is_whitespace)
                    && !path.contains("//")
                    && !path.split('/').any(|s| matches!(s, "." | "..")),
                "invalid or unsupported HTTP path"
            );
            ensure!(
                routes.insert(path, resolve(&entry.exec)?).is_none(),
                "duplicate HTTP path"
            );
        }
        let subtrees = routes
            .keys()
            .filter_map(|p| p.strip_suffix('/').map(str::to_owned))
            .collect();
        Ok(Self {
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

fn route_key(path: &str) -> Result<std::borrow::Cow<'_, str>, StatusCode> {
    if !path.contains('%') {
        return Ok(path.into());
    }
    let mut key = String::with_capacity(path.len());
    for part in path.split('/').skip(1) {
        if !valid_encoding(part) {
            return Err(StatusCode::BAD_REQUEST);
        }
        key.push('/');
        let decoded = percent_decode_str(part)
            .decode_utf8()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        // Configured literal paths cannot contain '%'.
        if decoded.contains('/') {
            key.push('%');
        } else {
            key.push_str(&decoded);
        }
    }
    Ok(key.into())
}

fn get_wire(query: &str) -> Option<Vec<u8>> {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode_str(key).eq(b"dns".iter().copied()) {
            let s = percent_decode_str(value).decode_utf8().ok()?;
            if s.len() > MAX.div_ceil(3) * 4 {
                return None;
            }
            return URL_SAFE_NO_PAD.decode(s.as_bytes()).ok();
        }
    }
    None
}

async fn handle(
    req: Request<Incoming>,
    deadline: Instant,
    listener: Arc<Listener>,
    peer: Option<IpAddr>,
    meta: Option<Arc<Meta>>,
) -> Result<Response<Full<Bytes>>, StatusCode> {
    const BAD: StatusCode = StatusCode::BAD_REQUEST;
    let routes = listener.http.as_ref().unwrap();
    let raw = req.uri().path();
    let cleaned = clean(raw);
    let key = route_key(&cleaned)?;
    let slash =
        !routes.entries.contains_key(key.as_ref()) && routes.subtrees.contains(key.as_ref());
    if slash || cleaned != raw {
        let mut location = cleaned.into_owned();
        if slash {
            location.push('/');
        }
        if let Some(query) = req.uri().query() {
            location.push('?');
            location.push_str(query);
        }
        return Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header("location", location)
            .body(Full::default())
            .map_err(|_| BAD);
    }
    let rules = routes.lookup(&key).ok_or(StatusCode::NOT_FOUND)?;
    let path = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| BAD)?
        .into_owned();
    let mut client = peer;
    if let Some(header) = &routes.header
        && let Some(value) = req.headers().get(header)
        && !value.is_empty()
    {
        let raw = value.to_str().map_err(|_| BAD)?;
        client = Some(raw.split(',').next().unwrap().parse().map_err(|_| BAD)?);
    }
    let data = match *req.method() {
        Method::GET if req.headers().get(ACCEPT).is_some_and(|v| v == MEDIA) => {
            Bytes::from(get_wire(req.uri().query().unwrap_or_default()).ok_or(BAD)?)
        }
        Method::POST => {
            // Read even a rejected small POST before replying. Otherwise a
            // client reusing HTTP/1.1 may write into an already closed socket.
            let valid = req.headers().get(CONTENT_TYPE).is_some_and(|v| v == MEDIA);
            let _slot = routes
                .uploads
                .try_acquire()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let body = timeout_at(deadline, Limited::new(req.into_body(), MAX).collect())
                .await
                .map_err(|_| BAD)?
                .map_err(|_| BAD)?
                .to_bytes();
            if !valid {
                return Err(BAD);
            }
            body
        }
        _ => return Err(BAD),
    };
    let mut q = Query::parse_stream(&data).ok_or(BAD)?;
    q.client = client.map(|ip| ip.to_canonical());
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
#[derive(Clone, Copy)]
struct Activity {
    busy: usize,
    header_deadline: Option<Instant>,
}
struct Active(watch::Sender<Activity>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|state| state.busy -= 1);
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
        header_deadline: None,
    });
    let reads = active.clone();
    let read_deadline = || Instant::now() + Duration::from_secs(1);
    let stream = tokio_util::io::InspectReader::new(stream, move |data| {
        if !h2 && !data.is_empty() {
            reads.send_if_modified(|state| {
                if state.busy == 0 && state.header_deadline.is_none() {
                    state.header_deadline = Some(read_deadline());
                    true
                } else {
                    false
                }
            });
        }
    });
    let service = service_fn(move |req| {
        let mut deadline = read_deadline();
        active.send_modify(|state| {
            state.busy += 1;
            if let Some(limit) = state.header_deadline.take() {
                deadline = limit;
            }
        });
        let guard = Active(active.clone());
        let response = handle(req, deadline, listener.clone(), peer, meta.clone());
        async move {
            let _guard = guard;
            Ok::<_, Infallible>(response.await.unwrap_or_else(|status| {
                Response::builder()
                    .status(status)
                    .body(Full::default())
                    .unwrap()
            }))
        }
    });
    let stream = TokioIo::new(stream);
    let connection = async move {
        if h2 {
            http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .initial_connection_window_size(65535)
                .initial_stream_window_size(65535)
                .max_header_list_size(4608)
                .max_concurrent_streams(128)
                .max_frame_size(16384)
                .serve_connection(stream, service)
                .await
        } else {
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(idle)
                .max_buf_size(8192)
                .serve_connection(stream, service)
                .await
        }
    };
    let expiry = async move {
        loop {
            let state = *rx.borrow_and_update();
            if state.busy != 0 {
                if rx.changed().await.is_err() {
                    break;
                }
            } else if !matches!(
                timeout_at(
                    state
                        .header_deadline
                        .unwrap_or_else(|| Instant::now() + idle),
                    rx.changed()
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    };
    tokio::select! {
        result = connection => result.map_err(io::Error::other),
        () = expiry => Ok(()),
    }
}
