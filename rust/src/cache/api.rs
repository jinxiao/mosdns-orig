//! Stage HTTP transfers in anonymous files. Keep compression and cache
//! maintenance off the DNS workers, including for cancelled requests.
use super::{Cache, EntryState, InspectPage, InspectQuery, MatchMode, Overview, SortBy};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};

use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{BufReader, Seek},
    sync::Arc,
    time::Duration,
};
use tokio::{fs::File, io::AsyncWriteExt, sync::Semaphore};
use tokio_util::io::ReaderStream;

pub type ReverseRoutes = HashMap<String, Arc<crate::reverse::Reverse>>;
pub type Caches = HashMap<String, Arc<Cache>>;
const ERROR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const MAX_TRANSFER: u64 = 512 << 20;
const MAX_DECODED: u64 = 4 << 30;

struct Api {
    manual: HashMap<String, crate::reload::Job>,
    reverse: ReverseRoutes,
    caches: Caches,
    transfers: Arc<Semaphore>,
}

// Mount("x") also serves "x/". Mount("x/") only serves "x/".
fn mounted<'a, T>(routes: &'a HashMap<String, T>, path: &str) -> Option<&'a T> {
    routes.get(path).or_else(|| {
        let tag = path.strip_suffix('/')?;
        if tag.ends_with('/') {
            return None;
        }
        routes.get(tag)
    })
}

impl Api {
    fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub fn router(
    caches: Caches,
    reverse: ReverseRoutes,
    manual: HashMap<String, crate::reload::Job>,
) -> Router {
    Router::new()
        .route("/plugins/{*path}", any(handle))
        .with_state(Arc::new(Api {
            caches,
            reverse,
            manual,
            transfers: Arc::new(Semaphore::new(2)),
        }))
}

async fn handle(
    Path(path): Path<String>,
    State(api): State<Arc<Api>>,
    method: Method,
    uri: axum::http::Uri,
    body: Body,
) -> Result<Response, StatusCode> {
    if let Some(reverse) = mounted(&api.reverse, &path) {
        if method != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        return Ok(reverse.http(&uri));
    }
    // An exact plugin mount takes priority over actions of its parent.
    // A cache or a reloadable set has no handler at its own root.
    if api.caches.contains_key(&path) || api.manual.contains_key(&path) {
        return Err(StatusCode::NOT_FOUND);
    }
    let slash = path.rfind('/').ok_or(StatusCode::NOT_FOUND)?;
    let (root, action) = path.split_at(slash + 1);
    // Keep read-only aliases, but never dispatch updates through escaped
    // slashes or percent-encoded action names.
    if matches!(action, "reload" | "flush" | "load_dump") {
        let raw = uri
            .path()
            .strip_prefix("/plugins/")
            .ok_or(StatusCode::NOT_FOUND)?;
        if raw != path && raw != crate::reload::tag_path(&path) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    if action == "reload" {
        let job = mounted(&api.manual, root).ok_or(StatusCode::NOT_FOUND)?;
        if method != Method::POST {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        return Ok(crate::reload::manual(job.clone()).await);
    }
    let cache = mounted(&api.caches, root)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)?;
    // Do not dispatch HEAD to GET, which would flush a live cache.
    match (action, method) {
        ("flush", Method::GET) => flush(cache, api, uri.query()).await,
        ("dump", Method::GET) => export(cache, api).await,
        ("load_dump", Method::POST) => import(cache, api, body).await,
        ("flush" | "dump" | "load_dump", _) => Err(StatusCode::METHOD_NOT_ALLOWED),
        _ => Err(StatusCode::NOT_FOUND),
    }
}

struct PurgeQuery {
    domain: String,
    subdomains: bool,
    qtype: Option<u16>,
}

fn parse_qtype(raw: &str) -> Result<u16, &'static str> {
    if let Ok(n) = raw.parse::<u16>() {
        return Ok(n);
    }
    match raw.to_ascii_uppercase().as_str() {
        "A" => Ok(1),
        "NS" => Ok(2),
        "CNAME" => Ok(5),
        "SOA" => Ok(6),
        "PTR" => Ok(12),
        "MX" => Ok(15),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        "SRV" => Ok(33),
        "NAPTR" => Ok(35),
        "SVCB" => Ok(64),
        "HTTPS" => Ok(65),
        "ANY" => Ok(255),
        _ => Err("invalid qtype parameter"),
    }
}

fn decode_query_part(raw: &str) -> Result<String, &'static str> {
    if !crate::http::valid_encoding(raw) {
        return Err("invalid percent-encoding");
    }
    let replaced;
    let src = if raw.contains('+') {
        replaced = raw.replace('+', " ");
        &replaced
    } else {
        raw
    };
    percent_encoding::percent_decode_str(src)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| "invalid UTF-8 query parameter")
}

fn parse_purge_query(query: Option<&str>) -> Result<Option<PurgeQuery>, &'static str> {
    let Some(query) = query else {
        return Ok(None);
    };
    let mut domain = None;
    let mut subdomains = false;
    let mut qtype = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode_query_part(raw_k)?;
        let v = decode_query_part(raw_v)?;
        match k.as_str() {
            "domain" => domain = Some(v),
            "subdomains" => {
                subdomains = match v.to_ascii_lowercase().as_str() {
                    "" | "1" | "true" | "yes" => true,
                    "0" | "false" | "no" => false,
                    _ => return Err("invalid subdomains parameter"),
                };
            }
            "qtype" => qtype = Some(parse_qtype(&v)?),
            _ => {}
        }
    }
    let Some(domain) = domain else {
        return Ok(None);
    };
    if domain.trim().is_empty() {
        return Err("empty domain parameter");
    }
    Ok(Some(PurgeQuery {
        domain,
        subdomains,
        qtype,
    }))
}

async fn flush(
    cache: Arc<Cache>,
    api: Arc<Api>,
    query: Option<&str>,
) -> Result<Response, StatusCode> {
    let purge = match parse_purge_query(query) {
        Ok(purge) => purge,
        Err(msg) => {
            return Ok((
                StatusCode::BAD_REQUEST,
                [("x-content-type-options", "nosniff")],
                format!("{msg}\n"),
            )
                .into_response());
        }
    };
    let permit = api.permit()?;
    if let Some(purge) = purge {
        let removed = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            cache.purge(&purge.domain, purge.subdomains, purge.qtype)
        })
        .await
        .map_err(|_| ERROR)?;
        return match removed {
            Ok(n) => Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                format!("{{\"removed\":{n}}}\n"),
            )
                .into_response()),
            Err(e) => Ok((
                StatusCode::BAD_REQUEST,
                [("x-content-type-options", "nosniff")],
                format!("{e}\n"),
            )
                .into_response()),
        };
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        cache.flush_all();
    })
    .await
    .map_err(|_| ERROR)?;
    Ok(StatusCode::OK.into_response())
}

async fn export(cache: Arc<Cache>, api: Arc<Api>) -> Result<Response, StatusCode> {
    let permit = api.permit()?;
    let result = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let mut file = tempfile::tempfile()?;
        cache.write_dump(super::dump::Limited(&mut file, MAX_TRANSFER), MAX_DECODED)?;
        let size = file.stream_position()?;
        file.rewind()?;
        Ok((file, size, permit))
    })
    .await
    .map_err(|_| ERROR)?;
    let (file, size, permit) = match result {
        Ok(transfer) => transfer,
        Err(e) => {
            // Only expose a known packing error. Never leak temporary
            // paths, filesystem errors or the configured address itself.
            let err = e.downcast_ref::<super::dump::InvalidDump>().ok_or(ERROR)?;
            return Ok((
                ERROR,
                [("x-content-type-options", "nosniff")],
                format!("{}\n", err.0),
            )
                .into_response());
        }
    };
    let body = download(file, permit, Duration::from_secs(120));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &size.to_string()),
        ],
        body,
    )
        .into_response())
}

async fn import(cache: Arc<Cache>, api: Arc<Api>, mut body: Body) -> Result<Response, StatusCode> {
    let permit = api.permit()?;
    let file = tokio::task::spawn_blocking(tempfile::tempfile)
        .await
        .map_err(|_| ERROR)?
        .map_err(|_| ERROR)?;
    let mut file = File::from_std(file);
    let mut total = 0u64;
    tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(frame) = body.frame().await {
            if let Ok(bytes) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() {
                total += bytes.len() as u64;
                if total > MAX_TRANSFER {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                file.write_all(&bytes).await.map_err(|_| ERROR)?;
            }
        }
        file.flush().await.map_err(|_| ERROR)
    })
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    let mut file = file.into_std().await;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        file.rewind().map_err(|_| ERROR)?;
        match cache.read_dump(BufReader::new(file), MAX_DECODED + 1) {
            Ok(()) => Ok(StatusCode::OK.into_response()),
            Err(e) => {
                let message = e
                    .downcast_ref::<super::dump::InvalidDump>()
                    .map_or("invalid cache dump", |err| err.0.as_str());
                Ok((
                    StatusCode::BAD_REQUEST,
                    [("x-content-type-options", "nosniff")],
                    format!("{message}\n"),
                )
                    .into_response())
            }
        }
    })
    .await
    .map_err(|_| ERROR)?
}

fn download(
    file: std::fs::File,
    permit: tokio::sync::OwnedSemaphorePermit,
    timeout: Duration,
) -> Body {
    let (reader, mut writer) = tokio::io::duplex(64 * 1024);
    // The consumer may stop polling the body. A separate task owns the
    // deadline, file and permit. Content-Length exposes a timeout as EOF.
    tokio::spawn(async move {
        let _permit = permit;
        let mut file = File::from_std(file);
        let _ = tokio::time::timeout(timeout, tokio::io::copy(&mut file, &mut writer)).await;
    });
    Body::from_stream(ReaderStream::new(reader))
}

const MAX_ADMIN_BODY: usize = 8 * 1024;

struct AdminApi {
    caches: Caches,
    ops: Arc<Semaphore>,
}

pub fn admin_router(caches: Caches) -> Router {
    Router::new()
        .route("/api/caches", any(admin_list))
        .route("/api/caches/{*path}", any(admin_path))
        .with_state(Arc::new(AdminApi {
            caches,
            ops: Arc::new(Semaphore::new(4)),
        }))
}

fn json_response(status: StatusCode, body: impl Serialize) -> Response {
    match serde_json::to_vec(&body) {
        Ok(bytes) => (
            status,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            r#"{"error":"internal error"}"#,
        )
            .into_response(),
    }
}

fn json_error(status: StatusCode, message: &str) -> Response {
    #[derive(Serialize)]
    struct ErrorBody<'a> {
        error: &'a str,
    }
    json_response(status, ErrorBody { error: message })
}

fn resolve_cache<'a>(caches: &'a Caches, root: &str) -> Option<(&'a str, &'a Arc<Cache>)> {
    if let Some((k, v)) = caches.get_key_value(root) {
        return Some((k.as_str(), v));
    }
    let tag = root.strip_suffix('/')?;
    if tag.ends_with('/') {
        return None;
    }
    caches.get_key_value(tag).map(|(k, v)| (k.as_str(), v))
}

async fn admin_list(State(api): State<Arc<AdminApi>>, method: Method) -> Response {
    if method != Method::GET {
        return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let Ok(permit) = api.ops.clone().acquire_owned().await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    let caches: Vec<(String, Arc<Cache>)> = api
        .caches
        .iter()
        .map(|(tag, cache)| (tag.clone(), cache.clone()))
        .collect();
    #[derive(Serialize)]
    struct CacheItem {
        tag: String,
        #[serde(flatten)]
        overview: Overview,
    }
    #[derive(Serialize)]
    struct CacheList {
        caches: Vec<CacheItem>,
    }
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut items: Vec<CacheItem> = caches
            .into_iter()
            .map(|(tag, cache)| CacheItem {
                tag,
                overview: cache.overview(),
            })
            .collect();
        items.sort_by(|a, b| a.tag.cmp(&b.tag));
        CacheList { caches: items }
    })
    .await;
    match result {
        Ok(list) => json_response(StatusCode::OK, list),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

async fn admin_path(
    Path(path): Path<String>,
    State(api): State<Arc<AdminApi>>,
    method: Method,
    uri: axum::http::Uri,
    body: Body,
) -> Response {
    let Some(slash) = path.rfind('/') else {
        return json_error(StatusCode::NOT_FOUND, "not found");
    };
    let (root, action) = path.split_at(slash + 1);
    let Some((tag, cache)) = resolve_cache(&api.caches, root) else {
        return json_error(StatusCode::NOT_FOUND, "not found");
    };
    let tag = tag.to_owned();
    let cache = cache.clone();
    match action {
        "entries" => {
            if method != Method::GET {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            admin_inspect(tag, cache, api, uri.query()).await
        }
        "purge" => {
            let Some(raw) = uri.path().strip_prefix("/api/caches/") else {
                return json_error(StatusCode::NOT_FOUND, "not found");
            };
            if raw != path && raw != crate::reload::tag_path(&path) {
                return json_error(StatusCode::NOT_FOUND, "not found");
            }
            if method != Method::POST {
                return json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }
            admin_purge(cache, api, body).await
        }
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

fn parse_inspect_query(query: Option<&str>) -> Result<InspectQuery, &'static str> {
    let mut parsed = InspectQuery::default();
    let Some(query) = query else {
        return Ok(parsed);
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode_query_part(raw_k)?;
        let v = decode_query_part(raw_v)?;
        match k.as_str() {
            "q" => parsed.q = v,
            "match" => {
                parsed.match_mode = match v.to_ascii_lowercase().as_str() {
                    "" | "contains" => MatchMode::Contains,
                    "exact" => MatchMode::Exact,
                    "suffix" => MatchMode::Suffix,
                    _ => return Err("invalid match parameter"),
                };
            }
            "qtype" => {
                parsed.qtype = if v.trim().is_empty() {
                    None
                } else {
                    Some(parse_qtype(v.trim())?)
                };
            }
            "state" => {
                parsed.state = match v.to_ascii_lowercase().as_str() {
                    "" | "all" => EntryState::All,
                    "fresh" => EntryState::Fresh,
                    "stale" => EntryState::Stale,
                    _ => return Err("invalid state parameter"),
                };
            }
            "sort" => {
                parsed.sort = match v.to_ascii_lowercase().as_str() {
                    "" | "hits" => SortBy::Hits,
                    "domain" => SortBy::Domain,
                    "ttl" => SortBy::Ttl,
                    _ => return Err("invalid sort parameter"),
                };
            }
            "offset" => {
                parsed.offset = if v.is_empty() {
                    0
                } else {
                    v.parse().map_err(|_| "invalid offset parameter")?
                };
            }
            "limit" => {
                parsed.limit = if v.is_empty() {
                    0
                } else {
                    v.parse().map_err(|_| "invalid limit parameter")?
                };
            }
            _ => {}
        }
    }
    Ok(parsed)
}

async fn admin_inspect(
    tag: String,
    cache: Arc<Cache>,
    api: Arc<AdminApi>,
    query: Option<&str>,
) -> Response {
    let query = match parse_inspect_query(query) {
        Ok(q) => q,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };
    let Ok(permit) = api.ops.clone().acquire_owned().await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    #[derive(Serialize)]
    struct EntriesResponse {
        tag: String,
        #[serde(flatten)]
        page: InspectPage,
    }
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        cache.inspect(&query)
    })
    .await;
    match result {
        Ok(Ok(page)) => json_response(StatusCode::OK, EntriesResponse { tag, page }),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AdminPurgeRequest {
    domain: Option<String>,
    subdomains: bool,
    qtype: Option<String>,
    all: bool,
}

#[derive(Serialize)]
struct AdminPurgeResponse {
    removed: usize,
    flushed: bool,
}

async fn read_bounded_body(
    mut body: Body,
    max: usize,
) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| (StatusCode::BAD_REQUEST, "failed to read body"))?;
            if let Ok(bytes) = frame.into_data() {
                if buf.len().saturating_add(bytes.len()) > max {
                    return Err((StatusCode::PAYLOAD_TOO_LARGE, "request body too large"));
                }
                buf.extend_from_slice(&bytes);
            }
        }
        Ok(buf)
    })
    .await;
    match read {
        Ok(res) => res,
        Err(_) => Err((StatusCode::REQUEST_TIMEOUT, "request body timeout")),
    }
}

async fn admin_purge(cache: Arc<Cache>, api: Arc<AdminApi>, body: Body) -> Response {
    let data = match read_bounded_body(body, MAX_ADMIN_BODY).await {
        Ok(data) => data,
        Err((status, msg)) => return json_error(status, msg),
    };
    let req: AdminPurgeRequest = match serde_json::from_slice(&data) {
        Ok(req) => req,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "invalid JSON body"),
    };
    let Ok(permit) = api.ops.clone().acquire_owned().await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    if req.all {
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            cache.flush_all()
        })
        .await;
        return match result {
            Ok(removed) => json_response(
                StatusCode::OK,
                AdminPurgeResponse {
                    removed,
                    flushed: true,
                },
            ),
            Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };
    }
    let Some(domain) = req.domain.filter(|d| !d.trim().is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "domain or all=true is required");
    };
    let qtype = match req.qtype.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match parse_qtype(raw) {
            Ok(code) => Some(code),
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        },
    };
    let subdomains = req.subdomains;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        cache.purge(&domain, subdomains, qtype)
    })
    .await;
    match result {
        Ok(Ok(removed)) => json_response(
            StatusCode::OK,
            AdminPurgeResponse {
                removed,
                flushed: false,
            },
        ),
        Ok(Err(e)) => json_error(StatusCode::BAD_REQUEST, &e.to_string()),
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

#[tokio::test]
async fn stalled_download_releases_permit() {
    let sem = Arc::new(Semaphore::new(1));
    let permit = sem.clone().try_acquire_owned().unwrap();
    let file = tempfile::tempfile().unwrap();
    file.set_len(256 * 1024).unwrap();
    let body = download(file, permit, Duration::from_millis(20));
    let _released = tokio::time::timeout(Duration::from_secs(2), sem.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(body);
}

#[cfg(test)]
mod admin_tests {
    use super::*;
    use crate::cache::Options;
    use crate::wire::Query;
    use axum::http::Request;
    use serde_json::Value;
    use tower_service::Service;

    fn make_query(name: &str, qtype: u16) -> Query<'static> {
        let wire_name = domain::base::Name::<Vec<u8>>::from_chars(name.chars())
            .unwrap()
            .into_octets();
        let mut pkt = vec![0, 21, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        Query::parse(&pkt).unwrap().into_owned()
    }

    async fn send(
        router: &mut Router,
        method: &str,
        uri: &str,
        body: impl Into<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(body.into())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, headers, json)
    }

    #[tokio::test]
    async fn admin_api_lists_inspects_purges_and_supports_nested_tags() {
        let reg = prometheus::Registry::new();
        let mut main_cache = Cache::new(Options {
            size: 64,
            lazy_cache_ttl: 300,
            prefetch_threshold: 2,
            ..Options::default()
        })
        .unwrap();
        main_cache.stats = Some(crate::metrics::CacheStats::new(&reg, "main", true).unwrap());
        let main_cache = Arc::new(main_cache);

        let nested_cache = Arc::new(Cache::new(Options::with_size(32)).unwrap());

        let v4 = "192.0.2.1".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();

        let q_a = make_query("example.com.", 1);
        let q_aaaa = make_query("example.com.", 28);
        let q_sub = make_query("api.example.com.", 1);
        let q_sib = make_query("notexample.com.", 1);
        main_cache.put(&q_a, &q_a.addresses(&[v4], 60).unwrap(), None);
        main_cache.put(&q_aaaa, &q_aaaa.addresses(&[v6], 60).unwrap(), None);
        main_cache.put(&q_sub, &q_sub.addresses(&[v4], 60).unwrap(), None);
        main_cache.put(&q_sib, &q_sib.addresses(&[v4], 60).unwrap(), None);
        let hit = main_cache.get(&q_a).unwrap();
        main_cache.stats.as_ref().unwrap().record(Some(&hit));

        let q_nested = make_query("nested.internal.", 1);
        nested_cache.put(&q_nested, &q_nested.addresses(&[v4], 45).unwrap(), None);

        let mut caches = Caches::new();
        caches.insert("team/cache".into(), nested_cache.clone());
        caches.insert("main".into(), main_cache.clone());
        let mut app = admin_router(caches.clone());

        // GET /api/caches returns sorted overview list.
        let (status, _, body) = send(&mut app, "GET", "/api/caches", Body::empty()).await;
        assert_eq!(status, StatusCode::OK);
        let list = body["caches"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["tag"], "main");
        assert_eq!(list[0]["size"], 4);
        assert_eq!(list[0]["capacity"], 64);
        assert_eq!(list[0]["lazy_cache_ttl"], 300);
        assert_eq!(list[0]["prefetch_enabled"], true);
        assert_eq!(list[0]["dump_configured"], false);
        assert_eq!(list[0]["hits"], 1);
        assert_eq!(list[0]["lazy_hits"], 0);
        assert_eq!(list[0]["misses"], 0);
        assert_eq!(list[1]["tag"], "team/cache");
        assert_eq!(list[1]["size"], 1);
        assert_eq!(list[1]["capacity"], 32);

        // Wrong method on /api/caches returns 405 JSON.
        let (status, _, body) = send(&mut app, "POST", "/api/caches", Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(body["error"].is_string());

        // GET /api/caches/main/entries with suffix + qtype + sort + pagination.
        let (status, _, body) = send(
            &mut app,
            "GET",
            "/api/caches/main/entries?q=example.com&match=suffix&qtype=A&state=fresh&sort=domain&offset=0&limit=10",
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["tag"], "main");
        assert_eq!(body["total"], 4);
        assert_eq!(body["matched"], 2);
        assert_eq!(body["offset"], 0);
        assert_eq!(body["limit"], 10);
        let entries = body["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["domain"], "api.example.com");
        assert_eq!(entries[1]["domain"], "example.com");
        assert_eq!(entries[1]["hits"], 1);
        assert!(entries[1].get("ecs").is_none());

        // Nested cache tag inspect works cleanly.
        let (status, _, body) = send(
            &mut app,
            "GET",
            "/api/caches/team/cache/entries",
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["tag"], "team/cache");
        assert_eq!(body["total"], 1);
        assert_eq!(body["entries"][0]["domain"], "nested.internal");

        // Invalid query params return 400 JSON.
        for bad_qs in [
            "match=regex",
            "qtype=BOGUS",
            "state=expired",
            "sort=random",
            "offset=abc",
            "limit=-5",
        ] {
            let (status, _, body) = send(
                &mut app,
                "GET",
                &format!("/api/caches/main/entries?{bad_qs}"),
                Body::empty(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_qs}");
            assert!(body["error"].is_string());
        }

        // Unknown tag / action -> 404 JSON; wrong method -> 405 JSON.
        for uri in [
            "/api/caches/unknown/entries",
            "/api/caches/main/unknown",
            "/api/caches/main",
        ] {
            let (status, _, body) = send(&mut app, "GET", uri, Body::empty()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(body["error"], "not found");
        }
        let (status, _, _) = send(&mut app, "GET", "/api/caches/main/purge", Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, _) =
            send(&mut app, "POST", "/api/caches/main/entries", Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // Escaped slash on purge is rejected.
        let (status, _, _) = send(
            &mut app,
            "POST",
            "/api/caches/team%2Fcache/purge",
            r#"{"all":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Purge validation errors: invalid JSON, missing domain/all, invalid qtype, invalid domain, oversized body.
        let (status, _, _) = send(&mut app, "POST", "/api/caches/main/purge", "not-json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = send(&mut app, "POST", "/api/caches/main/purge", "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "domain or all=true is required");
        let (status, _, _) = send(
            &mut app,
            "POST",
            "/api/caches/main/purge",
            r#"{"domain":"example.com","qtype":"NOPE"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = send(
            &mut app,
            "POST",
            "/api/caches/main/purge",
            r#"{"domain":"bad..name"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let big = " ".repeat(MAX_ADMIN_BODY + 1);
        let (status, _, _) = send(&mut app, "POST", "/api/caches/main/purge", big).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        // Purge single domain + qtype=A removes only apex A.
        let (status, _, body) = send(
            &mut app,
            "POST",
            "/api/caches/main/purge",
            r#"{"domain":"example.com","qtype":"A"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        assert_eq!(body["flushed"], false);
        assert_eq!(main_cache.overview().size, 3);

        // Subdomain purge removes remaining example.com AAAA and api.example.com A, keeping notexample.com.
        let (status, _, body) = send(
            &mut app,
            "POST",
            "/api/caches/main/purge",
            r#"{"domain":"example.com","subdomains":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 2);
        assert_eq!(body["flushed"], false);
        assert_eq!(main_cache.overview().size, 1);

        // Full flush with all=true removes the remaining entry.
        let (status, _, body) = send(
            &mut app,
            "POST",
            "/api/caches/main/purge",
            r#"{"all":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        assert_eq!(body["flushed"], true);
        assert_eq!(main_cache.overview().size, 0);

        // Nested tag purge works cleanly.
        let (status, _, body) = send(
            &mut app,
            "POST",
            "/api/caches/team/cache/purge",
            r#"{"all":true}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        assert_eq!(body["flushed"], true);
        assert_eq!(nested_cache.overview().size, 0);

        // Legacy /plugins/{tag}/flush remains 100% compatible.
        main_cache.put(&q_a, &q_a.addresses(&[v4], 60).unwrap(), None);
        let mut legacy = router(caches, ReverseRoutes::new(), HashMap::new());
        let resp = legacy
            .call(
                Request::builder()
                    .method("GET")
                    .uri("/plugins/main/flush")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(main_cache.overview().size, 0);
    }
}
