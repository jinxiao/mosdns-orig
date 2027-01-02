//! Status routes use the same in-tree assets and DNS handlers as the main
//! server. Only the diagnostic request collects events and answer provenance.
mod assets;
mod graph;
mod media;
use crate::{
    config::{Listener, Rule},
    forward::Forward,
    wire::{Meta, Query},
};
use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
pub use graph::{Builder, address};
use hickory_proto::rr::RData;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::Semaphore;

struct Entry {
    listener: Arc<Listener>,
    path: String,
    target: String,
    rules: Arc<Vec<Rule>>,
}
pub struct Service {
    details: bool,
    graph: Bytes,
    groups: Vec<(String, Arc<Forward>, Vec<usize>)>,
    entries: Vec<Entry>,
    slots: Semaphore,
}
fn dns_name(name: &hickory_proto::rr::Name) -> String {
    let mut text = String::new();
    for label in name.iter() {
        crate::wire::push_literal(&mut text, label);
    }
    text.push('.');
    text
}
fn json_response(value: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}
pub(crate) fn same_origin(h: &HeaderMap) -> bool {
    if let Some(site) = h.get("sec-fetch-site") {
        return site == "same-origin" || site == "none";
    }
    let Some(origin) = h.get(header::ORIGIN) else {
        return true;
    };
    let Some(host) = h.get(header::HOST) else {
        return false;
    };
    matches_host(origin, host)
}

fn matches_host(origin: &header::HeaderValue, host: &header::HeaderValue) -> bool {
    let Ok(uri) = origin
        .to_str()
        .unwrap_or_default()
        .parse::<axum::http::Uri>()
    else {
        return false;
    };
    matches!(uri.scheme_str(), Some("http" | "https"))
        && uri.authority().is_some_and(|a| host == a.as_str())
}
fn trace_denial(h: &HeaderMap) -> Option<&'static str> {
    // net/http treats an empty field like an absent field. Do not let
    // an empty first field mask another Origin or Sec-Fetch-Site.
    const BAD_SITE: &str = "cross-origin request detected from Sec-Fetch-Site header\n";
    const BAD_ORIGIN: &str = "cross-origin request detected, and/or browser is out of date: Sec-Fetch-Site is missing, and Origin does not match Host\n";
    let mut sites = h.get_all("sec-fetch-site").iter();
    if let Some(site) = sites.next() {
        if sites.next().is_some() {
            return Some(BAD_SITE);
        }
        if !site.is_empty() {
            return (site != "same-origin" && site != "none").then_some(BAD_SITE);
        }
    }
    let mut origins = h.get_all(header::ORIGIN).iter();
    let origin = origins.next()?;
    let valid = origin.is_empty()
        || h.get(header::HOST)
            .is_some_and(|host| matches_host(origin, host));
    (origins.next().is_some() || !valid).then_some(BAD_ORIGIN)
}

#[test]
fn ambiguous_trace_origins_are_denied() {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "local.test".parse().unwrap());
    headers.insert(header::ORIGIN, "https://outside.test".parse().unwrap());
    headers.insert("sec-fetch-site", "".parse().unwrap());
    headers.append("sec-fetch-site", "same-origin".parse().unwrap());
    assert!(trace_denial(&headers).is_some());
    headers.remove("sec-fetch-site");
    headers.insert(header::ORIGIN, "".parse().unwrap());
    headers.append(header::ORIGIN, "https://outside.test".parse().unwrap());
    assert!(trace_denial(&headers).is_some());
}

async fn protect(req: Request, next: Next) -> Response {
    if req.method() == Method::POST
        && let Some(reason) = trace_denial(req.headers())
    {
        return (
            StatusCode::FORBIDDEN,
            [("x-content-type-options", "nosniff")],
            reason,
        )
            .into_response();
    }
    let mut resp = next.run(req).await;
    for (name, val) in [
        (
            "content-security-policy",
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        resp.headers_mut()
            .insert(name, header::HeaderValue::from_static(val));
    }
    // ServeFileFS drops cache metadata on a range error.
    if resp.status() != StatusCode::RANGE_NOT_SATISFIABLE {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    resp
}
impl Service {
    pub fn router(self) -> Router {
        const INDEX: &str = include_str!("../../pkg/status/web/index.html");
        let mut router = Router::new();
        for (path, mime, data) in [
            ("/status", "text/html; charset=utf-8", INDEX),
            ("/status/", "text/html; charset=utf-8", INDEX),
            (
                "/status/style.css",
                "text/css; charset=utf-8",
                include_str!("../../pkg/status/web/style.css"),
            ),
            (
                "/status/app.js",
                "text/javascript; charset=utf-8",
                include_str!("../../pkg/status/web/app.js"),
            ),
            (
                "/status/auth.js",
                "text/javascript; charset=utf-8",
                include_str!("../../pkg/status/web/auth.js"),
            ),
            (
                "/status/cache.js",
                "text/javascript; charset=utf-8",
                include_str!("../../pkg/status/web/cache.js"),
            ),
            (
                "/status/flow.js",
                "text/javascript; charset=utf-8",
                include_str!("../../pkg/status/web/flow.js"),
            ),
        ] {
            router = router.route(
                path,
                get(move |req: Request| async move {
                    assets::serve(req.headers(), mime, data.as_bytes())
                }),
            );
        }
        router
            .route(
                "/status/graph",
                get(|State(s): State<Arc<Self>>| async move {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        s.graph.clone(),
                    )
                }),
            )
            .route("/status/upstreams", get(Self::upstreams))
            .route("/status/trace", post(Self::trace))
            .layer(middleware::from_fn(protect))
            .with_state(Arc::new(self))
    }
    async fn upstreams(State(s): State<Arc<Self>>) -> Response {
        let mut rows = Vec::new();
        for (group, f, indices) in &s.groups {
            for &index in indices {
                rows.push(f.row(group, index, s.details));
            }
        }
        json_response(Value::Array(rows))
    }
    async fn trace(
        State(s): State<Arc<Self>>,
        ConnectInfo(peer): ConnectInfo<SocketAddr>,
        req: Request,
    ) -> Result<Response, (StatusCode, &'static str)> {
        if !req
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(media::is_json)
        {
            return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "请使用 JSON 请求\n"));
        }
        const BAD: (StatusCode, &str) = (
            StatusCode::BAD_REQUEST,
            "无效的请求或解析入口，请刷新页面\n",
        );
        const INVALID: (StatusCode, &str) = (
            StatusCode::BAD_REQUEST,
            "请输入有效的域名，并选择 A、AAAA、CNAME 或 NS\n",
        );
        let data = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            to_bytes(req.into_body(), 2048),
        )
        .await
        .map_err(|_| BAD)?
        .map_err(|_| BAD)?;
        let input: Input = serde_json::from_slice(&data).map_err(|_| BAD)?;
        let entry = s.entries.get(input.entry).ok_or(BAD)?;
        let (name, kind, wire) = input.packet().ok_or(INVALID)?;
        let _permit = s.slots.try_acquire().map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "当前追踪请求过多，请稍后重试\n",
            )
        })?;
        let mut q = if entry.listener.tcp.is_none() && entry.listener.quic.is_none() {
            Query::parse(&wire)
        } else {
            Query::parse_stream(&wire)
        }
        .ok_or(INVALID)?;
        q.client = Some(peer.ip().to_canonical());
        q.meta = Some(Arc::new(Meta {
            server_name: String::new(),
            url_path: entry.path.as_bytes().to_vec(),
        }));
        let recorder = Arc::new(Recorder::default());
        let start = Instant::now();
        let (answer, mut source) =
            crate::engine::diagnose(&entry.listener, q, &entry.rules, recorder.clone()).await;
        let elapsed = start.elapsed().as_secs_f64() * 1000.;
        if !s.details {
            source.as_object_mut().unwrap().remove("address");
        }
        let (events, overflow) = recorder.finish();
        let reply = crate::wire::decode_message(&answer)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "invalid response"))?;
        let mut truncated = overflow || reply.truncated();
        let mut records = Vec::new();
        let mut answers = Vec::new();
        for rr in reply.answers() {
            let (rtype, v) = match rr.data() {
                RData::A(ip) => ("A", ip.to_string()),
                RData::AAAA(ip) => ("AAAA", IpAddr::V6(ip.0).to_canonical().to_string()),
                RData::CNAME(target) => ("CNAME", dns_name(target)),
                RData::NS(target) => ("NS", dns_name(target)),
                _ => continue,
            };
            if records.len() >= 32 {
                truncated = true;
                break;
            }
            records.push(json!({"name":dns_name(rr.name()),"type":rtype,"ttl":rr.ttl(),"value":v}));
            answers.push(v);
        }
        let code = crate::records::rcode(&answer);
        let rcode = crate::records::rcode_text(code);
        Ok(json_response(
            json!({"type":kind,"name":name,"source":source,"records":records,"rcode":rcode,"elapsedMs":elapsed,"answers":(!answers.is_empty()).then_some(answers),"events":(!events.is_empty()).then_some(events),"truncated":truncated}),
        ))
    }
}

struct Input {
    entry: usize,
    name: String,
    kind: String,
}

// The Go trace handler decodes a JSON object into scalar fields. Process
// them in source order: a later value replaces an earlier one, while null
// leaves it unchanged. Unknown fields and type errors still reject the body.
impl<'de> Deserialize<'de> for Input {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};

        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Input;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a trace request object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Input, M::Error> {
                let mut entry = -1isize;
                let mut name = String::new();
                let mut kind = String::new();
                while let Some(key) = map.next_key::<String>()? {
                    if key.eq_ignore_ascii_case("entry") {
                        // Preserve -0 as an integer and reject floating-point
                        // tokens such as -0.0 or 0e0, as encoding/json does.
                        if let Some(raw) =
                            map.next_value::<Option<&serde_json::value::RawValue>>()?
                        {
                            entry = raw.get().parse().map_err(M::Error::custom)?;
                        }
                    } else {
                        let target = if key.eq_ignore_ascii_case("name") {
                            &mut name
                        } else if key.eq_ignore_ascii_case("type") {
                            &mut kind
                        } else {
                            return Err(M::Error::unknown_field(&key, &["entry", "name", "type"]));
                        };
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            *target = value;
                        }
                    }
                }
                Ok(Input {
                    entry: entry.try_into().map_err(M::Error::custom)?,
                    name,
                    kind,
                })
            }
        }
        decoder.deserialize_map(Fields)
    }
}
impl Input {
    fn packet(&self) -> Option<(String, &str, Vec<u8>)> {
        let (kind, code) = match self.kind.as_str() {
            "" | "A" => ("A", 1),
            "AAAA" => ("AAAA", 28),
            "NS" => ("NS", 2),
            "CNAME" => ("CNAME", 5),
            _ => return None,
        };
        use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
        let ascii = Uts46::new()
            .to_ascii(
                self.name.trim().as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::Check,
                DnsLength::VerifyAllowRootDot,
            )
            .ok()?;
        let name = ascii.strip_suffix('.').unwrap_or(&ascii);
        if name.parse::<IpAddr>().is_ok() || name.len() > 253 {
            return None;
        }
        let mut wire = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            if !(1..=63).contains(&label.len()) {
                return None;
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, code, 0, 1]);
        Some((format!("{name}."), kind, wire))
    }
}

#[derive(Default)]
pub struct Recorder(Mutex<Events>);
#[derive(Default)]
struct Events {
    closed: bool,
    overflow: bool,
    items: Vec<Value>,
}
impl Recorder {
    pub fn event(&self, msg: &str, data: Value) {
        let (kind, plugin, index) = match msg {
            "trace rule" => ("rule", "sequence", "rule"),
            "trace cache" => ("cache", "cache", "index"),
            "trace fallback" => ("fallback", "fallback", "index"),
            "trace selected" => ("selected", "forward", "index"),
            "trace upstream" => ("upstream", "forward", "index"),
            _ => return,
        };
        let mut events = self.0.lock().unwrap();
        if events.closed {
            return;
        }
        if events.items.len() >= 1024 {
            events.overflow = true;
            return;
        }
        let mut event = json!({"kind":kind,"plugin":data[plugin],"index":data[index].as_u64().unwrap_or_default()});
        for key in ["result", "tag", "branch"] {
            if let Some(v) = data[key].as_str().filter(|v| !v.is_empty()) {
                event[key] = json!(v);
            }
        }
        events.items.push(event);
    }
    fn finish(&self) -> (Vec<Value>, bool) {
        let mut events = self.0.lock().unwrap();
        events.closed = true;
        (std::mem::take(&mut events.items), events.overflow)
    }
}
