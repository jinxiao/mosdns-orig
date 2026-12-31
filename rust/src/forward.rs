mod fault;
mod flights;
mod health;
use crate::metrics::{self, Socket};
pub(crate) use fault::Fault;
use flights::Flights;
pub(crate) type Exchange = Result<crate::wire::Reply, Fault>;
type Trace<'a> = Option<(&'a crate::logging::query::Trace, &'a str)>;
use crate::{
    dial::{self, Dial},
    pipeline::{Dialer, Pipeline},
    pool::{Lease, Pool},
    secure::{Doh, Dot},
    wire::Query,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout_at},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    #[serde(default)]
    tag: String,
    addr: String,
    #[serde(default)]
    idle_timeout: i64,
    #[serde(default)]
    dial_addr: Option<Addresses>,
    #[serde(default)]
    enable_pipeline: bool,
    #[serde(default)]
    enable_http3: bool,
    #[serde(default, rename = "max_conns")]
    _max_conns: i64,
    #[serde(default)]
    insecure_skip_verify: bool,
    #[serde(flatten)]
    network: dial::Options,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    upstreams: Vec<Upstream>,
    strategy: String,
    concurrent: isize,
    timeout_ms: u64,
    retries: u32,
    health_check: health::Options,
    #[serde(flatten)]
    network: dial::Options,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Addresses {
    One(String),
    Many(#[serde(deserialize_with = "crate::config::strings_with_nulls")] Vec<String>),
}

enum Endpoint {
    Quic(Box<crate::quic::Client>),
    Plain(Plain),
    Pipeline(Pipeline),
    Tls(Box<Dot>),
    Https(Box<Doh>),
}

struct Target {
    address: String,
    stats: Option<Arc<metrics::Upstream>>,
    index: usize,
    tag: String,
    health: Option<health::Health>,
    endpoints: Vec<Endpoint>,
    next: AtomicUsize,
}

pub(crate) fn host_port(input: &str, default: u16) -> Result<(&str, u16)> {
    parse_authority(input, default, false)
}

fn parse_authority(input: &str, default: u16, alias: bool) -> Result<(&str, u16)> {
    if dial::NumericAddress::from_host(input, default).is_ok() {
        return Ok((input, default));
    }
    let (host, port) = if input.ends_with(']') {
        (input, default)
    } else if let Some((host, port)) = input.rsplit_once(':') {
        ensure!(
            port.bytes().all(|b| b.is_ascii_digit()),
            "invalid upstream port"
        );
        (host, port.parse::<u16>().context("invalid upstream port")?)
    } else {
        (input, default)
    };
    let host = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ensure!(inner.contains(':'), "invalid bracketed address");
        dial::NumericAddress::from_host(inner, port).context("invalid bracketed address")?;
        inner
    } else {
        ensure!(
            !host.is_empty()
                && host.bytes().all(|b| b.is_ascii_alphanumeric()
                    || b".-_".contains(&b)
                    || (alias && b"~!$&'()*+,;=".contains(&b))),
            "invalid upstream hostname"
        );
        host
    };
    Ok((host, port))
}

// Like net/url, validate escapes even for unused paths and fragments.
// Query strings are opaque at this stage and have their own escaping.
fn valid_escapes(text: &str) -> bool {
    text.split('%').skip(1).all(|escaped| {
        escaped
            .as_bytes()
            .get(..2)
            .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
    })
}

// net/url separates userinfo at the final @. Forward uses the host and
// does not authenticate HTTP requests from URL userinfo. Never retain
// the prefix in a dial address, identity, status endpoint or request.
pub(crate) fn host_authority(authority: &str) -> Result<std::borrow::Cow<'_, str>> {
    let host = if let Some((info, host)) = authority.rsplit_once('@') {
        ensure!(
            valid_escapes(info)
                && info
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b)),
            "invalid upstream userinfo"
        );
        host
    } else {
        authority
    };
    if !host.contains('%') || host.starts_with('[') {
        return Ok(host.into());
    }
    // URL host escapes may encode UTF-8 octets, never ASCII delimiters.
    // Bracketed IPv6 zones follow their own %25 rules in decode_authority.
    ensure!(
        host.split('%').skip(1).all(|part| part
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .is_some_and(|octet| !octet.is_ascii())),
        "invalid host escape"
    );
    Ok(percent_encoding::percent_decode_str(host).decode_utf8()?)
}

// Normalize the hostname alone. Never let Unicode normalization turn a
// domain into a numeric destination or change the port, path or userinfo.
fn ascii_authority(authority: &str) -> Result<std::borrow::Cow<'_, str>> {
    use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
    if authority.is_ascii() {
        return decode_authority(authority);
    }
    let (name, suffix) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
    ensure!(
        (suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())))
            && !name.chars().any(char::is_control),
        "invalid upstream hostname"
    );
    let ascii = Uts46::new()
        .to_ascii(
            name.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::VerifyAllowRootDot,
        )
        .map_err(|_| anyhow::anyhow!("invalid internationalized hostname"))?;
    // libc can interpret shortened, octal and hexadecimal spellings
    // as IP literals even if std::net::IpAddr rejects them.
    let numeric = ascii.trim_end_matches('.').split('.').all(|part| {
        part.bytes().all(|b| b.is_ascii_digit())
            || part.strip_prefix("0x").is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())
            })
    });
    ensure!(!numeric, "invalid internationalized address");
    Ok(format!("{ascii}{suffix}").into())
}

// Match net/url.URL.EscapedPath: preserve a valid raw path (including
// escaped slashes), otherwise re-encode the decoded path as a whole.
// The caller validates percent escapes first. Never rewrite the query.
fn http_path(input: &str) -> std::borrow::Cow<'_, str> {
    use std::{borrow::Cow, fmt::Write};
    let path = input.split('?').next().unwrap();
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&b);
    if path.bytes().all(|b| plain(b) || b"!'()*[]%".contains(&b)) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    for b in percent_encoding::percent_decode_str(path) {
        if plain(b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    out.push_str(&input[path.len()..]);
    Cow::Owned(out)
}

fn decode_authority(authority: &str) -> Result<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    // RFC 6874: addr is a URL, dial_addr is a bare socket address. Keep
    // the zone until the socket is opened, including during offline checks.
    if !authority.contains('%') {
        return Ok(Cow::Borrowed(authority));
    }
    let (before, zone) = authority
        .split_once("%25")
        .context("invalid IPv6 zone escape")?;
    ensure!(
        before.starts_with('[') && !before.contains('%') && valid_escapes(zone),
        "invalid IPv6 zone"
    );
    let (zone, rest) = zone.split_once(']').context("invalid IPv6 zone")?;
    ensure!(
        rest.is_empty()
            || rest.strip_prefix(':').is_some_and(|port| {
                !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
            }),
        "invalid scoped address suffix"
    );
    let zone = percent_encoding::percent_decode_str(zone).decode_utf8()?;
    ensure!(
        !zone.is_empty()
            && zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b)),
        "invalid IPv6 zone"
    );
    Ok(Cow::Owned(format!("{before}%{zone}]{rest}")))
}

impl Target {
    fn parse(
        index: usize,
        up: Upstream,
        monitor: Option<Arc<health::Monitor>>,
        stats: Option<metrics::Upstream>,
        check: bool,
    ) -> Result<Self> {
        let connections = stats
            .as_ref()
            .map(|stats| stats.connections.clone())
            .unwrap_or_default();
        let Upstream {
            tag,
            addr,
            idle_timeout: idle,
            dial_addr: addresses,
            enable_pipeline,
            enable_http3,
            _max_conns: _,
            insecure_skip_verify,
            network,
        } = up;
        ensure!(
            !addr.bytes().any(|b| b.is_ascii_control()),
            "invalid upstream URL"
        );
        let (scheme, rest) = addr.split_once("://").unwrap_or(("udp", &addr));
        let scheme = scheme.to_ascii_lowercase();
        let scheme = scheme.as_str();
        let h3_url = scheme == "h3";
        let pipeline = enable_pipeline || scheme.ends_with("+pipeline");
        let scheme = match scheme {
            "tcp+pipeline" => "tcp",
            "tls+pipeline" => "tls",
            "https" if enable_http3 => "h3",
            _ => scheme,
        };
        ensure!(
            !insecure_skip_verify || matches!(scheme, "udp" | "tcp"),
            "certificate verification is required"
        );
        let default = match scheme {
            "udp" | "tcp" => 53,
            "tls" | "doq" | "quic" => 853,
            "https" | "h3" => 443,
            _ => anyhow::bail!("unsupported upstream protocol"),
        };
        let idle = match scheme {
            // Go fixes both idle periods for a UDP upstream, including
            // its TCP fallback. Only explicit TCP honors idle_timeout.
            "udp" => Duration::from_secs(10),
            "tcp" | "tls" => crate::config::idle_timeout(idle, 10),
            _ => crate::config::idle_timeout(idle, 30),
        };
        let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let authority = rest.split(['/', '?']).next().unwrap();
        let path = &rest[authority.len()..];
        ensure!(
            valid_escapes(path.split('?').next().unwrap()) && valid_escapes(fragment),
            "invalid URL escape"
        );
        let authority = host_authority(authority)?;
        let authority = ascii_authority(&authority)?;
        // net/url checks the final unbracketed colon as a port delimiter
        // even when the dialer can parse the whole host as an IPv6 literal.
        // This URL check does not apply to a separate bare dial_addr.
        let bare_v6 = !authority.starts_with('[') && authority.matches(':').count() > 1;
        if bare_v6 {
            ensure!(
                authority
                    .rsplit(':')
                    .next()
                    .unwrap()
                    .bytes()
                    .all(|b| b.is_ascii_digit()),
                "invalid unbracketed IPv6 URL"
            );
        }
        let values = match addresses {
            Some(Addresses::Many(v)) => v,
            Some(Addresses::One(v)) => vec![v],
            None => vec![String::new()],
        };
        let raw = match values.as_slice() {
            [] => anyhow::bail!("empty dial_addr list"),
            [one] => one.split(',').collect::<Vec<_>>(),
            many => many.iter().map(String::as_str).collect(),
        };
        // With a separate dial target, a plaintext upstream's URI name is
        // just a label. Allow RFC 3986 reg-name punctuation only there,
        // never for the actual dial address or an encrypted peer identity.
        let alias = matches!(scheme, "udp" | "tcp") && !raw.contains(&"");
        let (host, port) = parse_authority(&authority, default, alias)?;
        let port = if port == 0 { default } else { port };
        // Interface scopes identify a local route. They are not part of
        // certificate names or the HTTP Host header.
        let identity = host.split('%').next().unwrap();
        let url = if matches!(scheme, "https" | "h3") {
            let mut path = http_path(path);
            // A literal space cannot appear in an HTTP request target.
            // The path is already escaped, so this only affects the query.
            if path.contains(' ') {
                path = path.replace(' ', "%20").into();
            }
            // Go only re-parses an h3:// URL as strict HTTPS when
            // starting the transport. Offline checks use the original
            // scheme, where a bare IPv6 literal can pass validation.
            if bare_v6 {
                ensure!(h3_url && check, "expected bracketed HTTPS IPv6 address");
                format!("https://[{identity}]{path}")
            } else if identity != host {
                format!("https://[{identity}]:{port}{path}")
            } else {
                format!("https://{authority}{path}")
            }
        } else {
            String::new()
        };
        let mut endpoints = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in &raw {
            let (dest, port) = if item.is_empty() && raw.len() == 1 {
                (host, port)
            } else {
                let multi = raw.len() > 1;
                let input = if multi { item.trim() } else { item };
                let input = input
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .filter(|s| s.parse::<std::net::Ipv4Addr>().is_ok())
                    .unwrap_or(input);
                let (dest, port) = host_port(input, if multi { port } else { default })?;
                ensure!(!multi || port != 0, "invalid dial_addr port");
                (dest, if port == 0 { default } else { port })
            };
            if raw.len() > 1 {
                let addr = dial::NumericAddress::from_host(dest, port)
                    .context("multiple dial_addr targets require IP addresses")?;
                if !seen.insert(addr) {
                    continue;
                }
            }
            let dial = Dial::new(dest, port, scheme, &network, connections.clone())?;
            let endpoint = match scheme {
                "doq" | "quic" | "h3" => Endpoint::Quic(Box::new(crate::quic::Client::new(
                    identity,
                    dial,
                    idle,
                    (scheme == "h3").then_some(&url),
                )?)),
                "tls" => {
                    let tls = Box::new(Dot::new(identity, dial, idle)?);
                    if pipeline {
                        Endpoint::Pipeline(Pipeline::new(Dialer::Tls(tls), idle))
                    } else {
                        Endpoint::Tls(tls)
                    }
                }
                "tcp" if pipeline => Endpoint::Pipeline(Pipeline::new(Dialer::Tcp(dial), idle)),
                "https" => Endpoint::Https(Box::new(Doh::new(&url, dial, idle)?)),
                _ => Endpoint::Plain(Plain::new(dial, scheme == "tcp", idle)),
            };
            endpoints.push(endpoint);
        }
        Ok(Self {
            index,
            stats: stats.map(Arc::new),
            address: crate::status::address(&addr),
            tag,
            health: monitor.map(health::Health::new),
            endpoints,
            next: AtomicUsize::new(0),
        })
    }

    fn healthy(&self) -> bool {
        self.health.as_ref().is_none_or(health::Health::healthy)
    }

    fn begin(&self) -> Option<metrics::Attempt> {
        self.stats.as_ref().map(metrics::Upstream::start)
    }

    #[cfg(test)]
    async fn ask(
        self: &Arc<Self>,
        q: &Query<'_>,
        deadline: Instant,
        attempt: Option<metrics::Attempt>,
    ) -> Exchange {
        self.ask_at(q, deadline, Instant::now(), attempt).await
    }

    async fn ask_at(
        self: &Arc<Self>,
        q: &Query<'_>,
        deadline: Instant,
        now: Instant,
        attempt: Option<metrics::Attempt>,
    ) -> Exchange {
        // A local scheduling delay is a timeout for the caller, but tells
        // us nothing about an upstream we never contacted.
        let started = now < deadline;
        let result = if !started {
            Err(Fault::Timeout)
        } else {
            match timeout_at(deadline, self.exchange(q, deadline, now)).await {
                Ok(outcome) if Instant::now() < deadline => outcome,
                _ => Err(Fault::Timeout),
            }
        };
        if let Some(attempt) = attempt {
            attempt.finish(&result);
        }
        if started && let Some(health) = &self.health {
            health.record(self, result.is_ok());
        }
        result
    }

    async fn exchange(&self, q: &Query<'_>, deadline: Instant, now: Instant) -> Exchange {
        let n = self.endpoints.len();
        if n == 1 {
            return self.endpoints[0].exchange(q, deadline, now).await;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        let mut error = Fault::Timeout;
        for i in 0..n {
            let now = if i == 0 { now } else { Instant::now() };
            if now >= deadline {
                return Err(Fault::Timeout);
            }
            let until = now + (deadline - now) / (n - i) as u32;
            let endpoint = &self.endpoints[(start + i) % n];
            error = match timeout_at(until, endpoint.exchange(q, until, now)).await {
                Ok(Ok(reply)) if Instant::now() < until => return Ok(reply),
                Ok(Err(kind)) => kind,
                _ => Fault::Timeout,
            };
        }
        Err(error)
    }
}

impl Endpoint {
    async fn exchange(&self, q: &Query<'_>, deadline: Instant, now: Instant) -> Exchange {
        match self {
            Self::Quic(client) => Box::pin(client.exchange(q, deadline)).await,
            Self::Pipeline(pipeline) => Box::pin(pipeline.exchange(q, deadline)).await,
            Self::Plain(plain) => plain.exchange(q, deadline, now).await,
            Self::Tls(tls) => Box::pin(tls.exchange(q)).await,
            Self::Https(https) => Box::pin(https.exchange(q)).await,
        }
    }
}

struct Plain {
    dial: Dial,
    tcp: bool,
    datagrams: Pool<Socket<UdpSocket>>,
    streams: Pool<Socket<TcpStream>>,
}

impl Plain {
    fn new(dial: Dial, tcp: bool, idle: Duration) -> Self {
        Self {
            dial,
            tcp,
            datagrams: Pool::new(Duration::from_secs(300)),
            streams: Pool::new(idle),
        }
    }

    async fn exchange(&self, q: &Query<'_>, deadline: Instant, now: Instant) -> Exchange {
        let mut id: u16 = rand::random();
        if !self.tcp {
            let lease = match self.datagrams.take(&mut id) {
                Some(lease) => lease,
                None => Lease::datagram(self.dial.udp()?, id),
            };
            let socket = &lease.socket.inner;
            // Build and send on the stack so the query buffer never lives across
            // an await point in Plain::exchange's future state machine.
            let sent = {
                let packet = q.upstream_buf_with_id(id);
                socket.try_send(&packet)
            };
            match sent {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    Box::pin(send_udp_slow(socket, q, id)).await?;
                }
                Err(e) => return Err(e.into()),
            }
            let mut resend = now + Duration::from_secs(1);
            let resend_timer = tokio::time::sleep_until(resend);
            tokio::pin!(resend_timer);
            // A slow resolver may keep thousands of queries in flight. Share
            // one full-size receive buffer per worker, never across an await.
            thread_local! {
                static UDP_BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0;65535]);
            }
            loop {
                // A lost UDP packet is retried within this attempt. Keep
                // the socket, DNS ID and original deadline across retries.
                if resend < deadline {
                    tokio::select! {
                        biased;
                        _ = &mut resend_timer => {
                            let now = Instant::now();
                            if now >= deadline {
                                return Err(Fault::Timeout);
                            }
                            Box::pin(send_udp_slow(socket, q, id)).await?;
                            resend = now + Duration::from_secs(1);
                            resend_timer.as_mut().reset(resend);
                            continue;
                        }
                        ready = socket.readable() => ready?,
                    }
                } else {
                    socket.readable().await?;
                }
                let packet = UDP_BUF.with_borrow_mut(|buf| {
                    socket.try_recv(buf).map(|n| q.validate_id(&buf[..n], id))
                });
                let reply = match packet {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e.into()),
                    Ok(reply) => reply,
                };
                if let Some(out) = reply {
                    self.datagrams.put(lease);
                    if out.data[2] & 2 == 0 {
                        return Ok(out);
                    }
                    break;
                }
            }
        }
        Box::pin(async {
            let mut sent = q.upstream_buf_with_id(id);
            pooled_exchange(
                &self.streams,
                || Box::pin(self.dial.connect()),
                q,
                &mut sent,
                id,
            )
            .await
        })
        .await
    }
}

#[cold]
async fn send_udp_slow(socket: &UdpSocket, q: &Query<'_>, id: u16) -> std::io::Result<usize> {
    let packet = q.upstream_buf_with_id(id);
    socket.send(&packet).await
}

pub async fn pooled_exchange<S, Fut>(
    streams: &Pool<S>,
    connect: impl FnOnce() -> Fut,
    q: &Query<'_>,
    sent: &mut [u8],
    mut id: u16,
) -> Exchange
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    Fut: Future<Output = std::io::Result<S>>,
{
    // Retry a stale connection only on transport failure. A mismatched
    // answer retires the stream without replaying the query.
    if let Some(mut lease) = streams.take(&mut id) {
        sent[..2].copy_from_slice(&id.to_be_bytes());
        if let Ok(buf) = tcp_exchange(&mut lease.socket, sent).await {
            let reply = q.validate(&buf, sent).ok_or(Fault::Invalid)?;
            streams.put(lease);
            return Ok(reply);
        }
        // Start a replacement stream independently of the stale one.
        id = rand::random();
        sent[..2].copy_from_slice(&id.to_be_bytes());
    }
    let mut stream = connect().await?;
    let buf = tcp_exchange(&mut stream, sent).await?;
    let reply = q.validate(&buf, sent).ok_or(Fault::Invalid)?;
    streams.put(Lease::stream(stream, id));
    Ok(reply)
}

pub async fn tcp_exchange(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    sent: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(sent.len() + 2);
    frame.extend_from_slice(&(sent.len() as u16).to_be_bytes());
    frame.extend_from_slice(sent);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let mut buf = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

// Keep the common single-client lookup free of channels and reply copies.
type Outcome = Result<crate::wire::Reply, &'static str>;
const TIMEOUT: &str = "context deadline exceeded";
const FAILED: &str = "all upstream servers failed";
const UNAVAILABLE: &str = "no healthy upstream available";
pub struct Forward {
    failed: Option<prometheus::IntCounter>,
    targets: Vec<Arc<Target>>,
    width: usize,
    round_robin: bool,
    next: AtomicUsize,
    budget: Duration,
    retries: u32,
    flights: Arc<Flights>,
}

impl Forward {
    pub fn endpoints(&self) -> impl Iterator<Item = (&str, &str)> {
        self.targets
            .iter()
            .map(|t| (t.tag.as_str(), t.address.as_str()))
    }
    pub fn row(&self, plugin: &str, index: usize, details: bool) -> serde_json::Value {
        let t = &self.targets[index];
        let (queries, failures, timeouts, avg) =
            t.stats.as_ref().map(|s| s.snapshot()).unwrap_or_default();
        let health = t.health.as_ref().map_or("disabled", health::Health::state);
        let mut row = serde_json::json!({"plugin":plugin,"index":index,"health":health,"queries":queries,"failures":failures,"timeouts":timeouts,"avgLatencyMs":avg,"timeoutRate":timeouts as f64/queries.max(1) as f64});
        if !t.tag.is_empty() {
            row["tag"] = serde_json::json!(t.tag);
        }
        if details && !t.address.is_empty() {
            row["address"] = serde_json::json!(t.address);
        }
        row
    }

    pub fn inline(args: &[&str], check: bool) -> Result<Self> {
        let mut options = Options {
            concurrent: 3,
            ..Default::default()
        };
        for &addr in args {
            if !options.upstreams.iter().any(|u| u.addr == addr) {
                options.upstreams.push(Upstream {
                    tag: String::new(),
                    idle_timeout: 0,
                    dial_addr: None,
                    enable_pipeline: false,
                    enable_http3: false,
                    _max_conns: 0,
                    network: Default::default(),
                    insecure_skip_verify: false,
                    addr: addr.to_owned(),
                });
            }
        }
        Self::new(options, None, None, check)
    }
    pub fn new(
        o: Options,
        logger: Option<&Arc<crate::logging::Logger>>,
        export: Option<(&prometheus::Registry, &str, bool)>,
        check: bool,
    ) -> Result<Self> {
        ensure!(
            !o.upstreams.is_empty() && o.timeout_ms <= 60000 && o.retries <= 3,
            "invalid upstream list, timeout or retries"
        );
        ensure!(
            matches!(o.strategy.as_str(), "" | "race" | "round_robin"),
            "unsupported strategy"
        );
        let rr = o.strategy == "round_robin";
        ensure!(
            !rr || o.concurrent <= 1,
            "round_robin requires concurrent <= 1"
        );
        let monitor = o.health_check.build()?;
        let mut tags = std::collections::HashSet::new();
        let mut targets = Vec::new();
        for mut up in o.upstreams {
            up.network.inherit(&o.network);
            up.network.logger = logger.cloned();
            ensure!(
                up.tag.is_empty() || tags.insert(up.tag.clone()),
                "duplicate upstream tag"
            );
            let stats = export
                .filter(|(_, _, status)| *status || !up.tag.is_empty())
                .map(|(reg, tag, _)| {
                    // Untagged attempts appear by index on the status page
                    // but do not register a public Prometheus series.
                    if up.tag.is_empty() {
                        metrics::Upstream::new(&prometheus::Registry::new(), tag, "")
                    } else {
                        metrics::Upstream::new(reg, tag, &up.tag)
                    }
                })
                .transpose()?;
            targets.push(Arc::new(Target::parse(
                targets.len(),
                up,
                monitor.clone(),
                stats,
                check,
            )?));
        }
        let width = (o.concurrent.clamp(1, 3) as usize).min(targets.len());
        let budget = Duration::from_millis(if o.timeout_ms == 0 {
            5000
        } else {
            o.timeout_ms
        });
        Ok(Self {
            failed: export
                .map(|(reg, tag, _)| metrics::all_failed(reg, tag))
                .transpose()?,
            targets,
            width,
            round_robin: rr,
            next: AtomicUsize::new(0),
            budget,
            retries: o.retries,
            flights: Arc::default(),
        })
    }

    // Rotate independently at each call site. Unrestricted calls share
    // in-flight queries across listeners. Never mix different subsets.
    pub fn select(&self, tags: &[&str]) -> Result<Self> {
        let mut targets = Vec::new();
        if tags.is_empty() {
            targets.clone_from(&self.targets);
        } else {
            for tag in tags {
                let target = self
                    .targets
                    .iter()
                    .find(|u| u.tag == *tag)
                    .with_context(|| format!("unknown upstream tag {tag}"))?;
                if !targets.iter().any(|u| Arc::ptr_eq(u, target)) {
                    targets.push(target.clone());
                }
            }
        }
        Ok(Self {
            failed: self.failed.clone(),
            width: self.width.min(targets.len()),
            targets,
            round_robin: self.round_robin,
            next: AtomicUsize::new(0),
            budget: self.budget,
            retries: self.retries,
            flights: if tags.is_empty() {
                self.flights.clone()
            } else {
                Arc::default()
            },
        })
    }

    fn start(&self) -> usize {
        let n = self.targets.len();
        if n == 1 {
            return 0;
        }
        if !self.round_robin {
            return rand::random_range(0..n);
        }
        if self.targets[0].health.is_none() {
            return self.next.fetch_add(1, Ordering::Relaxed) % n;
        }
        let mut pos = self.next.load(Ordering::Relaxed);
        loop {
            let Some(i) = (0..n)
                .map(|i| (pos + i) % n)
                .find(|i| self.targets[*i].healthy())
            else {
                return 0;
            };
            match self.next.compare_exchange_weak(
                pos,
                (i + 1) % n,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return i,
                Err(current) => pos = current,
            }
        }
    }

    pub async fn resolve(
        &self,
        q: &Arc<Query<'static>>,
        end: Instant,
        log: &mut Option<Box<crate::logging::query::Context>>,
        logger: &Arc<crate::logging::Logger>,
        plugin: &str,
    ) -> Outcome {
        let result = self.resolve_inner(q, end, log, logger, plugin).await;
        if result.is_err()
            && let Some(failed) = &self.failed
        {
            failed.inc();
        }
        result
    }
    async fn resolve_inner(
        &self,
        q: &Arc<Query<'static>>,
        end: Instant,
        log: &mut Option<Box<crate::logging::query::Context>>,
        logger: &Arc<crate::logging::Logger>,
        plugin: &str,
    ) -> Outcome {
        let packed = q.forwarded_octets()?.map(Arc::new);
        let q = packed.as_ref().unwrap_or(q);
        let since = end - Duration::from_secs(5);
        let trace = log.as_ref().and_then(|ctx| ctx.trace.clone());
        let mut warn = |up: &Target, kind: Fault| {
            logger.event(
                crate::logging::Level::Warn,
                plugin,
                "upstream error",
                || {
                    let ctx = log.get_or_insert_with(|| {
                        Box::new(crate::logging::query::Context::new(logger, since))
                    });
                    let mut fields = ctx.fields(q);
                    fields.as_object_mut().unwrap().remove("client");
                    fields["upstream_index"] = serde_json::json!(up.index);
                    fields["upstream_tag"] = serde_json::json!(up.tag);
                    fields["error"] = serde_json::json!(kind.description());
                    fields
                },
            );
        };
        let now = Instant::now();
        let end = end.min(now + self.budget);
        if let Some(trace) = trace.as_deref() {
            // A diagnostic query must record its own attempted and selected upstreams.
            let (i, answer) = self
                .race(q, end, now, Some((trace, plugin)), &mut warn)
                .await?;
            if trace.recording()
                && let Some(context) = log
            {
                let t = &self.targets[i];
                let mut source =
                    serde_json::json!({"kind":"upstream","plugin":plugin,"index":t.index});
                if !t.tag.is_empty() {
                    source["tag"] = serde_json::json!(t.tag);
                }
                if !t.address.is_empty() {
                    source["address"] = serde_json::json!(t.address);
                }
                context.source = Some(Box::new(source));
            }
            return Ok(answer);
        }
        let guard = match self.flights.join(q) {
            Ok(guard) => guard,
            Err(mut rx) => {
                timeout_at(end, rx.changed())
                    .await
                    .map_err(|_| TIMEOUT)?
                    .map_err(|_| FAILED)?;
                // A follower may have less time left than the leader.
                if Instant::now() >= end {
                    return Err(TIMEOUT);
                }
                return rx.borrow().clone();
            }
        };
        let out = self
            .race(q, end, now, None, &mut warn)
            .await
            .map(|(_, reply)| reply);
        // Exclude late subscribers before publishing: a new receiver
        // considers the current watch value already observed.
        if let Some(tx) = guard.finish() {
            let _ = tx.send_replace(out.clone());
        }
        out
    }

    async fn race(
        &self,
        q: &Query<'_>,
        end: Instant,
        first_now: Instant,
        trace: Trace<'_>,
        warn: &mut impl FnMut(&Target, Fault),
    ) -> Result<(usize, crate::wire::Reply), &'static str> {
        let selected = |i: usize, reply: crate::wire::Reply| {
            if let Some((trace, tag)) = trace {
                let up = &self.targets[i];
                trace.event("trace selected", serde_json::json!({"forward":tag,"index":up.index,"tag":up.tag,"rcode":reply.rcode}));
            }
            (i, reply)
        };
        let n = self.targets.len();
        let mut pos = self.start();
        let mut error = UNAVAILABLE;
        let attempts = self.retries + 1;
        for remaining in (1..=attempts).rev() {
            let now = if remaining == attempts {
                first_now
            } else {
                Instant::now()
            };
            if now >= end {
                return Err(TIMEOUT);
            }
            let deadline = now + (end - now) / remaining;
            let mut group = [0; 3];
            let mut count = 0;
            for _ in 0..n {
                let i = pos;
                pos = (pos + 1) % n;
                if self.targets[i].healthy() {
                    group[count] = i;
                    count += 1;
                    if count == self.width {
                        break;
                    }
                }
            }
            if count == 0 {
                return Err(error);
            }
            if let Some((trace, tag)) = trace {
                for &i in &group[..count] {
                    let up = &self.targets[i];
                    trace.event(
                        "trace upstream",
                        serde_json::json!({"forward":tag,"index":up.index,"tag":up.tag}),
                    );
                }
            }
            if count == 1 {
                let target = &self.targets[group[0]];
                match target.ask_at(q, deadline, now, target.begin()).await {
                    Ok(reply) => return Ok(selected(group[0], reply)),
                    Err(kind) => {
                        error = kind.category();
                        warn(target, kind);
                    }
                }
                continue;
            }
            // Count even a loser dropped before its future is first polled.
            let t0 = &self.targets[group[0]];
            let t1 = &self.targets[group[1]];
            let f0 = t0.ask_at(q, deadline, now, t0.begin());
            let f1 = t1.ask_at(q, deadline, now, t1.begin());
            let f2 = (count == 3).then(|| {
                let t2 = &self.targets[group[2]];
                t2.ask_at(q, deadline, now, t2.begin())
            });
            // Each attempt enforces the deadline. Let timed-out attempts
            // record their health before selecting the next retry group.
            let mut winner = None;
            let mut fallback = None;
            error = TIMEOUT;
            // Box the multi-target race future so single-target forwards do not
            // carry three copies of Target::ask_at in their async state machine.
            Box::pin(poll_race(group, f0, f1, f2, |i, reply| {
                let reply = match reply {
                    Ok(answer) => answer,
                    Err(kind) => {
                        if kind.category() != TIMEOUT {
                            error = kind.category();
                        }
                        warn(&self.targets[i], kind);
                        return false;
                    }
                };
                if matches!(reply.rcode, 0 | 3) {
                    winner = Some(selected(i, reply));
                    return true;
                }
                fallback = Some((i, reply));
                false
            }))
            .await;
            // Dropping the pinned futures cancels outstanding sockets, including losers.
            if let Some(win) = winner {
                return Ok(win);
            }
            if let Some((i, reply)) = fallback {
                return Ok(selected(i, reply));
            }
        }
        Err(error)
    }
}

async fn poll_race<F0, F1, F2, T>(
    ids: [usize; 3],
    f0: F0,
    f1: F1,
    f2: Option<F2>,
    mut on_done: impl FnMut(usize, T) -> bool,
) where
    F0: Future<Output = T>,
    F1: Future<Output = T>,
    F2: Future<Output = T>,
{
    tokio::pin!(f0, f1, f2);
    let mut done = [false, false, f2.is_none()];
    std::future::poll_fn(|cx| {
        if !done[0]
            && let std::task::Poll::Ready(out) = f0.as_mut().poll(cx)
        {
            done[0] = true;
            if on_done(ids[0], out) {
                return std::task::Poll::Ready(());
            }
        }
        if !done[1]
            && let std::task::Poll::Ready(out) = f1.as_mut().poll(cx)
        {
            done[1] = true;
            if on_done(ids[1], out) {
                return std::task::Poll::Ready(());
            }
        }
        if !done[2]
            && let Some(fut) = f2.as_mut().as_pin_mut()
            && let std::task::Poll::Ready(out) = fut.poll(cx)
        {
            done[2] = true;
            if on_done(ids[2], out) {
                return std::task::Poll::Ready(());
            }
        }
        if done[0] && done[1] && done[2] {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idna_only_applies_to_the_host() {
        for raw in ["bücher.test:443", "b%C3%BCcher.test:443", "BÜCHER.TEST:443"] {
            let host = host_authority(raw).unwrap();
            assert_eq!(ascii_authority(&host).unwrap(), "xn--bcher-kva.test:443");
        }
        assert_eq!(ascii_authority("０ｘ７ｆ.test").unwrap(), "0x7f.test");
        for bad in ["%40host", "%3a443", "%00", "%ff", "%", "%0g", "%C3%BC%41"] {
            assert!(host_authority(bad).is_err(), "{bad}");
        }
        for bad in [
            "１２７.0.0.1",
            "１２７.0.0.1.",
            "０ｘ７ｆ.１",
            "０Ｘ７Ｆ０００００１",
            "０ｘ７ｆ.0.0.1",
            "ａ::1",
            "x＠y",
            "a／b",
            "a：443",
            "test:８０",
            "x\u{85}y",
        ] {
            assert!(ascii_authority(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn upstream_alias_is_not_a_dial_address() {
        for (name, dial, accepted) in [
            ("+1", "127.0.0.1:53", true),
            ("tcp://a+b:5353", "127.0.0.1", true),
            ("udp://a+b", "", false),
            ("tls://a+b", "127.0.0.1", false),
            ("udp://a", "a+b:53", false),
            ("udp://a: +1", "127.0.0.1", false),
            ("udp://user@host", "127.0.0.1", true),
            ("udp://user@host", "", false),
            ("udp://user@host", "user@127.0.0.1", false),
            ("udp://bad%xx@host", "127.0.0.1", false),
        ] {
            let options = serde_yaml_ng::from_str(&format!(
                "upstreams: [{{addr: '{name}', dial_addr: '{dial}'}}]"
            ))
            .unwrap();
            assert_eq!(
                Forward::new(options, None, None, false).is_ok(),
                accepted,
                "{name} {dial}"
            );
        }
    }

    #[tokio::test]
    async fn dispatch_cancellation_and_local_deadline_do_not_eject() {
        let opts=serde_yaml_ng::from_str("upstreams: [{tag: test, addr: '127.0.0.1:1'}]\nhealth_check: {enabled: true, failure_threshold: 1}").unwrap();
        let metrics = prometheus::Registry::new();
        let f = Forward::new(opts, None, Some((&metrics, "up", false)), false).unwrap();
        let target = &f.targets[0];
        let q = Query::probe(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1]).unwrap();
        drop(target.ask(&q, Instant::now(), target.begin()));
        assert!(matches!(
            target.ask(&q, Instant::now(), target.begin()).await,
            Err(Fault::Timeout)
        ));
        assert!(target.healthy());
        let text = prometheus::TextEncoder::new()
            .encode_to_string(&metrics.gather())
            .unwrap();
        for (name, value) in [
            ("query_total", 2),
            ("thread", 0),
            ("timeout_total", 1),
            ("canceled_total", 1),
            ("conn_opened_total", 0),
        ] {
            assert!(text.contains(&format!(
                "mosdns_forward_{name}{{tag=\"up\",upstream=\"test\"}} {value}\n"
            )));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inline_race_cancels_losers_and_waits_past_fallback() {
        use std::sync::atomic::AtomicBool;
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let flag = dropped.clone();
        let mut seen = Vec::new();
        let mut winner = None;
        poll_race(
            [10, 20, 30],
            async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                2u16 // SERVFAIL fallback
            },
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                0u16 // NOERROR winner
            },
            Some(async move {
                let _guard = DropFlag(flag);
                tokio::time::sleep(Duration::from_secs(5)).await;
                0u16
            }),
            |i, rcode| {
                seen.push((i, rcode));
                if rcode == 0 {
                    winner = Some(i);
                    true
                } else {
                    false
                }
            },
        )
        .await;
        assert_eq!(seen, vec![(10, 2), (20, 0)]);
        assert_eq!(winner, Some(20));
        assert!(dropped.load(Ordering::SeqCst));

        // 2-way race where both finish without a winning rcode completes cleanly.
        let mut two = Vec::new();
        poll_race(
            [1, 2, 0],
            async { 2u16 },
            async {
                tokio::time::sleep(Duration::from_millis(1)).await;
                5u16
            },
            None::<std::future::Ready<u16>>,
            |i, rcode| {
                two.push((i, rcode));
                false
            },
        )
        .await;
        assert_eq!(two, vec![(1, 2), (2, 5)]);
    }
}
