use crate::wire::Query;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::{Instant, timeout_at},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    #[serde(default)]
    tag: String,
    addr: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    upstreams: Vec<Upstream>,
    strategy: String,
    concurrent: i32,
    timeout_ms: u64,
    retries: u32,
}

#[derive(Clone, Copy)]
struct Target {
    addr: SocketAddr,
    tcp: bool,
}

impl Target {
    fn parse(value: &str) -> Result<Self> {
        let tcp = value.starts_with("tcp://");
        let value = value
            .strip_prefix("udp://")
            .or_else(|| value.strip_prefix("tcp://"))
            .unwrap_or(value);
        let addr = match value.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, 53),
            Err(_) => value
                .parse::<SocketAddr>()
                .context("expected a numeric UDP or TCP upstream")?,
        };
        ensure!(addr.port() != 0, "missing upstream port");
        Ok(Self { addr, tcp })
    }

    async fn exchange(self, q: &Query<'_>) -> Option<Vec<u8>> {
        let sent = q.upstream();
        if !self.tcp {
            // A connected socket pins the peer and isolates delayed replies.
            // Only a live forward occupies a descriptor, bounded by the listener.
            let bind = if self.addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await.ok()?;
            socket.connect(self.addr).await.ok()?;
            socket.send(&sent).await.ok()?;
            // A slow resolver may keep thousands of queries in flight. Share
            // one full-size receive buffer per worker, never across an await.
            thread_local! {
                static UDP_BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0;65535]);
            }
            loop {
                socket.readable().await.ok()?;
                let packet = UDP_BUF.with_borrow_mut(|buf| {
                    socket.try_recv(buf).map(|n| q.validate(&buf[..n], &sent))
                });
                let reply = match packet {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => return None,
                    Ok(reply) => reply,
                };
                if let Some(out) = reply {
                    if out[2] & 2 == 0 {
                        return Some(out);
                    }
                    break;
                }
            }
        }
        let mut stream = TcpStream::connect(self.addr).await.ok()?;
        stream.write_u16(sent.len() as u16).await.ok()?;
        stream.write_all(&sent).await.ok()?;
        let mut buf = vec![0; stream.read_u16().await.ok()? as usize];
        stream.read_exact(&mut buf).await.ok()?;
        q.validate(&buf, &sent)
    }
}

type Reply = Option<Arc<Vec<u8>>>;
type Flights = Mutex<HashMap<Vec<u8>, watch::Sender<Reply>>>;

// Also remove the entry when the outer sequence deadline cancels a leader.
struct Leader<'a> {
    map: &'a Flights,
    key: &'a [u8],
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(self.key);
    }
}

pub struct Forward {
    targets: Vec<Target>,
    width: usize,
    round_robin: bool,
    next: AtomicUsize,
    budget: Duration,
    retries: u32,
    flights: Flights,
}

impl Forward {
    pub fn inline(args: &[&str]) -> Result<Self> {
        let mut options = Options {
            concurrent: 3,
            ..Default::default()
        };
        for &addr in args {
            if !options.upstreams.iter().any(|u| u.addr == addr) {
                options.upstreams.push(Upstream {
                    tag: String::new(),
                    addr: addr.to_owned(),
                });
            }
        }
        Self::new(options)
    }
    pub fn new(o: Options) -> Result<Self> {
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
        let mut tags = std::collections::HashSet::new();
        let mut targets = Vec::new();
        for up in o.upstreams {
            ensure!(
                up.tag.is_empty() || tags.insert(up.tag),
                "duplicate upstream tag"
            );
            targets.push(Target::parse(&up.addr)?);
        }
        let width = (o.concurrent.clamp(1, 3) as usize).min(targets.len());
        let budget = Duration::from_millis(if o.timeout_ms == 0 {
            5000
        } else {
            o.timeout_ms
        });
        Ok(Self {
            targets,
            width,
            round_robin: rr,
            next: AtomicUsize::new(0),
            budget,
            retries: o.retries,
            flights: Mutex::default(),
        })
    }

    pub async fn resolve(&self, q: Arc<Query<'static>>, end: Instant) -> Option<Vec<u8>> {
        let end = end.min(Instant::now() + self.budget);
        let (tx, _keep) = watch::channel(None);
        let waiter = {
            let mut map = self.flights.lock().unwrap();
            if let Some(existing) = map.get(q.key()) {
                Some(existing.subscribe())
            } else {
                map.insert(q.key().to_vec(), tx.clone());
                None
            }
        };
        if let Some(mut rx) = waiter {
            timeout_at(end, rx.changed()).await.ok()?.ok()?;
            return rx.borrow().as_deref().cloned();
        }
        let guard = Leader {
            map: &self.flights,
            key: q.key(),
        };
        let out = self.race(q.clone(), end).await.map(Arc::new);
        // Exclude late subscribers before publishing: a new receiver
        // considers the current watch value already observed.
        drop(guard);
        tx.send_replace(out.clone());
        out.as_deref().cloned()
    }

    async fn race(&self, q: Arc<Query<'static>>, end: Instant) -> Option<Vec<u8>> {
        let n = self.targets.len();
        let mut pos = if self.round_robin {
            self.next.fetch_add(1, Ordering::Relaxed) % n
        } else {
            rand::random_range(0..n)
        };
        for remaining in (1..=self.retries + 1).rev() {
            let now = Instant::now();
            if now >= end {
                return None;
            }
            let deadline = now + (end - now) / remaining;
            if self.width == 1 {
                let target = self.targets[pos];
                pos = (pos + 1) % n;
                if let Ok(Some(reply)) = timeout_at(deadline, target.exchange(&q)).await {
                    return Some(reply);
                }
                continue;
            }
            let mut tasks = JoinSet::new();
            for _ in 0..self.width {
                let target = self.targets[pos];
                pos = (pos + 1) % n;
                let q = q.clone();
                tasks.spawn(async move { target.exchange(&q).await });
            }
            let mut fallback = None;
            while let Ok(Some(result)) = timeout_at(deadline, tasks.join_next()).await {
                if let Ok(Some(reply)) = result {
                    if matches!(reply[3] & 15, 0 | 3) {
                        return Some(reply);
                    }
                    fallback = Some(reply);
                }
            }
            // Dropping the JoinSet cancels outstanding sockets, including losers.
            if fallback.is_some() {
                return fallback;
            }
        }
        None
    }
}
