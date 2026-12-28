//! One bootstrap cache per named destination. Refresh on demand in a
//! separate task so cancellation of a racing exchange can't strand waiters.
use crate::logging::{Level, Logger};
use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Edns, Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, watch},
    time::{Instant, timeout},
};

#[derive(Clone)]
pub(super) struct Server {
    addr: SocketAddr,
    zone: Option<String>,
}

impl Server {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
            rest.split_once("]:").context("invalid bootstrap address")?
        } else if raw.matches(':').count() == 1 {
            raw.split_once(':').unwrap()
        } else {
            (raw, "53")
        };
        let port = port.parse::<u16>().context("invalid bootstrap port")?;
        let (host, zone) = host
            .split_once('%')
            .map_or((host, None), |(host, zone)| (host, Some(zone)));
        let ip = host
            .parse::<IpAddr>()
            .context("invalid bootstrap address")?;
        ensure!(
            zone.is_none_or(|z| ip.is_ipv6() && !z.is_empty() && !z.contains('\0')),
            "invalid bootstrap zone"
        );
        Ok(Self {
            addr: SocketAddr::new(ip, if port == 0 { 53 } else { port }),
            zone: zone.map(str::to_owned),
        })
    }

    fn address(&self) -> Result<SocketAddr> {
        let mut addr = self.addr;
        if let (SocketAddr::V6(peer), Some(zone)) = (&mut addr, &self.zone) {
            let id = match zone.parse::<u32>() {
                Ok(id) => id,
                Err(_) => nix::net::if_::if_nametoindex(zone.as_str())?,
            };
            peer.set_scope_id(id);
        }
        Ok(addr)
    }
}

pub(super) struct Bootstrap {
    server: Server,
    logger: Option<Arc<Logger>>,
    question: Query,
    next: Arc<Mutex<Instant>>,
    address: watch::Sender<Option<IpAddr>>,
}

impl Bootstrap {
    pub(super) fn new(
        host: &str,
        server: Server,
        version: i64,
        logger: Option<Arc<Logger>>,
    ) -> Result<Self> {
        let ty = match version {
            0 | 4 => RecordType::A,
            6 => RecordType::AAAA,
            _ => anyhow::bail!("invalid bootstrap version"),
        };
        let mut name = Name::from_ascii(host)?;
        name.set_fqdn(true);
        Ok(Self {
            server,
            logger,
            question: Query::query(name, ty),
            next: Arc::new(Mutex::new(Instant::now())),
            address: watch::Sender::new(None),
        })
    }

    pub(super) async fn get(&self) -> io::Result<IpAddr> {
        if let Ok(mut next) = self.next.clone().try_lock_owned()
            && *next <= Instant::now()
        {
            let server = self.server.clone();
            let logger = self.logger.clone();
            let question = self.question.clone();
            let address = self.address.clone();
            tokio::spawn(async move {
                let start = Instant::now();
                let result = timeout(Duration::from_secs(5), resolve(server, question)).await;
                let delay = match result {
                    Ok(Ok((ip, ttl))) => {
                        address.send_replace(Some(ip));
                        if let Some(log) = logger {
                            log.event(Level::Debug, "forward", "bootstrap addr updated", || serde_json::json!({"ttl":ttl.max(300), "elapse":log.elapsed(start.elapsed())}));
                        }
                        ttl.max(300)
                    }
                    failure => {
                        if let Some(log) = logger {
                            let reason = match failure {
                                Ok(Err(e)) => {
                                    crate::forward::Fault::from_source(e.as_ref()).description()
                                }
                                _ => "timeout".to_owned(),
                            };
                            log.event(
                                Level::Warn,
                                "forward",
                                "failed to update bootstrap addr",
                                || serde_json::json!({"error":reason}),
                            );
                        }
                        2
                    }
                };
                *next = Instant::now() + Duration::from_secs(delay.into());
            });
        }
        // Keep using the previous answer during refresh. On the initial
        // lookup, callers share a notification but keep their own deadlines.
        let mut receiver = self.address.subscribe();
        let ready = receiver
            .wait_for(Option::is_some)
            .await
            .map_err(io::Error::other)?;
        Ok(ready.expect("waited for bootstrap response"))
    }
}

async fn resolve(server: Server, question: Query) -> Result<(IpAddr, u32)> {
    let server = server.address()?;
    let mut request = Message::new();
    let mut edns = Edns::new();
    edns.set_max_payload(1200);
    request
        .set_id(rand::random())
        .set_recursion_desired(true)
        .add_query(question)
        .set_edns(edns);
    let packet = request.to_vec()?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(server).await?;
    let mut buf = [0; 1201];
    loop {
        socket.send(&packet).await?;
        if let Ok(result) = timeout(Duration::from_secs(1), socket.recv(&mut buf)).await {
            let n = result?;
            ensure!(n <= 1200, "oversized bootstrap response");
            return answer(&request, &Message::from_vec(&buf[..n])?);
        }
    }
}

fn answer(request: &Message, response: &Message) -> Result<(IpAddr, u32)> {
    ensure!(
        response.message_type() == MessageType::Response
            && request.id() == response.id()
            && request.op_code() == response.op_code()
            && request.queries() == response.queries()
            && !response.truncated()
            && response.response_code() == ResponseCode::NoError,
        "invalid bootstrap response"
    );
    let q = &request.queries()[0];
    let mut name = q.name();
    let mut ttl = u32::MAX;
    // Bound the CNAME walk even with an unordered or cyclic answer section.
    for _ in response.answers() {
        let mut alias = None;
        let mut ip = None;
        for rr in response.answers() {
            if rr.name() != name || rr.dns_class() != q.query_class() {
                continue;
            }
            match rr.data() {
                RData::CNAME(target) => {
                    ensure!(
                        alias.is_none_or(|n| n == &target.0),
                        "conflicting bootstrap aliases"
                    );
                    alias = Some(&target.0);
                }
                RData::A(a) if ip.is_none() && q.query_type() == RecordType::A => {
                    ip = Some(IpAddr::V4(a.0))
                }
                RData::AAAA(a)
                    if ip.is_none()
                        && q.query_type() == RecordType::AAAA
                        && a.0.to_ipv4_mapped().is_none() =>
                {
                    ip = Some(IpAddr::V6(a.0))
                }
                _ => continue,
            }
            ttl = ttl.min(rr.ttl());
        }
        match (ip, alias) {
            (Some(ip), None) => return Ok((ip, ttl)),
            (None, Some(target)) => name = target,
            _ => break,
        }
    }
    anyhow::bail!("no unambiguous bootstrap address")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, AAAA, CNAME},
    };

    fn pair(ty: RecordType) -> (Message, Message) {
        let mut request = Message::new();
        request.add_query(Query::query(
            Name::from_ascii("resolver.test.").unwrap(),
            ty,
        ));
        let mut response = request.clone();
        response.set_message_type(MessageType::Response);
        (request, response)
    }

    fn record(host: &str, ttl: u32, data: RData) -> Record {
        Record::from_rdata(Name::from_ascii(host).unwrap(), ttl, data)
    }

    #[test]
    fn scoped_resolver_addresses() {
        let addr = |s| Server::parse(s).unwrap().address().unwrap();
        assert_eq!(addr("[fe80::1%2]:0"), "[fe80::1%2]:53".parse().unwrap());
        assert_eq!(addr("fe80::1%2"), addr("[fe80::1%2]:53"));
        #[cfg(target_os = "linux")]
        assert_eq!(addr("fe80::1%lo"), addr("[fe80::1%lo]:53"));
        assert!(Server::parse("127.0.0.1%lo").is_err());
    }

    #[tokio::test]
    async fn refresh_keeps_stale_address_and_throttles_retry() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cache = Bootstrap::new(
            "resolver.test",
            Server::parse(&peer.local_addr().unwrap().to_string()).unwrap(),
            4,
            None,
        )
        .unwrap();
        let previous = IpAddr::from([127, 0, 0, 1]);
        cache.address.send_replace(Some(previous));
        let mut buf = [0; 1200];
        for success in [false, true] {
            *cache.next.lock().await = Instant::now();
            let start = Instant::now();
            assert_eq!(cache.get().await.unwrap(), previous);
            let (n, source) = timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let mut resp = Message::from_vec(&buf[..n]).unwrap();
            resp.set_message_type(MessageType::Response);
            if success {
                resp.add_answer(record("resolver.test.", 1, RData::A(A::new(127, 0, 0, 2))));
            }
            peer.send_to(&resp.to_vec().unwrap(), source).await.unwrap();
            let next = *timeout(Duration::from_secs(1), cache.next.lock())
                .await
                .unwrap();
            let delay = Duration::from_secs(if success { 300 } else { 2 });
            assert!(next >= start + delay && next <= Instant::now() + delay);
            assert_eq!(
                cache.get().await.unwrap(),
                if success {
                    IpAddr::from([127, 0, 0, 2])
                } else {
                    previous
                }
            );
            assert!(cache.next.try_lock().is_ok());
        }
    }

    #[test]
    fn unordered_aliases_and_conflicts() {
        let (request, mut resp) = pair(RecordType::A);
        let a = RData::A(A::new(127, 0, 0, 1));
        let c = |n| RData::CNAME(CNAME(Name::from_ascii(n).unwrap()));
        resp.add_answer(record("unrelated.test.", 1, a.clone()))
            .add_answer(record("end.test.", 1000, a.clone()))
            .add_answer(record("RESOLVER.test.", 600, c("Alias.test.")))
            .add_answer(record("alias.test.", 100, c("END.test.")));
        assert_eq!(
            answer(&request, &resp).unwrap(),
            (IpAddr::from([127, 0, 0, 1]), 100)
        );
        for data in [a, c("other.test.")] {
            assert!(
                answer(
                    &request,
                    resp.clone().add_answer(record("resolver.test.", 1, data))
                )
                .is_err()
            );
        }
        resp.answers_mut().remove(1);
        resp.add_answer(record("end.test.", 200, c("Resolver.test.")));
        assert!(answer(&request, &resp).is_err());
    }

    #[test]
    fn check_question_id_flags_and_family() {
        let (request, mut resp) = pair(RecordType::AAAA);
        let record6 = |s: &str| record("resolver.test.", 60, RData::AAAA(AAAA(s.parse().unwrap())));
        resp.add_answer(record6("::ffff:127.0.0.1"));
        assert!(answer(&request, &resp).is_err());
        resp.add_answer(record6("::1"));
        assert_eq!(answer(&request, &resp).unwrap().1, 60);
        assert!(answer(&request, resp.clone().set_id(42)).is_err());
        assert!(answer(&request, resp.clone().set_message_type(MessageType::Query)).is_err());
        assert!(answer(&request, resp.clone().set_truncated(true)).is_err());
        assert!(
            answer(
                &request,
                resp.clone().set_response_code(ResponseCode::ServFail)
            )
            .is_err()
        );
        resp.queries_mut().clear();
        assert!(answer(&request, &resp).is_err());
    }
}
