//! Reuse authenticated QUIC connections across concurrent DNS exchanges.
//! Each request uses its own stream. Dropping a timed-out stream cannot
//! consume a later response on that connection.
use super::{read_frame, transport, write_frame};
use crate::{
    dial::Dial,
    forward::{Exchange, Fault},
    secure,
    wire::Query,
};
use anyhow::Result;
use axum::http::Request;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use quinn::{Connection, ConnectionError, Endpoint, crypto::rustls::QuicClientConfig};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::timeout};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
struct Session {
    _endpoint: Endpoint,
    conn: Connection,
    http: Option<Sender>,
}
impl Drop for Session {
    fn drop(&mut self) {
        // The close observer owns a Connection clone. Do not let it keep
        // a retired endpoint alive after the last in-flight stream is done.
        self.conn.close(0u32.into(), b"");
    }
}
pub struct Client {
    host: String,
    dial: Dial,
    config: quinn::ClientConfig,
    prefix: Option<String>,
    sessions: std::sync::Mutex<Vec<Arc<Session>>>,
    dialing: Mutex<()>,
}
fn classify(e: ConnectionError) -> Fault {
    match e {
        ConnectionError::TimedOut => Fault::Timeout,
        ConnectionError::TransportError(e)
            if matches!(u64::from(e.code), 0x12a..=0x12e | 0x130) =>
        {
            Fault::Certificate
        }
        _ => Fault::Other,
    }
}

impl Client {
    pub fn new(host: &str, dial: Dial, idle: Duration, url: Option<&str>) -> Result<Self> {
        let prefix = url.map(secure::doh_prefix).transpose()?;
        let mut tls = secure::config()?;
        tls.alpn_protocols = vec![if prefix.is_some() {
            b"h3".to_vec()
        } else {
            b"doq".to_vec()
        }];
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        let mut t = transport(idle)?;
        t.max_concurrent_bidi_streams(0u32.into());
        if prefix.is_none() {
            t.max_concurrent_uni_streams(0u32.into());
        }
        config.transport_config(Arc::new(t));
        Ok(Self {
            host: host.into(),
            dial,
            config,
            prefix,
            sessions: Default::default(),
            dialing: Mutex::new(()),
        })
    }
    async fn connect(&self) -> Result<Session, Fault> {
        tokio_rustls::rustls::pki_types::ServerName::try_from(self.host.as_str())
            .map_err(|_| Fault::Certificate)?;
        let addresses = self.dial.addresses().await?;
        timeout(Duration::from_secs(3), self.handshake(addresses))
            .await
            .map_err(|_| Fault::Timeout)?
    }
    async fn handshake(&self, addresses: Vec<std::net::SocketAddr>) -> Result<Session, Fault> {
        let mut fault = Fault::Other;
        for peer in addresses {
            let endpoint = Endpoint::new(
                Default::default(),
                None,
                self.dial.datagram(peer)?,
                Arc::new(quinn::TokioRuntime),
            )?;
            let connecting = endpoint
                .connect_with(self.config.clone(), peer, &self.host)
                .map_err(|_| Fault::Other)?;
            let conn = match connecting.await {
                Ok(c) => c,
                Err(e) => {
                    fault = classify(e);
                    continue;
                }
            };
            let http = if self.prefix.is_some() {
                let (mut driver, sender) = h3::client::builder()
                    .max_field_section_size(4096)
                    .build(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .map_err(|_| Fault::Other)?;
                let live = conn.clone();
                tokio::spawn(async move {
                    driver.wait_idle().await;
                    live.close(0u32.into(), b"");
                });
                Some(sender)
            } else {
                None
            };
            let guard = self.dial.connections().open();
            let live = conn.clone();
            tokio::spawn(async move {
                live.closed().await;
                drop(guard);
            });
            return Ok(Session {
                _endpoint: endpoint,
                conn,
                http,
            });
        }
        Err(fault)
    }
    fn pool(&self) -> Vec<Arc<Session>> {
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|s| s.conn.close_reason().is_none());
        sessions.clone()
    }
    async fn available(pool: &[Arc<Session>]) -> Option<Reservation> {
        use std::task::Poll;
        let mut waiting: Vec<_> = pool
            .iter()
            .map(|s| Some(Box::pin(s.conn.open_bi())))
            .collect();
        std::future::poll_fn(|cx| {
            for (i, slot) in waiting.iter_mut().enumerate() {
                let Some(f) = slot else { continue };
                match f.as_mut().poll(cx) {
                    Poll::Ready(Ok(stream)) => {
                        return Poll::Ready(Some(Reservation::Doq(
                            pool[i].clone(),
                            Stream::new(stream),
                            false,
                        )));
                    }
                    // A dead connection frees a slot in a full pool. Otherwise
                    // let the concurrent handshake and other waiters continue.
                    Poll::Ready(Err(_)) if pool.len() >= 4 => return Poll::Ready(None),
                    Poll::Ready(Err(_)) => *slot = None,
                    Poll::Pending => (),
                }
            }
            Poll::Pending
        })
        .await
    }
    async fn reserve(&self) -> Result<Reservation, Fault> {
        loop {
            let pool = {
                let mut sessions = self.sessions.lock().unwrap();
                sessions.retain(|s| s.conn.close_reason().is_none());
                if self.prefix.is_some() {
                    if let Some(s) = sessions.first() {
                        return Ok(Reservation::Http(s.clone()));
                    }
                } else {
                    for s in sessions.iter() {
                        if let std::task::Poll::Ready(Ok(stream)) = std::pin::pin!(s.conn.open_bi())
                            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                        {
                            return Ok(Reservation::Doq(s.clone(), Stream::new(stream), false));
                        }
                    }
                }
                sessions.clone()
            };
            if pool.len() >= 4 {
                if let Some(stream) = Self::available(&pool).await {
                    return Ok(stream);
                }
                continue;
            }
            // A slow new handshake must not prevent another request from
            // picking up a stream on an existing connection.
            let credit = Self::available(&pool);
            tokio::pin!(credit);
            let guard = tokio::select! {
                biased;
                Some(stream)=&mut credit, if !pool.is_empty()=>return Ok(stream),
                guard=self.dialing.lock()=>guard,
            };
            let current = self.pool();
            if current.len() != pool.len()
                || current.iter().zip(&pool).any(|(a, b)| !Arc::ptr_eq(a, b))
            {
                continue;
            }
            let s = tokio::select! {
                biased;
                Some(stream)=&mut credit, if !pool.is_empty()=>return Ok(stream),
                result=self.connect()=>Arc::new(result?),
            };
            self.sessions.lock().unwrap().push(s.clone());
            drop(guard);
            if self.prefix.is_some() {
                return Ok(Reservation::Http(s));
            }
            let stream = s.conn.open_bi().await.map_err(classify)?;
            return Ok(Reservation::Doq(s, Stream::new(stream), true));
        }
    }
    fn retire(&self, old: &Arc<Session>) {
        self.sessions
            .lock()
            .unwrap()
            .retain(|s| !Arc::ptr_eq(s, old));
    }
    pub async fn exchange(&self, q: &Query<'_>, deadline: tokio::time::Instant) -> Exchange {
        let mut sent = q.upstream();
        sent[..2].fill(0);
        for retry in 0..=2 {
            if tokio::time::Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            let reservation = self.reserve().await?;
            if tokio::time::Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            let data = match reservation {
                Reservation::Http(s) => {
                    let http = s.http.as_ref().unwrap().clone();
                    if let Some(data) = http_get(http, self.prefix.as_ref().unwrap(), &sent).await?
                    {
                        data
                    } else {
                        // GOAWAY was observed before opening a request. Do not
                        // replay a request after any part may have been sent.
                        self.retire(&s);
                        if retry == 0 {
                            continue;
                        }
                        return Err(Fault::Other);
                    }
                }
                Reservation::Doq(s, mut stream, fresh) => match stream.exchange(&sent).await {
                    Ok(data) => data,
                    Err(Fault::Other) if !fresh && retry < 2 => {
                        self.retire(&s);
                        continue;
                    }
                    Err(err) => return Err(err),
                },
            };
            return q.validate(&data, &sent).ok_or(Fault::Invalid);
        }
        Err(Fault::Other)
    }
}
enum Reservation {
    Http(Arc<Session>),
    Doq(Arc<Session>, Stream, bool),
}
struct Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    complete: bool,
}
impl Stream {
    fn new((send, recv): (quinn::SendStream, quinn::RecvStream)) -> Self {
        Self {
            send,
            recv,
            complete: false,
        }
    }
    async fn exchange(&mut self, sent: &[u8]) -> Result<Vec<u8>, Fault> {
        write_frame(&mut self.send, sent)
            .await
            .map_err(|_| Fault::Other)?;
        let data = read_frame(&mut self.recv).await.map_err(|e| {
            if e.is::<quinn::ReadExactError>() {
                Fault::Other
            } else {
                Fault::Invalid
            }
        })?;
        self.complete = true;
        if data[..2] != [0, 0] {
            let _ = self.recv.stop(2u32.into());
            return Err(Fault::Invalid);
        }
        let _ = self.recv.stop(0u32.into());
        Ok(data)
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(3u32.into());
            let _ = self.recv.stop(3u32.into());
        }
    }
}
async fn http_get(mut sender: Sender, prefix: &str, sent: &[u8]) -> Result<Option<Vec<u8>>, Fault> {
    let mut url = String::with_capacity(prefix.len() + sent.len().div_ceil(3) * 4);
    url.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(sent, &mut url);
    let request = Request::get(url)
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|_| Fault::Other)?;
    let mut stream = match sender.send_request(request).await {
        Ok(stream) => stream,
        Err(h3::error::StreamError::RemoteClosing) => return Ok(None),
        Err(_) => return Err(Fault::Other),
    };
    stream.finish().await.map_err(|_| Fault::Other)?;
    let resp = stream.recv_response().await.map_err(|_| Fault::Other)?;
    if resp.status() != 200 {
        return Err(Fault::Http(resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.map_err(|_| Fault::Other)? {
        if data.remaining() > 65535 - body.len() {
            return Err(Fault::Invalid);
        }
        while data.has_remaining() {
            let chunk = data.chunk();
            body.extend_from_slice(chunk);
            data.advance(chunk.len());
        }
    }
    Ok(Some(body))
}
