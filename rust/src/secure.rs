//! Encrypted DNS transports. The physical dial target is independent of the
//! certificate identity, HTTP authority and DoH endpoint path.
use crate::forward::{Exchange, Fault};
use crate::{dial::Dial, metrics::Socket};
use crate::{
    pool::Pool,
    wire::{Query, word},
};
use anyhow::{Result, ensure};
use axum::http::{Request, Uri};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use percent_encoding::percent_decode_str;
use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use tower_service::Service;

pub fn config() -> Result<ClientConfig> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        Arc::new(roots)
    });
    ensure!(!roots.is_empty(), "no trusted CA certificates found");
    Ok(ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots.clone())
    .with_no_client_auth())
}

pub struct Dot {
    tls: TlsConnector,
    host: String,
    dial: Dial,
    streams: Pool<TlsStream<Socket<TcpStream>>>,
}

impl Dot {
    pub fn new(host: &str, dial: Dial, idle: Duration) -> Result<Self> {
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config()?)),
            host: host.to_owned(),
            dial,
            streams: Pool::new(idle),
        })
    }

    pub async fn connect(&self) -> io::Result<TlsStream<Socket<TcpStream>>> {
        // URL validity is checked during configuration. A name that
        // cannot be verified must fail before opening a socket, without
        // preventing other upstreams or local rules from loading.
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS name"))?;
        let stream = self.dial.connect().await?;
        self.tls.connect(name, stream).await
    }

    pub async fn exchange(&self, q: &Query<'_>) -> Exchange {
        let mut sent = q.upstream_buf();
        let id = word(&sent, 0);
        crate::forward::pooled_exchange(&self.streams, || self.connect(), q, &mut sent, id).await
    }
}

struct HttpsStream(TlsStream<Socket<TcpStream>>);

impl Connection for HttpsStream {
    fn connected(&self) -> Connected {
        let (socket, session) = self.0.get_ref();
        let connected = socket.inner.connected();
        if session.alpn_protocol() == Some(b"h2") {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl AsyncRead for HttpsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }
}

#[derive(Clone)]
struct ConnectHttps(TlsConnector, Dial);

impl Service<Uri> for ConnectHttps {
    type Response = TokioIo<HttpsStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, uri: Uri) -> Self::Future {
        let name = uri
            .host()
            .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
            .and_then(|host| ServerName::try_from(host.to_owned()).ok());
        let Some(name) = name else {
            return Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid HTTPS name",
                ))
            });
        };
        let tls = self.0.clone();
        let dial = self.1.clone();
        Box::pin(async move {
            // A speculative Hyper connection may outlive the caller.
            // Bound the initial lookup separately from the TLS handshake.
            tokio::time::timeout(Duration::from_secs(5), dial.wait_bootstrap())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bootstrap timed out"))??;
            tokio::time::timeout(Duration::from_secs(3), async {
                let stream = dial.connect().await?;
                let stream = tls.connect(name, stream).await?;
                Ok(TokioIo::new(HttpsStream(stream)))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS connect timed out"))?
        })
    }
}

pub fn doh_prefix(addr: &str) -> Result<String> {
    let uri: Uri = addr
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid HTTPS URL"))?;
    ensure!(
        uri.host().is_some_and(|host| !host.is_empty()),
        "missing DoH host"
    );
    let mut prefix = format!(
        "https://{}{}?",
        uri.authority()
            .ok_or_else(|| anyhow::anyhow!("missing DoH authority"))?,
        uri.path()
    );
    for arg in uri
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
    {
        let key = arg.split_once('=').map_or(arg, |(k, _)| k);
        if !percent_decode_str(key).eq(b"dns".iter().copied()) {
            prefix.push_str(arg);
            prefix.push('&');
        }
    }
    prefix.push_str("dns=");
    Ok(prefix)
}
pub struct Doh {
    prefix: String,
    client: Client<ConnectHttps, Empty<axum::body::Bytes>>,
}

impl Doh {
    pub fn new(addr: &str, dial: Dial, idle: Duration) -> Result<Self> {
        let prefix = doh_prefix(addr)?;
        let mut tls_config = config()?;
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls = TlsConnector::from(Arc::new(tls_config));
        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .http2_max_header_list_size(4096)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_timeout(Duration::from_secs(5))
            .http2_keep_alive_while_idle(true)
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(idle)
            .pool_max_idle_per_host(8)
            // Hyper may finish a speculative connection after pool checkout.
            // Bound its complete TCP and TLS handshake independently.
            .build(ConnectHttps(tls, dial));
        Ok(Self { prefix, client })
    }

    pub async fn exchange(&self, q: &Query<'_>) -> Exchange {
        let mut sent = q.upstream();
        sent[..2].fill(0);
        let mut url = String::with_capacity(self.prefix.len() + sent.len().div_ceil(3) * 4);
        url.push_str(&self.prefix);
        URL_SAFE_NO_PAD.encode_string(&sent, &mut url);
        let request = Request::get(url)
            .header("accept", "application/dns-message")
            .body(Empty::new())
            .map_err(|_| Fault::Other)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(|e| Fault::from_source(&e))?;
        if response.status() != 200 {
            let status = response.status().as_u16();
            // Let HTTP/1.1 reuse the connection for small error responses.
            // The outer exchange deadline also bounds this drain.
            let _ = Limited::new(response.into_body(), 1024).collect().await;
            return Err(Fault::Http(status));
        }
        let body = Limited::new(response.into_body(), 65535)
            .collect()
            .await
            .map_err(|e| Fault::from_source(e.as_ref()))?
            .to_bytes();
        q.validate(&body, &sent).ok_or(Fault::Invalid)
    }
}
