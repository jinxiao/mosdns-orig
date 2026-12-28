//! DNS-over-TCP and DNS-over-TLS. A single writer serializes replies, but
//! independent lookups on the same connection may finish out of order.
use crate::{config::Listener, engine, wire::Query};
use anyhow::{Context, Result, ensure};
use nix::libc;
use socket2::{Domain, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    ops::ControlFlow,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

pub fn tls_config(cert: &str, key: &str) -> Result<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key).context("read TLS key")?;
    let config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    Ok(config)
}

pub struct Options {
    idle: Duration,
    tls: Option<TlsAcceptor>,
    connections: Arc<Semaphore>,
}

impl Options {
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    pub fn new(idle: i64, cert: &str, key: &str, http: bool) -> Result<Self> {
        let tls = if cert.is_empty() && key.is_empty() {
            None
        } else {
            ensure!(
                !cert.is_empty() && !key.is_empty(),
                "TCP TLS requires both cert and key"
            );
            let mut config = tls_config(cert, key)?;
            if http {
                config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            }
            Some(TlsAcceptor::from(Arc::new(config)))
        };
        Ok(Self {
            // A negative HTTP idle timeout disables keep-alive expiry.
            // DNS over TCP always uses a finite idle timeout.
            idle: if http {
                match idle.wrapping_mul(1_000_000_000) {
                    ..0 => Duration::ZERO,
                    // Zero falls back to the one-second ReadTimeout.
                    0 => Duration::from_secs(1),
                    ns => Duration::from_nanos(ns as u64),
                }
            } else {
                crate::config::idle_timeout(idle, 10)
            },
            tls,
            connections: Arc::new(Semaphore::new(4096)),
        })
    }
}

pub fn bind(addr: SocketAddr, reuse_port: bool) -> io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    sock.set_reuse_address(true)?;
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    sock.set_nonblocking(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        sock.set_only_v6(false)?;
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

pub async fn serve(socket: std::net::TcpListener, listener: Arc<Listener>) -> io::Result<()> {
    let socket = TcpListener::from_std(socket)?;
    accept_loop(listener, || async {
        let (stream, peer) = socket.accept().await?;
        let _ = stream.set_nodelay(true);
        Ok((stream, Some(peer.ip().to_canonical())))
    })
    .await
}

#[cfg(target_os = "linux")]
pub fn bind_unix(name: &str) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener},
    };
    let addr = SocketAddr::from_abstract_name(name.as_bytes())?;
    let socket = UnixListener::bind_addr(&addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(not(target_os = "linux"))]
pub fn bind_unix(_: &str) -> io::Result<std::os::unix::net::UnixListener> {
    Err(io::ErrorKind::Unsupported.into())
}

pub async fn serve_unix(
    socket: std::os::unix::net::UnixListener,
    listener: Arc<Listener>,
) -> io::Result<()> {
    let socket = tokio::net::UnixListener::from_std(socket)?;
    accept_loop(listener, || async {
        let (stream, _) = socket.accept().await?;
        Ok((stream, None))
    })
    .await
}

async fn accept_loop<S, F>(listener: Arc<Listener>, accept: impl Fn() -> F) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = io::Result<(S, Option<IpAddr>)>> + Send,
{
    let opts = listener.tcp.as_ref().expect("stream listener");
    loop {
        let slot = opts.connections.clone().acquire_owned().await.unwrap();
        let (stream, peer) = match accept().await {
            Ok(client) => client,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            // Linux may surface pending network errors through accept(). Back
            // off under descriptor/memory pressure without taking UDP down.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(
                        libc::EMFILE
                            | libc::ENFILE
                            | libc::ENOBUFS
                            | libc::ENOMEM
                            | libc::ENETDOWN
                            | libc::EPROTO
                            | libc::ENOPROTOOPT
                            | libc::EHOSTDOWN
                            | libc::ENONET
                            | libc::EHOSTUNREACH
                            | libc::EOPNOTSUPP
                            | libc::ENETUNREACH
                    )
                ) =>
            {
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e) => return Err(e),
        };
        let first = Instant::now()
            + if listener.http.is_some() {
                Duration::from_secs(1)
            } else {
                opts.idle.min(Duration::from_secs(2))
            };
        let listener = listener.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let opts = listener.tcp.as_ref().unwrap();
            if let Some(tls) = &opts.tls {
                let (stream, meta) = if listener.needs_sni {
                    timeout_at(first, crate::sni::accept(tls, stream)).await??
                } else {
                    (timeout_at(first, tls.accept(stream)).await??, None)
                };
                if listener.http.is_some() {
                    let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    let idle = opts.idle;
                    return crate::http::serve(stream, listener, peer, meta, h2, idle).await;
                }
                handle(stream, &listener, first, opts.idle, peer, meta).await
            } else {
                if listener.http.is_some() {
                    let idle = opts.idle;
                    return crate::http::serve(stream, listener, peer, None, false, idle).await;
                }
                handle(stream, &listener, first, opts.idle, peer, None).await
            }
        });
    }
}

async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut Vec<u8>,
    idle: Duration,
) -> io::Result<()> {
    let hi = reader.read_u8().await?;
    // Once a frame has started, its deadline cannot be extended by replies.
    timeout(idle, async {
        let len = u16::from_be_bytes([hi, reader.read_u8().await?]) as usize;
        if len < 17 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf.resize(len, 0);
        reader.read_exact(buf).await?;
        Ok(())
    })
    .await?
}

async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
    idle: Duration,
) -> io::Result<()> {
    if data.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let len = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    timeout(idle, async {
        writer.write_u16(len).await?;
        writer.write_all(data).await?;
        writer.flush().await
    })
    .await?
}

async fn handle(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    listener: &Arc<Listener>,
    deadline: Instant,
    idle: Duration,
    peer: Option<IpAddr>,
    meta: Option<Arc<crate::wire::Meta>>,
) -> io::Result<()> {
    let mut pending = JoinSet::new();
    let result = serve_frames(stream, listener, deadline, idle, peer, meta, &mut pending).await;
    // The disconnected client may lead a shared UDP/TCP lookup. Allow it to
    // publish its result within the engine deadline, even on read/write errors.
    pending.detach_all();
    result
}

async fn serve_frames(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    listener: &Arc<Listener>,
    mut deadline: Instant,
    idle: Duration,
    peer: Option<IpAddr>,
    meta: Option<Arc<crate::wire::Meta>>,
    pending: &mut JoinSet<Vec<u8>>,
) -> io::Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let mut writer = tokio::io::BufWriter::with_capacity(2048, writer);
    const PIPELINE: usize = 32;
    let mut buf = Vec::with_capacity(512);
    loop {
        // Keep the same read alive while flushing completed forwards. Restarting
        // read_exact after a partial frame would desynchronize the stream.
        {
            let read = read_frame(&mut reader, &mut buf, idle);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    biased;
                    Some(done) = pending.join_next(), if !pending.is_empty() => {
                        write_frame(&mut writer, &done?, idle).await?;
                        deadline = Instant::now() + idle;
                    }
                    _ = sleep_until(deadline), if pending.is_empty() => return Ok(()),
                    result = &mut read, if pending.len() < PIPELINE => {
                        result?;
                        break;
                    }
                }
            }
        }
        let mut q = Query::parse_stream(&buf).ok_or(io::ErrorKind::InvalidData)?;
        q.client = peer;
        q.meta = meta.clone();
        match engine::resolve(listener, q) {
            ControlFlow::Break(reply) => write_frame(&mut writer, &reply, idle).await?,
            ControlFlow::Continue(future) => {
                pending.spawn(future);
            }
        }
        deadline = Instant::now() + idle;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_idle_defaults() {
        for (http, seconds, expected) in [
            (false, -1, 10),
            (false, 0, 10),
            (false, 7, 7),
            (true, -1, 0),
            (true, 0, 1),
            (true, 7, 7),
            (true, 1 << 32, 1 << 32),
            (true, 1 << 55, 1),
            (true, 9_223_372_037, 0),
            (false, 9_223_372_037, 10),
        ] {
            let options = Options::new(seconds, "", "", http).unwrap();
            assert_eq!(options.idle, Duration::from_secs(expected));
        }
        for http in [true, false] {
            let options = Options::new(-18_446_744_073, "", "", http).unwrap();
            assert_eq!(options.idle, Duration::from_nanos(709_551_616));
        }
    }
}
