//! DoQ transports. No early data: authenticate the peer before allowing
//! requests that may have side effects in the DNS rule pipeline.
use crate::{
    config::Listener,
    engine,
    wire::{Meta, Query},
};
use anyhow::{Result, ensure};
use quinn::{
    Connection, Endpoint, RecvStream, SendStream, TransportConfig,
    crypto::rustls::{HandshakeData, QuicServerConfig},
};
use std::{io, net::SocketAddr, ops::ControlFlow, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
mod client;
mod sni;
pub use client::Client;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

// Quinn encodes the transport timeout as whole milliseconds. A zero
// parameter disables the local limit, even for a positive sub-ms delay.
fn transport_idle(idle: Duration) -> Result<quinn::IdleTimeout> {
    Ok(idle.max(Duration::from_millis(1)).try_into()?)
}

#[test]
fn positive_transport_timeout_never_becomes_disabled() {
    let short = crate::config::idle_timeout(9_463_179_709_813, 30);
    assert_eq!(short, Duration::from_nanos(20_992));
    for (duration, ms) in [(short, 1), (Duration::from_secs(30), 30_000)] {
        assert!(transport_idle(duration).unwrap() == quinn::VarInt::from_u32(ms).into());
    }
}

fn transport(idle: Duration) -> Result<TransportConfig> {
    let mut config = TransportConfig::default();
    config
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_idle_timeout(Some(transport_idle(idle)?))
        .stream_receive_window(4096u32.into())
        .receive_window(65536u32.into())
        .send_window(1 << 20);
    Ok(config)
}

pub struct Server {
    config: quinn::ServerConfig,
    idle: Duration,
    streams: Arc<Semaphore>,
}
impl Server {
    pub fn new(idle: Duration, cert: &str, key: &str, needs_sni: bool) -> Result<Self> {
        ensure!(
            !cert.is_empty() && !key.is_empty(),
            "quic_server requires cert and key"
        );
        let mut tls = crate::tcp::tls_config(cert, key)?;
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let tls = Arc::new(QuicServerConfig::try_from(tls)?);
        let mut cfg = quinn::ServerConfig::with_crypto(if needs_sni {
            Arc::new(sni::Preserve(tls))
        } else {
            tls
        });
        cfg.max_incoming(1024)
            .incoming_buffer_size(64 * 1024)
            .incoming_buffer_size_total(8 * 1024 * 1024);
        let mut t = transport(idle)?;
        t.max_concurrent_uni_streams(0u32.into())
            .max_concurrent_bidi_streams(100u32.into())
            .receive_window(16384u32.into());
        cfg.transport_config(Arc::new(t));
        Ok(Self {
            config: cfg,
            idle,
            streams: Arc::new(Semaphore::new(4096)),
        })
    }
}

pub fn bind(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        None,
    )?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

pub async fn serve(socket: std::net::UdpSocket, listener: Arc<Listener>) -> io::Result<()> {
    let server = listener.quic.as_ref().unwrap();
    let endpoint = Endpoint::new(
        Default::default(),
        Some(server.config.clone()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let connections = Arc::new(Semaphore::new(4096));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let listener = listener.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(conn)) = timeout(Duration::from_secs(5), incoming.into_future()).await else {
                return;
            };
            accept(conn, listener).await;
        });
    }
    Ok(())
}

async fn accept(conn: Connection, listener: Arc<Listener>) {
    let server = listener.quic.as_ref().unwrap();
    let name = conn
        .handshake_data()
        .and_then(|v| v.downcast::<HandshakeData>().ok())
        .and_then(|d| d.server_name)
        .unwrap_or_default();
    let meta = Arc::new(Meta {
        server_name: name,
        url_path: String::new(),
    });
    let mut wait = READ_TIMEOUT;
    while let Ok(Ok((mut send, mut recv))) = timeout(wait, conn.accept_bi()).await {
        wait = server.idle;
        let Ok(slot) = server.streams.clone().try_acquire_owned() else {
            let _ = send.reset(4u32.into());
            let _ = recv.stop(4u32.into());
            continue;
        };
        let listener = listener.clone();
        let meta = meta.clone();
        let client = conn.remote_address().ip().to_canonical();
        tokio::spawn(async move {
            let _slot = slot;
            let Ok(Ok(packet)) = timeout(READ_TIMEOUT, read_frame(&mut recv)).await else {
                let _ = send.reset(2u32.into());
                return;
            };
            let _ = recv.stop(0u32.into());
            let Some(mut q) = Query::parse_stream(&packet) else {
                let _ = send.reset(2u32.into());
                return;
            };
            q.client = Some(client);
            q.meta = Some(meta);
            let reply = match engine::resolve(&listener, q) {
                ControlFlow::Break(data) => data,
                ControlFlow::Continue(f) => f.await,
            };
            if reply.is_empty()
                || !matches!(
                    timeout(READ_TIMEOUT, write_frame(&mut send, &reply)).await,
                    Ok(Ok(()))
                )
            {
                let _ = send.reset(1u32.into());
            }
        });
    }
    conn.close(0u32.into(), b"");
}

async fn read_frame(stream: &mut RecvStream) -> Result<Vec<u8>> {
    let mut size = [0; 2];
    stream.read_exact(&mut size).await?;
    let n = u16::from_be_bytes(size) as usize;
    ensure!(n >= 12, "short DNS frame");
    let mut packet = vec![0; n];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}
async fn write_frame(stream: &mut SendStream, packet: &[u8]) -> Result<()> {
    let len = u16::try_from(packet.len())?;
    let mut data = Vec::with_capacity(packet.len() + 2);
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(packet);
    stream.write_all(&data).await?;
    stream.finish()?;
    Ok(())
}
