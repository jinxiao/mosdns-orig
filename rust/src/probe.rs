//! CLI checks for stream-based DNS servers. All messages in a check use
//! the same TCP or TLS connection.
use crate::{forward::host_port, secure};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, Query},
    rr::{Name, RecordType},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout},
};

// Match the Go CLI's local timestamp, level and diagnostic stream.
macro_rules! info {
    ($($arg:tt)*) => {
        diagnostic!("{} [INFO] {}",
            jiff::tz::TimeZone::system().to_datetime(jiff::Timestamp::now()).strftime("%Y-%m-%d %H:%M:%S%.3f"),
            format_args!($($arg)*))
    };
}

pub fn run(mode: &str, addr: &str) -> Result<()> {
    ensure!(
        matches!(mode, "idle-timeout" | "pipeline" | "conn-reuse"),
        "unknown probe command"
    );
    let (scheme, dest) = addr
        .split_once("://")
        .context("expected tcp:// or tls://")?;
    let default = match scheme {
        "tcp" => 53,
        "tls" => 853,
        _ => bail!("expected tcp:// or tls://"),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (stream, host) = if dest.contains('%') {
                let peer = crate::dial::NumericAddress::parse(dest, default)?.address()?;
                ensure!(peer.port() != 0, "invalid upstream port");
                (TcpStream::connect(peer).await?, peer.ip().to_string())
            } else {
                let (host, port) = host_port(dest, default)?;
                ensure!(port != 0, "invalid upstream port");
                (TcpStream::connect((host, port)).await?, host.to_owned())
            };
            stream.set_nodelay(true)?;
            if scheme == "tcp" {
                return probe(stream, mode, addr).await;
            }
            let tls = tokio_rustls::TlsConnector::from(Arc::new(secure::config()?));
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host)?;
            let stream = timeout(Duration::from_secs(5), tls.connect(name, stream))
                .await
                .context("TLS handshake timeout")??;
            probe(stream, mode, addr).await
        })
}

async fn send(
    stream: &mut (impl AsyncWrite + Unpin),
    id: u16,
    name: &str,
    ty: RecordType,
) -> Result<()> {
    let mut q = Message::new();
    q.set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name)?, ty));
    let data = q.to_vec()?;
    let mut frame = Vec::with_capacity(2 + data.len());
    frame.extend(u16::try_from(data.len())?.to_be_bytes());
    frame.extend(data);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> Result<Message> {
    let mut data = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut data).await?;
    Ok(crate::wire::decode_message(&data)?)
}

async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> Result<u16> {
    let message = read_message(stream).await?;
    ensure!(
        message.message_type() == MessageType::Response,
        "expected DNS response"
    );
    Ok(message.id())
}

async fn probe(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    mode: &str,
    addr: &str,
) -> Result<()> {
    const NAME: &str = "www.cloudflare.com.";
    let short = Duration::from_secs(3);
    match mode {
        "conn-reuse" => {
            for id in 0..3 {
                info!("sending msg #{id}");
                let reply = timeout(short, async {
                    send(&mut stream, id, NAME, RecordType::A).await?;
                    receive(&mut stream).await
                })
                .await
                .context("connection reuse timeout")??;
                ensure!(reply == id, "unexpected response ID");
                // Preserve the spelling emitted by the original command.
                info!("recevied response #{reply}");
            }
            info!("server {addr} supports RFC 1035 connection reuse");
        }
        "pipeline" => {
            let domain = format!("{:032x}.com.", rand::random::<u128>());
            for (id, name) in [(0, domain.as_str()), (1, ".")] {
                timeout(short, send(&mut stream, id, name, RecordType::NS))
                    .await
                    .context("pipeline write timeout")??;
            }
            let start = Instant::now();
            let mut seen = [false; 2];
            let mut out_of_order = false;
            for i in 0..2 {
                let id = timeout(Duration::from_secs(10), receive(&mut stream))
                    .await
                    .context("pipeline read timeout")??;
                ensure!(id < 2 && !seen[id as usize], "unexpected response ID");
                seen[id as usize] = true;
                out_of_order |= id != i;
                info!(
                    "#{id} response received, latency: {} ms",
                    start.elapsed().as_millis()
                );
            }
            if out_of_order {
                info!("server supports RFC7766 query pipelining");
            } else {
                info!(
                    "no out-of-order response received in this test, server MAY NOT support RFC7766 query pipelining"
                );
            }
        }
        "idle-timeout" => {
            let id = rand::random();
            send(&mut stream, id, NAME, RecordType::A).await?;
            info!(
                "testing server idle timeout, awaiting server closing the connection, this may take a while"
            );
            let start = Instant::now();
            ensure!(receive(&mut stream).await? == id, "unexpected response ID");
            // After the first response Go continues reading length-prefixed
            // DNS messages. Any later read or decoding failure ends the
            // measurement, even when the peer keeps the socket open.
            while read_message(&mut stream).await.is_ok() {}
            info!(
                "connection closed by peer, it's idle timeout is {:.2} sec",
                start.elapsed().as_secs_f64()
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}
