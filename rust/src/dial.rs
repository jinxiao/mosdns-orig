//! Socket setup is shared by the plain, pipelined and encrypted transports.
//! A proxy only handles stream transports, never UDP or UDP's TCP fallback.
mod bootstrap;
use crate::metrics::{Connections, Socket};
use anyhow::{Context, Result, ensure};
use bootstrap::Bootstrap;
use serde::Deserialize;
use socket2::{Domain, SockRef, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket, lookup_host},
};

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct NumericAddress {
    addr: SocketAddr,
    zone: Option<String>,
}

impl NumericAddress {
    pub fn parse(raw: &str, default: u16) -> Result<Self> {
        let explicit = if let Some(rest) = raw.strip_prefix('[') {
            Some(rest.split_once("]:").context("invalid numeric address")?)
        } else if raw.matches(':').count() == 1 {
            raw.split_once(':')
        } else {
            None
        };
        let (host, port) = match explicit {
            Some((host, port)) => (host, port.parse::<u16>().context("invalid numeric port")?),
            None => (raw, default),
        };
        Self::from_host(host, port)
    }

    pub(crate) fn from_host(host: &str, port: u16) -> Result<Self> {
        let (host, zone) = host
            .split_once('%')
            .map_or((host, None), |(host, zone)| (host, Some(zone)));
        let ip = host.parse::<IpAddr>().context("invalid numeric address")?;
        ensure!(
            zone.is_none_or(|z| ip.is_ipv6() && !z.is_empty() && !z.contains('\0')),
            "invalid numeric zone"
        );
        Ok(Self {
            addr: SocketAddr::new(ip, port),
            zone: zone.map(str::to_owned),
        })
    }

    fn bootstrap(raw: &str) -> Result<Self> {
        let mut server = Self::parse(raw, 53)?;
        if server.addr.port() == 0 {
            server.addr.set_port(53);
        }
        Ok(server)
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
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

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Options {
    #[serde(skip)]
    pub logger: Option<Arc<crate::logging::Logger>>,
    socks5: String,
    bootstrap: String,
    bootstrap_version: i64,
    so_mark: i64,
    bind_to_device: String,
}

impl Options {
    pub fn inherit(&mut self, global: &Self) {
        if self.bootstrap.is_empty() {
            self.bootstrap.clone_from(&global.bootstrap);
        }
        if self.bootstrap_version <= 0 {
            self.bootstrap_version = global.bootstrap_version;
        }
        if self.socks5.is_empty() {
            self.socks5.clone_from(&global.socks5);
        }
        if self.so_mark <= 0 {
            self.so_mark = global.so_mark;
        }
        if self.bind_to_device.is_empty() {
            self.bind_to_device.clone_from(&global.bind_to_device);
        }
    }
}

struct Plan {
    host: String,
    port: u16,
    literal: Option<NumericAddress>,
    proxy: Option<String>,
    bootstrap: Option<Bootstrap>,
    device: String,
    mark: u32,
    connections: Connections,
}

#[derive(Clone)]
pub struct Dial(Arc<Plan>);

impl Dial {
    pub fn new(
        host: &str,
        port: u16,
        scheme: &str,
        opts: &Options,
        connections: Connections,
    ) -> Result<Self> {
        let literal = NumericAddress::from_host(host, port).ok();
        let proxy = (!opts.socks5.is_empty() && matches!(scheme, "tcp" | "tls" | "https"))
            .then(|| opts.socks5.clone());
        ensure!(
            proxy.is_none() || literal.as_ref().is_none_or(|addr| addr.zone.is_none()),
            "SOCKS5 cannot carry an IPv6 interface scope"
        );
        ensure!(
            literal.is_some() || proxy.is_some() || !matches!(scheme, "udp" | "tcp"),
            "expected numeric UDP/TCP destination"
        );
        ensure!(!opts.bind_to_device.contains('\0'), "invalid device name");
        #[cfg(target_os = "linux")]
        ensure!(
            opts.bind_to_device.len() < nix::libc::IFNAMSIZ,
            "device name too long"
        );
        let bootstrap = if opts.bootstrap.is_empty() {
            None
        } else {
            let server =
                NumericAddress::bootstrap(&opts.bootstrap).context("invalid bootstrap address")?;
            if literal.is_some() || proxy.is_some() {
                None
            } else {
                Some(Bootstrap::new(
                    host,
                    server,
                    opts.bootstrap_version,
                    opts.logger.clone(),
                )?)
            }
        };
        Ok(Self(Arc::new(Plan {
            bootstrap,
            host: host.to_owned(),
            port,
            literal,
            proxy,
            mark: opts
                .so_mark
                .max(0)
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid socket mark"))?,
            device: opts.bind_to_device.clone(),
            connections,
        })))
    }

    pub fn connections(&self) -> &Connections {
        &self.0.connections
    }

    pub async fn wait_bootstrap(&self) -> io::Result<()> {
        if let Some(bootstrap) = &self.0.bootstrap {
            bootstrap.get().await?;
        }
        Ok(())
    }

    pub async fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        if let Some(addr) = &self.0.literal {
            return Ok(vec![addr.address()?]);
        }
        if let Some(bootstrap) = &self.0.bootstrap {
            return Ok(vec![SocketAddr::new(bootstrap.get().await?, self.0.port)]);
        }
        Ok(lookup_host((self.0.host.as_str(), self.0.port))
            .await?
            .collect())
    }

    #[cfg(target_os = "linux")]
    fn configure(&self, socket: SockRef<'_>) -> io::Result<()> {
        if self.0.mark > 0 {
            socket.set_mark(self.0.mark)?;
        }
        if !self.0.device.is_empty() {
            socket.bind_device(Some(self.0.device.as_bytes()))?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    fn configure(&self, _: SockRef<'_>) -> io::Result<()> {
        if self.0.mark > 0 || !self.0.device.is_empty() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(())
    }

    pub fn datagram(&self, peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let addr = SocketAddr::new(
            if peer.is_ipv4() {
                IpAddr::from([0; 4])
            } else {
                IpAddr::from([0; 16])
            },
            0,
        );
        let socket = socket2::Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        self.configure(SockRef::from(&socket))?;
        socket.bind(&addr.into())?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }

    pub fn udp(&self) -> io::Result<Socket<UdpSocket>> {
        let peer = self
            .0
            .literal
            .as_ref()
            .expect("validated UDP destination")
            .address()?;
        let socket = self.datagram(peer)?;
        socket.connect(peer)?;
        let socket = UdpSocket::from_std(socket)?;
        Ok(self.connections().track(socket))
    }

    async fn tcp(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        self.configure(SockRef::from(&socket))?;
        let stream = socket.connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    pub async fn connect(&self) -> io::Result<Socket<TcpStream>> {
        let peers = if let Some(proxy) = &self.0.proxy {
            lookup_host(proxy.as_str()).await?.collect()
        } else {
            self.addresses().await?
        };
        let mut stream = self.race_families(&peers).await?;
        if self.0.proxy.is_some() {
            self.tunnel(&mut stream).await?;
        }
        Ok(self.connections().track(stream))
    }

    // Like net.Dialer, try the other family after 300 ms or as soon as the
    // first family fails. Only negotiate the proxy tunnel on the winner.
    async fn race_families(&self, peers: &[SocketAddr]) -> io::Result<TcpStream> {
        let v4 = peers
            .first()
            .ok_or(io::ErrorKind::AddrNotAvailable)?
            .is_ipv4();
        let family = |v4| async move {
            let mut last = io::ErrorKind::AddrNotAvailable.into();
            for &peer in peers.iter().filter(|a| a.is_ipv4() == v4) {
                match self.tcp(peer).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = e,
                }
            }
            Err(last)
        };
        if peers.iter().all(|p| p.is_ipv4() == v4) {
            return family(v4).await;
        }
        let primary = family(v4);
        tokio::pin!(primary);
        tokio::select! {
            result = &mut primary => return match result {
                Ok(stream) => Ok(stream),
                Err(e) => family(!v4).await.map_err(|_| e),
            },
            _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
        let other = family(!v4);
        tokio::pin!(other);
        tokio::select! {
            result = &mut primary => match result {
                Ok(stream) => Ok(stream),
                Err(e) => other.await.map_err(|_| e),
            },
            result = &mut other => match result {
                Ok(stream) => Ok(stream),
                Err(_) => primary.await,
            },
        }
    }

    // RFC 1928 CONNECT, no authentication. Read the exact length of each
    // message so the first bytes of the DNS or TLS stream stay untouched.
    async fn tunnel(&self, stream: &mut TcpStream) -> io::Result<()> {
        use io::ErrorKind::{InvalidData, InvalidInput, PermissionDenied};
        stream.write_all(&[5, 1, 0]).await?;
        if stream.read_u16().await? != 0x0500 {
            return Err(PermissionDenied.into());
        }
        let mut request = vec![5, 1, 0];
        match self.0.literal.as_ref().map(|a| a.addr.ip().to_canonical()) {
            Some(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend(ip.octets());
            }
            Some(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend(ip.octets());
            }
            None => {
                request.extend([
                    3,
                    u8::try_from(self.0.host.len()).map_err(|_| InvalidInput)?,
                ]);
                request.extend(self.0.host.as_bytes());
            }
        }
        request.extend(self.0.port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        if header[..3] != [5, 0, 0] {
            return Err(InvalidData.into());
        }
        let len = match header[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => return Err(InvalidData.into()),
        };
        let mut bound = [0; 257];
        stream.read_exact(&mut bound[..len + 2]).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dial_other_family_after_refusal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dial = Dial::new(
            "localhost",
            addr.port(),
            "tls",
            &Options::default(),
            Connections::default(),
        )
        .unwrap();
        let stream = dial
            .race_families(&["[::1]:0".parse().unwrap(), addr])
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
    }

    #[test]
    fn reject_unknown_options_at_both_levels() {
        for invalid in [
            r#"{"unexpected":1,"upstreams":[{"addr":"127.0.0.1"}]}"#,
            r#"{"upstreams":[{"addr":"127.0.0.1","unexpected":1}]}"#,
        ] {
            assert!(serde_json::from_str::<crate::forward::Options>(invalid).is_err());
        }
    }
}
