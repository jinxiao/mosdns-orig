//! Keep configuration checks offline. Resolve host and service names just
//! once at startup, before creating any SO_REUSEPORT worker groups.
use anyhow::{Context, Result, ensure};
use std::{
    fmt,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
};

#[derive(Clone, Hash, PartialEq, Eq)]
pub enum Address {
    Inet { host: String, port: String },
    Abstract(String),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inet { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Self::Inet { host, port } => write!(f, "{host}:{port}"),
            Self::Abstract(name) => write!(f, "@{name}"),
        }
    }
}

impl Address {
    pub fn parse(raw: &str, tcp: bool) -> Result<Self> {
        if let Some(name) = raw.strip_prefix('@') {
            ensure!(
                tcp && cfg!(target_os = "linux"),
                "abstract sockets require a Linux TCP or HTTP listener"
            );
            ensure!(name.len() <= 107, "invalid abstract socket name");
            return Ok(Self::Abstract(name.to_owned()));
        }
        let (host, port) = raw.rsplit_once(':').context("missing listener port")?;
        let bracketed = host.starts_with('[') && host.ends_with(']');
        let host = if bracketed {
            &host[1..host.len() - 1]
        } else {
            host
        };
        let host = if bracketed && host.contains(':') {
            let (ip, scope) = host
                .split_once('%')
                .map_or((host, None), |(ip, scope)| (ip, Some(scope)));
            let ip = ip
                .parse::<std::net::Ipv6Addr>()
                .context("invalid IPv6 listener address")?;
            if let Some(zone) = scope {
                ensure!(
                    !zone.is_empty()
                        && !zone.contains(['[', ']', '\0'])
                        && ip.to_ipv4_mapped().is_none(),
                    "invalid IPv6 listener zone"
                );
                format!("{ip}%{zone}")
            } else {
                IpAddr::V6(ip).to_canonical().to_string()
            }
        } else {
            ensure!(
                host.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
                "invalid listener host"
            );
            if host.is_empty() {
                "0.0.0.0".to_owned()
            } else {
                host.to_ascii_lowercase()
            }
        };
        let port = if port.is_empty() {
            "0".to_owned()
        } else if port
            .strip_prefix('+')
            .unwrap_or(port)
            .bytes()
            .all(|c| c.is_ascii_digit())
        {
            port.parse::<u16>()
                .context("invalid listener port")?
                .to_string()
        } else {
            ensure!(
                port.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
                "invalid service name"
            );
            port.to_ascii_lowercase()
        };
        Ok(Self::Inet { host, port })
    }

    pub fn ephemeral(&self) -> bool {
        matches!(self,Self::Inet{port,..} if port=="0")
    }

    pub fn resolve(&self, tcp: bool) -> Result<Option<SocketAddr>> {
        let Self::Inet { host, port } = self else {
            return Ok(None);
        };
        let port = match port.parse::<u16>() {
            Ok(n) => n,
            Err(_) => service_port(port, tcp)?,
        };
        let addr = if host.contains('%') {
            crate::dial::NumericAddress::parse(host, port)?.address()?
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            (host.as_str(), port)
                .to_socket_addrs()?
                .min_by_key(|a| a.is_ipv6())
                .context("no address for listener host")?
        };
        // Go's wildcard IPv4 listener also accepts IPv6 if mapped
        // sockets are available. Test capability only at startup.
        let addr = if addr.is_ipv4() && addr.ip().is_unspecified() && dual_stack(tcp) {
            SocketAddr::new(IpAddr::from([0; 16]), port)
        } else if let IpAddr::V6(ip) = addr.ip()
            && let Some(v4) = ip.to_ipv4_mapped()
        {
            SocketAddr::new(v4.into(), port)
        } else {
            addr
        };
        Ok(Some(addr))
    }
}

fn dual_stack(tcp: bool) -> bool {
    use socket2::{Domain, Socket, Type};
    let kind = if tcp { Type::STREAM } else { Type::DGRAM };
    Socket::new(Domain::IPV6, kind, None)
        .and_then(|socket| {
            socket.set_only_v6(false)?;
            let probe = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
            socket.bind(&SocketAddr::new(probe.into(), 0).into())
        })
        .is_ok()
}

fn service_port(name: &str, tcp: bool) -> Result<u16> {
    let protocol = if tcp { "tcp" } else { "udp" };
    if let Ok(data) = std::fs::read_to_string("/etc/services") {
        for line in data.lines() {
            let mut fields = line.split('#').next().unwrap().split_ascii_whitespace();
            let (Some(primary), Some(pair)) = (fields.next(), fields.next()) else {
                continue;
            };
            if let Some((number, kind)) = pair.split_once('/')
                && kind == protocol
                && (name == primary || fields.any(|alias| alias == name))
                && let Ok(n) = number.parse()
                && n != 0
            {
                return Ok(n);
            }
        }
    }
    match (name, protocol) {
        ("domain", _) => Ok(53),
        ("ftp", "tcp") => Ok(21),
        ("ftps", "tcp") => Ok(990),
        ("gopher", "tcp") => Ok(70),
        ("imap2", "tcp") => Ok(143),
        ("imap3", "tcp") => Ok(220),
        ("imaps", "tcp") => Ok(993),
        ("pop3", "tcp") => Ok(110),
        ("pop3s", "tcp") => Ok(995),
        ("smtp", "tcp") => Ok(25),
        ("submissions", "tcp") => Ok(465),
        ("ssh", "tcp") => Ok(22),
        ("telnet", "tcp") => Ok(23),
        ("http", "tcp") => Ok(80),
        ("https", "tcp") => Ok(443),
        _ => anyhow::bail!("unknown {protocol} service"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_listener_addresses() {
        let addr = |s| Address::parse(s, true).unwrap();
        assert!(addr("[::ffff:127.0.0.1]:53") == addr("127.0.0.1:+53"));
        assert!(addr("[0:0:0:0:0:0:0:1]:0053") == addr("[::1]:53"));
        assert!(addr("[localhost]:0") == addr("LOCALHOST:0"));
        assert!(
            addr("[127.0.0.1]:domain").resolve(true).unwrap()
                == Some("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(service_port("imap3", true).unwrap(), 220);
        assert!(!addr("no-network.invalid:9999").ephemeral());
    }
}
