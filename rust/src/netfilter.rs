//! Inline ipset and nftset actions. Only ANSWER addresses with a configured
//! destination can cause a kernel request. Configuration checks never open a
//! socket or access any host set.
use anyhow::{Result, bail, ensure};
use std::{net::IpAddr, sync::Arc};
#[cfg(target_os = "linux")]
mod linux;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RefreshPolicy {
    pub refresh: bool,
    pub timeout_secs: Option<u32>,
}

fn parse_policy(raw: &str) -> Result<RefreshPolicy> {
    if raw == "refresh" {
        return Ok(RefreshPolicy {
            refresh: true,
            timeout_secs: None,
        });
    }
    if raw == "no_refresh" {
        return Ok(RefreshPolicy {
            refresh: false,
            timeout_secs: None,
        });
    }
    let secs_str = raw
        .strip_prefix("timeout=")
        .or_else(|| raw.strip_prefix("refresh="))
        .unwrap_or(raw);
    ensure!(
        !secs_str.is_empty() && secs_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid netfilter refresh/timeout option: {raw}"
    );
    let secs: u32 = secs_str.parse()?;
    ensure!(secs > 0, "netfilter timeout must be positive");
    Ok(RefreshPolicy {
        refresh: true,
        timeout_secs: Some(secs),
    })
}

#[derive(Debug)]
struct Destination {
    family: u8,
    table: String,
    set: String,
    mask: u8,
    policy: RefreshPolicy,
}

pub struct Sets {
    v4: Option<Destination>,
    v6: Option<Destination>,
    #[cfg(target_os = "linux")]
    session: Arc<tokio::sync::Mutex<Option<linux::Session>>>,
}

impl Sets {
    pub fn parse(kind: &str, args: &[&str]) -> Result<Self> {
        Self::parse_for(kind, args, cfg!(target_os = "linux"))
    }

    fn parse_for(kind: &str, args: &[&str], linux_platform: bool) -> Result<Self> {
        ensure!(linux_platform, "netfilter actions require Linux");
        ensure!(
            args.len() <= 2 && (kind == "ipset" || !args.is_empty()),
            "invalid number of sets"
        );
        let mut result = Self {
            v4: None,
            v6: None,
            #[cfg(target_os = "linux")]
            session: Default::default(),
        };
        for arg in args {
            let fields: Vec<_> = arg.split(',').collect();
            let (family, table, set, v6, mask, policy) = match (kind, fields.as_slice()) {
                ("ipset", [name, family, mask]) => {
                    ensure!(
                        matches!(*family, "inet" | "inet6"),
                        "expected inet or inet6"
                    );
                    (
                        0,
                        "",
                        *name,
                        *family == "inet6",
                        *mask,
                        RefreshPolicy::default(),
                    )
                }
                ("ipset", [name, family, mask, option]) => {
                    ensure!(
                        matches!(*family, "inet" | "inet6"),
                        "expected inet or inet6"
                    );
                    (
                        0,
                        "",
                        *name,
                        *family == "inet6",
                        *mask,
                        parse_policy(option)?,
                    )
                }
                ("nftset", [family, table, set, ty, mask]) => {
                    let (family, v6) = parse_nft_head(family, table, ty)?;
                    (family, *table, *set, v6, *mask, RefreshPolicy::default())
                }
                ("nftset", [family, table, set, ty, mask, option]) => {
                    let (family, v6) = parse_nft_head(family, table, ty)?;
                    (family, *table, *set, v6, *mask, parse_policy(option)?)
                }
                _ => bail!("invalid {kind} arguments"),
            };
            ensure!(!set.contains('\0'), "invalid netfilter set name");
            let mask = mask.parse::<isize>()?;
            let dst = if v6 { &mut result.v6 } else { &mut result.v4 };
            if family == 0 && set.is_empty() {
                // Empty names disable the family, including a previous
                // declaration in the same ipset action.
                *dst = None;
                continue;
            }
            let bits = if v6 { 128 } else { 32 };
            if family != 0 {
                ensure!(
                    !set.is_empty() && set.len() < 256,
                    "invalid nftables set name"
                );
                ensure!((0..=bits).contains(&mask), "invalid mask");
            }
            let mask = if mask == 0 {
                match (v6, family) {
                    (false, _) => 24,
                    (true, 0) => 32,
                    _ => 48,
                }
            } else if (1..=bits).contains(&mask) {
                mask as u8
            } else {
                // Go passes a Prefix with the address but no valid length
                // to ipset. Zero here omits the attribute, never a /0.
                0
            };
            *dst = Some(Destination {
                family,
                table: table.into(),
                set: set.into(),
                mask,
                policy,
            });
        }
        Ok(result)
    }

    fn target(&self, ip: IpAddr) -> Option<&Destination> {
        if ip.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    pub fn prepare(self: &Arc<Self>, answer: &[u8]) -> Option<Update> {
        let mut ips = Vec::new();
        crate::records::any_ip(answer, |ip| {
            if self.target(ip).is_some() && !ips.contains(&ip) {
                ips.push(ip);
            }
            false
        });
        (!ips.is_empty()).then(|| Update {
            sets: self.clone(),
            ips,
        })
    }
}

fn parse_nft_head(family: &str, table: &str, ty: &str) -> Result<(u8, bool)> {
    ensure!(
        matches!(ty, "ipv4_addr" | "ipv6_addr"),
        "expected ipv4_addr or ipv6_addr"
    );
    let family = match family {
        "ip" => 2,
        "ip6" => 10,
        "inet" => 1,
        _ => bail!("unsupported nftables family"),
    };
    ensure!(
        !table.is_empty() && table.len() < 256 && !table.contains('\0'),
        "invalid nftables table name"
    );
    Ok((family, ty == "ipv6_addr"))
}

pub struct Update {
    sets: Arc<Sets>,
    ips: Vec<IpAddr>,
}
impl Update {
    #[cfg(target_os = "linux")]
    pub async fn apply(self, deadline: std::time::Instant) -> Result<()> {
        // nfnetlink can wait for kernel locks even on a non-blocking socket.
        // Keep work off the DNS workers and serialize each set across cancellations.
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
        let mut lock = self.sets.session.clone().lock_owned().await;
        let slot = SLOTS.acquire().await?;
        let (alive, guard) = tokio::sync::oneshot::channel::<()>();
        let result = tokio::task::spawn_blocking(move || -> Result<()> {
            let _slot = slot;
            let alive = linux::Gate {
                sender: alive,
                deadline,
            };
            alive.check()?;
            let mut session = match lock.take() {
                Some(s) => s,
                None => linux::Session::open()?,
            };
            session.update(&self.sets, &self.ips, &alive)?;
            *lock = Some(session);
            Ok(())
        })
        .await?;
        drop(guard);
        result
    }
    #[cfg(not(target_os = "linux"))]
    pub async fn apply(self, _deadline: std::time::Instant) -> Result<()> {
        bail!("netfilter requires Linux")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn families_masks_and_answers() {
        let set = Arc::new(Sets::parse("ipset", &["a,inet,0", "b,inet6,0"]).unwrap());
        assert_eq!(set.v4.as_ref().unwrap().mask, 24);
        assert_eq!(set.v6.as_ref().unwrap().mask, 32);
        let disabled = Sets::parse("ipset", &["a,inet,24", ",inet,-0"]).unwrap();
        assert!(disabled.v4.is_none());
        assert!(Sets::parse("ipset", &[",inet,invalid"]).is_err());
        assert!(Sets::parse("ipset", &["a\0b,inet,24"]).is_err());
        let nft = Arc::new(Sets::parse("nftset", &["inet,table,dns,ipv6_addr,0"]).unwrap());
        assert_eq!(nft.v6.as_ref().unwrap().mask, 48);
        let q = crate::wire::Query::parse(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1])
            .unwrap();
        let ip = "192.0.2.123".parse().unwrap();
        let answer = q.local(&[ip]).unwrap();
        assert_eq!(set.prepare(&answer).unwrap().ips, [ip]);
        assert!(nft.prepare(&answer).is_none());
        assert!(set.prepare(&q.error(3)).is_none());
        let mut additional = answer;
        additional[7] = 0;
        additional[11] = 1;
        assert!(set.prepare(&additional).is_none());
        for args in [
            "inet,,dns,ipv4_addr,1",
            "bad,x,dns,ipv4_addr,0",
            "ip6,x,dns,ipv6_addr,129",
            "ip,x,dns,ipv4_addr,-1",
        ] {
            assert!(Sets::parse("nftset", &[args]).is_err());
        }
    }

    #[test]
    fn refresh_timeout_options_dedup_dual_stack_and_unsupported_platform() {
        // Non-Linux platforms fail explicitly during configuration parsing.
        assert!(Sets::parse_for("ipset", &["a,inet,24"], false).is_err());
        assert!(Sets::parse_for("nftset", &["inet,t,s,ipv4_addr,24"], false).is_err());

        // Optional refresh and explicit timeout syntax for both ipset and nftset.
        let ips = Arc::new(
            Sets::parse("ipset", &["a,inet,24,refresh", "b,inet6,64,timeout=300"]).unwrap(),
        );
        assert_eq!(
            ips.v4.as_ref().unwrap().policy,
            RefreshPolicy {
                refresh: true,
                timeout_secs: None
            }
        );
        assert_eq!(
            ips.v6.as_ref().unwrap().policy,
            RefreshPolicy {
                refresh: true,
                timeout_secs: Some(300)
            }
        );

        let nft = Arc::new(
            Sets::parse(
                "nftset",
                &[
                    "inet,t,s4,ipv4_addr,24,600",
                    "inet,t,s6,ipv6_addr,64,no_refresh",
                ],
            )
            .unwrap(),
        );
        assert_eq!(
            nft.v4.as_ref().unwrap().policy,
            RefreshPolicy {
                refresh: true,
                timeout_secs: Some(600)
            }
        );
        assert_eq!(
            nft.v6.as_ref().unwrap().policy,
            RefreshPolicy {
                refresh: false,
                timeout_secs: None
            }
        );

        for bad in [
            "a,inet,24,0",
            "a,inet,24,-10",
            "a,inet,24,+10",
            "a,inet,24,bogus",
            "a,inet,24,timeout=0",
            "a,inet,24,refresh,extra",
        ] {
            assert!(Sets::parse("ipset", &[bad]).is_err(), "{bad}");
        }
        for bad in [
            "inet,t,s,ipv4_addr,24,0",
            "inet,t,s,ipv4_addr,24,bad",
            "inet,t,s,ipv4_addr,24,refresh,extra",
        ] {
            assert!(Sets::parse("nftset", &[bad]).is_err(), "{bad}");
        }

        // Duplicate IPs in one DNS answer are deduplicated before kernel submission,
        // and dual-stack answers are split cleanly across v4/v6 destinations.
        let q4 = crate::wire::Query::parse(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1])
            .unwrap();
        let ip4a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip4b: IpAddr = "192.0.2.11".parse().unwrap();
        let ans4 = q4.local(&[ip4a, ip4a, ip4b]).unwrap();
        assert_eq!(ips.prepare(&ans4).unwrap().ips, [ip4a, ip4b]);

        let q6 = crate::wire::Query::parse(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 28, 0, 1])
            .unwrap();
        let ip6: IpAddr = "2001:db8::42".parse().unwrap();
        let ans6 = q6.local(&[ip6, ip6]).unwrap();
        assert_eq!(ips.prepare(&ans6).unwrap().ips, [ip6]);
    }
}
