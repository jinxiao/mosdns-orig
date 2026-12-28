//! Remember the original query name for each address in an answer.
use crate::{
    records, sets,
    wire::{Query, push_literal},
};
use anyhow::{Result, ensure};
use axum::http::{StatusCode, Uri};
use lru::LruCache;
use serde::Deserialize;
use std::{
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv6Addr},
    num::NonZeroUsize,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    size: i64,
    handle_ptr: bool,
    ttl: i64,
}

struct Mapping {
    name: Arc<[u8]>,
    saved: Instant,
}

type Shard = RwLock<LruCache<IpAddr, Mapping>>;

pub struct Reverse {
    handle_ptr: bool,
    ttl_cap: u32,
    retention: Duration,
    hash: RandomState,
    shards: Vec<Shard>,
}

impl Reverse {
    pub fn new(opts: Options) -> Result<Self> {
        let size = if opts.size > 0 {
            usize::try_from(opts.size)?
        } else {
            65536
        };
        ensure!(size <= 10_000_000, "reverse lookup cache too large");
        let n = (size / 256).clamp(1, 32);
        let shards = (0..n)
            .map(|i| {
                let mut cache = LruCache::unbounded();
                cache.resize(NonZeroUsize::new(size / n + usize::from(i < size % n)).unwrap());
                RwLock::new(cache)
            })
            .collect();
        // Go caps the DNS field in seconds, then converts the independent
        // mapping lifetime to signed nanoseconds. Only the latter wraps.
        let seconds = if opts.ttl > 0 { opts.ttl } else { 7200 };
        Ok(Self {
            ttl_cap: u32::try_from(seconds).unwrap_or(u32::MAX),
            retention: Duration::from_nanos(crate::config::seconds_ns(seconds).max(0) as u64),
            handle_ptr: opts.handle_ptr,
            shards,
            hash: RandomState::new(),
        })
    }

    fn shard(&self, ip: IpAddr) -> &Shard {
        &self.shards[self.hash.hash_one(ip) as usize % self.shards.len()]
    }

    pub fn save(&self, q: &Query, wire: &mut [u8]) {
        if self.retention.is_zero() {
            return;
        }
        let mut name = None;
        records::visit_addresses(wire, |ip, ttl| {
            *ttl = (*ttl).min(self.ttl_cap);
            let name = name
                .get_or_insert_with(|| Arc::<[u8]>::from(q.name()))
                .clone();
            let ip = ip.to_canonical();
            let mut cache = self.shard(ip).write().unwrap();
            cache.put(
                ip,
                Mapping {
                    name,
                    saved: Instant::now(),
                },
            );
        });
    }

    fn lookup(&self, ip: IpAddr) -> Option<Arc<[u8]>> {
        let ip = ip.to_canonical();
        let cache = self.shard(ip).read().unwrap();
        let value = cache.peek(&ip)?;
        (value.saved.elapsed() < self.retention).then(|| value.name.clone())
    }

    // A fixed lifetime and write-only promotion put earliest expiry at the
    // back. Bound each critical section even after a long idle interval.
    fn prune(&self, now: Instant) {
        for shard in &self.shards {
            'batch: loop {
                let mut cache = shard.write().unwrap();
                for _ in 0..128 {
                    if cache.peek_lru().is_none_or(|(_, v)| {
                        now.saturating_duration_since(v.saved) < self.retention
                    }) {
                        break 'batch;
                    }
                    cache.pop_lru();
                }
            }
        }
    }

    pub async fn cleanup(self: Arc<Self>) -> std::io::Result<()> {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let cache = self.clone();
            tokio::task::spawn_blocking(move || cache.prune(Instant::now())).await?;
        }
    }

    pub fn ptr(&self, q: &Query) -> Option<Vec<u8>> {
        if !self.handle_ptr {
            return None;
        }
        let name = self.lookup(sets::ptr_addr(q)?)?;
        let mut rr = Vec::with_capacity(12 + name.len());
        rr.extend([192, 12, 0, 12]);
        rr.extend(q.qclass().to_be_bytes());
        rr.extend(5u32.to_be_bytes());
        rr.extend((name.len() as u16).to_be_bytes());
        rr.extend_from_slice(&name);
        Some(q.records(1, &rr))
    }

    pub fn http(&self, uri: &Uri) -> Result<String, StatusCode> {
        use percent_encoding::percent_decode_str;
        let ip = uri
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|arg| !arg.contains(';') && crate::http::valid_encoding(arg))
            .map(|arg| arg.split_once('=').unwrap_or((arg, "")))
            .find(|(k, _)| percent_decode_str(k).eq(b"ip".iter().copied()))
            .and_then(|(_, v)| {
                let value = percent_decode_str(v).decode_utf8().ok()?;
                if let Some((address, scope)) = value.split_once('%') {
                    if scope.is_empty() {
                        return None;
                    }
                    Some(IpAddr::V6(address.parse::<Ipv6Addr>().ok()?))
                } else {
                    value.parse().ok()
                }
            })
            .ok_or(StatusCode::BAD_REQUEST)?;
        let Some(wire) = self.lookup(ip) else {
            return Ok(String::new());
        };
        let mut result = String::new();
        let mut name = wire.as_ref();
        while name[0] != 0 {
            let n = usize::from(name[0]);
            push_literal(&mut result, &name[1..=n]);
            name = &name[n + 1..];
        }
        result.push('.');
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiration_and_replacement_follow_writes() {
        let table = Reverse::new(Options {
            size: 2,
            ttl: 30,
            handle_ptr: true,
        })
        .unwrap();
        let raw = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1];
        let q = Query::parse(&raw).unwrap();
        let ips: [IpAddr; 3] = [1, 2, 3].map(|i| IpAddr::from([192, 0, 2, i]));
        table.save(&q, &mut q.addresses(&ips[..2], 300).unwrap());
        assert!(table.lookup(ips[0]).is_some());
        table
            .shard(ips[0])
            .write()
            .unwrap()
            .peek_mut(&ips[0])
            .unwrap()
            .saved -= Duration::from_secs(31);
        assert!(table.lookup(ips[0]).is_none());
        table.save(&q, &mut q.addresses(&ips[2..], 300).unwrap());
        assert!(table.lookup(ips[1]).is_some());
        let mut other = raw;
        other[13] = b'y';
        let other = Query::parse(&other).unwrap();
        table.save(&other, &mut other.addresses(&ips[1..2], 300).unwrap());
        assert_eq!(table.lookup(ips[1]).unwrap().as_ref(), other.name());
        table.prune(Instant::now() + Duration::from_secs(31));
        assert!(table.shards[0].read().unwrap().is_empty());
    }
}
