use crate::{
    records::{offsets, ttl},
    wire::word,
};
use anyhow::{Result, ensure};
use lru::LruCache;
use serde::Deserialize;
use std::{
    hash::{BuildHasher, RandomState},
    num::NonZeroUsize,
    sync::Mutex,
    time::Instant,
};

pub const MAX_WIRE: usize = 16384;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Options {
    pub size: usize,
    nxdomain_ttl: Option<u32>,
    servfail_ttl: Option<u32>,
}

struct Entry {
    saved: Instant,
    lifetime: u32,
    wire: Vec<u8>,
    ttls: Vec<usize>,
}

type Shard = Mutex<LruCache<Vec<u8>, Entry>>;

pub struct Cache {
    shards: Vec<Shard>,
    hash: RandomState,
    nx: u32,
    fail: u32,
}

impl Cache {
    pub fn new(o: Options) -> Result<Self> {
        let size = if o.size == 0 { 1024 } else { o.size };
        let nx = o.nxdomain_ttl.unwrap_or(30);
        let fail = o.servfail_ttl.unwrap_or(5);
        ensure!(
            nx <= i32::MAX as u32 && fail <= 300,
            "invalid negative cache TTL"
        );
        ensure!(size <= 10_000_000, "cache too large");
        let count = (size / 256).clamp(1, 32);
        let shards = (0..count)
            .map(|i| {
                let cap = size / count + usize::from(i < size % count);
                Mutex::new(LruCache::new(NonZeroUsize::new(cap).unwrap()))
            })
            .collect();
        Ok(Self {
            shards,
            hash: RandomState::new(),
            nx,
            fail,
        })
    }
    fn shard(&self, key: &[u8]) -> &Shard {
        &self.shards[self.hash.hash_one(key) as usize % self.shards.len()]
    }
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut shard = self.shard(key).lock().unwrap();
        let entry = shard.get(key)?;
        let age = entry.saved.elapsed().as_secs();
        if age >= u64::from(entry.lifetime) {
            shard.pop(key);
            return None;
        }
        let mut out = entry.wire.clone();
        for &pos in &entry.ttls {
            let v = ttl(&out, pos).saturating_sub(age as u32);
            out[pos..pos + 4].copy_from_slice(&v.to_be_bytes());
        }
        Some(out)
    }
    pub fn put(&self, key: &[u8], wire: &[u8]) {
        if wire[2] & 2 != 0 || key.len() > 4096 || wire.len() > MAX_WIRE {
            return;
        }
        let Some(ttls) = offsets(wire) else { return };
        let lifetime = match wire[3] & 15 {
            2 => self.fail,
            3 => self.nx,
            0 => {
                let min = ttls.iter().map(|&p| ttl(wire, p)).min().unwrap_or(0);
                if word(wire, 6) == 0 {
                    min.min(300)
                } else {
                    min
                }
            }
            _ => return,
        };
        if lifetime == 0 {
            return;
        }
        let entry = Entry {
            wire: wire.to_vec(),
            ttls,
            lifetime,
            saved: Instant::now(),
        };
        self.shard(key).lock().unwrap().put(key.to_vec(), entry);
    }
}
impl Options {
    pub fn with_size(size: usize) -> Self {
        Self {
            size,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Query;
    use std::time::Duration;

    #[test]
    fn decrement_real_records_preserve_do_and_expire() {
        let mut wire = vec![
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0,
        ];
        let q = Query::parse(&wire).unwrap().into_owned();
        let cache = Cache::new(Options::default()).unwrap();
        let reply = q.local(&["192.0.2.1".parse().unwrap()]).unwrap();
        cache.put(q.key(), &reply);
        let age = |seconds| {
            cache
                .shard(q.key())
                .lock()
                .unwrap()
                .get_mut(q.key())
                .unwrap()
                .saved = Instant::now() - Duration::from_secs(seconds)
        };
        age(5);
        let hit = cache.get(q.key()).unwrap();
        assert_eq!(ttl(&hit, 23), 295);
        assert_eq!(&hit[hit.len() - 11..], &reply[reply.len() - 11..]);
        for at in [2, 3, 14, 16, 24] {
            wire[at] ^= 1;
            assert!(cache.get(&wire[2..]).is_none());
            wire[at] ^= 1;
        }
        age(300);
        assert!(cache.get(q.key()).is_none());
        cache.put(q.key(), &q.error(3));
        assert!(cache.get(q.key()).is_some());
        age(30);
        assert!(cache.get(q.key()).is_none());
    }
}
