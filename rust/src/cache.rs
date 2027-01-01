pub mod api;
mod dump;
use crate::contention::Mutex;
use crate::{
    edns::Partition,
    records::{offsets, ttl},
    wire::{Query, word},
};
use anyhow::{Result, ensure};
use lru::LruCache;
use serde::Deserialize;
use std::{
    collections::HashSet,
    hash::{BuildHasher, RandomState},
    num::NonZeroUsize,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const MAX_WIRE: usize = 16384;

// The in-memory wire omits OPT. Its serialized v3 representation must
// still fit when the cache partition's ECS scope is appended.
fn wire_budget(scope: Option<&[u8]>) -> usize {
    MAX_WIRE.saturating_sub(scope.map_or(0, |raw| 11 + raw.len()))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Options {
    pub size: i64,
    nxdomain_ttl: Option<u32>,
    servfail_ttl: Option<u32>,
    lazy_cache_ttl: i64,
    prefetch_threshold: u32,
    prefetch_window: u32,
    prefetch_ratio: f64,
    dump_file: String,
    dump_interval: i64,
}

#[derive(Clone, Copy)]
struct PrefetchConfig {
    threshold: u32,
    window_secs: u32,
    ratio: f64,
}

impl PrefetchConfig {
    fn in_window(self, age: Duration, lifetime: u32) -> bool {
        if lifetime == 0 {
            return false;
        }
        let life = Duration::from_secs(u64::from(lifetime));
        let remaining = life.saturating_sub(age);
        let ratio_window =
            Duration::from_secs_f64((f64::from(lifetime) * self.ratio).min(f64::from(lifetime)));
        let fixed_window = Duration::from_secs(u64::from(self.window_secs));
        let window = ratio_window.max(fixed_window);
        !window.is_zero() && remaining <= window
    }
}

type RefreshKeys = Arc<Mutex<HashSet<Arc<[u8]>>>>;

pub struct Ticket {
    key: Arc<[u8]>,
    updating: RefreshKeys,
    prefetch: Option<crate::metrics::PrefetchStats>,
    stored: AtomicBool,
}

impl Ticket {
    fn mark_stored(&self) {
        if !self.stored.swap(true, Ordering::Relaxed)
            && let Some(stats) = &self.prefetch
        {
            stats.record_result(true);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.updating.lock().unwrap().remove(&self.key);
        if !self.stored.load(Ordering::Relaxed)
            && let Some(stats) = &self.prefetch
        {
            stats.record_result(false);
        }
    }
}

pub struct Hit {
    pub stale: bool,
    pub prefetch: bool,
    pub scope: Option<Arc<[u8]>>,
    pub data: Vec<u8>,
    pub spellings: Option<Arc<crate::zone::Spellings>>,
    pub refresh: Option<Arc<Ticket>>,
}

// One allocation holds the serialized reply followed by compact TTL
// positions. Only message() is exported to clients and cache dumps.
#[derive(Clone)]
struct CachedWire {
    bytes: Arc<[u8]>,
    len: u16,
    lifetime: u32,
}

impl CachedWire {
    fn new(packet: &[u8], positions: &[u16], lifetime: u32, removed_opt: bool) -> Self {
        let len = u16::try_from(packet.len()).expect("validated DNS message length");
        // Allocate the shared slice directly, then use bulk copies even
        // when the reply contains many records. No intermediate Vec or
        // separately allocated Arc wrapper is needed for a stored reply.
        let size = packet.len() + std::mem::size_of_val(positions);
        let mut bytes: Arc<[u8]> = std::iter::repeat_n(0, size).collect();
        let (message, tail) = Arc::get_mut(&mut bytes).unwrap().split_at_mut(packet.len());
        message.copy_from_slice(packet);
        if removed_opt {
            message[10..12].copy_from_slice(&(word(packet, 10) - 1).to_be_bytes());
        }
        for (dest, pos) in tail.as_chunks_mut::<2>().0.iter_mut().zip(positions) {
            *dest = pos.to_ne_bytes();
        }
        Self {
            bytes,
            len,
            lifetime,
        }
    }

    fn message(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn is_positive_answer(&self) -> bool {
        let msg = self.message();
        msg[3] & 15 == 0 && word(msg, 6) != 0
    }

    fn positions(&self) -> impl Iterator<Item = usize> + '_ {
        self.bytes[usize::from(self.len)..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| usize::from(u16::from_ne_bytes(p)))
    }
}

struct Entry {
    scope: Option<Arc<[u8]>>,
    saved: Instant,
    retain_ns: u64,
    hits: u32,
    refresh: Weak<Ticket>,
    wire: CachedWire,
    spellings: Option<Arc<crate::zone::Spellings>>,
}

pub async fn cleanup(mut caches: Vec<Arc<Cache>>) -> std::io::Result<()> {
    let period = std::time::Duration::from_secs(10);
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        caches = tokio::task::spawn_blocking(move || {
            let now = Instant::now();
            for cache in &caches {
                cache.expire(now);
            }
            caches
        })
        .await?;
    }
}

type Shard = Mutex<LruCache<Box<[u8]>, Entry>>;

pub struct Cache {
    pub stats: Option<crate::metrics::CacheStats>,
    shards: Vec<Shard>,
    hash: RandomState,
    nx: u32,
    fail: u32,
    lazy_ns: Option<u64>,
    prefetch: Option<PrefetchConfig>,
    explicit_nx: bool,
    explicit_fail: bool,
    file: Option<dump::FileOptions>,
    updating: RefreshKeys,
}

impl Cache {
    pub fn new(o: Options) -> Result<Self> {
        let size = if o.size <= 0 {
            1024
        } else {
            usize::try_from(o.size)?
        };
        let nx = o.nxdomain_ttl.unwrap_or(30);
        let fail = o.servfail_ttl.unwrap_or(5);
        ensure!(
            nx <= i32::MAX as u32 && fail <= 300,
            "invalid negative cache TTL"
        );
        ensure!(size <= 10_000_000, "cache too large");
        ensure!(
            o.prefetch_ratio.is_finite() && (0.0..1.0).contains(&o.prefetch_ratio),
            "invalid prefetch_ratio"
        );
        ensure!(
            o.prefetch_window <= i32::MAX as u32,
            "invalid prefetch_window"
        );
        let prefetch = (o.prefetch_threshold > 0).then_some(PrefetchConfig {
            threshold: o.prefetch_threshold,
            window_secs: o.prefetch_window,
            ratio: if o.prefetch_window == 0 && o.prefetch_ratio == 0.0 {
                0.1
            } else {
                o.prefetch_ratio
            },
        });
        // Bound a maintenance pass under any individual shard lock.
        let count = (size / 256).clamp(1, 32).max(size.div_ceil(4096));
        let shards = (0..count)
            .map(|i| {
                let cap = size / count + usize::from(i < size % count);
                Mutex::new(LruCache::new(NonZeroUsize::new(cap).unwrap()))
            })
            .collect();
        Ok(Self {
            shards,
            stats: None,
            hash: RandomState::new(),
            nx,
            fail,
            lazy_ns: (o.lazy_cache_ttl > 0)
                .then(|| crate::config::seconds_ns(o.lazy_cache_ttl).max(0) as u64),
            prefetch,
            explicit_nx: o.nxdomain_ttl.is_some(),
            explicit_fail: o.servfail_ttl.is_some(),
            file: dump::FileOptions::new(o.dump_file, o.dump_interval)?,
            updating: RefreshKeys::default(),
        })
    }
    pub fn prefetch_enabled(&self) -> bool {
        self.prefetch.is_some()
    }
    fn expire(&self, now: Instant) {
        for shard in &self.shards {
            let mut guard = shard.lock().unwrap();
            let expired: Vec<_> = guard
                .iter()
                .filter(|(_, entry)| {
                    now.saturating_duration_since(entry.saved)
                        >= Duration::from_nanos(entry.retain_ns)
                })
                .map(|(key, _)| key.clone())
                .collect();
            drop(guard);
            for chunk in expired.chunks(128) {
                let mut removed = Vec::with_capacity(chunk.len());
                guard = shard.lock().unwrap();
                for key in chunk {
                    if guard.peek(key).is_some_and(|entry| {
                        now.saturating_duration_since(entry.saved)
                            >= Duration::from_nanos(entry.retain_ns)
                    }) {
                        removed.push(guard.pop_entry(key));
                    }
                }
                drop(guard);
                drop(removed);
            }
        }
    }
    pub fn sample_size(&self) {
        if let Some(stats) = &self.stats {
            stats.size.set(
                self.shards
                    .iter()
                    .map(|shard| shard.lock().unwrap().len() as i64)
                    .sum(),
            );
        }
    }
    fn index(&self, key: &[u8]) -> usize {
        let count = self.shards.len();
        if count == 1 {
            return 0;
        }
        let hash = self.hash.hash_one(key) as usize;
        if count.is_power_of_two() {
            hash & (count - 1)
        } else {
            hash % count
        }
    }
    fn shard(&self, key: &[u8]) -> &Shard {
        &self.shards[self.index(key)]
    }
    #[cfg(test)]
    pub fn get(&self, q: &Query) -> Option<Hit> {
        self.lookup(q, Partition::default())
    }
    pub fn lookup(&self, q: &Query, partition: Partition) -> Option<Hit> {
        let mut buf = [0; 278];
        let key = q.cache_key(&mut buf, partition)?;
        let (wire, age, stale, prefetch, refresh, scope, spellings) = {
            let mut shard = self.shard(key).lock().unwrap();
            let entry = shard.get_mut(key)?;
            let elapsed = entry.saved.elapsed();
            if elapsed >= Duration::from_nanos(entry.retain_ns) {
                shard.pop(key);
                return None;
            }
            let age = elapsed.as_secs();
            let stale = age >= u64::from(entry.wire.lifetime);
            if !stale {
                entry.hits = entry.hits.saturating_add(1);
            }
            let want_prefetch = !stale
                && self.prefetch.is_some_and(|cfg| {
                    entry.hits >= cfg.threshold
                        && entry.wire.is_positive_answer()
                        && cfg.in_window(elapsed, entry.wire.lifetime)
                });
            // Only the first stale or prefetch-eligible reader claims a refresh.
            // Dropping the ticket (including on failure or cancellation) allows another attempt.
            let refresh = if (stale || want_prefetch) && entry.refresh.strong_count() == 0 {
                let mut keys = self.updating.lock().unwrap();
                if keys.contains(key) {
                    None
                } else {
                    let key: Arc<[u8]> = key.into();
                    keys.insert(key.clone());
                    let ticket = Arc::new(Ticket {
                        key,
                        updating: self.updating.clone(),
                        prefetch: want_prefetch
                            .then(|| {
                                self.stats
                                    .as_ref()
                                    .and_then(crate::metrics::CacheStats::prefetch)
                            })
                            .flatten(),
                        stored: AtomicBool::new(false),
                    });
                    entry.refresh = Arc::downgrade(&ticket);
                    Some(ticket)
                }
            } else {
                None
            };
            let prefetch = want_prefetch && refresh.is_some();
            (
                entry.wire.clone(),
                age,
                stale,
                prefetch,
                refresh,
                entry.scope.clone(),
                entry.spellings.clone(),
            )
        };
        let message = wire.message();
        let mut out = Vec::with_capacity(message.len() + 11);
        out.extend_from_slice(message);
        q.cache_opt(&mut out);
        // No record has aged in the first second. Lazy entries still
        // require their synthetic TTL even if loaded already expired.
        if age != 0 || stale {
            for pos in wire.positions() {
                let v = if stale {
                    5
                } else {
                    ttl(&out, pos).saturating_sub(age as u32)
                };
                out[pos..pos + 4].copy_from_slice(&v.to_be_bytes());
            }
        }
        Some(Hit {
            stale,
            prefetch,
            data: out,
            refresh,
            scope,
            spellings,
        })
    }
    #[cfg(test)]
    pub fn put(&self, q: &Query, wire: &[u8], ticket: Option<&Arc<Ticket>>) {
        self.store(q, wire, ticket, Partition::default(), &[], None);
    }
    pub fn store(
        &self,
        q: &Query,
        wire: &[u8],
        ticket: Option<&Arc<Ticket>>,
        partition: Partition,
        upstream: &[u8],
        spellings: Option<&Arc<crate::zone::Spellings>>,
    ) {
        let mut buf = [0; 278];
        let Some(key) = q.cache_key(&mut buf, partition) else {
            return;
        };
        if wire[2] & 2 != 0 || wire.len() > MAX_WIRE || !q.matches_question(wire) {
            return;
        }
        let Some((ttls, opt)) = offsets(wire) else {
            return;
        };
        let lifetime = match wire[3] & 15 {
            2 => self.fail,
            3 => self.nx,
            0 => {
                let min = ttls
                    .iter()
                    .map(|&p| ttl(wire, usize::from(p)))
                    .min()
                    .unwrap_or(0);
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
        let retain_ns = match self.lazy_ns {
            Some(ns) if wire[3] & 15 == 0 && word(wire, 6) != 0 => ns,
            _ => u64::from(lifetime) * 1_000_000_000,
        };
        if retain_ns == 0 {
            return;
        }
        let len = wire.len() - if opt { 11 } else { 0 };
        let Some(scope) = partition.scope(upstream) else {
            return;
        };
        if len > wire_budget(scope.as_deref()) {
            return;
        }
        let entry = Entry {
            scope,
            retain_ns,
            hits: 0,
            refresh: Weak::new(),
            wire: CachedWire::new(&wire[..len], &ttls, lifetime, opt),
            spellings: spellings.cloned(),
            saved: Instant::now(),
        };
        let mut shard = self.shard(key).lock().unwrap();
        if let Some(ticket) = ticket {
            if !shard
                .peek(key)
                .is_some_and(|old| old.refresh.ptr_eq(&Arc::downgrade(ticket)))
            {
                // An eviction or a foreground update won the race.
                return;
            }
            ticket.mark_stored();
        }
        shard.put(key.into(), entry);
        if let Some(file) = &self.file {
            file.changed();
        }
    }

    // Remove entries matching `domain` (by queried QNAME, case-insensitive).
    // When `subdomains` is false, only the exact QNAME is removed; when true,
    // `domain` and all `*.domain` labels are removed without touching sibling
    // names sharing a string suffix (e.g. `notexample.com`).
    pub fn purge(&self, domain: &str, subdomains: bool, qtype: Option<u16>) -> Result<usize> {
        let trimmed = domain.trim();
        ensure!(!trimmed.is_empty(), "empty domain");
        let fqdn = if trimmed.ends_with('.') {
            trimmed.to_owned()
        } else {
            format!("{trimmed}.")
        };
        let target = domain::base::Name::<Vec<u8>>::from_chars(fqdn.chars())
            .map_err(|_| anyhow::anyhow!("invalid domain name"))?
            .into_octets();
        let mut removed_total = 0usize;
        for shard in &self.shards {
            let mut guard = shard.lock().unwrap();
            let victims: Vec<_> = guard
                .iter()
                .filter(|(key, _)| key_matches_domain(key, &target, subdomains, qtype))
                .map(|(key, _)| key.clone())
                .collect();
            drop(guard);
            for chunk in victims.chunks(128) {
                let mut dropped = Vec::with_capacity(chunk.len());
                guard = shard.lock().unwrap();
                for key in chunk {
                    if let Some(entry) = guard.pop_entry(key) {
                        dropped.push(entry);
                        removed_total += 1;
                    }
                }
                drop(guard);
                drop(dropped);
            }
        }
        if removed_total > 0
            && let Some(file) = &self.file
        {
            file.changed();
        }
        Ok(removed_total)
    }
}

fn key_matches_domain(key: &[u8], target: &[u8], subdomains: bool, qtype: Option<u16>) -> bool {
    if key.len() < 6 {
        return false;
    }
    if qtype.is_some_and(|want| word(key, 1) != want) {
        return false;
    }
    let Some(partition) = Partition::from_key(key) else {
        return false;
    };
    let start = 5 + partition.bytes().len();
    let Some(mut cur) = key.get(start..) else {
        return false;
    };
    if !subdomains {
        return cur.eq_ignore_ascii_case(target);
    }
    while cur.len() >= target.len() {
        if cur.len() == target.len() && cur.eq_ignore_ascii_case(target) {
            return true;
        }
        let len = usize::from(cur[0]);
        if len == 0 || 1 + len > cur.len() {
            break;
        }
        cur = &cur[1 + len..];
    }
    false
}
impl Options {
    pub fn with_size(size: i64) -> Self {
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

    #[test]
    fn repeated_hits_still_evict_the_least_recent_key() {
        let cache = Cache::new(Options::with_size(2)).unwrap();
        let query = |label| {
            let mut packet = *b"\0*\x01\0\0\x01\0\0\0\0\0\0\x01a\0\0\x01\0\x01";
            packet[13] = label;
            Query::parse(&packet).unwrap().into_owned()
        };
        let [a, b, c] = b"abc".map(query);
        let reply = |q: &Query| q.local(&["192.0.2.1".parse().unwrap()]).unwrap();
        let check = |q: &Query| {
            let data = cache.get(q).unwrap().data;
            assert!(q.matches_question(&data));
            assert!(data.ends_with(&[192, 0, 2, 1]));
        };
        cache.put(&a, &reply(&a), None);
        cache.put(&b, &reply(&b), None);
        for _ in 0..3 {
            check(&a);
            assert!(cache.get(&c).is_none());
        }
        cache.put(&c, &reply(&c), None);
        assert!(cache.get(&b).is_none());
        check(&c);
        check(&a);
    }

    #[test]
    fn shard_mapping_matches_remainder() {
        for (size, count) in [(256, 1), (768, 3), (1024, 4), (16384, 32)] {
            let cache = Cache::new(Options::with_size(size)).unwrap();
            assert_eq!(cache.shards.len(), count);
            for len in 1..=278 {
                let key = &([len as u8; 278])[..len];
                assert_eq!(cache.index(key), cache.hash.hash_one(key) as usize % count);
            }
        }
    }

    #[test]
    #[ignore = "cache lookup benchmark"]
    fn bench_lookup_distribution() {
        use std::hint::black_box;
        let queries: Vec<_> = (0..16384u32)
            .map(|i| {
                let mut packet = *b"\0*\x01\0\0\x01\0\0\0\0\0\0\x04name\x04test\0\0\x01\0\x01";
                packet[13..17].copy_from_slice(&i.to_be_bytes());
                Query::parse(&packet).unwrap().into_owned()
            })
            .collect();
        for size in [256, 768, 1024, 16384] {
            let cache = Cache::new(Options::with_size(size)).unwrap();
            let resident = if size == 16384 { 8192 } else { 128 };
            for q in &queries[..resident] {
                cache.put(q, &q.local(&["192.0.2.1".parse().unwrap()]).unwrap(), None);
            }
            // Keep every hit on the aged TTL path, even in the warmup round.
            let saved = Instant::now() - Duration::from_secs(2);
            for shard in &cache.shards {
                for (_, entry) in shard.lock().unwrap().iter_mut() {
                    entry.saved = saved;
                }
            }
            let n = if cfg!(debug_assertions) { 8192 } else { 262144 };
            for round in 0..6 {
                for (name, start, mask) in [
                    ("hot", 0, 0),
                    ("resident", 0, resident - 1),
                    ("miss", 8192, 8191),
                ] {
                    let begin = Instant::now();
                    let mut hits = 0;
                    for i in 0..n {
                        let q = &queries[start + (i & mask)];
                        hits += usize::from(black_box(cache.get(black_box(q))).is_some());
                    }
                    let elapsed = begin.elapsed().as_nanos() as f64 / n as f64;
                    assert_eq!(hits, if start == 0 { n } else { 0 });
                    if round != 0 {
                        println!("capacity={size} round={round} lookup={name} ns={elapsed:.2}");
                    }
                }
            }
        }
    }

    #[test]
    fn packed_ttl_positions_stay_out_of_responses() {
        let raw =
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01x\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\0\0\0\0";
        let q = Query::parse(raw).unwrap();
        let mut scratch = [0; 278];
        let key = q.cache_key(&mut scratch, Partition::default()).unwrap();
        let rr = [192, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1];
        let cache = Cache::new(Options::default()).unwrap();
        for count in [1, 8, 9, 1022] {
            let mut reply = q.records(count, &rr.repeat(count.into()));
            let (positions, opt) = offsets(&reply).unwrap();
            assert!(opt);
            assert_eq!(positions.spilled(), count > 8);
            cache.put(&q, &reply, None);
            assert_eq!(cache.get(&q).unwrap().data, reply);
            {
                let mut shard = cache.shard(key).lock().unwrap();
                let entry = shard.get_mut(key).unwrap();
                let packed = &entry.wire;
                let snapshot = packed.clone();
                assert!(Arc::ptr_eq(&snapshot.bytes, &packed.bytes));
                // The cached packet has an odd byte length. Its OPT is
                // restored only after copying, before the TTL rewrite.
                assert_eq!(packed.message().len(), reply.len() - 11);
                assert_eq!(
                    packed.bytes.len(),
                    usize::from(packed.len) + 2 * usize::from(count)
                );
                assert!(
                    packed
                        .positions()
                        .eq((0..usize::from(count)).map(|i| 25 + 16 * i))
                );
                entry.saved = Instant::now() - Duration::from_secs(5);
            }
            for pos in (0..usize::from(count)).map(|i| 25 + 16 * i) {
                reply[pos..pos + 4].copy_from_slice(&295u32.to_be_bytes());
            }
            assert_eq!(cache.get(&q).unwrap().data, reply);
        }
        let old = cache.get(&q).unwrap().data;
        let large = q.records(1023, &rr.repeat(1023));
        assert!(large.len() > MAX_WIRE);
        cache.put(&q, &large, None);
        assert_eq!(cache.get(&q).unwrap().data, old);
    }

    #[test]
    fn decrement_real_records_preserve_do_and_expire() {
        let mut wire = vec![
            0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0,
        ];
        let q = Query::parse(&wire).unwrap().into_owned();
        let mut scratch = [0; 278];
        let key = q.cache_key(&mut scratch, Partition::default()).unwrap();
        let cache = Cache::new(Options::default()).unwrap();
        let reply = q.local(&["192.0.2.1".parse().unwrap()]).unwrap();
        cache.put(&q, &reply, None);
        assert_eq!(cache.get(&q).unwrap().data, reply);
        let age = |seconds| {
            cache.shard(key).lock().unwrap().get_mut(key).unwrap().saved =
                Instant::now() - Duration::from_secs(seconds)
        };
        age(5);
        let hit = cache.get(&q).unwrap().data;
        assert_eq!(ttl(&hit, 23), 295);
        assert_eq!(&hit[hit.len() - 11..], &reply[reply.len() - 11..]);
        for at in [2, 13, 16, 18] {
            wire[at] ^= 1;
            if let Some(other) = Query::parse(&wire) {
                assert!(cache.get(&other).is_none());
            }
            wire[at] ^= 1;
        }
        age(300);
        assert!(cache.get(&q).is_none());
        cache.put(&q, &q.error(3), None);
        assert!(cache.get(&q).is_some());
        age(30);
        assert!(cache.get(&q).is_none());
    }

    #[test]
    fn lazy_entries_have_independent_retention_and_refresh_ownership() {
        let packet = [0, 42, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let q = Query::parse(&packet).unwrap();
        let mut scratch = [0; 278];
        let key = q.cache_key(&mut scratch, Partition::default()).unwrap();
        let cache = Cache::new(Options {
            lazy_cache_ttl: 30,
            nxdomain_ttl: Some(2),
            ..Options::default()
        })
        .unwrap();
        let age = |seconds| {
            cache.shard(key).lock().unwrap().get_mut(key).unwrap().saved =
                Instant::now() - Duration::from_secs(seconds)
        };
        let old = q.addresses(&["192.0.2.1".parse().unwrap()], 1).unwrap();
        let new = q.local(&["192.0.2.2".parse().unwrap()]).unwrap();
        cache.put(&q, &old, None);
        age(2);
        cache.expire(Instant::now());
        let ticket = cache.get(&q).unwrap().refresh.unwrap();
        assert!(cache.get(&q).unwrap().refresh.is_none());
        cache.put(&q, &old, None);
        age(2);
        assert!(cache.get(&q).unwrap().refresh.is_none());
        drop(ticket);
        let ticket = cache.get(&q).unwrap().refresh.unwrap();
        cache.put(&q, &new, None);
        cache.put(&q, &old, Some(&ticket));
        assert_eq!(cache.get(&q).unwrap().data, new);
        age(30);
        cache.expire(Instant::now());
        assert!(cache.shard(key).lock().unwrap().is_empty());
        cache.put(&q, &q.error(3), None);
        age(2);
        assert!(cache.get(&q).is_none());
        cache.put(&q, &q.error(2), None);
        age(5);
        assert!(cache.get(&q).is_none());
        cache.put(&q, &q.no_data(), None);
        age(31);
        assert!(cache.get(&q).unwrap().refresh.is_none());
        age(300);
        assert!(cache.get(&q).is_none());
    }

    #[test]
    fn prefetch_threshold_window_coalescing_lazy_interaction_and_metrics() {
        let packet = [
            0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'h', b'o', b't', 0, 0, 1, 0, 1,
        ];
        let q = Query::parse(&packet).unwrap();
        let mut scratch = [0; 278];
        let key = q.cache_key(&mut scratch, Partition::default()).unwrap();

        // Invalid prefetch options are rejected.
        for bad in [
            Options {
                prefetch_threshold: 2,
                prefetch_ratio: -0.1,
                ..Options::default()
            },
            Options {
                prefetch_threshold: 2,
                prefetch_ratio: 1.0,
                ..Options::default()
            },
            Options {
                prefetch_threshold: 2,
                prefetch_ratio: f64::NAN,
                ..Options::default()
            },
            Options {
                prefetch_threshold: 2,
                prefetch_window: u32::MAX,
                ..Options::default()
            },
        ] {
            assert!(Cache::new(bad).is_err());
        }

        // Default off: never prefetches and registers no prefetch metrics.
        let reg_off = prometheus::Registry::new();
        let mut off = Cache::new(Options::default()).unwrap();
        assert!(!off.prefetch_enabled());
        off.stats = Some(crate::metrics::CacheStats::new(&reg_off, "off", false).unwrap());
        assert!(
            reg_off
                .gather()
                .iter()
                .all(|mf| !mf.name().contains("prefetch"))
        );
        let old = q.addresses(&["192.0.2.1".parse().unwrap()], 60).unwrap();
        let fresh = q.addresses(&["192.0.2.2".parse().unwrap()], 60).unwrap();
        off.put(&q, &old, None);
        off.shard(key).lock().unwrap().get_mut(key).unwrap().saved =
            Instant::now() - Duration::from_secs(58);
        for _ in 0..5 {
            let hit = off.get(&q).unwrap();
            assert!(!hit.prefetch);
            assert!(hit.refresh.is_none());
        }

        // Enabled with threshold=3, window=10s, lazy_cache_ttl=120s.
        let reg = prometheus::Registry::new();
        let mut cache = Cache::new(Options {
            lazy_cache_ttl: 120,
            prefetch_threshold: 3,
            prefetch_window: 10,
            ..Options::default()
        })
        .unwrap();
        assert!(cache.prefetch_enabled());
        cache.stats = Some(crate::metrics::CacheStats::new(&reg, "hot", true).unwrap());
        let metric = |name: &str| -> u64 {
            reg.gather()
                .into_iter()
                .find(|mf| mf.name() == name)
                .map(|mf| mf.get_metric()[0].get_counter().value() as u64)
                .unwrap_or(0)
        };
        let age = |seconds| {
            cache.shard(key).lock().unwrap().get_mut(key).unwrap().saved =
                Instant::now() - Duration::from_secs(seconds)
        };

        cache.put(&q, &old, None);
        // Hits 1 & 2 outside window (remaining 50s > 10s): no prefetch.
        age(10);
        for _ in 0..2 {
            let hit = cache.get(&q).unwrap();
            cache.stats.as_ref().unwrap().record(Some(&hit));
            assert!(!hit.stale && !hit.prefetch && hit.refresh.is_none());
        }
        // Still below threshold inside window? No, next hit is #3, which meets threshold!
        // First test a cold entry (1 hit inside window) does NOT trigger prefetch.
        let cold_pkt = [
            0, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, b'c', b'o', b'l', b'd', 0, 0, 1, 0, 1,
        ];
        let cold_q = Query::parse(&cold_pkt).unwrap();
        let mut cold_buf = [0; 278];
        let cold_key = cold_q
            .cache_key(&mut cold_buf, Partition::default())
            .unwrap();
        cache.put(
            &cold_q,
            &cold_q
                .addresses(&["192.0.2.9".parse().unwrap()], 60)
                .unwrap(),
            None,
        );
        cache
            .shard(cold_key)
            .lock()
            .unwrap()
            .get_mut(cold_key)
            .unwrap()
            .saved = Instant::now() - Duration::from_secs(55);
        for _ in 0..2 {
            let hit = cache.get(&cold_q).unwrap();
            assert!(!hit.prefetch && hit.refresh.is_none());
        }

        // Now move hot entry into the 10s pre-expiry window (age=52s, remaining=8s).
        age(52);
        let hit = cache.get(&q).unwrap();
        cache.stats.as_ref().unwrap().record(Some(&hit));
        assert!(!hit.stale);
        assert!(hit.prefetch);
        // Real remaining TTL (8s), not synthetic lazy TTL (5s).
        assert_eq!(ttl(&hit.data, hit.data.len() - 10), 8);
        let ticket = hit.refresh.unwrap();
        assert_eq!(metric("mosdns_cache_prefetch_hit_total"), 1);

        // Concurrent hits coalesce onto the single in-flight ticket.
        let second = cache.get(&q).unwrap();
        cache.stats.as_ref().unwrap().record(Some(&second));
        assert!(!second.stale && !second.prefetch && second.refresh.is_none());
        assert_eq!(metric("mosdns_cache_prefetch_hit_total"), 1);

        // Simulated refresh failure: drop ticket without storing.
        drop(ticket);
        assert_eq!(metric("mosdns_cache_prefetch_err_total"), 1);
        assert_eq!(metric("mosdns_cache_prefetch_total"), 0);
        // Still-valid cached record remains usable and triggers a retry.
        let retry = cache.get(&q).unwrap();
        cache.stats.as_ref().unwrap().record(Some(&retry));
        assert!(!retry.stale && retry.prefetch);
        assert!(retry.data.ends_with(&[192, 0, 2, 1]));
        let ticket = retry.refresh.unwrap();

        // Interaction with lazy_cache_ttl: entry crosses TTL=60s while prefetch is in flight.
        age(65);
        let stale_hit = cache.get(&q).unwrap();
        cache.stats.as_ref().unwrap().record(Some(&stale_hit));
        assert!(stale_hit.stale);
        assert!(!stale_hit.prefetch);
        assert!(stale_hit.refresh.is_none()); // Coalesced with in-flight prefetch!
        assert_eq!(ttl(&stale_hit.data, stale_hit.data.len() - 10), 5);

        // In-flight prefetch finishes and replaces the stale entry with fresh data.
        cache.put(&q, &fresh, Some(&ticket));
        drop(ticket);
        assert_eq!(metric("mosdns_cache_prefetch_total"), 1);
        assert_eq!(metric("mosdns_cache_prefetch_err_total"), 1);
        let after = cache.get(&q).unwrap();
        assert!(!after.stale && !after.prefetch);
        assert!(after.data.ends_with(&[192, 0, 2, 2]));
        assert_eq!(ttl(&after.data, after.data.len() - 10), 60);

        // Negative / empty responses are never prefetched.
        cache.put(&q, &q.error(3), None);
        age(28);
        for _ in 0..4 {
            let neg = cache.get(&q).unwrap();
            assert!(!neg.prefetch && neg.refresh.is_none());
        }
    }

    #[test]
    fn purge_respects_exact_subdomain_qtype_and_alias_boundaries() {
        let make_q = |name: &str, qtype: u16| {
            let wire_name = domain::base::Name::<Vec<u8>>::from_chars(name.chars())
                .unwrap()
                .into_octets();
            let mut pkt = vec![0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            pkt.extend_from_slice(&wire_name);
            pkt.extend_from_slice(&qtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            Query::parse(&pkt).unwrap().into_owned()
        };
        let cache = Cache::new(Options::with_size(64)).unwrap();
        let apex_a = make_q("Example.COM.", 1);
        let apex_aaaa = make_q("example.com.", 28);
        let sub_a = make_q("sub.example.com.", 1);
        let sibling_a = make_q("notexample.com.", 1);
        let alias_a = make_q("alias.other.test.", 1);

        let v4 = "192.0.2.1".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        cache.put(&apex_a, &apex_a.local(&[v4]).unwrap(), None);
        cache.put(&apex_aaaa, &apex_aaaa.local(&[v6]).unwrap(), None);
        cache.put(&sub_a, &sub_a.local(&[v4]).unwrap(), None);
        cache.put(&sibling_a, &sibling_a.local(&[v4]).unwrap(), None);
        // Alias entry whose answer contains a CNAME pointing to example.com.
        let mut cname_resp = alias_a.error(0);
        cname_resp[7] = 1; // ANCOUNT=1
        cname_resp.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 13, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            3, b'c', b'o', b'm', 0,
        ]);
        cache.put(&alias_a, &cname_resp, None);

        // Invalid domain names fail cleanly.
        assert!(cache.purge("", false, None).is_err());
        assert!(cache.purge("bad..name", false, None).is_err());

        // Exact purge with qtype=A removes only apex A, leaving AAAA, sub, sibling, and alias untouched.
        assert_eq!(cache.purge("example.com", false, Some(1)).unwrap(), 1);
        assert!(cache.get(&apex_a).is_none());
        assert!(cache.get(&apex_aaaa).is_some());
        assert!(cache.get(&sub_a).is_some());
        assert!(cache.get(&sibling_a).is_some());
        assert!(cache.get(&alias_a).is_some());

        // Re-add apex A, then subdomain purge removes apex A, apex AAAA, and sub.example.com,
        // without touching sibling `notexample.com.` or alias `alias.other.test.`.
        cache.put(&apex_a, &apex_a.local(&[v4]).unwrap(), None);
        assert_eq!(cache.purge("EXAMPLE.COM.", true, None).unwrap(), 3);
        assert!(cache.get(&apex_a).is_none());
        assert!(cache.get(&apex_aaaa).is_none());
        assert!(cache.get(&sub_a).is_none());
        assert!(cache.get(&sibling_a).is_some());
        assert!(cache.get(&alias_a).is_some());

        // Purging the alias QNAME directly removes it without touching sibling.
        assert_eq!(cache.purge("alias.other.test", false, None).unwrap(), 1);
        assert!(cache.get(&alias_a).is_none());
        assert!(cache.get(&sibling_a).is_some());
    }
}
