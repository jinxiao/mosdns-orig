//! A separate positive, one-hour presence cache for each prefer_ipv* rule.
//! Preserve the name's case just like the Go selector's question-name key.
use crate::{records, wire::Query};
use lru::LruCache;
use std::{
    borrow::Cow,
    hash::{BuildHasher, RandomState},
    num::NonZeroUsize,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::time::Instant;

type Entries = LruCache<Vec<u8>, Instant>;
const SHARDS: usize = 32;

pub struct Selector {
    pub preferred: u16,
    hash: RandomState,
    shards: [RwLock<Entries>; SHARDS],
}

impl Selector {
    pub fn new(preferred: u16) -> Self {
        Self {
            preferred,
            hash: RandomState::new(),
            // Allocate lazily so unused rules don't preallocate 64K slots.
            shards: std::array::from_fn(|_| {
                let mut entries = LruCache::unbounded();
                entries.resize(NonZeroUsize::new(65536 / SHARDS).unwrap());
                RwLock::new(entries)
            }),
        }
    }

    fn key<'a>(q: &'a Query) -> Cow<'a, [u8]> {
        if let Some(name) = &q.spelling
            && name.as_ref() != q.escaped_name()
        {
            // Noncanonical redirect text is compared before serialization.
            // The wire labels preserve case, the text preserves escapes.
            let mut key = q.name().to_vec();
            key.extend_from_slice(name.as_bytes());
            Cow::Owned(key)
        } else {
            Cow::Borrowed(q.name())
        }
    }

    fn shard(&self, key: &[u8]) -> &RwLock<Entries> {
        &self.shards[self.hash.hash_one(key) as usize % SHARDS]
    }

    pub fn known(&self, q: &Query) -> bool {
        let key = Self::key(q);
        let entries = self.shard(&key).read().unwrap();
        entries
            .peek(key.as_ref())
            .is_some_and(|expires| Instant::now() < *expires)
    }

    pub fn present(&self, answer: Option<&[u8]>) -> bool {
        answer.is_some_and(|wire| records::has_type(wire, self.preferred))
    }

    pub fn remember(&self, q: &Query) {
        let key = Self::key(q);
        let mut entries = self.shard(&key).write().unwrap();
        let expires = Instant::now() + Duration::from_secs(3600);
        if let Some(value) = entries.get_mut(key.as_ref()) {
            *value = expires;
        } else {
            entries.put(key.into_owned(), expires);
        }
    }

    // All entries have the same lifetime and only writes promote them.
    fn prune(&self, now: Instant) {
        for shard in &self.shards {
            'batch: loop {
                let mut entries = shard.write().unwrap();
                for _ in 0..128 {
                    if entries.peek_lru().is_none_or(|(_, expires)| *expires > now) {
                        break 'batch;
                    }
                    entries.pop_lru();
                }
            }
        }
    }
}

pub async fn cleanup(selectors: Vec<Arc<Selector>>) -> std::io::Result<()> {
    let mut selectors = selectors;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        selectors = tokio::task::spawn_blocking(move || {
            let now = Instant::now();
            for selector in &selectors {
                selector.prune(now);
            }
            selectors
        })
        .await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn prune_only_expired_names_after_read_hits() {
        let first = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x01\0\x01").unwrap();
        let cache = Selector::new(1);
        let second = (0..4096)
            .find_map(|i| {
                let packet = [2, (i >> 8) as u8, i as u8, 0];
                let other = first.renamed(&packet)?;
                std::ptr::eq(cache.shard(first.name()), cache.shard(other.name())).then_some(other)
            })
            .unwrap();
        cache.remember(&first);
        tokio::time::advance(Duration::from_secs(20)).await;
        cache.remember(&second);
        assert!(cache.known(&first));
        tokio::time::advance(Duration::from_secs(3590)).await;
        cache.prune(Instant::now());
        assert_eq!(cache.shard(first.name()).read().unwrap().len(), 1);
        assert!(cache.known(&second));
    }
}
