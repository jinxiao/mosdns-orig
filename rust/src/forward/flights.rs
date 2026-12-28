//! Share outstanding work without copying raw packets into map keys.
use super::{FAILED, Outcome};
use crate::contention::Mutex;
use crate::wire::Query;
use hashbrown::{HashTable, hash_table::Entry};
use std::{
    hash::{BuildHasher, RandomState},
    sync::Arc,
};
use tokio::sync::watch;

struct Flight {
    hash: u64,
    query: Arc<Query<'static>>,
    subscribers: Option<watch::Sender<Outcome>>,
}

type Shard = Mutex<HashTable<Flight>>;

#[derive(Default)]
pub(super) struct Flights {
    hasher: RandomState,
    shards: [Shard; 16],
}

pub(super) struct Leader<'a> {
    map: &'a Shard,
    query: &'a Arc<Query<'static>>,
    hash: u64,
    active: bool,
}

impl Flights {
    pub(super) fn join<'a>(
        &'a self,
        q: &'a Arc<Query<'static>>,
    ) -> Result<Leader<'a>, watch::Receiver<Outcome>> {
        self.join_at(q, self.hasher.hash_one(q.flight_key()))
    }

    fn join_at<'a>(
        &'a self,
        q: &'a Arc<Query<'static>>,
        hash: u64,
    ) -> Result<Leader<'a>, watch::Receiver<Outcome>> {
        // Leave both the low bucket bits and the high fingerprint bits
        // available to HashTable. Compare the entire key on a collision.
        let map = &self.shards[((hash >> 32) as usize) % self.shards.len()];
        let mut shard = map.lock().unwrap();
        match shard.entry(
            hash,
            |f| f.hash == hash && f.query.flight_key() == q.flight_key(),
            |f| f.hash,
        ) {
            Entry::Occupied(mut entry) => Err(entry
                .get_mut()
                .subscribers
                .get_or_insert_with(|| watch::channel(Err(FAILED)).0)
                .subscribe()),
            Entry::Vacant(entry) => {
                entry.insert(Flight {
                    hash,
                    query: q.clone(),
                    subscribers: None,
                });
                Ok(Leader {
                    map,
                    query: q,
                    hash,
                    active: true,
                })
            }
        }
    }
}

impl Leader<'_> {
    fn remove(&self) -> Option<watch::Sender<Outcome>> {
        let mut shard = self.map.lock().unwrap();
        let entry = shard
            .find_entry(self.hash, |f| Arc::ptr_eq(&f.query, self.query))
            .ok()?;
        entry.remove().0.subscribers
    }
    pub(super) fn finish(mut self) -> Option<watch::Sender<Outcome>> {
        self.active = false;
        self.remove()
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        if self.active {
            self.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collision_cancellation_and_edns_privacy() {
        let flights = Flights::default();
        let query = |id, label| {
            let raw = [0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, label, 0, 0, 1, 0, 1];
            Arc::new(Query::parse(&raw).unwrap().into_owned())
        };
        let first = query(1, b'a');
        let second = query(2, b'a');
        let other = query(1, b'b');
        let outgoing = Arc::new(first.sending(&Arc::new(vec![0, 3, 0, 0])).unwrap());
        let leader = flights.join_at(&first, 0).ok().unwrap();
        let mut waiting = flights.join_at(&second, 0).err().unwrap();
        let separate = flights.join_at(&other, 0).ok().unwrap();
        let edns = flights.join_at(&outgoing, 0).ok().unwrap();
        assert!(separate.finish().is_none());
        drop(leader);
        assert!(waiting.changed().await.is_err());
        let replacement = flights.join_at(&second, 0).ok().unwrap();
        assert!(replacement.finish().is_none());
        assert!(edns.finish().is_none());
        assert!(flights.shards[0].lock().unwrap().is_empty());
    }
}
