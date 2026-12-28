//! A token bucket per masked client address. The named matcher is shared
//! across listener protocols, rules, and workers.
use crate::contention::Mutex;
use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    qps: f64,
    burst: i64,
    mask4: i64,
    mask6: i64,
}

struct Bucket {
    tokens: f64,
    seen: Instant,
    last_grant: Instant,
}

pub struct Limiter {
    qps: f64,
    burst: f64,
    masks: [u8; 2],
    hash: RandomState,
    shards: [Mutex<HashMap<IpAddr, Bucket>>; 32],
}

const GC_INTERVAL: Duration = Duration::from_secs(60);

impl Limiter {
    pub fn new(o: Options) -> Result<Self> {
        ensure!(o.qps.is_finite(), "invalid qps");
        ensure!(o.mask4 <= 32 && o.mask6 <= 128, "invalid rate limiter mask");
        Ok(Self {
            qps: if o.qps > 0.0 { o.qps } else { 20.0 },
            burst: if o.burst > 0 { o.burst as f64 } else { 40.0 },
            masks: [
                if o.mask4 > 0 { o.mask4 as u8 } else { 32 },
                if o.mask6 > 0 { o.mask6 as u8 } else { 48 },
            ],
            hash: RandomState::new(),
            shards: Default::default(),
        })
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let addr = IpNet::new(ip, self.masks[ip.is_ipv6() as usize])
            .unwrap()
            .network();
        let index = self.hash.hash_one(addr) as usize % self.shards.len();
        let mut table = self.shards[index].lock().unwrap();
        let now = Instant::now();
        let bucket = table.entry(addr).or_insert(Bucket {
            tokens: self.burst,
            seen: now,
            last_grant: now,
        });
        self.take(bucket, now)
    }

    fn take(&self, bucket: &mut Bucket, now: Instant) -> bool {
        let elapsed = now.duration_since(bucket.last_grant).as_secs_f64();
        bucket.seen = now;
        let tokens = (bucket.tokens + elapsed * self.qps).min(self.burst);
        if tokens < 1.0 {
            return false;
        }
        bucket.last_grant = now;
        bucket.tokens = tokens - 1.0;
        true
    }

    fn prune(&self, now: Instant) {
        for shard in &self.shards {
            shard
                .lock()
                .unwrap()
                .retain(|_, bucket| now.saturating_duration_since(bucket.seen) <= GC_INTERVAL);
        }
    }

    pub async fn cleanup(self: Arc<Self>) -> std::io::Result<()> {
        let mut timer = tokio::time::interval(GC_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            let limiter = self.clone();
            tokio::task::spawn_blocking(move || limiter.prune(Instant::now())).await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_idle_expiration() {
        let limit = Limiter::new(Options {
            qps: 0.001,
            burst: 1,
            mask4: 24,
            ..Default::default()
        })
        .unwrap();
        let allow = |s: &str| limit.allow(s.parse().unwrap());
        assert!(allow("192.0.2.5"));
        assert!(!allow("::ffff:192.0.2.12"));
        assert!(allow("192.0.3.12"));
        assert!(allow("2001:db8:1234::1"));
        assert!(!allow("2001:db8:1234:1::2"));
        assert!(allow("2001:db8:1235::1"));
        limit.prune(Instant::now() + Duration::from_secs(61));
        assert!(allow("192.0.2.5"));
    }

    #[test]
    fn denials_do_not_round_down_the_next_token() {
        let limit = Limiter::new(Options {
            qps: 1.,
            burst: 1,
            ..Default::default()
        })
        .unwrap();
        let start = Instant::now();
        let mut bucket = Bucket {
            tokens: 0.,
            seen: start,
            last_grant: start,
        };
        for n in 1..=10 {
            let now = start + Duration::from_millis(n * 100);
            assert_eq!(limit.take(&mut bucket, now), n == 10);
            assert_eq!(bucket.seen, now);
        }
    }

    #[test]
    fn fractional_tokens_and_refill_limit() {
        let limit = Limiter::new(Options {
            qps: 0.5,
            burst: 2,
            ..Default::default()
        })
        .unwrap();
        let start = Instant::now();
        let mut bucket = Bucket {
            tokens: 0.,
            seen: start,
            last_grant: start,
        };
        for (n, expected) in [
            (1, false),
            (2, true),
            (3, false),
            (100, true),
            (100, true),
            (100, false),
        ] {
            assert_eq!(
                limit.take(&mut bucket, start + Duration::from_secs(n)),
                expected
            );
        }
    }
}
