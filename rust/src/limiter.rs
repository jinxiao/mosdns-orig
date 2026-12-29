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
        // Apply the nonpositive default before validating the active rate.
        let qps = if o.qps <= 0.0 { 20.0 } else { o.qps };
        ensure!(qps.is_finite(), "invalid qps");
        ensure!(o.mask4 <= 32 && o.mask6 <= 128, "invalid rate limiter mask");
        Ok(Self {
            qps,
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
        let remaining = (bucket.tokens + elapsed * self.qps).min(self.burst) - 1.0;
        // x/time/rate truncates the wait to integer nanoseconds. A grant
        // just before a refill still carries its fractional debt forward.
        if remaining < 0.0 && (-remaining / self.qps) * 1e9 >= 1.0 {
            return false;
        }
        bucket.last_grant = now;
        bucket.tokens = remaining;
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
    fn reference_refill_boundaries() {
        // AllowN(t + offset, 1) with a one-token burst, in order.
        let offsets = [
            0,
            333_333_332,
            333_333_333,
            333_333_334,
            666_666_666,
            999_999_999,
            1_000_000_000,
            // At 3 QPS the accumulated debt now exceeds a nanosecond.
            1_333_333_332,
            3_333_333_333,
            3_333_333_334,
        ];
        for (qps, expected) in [
            (
                3.0,
                [
                    true, false, true, false, true, true, false, false, true, false,
                ],
            ),
            (
                7.0,
                [
                    true, true, false, false, true, true, false, true, true, false,
                ],
            ),
            (
                0.3,
                [
                    true, false, false, false, false, false, false, false, true, false,
                ],
            ),
            (
                1.0,
                [
                    true, false, false, false, false, true, false, false, true, false,
                ],
            ),
        ] {
            let limit = Limiter::new(Options {
                qps,
                burst: 1,
                ..Default::default()
            })
            .unwrap();
            let start = Instant::now();
            let mut bucket = Bucket {
                tokens: 1.0,
                seen: start,
                last_grant: start,
            };
            for (ns, ok) in offsets.into_iter().zip(expected) {
                assert_eq!(
                    limit.take(&mut bucket, start + Duration::from_nanos(ns)),
                    ok,
                    "qps={qps} offset={ns}"
                );
            }
        }
    }

    #[test]
    fn rate_defaults_and_validation() {
        let make = |qps| {
            Limiter::new(Options {
                qps,
                ..Default::default()
            })
        };
        for qps in [f64::NEG_INFINITY, -1.0, 0.0] {
            assert_eq!(make(qps).unwrap().qps, 20.0);
        }
        for qps in [f64::NAN, f64::INFINITY] {
            assert!(make(qps).is_err());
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
