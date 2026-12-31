//! Only completed attempts affect availability. Dropping a losing race
//! cancels its future before record(), and only probes can restore service.
use super::Target;
use crate::wire::Query;
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, sleep, timeout_at},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Options {
    enabled: bool,
    failure_threshold: i64,
    interval_ms: u64,
    timeout_ms: u64,
    domain: String,
}

pub(super) struct Monitor {
    threshold: i64,
    interval: Duration,
    timeout: Duration,
    question: Query<'static>,
    slots: Semaphore,
}

impl Options {
    pub fn build(mut self) -> Result<Option<Arc<Monitor>>> {
        if self.failure_threshold == 0 {
            self.failure_threshold = 3;
        }
        if self.interval_ms == 0 {
            self.interval_ms = 5000;
        }
        if self.timeout_ms == 0 {
            self.timeout_ms = 2000;
        }
        ensure!(
            self.failure_threshold > 0,
            "invalid health_check.failure_threshold"
        );
        ensure!(
            (100..=86400000).contains(&self.interval_ms),
            "invalid health_check.interval_ms"
        );
        ensure!(self.timeout_ms <= 60000, "invalid health_check.timeout_ms");
        let mut wire = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let domain = self.domain.strip_suffix('.').unwrap_or(&self.domain);
        if !domain.is_empty() {
            for label in domain.split('.') {
                ensure!(
                    (1..=63).contains(&label.len())
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
                    "invalid health_check.domain"
                );
                wire.push(label.len() as u8);
                wire.extend_from_slice(label.as_bytes());
            }
        }
        wire.extend_from_slice(&[0, 0, 1, 0, 1]);
        let question =
            Query::probe(&wire).ok_or_else(|| anyhow::anyhow!("invalid health_check.domain"))?;
        Ok(self.enabled.then(|| {
            Arc::new(Monitor {
                threshold: self.failure_threshold,
                interval: Duration::from_millis(self.interval_ms),
                timeout: Duration::from_millis(self.timeout_ms),
                question,
                slots: Semaphore::new(3),
            })
        }))
    }
}

pub(super) struct Health {
    failures: AtomicI64,
    monitor: Arc<Monitor>,
}

impl Health {
    pub fn new(monitor: Arc<Monitor>) -> Self {
        Self {
            failures: AtomicI64::new(0),
            monitor,
        }
    }

    pub fn state(&self) -> &'static str {
        match self.failures.load(Relaxed) {
            -2 => "probing",
            -1 => "unhealthy",
            _ => "healthy",
        }
    }

    pub fn healthy(&self) -> bool {
        self.failures.load(Relaxed) >= 0
    }

    pub fn record(&self, target: &Arc<Target>, success: bool) {
        let mut count = self.failures.load(Relaxed);
        while count >= 0 && !(success && count == 0) {
            let next = if success {
                0
            } else if count + 1 >= self.monitor.threshold {
                -1
            } else {
                count + 1
            };
            match self
                .failures
                .compare_exchange_weak(count, next, Relaxed, Relaxed)
            {
                Err(current) => count = current,
                Ok(_) => {
                    if next == -1 {
                        if let Some(stats) = &target.stats {
                            stats.healthy.set(0);
                        }
                        let target = target.clone();
                        tokio::spawn(async move {
                            let health = target.health.as_ref().unwrap();
                            health.recover(&target).await;
                        });
                    }
                    break;
                }
            }
        }
    }

    async fn recover(&self, target: &Target) {
        let monitor = &self.monitor;
        loop {
            sleep(monitor.interval).await;
            let _slot = monitor.slots.acquire().await.unwrap();
            self.failures.store(-2, Relaxed);
            let now = Instant::now();
            let end = now + monitor.timeout;
            if let Ok(Ok(_)) = timeout_at(end, target.exchange(&monitor.question, end, now)).await
                && Instant::now() < end
            {
                if let Some(stats) = &target.stats {
                    stats.healthy.set(1);
                }
                self.failures.store(0, Relaxed);
                return;
            }
            self.failures.store(-1, Relaxed);
        }
    }
}
