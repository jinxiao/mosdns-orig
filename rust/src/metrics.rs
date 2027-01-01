//! Register metrics once at configuration time. The DNS path uses pre-bound
//! counters, with no label lookups or assembly of exposition text.
mod created;
mod exposition;
#[cfg(target_os = "linux")]
mod process;
use crate::{cache::api::Caches, forward::Fault};
use anyhow::{Result, ensure};
use axum::{
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use prometheus::{
    Histogram, HistogramOpts, IntCounter, IntGauge, Opts, Registry,
    core::Collector,
    proto::{MetricFamily, MetricType},
};
use std::{collections::HashMap, sync::Arc, time::Instant};

struct Scope<'a> {
    registry: &'a Registry,
    prefix: &'static str,
    labels: HashMap<String, String>,
}
impl Scope<'_> {
    fn register<T: Collector + Clone + 'static>(&self, c: T) -> Result<T> {
        self.registry.register(Box::new(c.clone()))?;
        Ok(c)
    }
    fn timed<T: Collector + Clone + 'static>(&self, c: T) -> Result<T> {
        self.registry
            .register(Box::new(created::Created::new(c.clone())?))?;
        Ok(c)
    }
    fn counter(&self, name: &str, help: &str) -> Result<IntCounter> {
        let counter = IntCounter::with_opts(
            Opts::new(format!("mosdns_{}_{name}", self.prefix), help)
                .const_labels(self.labels.clone()),
        )?;
        // Go exposes these four atomics via CounterFunc without a creation time.
        if self.prefix == "forward"
            && matches!(
                name,
                "all_failed_total" | "err_total" | "timeout_total" | "canceled_total"
            )
        {
            self.register(counter)
        } else {
            self.timed(counter)
        }
    }
    fn gauge(&self, name: &str, help: &str) -> Result<IntGauge> {
        self.register(IntGauge::with_opts(
            Opts::new(format!("mosdns_{}_{name}", self.prefix), help)
                .const_labels(self.labels.clone()),
        )?)
    }
    fn latency(&self) -> Result<Histogram> {
        self.timed(Histogram::with_opts(
            HistogramOpts::new(
                format!("mosdns_{}_response_latency_millisecond", self.prefix),
                "The response latency in millisecond",
            )
            .const_labels(self.labels.clone())
            .buckets(vec![
                1., 5., 10., 20., 50., 100., 200., 500., 1000., 2000., 5000.,
            ]),
        )?)
    }
}

pub fn register_build_info(registry: &Registry) -> Result<()> {
    let gauge = IntGauge::with_opts(
        Opts::new("mosdns_build_info", "Build version information for mosdns").const_labels(
            HashMap::from([("version".into(), crate::cli::build_version().into())]),
        ),
    )?;
    gauge.set(1);
    registry.register(Box::new(gauge))?;
    Ok(())
}

#[derive(Clone)]
pub struct PrefetchStats {
    hits: IntCounter,
    refreshed: IntCounter,
    errors: IntCounter,
}

impl PrefetchStats {
    pub fn record_result(&self, succeeded: bool) {
        if succeeded {
            self.refreshed.inc();
        } else {
            self.errors.inc();
        }
    }
}

pub struct CacheStats {
    queries: IntCounter,
    hits: IntCounter,
    stale: IntCounter,
    pub size: IntGauge,
    prefetch: Option<PrefetchStats>,
}
impl CacheStats {
    pub fn new(registry: &Registry, tag: &str, prefetch: bool) -> Result<Self> {
        let m = Scope {
            registry,
            prefix: "cache",
            labels: HashMap::from([("tag".into(), tag.into())]),
        };
        let prefetch = if prefetch {
            Some(PrefetchStats {
                hits: m.counter(
                    "prefetch_hit_total",
                    "The total number of cache hits that triggered a background prefetch",
                )?,
                refreshed: m.counter(
                    "prefetch_total",
                    "The total number of completed background cache prefetches",
                )?,
                errors: m.counter(
                    "prefetch_err_total",
                    "The total number of failed background cache prefetches",
                )?,
            })
        } else {
            None
        };
        Ok(Self {
            queries: m.counter("query_total", "The total number of processed queries")?,
            hits: m.counter(
                "hit_total",
                "The total number of queries that hit the cache",
            )?,
            stale: m.counter(
                "lazy_hit_total",
                "The total number of queries that hit the expired cache",
            )?,
            size: m.gauge("size_current", "Current cache size in records")?,
            prefetch,
        })
    }
    pub fn prefetch(&self) -> Option<PrefetchStats> {
        self.prefetch.clone()
    }
    pub fn counters(&self) -> (u64, u64, u64) {
        let queries = self.queries.get();
        let hits = self.hits.get();
        let lazy_hits = self.stale.get();
        let misses = queries.saturating_sub(hits);
        (hits, lazy_hits, misses)
    }
    pub fn record(&self, hit: Option<&crate::cache::Hit>) {
        self.queries.inc();
        if let Some(hit) = hit {
            self.hits.inc();
            if hit.stale {
                self.stale.inc();
            }
            if hit.prefetch
                && let Some(prefetch) = &self.prefetch
            {
                prefetch.hits.inc();
            }
        }
    }
}

pub struct Sequence {
    queries: IntCounter,
    errors: IntCounter,
    active: IntGauge,
    latency: Histogram,
}
impl Sequence {
    pub fn new(registry: &Registry, name: &str) -> Result<Self> {
        ensure!(!name.is_empty(), "metrics_collector needs a unique name");
        let m = Scope {
            registry,
            prefix: "metrics_collector",
            labels: HashMap::from([("name".into(), name.into())]),
        };
        Ok(Self {
            queries: m.counter("query_total", "The total number of queries pass through")?,
            errors: m.counter("err_total", "The total number of queries failed")?,
            active: m.gauge(
                "thread",
                "The number of threads that are currently being processed",
            )?,
            latency: m.latency()?,
        })
    }
    pub fn start(self: &Arc<Self>) -> Timer {
        self.active.inc();
        self.queries.inc();
        Timer(self.clone(), Instant::now())
    }
}

pub struct Timer(Arc<Sequence>, Instant);
impl Timer {
    pub fn finish(self, error: bool, response: bool) {
        if error {
            self.0.errors.inc();
        }
        if response {
            self.0.latency.observe(self.1.elapsed().as_millis() as f64);
        }
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        self.0.active.dec();
    }
}

pub fn all_failed(registry: &Registry, tag: &str) -> Result<IntCounter> {
    Scope {
        registry,
        prefix: "forward",
        labels: HashMap::from([("tag".into(), tag.into())]),
    }
    .counter(
        "all_failed_total",
        "Forward queries ending without a valid response, excluding cancellations.",
    )
}

pub struct Upstream {
    queries: IntCounter,
    errors: IntCounter,
    pub healthy: IntGauge,
    timeouts: IntCounter,
    canceled: IntCounter,
    active: IntGauge,
    latency: Histogram,
    pub connections: Connections,
}
impl Upstream {
    pub fn snapshot(&self) -> (u64, u64, u64, f64) {
        let timeouts = self.timeouts.get();
        let failures = self.errors.get();
        let replies = self.latency.get_sample_count();
        let avg = if replies > 0 {
            self.latency.get_sample_sum() / replies as f64
        } else {
            0.
        };
        (failures + replies, failures, timeouts, avg)
    }

    pub fn new(registry: &Registry, tag: &str, upstream: &str) -> Result<Self> {
        let m = Scope {
            registry,
            prefix: "forward",
            labels: HashMap::from([
                ("tag".into(), tag.into()),
                ("upstream".into(), upstream.into()),
            ]),
        };
        let healthy = m.gauge(
            "healthy",
            "Whether the upstream is eligible for queries (1 when checks are disabled).",
        )?;
        healthy.set(1);
        Ok(Self {
            queries: m.counter(
                "query_total",
                "The total number of queries processed by this upstream",
            )?,
            errors: m.counter("err_total", "Failed attempts, excluding cancellations.")?,
            timeouts: m.counter("timeout_total", "Failed attempts due to a timeout.")?,
            canceled: m.counter(
                "canceled_total",
                "Attempts canceled by a caller or another winner.",
            )?,
            healthy,
            active: m.gauge(
                "thread",
                "The number of threads (queries) that are currently being processed",
            )?,
            latency: m.latency()?,
            connections: Connections(Some((
                m.counter(
                    "conn_opened_total",
                    "The total number of connections that are opened",
                )?,
                m.counter(
                    "conn_closed_total",
                    "The total number of connections that are closed",
                )?,
            ))),
        })
    }
    pub fn start(self: &Arc<Self>) -> Attempt {
        self.queries.inc();
        self.active.inc();
        Attempt {
            stats: self.clone(),
            start: Instant::now(),
            done: false,
        }
    }
}

pub struct Attempt {
    stats: Arc<Upstream>,
    start: Instant,
    done: bool,
}
impl Attempt {
    pub fn finish(mut self, result: &crate::forward::Exchange) {
        self.done = true;
        match result {
            Ok(_) => self
                .stats
                .latency
                .observe(self.start.elapsed().as_secs_f64() * 1000.),
            Err(fault) => {
                self.stats.errors.inc();
                if matches!(fault, Fault::Timeout) {
                    self.stats.timeouts.inc();
                }
            }
        }
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        self.stats.active.dec();
        if !self.done {
            self.stats.canceled.inc();
        }
    }
}

#[derive(Default, Clone)]
pub struct Connections(Option<(IntCounter, IntCounter)>);
impl Connections {
    pub fn open(&self) -> Connection {
        Connection(self.0.as_ref().map(|(open, close)| {
            open.inc();
            close.clone()
        }))
    }
}
pub struct Connection(Option<IntCounter>);
impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(close) = &self.0 {
            close.inc();
        }
    }
}

// Each DNS worker owns a current-thread runtime. Read the built-in
// counters only when diagnostics are requested, never per packet.
pub type Workers = Arc<[std::sync::OnceLock<tokio::runtime::Handle>]>;

pub(super) fn new_family(name: &str, kind: MetricType, help: &str) -> MetricFamily {
    let mut family = MetricFamily::new();
    family.set_name(name.to_owned());
    family.set_help(help.to_owned());
    family.set_type(kind);
    family
}

pub(super) fn set_metric_value(
    metric: &mut prometheus::proto::Metric,
    kind: MetricType,
    value: f64,
) {
    use prometheus::proto::{Counter, Gauge};
    if kind == MetricType::COUNTER {
        let mut counter = Counter::new();
        counter.set_value(value);
        metric.set_counter(counter);
    } else {
        let mut gauge = Gauge::new();
        gauge.set_value(value);
        metric.set_gauge(gauge);
    }
}

fn worker_metrics(workers: &Workers, families: &mut Vec<MetricFamily>) {
    use prometheus::proto::{LabelPair, Metric};
    let mut series = |name: &str,
                      kind: MetricType,
                      help: &str,
                      get: fn(&tokio::runtime::RuntimeMetrics) -> f64| {
        let mut family = new_family(name, kind, help);
        for (index, worker) in workers.iter().enumerate() {
            if let Some(handle) = worker.get() {
                let mut label = LabelPair::new();
                label.set_name("worker".into());
                label.set_value(index.to_string());
                let mut metric = Metric::from_label(vec![label]);
                set_metric_value(&mut metric, kind, get(&handle.metrics()));
                family.metric.push(metric);
            }
        }
        if !family.metric.is_empty() {
            families.push(family);
        }
    };
    series(
        "tokio_alive_tasks",
        MetricType::GAUGE,
        "Live tasks on the runtime.",
        |m| m.num_alive_tasks() as f64,
    );
    series(
        "tokio_global_queue_depth",
        MetricType::GAUGE,
        "Tasks in the global scheduling queue.",
        |m| m.global_queue_depth() as f64,
    );
    #[cfg(target_has_atomic = "64")]
    {
        series(
            "tokio_worker_busy_seconds_total",
            MetricType::COUNTER,
            "Time processing scheduled tasks.",
            |m| m.worker_total_busy_duration(0).as_secs_f64(),
        );
        series(
            "tokio_worker_parks_total",
            MetricType::COUNTER,
            "Times the worker has parked.",
            |m| m.worker_park_count(0) as f64,
        );
    }
}

pub struct Scraper {
    workers: Workers,
    registry: Registry,
    caches: Caches,
    slots: Arc<tokio::sync::Semaphore>,
}
impl Scraper {
    pub fn new(registry: Registry, caches: Caches, workers: Workers) -> Self {
        Self {
            registry,
            caches,
            workers,
            slots: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
    pub async fn scrape(
        self: Arc<Self>,
        headers: HeaderMap,
    ) -> Result<impl IntoResponse, StatusCode> {
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            for cache in self.caches.values() {
                cache.sample_size();
            }
            let mut families = self.registry.gather();
            #[cfg(target_os = "linux")]
            process::append(&mut families);
            worker_metrics(&self.workers, &mut families);
            exposition::render(&headers, &families).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }
}

// Tie the counters to physical sockets, including idle pooled connections,
// TLS handshake failures and cancelled exchanges.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
pub struct Socket<T> {
    pub inner: T,
    _connection: Connection,
}
impl Connections {
    pub fn track<T>(&self, socket: T) -> Socket<T> {
        Socket {
            inner: socket,
            _connection: self.open(),
        }
    }
}
impl AsyncRead for Socket<TcpStream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for Socket<TcpStream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_info_metric_exposes_version() {
        let reg = Registry::new();
        register_build_info(&reg).unwrap();
        let families = reg.gather();
        let family = families
            .iter()
            .find(|f| f.name() == "mosdns_build_info")
            .expect("mosdns_build_info missing");
        assert_eq!(family.get_field_type(), MetricType::GAUGE);
        assert_eq!(family.metric.len(), 1);
        let metric = &family.metric[0];
        assert_eq!(metric.get_gauge().value(), 1.0);
        let version = metric
            .label
            .iter()
            .find(|l| l.name() == "version")
            .map(|l| l.value());
        assert_eq!(version, Some(crate::cli::build_version()));
    }
}
