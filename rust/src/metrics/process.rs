//! Linux process samples, collected on demand in the blocking scrape task.
use procfs::{
    CurrentSI, KernelStats,
    process::{LimitValue, Process},
};
use prometheus::proto::{
    Counter, Gauge, Metric, MetricFamily,
    MetricType::{COUNTER, GAUGE},
};
use std::fs;

fn limit(value: LimitValue) -> f64 {
    match value {
        LimitValue::Unlimited => u64::MAX as f64,
        LimitValue::Value(n) => n as f64,
    }
}

// Like client_golang, read the IpExt counters for the process's network
// namespace. The kernel can add columns, so match keys by name.
fn octets(netstat: &str) -> Option<(f64, f64)> {
    let mut bytes = (0., 0.);
    let mut lines = netstat.lines();
    while let Some(header) = lines.next() {
        let mut keys = header.split_ascii_whitespace();
        let mut values = lines.next()?.split_ascii_whitespace();
        let protocol = keys.next()?;
        values.next()?;
        for key in keys {
            let value = values.next()?.parse::<f64>().ok()?;
            match (protocol, key) {
                ("IpExt:", "InOctets") => bytes.0 = value,
                ("IpExt:", "OutOctets") => bytes.1 = value,
                _ => {}
            }
        }
        if values.next().is_some() {
            return None;
        }
    }
    Some(bytes)
}

pub(super) fn append(families: &mut Vec<MetricFamily>) {
    let Ok(process) = Process::myself() else {
        return;
    };
    let start = families.len();
    let mut sample = |name: &str, kind, help: &str, value| {
        let mut family = MetricFamily::new();
        family.set_name(name.into());
        family.set_help(help.into());
        family.set_type(kind);
        let mut metric = Metric::new();
        if kind == COUNTER {
            let mut counter = Counter::new();
            counter.set_value(value);
            metric.set_counter(counter);
        } else {
            let mut gauge = Gauge::new();
            gauge.set_value(value);
            metric.set_gauge(gauge);
        }
        family.metric.push(metric);
        families.push(family);
    };
    if let Ok(stat) = process.stat() {
        let ticks = procfs::ticks_per_second() as f64;
        sample(
            "process_cpu_seconds_total",
            COUNTER,
            "Total user and system CPU time spent in seconds.",
            (stat.utime + stat.stime) as f64 / ticks,
        );
        sample(
            "process_virtual_memory_bytes",
            GAUGE,
            "Virtual memory size in bytes.",
            stat.vsize as f64,
        );
        sample(
            "process_resident_memory_bytes",
            GAUGE,
            "Resident memory size in bytes.",
            stat.rss as f64 * procfs::page_size() as f64,
        );
        sample(
            "process_threads",
            GAUGE,
            "Number of OS threads in the process.",
            stat.num_threads as f64,
        );
        // Read btime on every scrape. boot_time_secs caches it per thread
        // and can retain an old value after a wall-clock adjustment.
        if let Ok(system) = KernelStats::current() {
            sample(
                "process_start_time_seconds",
                GAUGE,
                "Start time of the process since unix epoch in seconds.",
                system.btime as f64 + stat.starttime as f64 / ticks,
            );
        }
    }
    if let Ok(limits) = process.limits() {
        sample(
            "process_max_fds",
            GAUGE,
            "Maximum number of open file descriptors.",
            limit(limits.max_open_files.soft_limit),
        );
        sample(
            "process_virtual_memory_max_bytes",
            GAUGE,
            "Maximum amount of virtual memory available in bytes.",
            limit(limits.max_address_space.soft_limit),
        );
    }
    // Close the proc directory handle before counting descriptors.
    drop(process);
    let fd = "/proc/self/fd";
    let count = fs::metadata(fd).and_then(|meta| match meta.len() {
        0 => Ok(fs::read_dir(fd)?.count() as u64),
        n => Ok(n),
    });
    if let Ok(count) = count {
        sample(
            "process_open_fds",
            GAUGE,
            "Number of open file descriptors.",
            count as f64,
        );
    }
    if let Some((rx, tx)) = fs::read_to_string("/proc/self/net/netstat")
        .ok()
        .and_then(|s| octets(&s))
    {
        sample(
            "process_network_receive_bytes_total",
            COUNTER,
            "Number of bytes received by the process over the network.",
            rx,
        );
        sample(
            "process_network_transmit_bytes_total",
            COUNTER,
            "Number of bytes sent by the process over the network.",
            tx,
        );
    }
    families[start..].sort_unstable_by(|a, b| a.name().cmp(b.name()));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ip_ext_by_column_name() {
        assert_eq!(
            octets(
                "TcpExt: InOctets\nTcpExt: 5\nIpExt: OutOctets Other InOctets\nIpExt: 9 1 4294967297\n"
            ),
            Some((4294967297., 9.))
        );
        assert_eq!(octets("IpExt: InOctets\nIpExt: 2\n"), Some((2., 0.)));
        assert_eq!(octets("TcpExt: InOctets\nTcpExt: 2\n"), Some((0., 0.)));
    }
    #[test]
    fn omit_both_counters_on_invalid_stat() {
        for bad in [
            "IpExt: OutOctets",
            "IpExt: InOctets OutOctets\nIpExt: 1",
            "IpExt: InOctets\nIpExt: 1 2",
            "IpExt: InOctets\nIpExt: x",
        ] {
            assert_eq!(octets(bad), None);
        }
    }
}
