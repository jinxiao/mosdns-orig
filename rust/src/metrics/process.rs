//! Linux process samples, collected on demand in the blocking scrape task.
use prometheus::proto::{
    Metric, MetricFamily,
    MetricType::{COUNTER, GAUGE},
};
use std::fs;

struct ProcStat {
    utime: u64,
    stime: u64,
    num_threads: i64,
    starttime: u64,
    vsize: u64,
    rss: i64,
}

fn parse_stat(stat: &str) -> Option<ProcStat> {
    // comm (field 2) is enclosed in parentheses and may contain spaces or ')'.
    let tail = stat.rsplit_once(')')?.1;
    let mut fields = tail.split_ascii_whitespace();
    let utime = fields.nth(11)?.parse().ok()?;
    let stime = fields.next()?.parse().ok()?;
    let num_threads = fields.nth(4)?.parse().ok()?;
    let starttime = fields.nth(1)?.parse().ok()?;
    let vsize = fields.next()?.parse().ok()?;
    let rss = fields.next()?.parse().ok()?;
    Some(ProcStat {
        utime,
        stime,
        num_threads,
        starttime,
        vsize,
        rss,
    })
}

fn parse_btime(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

fn parse_limit_token(token: &str) -> Option<f64> {
    if token == "unlimited" {
        Some(u64::MAX as f64)
    } else {
        token.parse::<u64>().ok().map(|n| n as f64)
    }
}

fn parse_limits(limits: &str) -> Option<(f64, f64)> {
    let mut max_fds = None;
    let mut max_vmem = None;
    for line in limits.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            max_fds = rest
                .split_ascii_whitespace()
                .next()
                .and_then(parse_limit_token);
        } else if let Some(rest) = line.strip_prefix("Max address space") {
            max_vmem = rest
                .split_ascii_whitespace()
                .next()
                .and_then(parse_limit_token);
        }
    }
    Some((max_fds?, max_vmem?))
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
    let start = families.len();
    let mut sample = |name: &str, kind, help: &str, value| {
        let mut family = super::new_family(name, kind, help);
        let mut metric = Metric::new();
        super::set_metric_value(&mut metric, kind, value);
        family.metric.push(metric);
        families.push(family);
    };
    if let Some(stat) = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| parse_stat(&s))
    {
        let ticks = rustix::param::clock_ticks_per_second() as f64;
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
            stat.rss as f64 * rustix::param::page_size() as f64,
        );
        sample(
            "process_threads",
            GAUGE,
            "Number of OS threads in the process.",
            stat.num_threads as f64,
        );
        // Read btime on every scrape. Caching it can retain an old value
        // after a wall-clock adjustment.
        if let Some(btime) = fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_btime(&s))
        {
            sample(
                "process_start_time_seconds",
                GAUGE,
                "Start time of the process since unix epoch in seconds.",
                btime as f64 + stat.starttime as f64 / ticks,
            );
        }
    }
    if let Some((max_fds, max_vmem)) = fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|s| parse_limits(&s))
    {
        sample(
            "process_max_fds",
            GAUGE,
            "Maximum number of open file descriptors.",
            max_fds,
        );
        sample(
            "process_virtual_memory_max_bytes",
            GAUGE,
            "Maximum amount of virtual memory available in bytes.",
            max_vmem,
        );
    }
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
    fn parse_proc_stat_with_parens_in_comm() {
        let line = "42 (mosdns (v2)) S 1 42 42 0 -1 4194304 100 0 2 0 150 25 0 0 20 0 8 0 987654 104857600 4096 18446744073709551615\n";
        let parsed = parse_stat(line).unwrap();
        assert_eq!(parsed.utime, 150);
        assert_eq!(parsed.stime, 25);
        assert_eq!(parsed.num_threads, 8);
        assert_eq!(parsed.starttime, 987654);
        assert_eq!(parsed.vsize, 104857600);
        assert_eq!(parsed.rss, 4096);
    }

    #[test]
    fn parse_proc_btime_and_limits() {
        assert_eq!(
            parse_btime("cpu 1 2 3\nbtime 1700000000\nprocesses 9\n"),
            Some(1700000000)
        );
        assert_eq!(parse_btime("cpu 1 2 3\n"), None);

        let limits = "\
Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              unlimited            unlimited            seconds   \n\
Max open files            65536                1048576              files     \n\
Max address space         unlimited            unlimited            bytes     \n";
        assert_eq!(parse_limits(limits), Some((65536.0, u64::MAX as f64)));
    }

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
