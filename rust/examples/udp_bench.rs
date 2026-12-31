//! Local throughput check for examples/core.yaml. One or 32 UDP flows, 64 requests
//! per batch. A lost, invalid or duplicate answer invalidates the run.
use std::{
    io,
    net::UdpSocket,
    time::{Duration, Instant},
};

const BATCH: u16 = 64;
const BATCHES: u32 = 4000;
const WARMUP: u32 = 160;

#[derive(Clone, Copy)]
struct Fixture {
    kind: u8,
    body: &'static [u8],
}

const A: Fixture = Fixture {
    kind: 1,
    body: &[192, 0, 2, 1],
};
const TXT: Fixture = Fixture {
    kind: 16,
    body: b"\x03one\x03two\x05three",
};
// Keep the estimated size under 512 bytes even for the mixed case.
// 40 bytes through RDLENGTH + 1 length + 230 octets + 70 * 3 = 481.
const fn long_text(controls: usize) -> [u8; 231] {
    let mut body = [b'x'; 231];
    body[0] = 230;
    let mut i = 0;
    while i < controls {
        body[1 + i * 3] = (i % 32) as u8;
        i += 1;
    }
    body
}
const LONG_TXT: Fixture = Fixture {
    kind: 16,
    body: &long_text(0),
};
const MIXED_TXT: Fixture = Fixture {
    kind: 16,
    body: &long_text(70),
};
// SVCB and HTTPS are DNS record types. All fixtures use UDP transport.
const SVCB: Fixture = Fixture {
    kind: 64,
    body: b"\0\x01\0\0\0\0\x04\0\x01\0\x03\0\x01\0\x06\x02h2\x02h3\0\x03\0\x02\x01\xbb\0\x04\0\x04\xc0\0\x02\x01",
};
const HTTPS: Fixture = Fixture {
    kind: 65,
    body: b"\0\x01\x03Api\x04test\0\0\x01\0\x06\x02h2\x02h3\0\x02\0\0\0\x03\0\x02\x01\xbb",
};
const BINARY_ALPN: Fixture = Fixture {
    kind: 65,
    body: b"\0\x01\x03Api\x04test\0\0\x01\0\x06\x02\xff\x80\x02h3\0\x02\0\0\0\x03\0\x02\x01\xbb",
};
const SRV: Fixture = Fixture {
    kind: 33,
    body: b"\0\x01\0\x02\x01\xbb\x03App\x07example\0",
};
const NAPTR: Fixture = Fixture {
    kind: 35,
    body: b"\0\x01\0\x02\x01s\x07SIP+D2U\0\x04_sip\x04_udp\x07example\0",
};

fn run(
    sockets: &[UdpSocket],
    start: u32,
    batches: u32,
    forward: bool,
    fixture: Fixture,
    mut timings: Option<&mut Vec<u128>>,
) -> io::Result<()> {
    let mut query = *b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x05local\x04test\0\0\x01\0\x01";
    query[25] = fixture.kind;
    let mut reply = [0; 512];
    for batch in 0..batches {
        let started = timings.is_some().then(Instant::now);
        let base = (batch as u16).wrapping_mul(BATCH);
        for i in 0..BATCH {
            query[..2].copy_from_slice(&(base + i).to_be_bytes());
            if forward {
                // Vary the name as well as the ID so no in-flight requests merge.
                set_label(
                    &mut query,
                    (start + batch) * u32::from(BATCH) + u32::from(i),
                );
            }
            sockets[usize::from(i) % sockets.len()].send(&query)?;
        }
        let mut seen = 0u64;
        for j in 0..BATCH {
            let flow = usize::from(j) % sockets.len();
            let n = sockets[flow].recv(&mut reply)?;
            let fields = 10 + fixture.body.len();
            assert!(
                n == query.len() + 2 + fields || n == query.len() * 2 - 16 + fields,
                "unexpected response length {n}"
            );
            let i = u16::from_be_bytes([reply[0], reply[1]]).wrapping_sub(base);
            assert!(i < BATCH && seen & (1 << i) == 0, "unexpected response ID");
            assert_eq!(
                usize::from(i) % sockets.len(),
                flow,
                "unexpected response flow"
            );
            seen |= 1 << i;
            assert_eq!(&reply[2..12], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            if forward {
                set_label(
                    &mut query,
                    (start + batch) * u32::from(BATCH) + u32::from(i),
                );
            }
            assert_eq!(&reply[12..query.len()], &query[12..]);
            // Go may repeat the owner instead of using a compression pointer.
            let owner = &reply[query.len()..n - fields];
            assert!(
                owner == [192, 12] || owner == &query[12..query.len() - 4],
                "unexpected owner name"
            );
            let rr = &reply[n - fields..n];
            assert_eq!(&rr[..4], &[0, fixture.kind, 0, 1]);
            let ttl = u32::from_be_bytes(rr[4..8].try_into().unwrap());
            assert!(
                ttl == 300 || !forward && (1..=300).contains(&ttl),
                "unexpected TTL {ttl}"
            );
            assert_eq!(&rr[8..10], &(fixture.body.len() as u16).to_be_bytes());
            assert_eq!(&rr[10..], fixture.body);
        }
        if let (Some(t), Some(samples)) = (started, timings.as_deref_mut()) {
            samples.push(t.elapsed().as_nanos());
        }
    }
    Ok(())
}

fn set_label(query: &mut [u8], id: u32) {
    for (n, b) in query[13..18].iter_mut().enumerate() {
        *b = b'a' + ((id >> (n * 4)) & 15) as u8;
    }
}

fn upstream(socket: UdpSocket, count: u32, fixture: Fixture) -> io::Result<()> {
    let mut buf = [0; 512];
    let mut seen = vec![false; count as usize];
    for _ in 0..count {
        let (len, addr) = socket.recv_from(&mut buf)?;
        assert_eq!(len, 39);
        let ordinal = buf[13..18].iter().rev().fold(0usize, |n, &c| {
            assert!((b'a'..=b'p').contains(&c));
            (n << 4) | usize::from(c - b'a')
        });
        assert!(!seen[ordinal], "duplicate upstream query {ordinal}");
        seen[ordinal] = true;
        assert_eq!(&buf[18..24], b"\x04test\0");
        assert_eq!(&buf[24..28], &[0, fixture.kind, 0, 1]);
        buf[2] = 0x81;
        buf[7] = 1;
        buf[11] = 0;
        buf[28..38].copy_from_slice(&[192, 12, 0, fixture.kind, 0, 1, 0, 0, 1, 44]);
        buf[38..40].copy_from_slice(&(fixture.body.len() as u16).to_be_bytes());
        let end = 40 + fixture.body.len();
        buf[40..end].copy_from_slice(fixture.body);
        socket.send_to(&buf[..end], addr)?;
    }
    socket.set_read_timeout(Some(Duration::from_millis(50)))?;
    match socket.recv_from(&mut buf) {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        Err(e) => return Err(e),
        Ok(_) => panic!("extra upstream request"),
    }
    Ok(())
}

fn endpoint(key: &str, default: u16) -> io::Result<std::net::SocketAddrV4> {
    let port = match std::env::var(key) {
        Err(std::env::VarError::NotPresent) => default,
        value => value
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&n| n != 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {key}")))?,
    };
    Ok(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        port,
    ))
}

fn main() -> io::Result<()> {
    let (forward, flows, fixture) = match std::env::args().nth(1).as_deref() {
        None => (false, 1, A),
        Some("--forward") => (true, 1, A),
        Some("--forward-txt") => (true, 1, TXT),
        Some("--forward-txt-long") => (true, 1, LONG_TXT),
        Some("--forward-txt-mixed") => (true, 1, MIXED_TXT),
        Some("--forward-svcb") => (true, 1, SVCB),
        Some("--forward-https") => (true, 1, HTTPS),
        Some("--forward-alpn") => (true, 1, BINARY_ALPN),
        Some("--forward-srv") => (true, 1, SRV),
        Some("--forward-naptr") => (true, 1, NAPTR),
        Some("--forward-multi") => (true, 32, A),
        _ => panic!(
            "usage: udp_bench [--forward|--forward-multi|--forward-txt|--forward-txt-long|--forward-txt-mixed|--forward-srv|--forward-naptr|--forward-svcb|--forward-https|--forward-alpn]"
        ),
    };
    let batches = if forward { 1000 } else { BATCHES };
    let responder = if forward {
        let up = UdpSocket::bind(endpoint("MOSDNS_BENCH_UPSTREAM", 5301)?)?;
        up.set_read_timeout(Some(Duration::from_secs(3)))?;
        Some(std::thread::spawn(move || {
            upstream(up, (batches + WARMUP) * u32::from(BATCH), fixture)
        }))
    } else {
        None
    };
    let server = endpoint("MOSDNS_BENCH_PORT", 5353)?;
    let mut sockets = Vec::with_capacity(flows);
    for _ in 0..flows {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(server)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        sockets.push(socket);
    }
    run(&sockets, 0, WARMUP, forward, fixture, None)?;
    let mut timings = (std::env::var_os("MOSDNS_BENCH_JSON").is_some_and(|v| v == "1"))
        .then(|| Vec::with_capacity(batches as usize));
    let start = Instant::now();
    run(
        &sockets,
        WARMUP,
        batches,
        forward,
        fixture,
        timings.as_mut(),
    )?;
    let count = batches * u32::from(BATCH);
    let qps = f64::from(count) / start.elapsed().as_secs_f64();
    if let Some(thread) = responder {
        thread.join().unwrap()?;
    }
    for socket in sockets {
        socket.set_nonblocking(true)?;
        match socket.recv(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
            Ok(_) => panic!("extra queued reply"),
        }
    }
    if let Some(mut samples) = timings {
        samples.sort_unstable();
        let us =
            |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1] as f64 / 1000.;
        println!(
            "{}",
            serde_json::json!({"replies":count,"qps":qps.round() as u64,"batch_size":BATCH,"batch_p50_us":us(50),"batch_p99_us":us(99)})
        );
    } else {
        println!("{count} replies, {qps:.0} QPS");
    }
    Ok(())
}
