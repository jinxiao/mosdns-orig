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

fn run(sockets: &[UdpSocket], start: u32, batches: u32, forward: bool) -> io::Result<()> {
    let mut query = *b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x05local\x04test\0\0\x01\0\x01";
    let mut reply = [0; 512];
    for batch in 0..batches {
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
            assert!(
                n == query.len() + 16 || n == query.len() * 2 - 2,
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
            let owner = &reply[query.len()..n - 14];
            assert!(
                owner == [192, 12] || owner == &query[12..query.len() - 4],
                "unexpected owner name"
            );
            assert_eq!(&reply[n - 14..n - 10], &[0, 1, 0, 1]);
            let ttl = u32::from_be_bytes(reply[n - 10..n - 6].try_into().unwrap());
            assert!(
                ttl == 300 || !forward && (1..=300).contains(&ttl),
                "unexpected TTL {ttl}"
            );
            assert_eq!(&reply[n - 6..n], &[0, 4, 192, 0, 2, 1]);
        }
    }
    Ok(())
}

fn set_label(query: &mut [u8], id: u32) {
    for (n, b) in query[13..18].iter_mut().enumerate() {
        *b = b'a' + ((id >> (n * 4)) & 15) as u8;
    }
}

fn upstream(socket: UdpSocket, count: u32) -> io::Result<()> {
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
        assert_eq!(&buf[18..28], b"\x04test\0\0\x01\0\x01");
        buf[2] = 0x81;
        buf[7] = 1;
        buf[11] = 0;
        buf[28..44].copy_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
        socket.send_to(&buf[..44], addr)?;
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

fn main() -> io::Result<()> {
    let (forward, flows) = match std::env::args().nth(1).as_deref() {
        None => (false, 1),
        Some("--forward") => (true, 1),
        Some("--forward-multi") => (true, 32),
        _ => panic!("usage: udp_bench [--forward|--forward-multi]"),
    };
    let batches = if forward { 1000 } else { BATCHES };
    let responder = if forward {
        let up = UdpSocket::bind("127.0.0.1:5301")?;
        up.set_read_timeout(Some(Duration::from_secs(3)))?;
        Some(std::thread::spawn(move || {
            upstream(up, (batches + WARMUP) * u32::from(BATCH))
        }))
    } else {
        None
    };
    let mut sockets = Vec::with_capacity(flows);
    for _ in 0..flows {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect("127.0.0.1:5353")?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        sockets.push(socket);
    }
    run(&sockets, 0, WARMUP, forward)?;
    let start = Instant::now();
    run(&sockets, WARMUP, batches, forward)?;
    let count = batches * u32::from(BATCH);
    let qps = f64::from(count) / start.elapsed().as_secs_f64();
    if let Some(thread) = responder {
        thread.join().unwrap()?;
    }
    println!("{count} replies, {qps:.0} QPS");
    Ok(())
}
