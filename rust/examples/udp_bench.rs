//! Local throughput check for examples/core.yaml. One UDP flow, 64 requests
//! per batch. A lost, invalid or duplicate answer invalidates the run.
use std::{
    io,
    net::UdpSocket,
    time::{Duration, Instant},
};

const BATCH: u16 = 64;
const BATCHES: u32 = 4000;

fn run(socket: &UdpSocket, batches: u32) -> io::Result<()> {
    let mut query = *b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x05local\x04test\0\0\x01\0\x01";
    let mut reply = [0; 512];
    for batch in 0..batches {
        let base = (batch as u16).wrapping_mul(BATCH);
        for i in 0..BATCH {
            query[..2].copy_from_slice(&(base + i).to_be_bytes());
            socket.send(&query)?;
        }
        let mut seen = 0u64;
        for _ in 0..BATCH {
            let n = socket.recv(&mut reply)?;
            assert_eq!(n, query.len() + 16);
            let i = u16::from_be_bytes([reply[0], reply[1]]).wrapping_sub(base);
            assert!(i < BATCH && seen & (1 << i) == 0, "unexpected response ID");
            seen |= 1 << i;
            assert_eq!(&reply[2..8], &[0x81, 0, 0, 1, 0, 1]);
            assert_eq!(&reply[12..query.len()], &query[12..]);
            assert_eq!(&reply[n - 4..n], &[192, 0, 2, 1]);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect("127.0.0.1:5353")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    run(&socket, 160)?;
    let start = Instant::now();
    run(&socket, BATCHES)?;
    let count = BATCHES * u32::from(BATCH);
    let qps = f64::from(count) / start.elapsed().as_secs_f64();
    println!("{count} replies, {qps:.0} QPS");
    Ok(())
}
