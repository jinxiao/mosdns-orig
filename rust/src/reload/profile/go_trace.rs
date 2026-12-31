//! Export Tokio counters as Go 1.22 trace v2 user annotations. Only the
//! blocking sampler has a scheduling lane (P0, G1). Worker task IDs group
//! observations, never inferred worker scheduling or GC events.
//! Wire reference: Go src/internal/trace/tracev2/events.go and batch.go.
use prost::encoding::encode_varint;
use std::{fmt::Write, time::Instant};

const BATCH: u8 = 1;
const STRINGS: u8 = 4;
const STRING: u8 = 5;
const FREQUENCY: u8 = 8;
const PROC_STOP: u8 = 11;
const PROC_STATUS: u8 = 13;
const GO_START: u8 = 16;
const GO_DESTROY: u8 = 17;
const GO_BLOCK: u8 = 20;
const GO_UNBLOCK: u8 = 21;
const GO_STATUS: u8 = 25;
const GO_LABEL: u8 = 39;
const TASK_BEGIN: u8 = 40;
const TASK_END: u8 = 41;
const LOG: u8 = 44;
const MAX_BATCH: usize = 64 * 1024;

fn record(buf: &mut Vec<u8>, kind: u8, args: &[u64]) {
    buf.push(kind);
    for &value in args {
        encode_varint(value, buf);
    }
}

// A single generation, with independent batches of strings and events.
// Each timed batch starts at the timestamp of the previous event.
fn batch(out: &mut Vec<u8>, tid: u64, base: u64, bytes: &[u8]) {
    record(out, BATCH, &[1, tid, base, bytes.len() as u64]);
    out.extend_from_slice(bytes);
}

pub(super) struct Trace {
    start: Instant,
    tid: u64,
    bytes: Vec<u8>,
    strings: Vec<u8>,
    events: Vec<u8>,
    base: u64,
    last: u64,
    seq: u64,
    string_id: u64,
    active: Vec<bool>,
    scratch: String,
    interval: u64,
    category: u64,
}

impl Trace {
    pub fn new(start: Instant, workers: usize) -> Self {
        let tid = rustix::thread::gettid().as_raw_nonzero().get() as u64;
        let mut bytes = b"go 1.22 trace\0\0\0".to_vec();
        let mut frequency = Vec::new();
        record(&mut frequency, FREQUENCY, &[1_000_000_000]);
        batch(&mut bytes, tid, 1, &frequency);
        let mut trace = Trace {
            start,
            tid,
            bytes,
            strings: vec![STRINGS],
            events: Vec::new(),
            base: 1,
            last: 1,
            seq: 0,
            string_id: 0,
            active: vec![false; workers],
            scratch: String::with_capacity(128),
            interval: 0,
            category: 0,
        };
        let label = trace.string("MosDNS Tokio sampler");
        trace.interval = trace.string("sampling interval");
        trace.category = trace.string("tokio");
        trace.event(PROC_STATUS, &[0, 1]); // P0 running
        trace.event(GO_STATUS, &[1, tid, 2]); // G1 running
        trace.event(GO_LABEL, &[label]);
        trace
    }

    fn string(&mut self, text: &str) -> u64 {
        // Two varints plus a tag. All strings are bounded counter labels
        // or decimal values, never caller-supplied data.
        if self.strings.len() + 21 + text.len() > MAX_BATCH {
            batch(&mut self.bytes, self.tid, 1, &self.strings);
            self.strings.clear();
            self.strings.push(STRINGS);
        }
        self.string_id += 1;
        record(
            &mut self.strings,
            STRING,
            &[self.string_id, text.len() as u64],
        );
        self.strings.extend_from_slice(text.as_bytes());
        self.string_id
    }

    fn event(&mut self, kind: u8, args: &[u64]) {
        if self.events.len() + 11 + 10 * args.len() > MAX_BATCH {
            batch(&mut self.bytes, self.tid, self.base, &self.events);
            self.events.clear();
            self.base = self.last;
        }
        let now = (self.start.elapsed().as_nanos() as u64).max(self.last + 1);
        self.events.push(kind);
        encode_varint(now - self.last, &mut self.events);
        self.last = now;
        for &arg in args {
            encode_varint(arg, &mut self.events);
        }
    }

    pub fn sample(&mut self, worker: usize, values: &[(&str, u128); 4]) {
        let task = worker as u64 + 1;
        if !self.active[worker] {
            self.active[worker] = true;
            let name = self.string(&format!("Tokio worker {worker}"));
            self.event(TASK_BEGIN, &[task, 0, name, 0]);
        }
        let mut message = std::mem::take(&mut self.scratch);
        message.clear();
        for (name, value) in values {
            if !message.is_empty() {
                message.push(' ');
            }
            write!(message, "{name}={value}").unwrap();
        }
        let value = self.string(&message);
        self.scratch = message;
        self.event(LOG, &[task, self.category, value, 0]);
    }

    pub fn pause(&mut self) {
        self.event(GO_BLOCK, &[self.interval, 0]);
    }

    pub fn resume(&mut self) {
        self.event(GO_UNBLOCK, &[1, self.seq + 1, 0]);
        self.seq += 2;
        self.event(GO_START, &[1, self.seq]);
    }

    pub fn finish(mut self) -> Vec<u8> {
        for worker in 0..self.active.len() {
            if self.active[worker] {
                self.event(TASK_END, &[worker as u64 + 1, 0]);
            }
        }
        self.event(GO_DESTROY, &[]);
        self.event(PROC_STOP, &[]);
        batch(&mut self.bytes, self.tid, 1, &self.strings);
        batch(&mut self.bytes, self.tid, self.base, &self.events);
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, process::Command};

    #[test]
    #[ignore = "requires Go trace reader"]
    fn many_worker_batches_against_go() {
        // Cross the 64 KiB limit of both timed events and string tables.
        let mut trace = Trace::new(Instant::now(), 256);
        for row in 0..96 {
            if row > 0 {
                trace.pause();
                trace.resume();
            }
            for worker in 0..256 {
                trace.sample(
                    worker,
                    &[
                        ("alive_tasks", worker as u128),
                        ("global_queue_depth", 0),
                        ("busy_us", row),
                        ("parks", row * 10),
                    ],
                );
            }
        }
        let bytes = trace.finish();
        assert!(bytes.len() > MAX_BATCH * 16);
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();
        let parsed = Command::new("go")
            .args(["tool", "trace", "-d=parsed"])
            .arg(file.path())
            .output()
            .unwrap();
        assert!(
            parsed.status.success(),
            "{}",
            String::from_utf8_lossy(&parsed.stderr)
        );
        let text = String::from_utf8(parsed.stdout).unwrap();
        assert_eq!(text.matches(" TaskBegin ").count(), 256);
        assert_eq!(text.matches(" TaskEnd ").count(), 256);
        assert_eq!(text.matches(" Log ").count(), 256 * 96);
        assert_eq!(text.matches("Running->Waiting").count(), 95);
        assert!(text.contains("alive_tasks=255 global_queue_depth=0 busy_us=95 parks=950"));
    }
}
