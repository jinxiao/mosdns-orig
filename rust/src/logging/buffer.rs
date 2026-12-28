//! Double buffering: producers fill the next batch while one writer owns
//! the output. Backpressure bounds memory without dropping log records.
use super::Sink;
use std::{
    io::{self, Write},
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Pending {
    data: Vec<u8>,
    closed: bool,
    ready: bool,
}

#[derive(Default)]
struct Queue {
    batch: Mutex<Pending>,
    change: Condvar,
}

// A failed writer must release producers even while unwinding.
struct Exit(Arc<Queue>);
impl Drop for Exit {
    fn drop(&mut self) {
        self.0
            .batch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.0.change.notify_all();
    }
}

pub struct Buffer {
    size: usize,
    queue: Arc<Queue>,
    writer: Option<JoinHandle<io::Result<()>>>,
}

impl Buffer {
    pub fn new(mut sink: Sink, size: usize, interval: Duration) -> io::Result<Self> {
        let queue = Arc::new(Queue::default());
        let input = queue.clone();
        let site = crate::thread_profile::prepare("log-output");
        let writer = thread::Builder::new()
            .name("log-output".into())
            .spawn(move || {
                crate::thread_profile::started(site);
                let _exit = Exit(input.clone());
                let mut spare = Vec::with_capacity(size);
                let mut error = None;
                loop {
                    let mut pending = input.batch.lock().unwrap();
                    while pending.data.is_empty() && !pending.closed {
                        pending = input.change.wait(pending).unwrap();
                    }
                    if !pending.ready && !pending.closed {
                        let start = Instant::now();
                        while !pending.ready && !pending.closed {
                            let left = interval.saturating_sub(start.elapsed());
                            if left.is_zero() {
                                break;
                            }
                            pending = input.change.wait_timeout(pending, left).unwrap().0;
                        }
                    }
                    let stop = pending.closed;
                    std::mem::swap(&mut spare, &mut pending.data);
                    pending.ready = false;
                    input.change.notify_all();
                    drop(pending);
                    if !spare.is_empty()
                        && let Err(e) = sink.write_all(&spare)
                        && error.is_none()
                    {
                        let _ = writeln!(io::stderr(), "buffered log write failed: {e}");
                        error = Some(e);
                    }
                    if stop {
                        sink.flush()?;
                        return error.map_or(Ok(()), Err);
                    }
                    spare.clear();
                    if spare.capacity() > size {
                        spare = Vec::with_capacity(size);
                    }
                }
            })?;
        Ok(Self {
            size,
            queue,
            writer: Some(writer),
        })
    }

    pub fn push(&self, bytes: &[u8]) {
        let mut pending = self.queue.batch.lock().unwrap_or_else(|e| e.into_inner());
        while !pending.closed
            && !pending.data.is_empty()
            && pending.data.len() + bytes.len() > self.size
        {
            pending.ready = true;
            self.queue.change.notify_all();
            pending = self
                .queue
                .change
                .wait(pending)
                .unwrap_or_else(|e| e.into_inner());
        }
        if pending.closed {
            return;
        }
        let first = pending.data.is_empty();
        pending.data.extend_from_slice(bytes);
        pending.ready |= pending.data.len() >= self.size / 2;
        if first || pending.ready {
            self.queue.change.notify_all();
        }
    }

    pub fn close(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.take() {
            self.queue
                .batch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .closed = true;
            self.queue.change.notify_all();
            writer
                .join()
                .map_err(|_| io::Error::other("log writer panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_exit_releases_blocked_producers() {
        struct Failed;
        impl Write for Failed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                panic!("writer stopped")
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut buffer = Buffer::new(Box::new(Failed), 2, Duration::from_secs(5)).unwrap();
        buffer.push(b"ab");
        buffer.push(b"cd");
        buffer.push(b"ef");
        assert!(buffer.close().is_err());
    }
}
