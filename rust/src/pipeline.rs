//! Bounded DNS-over-stream multiplexing. One connection task owns framing,
//! dispatches replies by ID and retires before any ID can be used twice.
use crate::{
    secure::Dot,
    wire::{Query, word},
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout, timeout_at},
};

const WIDTH: usize = 64;
static IDLE: Semaphore = Semaphore::const_new(256);

pub enum Dialer {
    Tcp(SocketAddr),
    Tls(Box<Dot>),
}

type Exchange = (Vec<u8>, Vec<u8>);

struct Job {
    data: Vec<u8>,
    reply: oneshot::Sender<Exchange>,
    deadline: Instant,
}

struct Reservation {
    fresh: bool,
    deadline: Instant,
    receiver: oneshot::Receiver<Exchange>,
    slot: Option<OwnedSemaphorePermit>,
    notify: Arc<Notify>,
    complete: bool,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.complete {
            self.receiver.close();
            // Losing a race is not evidence of a broken connection.
            if Instant::now() >= self.deadline {
                self.slot.as_ref().unwrap().semaphore().close();
            }
            drop(self.slot.take());
            self.notify.notify_one();
        }
    }
}

struct Session {
    tx: mpsc::Sender<Job>,
    permits: Arc<Semaphore>,
    notify: Arc<Notify>,
    issued: u32,
    first_id: u16,
}

pub struct Pipeline {
    dialer: Arc<Dialer>,
    idle: Duration,
    sessions: Mutex<Vec<Session>>,
}

impl Pipeline {
    pub fn new(dialer: Dialer, idle: u32) -> Self {
        Self {
            dialer: Arc::new(dialer),
            idle: Duration::from_secs(if idle == 0 { 10 } else { idle.into() }),
            sessions: Mutex::default(),
        }
    }

    fn reserve(&self, mut data: Vec<u8>, deadline: Instant) -> Reservation {
        let mut sessions = self.sessions.lock().unwrap();
        sessions
            .retain(|s| !s.tx.is_closed() && !s.permits.is_closed() && s.issued <= u16::MAX as u32);
        let mut fresh = false;
        let (session, permit) = match sessions.iter_mut().find_map(|s| {
            if s.tx.capacity() == 0 {
                return None;
            }
            let permit = s.permits.clone().try_acquire_owned().ok()?;
            Some((s, permit))
        }) {
            Some(pair) => pair,
            None => {
                fresh = true;
                let (tx, rx) = mpsc::channel(WIDTH);
                let dialer = self.dialer.clone();
                let idle = self.idle;
                let permits = Arc::new(Semaphore::new(WIDTH));
                let slot = permits.clone().try_acquire_owned().unwrap();
                let notify = Arc::new(Notify::new());
                let state = (permits.clone(), notify.clone());
                tokio::spawn(async move {
                    let _ = dialer.run(rx, idle, state).await;
                });
                sessions.push(Session {
                    tx,
                    permits,
                    notify,
                    issued: 0,
                    first_id: word(&data, 0),
                });
                (sessions.last_mut().unwrap(), slot)
            }
        };
        let id = session.first_id.wrapping_add(session.issued as u16);
        session.issued += 1;
        data[..2].copy_from_slice(&id.to_be_bytes());
        let (reply, response) = oneshot::channel();
        // The permit covers the queue and the in-flight map together. An
        // idle-close race drops reply here and the caller can redial.
        let _ = session.tx.try_send(Job {
            data,
            reply,
            deadline,
        });
        Reservation {
            fresh,
            deadline,
            receiver: response,
            slot: Some(permit),
            notify: session.notify.clone(),
            complete: false,
        }
    }

    pub async fn exchange(&self, q: &Query<'_>, deadline: Instant) -> Option<crate::wire::Reply> {
        for _ in 0..3 {
            if Instant::now() >= deadline {
                return None;
            }
            let mut reservation = self.reserve(q.upstream(), deadline);
            let result = (&mut reservation.receiver).await;
            if Instant::now() >= deadline {
                return None;
            }
            reservation.complete = true;
            match result {
                Ok((sent, data)) => return q.validate(&data, &sent),
                Err(_) if reservation.fresh => return None,
                Err(_) => continue,
            }
        }
        None
    }
}

// Drop an in-progress dial when the last waiter leaves, even if the
// configured query deadline is shorter than the connection timeout.
async fn connect<T>(
    dial: impl Future<Output = io::Result<T>>,
    state: &(Arc<Semaphore>, Arc<Notify>),
) -> io::Result<T> {
    let dial = timeout(Duration::from_secs(5), dial);
    tokio::pin!(dial);
    loop {
        tokio::select! {
            result = &mut dial => return result?,
            _ = state.1.notified() => {
                if state.0.available_permits() == WIDTH {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
        }
    }
}

impl Dialer {
    async fn run(
        &self,
        rx: mpsc::Receiver<Job>,
        idle: Duration,
        state: (Arc<Semaphore>, Arc<Notify>),
    ) -> io::Result<()> {
        match self {
            Self::Tcp(addr) => {
                let socket = connect(TcpStream::connect(addr), &state).await?;
                socket.set_nodelay(true)?;
                serve(socket, rx, idle, state).await
            }
            Self::Tls(tls) => serve(connect(tls.connect(), &state).await?, rx, idle, state).await,
        }
    }
}

async fn frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = reader.read_u16().await? as usize;
    if len < 12 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    mut rx: mpsc::Receiver<Job>,
    idle: Duration,
    (permits, notify): (Arc<Semaphore>, Arc<Notify>),
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut pending = HashMap::<u16, Job>::new();
    let mut draining = false;
    let mut idle_until = Instant::now() + idle;
    let mut frame_buf = Vec::new();
    loop {
        // Keep the partially consumed frame across writes and timer events.
        let read = frame(&mut reader);
        tokio::pin!(read);
        loop {
            let mut wake = Instant::now() + Duration::from_secs(10);
            pending.retain(|_, job| {
                if job.reply.is_closed() {
                    return false;
                }
                wake = wake.min(job.deadline);
                true
            });
            let mut idle_slot = None;
            if pending.is_empty() {
                if draining || (permits.is_closed() && rx.is_empty()) {
                    return Ok(());
                }
                wake = idle_until;
                if rx.is_empty() {
                    let Ok(permit) = IDLE.try_acquire() else {
                        return Ok(());
                    };
                    idle_slot = Some(permit);
                }
            }
            tokio::select! {
                _ = notify.notified() => continue,
                result = &mut read => {
                    let data = result?;
                    if let Some(job) = pending.remove(&word(&data, 0)) {
                        if Instant::now() < job.deadline {
                            let _ = job.reply.send((job.data, data));
                        } else if !job.reply.is_closed() {
                            permits.close();
                        }
                        idle_until = Instant::now() + idle;
                    }
                    break;
                }
                job = rx.recv(), if !draining => {
                    drop(idle_slot);
                    let Some(job) = job else { draining = true; continue; };
                    if job.reply.is_closed() { continue; }
                    if Instant::now() >= job.deadline { permits.close(); continue; }
                    frame_buf.clear();
                    frame_buf.extend_from_slice(&(job.data.len() as u16).to_be_bytes());
                    frame_buf.extend_from_slice(&job.data);
                    timeout_at(job.deadline, async {
                        writer.write_all(&frame_buf).await?;
                        writer.flush().await
                    }).await??;
                    pending.insert(word(&job.data, 0), job);
                    idle_until = Instant::now() + idle;
                }
                _ = sleep_until(wake) => {
                    if pending.is_empty() { return Ok(()); }
                    // A timed-out ID is never reused. Its late reply cannot
                    // be mistaken for a more recent query.
                    let now = Instant::now();
                    pending.retain(|_, job| {
                        if job.reply.is_closed() { return false; }
                        if job.deadline <= now { permits.close(); return false; }
                        true
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retire_after_last_id_and_release_canceled_slots() {
        let pipeline = Pipeline::new(Dialer::Tcp("127.0.0.1:1".parse().unwrap()), 10);
        let end = Instant::now() + Duration::from_secs(1);
        let first = pipeline.reserve(vec![0, 3], end);
        let slots = first.slot.as_ref().unwrap().semaphore().clone();
        assert_eq!(slots.available_permits(), WIDTH - 1);
        drop(first);
        assert_eq!(slots.available_permits(), WIDTH);
        assert!(!slots.is_closed());
        pipeline.sessions.lock().unwrap()[0].issued = 65535;
        assert!(!pipeline.reserve(vec![0, 3], end).fresh);
        assert!(pipeline.reserve(vec![0, 3], end).fresh);
    }
}
