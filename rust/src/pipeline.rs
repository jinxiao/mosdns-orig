//! Bounded DNS-over-stream multiplexing. One connection task owns framing,
//! dispatches replies by ID and retires before any ID can be used twice.
use crate::forward::Fault;
use crate::{
    secure::Dot,
    wire::{Query, word},
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::{Instant, sleep_until, timeout, timeout_at},
};

const WIDTH: usize = 64;
static IDLE: Semaphore = Semaphore::const_new(256);

pub enum Dialer {
    Tcp(crate::dial::Dial),
    Tls(Box<Dot>),
}

type Exchange = Result<(Vec<u8>, Vec<u8>), Fault>;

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

    pub async fn exchange(&self, q: &Query<'_>, deadline: Instant) -> crate::forward::Exchange {
        let mut failure = Fault::Other;
        for _ in 0..3 {
            if Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            let mut reservation = self.reserve(q.upstream(), deadline);
            let result = (&mut reservation.receiver).await;
            if Instant::now() >= deadline {
                return Err(Fault::Timeout);
            }
            reservation.complete = true;
            match result {
                Ok(Ok((sent, data))) => return q.validate(&data, &sent).ok_or(Fault::Invalid),
                Ok(Err(fault)) if reservation.fresh => return Err(fault),
                Err(_) if reservation.fresh => return Err(Fault::Other),
                Ok(Err(fault)) => failure = fault,
                Err(_) => continue,
            }
        }
        Err(failure)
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
        mut rx: mpsc::Receiver<Job>,
        idle: Duration,
        state: (Arc<Semaphore>, Arc<Notify>),
    ) -> io::Result<()> {
        let error = match self {
            Self::Tcp(dial) => match connect(dial.connect(), &state).await {
                Ok(socket) => return serve(socket, rx, idle, state).await,
                Err(e) => e,
            },
            Self::Tls(tls) => match connect(tls.connect(), &state).await {
                Ok(socket) => return serve(socket, rx, idle, state).await,
                Err(e) => e,
            },
        };
        // Deliver only sanitized dial diagnostics to waiting requests.
        fail_queued(&mut rx, Fault::from(error)).await;
        Ok(())
    }
}

async fn frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Fault> {
    let len = reader.read_u16().await? as usize;
    if len < 12 {
        return Err(Fault::Invalid);
    }
    let mut buf = vec![0; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn fail_queued(rx: &mut mpsc::Receiver<Job>, fault: Fault) {
    rx.close();
    while let Some(job) = rx.recv().await {
        let _ = job.reply.send(Err(fault));
    }
}

async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    mut rx: mpsc::Receiver<Job>,
    idle: Duration,
    state: (Arc<Semaphore>, Arc<Notify>),
) -> io::Result<()> {
    let mut pending = HashMap::new();
    if let Err(fault) = pump(stream, &mut rx, idle, state, &mut pending).await {
        rx.close();
        for job in pending.into_values() {
            let _ = job.reply.send(Err(fault));
        }
        fail_queued(&mut rx, fault).await;
    }
    Ok(())
}

async fn pump(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    rx: &mut mpsc::Receiver<Job>,
    idle: Duration,
    (permits, notify): (Arc<Semaphore>, Arc<Notify>),
    pending: &mut HashMap<u16, Job>,
) -> Result<(), Fault> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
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
                            let _ = job.reply.send(Ok((job.data, data)));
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
                    let deadline = job.deadline;
                    pending.insert(word(&job.data, 0), job);
                    timeout_at(deadline, async {
                        writer.write_all(&frame_buf).await?;
                        writer.flush().await
                    }).await.map_err(|_| Fault::Timeout)??;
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
    async fn only_short_frames_are_invalid_dns() {
        assert!(matches!(
            frame(&mut &[0u8, 11][..]).await,
            Err(Fault::Invalid)
        ));
        assert!(matches!(
            Fault::from(io::Error::from(io::ErrorKind::InvalidData)),
            Fault::Connection(_)
        ));
    }

    #[tokio::test]
    async fn report_incomplete_frame_to_all_waiters() {
        let (stream, mut remote) = tokio::io::duplex(128);
        let (tx, rx) = mpsc::channel(4);
        let mut waiters = Vec::new();
        for id in 1..=2 {
            let (reply, receiver) = oneshot::channel();
            waiters.push(receiver);
            let mut data = vec![0; 12];
            data[1] = id;
            tx.send(Job {
                data,
                reply,
                deadline: Instant::now() + Duration::from_secs(2),
            })
            .await
            .unwrap();
        }
        let state = (Arc::new(Semaphore::new(0)), Arc::new(Notify::new()));
        let worker = tokio::spawn(serve(stream, rx, Duration::from_secs(1), state));
        remote.read_exact(&mut [0; 28]).await.unwrap();
        remote.write_all(&[0, 12, 0, 1]).await.unwrap();
        remote.shutdown().await.unwrap();
        for rx in waiters {
            assert!(matches!(
                rx.await.unwrap(),
                Err(Fault::Connection(io::ErrorKind::UnexpectedEof))
            ));
        }
        worker.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn retire_after_last_id_and_release_canceled_slots() {
        let pipeline = Pipeline::new(
            Dialer::Tcp(
                crate::dial::Dial::new(
                    "127.0.0.1",
                    1,
                    "tcp",
                    &Default::default(),
                    Default::default(),
                )
                .unwrap(),
            ),
            10,
        );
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
