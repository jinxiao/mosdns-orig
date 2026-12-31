//! Capture parent stacks at thread creation. Only the new thread can
//! confirm a successful spawn, so failed attempts never add to the count.
use backtrace::Frame;
use std::sync::{Mutex, OnceLock};

const MAX_STACKS: usize = 256;
const MAX_DEPTH: usize = 48;
const PREFIX: &str = "mosdns-block-";
static SITES: OnceLock<Mutex<Vec<Site>>> = OnceLock::new();

#[derive(Clone)]
pub struct Site {
    pub id: usize,
    pub role: &'static str,
    pub frames: Vec<Frame>,
    pub count: i64,
}

pub fn enable() {
    #[cfg(feature = "lock-profile")]
    crate::contention::enable();
    SITES.get_or_init(Default::default);
}

pub fn prepare(role: &'static str) -> Option<usize> {
    let sites = SITES.get()?;
    let mut frames = Vec::new();
    backtrace::trace(|frame| {
        if frame.ip().is_null() {
            return false;
        }
        frames.push(frame.clone());
        frames.len() < MAX_DEPTH
    });
    let mut sites = sites.lock().unwrap_or_else(|e| e.into_inner());
    let same = |site: &Site| {
        site.role == role
            && site
                .frames
                .iter()
                .map(Frame::ip)
                .eq(frames.iter().map(Frame::ip))
    };
    if let Some(id) = sites.iter().position(same) {
        return Some(id);
    }
    // Preserve counts past the cap without attributing new callers to
    // an unrelated stack. There are only three fixed role names.
    if sites.len() >= MAX_STACKS {
        if let Some(id) = sites
            .iter()
            .position(|s| s.role == role && s.frames.is_empty())
        {
            return Some(id);
        }
        frames = Vec::new();
    }
    let id = sites.len();
    sites.push(Site {
        id,
        role,
        frames,
        count: 0,
    });
    Some(id)
}

pub fn started(id: Option<usize>) {
    if let Some(id) = id
        && let Some(sites) = SITES.get()
    {
        let mut sites = sites.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(site) = sites.get_mut(id) {
            site.count = site.count.saturating_add(1);
        }
    }
}

pub fn configure(builder: &mut tokio::runtime::Builder) {
    if SITES.get().is_none() {
        return;
    }
    // On a current-thread runtime these hooks apply to the blocking pool.
    // Tokio chooses the name on the parent and calls on_thread_start on
    // the child. A shared site ID doesn't require a pending-spawn queue.
    builder
        .thread_name_fn(|| match prepare("blocking") {
            Some(id) => format!("{PREFIX}{id}"),
            None => "tokio-runtime-worker".to_owned(),
        })
        .on_thread_start(|| {
            started(
                std::thread::current()
                    .name()
                    .and_then(|s| s.strip_prefix(PREFIX)?.parse().ok()),
            );
        });
}

pub fn snapshot() -> Vec<Site> {
    let Some(sites) = SITES.get() else {
        return Vec::new();
    };
    sites
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|s| s.count > 0)
        .cloned()
        .collect()
}
