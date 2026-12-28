//! Stage HTTP transfers in anonymous files. Keep compression and cache
//! maintenance off the DNS workers, including for cancelled requests.
use super::Cache;
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};

use http_body_util::BodyExt;
use std::{
    collections::HashMap,
    io::{BufReader, Seek},
    sync::Arc,
    time::Duration,
};
use tokio::{fs::File, io::AsyncWriteExt, sync::Semaphore};
use tokio_util::io::ReaderStream;

pub type ReverseRoutes = HashMap<String, Arc<crate::reverse::Reverse>>;
pub type Caches = HashMap<String, Arc<Cache>>;
const ERROR: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const MAX_TRANSFER: u64 = 512 << 20;
const MAX_DECODED: u64 = 4 << 30;

struct Api {
    reverse: ReverseRoutes,
    caches: Caches,
    transfers: Arc<Semaphore>,
}

impl Api {
    fn cache(&self, tag: &str) -> Result<Arc<Cache>, StatusCode> {
        self.caches.get(tag).cloned().ok_or(StatusCode::NOT_FOUND)
    }
    fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
        self.transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub fn router(caches: Caches, reverse: ReverseRoutes) -> Router {
    Router::new()
        .route("/plugins/{*path}", any(handle))
        .with_state(Arc::new(Api {
            caches,
            reverse,
            transfers: Arc::new(Semaphore::new(2)),
        }))
}

async fn handle(
    Path(path): Path<String>,
    State(api): State<Arc<Api>>,
    method: Method,
    uri: axum::http::Uri,
    body: Body,
) -> Result<Response, StatusCode> {
    if let Some(reverse) = api.reverse.get(path.strip_suffix('/').unwrap_or(&path)) {
        if method != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        return reverse.http(&uri).map(IntoResponse::into_response);
    }
    let (tag, action) = path.rsplit_once('/').ok_or(StatusCode::NOT_FOUND)?;
    let cache = api.cache(tag)?;
    // Do not dispatch HEAD to GET, which would flush a live cache.
    match (action, method) {
        ("flush", Method::GET) => flush(cache, api).await.map(IntoResponse::into_response),
        ("dump", Method::GET) => export(cache, api).await,
        ("load_dump", Method::POST) => import(cache, api, body)
            .await
            .map(IntoResponse::into_response),
        ("flush" | "dump" | "load_dump", _) => Err(StatusCode::METHOD_NOT_ALLOWED),
        _ => Err(StatusCode::NOT_FOUND),
    }
}

async fn flush(cache: Arc<Cache>, api: Arc<Api>) -> Result<(), StatusCode> {
    let permit = api.permit()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        for shard in &cache.shards {
            let mut old = lru::LruCache::unbounded();
            {
                let mut locked = shard.lock().unwrap();
                old.resize(locked.cap());
                std::mem::swap(&mut old, &mut locked);
            }
        }
    })
    .await
    .map_err(|_| ERROR)
}

async fn export(cache: Arc<Cache>, api: Arc<Api>) -> Result<Response, StatusCode> {
    let permit = api.permit()?;
    let (file, size, permit) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let mut file = tempfile::tempfile()?;
        cache.write_dump(super::dump::Limited(&mut file, MAX_TRANSFER), MAX_DECODED)?;
        let size = file.stream_position()?;
        file.rewind()?;
        Ok((file, size, permit))
    })
    .await
    .map_err(|_| ERROR)?
    .map_err(|_| ERROR)?;
    let body = download(file, permit, Duration::from_secs(120));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &size.to_string()),
        ],
        body,
    )
        .into_response())
}

async fn import(cache: Arc<Cache>, api: Arc<Api>, mut body: Body) -> Result<(), StatusCode> {
    let permit = api.permit()?;
    let file = tokio::task::spawn_blocking(tempfile::tempfile)
        .await
        .map_err(|_| ERROR)?
        .map_err(|_| ERROR)?;
    let mut file = File::from_std(file);
    let mut total = 0u64;
    tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(frame) = body.frame().await {
            if let Ok(bytes) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() {
                total += bytes.len() as u64;
                if total > MAX_TRANSFER {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                file.write_all(&bytes).await.map_err(|_| ERROR)?;
            }
        }
        file.flush().await.map_err(|_| ERROR)
    })
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    let mut file = file.into_std().await;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        file.rewind().map_err(|_| ERROR)?;
        cache
            .read_dump(BufReader::new(file), MAX_DECODED + 1)
            .map_err(|_| StatusCode::BAD_REQUEST)
    })
    .await
    .map_err(|_| ERROR)?
}

fn download(
    file: std::fs::File,
    permit: tokio::sync::OwnedSemaphorePermit,
    timeout: Duration,
) -> Body {
    let (reader, mut writer) = tokio::io::duplex(64 * 1024);
    // The consumer may stop polling the body. A separate task owns the
    // deadline, file and permit. Content-Length exposes a timeout as EOF.
    tokio::spawn(async move {
        let _permit = permit;
        let mut file = File::from_std(file);
        let _ = tokio::time::timeout(timeout, tokio::io::copy(&mut file, &mut writer)).await;
    });
    Body::from_stream(ReaderStream::new(reader))
}

#[tokio::test]
async fn stalled_download_releases_permit() {
    let sem = Arc::new(Semaphore::new(1));
    let permit = sem.clone().try_acquire_owned().unwrap();
    let file = tempfile::tempfile().unwrap();
    file.set_len(256 * 1024).unwrap();
    let body = download(file, permit, Duration::from_millis(20));
    let _released = tokio::time::timeout(Duration::from_secs(2), sem.acquire())
        .await
        .unwrap()
        .unwrap();
    drop(body);
}
