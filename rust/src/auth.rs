//! Unified management API authentication, API tokens, sessions, and
//! persistent single-admin user store.
use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::{
    constant_time::verify_slices_are_equal,
    digest::{self, SHA256},
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use axum::{
    Router,
    body::to_bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    io::Write as _,
    num::NonZeroU32,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_AUTH_FILE: &str = "mosdns-auth.json";
const DEFAULT_SESSION_TTL_HOURS: u64 = 168;
const SESSION_COOKIE_NAME: &str = "mosdns_session";
const MAX_SESSIONS: usize = 256;
const MAX_JSON_BODY: usize = 16 * 1024;
const PBKDF2_ITERATIONS: u32 = 100_000;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const PBKDF2_SCHEME: &str = "pbkdf2_sha256";
const TOKEN_PREFIX: &str = "mosdns_";

fn default_admin_scope() -> Scope {
    Scope::Admin
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    #[default]
    Admin,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Permissions {
    pub protect_metrics: bool,
    pub protect_plugins: bool,
    pub protect_status: bool,
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            protect_metrics: false,
            protect_plugins: true,
            protect_status: true,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticToken {
    #[serde(default)]
    pub name: String,
    pub token: String,
    #[serde(default = "default_admin_scope")]
    pub scope: Scope,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub file: String,
    pub token: String,
    pub tokens: Vec<StaticToken>,
    pub session_ttl_hours: u64,
    pub protect_metrics: Option<bool>,
    pub protect_plugins: Option<bool>,
    pub protect_status: Option<bool>,
}

impl Config {
    pub fn is_enabled(&self) -> bool {
        self.enabled || !self.token.is_empty() || !self.tokens.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AdminUser {
    username: String,
    password_hash: String,
    created_at: u64,
    updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredToken {
    id: String,
    name: String,
    prefix: String,
    hash: String,
    scope: Scope,
    created_at: u64,
    last_used_at: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedStore {
    admin: Option<AdminUser>,
    tokens: Vec<StoredToken>,
    permissions: Permissions,
}

#[derive(Clone)]
struct StaticTokenEntry {
    name: String,
    hash: [u8; 32],
    scope: Scope,
}

#[derive(Clone)]
struct Session {
    username: String,
    scope: Scope,
    expires_at: u64,
}

#[derive(Clone, Debug)]
struct AuthIdentity {
    auth_type: &'static str,
    username: String,
    scope: Scope,
    session_key: Option<[u8; 32]>,
}

pub struct Auth {
    file: PathBuf,
    session_ttl_secs: u64,
    static_tokens: Vec<StaticTokenEntry>,
    store: Mutex<PersistedStore>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Required {
    Public,
    Read,
    Admin,
}

#[derive(Serialize)]
struct TokenItemResponse {
    id: String,
    name: String,
    prefix: String,
    scope: Scope,
    created_at: u64,
    last_used_at: Option<u64>,
    readonly: bool,
}

impl From<&StoredToken> for TokenItemResponse {
    fn from(t: &StoredToken) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            prefix: t.prefix.clone(),
            scope: t.scope,
            created_at: t.created_at,
            last_used_at: t.last_used_at,
            readonly: false,
        }
    }
}

#[derive(Serialize)]
struct StaticTokenItemResponse {
    name: String,
    scope: Scope,
    readonly: bool,
}

#[derive(Deserialize)]
struct SetupRequest {
    username: String,
    password: String,
    #[serde(default)]
    create_initial_token: bool,
    #[serde(default)]
    initial_token_name: Option<String>,
    #[serde(default)]
    permissions: Option<Permissions>,
}

#[derive(Serialize)]
struct SetupResponse {
    username: String,
    permissions: Permissions,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_item: Option<TokenItemResponse>,
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Deserialize)]
struct PasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
struct PermissionsUpdate {
    protect_metrics: Option<bool>,
    protect_plugins: Option<bool>,
    protect_status: Option<bool>,
}

#[derive(Deserialize)]
struct CreateTokenRequest {
    name: String,
    #[serde(default = "default_admin_scope")]
    scope: Scope,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    Ok(buf)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD
        .decode(s)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(s))
        .ok()
}

fn hash_password(password: &str) -> Result<String> {
    let salt = random_bytes::<16>()?;
    let mut derived = [0u8; 32];
    let iterations = NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &mut derived,
    );
    let b64_salt = general_purpose::STANDARD.encode(salt);
    let b64_hash = general_purpose::STANDARD.encode(derived);
    Ok(format!(
        "{PBKDF2_SCHEME}${PBKDF2_ITERATIONS}${b64_salt}${b64_hash}"
    ))
}

fn parse_password_hash(encoded: &str) -> Option<(NonZeroU32, Vec<u8>, Vec<u8>)> {
    let mut parts = encoded.split('$');
    let scheme = parts.next()?;
    let iters_str = parts.next()?;
    let salt_b64 = parts.next()?;
    let hash_b64 = parts.next()?;
    if parts.next().is_some() || scheme != PBKDF2_SCHEME {
        return None;
    }
    let iters_val: u32 = iters_str.parse().ok()?;
    if iters_val == 0 || iters_val > MAX_PBKDF2_ITERATIONS {
        return None;
    }
    let iterations = NonZeroU32::new(iters_val)?;
    let salt = decode_b64(salt_b64)?;
    let expected = decode_b64(hash_b64)?;
    if salt.is_empty() || expected.is_empty() {
        return None;
    }
    Some((iterations, salt, expected))
}

fn verify_password(password: &str, encoded: &str) -> bool {
    let Some((iterations, salt, expected)) = parse_password_hash(encoded) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

fn generate_api_token(name: String, scope: Scope, now: u64) -> Result<(String, StoredToken)> {
    let raw_bytes = random_bytes::<32>()?;
    let raw = format!(
        "{TOKEN_PREFIX}{}",
        general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes)
    );
    let id = hex_encode(&random_bytes::<16>()?);
    let prefix: String = raw.chars().take(14).collect();
    let hash = hex_encode(&sha256(raw.as_bytes()));
    let stored = StoredToken {
        id,
        name,
        prefix,
        hash,
        scope,
        created_at: now,
        last_used_at: None,
    };
    Ok((raw, stored))
}

fn persist_store(path: &FsPath, store: &PersistedStore) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => FsPath::new("."),
    };
    if parent != FsPath::new(".") {
        fs::create_dir_all(parent)
            .with_context(|| format!("create auth store directory {}", parent.display()))?;
    }
    let mut data = serde_json::to_vec_pretty(store).context("serialize auth store")?;
    data.push(b'\n');

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary auth file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .context("set auth store permissions to 0600")?;
    }
    tmp.write_all(&data).context("write auth store")?;
    tmp.as_file().sync_all().context("sync auth store")?;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("persist auth store {}: {}", path.display(), e.error))?;
    Ok(())
}

fn validate_label(raw: &str, field: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len == 0 || len > 64 || trimmed.chars().any(char::is_control) {
        return Err(match field {
            "username" => "username must be 1 to 64 printable characters",
            _ => "name must be 1 to 64 printable characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_password(password: &str) -> Result<(), &'static str> {
    let len = password.chars().count();
    if !(8..=128).contains(&len) {
        return Err("password must be 8 to 128 characters");
    }
    Ok(())
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        value.to_string(),
    )
        .into_response()
}

fn json_serialize<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_string(value) {
        Ok(body) => (status, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(_) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "serialization error"}),
        ),
    }
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_response(status, json!({"error": message}))
}

fn is_auth_path(path: &str) -> bool {
    path == "/api/auth" || path.starts_with("/api/auth/")
}

fn apply_auth_security_headers(resp: &mut Response) {
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn is_public(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (
            &Method::GET,
            "/" | "/status"
                | "/status/"
                | "/status/style.css"
                | "/status/app.js"
                | "/status/flow.js"
                | "/status/auth.js"
                | "/status/cache.js"
                | "/api/auth/status",
        ) | (
            &Method::POST,
            "/api/auth/setup" | "/api/auth/login" | "/api/auth/logout"
        )
    )
}

fn required_access(method: &Method, path: &str, perms: &Permissions) -> Required {
    if is_public(method, path) {
        return Required::Public;
    }
    if is_auth_path(path) {
        return Required::Admin;
    }
    if path == "/metrics" {
        return if perms.protect_metrics {
            Required::Read
        } else {
            Required::Public
        };
    }
    if path == "/status" || path.starts_with("/status/") {
        return if perms.protect_status {
            Required::Read
        } else {
            Required::Public
        };
    }
    if path == "/api/caches" || path.starts_with("/api/caches/") {
        if !perms.protect_plugins {
            return Required::Public;
        }
        return if method == Method::GET || method == Method::HEAD {
            Required::Read
        } else {
            Required::Admin
        };
    }
    if path == "/plugins" || path.starts_with("/plugins/") {
        if !perms.protect_plugins {
            return Required::Public;
        }
        let trimmed = path.trim_end_matches('/');
        if trimmed.ends_with("/flush")
            || trimmed.ends_with("/load_dump")
            || trimmed.ends_with("/reload")
            || method != Method::GET
        {
            return Required::Admin;
        }
        return Required::Read;
    }
    Required::Admin
}

fn extract_bearer_or_api_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION)
        && let Ok(raw) = auth.to_str()
    {
        let trimmed = raw.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let token = trimmed[7..].trim();
            return Some(token);
        }
    }
    if let Some(tok) = headers.get("x-api-token")
        && let Ok(raw) = tok.to_str()
    {
        return Some(raw.trim());
    }
    None
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            if k.trim() == SESSION_COOKIE_NAME {
                let sid = v.trim();
                if !sid.is_empty() {
                    return Some(sid.to_owned());
                }
            }
        }
    }
    None
}

fn set_session_cookie(resp: &mut Response, sid: &str, max_age_secs: u64) {
    let val = format!(
        "{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
    );
    if let Ok(hv) = HeaderValue::from_str(&val) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

fn clear_session_cookie(resp: &mut Response) {
    resp.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static("mosdns_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
}

async fn parse_json_body<T: for<'de> Deserialize<'de>>(req: Request) -> Result<T, Response> {
    let bytes = to_bytes(req.into_body(), MAX_JSON_BODY)
        .await
        .map_err(|_| error_response(StatusCode::BAD_REQUEST, "invalid request body"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| error_response(StatusCode::BAD_REQUEST, "invalid JSON payload"))
}

impl Auth {
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let mut static_tokens = Vec::new();
        if !cfg.token.is_empty() {
            ensure!(
                !cfg.token.trim().is_empty(),
                "api.auth.token must not be whitespace-only"
            );
            static_tokens.push(StaticTokenEntry {
                name: "config".to_owned(),
                hash: sha256(cfg.token.as_bytes()),
                scope: Scope::Admin,
            });
        }
        for (idx, st) in cfg.tokens.iter().enumerate() {
            ensure!(
                !st.token.trim().is_empty(),
                "api.auth.tokens[{idx}].token must not be empty"
            );
            let name = if st.name.trim().is_empty() {
                format!("static-{}", idx + 1)
            } else {
                st.name.trim().to_owned()
            };
            static_tokens.push(StaticTokenEntry {
                name,
                hash: sha256(st.token.as_bytes()),
                scope: st.scope,
            });
        }

        let file = if cfg.file.trim().is_empty() {
            PathBuf::from(DEFAULT_AUTH_FILE)
        } else {
            PathBuf::from(cfg.file.trim())
        };

        let mut default_perms = Permissions::default();
        if let Some(v) = cfg.protect_metrics {
            default_perms.protect_metrics = v;
        }
        if let Some(v) = cfg.protect_plugins {
            default_perms.protect_plugins = v;
        }
        if let Some(v) = cfg.protect_status {
            default_perms.protect_status = v;
        }

        let store = match fs::read(&file) {
            Ok(bytes) => {
                let loaded: PersistedStore = serde_json::from_slice(&bytes)
                    .with_context(|| format!("parse auth store {}", file.display()))?;
                if let Some(admin) = &loaded.admin {
                    ensure!(
                        parse_password_hash(&admin.password_hash).is_some(),
                        "invalid admin password hash in {}",
                        file.display()
                    );
                }
                for tok in &loaded.tokens {
                    ensure!(
                        hex_decode_32(&tok.hash).is_some(),
                        "invalid stored token hash in {}",
                        file.display()
                    );
                }
                loaded
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => PersistedStore {
                admin: None,
                tokens: Vec::new(),
                permissions: default_perms,
            },
            Err(err) => {
                bail!("read auth store {}: {err}", file.display());
            }
        };

        let ttl_hours = if cfg.session_ttl_hours == 0 {
            DEFAULT_SESSION_TTL_HOURS
        } else {
            cfg.session_ttl_hours
        };

        Ok(Arc::new(Self {
            file,
            session_ttl_secs: ttl_hours.saturating_mul(3600),
            static_tokens,
            store: Mutex::new(store),
            sessions: Mutex::new(HashMap::new()),
        }))
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/auth/status", get(handle_status))
            .route("/api/auth/setup", post(handle_setup))
            .route("/api/auth/login", post(handle_login))
            .route("/api/auth/logout", post(handle_logout))
            .route("/api/auth/password", post(handle_password))
            .route(
                "/api/auth/permissions",
                get(handle_get_permissions).put(handle_put_permissions),
            )
            .route(
                "/api/auth/tokens",
                get(handle_list_tokens).post(handle_create_token),
            )
            .route("/api/auth/tokens/{id}", delete(handle_delete_token))
            .with_state(self)
    }

    fn verify_token(&self, token: &str) -> Option<(String, Scope)> {
        if token.is_empty() {
            return None;
        }
        let digest = sha256(token.as_bytes());
        for st in &self.static_tokens {
            if verify_slices_are_equal(&digest, &st.hash).is_ok() {
                return Some((st.name.clone(), st.scope));
            }
        }
        let mut store = self.store.lock().unwrap();
        let now = unix_now();
        let fallback_user = store
            .admin
            .as_ref()
            .map(|a| a.username.clone())
            .unwrap_or_else(|| "token".to_owned());
        for tok in &mut store.tokens {
            if let Some(expected) = hex_decode_32(&tok.hash)
                && verify_slices_are_equal(&digest, &expected).is_ok()
            {
                tok.last_used_at = Some(now);
                let name = if tok.name.is_empty() {
                    fallback_user
                } else {
                    tok.name.clone()
                };
                return Some((name, tok.scope));
            }
        }
        None
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<AuthIdentity> {
        if let Some(token) = extract_bearer_or_api_token(headers) {
            return self
                .verify_token(token)
                .map(|(username, scope)| AuthIdentity {
                    auth_type: "token",
                    username,
                    scope,
                    session_key: None,
                });
        }
        let sid = extract_session_cookie(headers)?;
        let key = sha256(sid.as_bytes());
        let now = unix_now();
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get(&key) {
            if session.expires_at > now {
                return Some(AuthIdentity {
                    auth_type: "session",
                    username: session.username.clone(),
                    scope: session.scope,
                    session_key: Some(key),
                });
            }
            sessions.remove(&key);
        }
        None
    }

    fn create_session(&self, username: String, scope: Scope) -> Result<String> {
        let sid = general_purpose::URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let key = sha256(sid.as_bytes());
        let now = unix_now();
        let expires_at = now.saturating_add(self.session_ttl_secs);
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| s.expires_at > now);
        while sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_at)
                .map(|(k, _)| *k)
            {
                sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        sessions.insert(
            key,
            Session {
                username,
                scope,
                expires_at,
            },
        );
        Ok(sid)
    }

    fn revoke_session(&self, sid: &str) {
        let key = sha256(sid.as_bytes());
        self.sessions.lock().unwrap().remove(&key);
    }

    fn revoke_other_sessions(&self, keep: Option<[u8; 32]>) {
        let mut sessions = self.sessions.lock().unwrap();
        match keep {
            Some(key) => sessions.retain(|k, _| *k == key),
            None => sessions.clear(),
        }
    }

    fn permissions_and_init(&self) -> (Permissions, bool) {
        let store = self.store.lock().unwrap();
        (store.permissions.clone(), store.admin.is_some())
    }
}

pub fn disabled_status_router() -> Router {
    Router::new().route(
        "/api/auth/status",
        get(|| async {
            let mut resp = json_response(
                StatusCode::OK,
                json!({
                    "enabled": false,
                    "initialized": false,
                    "authenticated": true,
                    "auth_type": "none",
                    "username": null,
                    "scope": "admin",
                    "permissions": {
                        "protect_metrics": false,
                        "protect_plugins": false,
                        "protect_status": false
                    },
                    "static_tokens_count": 0
                }),
            );
            apply_auth_security_headers(&mut resp);
            resp
        }),
    )
}

pub async fn enforce(State(auth): State<Arc<Auth>>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let auth_route = is_auth_path(&path);
    let (perms, initialized) = auth.permissions_and_init();
    let required = required_access(&method, &path, &perms);

    if required != Required::Public {
        let Some(identity) = auth.authenticate(req.headers()) else {
            let mut resp = json_response(
                StatusCode::UNAUTHORIZED,
                json!({
                    "error": "authentication required",
                    "initialized": initialized
                }),
            );
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"mosdns\""),
            );
            if auth_route {
                apply_auth_security_headers(&mut resp);
            }
            return resp;
        };

        if identity.auth_type == "session"
            && matches!(
                method,
                Method::POST | Method::PUT | Method::DELETE | Method::PATCH
            )
            && !crate::status::same_origin(req.headers())
        {
            let mut resp = error_response(StatusCode::FORBIDDEN, "cross-origin request denied");
            if auth_route {
                apply_auth_security_headers(&mut resp);
            }
            return resp;
        }

        if required == Required::Admin && identity.scope != Scope::Admin {
            let mut resp = error_response(StatusCode::FORBIDDEN, "admin permission required");
            if auth_route {
                apply_auth_security_headers(&mut resp);
            }
            return resp;
        }

        req.extensions_mut().insert(identity);
    }

    let mut resp = next.run(req).await;
    if auth_route {
        apply_auth_security_headers(&mut resp);
    }
    resp
}

async fn handle_status(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let identity = auth.authenticate(&headers);
    let (permissions, initialized) = auth.permissions_and_init();
    let (authenticated, auth_type, username, scope) = match identity {
        Some(id) => (true, id.auth_type, Some(id.username), Some(id.scope)),
        None => (false, "none", None, None),
    };
    json_response(
        StatusCode::OK,
        json!({
            "enabled": true,
            "initialized": initialized,
            "authenticated": authenticated,
            "auth_type": auth_type,
            "username": username,
            "scope": scope,
            "permissions": permissions,
            "static_tokens_count": auth.static_tokens.len()
        }),
    )
}

async fn handle_setup(State(auth): State<Arc<Auth>>, req: Request) -> Response {
    if auth.store.lock().unwrap().admin.is_some() {
        return error_response(StatusCode::CONFLICT, "already initialized");
    }
    let payload: SetupRequest = match parse_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let username = match validate_label(&payload.username, "username") {
        Ok(v) => v,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
    };
    if let Err(msg) = validate_password(&payload.password) {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }
    let initial_token_name = if payload.create_initial_token {
        match payload
            .initial_token_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match validate_label(raw, "name") {
                Ok(v) => Some(v),
                Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
            },
            None => Some("initial-admin".to_owned()),
        }
    } else {
        None
    };

    let password = payload.password;
    let password_hash = match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(h)) => h,
        _ => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "password hashing failed"),
    };

    let now = unix_now();
    let generated_token = match initial_token_name {
        Some(name) => match generate_api_token(name, Scope::Admin, now) {
            Ok(pair) => Some(pair),
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "token generation failed",
                );
            }
        },
        None => None,
    };

    let (permissions, raw_token, token_item) = {
        let mut store = auth.store.lock().unwrap();
        if store.admin.is_some() {
            return error_response(StatusCode::CONFLICT, "already initialized");
        }
        let mut next = store.clone();
        next.admin = Some(AdminUser {
            username: username.clone(),
            password_hash,
            created_at: now,
            updated_at: now,
        });
        if let Some(perms) = payload.permissions {
            next.permissions = perms;
        }
        let (raw_token, token_item) = if let Some((raw, stored)) = generated_token {
            let item = TokenItemResponse::from(&stored);
            next.tokens.push(stored);
            (Some(raw), Some(item))
        } else {
            (None, None)
        };
        if let Err(err) = persist_store(&auth.file, &next) {
            diagnostic!("failed to persist auth store: {err:#}");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save auth state",
            );
        }
        let perms = next.permissions.clone();
        *store = next;
        (perms, raw_token, token_item)
    };

    let sid = match auth.create_session(username.clone(), Scope::Admin) {
        Ok(s) => s,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to create session",
            );
        }
    };
    let mut resp = json_serialize(
        StatusCode::OK,
        &SetupResponse {
            username,
            permissions,
            initial_token: raw_token,
            token_item,
        },
    );
    set_session_cookie(&mut resp, &sid, auth.session_ttl_secs);
    resp
}

async fn handle_login(State(auth): State<Arc<Auth>>, req: Request) -> Response {
    let payload: LoginRequest = match parse_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if let Some(raw_token) = payload.token.as_deref().map(str::trim)
        && !raw_token.is_empty()
    {
        let Some((username, scope)) = auth.verify_token(raw_token) else {
            return error_response(StatusCode::UNAUTHORIZED, "invalid credentials");
        };
        let sid = match auth.create_session(username.clone(), scope) {
            Ok(s) => s,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to create session",
                );
            }
        };
        let mut resp = json_response(
            StatusCode::OK,
            json!({
                "authenticated": true,
                "username": username,
                "scope": scope,
                "auth_type": "session"
            }),
        );
        set_session_cookie(&mut resp, &sid, auth.session_ttl_secs);
        return resp;
    }

    let (Some(username), Some(password)) = (payload.username, payload.password) else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid credentials");
    };
    let username = username.trim().to_owned();
    let admin = auth.store.lock().unwrap().admin.clone();
    let Some(admin) = admin else {
        return error_response(StatusCode::UNAUTHORIZED, "invalid credentials");
    };

    let expected_hash = admin.password_hash.clone();
    let password_ok =
        tokio::task::spawn_blocking(move || verify_password(&password, &expected_hash))
            .await
            .unwrap_or(false);
    let user_ok = verify_slices_are_equal(username.as_bytes(), admin.username.as_bytes()).is_ok();
    if !user_ok || !password_ok {
        return error_response(StatusCode::UNAUTHORIZED, "invalid credentials");
    }

    let sid = match auth.create_session(admin.username.clone(), Scope::Admin) {
        Ok(s) => s,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to create session",
            );
        }
    };
    let mut resp = json_response(
        StatusCode::OK,
        json!({
            "authenticated": true,
            "username": admin.username,
            "scope": Scope::Admin,
            "auth_type": "session"
        }),
    );
    set_session_cookie(&mut resp, &sid, auth.session_ttl_secs);
    resp
}

async fn handle_logout(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    if let Some(sid) = extract_session_cookie(&headers) {
        auth.revoke_session(&sid);
    }
    let mut resp = json_response(StatusCode::OK, json!({"ok": true}));
    clear_session_cookie(&mut resp);
    resp
}

async fn handle_password(State(auth): State<Arc<Auth>>, req: Request) -> Response {
    let session_key = req
        .extensions()
        .get::<AuthIdentity>()
        .and_then(|id| id.session_key);
    let payload: PasswordRequest = match parse_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(msg) = validate_password(&payload.new_password) {
        return error_response(StatusCode::BAD_REQUEST, msg);
    }

    let current_hash = {
        let store = auth.store.lock().unwrap();
        match &store.admin {
            Some(admin) => admin.password_hash.clone(),
            None => return error_response(StatusCode::BAD_REQUEST, "admin user not initialized"),
        }
    };

    let current_password = payload.current_password;
    let verified =
        tokio::task::spawn_blocking(move || verify_password(&current_password, &current_hash))
            .await
            .unwrap_or(false);
    if !verified {
        return error_response(StatusCode::UNAUTHORIZED, "invalid current password");
    }

    let new_password = payload.new_password;
    let new_hash = match tokio::task::spawn_blocking(move || hash_password(&new_password)).await {
        Ok(Ok(h)) => h,
        _ => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "password hashing failed"),
    };

    {
        let mut store = auth.store.lock().unwrap();
        let mut next = store.clone();
        let Some(admin) = next.admin.as_mut() else {
            return error_response(StatusCode::BAD_REQUEST, "admin user not initialized");
        };
        admin.password_hash = new_hash;
        admin.updated_at = unix_now();
        if let Err(err) = persist_store(&auth.file, &next) {
            diagnostic!("failed to persist auth store: {err:#}");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save auth state",
            );
        }
        *store = next;
    }

    auth.revoke_other_sessions(session_key);
    json_response(StatusCode::OK, json!({"ok": true}))
}

async fn handle_get_permissions(State(auth): State<Arc<Auth>>) -> Response {
    let perms = auth.store.lock().unwrap().permissions.clone();
    json_serialize(StatusCode::OK, &perms)
}

async fn handle_put_permissions(State(auth): State<Arc<Auth>>, req: Request) -> Response {
    let update: PermissionsUpdate = match parse_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let updated = {
        let mut store = auth.store.lock().unwrap();
        let mut next = store.clone();
        if let Some(v) = update.protect_metrics {
            next.permissions.protect_metrics = v;
        }
        if let Some(v) = update.protect_plugins {
            next.permissions.protect_plugins = v;
        }
        if let Some(v) = update.protect_status {
            next.permissions.protect_status = v;
        }
        if let Err(err) = persist_store(&auth.file, &next) {
            diagnostic!("failed to persist auth store: {err:#}");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save auth state",
            );
        }
        let perms = next.permissions.clone();
        *store = next;
        perms
    };
    json_serialize(StatusCode::OK, &updated)
}

async fn handle_list_tokens(State(auth): State<Arc<Auth>>) -> Response {
    let tokens: Vec<TokenItemResponse> = auth
        .store
        .lock()
        .unwrap()
        .tokens
        .iter()
        .map(TokenItemResponse::from)
        .collect();
    let static_tokens: Vec<StaticTokenItemResponse> = auth
        .static_tokens
        .iter()
        .map(|t| StaticTokenItemResponse {
            name: t.name.clone(),
            scope: t.scope,
            readonly: true,
        })
        .collect();
    json_response(
        StatusCode::OK,
        json!({
            "tokens": tokens,
            "static_tokens": static_tokens
        }),
    )
}

async fn handle_create_token(State(auth): State<Arc<Auth>>, req: Request) -> Response {
    let payload: CreateTokenRequest = match parse_json_body(req).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = match validate_label(&payload.name, "name") {
        Ok(v) => v,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, msg),
    };
    let now = unix_now();
    let (raw, stored) = match generate_api_token(name, payload.scope, now) {
        Ok(pair) => pair,
        Err(_) => {
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "token generation failed");
        }
    };
    let item = TokenItemResponse::from(&stored);
    {
        let mut store = auth.store.lock().unwrap();
        let mut next = store.clone();
        next.tokens.push(stored);
        if let Err(err) = persist_store(&auth.file, &next) {
            diagnostic!("failed to persist auth store: {err:#}");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to save auth state",
            );
        }
        *store = next;
    }
    json_response(
        StatusCode::CREATED,
        json!({
            "token": raw,
            "item": item
        }),
    )
}

async fn handle_delete_token(State(auth): State<Arc<Auth>>, Path(id): Path<String>) -> Response {
    let mut store = auth.store.lock().unwrap();
    if !store.tokens.iter().any(|t| t.id == id) {
        return error_response(StatusCode::NOT_FOUND, "token not found");
    }
    let mut next = store.clone();
    next.tokens.retain(|t| t.id != id);
    if let Err(err) = persist_store(&auth.file, &next) {
        diagnostic!("failed to persist auth store: {err:#}");
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to save auth state",
        );
    }
    *store = next;
    json_response(StatusCode::OK, json!({"deleted": true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, middleware::from_fn_with_state};
    use serde_json::Value;
    use tower_service::Service;

    fn test_app(auth: Arc<Auth>) -> Router {
        Router::new()
            .route(
                "/",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/status/")]) }),
            )
            .route("/status/", get(|| async { "status-html" }))
            .route("/status/auth.js", get(|| async { "auth-js" }))
            .route("/status/cache.js", get(|| async { "cache-js" }))
            .route("/status/graph", get(|| async { "graph-json" }))
            .route("/status/trace", post(|| async { "trace-json" }))
            .route("/metrics", get(|| async { "metrics-text" }))
            .route("/api/caches", get(|| async { "caches-list" }))
            .route(
                "/api/caches/{tag}/entries",
                get(|| async { "cache-entries" }).delete(|| async { "deleted-entry" }),
            )
            .route("/plugins/{tag}/dump", get(|| async { "dump-data" }))
            .route("/plugins/{tag}/flush", get(|| async { "flushed" }))
            .route("/plugins/{tag}/load_dump", post(|| async { "loaded" }))
            .route("/plugins/{tag}/reload", post(|| async { "reloaded" }))
            .route("/debug/pprof", get(|| async { "pprof" }))
            .merge(auth.clone().router())
            .layer(from_fn_with_state(auth, enforce))
    }

    async fn send(router: &mut Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
        let resp = router.call(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        (status, headers, String::from_utf8(body.to_vec()).unwrap())
    }

    fn extract_set_cookie_pair(headers: &HeaderMap) -> Option<String> {
        for v in headers.get_all(header::SET_COOKIE) {
            let s = v.to_str().ok()?;
            if let Some(pair) = s.split(';').next()
                && pair.starts_with("mosdns_session=")
            {
                return Some(pair.to_owned());
            }
        }
        None
    }

    #[test]
    fn password_hash_and_verify_round_trip() {
        let hash = hash_password("correct-horse-battery").unwrap();
        assert!(hash.starts_with("pbkdf2_sha256$100000$"));
        assert!(verify_password("correct-horse-battery", &hash));
        assert!(!verify_password("wrong-password", &hash));
        assert!(!verify_password("correct-horse-battery", "bad$format"));
    }

    #[test]
    fn config_validation_rejects_empty_static_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("auth.json").to_string_lossy().into_owned();
        let bad_single = Config {
            enabled: true,
            file: file.clone(),
            token: "   ".into(),
            ..Default::default()
        };
        assert!(Auth::new(bad_single).is_err());

        let bad_list = Config {
            enabled: true,
            file,
            tokens: vec![StaticToken {
                name: "empty".into(),
                token: "".into(),
                scope: Scope::Read,
            }],
            ..Default::default()
        };
        assert!(Auth::new(bad_list).is_err());
    }

    #[tokio::test]
    async fn full_auth_lifecycle_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let auth_file = dir.path().join("nested").join("auth.json");
        let cfg = Config {
            enabled: true,
            file: auth_file.to_string_lossy().into_owned(),
            token: "static-admin-secret".into(),
            tokens: vec![StaticToken {
                name: "ci-reader".into(),
                token: "static-read-secret".into(),
                scope: Scope::Read,
            }],
            session_ttl_hours: 24,
            ..Default::default()
        };
        let auth = Auth::new(cfg.clone()).unwrap();
        let mut app = test_app(auth.clone());

        // 1. Public endpoints work unauthenticated; protected endpoints return 401.
        let (st, hdrs, _) = send(
            &mut app,
            Request::builder().uri("/").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FOUND);
        assert_eq!(hdrs.get(header::LOCATION).unwrap(), "/status/");

        for public_path in [
            "/status/",
            "/status/auth.js",
            "/status/cache.js",
            "/metrics",
        ] {
            let (st, _, _) = send(
                &mut app,
                Request::builder()
                    .uri(public_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "public path {public_path}");
        }

        let (st, hdrs, body) = send(
            &mut app,
            Request::builder()
                .uri("/api/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["initialized"], false);
        assert_eq!(v["authenticated"], false);
        assert_eq!(v["auth_type"], "none");
        assert_eq!(v["static_tokens_count"], 2);

        for protected in [
            "/status/graph",
            "/api/caches",
            "/plugins/c/dump",
            "/plugins/c/flush",
            "/api/auth/tokens",
            "/debug/pprof",
        ] {
            let (st, hdrs, body) = send(
                &mut app,
                Request::builder()
                    .uri(protected)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "protected {protected}");
            assert_eq!(
                hdrs.get(header::WWW_AUTHENTICATE).unwrap(),
                "Bearer realm=\"mosdns\""
            );
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["initialized"], false);
        }

        // 2. Initial setup creates admin + initial token + sets cookie + persists 0600 file.
        let setup_body = json!({
            "username": "admin",
            "password": "StrongPassword123!",
            "create_initial_token": true,
            "initial_token_name": "bootstrap"
        });
        let (st, hdrs, body) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(setup_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "setup failed: {body}");
        assert_eq!(hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let setup_cookie = extract_set_cookie_pair(&hdrs).expect("session cookie");
        let set_cookie_raw = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(set_cookie_raw.contains("HttpOnly"));
        assert!(set_cookie_raw.contains("SameSite=Strict"));
        assert!(set_cookie_raw.contains("Max-Age=86400"));

        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["username"], "admin");
        let initial_token = v["initial_token"].as_str().unwrap().to_owned();
        assert!(initial_token.starts_with("mosdns_"));
        assert_eq!(v["token_item"]["name"], "bootstrap");
        assert_eq!(v["token_item"]["scope"], "admin");
        assert_eq!(v["token_item"]["readonly"], false);

        // Verify persisted file has 0600 permissions and does not contain plaintext password or token.
        assert!(auth_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&auth_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let persisted_raw = fs::read_to_string(&auth_file).unwrap();
        assert!(!persisted_raw.contains("StrongPassword123!"));
        assert!(!persisted_raw.contains(&initial_token));
        assert!(persisted_raw.contains("pbkdf2_sha256$100000$"));

        // 3. Double setup returns 409 Conflict.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(setup_body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // 4. Session cookie works and enforces same-origin on mutating methods.
        let (st, _, body) = send(
            &mut app,
            Request::builder()
                .uri("/api/auth/status")
                .header(header::COOKIE, &setup_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["initialized"], true);
        assert_eq!(v["authenticated"], true);
        assert_eq!(v["auth_type"], "session");
        assert_eq!(v["username"], "admin");
        assert_eq!(v["scope"], "admin");

        // Cross-origin POST with session cookie is denied with 403.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/tokens")
                .header(header::COOKIE, &setup_cookie)
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"bad","scope":"read"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Same-origin POST with session cookie succeeds and creates a read-only token.
        let (st, _, body) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/tokens")
                .header(header::COOKIE, &setup_cookie)
                .header(header::HOST, "127.0.0.1:8080")
                .header(header::ORIGIN, "http://127.0.0.1:8080")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"observer","scope":"read"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let created: Value = serde_json::from_str(&body).unwrap();
        let read_token = created["token"].as_str().unwrap().to_owned();
        let read_token_id = created["item"]["id"].as_str().unwrap().to_owned();
        assert_eq!(created["item"]["scope"], "read");

        // 5. Read token can read status/caches/dump but gets 403 on admin routes.
        for (method, path) in [
            (Method::GET, "/status/graph"),
            (Method::POST, "/status/trace"),
            (Method::GET, "/api/caches"),
            (Method::GET, "/api/caches/main/entries"),
            (Method::GET, "/plugins/main/dump"),
        ] {
            let (st, _, _) = send(
                &mut app,
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "read token allowed on {method} {path}");
        }

        for (method, path) in [
            (Method::DELETE, "/api/caches/main/entries"),
            (Method::GET, "/plugins/main/flush"),
            (Method::POST, "/plugins/main/load_dump"),
            (Method::POST, "/plugins/main/reload"),
            (Method::GET, "/api/auth/tokens"),
            (Method::GET, "/api/auth/permissions"),
            (Method::GET, "/debug/pprof"),
        ] {
            let (st, _, _) = send(
                &mut app,
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("x-api-token", &read_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "read token forbidden on {method} {path}"
            );
        }

        // 6. Admin token (Bearer / X-API-Token) works on admin routes, and last_used_at updates.
        let (st, _, body) = send(
            &mut app,
            Request::builder()
                .uri("/api/auth/tokens")
                .header("x-api-token", &initial_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let list: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list["tokens"].as_array().unwrap().len(), 2);
        assert_eq!(list["static_tokens"].as_array().unwrap().len(), 2);
        assert!(list["tokens"][0]["last_used_at"].as_u64().is_some());
        assert!(list["tokens"][1]["last_used_at"].as_u64().is_some());

        // 7. Live permissions update (protect_metrics = true, protect_plugins = false).
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::PUT)
                .uri("/api/auth/permissions")
                .header(header::AUTHORIZATION, format!("Bearer {initial_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"protect_metrics":true,"protect_plugins":false,"protect_status":true}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // /metrics now requires auth; /plugins/c/flush is now public.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer static-read-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/plugins/c/flush")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 8. Delete stored token -> 200, then 404, and token no longer authenticates.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/auth/tokens/{read_token_id}"))
                .header(header::AUTHORIZATION, "Bearer static-admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/auth/tokens/{read_token_id}"))
                .header(header::AUTHORIZATION, "Bearer static-admin-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/status/graph")
                .header(header::AUTHORIZATION, format!("Bearer {read_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 9. Login with username+password and login with token; password change revokes other sessions.
        let (st, hdrs, _) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"admin","password":"StrongPassword123!"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let second_cookie = extract_set_cookie_pair(&hdrs).unwrap();

        // Login with static read token yields read-scoped session.
        let (st, hdrs, body) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"token":"static-read-secret"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["scope"], "read");
        assert_eq!(v["username"], "ci-reader");
        let read_session_cookie = extract_set_cookie_pair(&hdrs).unwrap();

        // Change password using second_cookie -> revokes setup_cookie and read_session_cookie, keeps second_cookie.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/password")
                .header(header::COOKIE, &second_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"current_password":"StrongPassword123!","new_password":"NewPassword456!"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // second_cookie still works; setup_cookie and read_session_cookie are revoked.
        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/api/auth/permissions")
                .header(header::COOKIE, &second_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        for revoked in [&setup_cookie, &read_session_cookie] {
            let (st, _, _) = send(
                &mut app,
                Request::builder()
                    .uri("/status/graph")
                    .header(header::COOKIE, revoked)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        }

        // Logout invalidates second_cookie and sets Max-Age=0.
        let (st, hdrs, _) = send(
            &mut app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header(header::COOKIE, &second_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            hdrs.get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );

        let (st, _, _) = send(
            &mut app,
            Request::builder()
                .uri("/api/auth/permissions")
                .header(header::COOKIE, &second_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // 10. Reload from persisted file preserves updated password, permissions, and remaining token.
        let reloaded = Auth::new(cfg).unwrap();
        let mut reloaded_app = test_app(reloaded);

        let (st, _, body) = send(
            &mut reloaded_app,
            Request::builder()
                .uri("/api/auth/status")
                .header(header::AUTHORIZATION, format!("Bearer {initial_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["initialized"], true);
        assert_eq!(v["authenticated"], true);
        assert_eq!(v["permissions"]["protect_metrics"], true);
        assert_eq!(v["permissions"]["protect_plugins"], false);

        // Old password fails; new password succeeds after reload.
        let (st, _, _) = send(
            &mut reloaded_app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"admin","password":"StrongPassword123!"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _, _) = send(
            &mut reloaded_app,
            Request::builder()
                .method(Method::POST)
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"admin","password":"NewPassword456!"}"#,
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn disabled_status_router_reports_disabled() {
        let mut router = disabled_status_router();
        let (st, hdrs, body) = send(
            &mut router,
            Request::builder()
                .uri("/api/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["initialized"], false);
        assert_eq!(v["authenticated"], true);
        assert_eq!(v["auth_type"], "none");
        assert!(v["username"].is_null());
        assert_eq!(v["scope"], "admin");
        assert_eq!(v["permissions"]["protect_metrics"], false);
        assert_eq!(v["permissions"]["protect_plugins"], false);
        assert_eq!(v["permissions"]["protect_status"], false);
        assert_eq!(v["static_tokens_count"], 0);
    }
}
