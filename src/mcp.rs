//! Embedded MCP server (Streamable HTTP transport, stateless JSON responses)
//! plus the minimal OAuth 2.1 + Dynamic Client Registration endpoints that
//! Gemini Web custom connectors expect.
//!
//! All file tools are jailed to a single root folder chosen in the GUI.
//! `run_command` runs with cwd = root; its outside-path blocking is
//! best-effort only (a shell can always escape), documented in the UI.

use axum::{
    Json, Router,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io::Read as _,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const MAX_READ_BYTES: u64 = 2_000_000;
pub const MAX_WRITE_BYTES: usize = 5_000_000;
pub const MAX_CMD_OUTPUT: usize = 65_536;

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ClientInfo {
    secret: String,
    redirect_uris: Vec<String>,
}

struct CodeInfo {
    client_id: String,
    redirect_uri: String,
    challenge: Option<String>,
    expires: Instant,
}

pub struct Shared {
    pub root: Arc<Mutex<Option<PathBuf>>>,
    pub logs: Arc<Mutex<VecDeque<String>>>,
    clients: Arc<Mutex<HashMap<String, ClientInfo>>>,
    codes: Arc<Mutex<HashMap<String, CodeInfo>>>,
    /// access_token -> (client_id, expiry)
    tokens: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    /// refresh_token -> (client_id, expiry). Refresh tokens are NOT rotated
    /// (Google's persistent-linking requirement): reuse extends the expiry.
    refresh: Arc<Mutex<HashMap<String, (String, Instant)>>>,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            root: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(VecDeque::new())),
            clients: Arc::new(Mutex::new(HashMap::new())),
            codes: Arc::new(Mutex::new(HashMap::new())),
            tokens: Arc::new(Mutex::new(HashMap::new())),
            refresh: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn log(&self, msg: impl Into<String>) {
        let mut q = self.logs.lock().unwrap();
        if q.len() > 200 {
            q.pop_front();
        }
        q.push_back(msg.into());
    }

    fn root_path(&self) -> Result<PathBuf, String> {
        self.root
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| "no folder selected".to_string())
    }

    fn issue_access(&self, client_id: &str) -> String {
        let access = rand_hex(32);
        self.tokens.lock().unwrap().insert(
            access.clone(),
            (client_id.to_string(), Instant::now() + Duration::from_secs(30 * 24 * 3600)),
        );
        access
    }

    fn issue_token(&self, client_id: &str) -> (String, String) {
        let access = self.issue_access(client_id);
        let refresh = rand_hex(32);
        self.refresh.lock().unwrap().insert(
            refresh.clone(),
            (client_id.to_string(), Instant::now() + Duration::from_secs(30 * 24 * 3600)),
        );
        (access, refresh)
    }

    /// Reuse (not rotate) a refresh token: extends its expiry and returns a new
    /// access token with the same refresh token.
    fn renew_access(&self, refresh_token: &str, client_id: &str) -> Option<String> {
        let mut refreshes = self.refresh.lock().unwrap();
        match refreshes.get_mut(refresh_token) {
            Some((owner, exp)) if owner == client_id && *exp > Instant::now() => {
                *exp = Instant::now() + Duration::from_secs(30 * 24 * 3600);
                drop(refreshes);
                Some(self.issue_access(client_id))
            }
            _ => None,
        }
    }

    fn token_valid(&self, tok: &str) -> bool {
        let mut map = self.tokens.lock().unwrap();
        match map.get(tok) {
            Some((_, exp)) if *exp > Instant::now() => true,
            _ => {
                map.remove(tok);
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn rand_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf).map_err(std::io::Error::from))
        .is_ok();
    if !filled {
        // Fallback: time-seeded xorshift (only used if /dev/urandom fails).
        let mut s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15)
            | 1;
        for b in buf.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s & 0xff) as u8;
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn b64url_no_pad(data: &[u8]) -> String {
    B64.encode(data).replace('+', "-").replace('/', "_").replace('=', "")
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Public issuer base URL derived from the request Host (Funnel preserves it),
/// so discovery documents are correct both locally and via *.ts.net.
fn issuer(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:18765");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let scheme = match proto {
        Some(p) => p,
        None if host.ends_with(".ts.net") || host.contains(".ts.net:") => "https".into(),
        None => "http".into(),
    };
    format!("{}://{}", scheme, host)
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    v.strip_prefix("Bearer ").map(|s| s.trim().to_string())
}

/// Resolve `rel` inside `root` (root must be canonical). Rejects absolute
/// paths outside root, `..` escapes and symlink escapes: the deepest existing
/// ancestor is canonicalized and must still lie inside root; remaining
/// components must be plain names.
fn resolve(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim().trim_start_matches("/"); // treat leading / as root-relative, never absolute escape
    let candidate = root.join(rel);
    resolve_existing_ancestor(root, &candidate)
}

fn resolve_existing_ancestor(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let mut existing = candidate.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if existing.exists() {
            let canon = existing
                .canonicalize()
                .map_err(|e| format!("cannot resolve {}: {}", existing.display(), e))?;
            if !canon.starts_with(root) {
                return Err(format!(
                    "path escapes the shared folder: {}",
                    candidate.display()
                ));
            }
            let mut out = canon;
            for comp in rest.iter().rev() {
                out.push(comp);
            }
            return Ok(out);
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                // Reject traversal components hidden in the non-existing tail.
                if name == ".." || name == "." {
                    return Err("path traversal is not allowed".into());
                }
                rest.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => return Err(format!("invalid path: {}", candidate.display())),
        }
    }
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .replace('\\', "/")
}

fn atomic_write(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create parent dirs: {}", e))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", rand_hex(4)));
    std::fs::write(&tmp, content).map_err(|e| format!("write failed: {}", e))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename failed: {}", e)
    })
}

// ---------------------------------------------------------------------------
// Server assembly
// ---------------------------------------------------------------------------

pub async fn serve(state: Arc<Shared>, port: u16) -> std::io::Result<()> {
    let app = Router::new()
        .route("/mcp", post(mcp_post).get(mcp_method_not_allowed))
        .route("/.well-known/oauth-authorization-server", get(discovery))
        .route("/.well-known/oauth-protected-resource", get(protected_resource))
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/token", post(token_endpoint))
        .with_state(state);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await
}

async fn mcp_method_not_allowed() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST, OPTIONS")],
        "stateless server: POST only",
    )
}

async fn discovery(State(_s): State<Arc<Shared>>, headers: HeaderMap) -> Json<Value> {
    let iss = issuer(&headers);
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{}/oauth/authorize", iss),
        "token_endpoint": format!("{}/oauth/token", iss),
        "registration_endpoint": format!("{}/oauth/register", iss),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [],
    }))
}

async fn protected_resource(State(_s): State<Arc<Shared>>, headers: HeaderMap) -> Json<Value> {
    let iss = issuer(&headers);
    Json(json!({
        "resource": format!("{}/mcp", iss),
        "authorization_servers": [iss],
        "scopes_supported": [],
        "bearer_methods_supported": ["header"],
    }))
}

// ---------------------------------------------------------------------------
// OAuth: Dynamic Client Registration + authorization code flow (PKCE S256)
// Single-user server: /oauth/authorize auto-approves. Anyone who can reach
// the public URL and complete DCR can obtain a token — the GUI toggle is the
// real on/off switch. Only turn this on when you need it.
// ---------------------------------------------------------------------------

async fn register_client(
    State(state): State<Arc<Shared>>,
    Json(body): Json<Value>,
) -> Response {
    let redirect_uris: Vec<String> = body
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_redirect_uri", "error_description": "redirect_uris required"})),
        )
            .into_response();
    }
    let client_id = rand_hex(16);
    let secret = rand_hex(32);
    state.clients.lock().unwrap().insert(
        client_id.clone(),
        ClientInfo {
            secret: secret.clone(),
            redirect_uris,
        },
    );
    state.log(format!("OAuth: registered MCP client {}", &client_id[..8]));
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_secret": secret,
            "client_id_issued_at": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            "redirect_uris": body.get("redirect_uris").cloned().unwrap_or(json!([])),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        })),
    )
        .into_response()
}

async fn authorize(
    State(state): State<Arc<Shared>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let client_id = q.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = q.get("redirect_uri").cloned().unwrap_or_default();
    let clients = state.clients.lock().unwrap();
    let Some(client) = clients.get(&client_id) else {
        return (StatusCode::BAD_REQUEST, "unknown client_id").into_response();
    };
    if !client.redirect_uris.is_empty() && !client.redirect_uris.contains(&redirect_uri) {
        return (StatusCode::BAD_REQUEST, "redirect_uri not registered").into_response();
    }
    drop(clients);
    let code = rand_hex(32);
    state.codes.lock().unwrap().insert(
        code.clone(),
        CodeInfo {
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            challenge: q.get("code_challenge").cloned(),
            expires: Instant::now() + Duration::from_secs(600),
        },
    );
    state.log("OAuth: auto-approved authorize request (single-user mode)");
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut loc = format!("{}{}code={}", redirect_uri, sep, urlencode(&code));
    if let Some(st) = q.get("state") {
        loc.push_str(&format!("&state={}", urlencode(st)));
    }
    Redirect::to(&loc).into_response()
}

fn client_auth(
    state: &Shared,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<String, String> {
    // Client id/secret from Basic header or form body.
    let mut client_id = form.get("client_id").cloned();
    let mut secret = form.get("client_secret").cloned();
    if let Some(v) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Basic "))
    {
        if let Ok(decoded) = B64.decode(v.trim()) {
            if let Ok(text) = String::from_utf8(decoded) {
                let mut parts = text.splitn(2, ':');
                client_id = parts.next().map(|s| s.to_string()).or(client_id);
                secret = parts.next().map(|s| s.to_string()).or(secret);
            }
        }
    }
    let client_id = client_id.ok_or("missing client_id")?;
    let clients = state.clients.lock().unwrap();
    let info = clients.get(&client_id).ok_or("unknown client_id")?;
    if let Some(sec) = &secret {
        if !sec.is_empty() && *sec != info.secret {
            return Err("invalid client_secret".into());
        }
    }
    Ok(client_id)
}

async fn token_endpoint(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let grant = form.get("grant_type").cloned().unwrap_or_default();
    let client_id = match client_auth(&state, &headers, &form) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "invalid_client", "error_description": e})),
            )
                .into_response()
        }
    };
    match grant.as_str() {
        "authorization_code" => {
            let code = form.get("code").cloned().unwrap_or_default();
            let mut codes = state.codes.lock().unwrap();
            let Some(info) = codes.remove(&code) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant", "error_description": "unknown or reused code"})),
                )
                    .into_response();
            };
            if info.expires <= Instant::now() || info.client_id != client_id {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant", "error_description": "code expired or client mismatch"})),
                )
                    .into_response();
            }
            if let (Some(challenge), Some(verifier)) =
                (info.challenge.as_deref(), form.get("code_verifier").map(|s| s.as_str()))
            {
                let digest = Sha256::digest(verifier.as_bytes());
                if b64url_no_pad(&digest) != challenge {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "invalid_grant", "error_description": "PKCE verification failed"})),
                    )
                        .into_response();
                }
            }
            drop(codes);
            let (access, refresh) = state.issue_token(&client_id);
            state.log("OAuth: issued access token");
            Json(json!({
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": 30 * 24 * 3600,
                "refresh_token": refresh,
            }))
            .into_response()
        }
        "refresh_token" => {
            let rt = form.get("refresh_token").cloned().unwrap_or_default();
            match state.renew_access(&rt, &client_id) {
                Some(access) => Json(json!({
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": 30 * 24 * 3600,
                    "refresh_token": rt,
                }))
                .into_response(),
                None => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "invalid_grant", "error_description": "unknown or expired refresh token"})),
                )
                    .into_response(),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// MCP endpoint (JSON-RPC over POST, stateless)
// ---------------------------------------------------------------------------

fn tools_def() -> Value {
    let ann = |ro: bool, dest: bool| {
        json!({
            "readOnlyHint": ro,
            "destructiveHint": dest,
            "idempotentHint": !dest,
            "openWorldHint": false,
        })
    };
    json!([
        {
            "name": "list_files",
            "description": "List entries in a directory inside the shared folder. Path is relative to the shared folder root (empty = root).",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "default": ""}}, "required": []},
            "annotations": ann(true, false)
        },
        {
            "name": "read_file",
            "description": "Read a UTF-8 text file inside the shared folder (max 2 MB).",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "annotations": ann(true, false)
        },
        {
            "name": "write_file",
            "description": "Create or overwrite a text file inside the shared folder. Parent directories are created. Content max 5 MB.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]},
            "annotations": ann(false, false)
        },
        {
            "name": "edit_file",
            "description": "Replace exactly one occurrence of old_text with new_text in a file inside the shared folder.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "old_text": {"type": "string"}, "new_text": {"type": "string"}}, "required": ["path", "old_text", "new_text"]},
            "annotations": ann(false, false)
        },
        {
            "name": "create_dir",
            "description": "Create a directory (and parents) inside the shared folder.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "annotations": ann(false, false)
        },
        {
            "name": "delete_file",
            "description": "Delete a file or directory inside the shared folder. Cannot delete the shared folder itself.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "annotations": ann(false, true)
        },
        {
            "name": "move_file",
            "description": "Move/rename a file or directory inside the shared folder.",
            "inputSchema": {"type": "object", "properties": {"from": {"type": "string"}, "to": {"type": "string"}}, "required": ["from", "to"]},
            "annotations": ann(false, true)
        },
        {
            "name": "run_command",
            "description": "Run a shell command (bash -l -c) with working directory = shared folder root, e.g. `npm install`. Timeout default 120s (max 300s). Output truncated to 64 KB. WARNING: shell commands can access the whole machine; only use when needed.",
            "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}, "timeout_secs": {"type": "integer", "default": 120}}, "required": ["command"]},
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true}
        }
    ])
}

async fn mcp_post(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    // Auth: require a valid OAuth access token.
    let Some(tok) = bearer_token(&headers) else {
        return unauthorized(&state, &headers);
    };
    if !state.token_valid(&tok) {
        return unauthorized(&state, &headers);
    }

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    // Notifications have no id: accept silently.
    if id.is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    let id = id.unwrap();

    let result: Result<Value, (i64, String)> = match method {
        "initialize" => {
            let proto = req
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26")
                .to_string();
            Ok(json!({
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "gemini-windows-bridge", "version": "0.1.0"},
                "instructions": "You have a sandboxed folder on the user's PC. All file paths are relative to that folder. Use list_files to explore before writing."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools_def()})),
        "tools/call" => {
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(json!({}));
            match call_tool(&state, &name, &args).await {
                Ok(text) => Ok(json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false
                })),
                Err(e) => Ok(json!({
                    "content": [{"type": "text", "text": format!("Error: {}", e)}],
                    "isError": true
                })),
            }
        }
        _ => Err((-32601, format!("method not found: {}", method))),
    };

    let body = match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, msg)) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}}),
    };
    Json(body).into_response()
}

fn unauthorized(state: &Arc<Shared>, headers: &HeaderMap) -> Response {
    let _ = state;
    let iss = issuer(headers);
    let www = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\", scope=\"\"",
        iss
    );
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, www)],
        Json(json!({"error": "invalid_token", "error_description": "missing or invalid access token"})),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing or non-string argument: {}", key))
}

async fn call_tool(state: &Arc<Shared>, name: &str, args: &Value) -> Result<String, String> {
    let root = state.root_path()?;
    let out: String = match name {
        "list_files" => {
            let rel = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let dir = resolve(&root, rel)?;
            let rd = std::fs::read_dir(&dir)
                .map_err(|e| format!("cannot list {}: {}", rel, e))?;
            let mut entries: Vec<Value> = Vec::new();
            for ent in rd.flatten() {
                let p = ent.path();
                let md = ent.metadata().ok();
                let (kind, size) = match md {
                    Some(m) if m.is_dir() => ("dir", 0),
                    Some(m) => ("file", m.len()),
                    None => ("?", 0),
                };
                entries.push(json!({
                    "name": ent.file_name().to_string_lossy(),
                    "path": rel_display(&root, &p),
                    "type": kind,
                    "size_bytes": size,
                }));
            }
            entries.sort_by_key(|e| e["path"].as_str().map(|s| s.to_string()));
            format!(
                "{} ({} entries):\n{}",
                if rel.is_empty() { "<shared folder root>" } else { rel },
                entries.len(),
                serde_json::to_string_pretty(&entries).unwrap()
            )
        }
        "read_file" => {
            let p = resolve(&root, arg_str(args, "path")?)?;
            let md = std::fs::metadata(&p).map_err(|e| format!("stat failed: {}", e))?;
            if md.is_dir() {
                return Err("path is a directory, use list_files".into());
            }
            if md.len() > MAX_READ_BYTES {
                return Err(format!("file too large ({} bytes, max {})", md.len(), MAX_READ_BYTES));
            }
            std::fs::read_to_string(&p).map_err(|e| format!("read failed (binary?): {}", e))?
        }
        "write_file" => {
            let rel = arg_str(args, "path")?;
            let content = arg_str(args, "content")?;
            if content.len() > MAX_WRITE_BYTES {
                return Err(format!("content too large ({} bytes, max {})", content.len(), MAX_WRITE_BYTES));
            }
            let p = resolve(&root, rel)?;
            atomic_write(&p, content.as_bytes())?;
            format!("wrote {} ({} bytes)", rel_display(&root, &p), content.len())
        }
        "edit_file" => {
            let rel = arg_str(args, "path")?;
            let old = arg_str(args, "old_text")?;
            let new = arg_str(args, "new_text")?;
            let p = resolve(&root, rel)?;
            let content = std::fs::read_to_string(&p).map_err(|e| format!("read failed: {}", e))?;
            let count = content.matches(old).count();
            if count != 1 {
                return Err(format!("old_text found {} times (need exactly 1)", count));
            }
            let updated = content.replacen(old, new, 1);
            atomic_write(&p, updated.as_bytes())?;
            format!("edited {}", rel_display(&root, &p))
        }
        "create_dir" => {
            let rel = arg_str(args, "path")?;
            let p = resolve(&root, rel)?;
            std::fs::create_dir_all(&p).map_err(|e| format!("mkdir failed: {}", e))?;
            format!("created directory {}", rel_display(&root, &p))
        }
        "delete_file" => {
            let rel = arg_str(args, "path")?;
            if rel.trim().trim_matches('/').is_empty() || rel.trim() == "." {
                return Err("refusing to delete the shared folder itself".into());
            }
            let p = resolve(&root, rel)?;
            if p == root {
                return Err("refusing to delete the shared folder itself".into());
            }
            if p.is_dir() {
                std::fs::remove_dir_all(&p).map_err(|e| format!("delete dir failed: {}", e))?;
                format!("deleted directory {}", rel_display(&root, &p))
            } else {
                std::fs::remove_file(&p).map_err(|e| format!("delete failed: {}", e))?;
                format!("deleted {}", rel_display(&root, &p))
            }
        }
        "move_file" => {
            let from = resolve(&root, arg_str(args, "from")?)?;
            let to = resolve(&root, arg_str(args, "to")?)?;
            if from == root {
                return Err("refusing to move the shared folder itself".into());
            }
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {}", e))?;
            }
            std::fs::rename(&from, &to).map_err(|e| format!("move failed: {}", e))?;
            format!("moved {} -> {}", rel_display(&root, &from), rel_display(&root, &to))
        }
        "run_command" => {
            let cmd = arg_str(args, "command")?;
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(120)
                .min(300);
            check_command(cmd, &root)?;
            state.log(format!("run_command: {}", truncate(cmd, 120)));
            run_shell(cmd, &root, timeout_secs).await?
        }
        _ => return Err(format!("unknown tool: {}", name)),
    };
    state.log(format!("tool {} ok", name));
    Ok(out)
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s.to_string()
    }
}

/// Best-effort guard for shell commands. This is NOT a sandbox: a determined
/// command (e.g. an npm install script) can still reach the whole machine.
/// It blocks the obvious footguns: recursive deletes of system/home paths and
/// absolute-path references outside the shared folder (excluding binary dirs
/// like /usr/bin and /dev/null).
fn check_command(cmd: &str, root: &Path) -> Result<(), String> {
    let lower = cmd.to_lowercase();
    for pat in [
        "rm -rf /", "rm -rf ~", "rm -rf $home", "rm -rf ..", "rm -fr /", "mkfs", "dd if=",
        "shutdown", "reboot", ">/dev/sd", ":(){", "chmod -r 000 /",
    ] {
        if lower.contains(pat) {
            return Err(format!("blocked dangerous command pattern `{}`", pat));
        }
    }
    let root_str = root.to_string_lossy().to_string();
    for tok in cmd.split_whitespace() {
        let tok = tok.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '|' | '&' | '(' | ')'));
        if let Some(rest) = tok.strip_prefix('/') {
            let abs = format!("/{}", rest);
            let allowed = abs.starts_with(&root_str)
                || abs.starts_with("/usr/bin")
                || abs.starts_with("/usr/local/bin")
                || abs.starts_with("/bin")
                || abs.starts_with("/dev/null")
                || abs.starts_with("/tmp");
            // Only police path-like tokens containing a further slash or a dotfile-ish name,
            // to avoid false positives on flags like /dev/null handled above.
            if !allowed && (abs.contains('/') && abs[1..].contains('/')) {
                return Err(format!(
                    "command references absolute path outside shared folder: {} (blocked)",
                    abs
                ));
            }
        }
        if tok.starts_with("~/") || tok.starts_with("$HOME/") {
            return Err("command references home directory outside shared folder (blocked)".into());
        }
    }
    // `cd` escaping the root via `..` chains at command start is the caller's cwd anyway
    // (each command starts fresh in root), so no check needed there.
    let _ = Component::RootDir;
    Ok(())
}

async fn run_shell(cmd: &str, cwd: &Path, timeout_secs: u64) -> Result<String, String> {
    let child = tokio::process::Command::new("bash")
        .args(["-l", "-c", cmd])
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn command: {}", e))?;
    let fut = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output());
    match fut.await {
        Ok(Ok(out)) => {
            let mut text = format!("exit code: {}\n", out.status.code().unwrap_or(-1));
            let so = String::from_utf8_lossy(&out.stdout);
            let se = String::from_utf8_lossy(&out.stderr);
            if !so.is_empty() {
                text.push_str(&format!("--- stdout ---\n{}", truncate_bytes(&so, MAX_CMD_OUTPUT)));
            }
            if !se.is_empty() {
                text.push_str(&format!("\n--- stderr ---\n{}", truncate_bytes(&se, MAX_CMD_OUTPUT)));
            }
            Ok(text)
        }
        Ok(Err(e)) => Err(format!("failed to run command: {}", e)),
        Err(_) => Err(format!("command timed out after {}s (killed)", timeout_secs)),
    }
}

fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated, {} bytes total]", &s[..end], s.len())
}
