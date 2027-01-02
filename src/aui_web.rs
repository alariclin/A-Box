//! A-UI P2: read-only panel + strict-subset HTTP/1.1 shell.
//!
//! The UI process is unprivileged: it holds no config, no
//! keys and no state. Every data byte comes from the P1 core
//! over the Unix socket (typed RPC, session + CSRF verified
//! in core). Hand-written HTTP is a strict subset: ambiguous
//! requests are rejected and the connection closed, never
//! guessed (request-smuggling discipline, P0 threat model §6).
//! Zero new dependencies; embedded native HTML/CSS/JS, no CDN,
//! no inline script/style, frontend renders via textContent.

use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 18080;
const MAX_HEADER: usize = 16 * 1024;
const MAX_LINE: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONN: usize = 64;
const MAX_RPC_RESP: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct WebConfig {
    pub socket_path: PathBuf,
    /// Port the Host header must name (listener port).
    pub port: u16,
    pub read_timeout: Duration,
    pub total_deadline: Duration,
    /// P5 remote mode: allowed public host suffix (e.g.
    /// ".trycloudflare.com") or exact domain, set only when
    /// the cloudflared tunnel unit is enabled. The listener
    /// itself stays loopback; cloudflared is the only way in
    /// and terminates HTTPS. None = local-only panel.
    pub remote_host: Option<String>,
}

impl WebConfig {
    pub fn new(socket_path: PathBuf, port: u16) -> WebConfig {
        WebConfig {
            socket_path,
            port,
            read_timeout: Duration::from_secs(5),
            total_deadline: Duration::from_secs(10),
            remote_host: std::env::var("AUI_REMOTE_HOST")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }
}

/// Bind 127.0.0.1 only and serve forever. Remote access is
/// SSH tunnel / Tailscale / TLS reverse proxy, never a
/// public listener by default.
pub fn serve(cfg: WebConfig) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", cfg.port))?;
    serve_on(listener, cfg)
}

pub fn serve_on(listener: TcpListener, cfg: WebConfig) -> io::Result<()> {
    let active = std::sync::Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                if active.load(Ordering::SeqCst) >= MAX_CONN {
                    drop(stream); // fast fail, never queue unbounded
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let cfg = cfg.clone();
                let active = active.clone();
                std::thread::spawn(move || {
                    handle_conn(stream, &cfg);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    query: String,
    host: String,
    origin: Option<String>,
    content_type: Option<String>,
    csrf_header: Option<String>,
    cookie: Option<String>,
    authorization: Option<String>,
    user_agent: Option<String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    extra_headers: Vec<String>,
}

impl Response {
    fn json(status: u16, v: Value) -> Response {
        Response {
            status,
            content_type: "application/json",
            body: v.to_string().into_bytes(),
            extra_headers: Vec::new(),
        }
    }
    fn err(status: u16, msg: &str) -> Response {
        Response::json(status, json!({"ok": false, "error": msg}))
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    }
}

const SECURITY_HEADERS: &str = "Content-Security-Policy: default-src 'none'; script-src 'self'; \
style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; \
base-uri 'none'; form-action 'self'\r\n\
X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
Cache-Control: no-store\r\nConnection: close\r\n";

fn write_response(stream: &mut TcpStream, resp: &Response, head_only: bool) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len(),
        SECURITY_HEADERS
    );
    for h in &resp.extra_headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(&resp.body);
    }
    let _ = stream.flush();
}

/// Read exactly the header block, enforcing size, bare-LF and
/// deadline rules. Returns (header bytes, already-read body
/// prefix) or an HTTP status to answer with.
fn read_headers(
    stream: &mut TcpStream,
    cfg: &WebConfig,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>), u16> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let (head, rest) = buf.split_at(pos + 4);
            return Ok((head.to_vec(), rest.to_vec()));
        }
        if buf.len() > MAX_HEADER {
            return Err(431);
        }
        // Bare LF anywhere not preceded by CR is smuggling bait.
        for i in 0..buf.len() {
            if buf[i] == b'\n' && (i == 0 || buf[i - 1] != b'\r') {
                return Err(400);
            }
            if buf[i] == 0 {
                return Err(400);
            }
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(400);
        }
        let _ = stream.set_read_timeout(Some(cfg.read_timeout.min(remain)));
        match stream.read(&mut chunk) {
            Ok(0) => return Err(400),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(400),
        }
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_request(
    stream: &mut TcpStream,
    cfg: &WebConfig,
    deadline: Instant,
) -> Result<Request, u16> {
    let (head, mut body) = read_headers(stream, cfg, deadline)?;
    let text = std::str::from_utf8(&head).map_err(|_| 400u16)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(400u16)?;
    if request_line.len() > MAX_LINE {
        return Err(431);
    }
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        return Err(400);
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if !matches!(method, "GET" | "HEAD" | "POST") {
        return Err(405);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(400);
    }
    // Origin-form only: no absolute URI, no authority form.
    if !target.starts_with('/') || target.starts_with("//") || target.contains('\\') {
        return Err(400);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        // Double-encoded traversal (%252f etc.) never legit here.
        || ["%252f", "%255c", "%2500", "%252e"]
            .iter()
            .any(|p| lower.contains(p))
        || path.split('/').any(|seg| seg == ".." || seg == ".")
        || path.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}')
    {
        return Err(400);
    }
    let mut host: Option<String> = None;
    let mut origin = None;
    let mut content_type = None;
    let mut csrf_header = None;
    let mut cookie = None;
    let mut authorization = None;
    let mut user_agent = None;
    let mut content_length: Option<usize> = None;
    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_HEADERS || line.len() > 4096 {
            return Err(431);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(400); // obs-fold
        }
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(400);
        }
        let value = value.trim();
        if value.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
            return Err(400);
        }
        match name.to_ascii_lowercase().as_str() {
            "host" => {
                if host.is_some() {
                    return Err(400); // duplicate Host
                }
                host = Some(value.to_string());
            }
            "origin" => origin = Some(value.to_string()),
            "content-type" => content_type = Some(value.to_string()),
            "x-aui-csrf" => csrf_header = Some(value.to_string()),
            "cookie" => cookie = Some(value.to_string()),
            "authorization" => authorization = Some(value.to_string()),
            "user-agent" => user_agent = Some(value.to_string()),
            "content-length" => {
                if content_length.is_some() {
                    return Err(400); // duplicate CL
                }
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(400);
                }
                content_length = Some(value.parse::<usize>().map_err(|_| 400u16)?);
            }
            "transfer-encoding" | "upgrade" | "te" => return Err(400),
            // Forwarded headers: spoofing attempts locally;
            // in remote mode the only peer is cloudflared on
            // loopback, which sets them itself. Values are
            // never trusted for auth either way.
            "forwarded" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"
            | "x-real-ip"
                if cfg.remote_host.is_none() =>
            {
                return Err(400)
            }
            _ => {}
        }
    }
    let host = host.ok_or(400u16)?;
    if !host_allowed(&host, cfg) {
        return Err(403); // DNS rebinding guard
    }
    let want = content_length.unwrap_or(0);
    if want > MAX_BODY {
        return Err(413);
    }
    if method != "POST" && want > 0 {
        return Err(400);
    }
    while body.len() < want {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(400);
        }
        let _ = stream.set_read_timeout(Some(cfg.read_timeout.min(remain)));
        let mut chunk = [0u8; 8192];
        let n = stream.read(&mut chunk).map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > MAX_BODY {
            return Err(413);
        }
    }
    body.truncate(want);
    Ok(Request {
        method: method.to_string(),
        path,
        query,
        host,
        origin,
        content_type,
        csrf_header,
        cookie,
        authorization,
        user_agent,
        body,
    })
}

fn host_allowed(host: &str, cfg: &WebConfig) -> bool {
    let h = host.to_ascii_lowercase();
    let port = cfg.port;
    if h == format!("127.0.0.1:{port}")
        || h == format!("[::1]:{port}")
        || h == format!("localhost:{port}")
        || (port == 80 && (h == "127.0.0.1" || h == "localhost"))
    {
        return true;
    }
    // Remote: exact configured domain or *.suffix, port 443
    // or none (cloudflared presents the public host).
    if let Some(want) = &cfg.remote_host {
        let bare = h.strip_suffix(":443").unwrap_or(&h);
        let want = want.to_ascii_lowercase();
        if want.starts_with('.') {
            return bare.ends_with(&want)
                && bare.len() > want.len()
                && !bare[..bare.len() - want.len()].contains('.');
        }
        return bare == want;
    }
    false
}

fn is_remote(cfg: &WebConfig, req: &Request) -> bool {
    cfg.remote_host.is_some()
        && !req.host.starts_with("127.0.0.1")
        && !req.host.starts_with("[::1]")
        && !req.host.to_ascii_lowercase().starts_with("localhost")
}

fn cookie_value(cookie: &Option<String>, name: &str) -> Option<String> {
    let raw = cookie.as_ref()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == name {
                let v = v.trim();
                if !v.is_empty()
                    && v.len() <= 256
                    && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Some(v.to_string());
                }
                return None;
            }
        }
    }
    None
}

/// One typed RPC round-trip to the core. The UI never sees
/// config files; session/CSRF/role checks happen in core.
fn rpc(cfg: &WebConfig, req: Value) -> Result<Value, u16> {
    rpc_timeout(cfg, req, 5)
}

fn rpc_timeout(cfg: &WebConfig, req: Value, secs: u64) -> Result<Value, u16> {
    let mut stream = UnixStream::connect(&cfg.socket_path).map_err(|_| 502u16)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(secs)));
    let payload = req.to_string();
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(payload.as_bytes()))
        .map_err(|_| 502u16)?;
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).map_err(|_| 502u16)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_RPC_RESP {
        return Err(502);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).map_err(|_| 502u16)?;
    serde_json::from_slice(&buf).map_err(|_| 502u16)
}

fn rpc_read(cfg: &WebConfig, req: &Request, op: &str) -> Response {
    let req_rpc = if let Some(token) = bearer(req) {
        json!({"v":1,"op":op,"bearer":token,"args":{}})
    } else {
        let (Some(session), Some(csrf)) = (
            cookie_value(&req.cookie, "a-ui-session"),
            req.csrf_header.clone().filter(|s| !s.is_empty()),
        ) else {
            return Response::err(401, "login required");
        };
        json!({"v":1,"op":op,"session":session,"csrf":csrf,"args":{}})
    };
    match rpc(cfg, req_rpc) {
        Ok(v) if v["ok"] == true => Response::json(200, v["result"].clone()),
        Ok(v) => {
            let e = v["error"].as_str().unwrap_or("");
            if e.contains("session")
                || e.contains("csrf")
                || e.contains("needs")
                || e.contains("bad api token")
            {
                Response::err(401, "session invalid or expired")
            } else {
                Response::err(502, "core error")
            }
        }
        Err(status) => Response::err(status, "core unavailable"),
    }
}

fn check_post_guard(cfg: &WebConfig, req: &Request) -> Result<(), u16> {
    // CSRF: exact Origin + JSON content type on every POST.
    let scheme = if is_remote(cfg, req) { "https" } else { "http" };
    let want_origin = format!("{scheme}://{}", req.host.to_ascii_lowercase());
    match &req.origin {
        Some(o) if o.to_ascii_lowercase() == want_origin => {}
        _ => return Err(403),
    }
    match &req.content_type {
        Some(ct) if ct.to_ascii_lowercase().starts_with("application/json") => Ok(()),
        _ => Err(403),
    }
}

fn bearer(req: &Request) -> Option<String> {
    req.authorization
        .as_deref()
        .and_then(|a| a.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty() && t.len() <= 256)
        .map(str::to_string)
}

/// Subscription rate limit: 30/min per token hash, in-memory.
fn sub_rate_ok(token: &str) -> bool {
    use std::sync::Mutex;
    static BUCKETS: Mutex<Vec<(String, i64, u32)>> = Mutex::new(Vec::new());
    let now = crate::bootstrap_guard::now_epoch();
    let key = crate::aui::hash_token(token);
    let mut map = BUCKETS.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|(_, ts, _)| now - *ts < 60);
    if let Some(e) = map.iter_mut().find(|(k, _, _)| *k == key) {
        e.2 += 1;
        return e.2 <= 30;
    }
    if map.len() >= 1024 {
        return false;
    }
    map.push((key, now, 1));
    true
}

/// P6b public subscription: GET /sub/<token>[?format=raw|clash|json]
/// UA dispatch when no format: clash/mihomo -> clash,
/// sing-box -> json, else raw base64. Separate from the
/// panel random path; token is the credential. Response
/// carries no-store + no-referrer via SECURITY_HEADERS.
fn sub_route(cfg: &WebConfig, req: &Request) -> Response {
    let token = req.path.trim_start_matches("/sub/").trim_end_matches('/');
    if token.is_empty() || token.contains('/') || token.len() > 256 {
        return Response::err(404, "not found");
    }
    if !sub_rate_ok(token) {
        return Response::err(429, "rate limited");
    }
    let mut format = "raw";
    for pair in req.query.split('&') {
        if let Some(v) = pair.strip_prefix("format=") {
            format = match v {
                "clash" => "clash",
                "json" | "sing-box" => "json",
                _ => "raw",
            };
        }
    }
    if !req.query.contains("format=") {
        let ua = req
            .user_agent
            .clone()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ua.contains("clash") || ua.contains("mihomo") {
            format = "clash";
        } else if ua.contains("sing-box") || ua.contains("singbox") {
            format = "json";
        }
    }
    match rpc(
        cfg,
        json!({"v":1,"op":"sub.fetch","args":{"token":token,"format":format}}),
    ) {
        Ok(v) if v["ok"] == true => Response {
            status: 200,
            content_type: match v["result"]["content_type"].as_str() {
                Some("text/yaml; charset=utf-8") => "text/yaml; charset=utf-8",
                Some("application/json") => "application/json",
                _ => "text/plain; charset=utf-8",
            },
            body: v["result"]["body"]
                .as_str()
                .unwrap_or("")
                .as_bytes()
                .to_vec(),
            extra_headers: vec![
                "Cache-Control: no-store".into(),
                "Referrer-Policy: no-referrer".into(),
            ],
        },
        Ok(_) => Response::err(403, "subscription unavailable"),
        Err(status) => Response::err(status, "core unavailable"),
    }
}

fn route(cfg: &WebConfig, req: &Request) -> Response {
    if req.method == "GET" && req.path.starts_with("/sub/") {
        return sub_route(cfg, req);
    }
    // Remote requests must carry the random path prefix;
    // anything else gets a bare 404 with no panel fingerprint
    // (empty body, no assets, no login page to scan).
    let (path, prefix) = if is_remote(cfg, req) {
        let seg = req
            .path
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or("");
        let ok = seg.len() == 16
            && seg.bytes().all(|b| b.is_ascii_hexdigit())
            && matches!(rpc(cfg, json!({"v":1,"op":"remote.check","args":{"path":seg}})),
                Ok(v) if v["result"]["ok"] == true);
        if !ok {
            return Response {
                status: 404,
                content_type: "text/plain",
                body: Vec::new(),
                extra_headers: Vec::new(),
            };
        }
        let rest = req.path[seg.len() + 1..].to_string();
        (
            if rest.is_empty() { "/".into() } else { rest },
            format!("/{seg}"),
        )
    } else {
        (req.path.clone(), String::new())
    };
    match (req.method.as_str(), path.as_str()) {
        ("GET" | "HEAD", "/") => Response {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: asset("index.html"),
            extra_headers: Vec::new(),
        },
        ("GET" | "HEAD", "/app.css") => Response {
            status: 200,
            content_type: "text/css; charset=utf-8",
            body: asset("app.css"),
            extra_headers: Vec::new(),
        },
        ("GET" | "HEAD", "/app.js") => Response {
            status: 200,
            content_type: "text/javascript; charset=utf-8",
            body: asset("app.js"),
            extra_headers: Vec::new(),
        },
        ("GET" | "HEAD", "/icon.webp" | "/favicon.ico") => Response {
            status: 200,
            content_type: "image/webp",
            body: include_bytes!(concat!(env!("OUT_DIR"), "/icon.webp")).to_vec(),
            extra_headers: Vec::new(),
        },
        ("GET", "/api/status") => rpc_read(cfg, req, "status.read"),
        ("GET", "/api/users") => rpc_read(cfg, req, "users.list"),
        ("GET", "/api/certs") => rpc_read(cfg, req, "certs.read"),
        ("GET", "/api/stats") => rpc_read(cfg, req, "stats.read"),
        ("GET", "/api/tokens") => rpc_read(cfg, req, "api_token.list"),
        ("GET", "/api/alert") => rpc_read(cfg, req, "alert.read"),
        ("GET", "/api/inbounds") => rpc_read(cfg, req, "inbound.list"),
        ("POST", "/api/login") => {
            if let Err(status) = check_post_guard(cfg, req) {
                return Response::err(status, "origin or content-type rejected");
            }
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                return Response::err(400, "bad json");
            };
            let Some(token) = body.get("token").and_then(|v| v.as_str()) else {
                return Response::err(400, "token required");
            };
            if token.len() > 256 {
                return Response::err(400, "token too long");
            }
            let remote = is_remote(cfg, req);
            let req_rpc = if remote {
                json!({"v":1,"op":"auth.login",
                    "args":{"path":prefix.trim_start_matches('/'),"token":token}})
            } else {
                json!({"v":1,"op":"auth.enroll","args":{"token":token}})
            };
            match rpc(cfg, req_rpc) {
                Ok(v) if v["ok"] == true => {
                    let session = v["result"]["session"].as_str().unwrap_or("");
                    let csrf = v["result"]["csrf"].as_str().unwrap_or("");
                    let secure = if remote { "; Secure" } else { "" };
                    let cpath = if prefix.is_empty() { "/" } else { &prefix };
                    let mut resp =
                        Response::json(200, json!({"ok": true, "role": v["result"]["role"]}));
                    resp.extra_headers = vec![
                        format!("Set-Cookie: a-ui-session={session}; HttpOnly; SameSite=Strict; Path={cpath}{secure}"),
                        format!("Set-Cookie: a-ui-csrf={csrf}; SameSite=Strict; Path={cpath}{secure}"),
                    ];
                    resp
                }
                Ok(_) => Response::err(401, "bad credential"),
                Err(status) => Response::err(status, "core unavailable"),
            }
        }

        ("POST", "/api/op") => {
            // Bearer auth is not ambient: Origin not required,
            // JSON content type still enforced.
            let guard = if bearer(req).is_some() {
                match &req.content_type {
                    Some(ct) if ct.to_ascii_lowercase().starts_with("application/json") => Ok(()),
                    _ => Err(403),
                }
            } else {
                check_post_guard(cfg, req)
            };
            if let Err(status) = guard {
                return Response::err(status, "origin or content-type rejected");
            }
            let auth = if let Some(token) = bearer(req) {
                json!({"bearer": token})
            } else {
                let (Some(session), Some(csrf)) = (
                    cookie_value(&req.cookie, "a-ui-session"),
                    req.csrf_header.clone().filter(|s| !s.is_empty()),
                ) else {
                    return Response::err(401, "login required");
                };
                json!({"session": session, "csrf": csrf})
            };
            let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
                return Response::err(400, "bad json");
            };
            let op = body.get("op").and_then(|v| v.as_str()).unwrap_or("");
            // Web layer whitelist; core re-checks role/CSRF/idem.
            if !matches!(
                op,
                "user.add"
                    | "user.remove"
                    | "user.disable"
                    | "user.enable"
                    | "user.set_limit"
                    | "user.reset_credential"
                    | "user.sub_token"
                    | "user.export"
                    | "user.kick"
                    | "api_token.create"
                    | "api_token.rotate"
                    | "api_token.revoke"
                    | "alert.set"
                    | "alert.test"
                    | "alert.check"
                    | "selfcheck.run"
                    | "inbound.preview"
                    | "inbound.create"
                    | "inbound.update"
                    | "inbound.delete"
            ) {
                return Response::err(400, "op not allowed");
            }
            let args = body.get("args").cloned().unwrap_or_else(|| json!({}));
            let idem = body.get("idem").and_then(|v| v.as_str()).unwrap_or("");
            let mut req_rpc = json!({"v":1,"op":op,"idem":idem,"args":args});
            if let (Some(dst), Some(src)) = (req_rpc.as_object_mut(), auth.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            match rpc_timeout(cfg, req_rpc, 30) {
                Ok(v) if v["ok"] == true => Response::json(200, v["result"].clone()),
                Ok(v) => {
                    let e = v["error"].as_str().unwrap_or("core error").to_string();
                    let status = if e.contains("needs") || e.contains("session") {
                        403
                    } else {
                        400
                    };
                    Response::err(status, &e)
                }
                Err(status) => Response::err(status, "core unavailable"),
            }
        }
        ("POST", "/api/logout") => {
            if let Err(status) = check_post_guard(cfg, req) {
                return Response::err(status, "origin or content-type rejected");
            }
            let (Some(session), Some(csrf)) = (
                cookie_value(&req.cookie, "a-ui-session"),
                req.csrf_header.clone().filter(|s| !s.is_empty()),
            ) else {
                return Response::err(401, "login required");
            };
            let _ = rpc(
                cfg,
                json!({"v":1,"op":"auth.logout","session":session,"csrf":csrf,"args":{}}),
            );
            let mut resp = Response::json(200, json!({"ok": true}));
            let cpath = if prefix.is_empty() { "/" } else { &prefix };
            resp.extra_headers = vec![
                format!(
                    "Set-Cookie: a-ui-session=; HttpOnly; SameSite=Strict; Path={cpath}; Max-Age=0"
                ),
                format!("Set-Cookie: a-ui-csrf=; SameSite=Strict; Path={cpath}; Max-Age=0"),
            ];
            resp
        }
        _ => Response::err(404, "not found"),
    }
}

fn handle_conn(mut stream: TcpStream, cfg: &WebConfig) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(35)));
    let deadline = Instant::now() + cfg.total_deadline;
    match parse_request(&mut stream, cfg, deadline) {
        Ok(req) => {
            let head_only = req.method == "HEAD";
            let _ = &req.query;
            let resp = route(cfg, &req);
            write_response(&mut stream, &resp, head_only);
        }
        Err(status) => {
            let resp = Response::err(status, reason(status));
            write_response(&mut stream, &resp, false);
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

// ---------- embedded frontend (P4 blue-black, 3x-ui layout) ----------
// Assets live plain in src/aui_assets/, LZSS-compressed by
// build.rs (aarch64 size gate); inflate is the mirror decoder.

fn inflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let flag = data[i];
        i += 1;
        for bit in 0..8 {
            if i >= data.len() {
                break;
            }
            if flag & (1 << bit) != 0 {
                out.push(data[i]);
                i += 1;
            } else {
                if i + 1 >= data.len() {
                    return out;
                }
                let off = (((data[i] as usize) << 4) | ((data[i + 1] as usize) >> 4)) + 1;
                let len = ((data[i + 1] & 0xf) as usize) + 3;
                i += 2;
                let start = out.len().saturating_sub(off);
                for k in 0..len {
                    let b = out[start + k % off];
                    out.push(b);
                }
            }
        }
    }
    out
}

fn asset(name: &str) -> Vec<u8> {
    inflate(match name {
        "index.html" => include_bytes!(concat!(env!("OUT_DIR"), "/index.html.lz")),
        "app.css" => include_bytes!(concat!(env!("OUT_DIR"), "/app.css.lz")),
        _ => include_bytes!(concat!(env!("OUT_DIR"), "/app.js.lz")),
    })
}

#[cfg(test)]
fn app_js() -> String {
    String::from_utf8_lossy(&asset("app.js")).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aui;
    use std::path::Path;

    /// Spin a real core socket + web listener on an ephemeral
    /// port over a fixture root with one registry user.
    fn fixture() -> (PathBuf, u16, String) {
        let root = std::env::temp_dir().join(format!(
            "abox-aui-web-{}-{}",
            std::process::id(),
            aui::random_hex(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/ddr/users.d")).unwrap();
        std::fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        std::fs::write(
            root.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[]}}]}"#,
        )
        .unwrap();
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"11111111-1111-4111-8111-111111111111",
             "email":"vless-in/x","secret":"pw","quota_gb":1.0,"blocked":"quota",
             "used_up":2000000000i64,"used_down":0}
        ]});
        crate::users::write_registry(&root, &reg).unwrap();
        let sock = root.join("run/abox-ui/core.sock");
        let core = aui::Core::new(root.clone());
        std::thread::spawn(move || {
            let _ = aui::serve_socket(&sock, core);
        });
        for _ in 0..50 {
            if root.join("run/abox-ui/core.sock").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = WebConfig::new(root.join("run/abox-ui/core.sock"), port);
        std::thread::spawn(move || {
            let _ = serve_on(listener, cfg);
        });
        let token = aui::create_enroll(
            &root,
            aui::Role::Viewer,
            crate::bootstrap_guard::now_epoch(),
        )
        .unwrap();
        (root, port, token)
    }

    fn raw(port: u16, req: &[u8]) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        s.write_all(req).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn login(port: u16, token: &str) -> (String, String) {
        let body = json!({"token": token}).to_string();
        let req = format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = raw(port, req.as_bytes());
        assert!(resp.contains("200"), "login failed: {resp}");
        let grab = |name: &str| {
            resp.split(&format!("{name}="))
                .nth(1)
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        };
        (grab("a-ui-session"), grab("a-ui-csrf"))
    }

    #[test]
    fn login_flow_and_readonly_apis() {
        let (_root, port, token) = fixture();
        // Unauthenticated API is 401.
        let resp = raw(
            port,
            format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        );
        assert!(resp.contains("401"), "{resp}");
        // Page + assets carry CSP, no inline script.
        let resp = raw(
            port,
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        );
        assert!(
            resp.contains("200") && resp.contains("Content-Security-Policy"),
            "{resp}"
        );
        assert!(resp.contains("A-UI"));
        assert!(resp.contains("icon.webp"), "icon link: {resp}");
        let resp = raw(
            port,
            format!("HEAD /icon.webp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        );
        assert!(
            resp.contains("200") && resp.contains("image/webp"),
            "icon route: {}",
            &resp[..resp.len().min(200)]
        );
        let (session, csrf) = login(port, &token);
        let resp = raw(
            port,
            format!(
                "GET /api/users HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Cookie: a-ui-session={session}\r\nX-AUI-CSRF: {csrf}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(resp.contains("200"), "{resp}");
        assert!(resp.contains("alice"), "{resp}");
        // XSS: registry valid_name rejects markup names, and
        // the frontend only assigns data via textContent.
        assert!(!resp.contains("\"secret\""), "secret leaked: {resp}");
        assert!(app_js().contains("textContent"));
        assert!(!app_js().contains("innerHTML"), "innerHTML in frontend");
        // Missing CSRF header: 401.
        let resp = raw(
            port,
            format!(
                "GET /api/users HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Cookie: a-ui-session={session}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(resp.contains("401"), "{resp}");
    }

    #[test]
    fn smuggling_and_rebinding_samples_rejected() {
        let (_root, port, _token) = fixture();
        let host = format!("Host: 127.0.0.1:{port}");
        let cases: Vec<(Vec<u8>, &str)> = vec![
            // Duplicate Content-Length.
            (format!("POST /api/login HTTP/1.1\r\n{host}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes(), "400"),
            // TE + CL.
            (format!("POST /api/login HTTP/1.1\r\n{host}\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes(), "400"),
            // Chunked alone.
            (format!("POST /api/login HTTP/1.1\r\n{host}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").into_bytes(), "400"),
            // obs-fold.
            (format!("GET / HTTP/1.1\r\n{host}\r\n folded\r\n\r\n").into_bytes(), "400"),
            // Bare LF.
            (format!("GET / HTTP/1.1\n{host}\n\n").into_bytes(), "400"),
            // Absolute URI.
            (format!("GET http://evil.example/ HTTP/1.1\r\n{host}\r\n\r\n").into_bytes(), "400"),
            // Path traversal + encoded slash.
            (format!("GET /../etc/passwd HTTP/1.1\r\n{host}\r\n\r\n").into_bytes(), "400"),
            (format!("GET /%2e%2e%2fetc HTTP/1.1\r\n{host}\r\n\r\n").into_bytes(), "400"),
            // DNS rebinding Host.
            (b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_vec(), "403"),
            // Duplicate Host.
            (format!("GET / HTTP/1.1\r\n{host}\r\n{host}\r\n\r\n").into_bytes(), "400"),
            // Bad method.
            (format!("GET /%252e%252e%252fetc HTTP/1.1\r\n{host}\r\n\r\n").into_bytes(), "400"),
            (format!("GET / HTTP/1.1\r\n{host}\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n").into_bytes(), "400"),
            (format!("GET / HTTP/1.1\r\n{host}\r\nForwarded: for=1.2.3.4\r\n\r\n").into_bytes(), "400"),
            (b"GET / HTTP/1.1\r\nHost: [::1]:9\r\n\r\n".to_vec(), "403"),
            (b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".to_vec(), "403"),
            (format!("DELETE / HTTP/1.1\r\n{host}\r\n\r\n").into_bytes(), "405"),
            // Oversize body.
            (format!("POST /api/login HTTP/1.1\r\n{host}\r\nContent-Length: 70000\r\n\r\n").into_bytes(), "413"),
            // Oversize header.
            (format!("GET / HTTP/1.1\r\n{host}\r\nX-Big: {}\r\n\r\n", "a".repeat(20000)).into_bytes(), "431"),
        ];
        for (req, want) in cases {
            let resp = raw(port, &req);
            assert!(
                resp.contains(want),
                "want {want}, got: {}",
                resp.lines().next().unwrap_or("")
            );
        }
    }

    #[test]
    fn csrf_origin_and_content_type_required() {
        let (_root, port, token) = fixture();
        let body = json!({"token": token}).to_string();
        // No Origin: login CSRF rejected.
        let resp = raw(
            port,
            format!(
                "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
        // Cross-site Origin rejected.
        let resp = raw(
            port,
            format!(
                "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://evil.example\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
        // text/plain simple-request forgery rejected.
        let resp = raw(
            port,
            format!(
                "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\nContent-Type: text/plain\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
    }

    #[test]
    fn slow_connection_times_out() {
        let root = std::env::temp_dir().join(format!(
            "abox-aui-slow-{}-{}",
            std::process::id(),
            aui::random_hex(4).unwrap()
        ));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut cfg = WebConfig::new(root.join("core.sock"), port);
        cfg.read_timeout = Duration::from_millis(200);
        cfg.total_deadline = Duration::from_millis(400);
        std::thread::spawn(move || {
            let _ = serve_on(listener, cfg);
        });
        let start = Instant::now();
        // Partial header, then silence: server must give up.
        let resp = raw(port, b"GET / HTTP/1.1\r\nHost: 127.0");
        assert!(start.elapsed() < Duration::from_secs(3), "slow conn held");
        assert!(resp.contains("400"), "{resp}");
        let _ = Path::new(&root);
    }

    #[test]
    fn p3_write_route_guards() {
        let (_root, port, token) = fixture();
        let (session, csrf) = login(port, &token);
        let body = json!({"op":"user.disable","idem":"w1",
            "args":{"core":"xray","tag":"vless-in","name":"alice"}})
        .to_string();
        // Viewer session: core role gate -> 403.
        let resp = raw(
            port,
            format!(
                "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
                 Cookie: a-ui-session={session}\r\nX-AUI-CSRF: {csrf}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
        // Missing CSRF header -> 401 before core.
        let resp = raw(
            port,
            format!(
                "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
                 Cookie: a-ui-session={session}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("401"), "{resp}");
        // Non-whitelisted op -> 400.
        let body2 = json!({"op":"service.action","idem":"w2","args":{}}).to_string();
        let resp = raw(
            port,
            format!(
                "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
                 Cookie: a-ui-session={session}\r\nX-AUI-CSRF: {csrf}\r\n\
                 Content-Length: {}\r\n\r\n{body2}",
                body2.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("400"), "{resp}");
        assert!(!app_js().contains("innerHTML"));
    }

    #[test]
    fn p6b_bearer_and_sub_route() {
        let (root, port, _token) = fixture();
        // Owner enroll, create api token + sub token via core.
        let now = crate::bootstrap_guard::now_epoch();
        let enroll = aui::create_enroll(&root, aui::Role::Owner, now).unwrap();
        let (session, csrf) = login(port, &enroll);
        let post_op = |body: String| {
            raw(
                port,
                format!(
                    "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
                 Cookie: a-ui-session={session}\r\nX-AUI-CSRF: {csrf}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
        };
        let resp = post_op(
            json!({"op":"api_token.create","idem":"w1",
            "args":{"name":"ci","scope":"viewer","days":30}})
            .to_string(),
        );
        assert!(resp.contains("200"), "{resp}");
        let token = resp
            .split("\"token\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        // Bearer read without cookie/origin.
        let resp = raw(
            port,
            format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Authorization: Bearer {token}\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(resp.contains("200"), "{resp}");
        // Wrong bearer denied.
        let resp = raw(
            port,
            format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Authorization: Bearer wrong\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(resp.contains("401"), "{resp}");
        // Sub route: unblock alice, rotate, fetch raw+clash UA.
        let mut reg = crate::users::load_registry(&root, "xray", "vless-in")
            .unwrap()
            .unwrap();
        reg["users"][0]["blocked"] = json!("");
        crate::users::write_registry(&root, &reg).unwrap();
        std::fs::write(root.join("etc/ddr/.env"), "LINK_IP=203.0.113.10\n").unwrap();
        let resp = post_op(
            json!({"op":"user.sub_token","idem":"w2",
            "args":{"core":"xray","tag":"vless-in","name":"alice",
                    "action":"rotate","confirm":true}})
            .to_string(),
        );
        assert!(resp.contains("200"), "{resp}");
        let sub = resp
            .split("\"sub_token\":\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_string();
        let resp = raw(
            port,
            format!("GET /sub/{sub} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
        );
        assert!(resp.contains("200") && resp.contains("no-store"), "{resp}");
        let resp = raw(
            port,
            format!(
                "GET /sub/{sub} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             User-Agent: clash-verge\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(resp.contains("text/yaml"), "{resp}");
        let resp = raw(
            port,
            format!("GET /sub/{sub}?format=json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        );
        assert!(resp.contains("application/json"), "{resp}");
        let resp = raw(
            port,
            format!(
                "GET /sub/{} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
                "0".repeat(48)
            )
            .as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
    }

    #[test]
    fn remote_path_gate_and_login() {
        let (root, _port, _token) = fixture();
        let (path, cred) = aui::create_remote(&root, crate::bootstrap_guard::now_epoch()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut cfg = WebConfig::new(root.join("run/abox-ui/core.sock"), port);
        cfg.remote_host = Some(".trycloudflare.com".into());
        std::thread::spawn(move || {
            let _ = serve_on(listener, cfg);
        });
        let host = "Host: abc-def.trycloudflare.com";
        // Scanner paths: bare 404, no panel fingerprint.
        for p in ["/", "/admin", "/0000000000000000/", "/api/status"] {
            let resp = raw(
                port,
                format!("GET {p} HTTP/1.1\r\n{host}\r\n\r\n").as_bytes(),
            );
            assert!(resp.contains("404"), "{p}: {resp}");
            assert!(!resp.contains("A-UI"), "{p} leaked panel: {resp}");
        }
        // Wrong host suffix rejected.
        let resp = raw(
            port,
            format!("GET /{path}/ HTTP/1.1\r\nHost: evil.example\r\n\r\n").as_bytes(),
        );
        assert!(resp.contains("403"), "{resp}");
        // Real path serves the panel; forwarded headers from
        // cloudflared are tolerated in remote mode.
        let resp = raw(
            port,
            format!("GET /{path}/ HTTP/1.1\r\n{host}\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n")
                .as_bytes(),
        );
        assert!(resp.contains("200") && resp.contains("A-UI"), "{resp}");
        // Login with credential: Secure cookie scoped to path.
        let body = json!({"token": cred}).to_string();
        let resp = raw(
            port,
            format!(
                "POST /{path}/api/login HTTP/1.1\r\n{host}\r\n\
                 Origin: https://abc-def.trycloudflare.com\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert!(resp.contains("200"), "{resp}");
        assert!(resp.contains("Secure"), "{resp}");
        assert!(resp.contains(&format!("Path=/{path}")), "{resp}");
        // Dual theme assets present.
        assert!(app_js().contains("aui-theme"));
        let css = String::from_utf8_lossy(&asset("app.css")).into_owned();
        assert!(css.contains("data-theme=light"), "light theme missing");
    }
}
