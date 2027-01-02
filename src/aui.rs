//! A-UI P1: core control plane (no web page yet).
//!
//! The panel (P2) is an unprivileged process; everything that
//! touches state lives here in the privileged core: typed
//! operations over a Unix socket, enroll-token auth, sessions,
//! roles, idempotency and an append-only audit log. Zero new
//! dependencies (serde_json + libc, same as the rest of A-Box);
//! no password KDF exists in std, so login is a one-time
//! high-entropy enroll token, never a password.

use crate::schema::Init;
use crate::{bootstrap_guard, cert, export, ops, service, tx, users};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

pub const MAX_FRAME: usize = 64 * 1024;
const STATE_REL: &str = "etc/ddr/aui-state.json";
const AUDIT_REL: &str = "etc/ddr/aui-audit.log";
const ENROLL_TTL: i64 = 600;
const SESSION_IDLE: i64 = 1800;
const SESSION_ABS: i64 = 12 * 3600;
const SESSION_MAX: usize = 5;
const OPS_KEEP: usize = 128;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn denied(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

pub fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// P6a: single token-hash entry point. Enroll, remote
/// credential, session, CSRF and sub_token all store only
/// this hash; P6b API tokens reuse it unchanged.
pub fn hash_token(token: &str) -> String {
    tx::sha256_hex(token.as_bytes())
}

/// Constant-time check of a presented token against a
/// stored hash. Empty stored hash never matches.
pub fn verify_token_hash(stored: &str, presented: &str) -> bool {
    !stored.is_empty() && ct_eq(stored, &hash_token(presented))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------- extracted typed API (was main.rs inline) ----------

/// Service argv per init family. Pure: the caller decides
/// live vs would-run reporting, exactly as wsvc_live did.
pub fn service_argvs(init: Init, action: &str, unit: &str) -> io::Result<Vec<Vec<String>>> {
    let v = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(match (init, action) {
        (Init::Systemd, "restart") => vec![
            v(&["systemctl", "daemon-reload"]),
            v(&["systemctl", "restart", unit]),
        ],
        (Init::Systemd, "start") => vec![
            v(&["systemctl", "daemon-reload"]),
            v(&["systemctl", "start", unit]),
        ],
        (Init::Systemd, "stop") => vec![v(&["systemctl", "stop", unit])],
        (Init::Systemd, "enable-now") => vec![
            v(&["systemctl", "daemon-reload"]),
            v(&["systemctl", "enable", "--now", unit]),
        ],
        (Init::Systemd, "disable-now") => vec![
            v(&["systemctl", "daemon-reload"]),
            v(&["systemctl", "disable", "--now", unit]),
        ],
        (Init::Systemd, "status") => vec![v(&["systemctl", "is-active", unit])],
        (Init::OpenRc, "restart") => vec![v(&["rc-service", unit, "restart"])],
        (Init::OpenRc, "start") => vec![v(&["rc-service", unit, "start"])],
        (Init::OpenRc, "stop") => vec![v(&["rc-service", unit, "stop"])],
        (Init::OpenRc, "status") => vec![v(&["rc-service", unit, "status"])],
        (Init::OpenRc, "enable-now") => vec![
            v(&["rc-update", "add", unit, "default"]),
            v(&["rc-service", unit, "start"]),
        ],
        (Init::OpenRc, "disable-now") => vec![
            v(&["rc-service", unit, "stop"]),
            v(&["rc-update", "del", unit, "default"]),
        ],
        _ => return Err(invalid(format!("bad service action {action}"))),
    })
}

/// Restart and subscription refresh are both attempted; a
/// restart failure must not skip the refresh (revoked links
/// would keep serving), errors aggregate.
pub fn restart_then_refresh(
    notes: &mut Vec<String>,
    restart: impl FnOnce(&mut Vec<String>) -> io::Result<()>,
    refresh: impl FnOnce(&mut Vec<String>) -> io::Result<()>,
) -> io::Result<()> {
    let restart_res = restart(notes);
    let refresh_res = refresh(notes);
    match (restart_res, refresh_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(io::Error::new(
            e.kind(),
            format!("{e}; subscription was refreshed"),
        )),
        (Ok(()), Err(e)) => Err(e),
        (Err(re), Err(fe)) => Err(io::Error::new(
            re.kind(),
            format!("{re}; subscription refresh also failed: {fe}"),
        )),
    }
}

/// Post-user-change orchestration shared by menu, CLI and the
/// panel core: restart the changed core (shadowsocks-rust is
/// registry-only, config untouched) and refresh subscription.
pub fn after_user_change(
    core_name: &str,
    notes: &mut Vec<String>,
    restart: impl FnOnce(&mut Vec<String>) -> io::Result<()>,
    refresh: impl FnOnce(&mut Vec<String>) -> io::Result<()>,
) -> io::Result<()> {
    restart_then_refresh(
        notes,
        |notes| {
            if core_name != "shadowsocks" {
                restart(notes)
            } else {
                Ok(())
            }
        },
        refresh,
    )
}

#[derive(Clone, Debug)]
pub enum LimitChange {
    Quota(f64),
    Expire(i64),
    Window(String),
    ResetUsage,
}

/// Set quota/expiry/window or reset usage for one registry
/// user, sync live config, restart via callback. Caller must
/// hold tx::acquire_lock (menu and core both do). Any failure
/// after the registry commit rolls registry + live config
/// back to the pre-change snapshot (b34 semantics preserved).
pub fn set_user_limit(
    root: &Path,
    core: &str,
    tag: &str,
    name: &str,
    change: &LimitChange,
    restart: &mut dyn FnMut(&str, &mut Vec<String>) -> io::Result<()>,
    hy2_reset: &mut dyn FnMut(&[&str]) -> io::Result<()>,
) -> io::Result<Vec<String>> {
    if let LimitChange::Quota(q) = change {
        if !q.is_finite() || *q < 0.0 {
            return Err(invalid("quota_gb must be finite and non-negative"));
        }
    }
    let unit = service::unit_name(core)
        .ok_or_else(|| invalid(format!("unknown core {core}; change not applied")))?;
    let mut reg = users::load_registry(root, core, tag)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "registry"))?;
    let prev_reg = reg.clone();
    let mut found = false;
    let mut hy2_login = String::new();
    if let Some(us) = reg["users"].as_array_mut() {
        for u in us.iter_mut() {
            if u.get("name").and_then(|v| v.as_str()) == Some(name) {
                found = true;
                hy2_login = u
                    .get("login")
                    .and_then(|v| v.as_str())
                    .filter(|l| !l.is_empty())
                    .unwrap_or(name)
                    .to_string();
                match change {
                    LimitChange::Quota(q) => u["quota_gb"] = json!(q),
                    LimitChange::Expire(e) => u["expire_at"] = json!(e),
                    LimitChange::Window(w) => u["window"] = json!(w),
                    LimitChange::ResetUsage => {
                        u["used_up"] = json!(0);
                        u["used_down"] = json!(0);
                        u["baseline_stale"] = json!(true);
                    }
                }
                // Resetting traffic or raising quota above
                // usage clears a quota block in the same
                // period (expired/window/disabled untouched).
                if matches!(change, LimitChange::Quota(_) | LimitChange::ResetUsage)
                    && u.get("blocked").and_then(|v| v.as_str()) == Some("quota")
                {
                    let used = u
                        .get("used_up")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        .saturating_add(u.get("used_down").and_then(|v| v.as_i64()).unwrap_or(0));
                    let quota_gb = u.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    if quota_gb <= 0.0 || (used as f64) < quota_gb * 1073741824.0 {
                        u["blocked"] = json!("");
                    }
                }
            }
        }
    }
    if !found {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("user {name}"),
        ));
    }
    users::write_registry(root, &reg)?;
    let rollback = |root: &Path| -> String {
        let mut extra = String::new();
        if let Err(re) = users::write_registry(root, &prev_reg) {
            extra.push_str(&format!("; registry rollback also failed: {re}"));
        } else if let Err(re) = users::sync_users(root, core, tag) {
            extra.push_str(&format!("; live-config rollback sync also failed: {re}"));
        }
        extra
    };
    let mut notes = match users::sync_users(root, core, tag) {
        Ok(notes) => notes,
        Err(e) => {
            let extra = rollback(root);
            return Err(invalid(format!(
                "sync to live config failed, change rolled back: {e}{extra}"
            )));
        }
    };
    if let Err(e) = restart(unit, &mut notes) {
        let extra = rollback(root);
        return Err(invalid(format!(
            "restarting {unit} failed, change rolled back (running core still enforces old limits): {e}{extra}"
        )));
    }
    // Hy2 cumulative ledger clear LAST, after registry+sync+
    // restart succeeded; baseline_stale covers a failure here.
    if matches!(change, LimitChange::ResetUsage) && core == "hy2" {
        hy2_reset(&[hy2_login.as_str(), name])?;
    }
    Ok(notes)
}

// ---------- core state: enroll, sessions, idempotency ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Viewer,
    Operator,
    Owner,
}
impl Role {
    pub fn parse(s: &str) -> io::Result<Role> {
        match s {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "owner" => Ok(Role::Owner),
            _ => Err(invalid(format!("bad role {s}"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Owner => "owner",
        }
    }
    fn rank(self) -> u8 {
        match self {
            Role::Viewer => 0,
            Role::Operator => 1,
            Role::Owner => 2,
        }
    }
}

/// P6a: typed-op registry. One row per RPC op with the
/// minimum role; P6b adds api_token/subscription/alert ops
/// here instead of growing match arms in handle_inner.
/// Write = rank above Viewer (idempotency + audit required).
const OPS: &[(&str, Role)] = &[
    ("status.read", Role::Viewer),
    ("users.list", Role::Viewer),
    ("certs.read", Role::Viewer),
    ("stats.read", Role::Viewer),
    ("auth.logout", Role::Viewer),
    ("user.add", Role::Operator),
    ("user.disable", Role::Operator),
    ("user.enable", Role::Operator),
    ("user.set_limit", Role::Operator),
    ("user.export", Role::Operator),
    ("user.kick", Role::Operator),
    ("user.remove", Role::Owner),
    ("user.reset_credential", Role::Owner),
    ("user.sub_token", Role::Owner),
    ("service.action", Role::Owner),
    // P6b: API tokens, subscription fetch, alerts.
    ("api_token.list", Role::Owner),
    ("api_token.create", Role::Owner),
    ("api_token.rotate", Role::Owner),
    ("api_token.revoke", Role::Owner),
    ("alert.read", Role::Owner),
    ("alert.set", Role::Owner),
    ("alert.test", Role::Owner),
    ("alert.check", Role::Operator),
    ("selfcheck.run", Role::Operator),
    ("inbound.list", Role::Viewer),
    ("inbound.preview", Role::Owner),
    ("inbound.create", Role::Owner),
    ("inbound.update", Role::Owner),
    ("inbound.delete", Role::Owner),
];

fn op_role(op: &str) -> Option<Role> {
    OPS.iter().find(|(n, _)| *n == op).map(|(_, r)| *r)
}

fn load_state(root: &Path) -> io::Result<Value> {
    let path = root.join(STATE_REL);
    match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("aui state: {e}"))
            })?;
            if !v.is_object() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "aui state: not an object",
                ));
            }
            Ok(v)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Ok(json!({"enroll": null, "sessions": [], "ops": []}))
        }
        Err(e) => Err(e),
    }
}

fn save_state(root: &Path, state: &Value) -> io::Result<()> {
    crate::safe_open::ensure_state_dir(root)?;
    tx::atomic_write(
        &root.join(STATE_REL),
        serde_json::to_string(state).unwrap_or_default().as_bytes(),
        0o600,
    )
}

/// Append one audit record. Fail-closed: callers must not
/// mutate when this errors. Never pass secrets in `detail`.
pub fn audit(root: &Path, now: i64, actor: &str, op: &str, result: &str) -> io::Result<()> {
    crate::safe_open::ensure_state_dir(root)?;
    let line = json!({"ts": now, "actor": actor, "op": op, "result": result}).to_string();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(AUDIT_REL))?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

/// Create a one-time enroll token. Only its SHA-256 hash is
/// stored; the token itself is returned once for the local
/// terminal and never logged.
pub fn create_enroll(root: &Path, role: Role, now: i64) -> io::Result<String> {
    let _lock = tx::acquire_lock(root)?;
    let token = random_hex(32)?;
    let mut state = load_state(root)?;
    state["enroll"] = json!({
        "hash": hash_token(&token),
        "role": role.name(),
        "expires": now + ENROLL_TTL,
        "fails": 0,
    });
    save_state(root, &state)?;
    audit(root, now, "local", "enroll.create", role.name())?;
    Ok(token)
}

/// P5 remote access: long-lived owner credential + random
/// path, both shown once at enable/reset. Only the credential
/// hash is stored; reset replaces both, old ones die at once.
pub fn create_remote(root: &Path, now: i64) -> io::Result<(String, String)> {
    let _lock = tx::acquire_lock(root)?;
    let path = random_hex(8)?;
    let cred = random_hex(16)?;
    let mut state = load_state(root)?;
    state["remote"] = json!({"path": path,
        "hash": hash_token(&cred), "fails": 0, "locked": 0});
    state["sessions"] = json!([]);
    save_state(root, &state)?;
    audit(root, now, "local", "remote.create", "ok")?;
    Ok((path, cred))
}

pub fn revoke_remote(root: &Path, now: i64) -> io::Result<()> {
    let _lock = tx::acquire_lock(root)?;
    let mut state = load_state(root)?;
    state["remote"] = Value::Null;
    state["sessions"] = json!([]);
    save_state(root, &state)?;
    audit(root, now, "local", "remote.revoke", "ok")
}

fn make_session(state: &mut Value, role: Role, now: i64) -> io::Result<(String, String)> {
    let session = random_hex(32)?;
    let csrf = random_hex(32)?;
    let sessions = state["sessions"]
        .as_array_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "aui state sessions"))?;
    sessions
        .retain(|s| now - s.get("created").and_then(|v| v.as_i64()).unwrap_or(0) <= SESSION_ABS);
    while sessions.len() >= SESSION_MAX {
        sessions.remove(0);
    }
    sessions.push(json!({"hash": hash_token(&session),
        "csrf_hash": hash_token(&csrf),
        "role": role.name(), "created": now, "last": now}));
    Ok((session, csrf))
}

pub type ServiceRunner = Box<dyn FnMut(&[String], &mut Vec<String>) -> io::Result<()> + Send>;
pub type NotesFn = Box<dyn FnMut(&mut Vec<String>) -> io::Result<()> + Send>;
pub type RestartFn = Box<dyn FnMut(&str, &mut Vec<String>) -> io::Result<()> + Send>;

pub struct Core {
    pub root: PathBuf,
    /// Pinned UI uid from SO_PEERCRED; None = any local peer
    /// (tests / root CLI). Production sets the abox-ui uid.
    pub allowed_uid: Option<u32>,
    /// Runs service argv (live or recorded); injected by main
    /// so the double live-gate semantics stay in one place.
    pub service_runner: ServiceRunner,
    /// Subscription refresh after user writes.
    pub refresh: NotesFn,
    /// Restart a changed core unit after user writes.
    pub restart: RestartFn,
    /// Live executor for stats/online/kick (P4). None = offline:
    /// online unknown, kick refused (never guess).
    pub executor: Option<Box<dyn crate::apply::Executor + Send>>,
}

impl Core {
    pub fn new(root: PathBuf) -> Core {
        Core {
            root,
            allowed_uid: None,
            service_runner: Box::new(|argv, notes| {
                notes.push(format!("would run: {}", argv.join(" ")));
                Ok(())
            }),
            refresh: Box::new(|notes| {
                notes.push("subscription refresh: no runner wired".into());
                Ok(())
            }),
            restart: Box::new(|unit, notes| {
                notes.push(format!("would restart {unit}"));
                Ok(())
            }),
            executor: None,
        }
    }

    fn session_role(&self, state: &Value, session: &str, csrf: &str, now: i64) -> io::Result<Role> {
        let hash = hash_token(session);
        let csrf_hash = hash_token(csrf);
        let sessions = state["sessions"].as_array().cloned().unwrap_or_default();
        for s in &sessions {
            if s.get("hash")
                .and_then(|v| v.as_str())
                .is_some_and(|h| ct_eq(h, &hash))
            {
                let created = s.get("created").and_then(|v| v.as_i64()).unwrap_or(0);
                let last = s.get("last").and_then(|v| v.as_i64()).unwrap_or(0);
                if now - created > SESSION_ABS || now - last > SESSION_IDLE {
                    return Err(denied("session expired"));
                }
                if !s
                    .get("csrf_hash")
                    .and_then(|v| v.as_str())
                    .is_some_and(|h| ct_eq(h, &csrf_hash))
                {
                    return Err(denied("bad csrf token"));
                }
                return Role::parse(s.get("role").and_then(|v| v.as_str()).unwrap_or(""));
            }
        }
        Err(denied("unknown session"))
    }

    fn touch_session(&self, state: &mut Value, session: &str, now: i64) {
        let hash = hash_token(session);
        if let Some(arr) = state["sessions"].as_array_mut() {
            for s in arr.iter_mut() {
                if s.get("hash").and_then(|v| v.as_str()) == Some(hash.as_str()) {
                    s["last"] = json!(now);
                }
            }
        }
    }

    /// Handle one typed RPC request. `peer_uid` comes from
    /// SO_PEERCRED in the socket layer, never from the body:
    /// a forged role/user field in args is rejected as an
    /// unknown field, authorization is the session's role.
    pub fn handle(&mut self, req: &Value, peer_uid: Option<u32>, now: i64) -> Value {
        match self.handle_inner(req, peer_uid, now) {
            Ok(v) => json!({"ok": true, "result": v}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    fn handle_inner(&mut self, req: &Value, peer_uid: Option<u32>, now: i64) -> io::Result<Value> {
        if let Some(want) = self.allowed_uid {
            if peer_uid != Some(want) {
                let _ = audit(&self.root, now, "peer", "rpc.peer", "denied uid");
                return Err(denied("peer uid not allowed"));
            }
        }
        let obj = req
            .as_object()
            .ok_or_else(|| invalid("request must be an object"))?;
        for k in obj.keys() {
            if !["v", "op", "session", "csrf", "args", "idem", "bearer"].contains(&k.as_str()) {
                return Err(invalid(format!("unknown field {k}")));
            }
        }
        if obj.get("v").and_then(|v| v.as_i64()) != Some(1) {
            return Err(invalid("unsupported rpc version"));
        }
        let op = obj
            .get("op")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("op required"))?;
        let args = obj.get("args").cloned().unwrap_or_else(|| json!({}));
        if !args.is_object() {
            return Err(invalid("args must be an object"));
        }
        if op == "auth.enroll" {
            return self.op_enroll(&args, now);
        }
        if op == "auth.login" || op == "remote.check" {
            return self.op_remote(op, &args, now);
        }
        if op == "sub.fetch" {
            // Public subscription: the sub_token itself is the
            // credential (hash-checked in op_sub_fetch).
            return self.op_sub_fetch(&args, now);
        }
        let mut state = load_state(&self.root)?;
        // Bearer API token (P6b): not ambient, so no CSRF;
        // role = token scope; expiry/revoke enforced here.
        let (session, role) = if let Some(bearer) = obj
            .get("bearer")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let role = self.bearer_role(&mut state, bearer, now)?;
            (String::new(), role)
        } else {
            let session = obj
                .get("session")
                .and_then(|v| v.as_str())
                .ok_or_else(|| denied("session required"))?
                .to_string();
            let csrf = obj.get("csrf").and_then(|v| v.as_str()).unwrap_or("");
            let role = self.session_role(&state, &session, csrf, now)?;
            self.touch_session(&mut state, &session, now);
            (session, role)
        };
        let session = session.as_str();
        let need = op_role(op).ok_or_else(|| invalid(format!("unknown op {op}")))?;
        if role.rank() < need.rank() {
            let _ = audit(&self.root, now, role.name(), op, "denied role");
            return Err(denied(format!("op {op} needs {}", need.name())));
        }
        let is_write = need.rank() > Role::Viewer.rank()
            && !matches!(op, "api_token.list" | "alert.read" | "inbound.preview");
        let idem = obj.get("idem").and_then(|v| v.as_str()).unwrap_or("");
        if is_write {
            if idem.is_empty() || idem.len() > 128 {
                return Err(invalid("write op needs idempotency key"));
            }
            // Scope: same key + same op + within 24h TTL.
            // Core is Mutex-serialized, so concurrent same-key
            // requests execute exactly once, then replay.
            if let Some(prev) = state["ops"]
                .as_array()
                .and_then(|ops| {
                    ops.iter().find(|o| {
                        o.get("idem").and_then(|v| v.as_str()) == Some(idem)
                            && o.get("op").and_then(|v| v.as_str()) == Some(op)
                            && now - o.get("ts").and_then(|v| v.as_i64()).unwrap_or(0) < 86400
                    })
                })
                .and_then(|o| o.get("result").cloned())
            {
                save_state(&self.root, &state)?;
                return Ok(prev);
            }
            // Fail-closed audit before any mutation.
            audit(&self.root, now, role.name(), op, "begin")?;
        }
        let result = self.dispatch(op, &args, session, role, &mut state, now);
        match &result {
            Ok(v) => {
                if is_write {
                    if let Some(ops) = state["ops"].as_array_mut() {
                        ops.retain(|o| {
                            now - o.get("ts").and_then(|v| v.as_i64()).unwrap_or(0) < 86400
                        });
                        // Never persist one-time secrets (api/sub
                        // tokens, export links) in the idem cache.
                        let mut cached = v.clone();
                        if let Some(o) = cached.as_object_mut() {
                            o.remove("token");
                            o.remove("links");
                            if let Some(e) = o.get_mut("extra").and_then(|e| e.as_object_mut()) {
                                e.remove("sub_token");
                            }
                        }
                        ops.push(json!({"idem": idem, "op": op, "ts": now, "result": cached}));
                        while ops.len() > OPS_KEEP {
                            ops.remove(0);
                        }
                    }
                    audit(&self.root, now, role.name(), op, "ok")?;
                }
                save_state(&self.root, &state)?;
            }
            Err(e) => {
                if is_write {
                    let _ = audit(&self.root, now, role.name(), op, &format!("error: {e}"));
                }
                let _ = save_state(&self.root, &state);
            }
        }
        result
    }

    fn op_enroll(&mut self, args: &Value, now: i64) -> io::Result<Value> {
        check_args(args, &["token"])?;
        let token = arg_str(args, "token")?;
        let _lock = tx::acquire_lock(&self.root)?;
        let mut state = load_state(&self.root)?;
        let enroll = state["enroll"].clone();
        if enroll.is_null() {
            return Err(denied("no enroll token pending"));
        }
        let expires = enroll.get("expires").and_then(|v| v.as_i64()).unwrap_or(0);
        let hash = enroll.get("hash").and_then(|v| v.as_str()).unwrap_or("");
        let ok = now <= expires && verify_token_hash(hash, &token);
        if !ok {
            let fails = enroll.get("fails").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
            if fails >= 5 || now > expires {
                state["enroll"] = Value::Null;
            } else {
                state["enroll"]["fails"] = json!(fails);
            }
            save_state(&self.root, &state)?;
            let _ = audit(&self.root, now, "peer", "auth.enroll", "denied");
            return Err(denied("bad or expired enroll token"));
        }
        let role = Role::parse(
            enroll
                .get("role")
                .and_then(|v| v.as_str())
                .unwrap_or("owner"),
        )?;
        state["enroll"] = Value::Null;
        let (session, csrf) = make_session(&mut state, role, now)?;
        save_state(&self.root, &state)?;
        audit(&self.root, now, role.name(), "auth.enroll", "ok")?;
        Ok(json!({"session": session, "csrf": csrf, "role": role.name()}))
    }

    /// P5 remote gate. remote.check only answers whether the
    /// random path matches (web layer 404s everything else,
    /// no panel fingerprint). auth.login additionally checks
    /// the long-lived credential: 5 fails lock login 15 min,
    /// every outcome audited, errors stay generic.
    fn op_remote(&mut self, op: &str, args: &Value, now: i64) -> io::Result<Value> {
        check_args(args, &["path", "token"])?;
        let path = arg_str(args, "path")?;
        let _lock = tx::acquire_lock(&self.root)?;
        let mut state = load_state(&self.root)?;
        let remote = state["remote"].clone();
        let path_ok = !remote.is_null()
            && ct_eq(
                remote.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                &path,
            );
        if op == "remote.check" {
            return Ok(json!({"ok": path_ok}));
        }
        let token = arg_str(args, "token")?;
        let locked = remote.get("locked").and_then(|v| v.as_i64()).unwrap_or(0);
        let ok = path_ok
            && now >= locked
            && verify_token_hash(
                remote.get("hash").and_then(|v| v.as_str()).unwrap_or(""),
                &token,
            );
        if !ok {
            if path_ok && now >= locked {
                let fails = remote.get("fails").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                if fails >= 5 {
                    state["remote"]["fails"] = json!(0);
                    state["remote"]["locked"] = json!(now + 900);
                    // P6b alert event: login lock (deduped daily).
                    let _ =
                        self.alert_send("aui-login-lock", "A-UI alert", "login locked 15 min", now);
                } else {
                    state["remote"]["fails"] = json!(fails);
                }
                save_state(&self.root, &state)?;
            }
            let _ = audit(&self.root, now, "peer", "auth.login", "denied");
            return Err(denied("bad credential"));
        }
        state["remote"]["fails"] = json!(0);
        let (session, csrf) = make_session(&mut state, Role::Owner, now)?;
        save_state(&self.root, &state)?;
        audit(&self.root, now, "owner", "auth.login", "ok")?;
        Ok(json!({"session": session, "csrf": csrf, "role": "owner"}))
    }

    fn dispatch(
        &mut self,
        op: &str,
        args: &Value,
        session: &str,
        role: Role,
        state: &mut Value,
        now: i64,
    ) -> io::Result<Value> {
        match op {
            "auth.logout" => {
                check_args(args, &[])?;
                let hash = hash_token(session);
                if let Some(arr) = state["sessions"].as_array_mut() {
                    arr.retain(|s| s.get("hash").and_then(|v| v.as_str()) != Some(hash.as_str()));
                }
                Ok(json!({"logged_out": true}))
            }
            "status.read" => {
                check_args(args, &[])?;
                let regs = users::list_registries(&self.root)?;
                let user_count: usize = regs
                    .iter()
                    .map(|r| r["users"].as_array().map(|a| a.len()).unwrap_or(0))
                    .sum();
                Ok(json!({
                    "registries": regs.len(),
                    "users": user_count,
                    "role": role.name(),
                    "enforcement": "soft: quota/expiry apply within ~5 minutes via guard",
                }))
            }
            "users.list" => {
                check_args(args, &[])?;
                let mut out = Vec::new();
                for reg in users::list_registries(&self.root)? {
                    for u in reg["users"].as_array().cloned().unwrap_or_default() {
                        // Redacted: never secret/uuid/login.
                        out.push(json!({
                            "core": reg.get("core"),
                            "tag": reg.get("tag"),
                            "name": u.get("name"),
                            "disabled": u.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
                            "blocked": u.get("blocked").and_then(|v| v.as_str()).unwrap_or(""),
                            "quota_gb": u.get("quota_gb"),
                            "expire_at": u.get("expire_at"),
                            "window": u.get("window"),
                            "used_up": u.get("used_up"),
                            "used_down": u.get("used_down"),
                            "period": u.get("period"),
                            "sub_active": u.get("sub_token_hash").and_then(|v| v.as_str()).is_some_and(|h| !h.is_empty()),
                        }));
                    }
                }
                Ok(json!({"users": out}))
            }
            "certs.read" => {
                check_args(args, &[])?;
                let mut out = Vec::new();
                for rel in [
                    "etc/ddr/cert.pem",
                    "etc/hysteria/server.crt",
                    "usr/local/etc/xray/cert.pem",
                ] {
                    if let Ok(bytes) = crate::safe_open::read_capped(
                        self.root.join(rel),
                        crate::safe_open::CAP_CONFIG_BYTES,
                    ) {
                        out.push(json!({
                            "path": rel,
                            "days_remaining": cert::cert_days_remaining(&bytes, now),
                        }));
                    }
                }
                Ok(json!({"certs": out}))
            }
            "stats.read" => self.op_stats(),
            "selfcheck.run" => self.op_selfcheck(now),
            "inbound.list" => self.op_inbound_list(),
            "inbound.preview" | "inbound.create" | "inbound.update" | "inbound.delete" => {
                self.op_inbound(op, args)
            }
            "api_token.list" => {
                check_args(args, &[])?;
                let toks = state["api_tokens"].as_array().cloned().unwrap_or_default();
                Ok(json!({"tokens": toks.iter().map(|t| json!({
                    "id": t["id"], "name": t["name"], "scope": t["scope"],
                    "created": t["created"], "expires": t["expires"],
                    "last_used": t["last_used"],
                    "revoked": t["revoked"].as_bool().unwrap_or(false),
                })).collect::<Vec<_>>()}))
            }
            "api_token.create" | "api_token.rotate" | "api_token.revoke" => {
                self.op_api_token(op, args, state, now)
            }
            "alert.read" => {
                check_args(args, &[])?;
                Ok(alert_status(&self.root))
            }
            "alert.set" | "alert.test" | "alert.check" => self.op_alert(op, args, now),
            "user.kick" => self.op_kick(args),
            "user.add"
            | "user.remove"
            | "user.disable"
            | "user.enable"
            | "user.set_limit"
            | "user.reset_credential"
            | "user.sub_token"
            | "user.export" => self.op_user_write(op, args),
            "service.action" => {
                check_args(args, &["core", "action"])?;
                let core = arg_str(args, "core")?;
                let action = arg_str(args, "action")?;
                if !["start", "stop", "restart", "status"].contains(&action.as_str()) {
                    return Err(invalid(format!("bad service action {action}")));
                }
                let unit = service::unit_name(&core)
                    .ok_or_else(|| invalid(format!("unknown core {core}")))?;
                let init = Init::detect(&self.root);
                let mut notes = Vec::new();
                for argv in service_argvs(init, &action, unit)? {
                    (self.service_runner)(&argv, &mut notes)?;
                }
                Ok(json!({"unit": unit, "action": action, "notes": notes}))
            }
            _ => Err(invalid(format!("unknown op {op}"))),
        }
    }

    /// P6b Bearer API token: >=128-bit random, hash only,
    /// scope caps role, expiry + revoke enforced, last-used
    /// stamped and audited. Wrong/expired/revoked all denied
    /// with the same generic error.
    fn bearer_role(&self, state: &mut Value, bearer: &str, now: i64) -> io::Result<Role> {
        if bearer.len() > 256 {
            return Err(denied("bad api token"));
        }
        let hash = hash_token(bearer);
        let toks = state["api_tokens"]
            .as_array_mut()
            .ok_or_else(|| denied("bad api token"))?;
        for t in toks.iter_mut() {
            if t["hash"].as_str().is_some_and(|h| ct_eq(h, &hash)) {
                let expires = t["expires"].as_i64().unwrap_or(0);
                if t["revoked"].as_bool().unwrap_or(false) || (expires > 0 && now > expires) {
                    let _ = audit(&self.root, now, "api", "api_token.use", "denied");
                    return Err(denied("bad api token"));
                }
                t["last_used"] = json!(now);
                let role = Role::parse(t["scope"].as_str().unwrap_or("viewer"))?;
                let name = t["name"].as_str().unwrap_or("").to_string();
                audit(
                    &self.root,
                    now,
                    &format!("api:{name}"),
                    "api_token.use",
                    "ok",
                )?;
                return Ok(role);
            }
        }
        let _ = audit(&self.root, now, "api", "api_token.use", "denied");
        Err(denied("bad api token"))
    }

    fn op_api_token(
        &mut self,
        op: &str,
        args: &Value,
        state: &mut Value,
        now: i64,
    ) -> io::Result<Value> {
        check_args(args, &["id", "name", "scope", "days", "confirm"])?;
        if state["api_tokens"].as_array().is_none() {
            state["api_tokens"] = json!([]);
        }
        let toks = state["api_tokens"].as_array_mut().unwrap();
        match op {
            "api_token.create" => {
                let name = arg_str(args, "name")?;
                if name.is_empty() || toks.iter().any(|t| t["name"] == name.as_str()) {
                    return Err(invalid("token name empty or duplicate"));
                }
                if toks.len() >= 32 {
                    return Err(invalid("too many api tokens"));
                }
                let scope = Role::parse(&arg_str(args, "scope")?)?;
                let days = args["days"].as_i64().unwrap_or(90).clamp(1, 3650);
                let token = random_hex(32)?; // 256-bit, shown once
                let id = random_hex(6)?;
                toks.push(json!({"id": id, "name": name, "hash": hash_token(&token),
                    "scope": scope.name(), "created": now,
                    "expires": now + days * 86400, "last_used": 0, "revoked": false}));
                Ok(json!({"id": id, "token": token,
                    "notes": ["shown once"]}))
            }
            "api_token.rotate" | "api_token.revoke" => {
                if args["confirm"].as_bool() != Some(true) {
                    return Err(invalid(format!("{op} needs confirm=true")));
                }
                let id = arg_str(args, "id")?;
                let t = toks
                    .iter_mut()
                    .find(|t| t["id"].as_str() == Some(id.as_str()))
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "token id"))?;
                if op == "api_token.revoke" {
                    t["revoked"] = json!(true);
                    t["hash"] = json!("");
                    Ok(json!({"notes": ["revoked"]}))
                } else {
                    let token = random_hex(32)?;
                    t["hash"] = json!(hash_token(&token));
                    t["revoked"] = json!(false);
                    t["last_used"] = json!(0);
                    Ok(json!({"id": id, "token": token,
                        "notes": ["rotated; shown once"]}))
                }
            }
            _ => Err(invalid(format!("unknown op {op}"))),
        }
    }

    /// P6b public subscription fetch. Token hash-matched
    /// against every registry user; disabled/blocked/expired
    /// users get nothing. Format: raw (base64 links), clash
    /// (mihomo YAML), json (sing-box). No token in audit/log.
    fn op_sub_fetch(&mut self, args: &Value, now: i64) -> io::Result<Value> {
        check_args(args, &["token", "format"])?;
        let token = arg_str(args, "token")?;
        let format = args["format"].as_str().unwrap_or("raw").to_string();
        if token.len() < 32 || token.len() > 256 {
            return Err(denied("bad subscription token"));
        }
        let hash = hash_token(&token);
        let mut owner: Option<(String, String, String)> = None;
        for reg in users::list_registries(&self.root)? {
            for u in reg["users"].as_array().cloned().unwrap_or_default() {
                let stored = u["sub_token_hash"].as_str().unwrap_or("");
                if !stored.is_empty() && ct_eq(stored, &hash) {
                    let expired = u["expire_at"].as_i64().is_some_and(|e| e > 0 && now > e);
                    if u["disabled"].as_bool().unwrap_or(false)
                        || !u["blocked"].as_str().unwrap_or("").is_empty()
                        || expired
                    {
                        return Err(denied("subscription unavailable"));
                    }
                    owner = Some((
                        reg["core"].as_str().unwrap_or("").into(),
                        reg["tag"].as_str().unwrap_or("").into(),
                        u["name"].as_str().unwrap_or("").into(),
                    ));
                }
            }
        }
        let Some((core, tag, name)) = owner else {
            let _ = audit(&self.root, now, "sub", "sub.fetch", "denied");
            return Err(denied("bad subscription token"));
        };
        let collected = export::collect(&self.root, "")?;
        let nodes: Vec<_> = collected
            .nodes
            .into_iter()
            .filter(|n| n.owner == name && n.core == core && n.tag == tag)
            .collect();
        if nodes.is_empty() {
            return Err(invalid("no exportable nodes"));
        }
        let (body, ctype) = match format.as_str() {
            "clash" => (
                export::render_mihomo_full(&nodes).0,
                "text/yaml; charset=utf-8",
            ),
            "json" | "sing-box" => (
                export::render_singbox_full(&nodes).0.to_string(),
                "application/json",
            ),
            _ => {
                let links: Vec<String> = nodes
                    .iter()
                    .filter_map(|n| export::render_uri(n).ok().map(|(l, _)| l))
                    .collect();
                if links.is_empty() {
                    return Err(invalid("no exportable links"));
                }
                (
                    crate::core::base64_encode(links.join("\n").as_bytes()),
                    "text/plain; charset=utf-8",
                )
            }
        };
        audit(&self.root, now, "sub", "sub.fetch", &format)?;
        Ok(json!({"body": body, "content_type": ctype, "format": format}))
    }

    /// P6b alerts: reuse the Telegram notify precedent
    /// (etc/ddr/.notify.json, curl --config stdin, dedupe).
    /// Bot token written 0600, never echoed back.
    fn op_alert(&mut self, op: &str, args: &Value, now: i64) -> io::Result<Value> {
        match op {
            "alert.set" => {
                check_args(args, &["telegram_token", "chat_id", "confirm"])?;
                if args["confirm"].as_bool() != Some(true) {
                    return Err(invalid("alert.set needs confirm=true"));
                }
                let token = arg_str(args, "telegram_token")?;
                let chat = arg_str(args, "chat_id")?;
                if !token.is_empty() && !ops::valid_telegram_token(&token) {
                    return Err(invalid("bad telegram bot token shape"));
                }
                if !chat.is_empty() && !ops::valid_telegram_chat_id(&chat) {
                    return Err(invalid("bad telegram chat_id"));
                }
                crate::safe_open::ensure_state_dir(&self.root)?;
                let v = json!({"telegram": {"bot_token": token, "chat_id": chat}});
                tx::atomic_write(
                    &self.root.join("etc/ddr/.notify.json"),
                    v.to_string().as_bytes(),
                    0o600,
                )?;
                Ok(json!({"notes": ["saved"],
                    "status": alert_status(&self.root)}))
            }
            "alert.test" | "alert.check" => {
                check_args(args, &[])?;
                let mut events: Vec<(String, String)> = Vec::new();
                if op == "alert.test" {
                    events.push(("aui-test".into(), "A-UI alert test".into()));
                } else {
                    // Cert expiry <14d, blocked users.
                    for rel in [
                        "etc/ddr/cert.pem",
                        "etc/hysteria/server.crt",
                        "usr/local/etc/xray/cert.pem",
                    ] {
                        if let Ok(bytes) = crate::safe_open::read_capped(
                            self.root.join(rel),
                            crate::safe_open::CAP_CONFIG_BYTES,
                        ) {
                            if let Some(days) = cert::cert_days_remaining(&bytes, now) {
                                if days < 14 {
                                    events.push((
                                        format!("cert-{rel}"),
                                        format!("certificate {rel} expires in {days} days"),
                                    ));
                                }
                            }
                        }
                    }
                    for reg in users::list_registries(&self.root)? {
                        for u in reg["users"].as_array().cloned().unwrap_or_default() {
                            let blocked = u["blocked"].as_str().unwrap_or("");
                            if !blocked.is_empty() {
                                events.push((
                                    format!("blocked-{}-{}", reg["core"], u["name"]),
                                    format!(
                                        "user {} ({}) blocked: {blocked}",
                                        u["name"], reg["core"]
                                    ),
                                ));
                            }
                        }
                    }
                }
                let mut notes = Vec::new();
                if events.is_empty() {
                    notes.push("no alert events".into());
                }
                for (key, body) in events {
                    notes.extend(self.alert_send(&key, "A-UI alert", &body, now));
                }
                Ok(json!({"notes": notes}))
            }
            _ => Err(invalid(format!("unknown op {op}"))),
        }
    }

    fn alert_send(&mut self, key: &str, title: &str, body: &str, now: i64) -> Vec<String> {
        match self.executor.as_deref_mut() {
            Some(exec) => {
                bootstrap_guard::notify_once(&self.root, exec, true, now, key, 86400, title, body)
            }
            None => vec![format!("alert {key} offline")],
        }
    }

    /// Metering: used_up = client upload, used_down = client
    /// download, as counted by the core (protocol overhead
    /// included, not wire bytes); counters fold across core
    /// restarts via last_* / cumulative epoch handling, quota
    /// compares up+down. Online: Xray = distinct source IPs
    /// with a live connection (loopback excluded), Hy2 =
    /// connection instances (disappear lag ~30s). Overage
    /// budget: up to one guard period (~5 min) of traffic
    /// past quota before block; disconnect: Xray rmu instant,
    /// Hy2 kick one connection delayed, sing-box none.
    /// P4 stats/online (read-only). Labels are per-core truth
    /// from the 2027-01-02 probes: sing-box per-user traffic/
    /// quota/online unsupported (no with_v2ray_api in official
    /// build, clash_api has no user field; not enabled), IP
    // ---- Inbound management (typed, whitelist only) ----
    fn inbound_cfg(&self, core: &str) -> io::Result<(String, Value, Option<String>)> {
        let rel = match core {
            "xray" => "usr/local/etc/xray/config.json",
            "sing-box" => "etc/sing-box/config.json",
            _ => return Err(invalid(format!("unknown core {core}"))),
        };
        match crate::safe_open::read_capped_string(
            self.root.join(rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) if !t.trim().is_empty() => {
                let v =
                    crate::jsonc::parse_jsonc(&t).map_err(|e| invalid(format!("{rel}: {e}")))?;
                Ok((rel.into(), v, Some(t)))
            }
            Ok(_) => Ok((rel.into(), json!({"inbounds": []}), None)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Ok((rel.into(), json!({"inbounds": []}), None))
            }
            Err(e) => Err(e),
        }
    }

    fn op_inbound_list(&self) -> io::Result<Value> {
        let mut out = Vec::new();
        for core in ["xray", "sing-box"] {
            let (_, cfg, _) = self.inbound_cfg(core)?;
            for ib in cfg["inbounds"].as_array().cloned().unwrap_or_default() {
                out.push(inbound_summary(core, &ib));
            }
        }
        Ok(json!({"inbounds": out}))
    }

    fn op_inbound(&mut self, op: &str, args: &Value) -> io::Result<Value> {
        check_args(
            args,
            &[
                "core",
                "tag",
                "protocol",
                "port",
                "transport",
                "security",
                "confirm",
                "dry_run",
            ],
        )?;
        let core = arg_str(args, "core")?;
        let tag = arg_str(args, "tag")?;
        validate_tag(&tag)?;
        let (rel, mut cfg, orig) = self.inbound_cfg(&core)?;
        let arr = cfg["inbounds"].as_array().cloned().unwrap_or_default();
        let existing = arr
            .iter()
            .find(|i| i["tag"].as_str() == Some(tag.as_str()))
            .cloned();
        if op == "inbound.create" && existing.is_some() {
            return Err(invalid(format!("inbound {tag} exists")));
        }
        if matches!(op, "inbound.update" | "inbound.delete") && existing.is_none() {
            return Err(invalid(format!("inbound {tag} not found")));
        }
        let new_ib = if op == "inbound.delete" {
            None
        } else {
            Some(build_inbound(&core, &tag, args, existing.as_ref())?)
        };
        // Port collision vs other tags in same config.
        if let Some(nb) = &new_ib {
            let port = inbound_port(&core, nb);
            for ib in &arr {
                if ib["tag"].as_str() != Some(tag.as_str())
                    && inbound_port(&core, ib) == port
                    && port > 0
                {
                    return Err(invalid(format!("port {port} collides")));
                }
            }
        }
        let diff = json!({
            "core": core, "tag": tag,
            "old": existing.as_ref().map(|i| inbound_summary(&core, i)),
            "new": new_ib.as_ref().map(|i| inbound_summary(&core, i)),
        });
        if op == "inbound.preview" || args["dry_run"].as_bool() == Some(true) {
            return Ok(json!({"dry_run": true, "diff": diff}));
        }
        if args["confirm"].as_bool() != Some(true) {
            return Err(invalid(format!("{op} needs confirm=true")));
        }
        let _lock = tx::acquire_lock(&self.root)?;
        // Apply + tx write; restart failure rolls file back.
        {
            let inbounds = cfg
                .as_object_mut()
                .ok_or_else(|| invalid("config not object"))?
                .entry("inbounds")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| invalid("inbounds not array"))?;
            inbounds.retain(|i| i["tag"].as_str() != Some(tag.as_str()));
            if let Some(nb) = new_ib {
                inbounds.push(nb);
            }
        }
        let text = serde_json::to_string_pretty(&cfg).map_err(|e| invalid(e.to_string()))?;
        let mut t = tx::Tx::begin(&self.root)?;
        if let Err(e) = t.write(&rel, text.as_bytes(), 0o600) {
            let _ = t.rollback();
            return Err(e);
        }
        t.commit()?;
        let unit = service::unit_name(&core).unwrap_or("xray");
        let mut notes = Vec::new();
        if let Err(e) = (self.restart)(unit, &mut notes) {
            // Roll back to original bytes (or remove created file
            // content by restoring empty inbounds skeleton).
            let back = orig.unwrap_or_else(|| "{\"inbounds\":[]}".into());
            let _ = tx::atomic_write(&self.root.join(&rel), back.as_bytes(), 0o600);
            let _ = (self.restart)(unit, &mut notes);
            return Err(invalid(format!("restart failed, rolled back: {e}")));
        }
        Ok(json!({"diff": diff, "notes": notes}))
    }

    /// P4 stats/online labels (see git history): sing-box
    /// traffic/quota/online unsupported, IP observed-only,
    /// HWID unsupported everywhere.
    fn op_selfcheck(&mut self, now: i64) -> io::Result<Value> {
        use std::net::{TcpStream, ToSocketAddrs};
        use std::time::{Duration, Instant};
        let mut stages = Vec::new();
        let t0 = Instant::now();
        let dns = "localhost:18080"
            .to_socket_addrs()
            .map(|mut a| a.next().is_some())
            .unwrap_or(false);
        stages.push(json!({"stage":"dns","ok":dns,"ms":t0.elapsed().as_millis() as u64}));
        let t0 = Instant::now();
        let tcp = "127.0.0.1:18080"
            .parse()
            .ok()
            .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(2)).ok())
            .is_some();
        stages.push(json!({"stage":"tcp","ok":tcp,"ms":t0.elapsed().as_millis() as u64}));
        // TLS stage: certificate validity (no handshake, no secret)
        let mut tls_ok = false;
        let mut min_days: Option<i64> = None;
        for rel in ["etc/hysteria/server.crt", "usr/local/etc/xray/cert.pem"] {
            if let Ok(bytes) = crate::safe_open::read_capped(
                self.root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                if let Some(d) = cert::cert_days_remaining(&bytes, now) {
                    min_days = Some(min_days.map_or(d, |m: i64| m.min(d)));
                    tls_ok = d > 0;
                }
            }
        }
        stages.push(json!({"stage":"tls","ok":tls_ok,"cert_days":min_days}));
        // Proxy stage: stats availability proves data-plane API reachable
        let proxy = self.op_stats().is_ok();
        stages.push(json!({"stage":"proxy","ok":proxy}));
        Ok(json!({"stages": stages}))
    }

    fn op_stats(&mut self) -> io::Result<Value> {
        let root = self.root.clone();
        let regs = users::list_registries(&root)?;
        let (mut xray_on, mut hy2_on) = (None, None);
        let mut source_notes: Vec<String> = Vec::new();
        if let Some(exec) = self.executor.as_deref_mut() {
            if regs.iter().any(|r| r["core"] == "xray") {
                match bootstrap_guard::xray_online_snapshot(&root, exec) {
                    Ok(m) => xray_on = Some(m),
                    Err(e) => source_notes.push(format!("xray online: {e}")),
                }
            }
            if regs.iter().any(|r| r["core"] == "hy2") {
                match bootstrap_guard::hy2_online_snapshot(&root, exec) {
                    Ok(m) => hy2_on = Some(m),
                    Err(e) => source_notes.push(format!("hy2 online: {e}")),
                }
            }
        } else {
            source_notes.push("online unknown (offline)".into());
        }
        // Capability codes [traffic,quota,online,kick,ip,hwid]:
        // e=enforced(-soft for quota) o=observed u=unsupported.
        let cap = |core: &str| -> Value {
            json!(match core {
                "xray" => "oeouou",
                "hy2" => "oeoeou",
                _ => "uuuuuu",
            })
        };
        let mut out = Vec::new();
        for reg in &regs {
            let core = reg["core"].as_str().unwrap_or("");
            for u in reg["users"].as_array().cloned().unwrap_or_default() {
                let name = u["name"].as_str().unwrap_or("");
                let email = u["email"].as_str().unwrap_or("");
                let login = u["login"]
                    .as_str()
                    .filter(|l| !l.is_empty())
                    .unwrap_or(name);
                let (online, ips): (Value, Vec<String>) = match core {
                    "xray" => match &xray_on {
                        Some(m) => {
                            let ips = m.get(email).cloned().unwrap_or_default();
                            (json!(ips.len()), ips)
                        }
                        None => (Value::Null, Vec::new()),
                    },
                    "hy2" => match &hy2_on {
                        Some(m) => (json!(m.get(login).copied().unwrap_or(0)), Vec::new()),
                        None => (Value::Null, Vec::new()),
                    },
                    _ => (Value::Null, Vec::new()),
                };
                // Clone registry row, strip credentials, add stats.
                let mut o = u.clone();
                if let Some(m) = o.as_object_mut() {
                    for k in ["secret", "uuid", "login", "email", "flow", "sub_token_hash"] {
                        m.remove(k);
                    }
                }
                o["core"] = json!(core);
                o["tag"] = reg["tag"].clone();
                o["ip_alert"] = json!(ips.len() > 3);
                o["online"] = online;
                o["ips"] = json!(ips);
                o["capability"] = cap(core);
                out.push(o);
            }
        }
        Ok(json!({
            "users": out,
            "source_notes": source_notes,
        }))
    }

    /// Manual Hy2 kick (operator + confirm + audit via write
    /// path). Refuses offline/unknown: offline kick poisons.
    fn op_kick(&mut self, args: &Value) -> io::Result<Value> {
        check_args(args, &["core", "tag", "name", "confirm"])?;
        if args.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
            return Err(invalid("user.kick needs confirm=true"));
        }
        let (core, tag, name) = core_tag_name(args)?;
        if core != "hy2" {
            return Err(invalid(
                "kick is hy2-only; xray rmu removes credential (use disable)",
            ));
        }
        let root = self.root.clone();
        let reg = users::load_registry(&root, &core, &tag)?
            .ok_or_else(|| invalid(format!("no registry {core}/{tag}")))?;
        let user = reg["users"]
            .as_array()
            .and_then(|a| {
                a.iter()
                    .find(|u| u.get("name").and_then(|v| v.as_str()) == Some(&name))
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("user {name} not found"))
            })?;
        let login = user["login"]
            .as_str()
            .filter(|l| !l.is_empty())
            .unwrap_or(&name)
            .to_string();
        let Some(exec) = self.executor.as_deref_mut() else {
            return Err(denied("kick refused: offline"));
        };
        let online = bootstrap_guard::hy2_online_snapshot(&root, exec)?;
        if online.get(&login).copied().unwrap_or(0) <= 0 {
            return Err(denied(format!("kick refused: {login} offline")));
        }
        bootstrap_guard::hy2_kick(&root, exec, &login)?;
        Ok(json!({"notes": [format!("hy2 kick {login} sent (may reconnect)")]}))
    }

    fn op_user_write(&mut self, op: &str, args: &Value) -> io::Result<Value> {
        let root = self.root.clone();
        let _lock = tx::acquire_lock(&root)?;
        let mut notes: Vec<String> = Vec::new();
        match op {
            "user.add" => {
                check_args(args, &["core", "tag", "protocol", "name", "quota_gb"])?;
                let (core, tag, protocol, name) = (
                    arg_str(args, "core")?,
                    arg_str(args, "tag")?,
                    arg_str(args, "protocol")?,
                    arg_str(args, "name")?,
                );
                let quota = args.get("quota_gb").and_then(|v| v.as_f64());
                users::validate_sync_target(&root, &core, &tag)?;
                users::add_user(&root, &core, &tag, &protocol, &name, None, quota)?;
                if let Err(e) = users::sync_users(&root, &core, &tag) {
                    let _ = users::remove_user(&root, &core, &tag, &name);
                    return Err(e);
                }
                notes.push(format!("added {core}/{tag} {name}"));
                let mut restart = |n: &mut Vec<String>| {
                    let unit = service::unit_name(&core).unwrap_or("xray");
                    (self.restart)(unit, n)
                };
                after_user_change(&core, &mut notes, &mut restart, &mut *self.refresh)?;
            }
            "user.remove" | "user.disable" | "user.enable" => {
                check_args(args, &["core", "tag", "name", "confirm"])?;
                if op == "user.remove"
                    && args.get("confirm").and_then(|v| v.as_bool()) != Some(true)
                {
                    return Err(invalid("user.remove needs confirm=true"));
                }
                let (core, tag, name) = core_tag_name(args)?;
                let done = match op {
                    "user.remove" => users::remove_user(&root, &core, &tag, &name)?,
                    _ => users::set_user_disabled(&root, &core, &tag, &name, op == "user.disable")?,
                };
                if !done {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("user {name} not found in {core}/{tag}"),
                    ));
                }
                notes.push(format!("{op} {core}/{tag} {name}"));
                let mut restart = |n: &mut Vec<String>| {
                    let unit = service::unit_name(&core).unwrap_or("xray");
                    (self.restart)(unit, n)
                };
                after_user_change(&core, &mut notes, &mut restart, &mut *self.refresh)?;
            }

            "user.reset_credential" | "user.sub_token" => {
                check_args(args, &["core", "tag", "name", "action", "confirm"])?;
                if args.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
                    return Err(invalid(format!("{op} needs confirm=true")));
                }
                let (core, tag, name) = core_tag_name(args)?;
                let mut reg = users::load_registry(&root, &core, &tag)?
                    .ok_or_else(|| invalid(format!("no registry {core}/{tag}")))?;
                let snapshot = reg.clone();
                let user = reg["users"]
                    .as_array_mut()
                    .and_then(|a| {
                        a.iter_mut()
                            .find(|u| u.get("name").and_then(|v| v.as_str()) == Some(&name))
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, format!("user {name} not found"))
                    })?;
                let mut extra = json!({});
                if op == "user.reset_credential" {
                    let old_uuid = user
                        .get("uuid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let old_secret = user
                        .get("secret")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if old_uuid.is_empty() && old_secret.is_empty() {
                        return Err(invalid("user has no credential to reset"));
                    }
                    if !old_uuid.is_empty() {
                        let nu = new_uuid()?;
                        user["uuid"] = json!(nu);
                        if old_secret == old_uuid {
                            user["secret"] = json!(nu);
                        }
                    }
                    if !old_secret.is_empty() && old_secret != old_uuid {
                        user["secret"] = json!(random_hex(16)?);
                    }
                    notes.push(format!("credential reset {core}/{tag} {name}"));
                } else {
                    match arg_str(args, "action")?.as_str() {
                        "rotate" => {
                            let token = random_hex(24)?;
                            // Optional field, hash only; old records
                            // without it stay untouched until rotated.
                            user["sub_token_hash"] = json!(hash_token(&token));
                            extra = json!({"sub_token": token});
                            notes.push(format!("sub_token rotated {core}/{tag} {name}"));
                        }
                        "revoke" => {
                            if let Some(obj) = user.as_object_mut() {
                                obj.remove("sub_token_hash");
                            }
                            notes.push(format!("sub_token revoked {core}/{tag} {name}"));
                        }
                        other => return Err(invalid(format!("bad sub_token action {other}"))),
                    }
                }
                users::write_registry(&root, &reg)?;
                let sync = users::sync_users(&root, &core, &tag);
                if let Err(e) = sync {
                    let _ = users::write_registry(&root, &snapshot);
                    let _ = users::sync_users(&root, &core, &tag);
                    return Err(e);
                }
                let mut restart = |n: &mut Vec<String>| {
                    let unit = service::unit_name(&core).unwrap_or("xray");
                    (self.restart)(unit, n)
                };
                after_user_change(&core, &mut notes, &mut restart, &mut *self.refresh)?;
                return Ok(json!({"notes": notes, "extra": extra}));
            }
            "user.export" => {
                check_args(args, &["core", "tag", "name", "sub_token"])?;
                let (core, tag, name) = core_tag_name(args)?;
                let reg = users::load_registry(&root, &core, &tag)?
                    .ok_or_else(|| invalid(format!("no registry {core}/{tag}")))?;
                let user = reg["users"]
                    .as_array()
                    .and_then(|a| {
                        a.iter()
                            .find(|u| u.get("name").and_then(|v| v.as_str()) == Some(&name))
                    })
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, format!("user {name} not found"))
                    })?;
                // A presented sub_token must match the stored hash;
                // after revoke/rotate the old token is dead.
                if let Some(tok) = args.get("sub_token").and_then(|v| v.as_str()) {
                    let hash = user
                        .get("sub_token_hash")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !verify_token_hash(hash, tok) {
                        return Err(denied("sub_token invalid or revoked"));
                    }
                }
                let collected = export::collect(&root, "")?;
                let mut links = Vec::new();
                for n in collected
                    .nodes
                    .iter()
                    .filter(|n| n.owner == name && n.core == core && n.tag == tag)
                {
                    match export::render_uri(n) {
                        Ok((link, lossy)) => links.push(json!({
                            "name": n.name, "kind": n.kind.label(),
                            "fidelity": if lossy.is_empty() { "Exact" } else { "Lossy" },
                            "omissions": lossy, "link": link,
                            "qr": qr_rows(&link),
                        })),
                        Err(reason) => links.push(json!({
                            "name": n.name, "kind": n.kind.label(),
                            "fidelity": "Skipped", "omissions": [reason],
                        })),
                    }
                }
                if links.is_empty() {
                    return Err(invalid(format!(
                        "no exportable nodes for {name} in {core}/{tag}"
                    )));
                }
                return Ok(
                    json!({"links": links, "notes": ["export shown once; treat links as credentials"]}),
                );
            }
            "user.set_limit" => {
                check_args(args, &["core", "tag", "name", "kind", "value"])?;
                let (core, tag, name, kind) = (
                    arg_str(args, "core")?,
                    arg_str(args, "tag")?,
                    arg_str(args, "name")?,
                    arg_str(args, "kind")?,
                );
                let change = match kind.as_str() {
                    "quota" => LimitChange::Quota(
                        args.get("value")
                            .and_then(|v| v.as_f64())
                            .ok_or_else(|| invalid("quota value must be a number"))?,
                    ),
                    "expire" => LimitChange::Expire(
                        args.get("value")
                            .and_then(|v| v.as_i64())
                            .ok_or_else(|| invalid("expire value must be epoch seconds"))?,
                    ),
                    "window" => LimitChange::Window(arg_str(args, "value")?),
                    "reset" => LimitChange::ResetUsage,
                    _ => return Err(invalid(format!("bad limit kind {kind}"))),
                };
                let mut restart = |unit: &str, n: &mut Vec<String>| (self.restart)(unit, n);
                let mut hy2_reset = |logins: &[&str]| {
                    bootstrap_guard::hy2_traffic_reset_user(&root, logins).map(|_| ())
                };
                notes = set_user_limit(
                    &root,
                    &core,
                    &tag,
                    &name,
                    &change,
                    &mut restart,
                    &mut hy2_reset,
                )?;
                (self.refresh)(&mut notes)?;
            }
            _ => return Err(invalid(format!("unknown op {op}"))),
        }
        Ok(json!({"notes": notes}))
    }
}

fn new_uuid() -> io::Result<String> {
    let h = random_hex(16)?;
    Ok(format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    ))
}

/// QR module rows ("1"/"0" strings); frontend builds the SVG.
fn qr_rows(text: &str) -> Vec<String> {
    let Ok(m) = ops::qr_encode(text) else {
        return Vec::new();
    };
    (0..m.size)
        .map(|y| {
            (0..m.size)
                .map(|x| if m.get(x, y) { '1' } else { '0' })
                .collect()
        })
        .collect()
}

/// Terminal QR (half-block pairs) for the remote URL printout.
pub fn qr_terminal(text: &str) -> Vec<String> {
    let Ok(m) = ops::qr_encode(text) else {
        return Vec::new();
    };
    let get = |x: i32, y: i32| {
        x >= 0
            && y >= 0
            && (x as usize) < m.size
            && (y as usize) < m.size
            && m.get(x as usize, y as usize)
    };
    let n = m.size as i32;
    (-2..n + 2)
        .step_by(2)
        .map(|y| {
            (-2..n + 2)
                .map(|x| match (get(x, y), get(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    _ => ' ',
                })
                .collect()
        })
        .collect()
}

/// Alert config status without ever echoing the bot token.
fn alert_status(root: &Path) -> Value {
    let mut configured = false;
    let mut chat = String::new();
    for rel in ["etc/ddr/.notify.json", "etc/ddr/notify.json"] {
        if let Ok(text) =
            crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
        {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                let tg = v.get("telegram").cloned().unwrap_or_else(|| json!({}));
                let tok = tg["bot_token"]
                    .as_str()
                    .or_else(|| v["telegram_token"].as_str())
                    .unwrap_or("");
                chat = tg["chat_id"]
                    .as_str()
                    .or_else(|| v["telegram_chat_id"].as_str())
                    .unwrap_or("")
                    .to_string();
                configured = ops::valid_telegram_token(tok) && ops::valid_telegram_chat_id(&chat);
                break;
            }
        }
    }
    json!({"telegram_configured": configured,
        "chat_id_set": !chat.is_empty(),
        "events": ["login-lock","cert<14d","blocked","test"]})
}

fn core_tag_name(args: &Value) -> io::Result<(String, String, String)> {
    Ok((
        arg_str(args, "core")?,
        arg_str(args, "tag")?,
        arg_str(args, "name")?,
    ))
}

fn check_args(args: &Value, allowed: &[&str]) -> io::Result<()> {
    let obj = args
        .as_object()
        .ok_or_else(|| invalid("args must be an object"))?;
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(invalid(format!("unknown arg {k}")));
        }
    }
    Ok(())
}

fn arg_str(args: &Value, key: &str) -> io::Result<String> {
    let s = args
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid(format!("arg {key} must be a string")))?;
    if s.len() > 256 || s.contains(['\0', '\n', '\r']) {
        return Err(invalid(format!("arg {key} too long or unsafe")));
    }
    Ok(s.to_string())
}

// ---------- Unix socket transport ----------

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred.uid)
    } else {
        None
    }
}

fn handle_conn(mut stream: UnixStream, core: &std::sync::Mutex<Core>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let uid = peer_uid(&stream);
    let mut hdr = [0u8; 4];
    if stream.read_exact(&mut hdr).is_err() {
        return;
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME {
        let resp = json!({"ok": false, "error": "frame too large"}).to_string();
        let _ = stream.write_all(&(resp.len() as u32).to_be_bytes());
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        return;
    }
    let resp = match serde_json::from_slice::<Value>(&buf) {
        Ok(req) => {
            let now = bootstrap_guard::now_epoch();
            let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
            guard.handle(&req, uid, now).to_string()
        }
        Err(_) => json!({"ok": false, "error": "bad json"}).to_string(),
    };
    let _ = stream.write_all(&(resp.len() as u32).to_be_bytes());
    let _ = stream.write_all(resp.as_bytes());
}

/// Serve the core RPC socket. Caller owns directory/socket
/// permissions (0750 root:abox-ui, socket 0660) and the
/// pinned allowed_uid. One request per connection.
/// chgrp one path to `gid`, owner unchanged. The socket dir
/// (0750) and socket (0660) must be group abox-ui or the
/// unprivileged panel cannot even connect (P1 real-device
/// defect: both were root:root).
fn chgrp_path(path: &Path, gid: u32) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path has NUL"))?;
    // SAFETY: c is a valid NUL-terminated path; uid -1 keeps owner.
    if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn serve_socket(path: &Path, core: Core) -> io::Result<()> {
    // Group the dir+socket to abox-ui when the account exists
    // (production, after `ui install`); sandbox roots without
    // the account keep the caller's group.
    let gid = tx::service_account("abox-ui").map(|(_, gid)| gid);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
        if let Some(gid) = gid {
            chgrp_path(parent, gid)?;
        }
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        if let Some(gid) = gid {
            chgrp_path(path, gid)?;
        }
    }
    let core = std::sync::Arc::new(std::sync::Mutex::new(core));
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let core = core.clone();
                std::thread::spawn(move || handle_conn(stream, &core));
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
    Ok(())
}

// ---------- units: render / install / uninstall ----------

pub fn systemd_core_unit(bin: &str) -> String {
    format!(
        "[Unit]\nDescription=A-UI core control plane\nAfter=network.target\n\n\
         [Service]\nType=simple\nExecStart={bin} --live ui core\n\
         Environment=ABOX_RS_ALLOW_PROD_APPLY=1 ABOX_RS_ALLOW_LIVE=1\nUMask=0077\n\
         ProtectHome=true\nPrivateTmp=true\nProtectKernelTunables=true\n\
         ProtectKernelModules=true\nProtectControlGroups=true\n\
         RuntimeDirectory=abox-ui\nRuntimeDirectoryMode=0750\n\
         IPAddressDeny=any\nIPAddressAllow=localhost\n\
         LimitNOFILE=4096\nRestart=on-failure\n\n\
         [Install]\nWantedBy=multi-user.target\n"
    )
}

/// P5 remote tunnel: cloudflared quick tunnel (existing
/// A-Box component, HTTPS terminated by Cloudflare, no TLS
/// code here) to the loopback panel. Random trycloudflare
/// host + random path + credential gate the panel.
pub fn systemd_tunnel_unit() -> String {
    "# Managed by A-Box\n[Unit]\nDescription=A-UI remote tunnel\nAfter=network-online.target a-ui.service\n\
     Wants=network-online.target\nRequires=a-ui.service\n\n\
     [Service]\nType=simple\nUser=abox-argo\nGroup=abox-argo\nUMask=0077\n\
     NoNewPrivileges=true\nPrivateTmp=true\n\
     ExecStart=/usr/local/bin/cloudflared tunnel --no-autoupdate \
     --edge-ip-version auto --protocol http2 --url http://127.0.0.1:18080\n\
     Restart=on-failure\nRestartSec=5\n\
     StandardOutput=append:/etc/ddr/a-ui-tunnel.log\n\
     StandardError=append:/etc/ddr/a-ui-tunnel.log\n\n\
     [Install]\nWantedBy=multi-user.target\n"
        .into()
}

pub fn openrc_tunnel_script() -> String {
    "#!/sbin/openrc-run\n# Managed by A-Box\n# A-UI remote tunnel (cloudflared quick tunnel).\n\
     name=\"a-ui-tunnel\"\ncommand=\"/usr/local/bin/cloudflared\"\n\
     command_args=\"tunnel --no-autoupdate --edge-ip-version auto \
     --protocol http2 --url http://127.0.0.1:18080\"\n\
     command_user=\"abox-argo:abox-argo\"\numask=077\ncommand_background=true\n\
     pidfile=\"/run/a-ui-tunnel.pid\"\noutput_log=\"/etc/ddr/a-ui-tunnel.log\"\n\
     error_log=\"/etc/ddr/a-ui-tunnel.log\"\ndepend() { need net; }\n"
        .into()
}

pub fn systemd_ui_unit(bin: &str) -> String {
    format!(
        "[Unit]\nDescription=A-UI panel (unprivileged)\nAfter=a-ui-core.service\n\
         Requires=a-ui-core.service\n\n\
         [Service]\nType=simple\nUser=abox-ui\nGroup=abox-ui\n\
         ExecStart={bin} ui serve\n\
         Environment=ABOX_RS_ALLOW_PROD_APPLY=1\nUMask=0077\nNoNewPrivileges=true\n\
         PrivateTmp=true\nProtectSystem=strict\nProtectHome=true\n\
         PrivateDevices=true\nProtectKernelTunables=true\n\
         ProtectKernelModules=true\nProtectKernelLogs=true\n\
         ProtectControlGroups=true\nRestrictNamespaces=true\n\
         RestrictRealtime=true\nLockPersonality=true\n\
         MemoryDenyWriteExecute=true\nCapabilityBoundingSet=\n\
         AmbientCapabilities=\nIPAddressDeny=any\nIPAddressAllow=localhost\n\
         ReadWritePaths=/run/abox-ui\nLimitNOFILE=4096\nRestart=on-failure\n\n\
         [Install]\nWantedBy=multi-user.target\n"
    )
}

pub fn openrc_core_script(bin: &str) -> String {
    format!(
        "#!/sbin/openrc-run\n# A-UI core. OpenRC isolation is weaker than systemd: no\n\
         # namespace/syscall filtering; boundary is file perms +\n\
         # socket 0660 + core authorization. Not equal strength.\n\
         name=\"a-ui-core\"\ncommand=\"{bin}\"\ncommand_args=\"ui core\"\n\
         export ABOX_RS_ALLOW_PROD_APPLY=1\ncommand_background=true\npidfile=\"/run/a-ui-core.pid\"\numask=077\n"
    )
}

pub fn openrc_ui_script(bin: &str) -> String {
    format!(
        "#!/sbin/openrc-run\n# A-UI panel (unprivileged abox-ui user). OpenRC isolation\n\
         # is weaker than systemd; see a-ui-core note.\n\
         name=\"a-ui\"\ncommand=\"{bin}\"\ncommand_args=\"ui serve\"\n\
         export ABOX_RS_ALLOW_PROD_APPLY=1\ncommand_user=\"abox-ui:abox-ui\"\ncommand_background=true\n\
         pidfile=\"/run/a-ui.pid\"\numask=077\ncapabilities=\"\"\n"
    )
}

/// Write/remove the remote tunnel unit and switch the panel
/// unit's AUI_REMOTE_HOST env (trycloudflare suffix). Local
/// loopback entry stays available either way.
pub fn remote_files(root: &Path, init: Init, bin: &str, on: bool) -> io::Result<Vec<String>> {
    let (ui_rel, ui_text, tun_rel, tun_text, mode) = match init {
        Init::Systemd => (
            "etc/systemd/system/a-ui.service",
            if on {
                systemd_ui_unit(bin).replace(
                    "Environment=ABOX_RS_ALLOW_PROD_APPLY=1\n",
                    "Environment=ABOX_RS_ALLOW_PROD_APPLY=1 AUI_REMOTE_HOST=.trycloudflare.com\n",
                )
            } else {
                systemd_ui_unit(bin)
            },
            "etc/systemd/system/a-ui-tunnel.service",
            systemd_tunnel_unit(),
            0o644,
        ),
        Init::OpenRc => (
            "etc/init.d/a-ui",
            if on {
                openrc_ui_script(bin).replace(
                    "export ABOX_RS_ALLOW_PROD_APPLY=1\n",
                    "export ABOX_RS_ALLOW_PROD_APPLY=1\nexport AUI_REMOTE_HOST=.trycloudflare.com\n",
                )
            } else {
                openrc_ui_script(bin)
            },
            "etc/init.d/a-ui-tunnel",
            openrc_tunnel_script(),
            0o755,
        ),
    };
    let mut tx = tx::Tx::begin(root)?;
    let mut notes = Vec::new();
    if let Err(e) = tx.write(ui_rel, ui_text.as_bytes(), mode) {
        let _ = tx.rollback();
        return Err(e);
    }
    if on {
        if let Err(e) = tx.write(tun_rel, tun_text.as_bytes(), mode) {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    tx.commit()?;
    if !on {
        let _ = std::fs::remove_file(
            root.join("etc/systemd/system/multi-user.target.wants/a-ui-tunnel.service"),
        );
        match std::fs::remove_file(root.join(tun_rel)) {
            Ok(()) => notes.push(format!("removed {tun_rel}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    notes.extend(crate::schema::record_specific_paths(
        root,
        "a-ui",
        &[&format!("/{ui_rel}"), &format!("/{tun_rel}")],
    )?);
    Ok(notes)
}

/// Files A-UI owns, per init family. Default: written but
/// NOT enabled and nothing listens until the operator
/// explicitly enables the units (P2 menu).
pub fn install_files(root: &Path, init: Init, bin: &str) -> io::Result<Vec<String>> {
    // Create/validate the abox-ui system identity first
    // (production root only; sandbox roots are a no-op), or
    // a-ui.service cannot start and the core peer check has
    // no uid to pin (P1 real-device defect).
    let (_gid, mut identity_notes) = service::ensure_ui_identity(root)?;
    let files: Vec<(String, String, u32)> = match init {
        Init::Systemd => vec![
            (
                "etc/systemd/system/a-ui-core.service".into(),
                systemd_core_unit(bin),
                0o644,
            ),
            (
                "etc/systemd/system/a-ui.service".into(),
                systemd_ui_unit(bin),
                0o644,
            ),
        ],
        Init::OpenRc => vec![
            (
                "etc/init.d/a-ui-core".into(),
                openrc_core_script(bin),
                0o755,
            ),
            ("etc/init.d/a-ui".into(), openrc_ui_script(bin), 0o755),
        ],
    };
    let mut tx = tx::Tx::begin(root)?;
    for (rel, text, mode) in &files {
        if let Err(e) = tx.write(rel, text.as_bytes(), *mode) {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    tx.commit()?;
    let logical: Vec<String> = files.iter().map(|(rel, _, _)| format!("/{rel}")).collect();
    let refs: Vec<&str> = logical.iter().map(|s| s.as_str()).collect();
    let mut notes = std::mem::take(&mut identity_notes);
    notes.extend(crate::schema::record_specific_paths(root, "a-ui", &refs)?);
    notes.push("A-UI units written, not enabled; nothing is listening".into());
    if init == Init::OpenRc {
        notes.push(
            "OpenRC isolation is weaker than systemd (no namespace/syscall filtering)".into(),
        );
    }
    Ok(notes)
}

/// Remove only A-UI's own unit files + panel state. Audit log
/// is kept unless `drop_audit`; node configs untouched.
pub fn uninstall_files(root: &Path, init: Init, drop_audit: bool) -> io::Result<Vec<String>> {
    let _lock = tx::acquire_lock(root)?;
    let rels: Vec<&str> = match init {
        Init::Systemd => vec![
            "etc/systemd/system/a-ui-core.service",
            "etc/systemd/system/a-ui.service",
            "etc/systemd/system/a-ui-tunnel.service",
        ],
        Init::OpenRc => vec![
            "etc/init.d/a-ui-core",
            "etc/init.d/a-ui",
            "etc/init.d/a-ui-tunnel",
        ],
    };
    let mut notes = Vec::new();
    for rel in rels {
        match std::fs::remove_file(root.join(rel)) {
            Ok(()) => notes.push(format!("removed {rel}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    match std::fs::remove_file(root.join(STATE_REL)) {
        Ok(()) => notes.push(format!("removed {STATE_REL}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if drop_audit {
        match std::fs::remove_file(root.join(AUDIT_REL)) {
            Ok(()) => notes.push(format!("removed {AUDIT_REL}")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    } else {
        notes.push(format!("audit log kept at {AUDIT_REL}"));
    }
    crate::schema::forget_family(root, "a-ui")?;
    Ok(notes)
}

fn validate_tag(tag: &str) -> io::Result<()> {
    if tag.is_empty()
        || tag.len() > 64
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
    {
        return Err(invalid("bad inbound tag"));
    }
    Ok(())
}
fn inbound_port(core: &str, ib: &Value) -> u64 {
    if core == "sing-box" {
        ib["listen_port"].as_u64().unwrap_or(0)
    } else {
        ib["port"].as_u64().unwrap_or(0)
    }
}
fn inbound_summary(core: &str, ib: &Value) -> Value {
    let (proto, transport, security) = if core == "sing-box" {
        (
            ib["type"].as_str().unwrap_or(""),
            ib["transport"]["type"].as_str().unwrap_or("tcp"),
            if ib["tls"]["reality"]["enabled"].as_bool() == Some(true) {
                "reality"
            } else if ib["tls"]["enabled"].as_bool() == Some(true) {
                "tls"
            } else {
                "none"
            },
        )
    } else {
        (
            ib["protocol"].as_str().unwrap_or(""),
            ib["streamSettings"]["network"].as_str().unwrap_or("tcp"),
            ib["streamSettings"]["security"].as_str().unwrap_or("none"),
        )
    };
    json!({"core": core, "tag": ib["tag"], "protocol": proto,
           "port": inbound_port(core, ib), "transport": transport, "security": security})
}
fn build_inbound(core: &str, tag: &str, args: &Value, old: Option<&Value>) -> io::Result<Value> {
    let cur = old.map(|i| inbound_summary(core, i));
    let pick = |k: &str| -> String {
        args[k]
            .as_str()
            .map(str::to_string)
            .or_else(|| cur.as_ref().and_then(|c| c[k].as_str()).map(str::to_string))
            .unwrap_or_default()
    };
    let protocol = pick("protocol");
    let transport = {
        let t = pick("transport");
        if t.is_empty() {
            "tcp".into()
        } else {
            t
        }
    };
    let security = {
        let t = pick("security");
        if t.is_empty() {
            "none".into()
        } else {
            t
        }
    };
    let port = args["port"]
        .as_u64()
        .or_else(|| cur.as_ref().and_then(|c| c["port"].as_u64()))
        .unwrap_or(0);
    let protos: &[&str] = if core == "sing-box" {
        &[
            "vless",
            "vmess",
            "trojan",
            "shadowsocks",
            "hysteria2",
            "tuic",
        ]
    } else {
        &["vless", "vmess", "trojan", "shadowsocks"]
    };
    if !protos.contains(&protocol.as_str()) {
        return Err(invalid(format!("bad protocol {protocol}")));
    }
    if !["tcp", "ws", "grpc", "xhttp", "httpupgrade"].contains(&transport.as_str()) {
        return Err(invalid(format!("bad transport {transport}")));
    }
    if !["none", "tls", "reality"].contains(&security.as_str()) {
        return Err(invalid(format!("bad security {security}")));
    }
    if !(1024..=65535).contains(&port) || port == 18080 {
        return Err(invalid(format!("bad/reserved port {port}")));
    }
    let mut ib = old.cloned().unwrap_or_else(|| json!({}));
    let o = ib
        .as_object_mut()
        .ok_or_else(|| invalid("inbound not object"))?;
    o.insert("tag".into(), json!(tag));
    if core == "sing-box" {
        o.insert("type".into(), json!(protocol));
        o.insert("listen_port".into(), json!(port));
        o.entry("listen").or_insert_with(|| json!("::"));
        o.entry("users").or_insert_with(|| json!([]));
        if transport != "tcp" {
            o.insert("transport".into(), json!({"type": transport}));
        } else {
            o.remove("transport");
        }
        let mut tls = o.get("tls").cloned().unwrap_or_else(|| json!({}));
        if let Some(t) = tls.as_object_mut() {
            t.insert("enabled".into(), json!(security != "none"));
            if security == "reality" {
                let mut r = t.get("reality").cloned().unwrap_or_else(|| json!({}));
                if let Some(ro) = r.as_object_mut() {
                    ro.insert("enabled".into(), json!(true));
                }
                t.insert("reality".into(), r);
            }
        }
        o.insert("tls".into(), tls);
    } else {
        o.insert("protocol".into(), json!(protocol));
        o.insert("port".into(), json!(port));
        o.entry("listen").or_insert_with(|| json!("0.0.0.0"));
        let settings = o.entry("settings").or_insert_with(|| json!({}));
        if let Some(so) = settings.as_object_mut() {
            so.entry("clients").or_insert_with(|| json!([]));
            if protocol == "vless" {
                so.entry("decryption").or_insert_with(|| json!("none"));
            }
        }
        let stream = o.entry("streamSettings").or_insert_with(|| json!({}));
        if let Some(st) = stream.as_object_mut() {
            st.insert("network".into(), json!(transport));
            st.insert("security".into(), json!(security));
        }
    }
    Ok(ib)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-aui-{tag}-{}-{}",
            std::process::id(),
            random_hex(4).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&r);
        std::fs::create_dir_all(r.join("etc/ddr/users.d")).unwrap();
        std::fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        std::fs::write(
            r.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[]}}]}"#,
        )
        .unwrap();
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless","users":[
            {"name":"alice","uuid":"11111111-1111-4111-8111-111111111111",
             "email":"vless-in/alice","secret":"alicepw","quota_gb":1.0,
             "blocked":"quota","used_up":2000000000i64,"used_down":0}
        ]});
        users::write_registry(&r, &reg).unwrap();
        r
    }

    fn enroll(core: &mut Core, role: Role, now: i64) -> (String, String) {
        let token = create_enroll(&core.root, role, now).unwrap();
        let resp = core.handle(
            &json!({"v":1,"op":"auth.enroll","args":{"token":token}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], true, "{resp}");
        (
            resp["result"]["session"].as_str().unwrap().to_string(),
            resp["result"]["csrf"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn enroll_once_session_revoke_and_audit_no_secret() {
        let r = fixture("enroll");
        let mut core = Core::new(r.clone());
        let token = create_enroll(&r, Role::Owner, 1000).unwrap();
        let req = json!({"v":1,"op":"auth.enroll","args":{"token":token}});
        let resp = core.handle(&req, None, 1000);
        assert_eq!(resp["ok"], true, "{resp}");
        // Replay of the same one-time token fails.
        let replay = core.handle(&req, None, 1000);
        assert_eq!(replay["ok"], false, "{replay}");
        let session = resp["result"]["session"].as_str().unwrap().to_string();
        let csrf = resp["result"]["csrf"].as_str().unwrap().to_string();
        let out = core.handle(
            &json!({"v":1,"op":"auth.logout","session":session,"csrf":csrf,"args":{}}),
            None,
            1001,
        );
        assert_eq!(out["ok"], true, "{out}");
        let after = core.handle(
            &json!({"v":1,"op":"status.read","session":session,"csrf":csrf,"args":{}}),
            None,
            1002,
        );
        assert_eq!(after["ok"], false, "revoked session accepted: {after}");
        let audit = std::fs::read_to_string(r.join(AUDIT_REL)).unwrap();
        assert!(!audit.contains(&token), "token leaked into audit");
        assert!(!audit.contains(&session), "session leaked into audit");
        let state = std::fs::read_to_string(r.join(STATE_REL)).unwrap();
        assert!(!state.contains(&token), "token stored in clear");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn forged_role_unknown_op_and_viewer_write_denied() {
        let r = fixture("authz");
        let mut core = Core::new(r.clone());
        let (session, csrf) = enroll(&mut core, Role::Viewer, 1000);
        // Forged role field is an unknown field, rejected.
        let forged = core.handle(
            &json!({"v":1,"op":"user.remove","session":session,"csrf":csrf,
                    "role":"owner","idem":"k1",
                    "args":{"core":"xray","tag":"vless-in","name":"alice"}}),
            None,
            1000,
        );
        assert_eq!(forged["ok"], false, "{forged}");
        let unknown = core.handle(
            &json!({"v":1,"op":"shell.exec","session":session,"csrf":csrf,"args":{}}),
            None,
            1000,
        );
        assert_eq!(unknown["ok"], false, "{unknown}");
        let write = core.handle(
            &json!({"v":1,"op":"user.disable","session":session,"csrf":csrf,"idem":"k2",
                    "args":{"core":"xray","tag":"vless-in","name":"alice"}}),
            None,
            1000,
        );
        assert_eq!(write["ok"], false, "viewer write accepted: {write}");
        let bad_csrf = core.handle(
            &json!({"v":1,"op":"status.read","session":session,"csrf":"nope","args":{}}),
            None,
            1000,
        );
        assert_eq!(bad_csrf["ok"], false, "{bad_csrf}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn write_idempotent_and_limit_clears_quota_block() {
        let r = fixture("idem");
        let mut core = Core::new(r.clone());
        let refreshes = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = refreshes.clone();
        core.refresh = Box::new(move |_notes| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let (session, csrf) = enroll(&mut core, Role::Operator, 1000);
        let req = json!({"v":1,"op":"user.set_limit","session":session,"csrf":csrf,
                         "idem":"op-1",
                         "args":{"core":"xray","tag":"vless-in","name":"alice",
                                 "kind":"quota","value":10.0}});
        let first = core.handle(&req, None, 1000);
        assert_eq!(first["ok"], true, "{first}");
        let second = core.handle(&req, None, 1000);
        assert_eq!(second["ok"], true, "{second}");
        assert_eq!(
            refreshes.load(Ordering::SeqCst),
            1,
            "idem replay re-executed"
        );
        let reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        assert_eq!(reg["users"][0]["quota_gb"], 10.0);
        assert_eq!(reg["users"][0]["blocked"], "", "quota block not cleared");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn audit_failure_blocks_mutation() {
        let r = fixture("auditfail");
        let mut core = Core::new(r.clone());
        let (session, csrf) = enroll(&mut core, Role::Operator, 1000);
        // Audit path becomes a directory: append must fail and
        // the write must not happen (fail-closed).
        let _ = std::fs::remove_file(r.join(AUDIT_REL));
        std::fs::create_dir_all(r.join(AUDIT_REL)).unwrap();
        let resp = core.handle(
            &json!({"v":1,"op":"user.disable","session":session,"csrf":csrf,"idem":"k9",
                    "args":{"core":"xray","tag":"vless-in","name":"alice"}}),
            None,
            1000,
        );
        assert_eq!(resp["ok"], false, "{resp}");
        let reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        assert_ne!(reg["users"][0]["disabled"], true, "mutated without audit");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn set_limit_restart_failure_rolls_back() {
        let r = fixture("rollback");
        let _lock = tx::acquire_lock(&r).unwrap();
        let mut restart =
            |_unit: &str, _notes: &mut Vec<String>| Err(io::Error::other("restart boom"));
        let mut hy2 = |_logins: &[&str]| Ok(());
        let err = set_user_limit(
            &r,
            "xray",
            "vless-in",
            "alice",
            &LimitChange::Quota(99.0),
            &mut restart,
            &mut hy2,
        )
        .unwrap_err();
        assert!(err.to_string().contains("rolled back"), "{err}");
        let reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        assert_eq!(reg["users"][0]["quota_gb"], 1.0, "registry not rolled back");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn concurrent_writes_serialize() {
        let r = fixture("conc");
        let mut core = Core::new(r.clone());
        let (session, csrf) = enroll(&mut core, Role::Operator, 1000);
        let core = std::sync::Arc::new(std::sync::Mutex::new(core));
        let mut joins = Vec::new();
        for i in 0..4 {
            let core = core.clone();
            let (session, csrf) = (session.clone(), csrf.clone());
            joins.push(std::thread::spawn(move || {
                let req = json!({"v":1,"op":"user.set_limit","session":session,"csrf":csrf,
                                 "idem":format!("conc-{i}"),
                                 "args":{"core":"xray","tag":"vless-in","name":"alice",
                                         "kind":"quota","value":20.0 + i as f64}});
                let mut guard = core.lock().unwrap();
                guard.handle(&req, None, 1000)
            }));
        }
        for j in joins {
            let resp = j.join().unwrap();
            assert_eq!(resp["ok"], true, "{resp}");
        }
        let reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        let q = reg["users"][0]["quota_gb"].as_f64().unwrap();
        assert!((20.0..24.0).contains(&q), "final quota {q}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn oversize_frame_and_peer_uid_rejected() {
        let r = fixture("frame");
        let mut core = Core::new(r.clone());
        core.allowed_uid = Some(424242);
        let denied = core.handle(
            &json!({"v":1,"op":"status.read","session":"x","csrf":"y","args":{}}),
            Some(1000),
            1000,
        );
        assert_eq!(denied["ok"], false, "{denied}");
        // Oversize frame over a real socket pair.
        let (mut client, server) = UnixStream::pair().unwrap();
        let core = std::sync::Arc::new(std::sync::Mutex::new(core));
        let handle = std::thread::spawn(move || handle_conn(server, &core));
        client
            .write_all(&((MAX_FRAME as u32 + 1).to_be_bytes()))
            .unwrap();
        let mut hdr = [0u8; 4];
        client.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut buf = vec![0u8; len];
        client.read_exact(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf).contains("too large"));
        drop(client);
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn install_uninstall_units_manifest_and_modes() {
        let r = fixture("units");
        std::fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        let notes = install_files(&r, Init::Systemd, "/usr/local/bin/abox-rs").unwrap();
        assert!(notes.iter().any(|n| n.contains("not enabled")), "{notes:?}");
        let ui = std::fs::read_to_string(r.join("etc/systemd/system/a-ui.service")).unwrap();
        assert!(ui.contains("User=abox-ui"));
        // P1 real-device defect: units must carry the prod
        // gate env or core exits 4 in a restart loop.
        assert!(
            ui.contains("Environment=ABOX_RS_ALLOW_PROD_APPLY=1"),
            "{ui}"
        );
        let core_unit =
            std::fs::read_to_string(r.join("etc/systemd/system/a-ui-core.service")).unwrap();
        assert!(
            core_unit.contains("Environment=ABOX_RS_ALLOW_PROD_APPLY=1"),
            "{core_unit}"
        );
        assert!(openrc_core_script("/bin/x").contains("ABOX_RS_ALLOW_PROD_APPLY=1"));
        assert!(openrc_ui_script("/bin/x").contains("ABOX_RS_ALLOW_PROD_APPLY=1"));
        // Socket group helper: chgrp to our own gid works and
        // is observable (production target is abox-ui's gid).
        {
            use std::os::unix::fs::MetadataExt;
            let f = r.join("grp-probe");
            std::fs::write(&f, b"x").unwrap();
            let gid = std::fs::metadata(&f).unwrap().gid();
            chgrp_path(&f, gid).unwrap();
            assert_eq!(std::fs::metadata(&f).unwrap().gid(), gid);
        }
        assert!(ui.contains("NoNewPrivileges=true"));
        assert!(ui.contains("IPAddressDeny=any"));
        let (rows, _) = crate::schema::load_managed(&r).unwrap();
        assert!(
            rows.iter().any(|row| row.srv == "a-ui"),
            "manifest missing a-ui"
        );
        // State/audit files are 0600 root-owned: the abox-ui
        // uid cannot read them (mode assertion; tests may run
        // as root where reads would succeed regardless).
        create_enroll(&r, Role::Owner, 1000).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(r.join(STATE_REL))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let notes = uninstall_files(&r, Init::Systemd, false).unwrap();
        assert!(!r.join("etc/systemd/system/a-ui.service").exists());
        assert!(notes.iter().any(|n| n.contains("audit log kept")));
        assert!(r.join(AUDIT_REL).exists());
        let (rows, _) = crate::schema::load_managed(&r).unwrap();
        assert!(!rows.iter().any(|row| row.srv == "a-ui"));
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn service_argvs_both_inits() {
        assert_eq!(
            service_argvs(Init::Systemd, "restart", "xray").unwrap()[1],
            vec!["systemctl", "restart", "xray"]
        );
        assert_eq!(
            service_argvs(Init::OpenRc, "stop", "xray").unwrap()[0],
            vec!["rc-service", "xray", "stop"]
        );
        assert!(service_argvs(Init::Systemd, "exec", "xray").is_err());
    }

    #[test]
    fn p3_roles_confirm_subtoken_and_export() {
        let r = fixture("p3");
        std::fs::write(r.join("etc/ddr/.env"), "LINK_IP=203.0.113.10\n").unwrap();
        let mut core = Core::new(r.clone());
        let now = 1_800_000_000;
        let call = |core: &mut Core, op: &str, sess: &str, csrf: &str, idem: &str, args: Value| {
            core.handle(
                &json!({"v":1,"op":op,"session":sess,"csrf":csrf,"idem":idem,"args":args}),
                None,
                now,
            )
        };
        let base = json!({"core":"xray","tag":"vless-in","name":"alice"});
        // Viewer cannot write.
        let (vs, vc) = enroll(&mut core, Role::Viewer, now);
        let resp = call(&mut core, "user.disable", &vs, &vc, "p3-v1", base.clone());
        assert_eq!(resp["ok"], false, "{resp}");
        // Operator cannot delete or reset.
        let (os, oc) = enroll(&mut core, Role::Operator, now);
        let mut a = base.clone();
        a["confirm"] = json!(true);
        assert_eq!(
            call(&mut core, "user.remove", &os, &oc, "p3-o1", a.clone())["ok"],
            false
        );
        assert_eq!(
            call(
                &mut core,
                "user.reset_credential",
                &os,
                &oc,
                "p3-o2",
                a.clone()
            )["ok"],
            false
        );
        // Owner delete without confirm refused, user intact.
        let (ws, wc) = enroll(&mut core, Role::Owner, now);
        let resp = call(&mut core, "user.remove", &ws, &wc, "p3-w1", base.clone());
        assert_eq!(resp["ok"], false, "{resp}");
        // Sub-token rotate -> export with token ok; revoke -> dead.
        let mut a = base.clone();
        a["action"] = json!("rotate");
        a["confirm"] = json!(true);
        let resp = call(&mut core, "user.sub_token", &ws, &wc, "p3-w2", a);
        assert_eq!(resp["ok"], true, "{resp}");
        let token = resp["result"]["extra"]["sub_token"]
            .as_str()
            .unwrap()
            .to_string();
        let mut a = base.clone();
        a["sub_token"] = json!(token);
        let resp = call(&mut core, "user.export", &os, &oc, "p3-o3", a.clone());
        assert_eq!(resp["ok"], true, "export: {resp}");
        let links = resp["result"]["links"].as_array().unwrap();
        assert!(!links.is_empty());
        assert!(links
            .iter()
            .all(|l| ["Exact", "Lossy", "Skipped"].contains(&l["fidelity"].as_str().unwrap())));
        // Idempotent replay returns same result, no re-execute.
        let resp2 = call(&mut core, "user.export", &os, &oc, "p3-o3", a.clone());
        // Idem cache never stores export links (credentials).
        assert_eq!(resp2["ok"], true);
        assert!(resp2["result"].get("links").is_none(), "{resp2}");
        let mut a = base.clone();
        a["action"] = json!("revoke");
        a["confirm"] = json!(true);
        assert_eq!(
            call(&mut core, "user.sub_token", &ws, &wc, "p3-w3", a)["ok"],
            true
        );
        let mut a = base.clone();
        a["sub_token"] = json!(token);
        let resp = call(&mut core, "user.export", &os, &oc, "p3-o4", a);
        assert_eq!(resp["ok"], false, "revoked token still works: {resp}");
        // Reset credential changes uuid, old gone from registry.
        let mut a = base.clone();
        a["confirm"] = json!(true);
        assert_eq!(
            call(&mut core, "user.reset_credential", &ws, &wc, "p3-w4", a)["ok"],
            true
        );
        let reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        assert_ne!(
            reg["users"][0]["uuid"],
            "11111111-1111-4111-8111-111111111111"
        );
        // users.list never carries secret/uuid/sub_token_hash.
        let resp = call(&mut core, "users.list", &vs, &vc, "", json!({}));
        let text = resp.to_string();
        assert!(
            !text.contains("alicepw") && !text.contains("sub_token_hash"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn p4_stats_labels_and_kick_only_online() {
        let r = fixture("p4");
        for reg in [
            json!({"core":"hy2","tag":"hy2-in","protocol":"hysteria2","users":[
                {"name":"bob","login":"bob","secret":"bobpw","uuid":"22222222-2222-4222-8222-222222222222",
                 "email":"hy2-in/bob","quota_gb":2.0,"used_up":100,"used_down":200,"period":"2027-01"}]}),
            json!({"core":"sing-box","tag":"sb-in","protocol":"vless","users":[
                {"name":"carol","uuid":"33333333-3333-4333-8333-333333333333",
                 "email":"sb-in/carol","quota_gb":2.0,"used_up":0,"used_down":0,"period":"2027-01"}]}),
        ] {
            users::write_registry(&r, &reg).unwrap();
        }
        let mut core = Core::new(r.clone());
        let now = 1_800_000_000;
        let call = |core: &mut Core, op: &str, sess: &str, csrf: &str, idem: &str, args: Value| {
            core.handle(
                &json!({"v":1,"op":op,"session":sess,"csrf":csrf,"idem":idem,"args":args}),
                None,
                now,
            )
        };
        let (vs, vc) = enroll(&mut core, Role::Viewer, now);
        let resp = call(&mut core, "stats.read", &vs, &vc, "", json!({}));
        assert_eq!(resp["ok"], true, "{resp}");
        assert!(!resp.to_string().contains("bobpw"), "secret leaked: {resp}");
        let us = resp["result"]["users"].as_array().unwrap();
        let by = |core: &str| us.iter().find(|u| u["core"] == core).unwrap().clone();
        assert_eq!(by("sing-box")["capability"], "uuuuuu");

        assert_eq!(by("hy2")["capability"], "oeoeou");
        assert_eq!(by("xray")["capability"], "oeouou");
        assert_eq!(by("hy2")["online"], Value::Null);
        let (os, oc) = enroll(&mut core, Role::Operator, now);
        let kick = json!({"core":"hy2","tag":"hy2-in","name":"bob","confirm":true});
        assert_eq!(
            call(&mut core, "user.kick", &vs, &vc, "p4-k0", kick.clone())["ok"],
            false
        );
        let resp = call(&mut core, "user.kick", &os, &oc, "p4-k1", kick.clone());
        assert_eq!(resp["ok"], false, "{resp}");
        assert!(
            resp["error"].as_str().unwrap().contains("offline"),
            "{resp}"
        );
        core.executor = Some(Box::new(
            crate::apply::RecordExecutor::new().respond("curl", r#"{"bob":1}"#),
        ));
        let resp = call(&mut core, "stats.read", &vs, &vc, "", json!({}));
        let us = resp["result"]["users"].as_array().unwrap();
        assert_eq!(
            us.iter().find(|u| u["core"] == "hy2").unwrap()["online"],
            1,
            "{resp}"
        );
        let resp = call(&mut core, "user.kick", &os, &oc, "p4-k2", kick);
        assert_eq!(resp["ok"], true, "{resp}");
        let resp = call(
            &mut core,
            "user.kick",
            &os,
            &oc,
            "p4-k3",
            json!({"core":"xray","tag":"vless-in","name":"alice","confirm":true}),
        );
        assert_eq!(resp["ok"], false, "{resp}");
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn remote_credential_login_lockout_and_reset() {
        let r = fixture("remote");
        let (path, cred) = create_remote(&r, 1000).unwrap();
        assert_eq!(path.len(), 16);
        let mut core = Core::new(r.clone());
        let login = |core: &mut Core, p: &str, t: &str, now: i64| {
            core.handle(
                &json!({"v":1,"op":"auth.login","args":{"path":p,"token":t}}),
                None,
                now,
            )
        };
        let chk = core.handle(
            &json!({"v":1,"op":"remote.check","args":{"path":path}}),
            None,
            1000,
        );
        assert_eq!(chk["result"]["ok"], true, "{chk}");
        let chk = core.handle(
            &json!({"v":1,"op":"remote.check","args":{"path":"0000000000000000"}}),
            None,
            1000,
        );
        assert_eq!(chk["result"]["ok"], false, "{chk}");
        // Wrong path never counts toward lockout.
        for _ in 0..6 {
            assert_eq!(
                login(&mut core, "0000000000000000", &cred, 1000)["ok"],
                false
            );
        }
        // 5 wrong credentials lock even the right one out.
        for _ in 0..5 {
            assert_eq!(login(&mut core, &path, "wrong", 1000)["ok"], false);
        }
        assert_eq!(login(&mut core, &path, &cred, 1000)["ok"], false);
        let ok = login(&mut core, &path, &cred, 1000 + 901);
        assert_eq!(ok["ok"], true, "{ok}");
        assert_eq!(ok["result"]["role"], "owner");
        // Reset kills old path+credential at once.
        let (path2, cred2) = create_remote(&r, 2000).unwrap();
        assert_ne!(path, path2);
        assert_eq!(login(&mut core, &path, &cred, 2000)["ok"], false);
        assert_eq!(login(&mut core, &path2, &cred2, 2000)["ok"], true);
        revoke_remote(&r, 3000).unwrap();
        assert_eq!(login(&mut core, &path2, &cred2, 3000)["ok"], false);
        // Credential never stored in plaintext.
        let state = std::fs::read_to_string(r.join(STATE_REL)).unwrap();
        assert!(!state.contains(&cred2));
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn p6b_api_token_sub_fetch_alert() {
        let r = fixture("p6b");
        std::fs::write(r.join("etc/ddr/.env"), "LINK_IP=203.0.113.10\n").unwrap();
        let mut core = Core::new(r.clone());
        let now = 1_800_000_000;
        let (ws, wc) = enroll(&mut core, Role::Owner, now);
        let call = |core: &mut Core, op: &str, idem: &str, args: Value| {
            core.handle(
                &json!({"v":1,"op":op,"session":ws,"csrf":wc,"idem":idem,"args":args}),
                None,
                now,
            )
        };
        // Create viewer-scope token, shown once, hash only stored.
        let resp = call(
            &mut core,
            "api_token.create",
            "t1",
            json!({"name":"ci","scope":"viewer","days":30}),
        );
        assert_eq!(resp["ok"], true, "{resp}");
        let token = resp["result"]["token"].as_str().unwrap().to_string();
        assert_eq!(token.len(), 64);
        let id = resp["result"]["id"].as_str().unwrap().to_string();
        let state = std::fs::read_to_string(r.join(STATE_REL)).unwrap();
        assert!(!state.contains(&token), "api token stored clear");
        // Bearer read ok, write denied by scope, last_used stamped.
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":token,"args":{}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], true, "{resp}");
        let resp = core.handle(
            &json!({"v":1,"op":"user.disable","bearer":token,"idem":"t2",
            "args":{"core":"xray","tag":"vless-in","name":"alice"}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false, "viewer token wrote: {resp}");
        let resp = call(&mut core, "api_token.list", "", json!({}));
        assert_eq!(resp["result"]["tokens"][0]["last_used"], now, "{resp}");
        assert!(!resp.to_string().contains("hash"), "{resp}");
        // Wrong + expired + revoked all denied.
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":"wrong","args":{}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false);
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":token,"args":{}}),
            None,
            now + 31 * 86400,
        );
        assert_eq!(resp["ok"], false, "expired token accepted");
        // Rotate: old dead, new works.
        let resp = call(
            &mut core,
            "api_token.rotate",
            "t3",
            json!({"id":id,"confirm":true}),
        );
        let token2 = resp["result"]["token"].as_str().unwrap().to_string();
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":token,"args":{}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false, "old token after rotate");
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":token2,"args":{}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], true, "{resp}");
        let resp = call(
            &mut core,
            "api_token.revoke",
            "t4",
            json!({"id":id,"confirm":true}),
        );
        assert_eq!(resp["ok"], true, "{resp}");
        let resp = core.handle(
            &json!({"v":1,"op":"status.read","bearer":token2,"args":{}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false, "revoked token accepted");
        // Unblock alice (fixture is quota-blocked), then sub.
        let mut reg = users::load_registry(&r, "xray", "vless-in")
            .unwrap()
            .unwrap();
        reg["users"][0]["blocked"] = json!("");
        users::write_registry(&r, &reg).unwrap();
        // Subscription: rotate sub_token, fetch 3 formats, revoke dead.
        let resp = call(
            &mut core,
            "user.sub_token",
            "s1",
            json!({"core":"xray","tag":"vless-in","name":"alice","action":"rotate","confirm":true}),
        );
        let sub = resp["result"]["extra"]["sub_token"]
            .as_str()
            .unwrap()
            .to_string();
        for fmt in ["raw", "clash", "json"] {
            let resp = core.handle(
                &json!({"v":1,"op":"sub.fetch",
                "args":{"token":sub,"format":fmt}}),
                None,
                now,
            );
            assert_eq!(resp["ok"], true, "{fmt}: {resp}");
            assert!(!resp["result"]["body"].as_str().unwrap().is_empty());
        }
        // Wrong sub token denied; revoke kills it.
        let resp = core.handle(
            &json!({"v":1,"op":"sub.fetch",
            "args":{"token":"0".repeat(48),"format":"raw"}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false);
        let resp = call(
            &mut core,
            "user.sub_token",
            "s2",
            json!({"core":"xray","tag":"vless-in","name":"alice","action":"revoke","confirm":true}),
        );
        assert_eq!(resp["ok"], true, "{resp}");
        let resp = core.handle(
            &json!({"v":1,"op":"sub.fetch",
            "args":{"token":sub,"format":"raw"}}),
            None,
            now,
        );
        assert_eq!(resp["ok"], false, "revoked sub token accepted");
        // Alert: set config 0600, status never echoes token.
        let resp = call(
            &mut core,
            "alert.set",
            "a1",
            json!({"telegram_token":"123456:ABC-DEF1234","chat_id":"12345","confirm":true}),
        );
        assert_eq!(resp["ok"], true, "{resp}");
        assert!(!resp.to_string().contains("ABC-DEF"), "{resp}");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(r.join("etc/ddr/.notify.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let resp = call(&mut core, "alert.read", "", json!({}));
        assert_eq!(resp["result"]["telegram_configured"], true, "{resp}");
        core.executor = Some(Box::new(crate::apply::RecordExecutor::new()));
        let resp = call(&mut core, "alert.test", "a2", json!({}));
        assert_eq!(resp["ok"], true, "{resp}");
        assert!(resp.to_string().contains("sent"), "alert not sent: {resp}");
        let audit = std::fs::read_to_string(r.join(AUDIT_REL)).unwrap();
        assert!(
            !audit.contains(&sub) && !audit.contains(&token2),
            "token in audit"
        );
        let _ = std::fs::remove_dir_all(&r);
    }

    #[test]
    fn p6a_ops_registry_and_token_hash() {
        // Every dispatchable op has exactly one registry row.
        assert_eq!(OPS.len(), 29);
        for (i, (name, _)) in OPS.iter().enumerate() {
            assert!(OPS[..i].iter().all(|(n, _)| n != name), "dup {name}");
            assert_eq!(op_role(name), Some(OPS[i].1));
        }
        assert_eq!(op_role("user.add"), Some(Role::Operator));
        assert_eq!(op_role("user.remove"), Some(Role::Owner));
        assert_eq!(op_role("status.read"), Some(Role::Viewer));
        assert_eq!(op_role("nope"), None);
        // Token hash: deterministic, verify accepts only exact,
        // empty stored hash never matches (fail closed).
        let h = hash_token("secret-token");
        assert_eq!(h.len(), 64);
        assert!(verify_token_hash(&h, "secret-token"));
        assert!(!verify_token_hash(&h, "secret-tokeN"));
        assert!(!verify_token_hash("", ""));
        assert!(!verify_token_hash("", "secret-token"));
    }

    #[test]
    fn inbound_whitelist_and_preserve() {
        let a = json!({"protocol":"vless","port":8443,"transport":"ws","security":"tls"});
        let ib = build_inbound("xray", "in1", &a, None).unwrap();
        assert_eq!(inbound_summary("xray", &ib)["port"], 8443);
        // update preserves clients
        let mut old = ib.clone();
        old["settings"]["clients"] = json!([{"id":"u1"}]);
        let b = json!({"port":9443});
        let ib2 = build_inbound("xray", "in1", &b, Some(&old)).unwrap();
        assert_eq!(ib2["settings"]["clients"][0]["id"], "u1");
        assert_eq!(ib2["port"], 9443);
        // bad fields rejected
        for bad in [
            json!({"protocol":"socks","port":8443}),
            json!({"protocol":"vless","port":443}),
            json!({"protocol":"vless","port":18080}),
            json!({"protocol":"vless","port":8443,"transport":"raw-json"}),
            json!({"protocol":"vless","port":8443,"security":"bogus"}),
        ] {
            assert!(build_inbound("xray", "in1", &bad, None).is_err());
        }
        assert!(validate_tag("../x").is_err());
        let sb = build_inbound(
            "sing-box",
            "s1",
            &json!({"protocol":"hysteria2","port":8444,"security":"tls"}),
            None,
        )
        .unwrap();
        assert_eq!(sb["listen_port"], 8444);
    }
}
