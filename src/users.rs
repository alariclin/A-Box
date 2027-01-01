//! Phase5B multi-user registries (Bash 10-users-dns semantics).
//!
//! Source of truth: etc/ddr/users.d/<core>__<tag>.json (0600), core in
//! xray|sing-box|hy2|shadowsocks, filename components %-encoded
//! (% -> %25, / -> %2F; readers trust JSON content, never filename).
//! Registry: {core, tag, protocol, server_secret, users[], ...} with
//! user rows {name, secret, uuid, flow, email="<tag>/<name>", login,
//! password_only, disabled, blocked, quota_gb}. Sync rewrites the
//! live core config's user list from the registry (disabled/blocked
//! users are excluded from live config but kept in the registry).

use crate::core;
use crate::tx;
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const USER_CORES: &[&str] = &["xray", "sing-box", "hy2", "shadowsocks"];

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// v207: registry load-modify-write lock. Concurrent add/remove
/// used to overwrite each other (lost users/tombstones, revoked
/// user restored). flock serializes processes, a static Mutex
/// serializes threads, thread-local depth makes remove->sync
/// re-entrant instead of self-deadlocking on flock.
struct RegistryLock {
    _mutex: Option<std::sync::MutexGuard<'static, ()>>,
    _file: Option<fs::File>,
}
thread_local! {
    // B-S06: re-entrancy keyed by root; nested different root
    // must take its own lock, not ride the outer one.
    static REGISTRY_LOCK_STACK: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
impl Drop for RegistryLock {
    fn drop(&mut self) {
        REGISTRY_LOCK_STACK.with(|d| {
            d.borrow_mut().pop();
        });
    }
}
fn registry_lock(root: &Path) -> io::Result<RegistryLock> {
    let key = root.to_path_buf();
    if REGISTRY_LOCK_STACK.with(|d| d.borrow().contains(&key)) {
        REGISTRY_LOCK_STACK.with(|d| d.borrow_mut().push(key));
        return Ok(RegistryLock {
            _mutex: None,
            _file: None,
        });
    }
    static MUTEX: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let guard = MUTEX
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::safe_open::ensure_state_dir(root)?;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join("etc/ddr/.users-registry.lock"))?;
    use std::os::unix::io::AsRawFd;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    REGISTRY_LOCK_STACK.with(|d| d.borrow_mut().push(key));
    Ok(RegistryLock {
        _mutex: Some(guard),
        _file: Some(file),
    })
}

pub fn encode_component(s: &str) -> String {
    s.replace('%', "%25").replace('/', "%2F")
}

pub fn registry_rel(core_name: &str, tag: &str) -> io::Result<String> {
    if !USER_CORES.contains(&core_name) {
        return Err(invalid(format!("bad users core {core_name}")));
    }
    if tag.is_empty() || tag.contains(['\t', '\n', '\0']) {
        return Err(invalid("bad tag"));
    }
    Ok(format!(
        "etc/ddr/users.d/{}__{}.json",
        encode_component(core_name),
        encode_component(tag)
    ))
}

pub fn valid_name(name: &str) -> bool {
    // Bash users_valid_name: ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,23}$
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    name.len() <= 24 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Structural validation (DeepSeek shard-115): a parseable but
/// shapeless registry (`[]`, `null`, `{}`, `"users": {}`) is
/// corrupt, not an empty user set -- treating it as empty lets a
/// sync wipe live users or an add overwrite the whole registry.
pub(crate) fn validate_registry_shape(v: &Value, what: &str) -> io::Result<()> {
    let bad = |why: &str| invalid(format!("user registry {what} corrupt: {why}"));
    let obj = v.as_object().ok_or_else(|| bad("not a JSON object"))?;
    match obj.get("core").and_then(|x| x.as_str()) {
        Some(c) if USER_CORES.contains(&c) => {}
        _ => return Err(bad("missing/unknown core")),
    }
    match obj.get("tag").and_then(|x| x.as_str()) {
        Some(t) if !t.is_empty() && !t.contains(['\t', '\n', '\0']) => {}
        _ => return Err(bad("missing/bad tag")),
    }
    match obj.get("users") {
        Some(Value::Array(rows)) if rows.iter().all(|r| r.is_object()) => {}
        _ => return Err(bad("users is not an array of objects")),
    }
    if let Some(r) = obj.get("revoked") {
        match r {
            Value::Array(rows) if rows.iter().all(|x| x.is_object()) => {}
            _ => return Err(bad("revoked is not an array of objects")),
        }
    }
    if let Some(pr) = obj.get("protocol") {
        if !pr.is_string() {
            return Err(bad("protocol is not a string"));
        }
    }
    // B-C18: row-level shape. An enabled row missing name/secret/
    // uuid used to sync as an empty credential; a non-bool
    // `disabled` read as enabled; quota NaN/Inf/negative was
    // written verbatim (NaN/Inf became null). Fail closed.
    let rows_of = |key: &str| -> Vec<&Value> {
        obj.get(key)
            .and_then(|v| v.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    };
    let mut seen: Vec<(&str, String)> = Vec::new();
    for (key, rows) in [("users", rows_of("users")), ("revoked", rows_of("revoked"))] {
        for r in rows {
            let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !valid_name(name) {
                return Err(bad("user row missing/bad name"));
            }
            for f in ["secret", "uuid", "login", "email", "flow", "blocked"] {
                if let Some(v) = r.get(f) {
                    if !v.is_string() {
                        return Err(bad("user row field is not a string"));
                    }
                }
            }
            if let Some(v) = r.get("disabled") {
                if !v.is_boolean() {
                    return Err(bad("disabled is not a bool"));
                }
            }
            if let Some(v) = r.get("password_only") {
                if !v.is_boolean() {
                    return Err(bad("password_only is not a bool"));
                }
            }
            if let Some(q) = r.get("quota_gb") {
                match q.as_f64() {
                    Some(q) if q.is_finite() && q >= 0.0 => {}
                    _ => return Err(bad("quota_gb not finite non-negative")),
                }
            }
            let enabled = key == "users"
                && r.get("disabled").and_then(|v| v.as_bool()) != Some(true)
                && r.get("blocked")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .is_empty();
            // Present-but-empty credential is corrupt; a row
            // with no credential at all is a quota-only row and
            // is refused at sync time, not load time.
            if enabled {
                // Field registries carry ONE credential: the
                // other field is an empty placeholder (hy2/ss
                // main rows: secret set, uuid=""; legacy hy2:
                // secret="", uuid set; xray main: secret holds
                // the uuid, uuid=""). Load-compat: at least
                // one of secret/uuid non-empty. Control chars
                // stay corrupt, both-empty stays corrupt, and
                // each sync path still validates its own
                // credential fail-closed before going live.
                let cred = |f: &str| r.get(f).and_then(|v| v.as_str());
                for f in ["secret", "uuid"] {
                    if let Some(v) = cred(f) {
                        if v.chars().any(|c| c.is_control()) {
                            return Err(bad("enabled user empty secret/uuid"));
                        }
                    }
                }
                // Empty uuid placeholder is fine when secret
                // carries the credential (field shape). Empty
                // secret is only tolerated on hy2 with a uuid
                // (legacy row); xray/sing-box keep strict.
                let secret_ok = cred("secret").is_some_and(|v| !v.is_empty());
                let uuid_ok = cred("uuid").is_some_and(|v| !v.is_empty());
                let hy2 = obj.get("core").and_then(|v| v.as_str()) == Some("hy2");
                if cred("secret") == Some("") && !(hy2 && uuid_ok) {
                    return Err(bad("enabled user empty secret/uuid"));
                }
                // Empty uuid placeholder only for the field
                // shapes: password_only rows (hy2/ss main,
                // secret is the password) or vless rows whose
                // secret itself is the uuid. A bare secret="s",
                // uuid="" row stays corrupt.
                let uuid_shaped = cred("secret").is_some_and(|v| {
                    v.len() == 36
                        && v.bytes().enumerate().all(|(i, b)| {
                            if [8, 13, 18, 23].contains(&i) {
                                b == b'-'
                            } else {
                                b.is_ascii_hexdigit()
                            }
                        })
                });
                // Password protocols carry the credential in
                // secret; uuid="" is their placeholder shape
                // regardless of the password_only flag (the
                // legacy bash guard rewrites hy2 rows with
                // password_only=false every tick).
                let proto = obj
                    .get("protocol")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let pw_proto = [
                    "hysteria",
                    "hy2",
                    "shadowsocks",
                    "trojan",
                    "anytls",
                    "tuic",
                    "socks",
                    "snell",
                    "shadowtls",
                ]
                .iter()
                .any(|k| proto.contains(k))
                    || proto == "ss";
                let placeholder_ok = secret_ok
                    && (r.get("password_only").and_then(|v| v.as_bool()) == Some(true)
                        || uuid_shaped
                        || pw_proto);
                if cred("uuid") == Some("") && !placeholder_ok {
                    return Err(bad("enabled user empty secret/uuid"));
                }
            }
            // Duplicate identity inside one list aliases two rows
            // in every owned-set match. (users-vs-revoked same
            // name is the legitimate re-add supersede path and is
            // gated in add_user instead.)
            // uuid is identity only for xray/vless registries;
            // hy2/ss rows carry a placeholder uuid.
            let proto = obj.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
            let uuid_identity = proto.contains("vless");
            for f in ["name", "secret", "uuid", "login"] {
                if f == "uuid" && !uuid_identity {
                    continue;
                }
                // Secret is the credential only for password-auth
                // protocols; vless rows may share a placeholder.
                if f == "secret" && uuid_identity {
                    continue;
                }
                if let Some(v) = r.get(f).and_then(|x| x.as_str()) {
                    if v.is_empty() {
                        continue;
                    }
                    let tag = if f == "name" { "name" } else { f };
                    let scoped = format!("{key}:{v}");
                    if seen.iter().any(|(t, x)| *t == tag && *x == scoped) {
                        return Err(bad("duplicate user identity in registry"));
                    }
                    seen.push((tag, scoped));
                }
            }
        }
    }
    Ok(())
}

/// B-C01/C02: exactly one inbound may carry `tag`, and the
/// containers sync rewrites must have the expected shape when
/// present. Duplicate tag = second inbound keeps revoked
/// credentials; wrong-typed settings/clients/users used to be
/// silently replaced with empty collections.
fn unique_inbound_mut<'a>(
    cfg: &'a mut Value,
    tag: &str,
    core_name: &str,
) -> io::Result<&'a mut Value> {
    if !cfg.is_object() {
        return Err(invalid(format!("{core_name} config is not a JSON object")));
    }
    match cfg.get("inbounds") {
        Some(Value::Array(a)) => {
            let n = a
                .iter()
                .filter(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
                .count();
            if n > 1 {
                return Err(invalid(format!(
                    "{core_name} config has {n} inbounds tagged {tag}; refusing sync (revocation would be incomplete)"
                )));
            }
        }
        Some(_) => return Err(invalid(format!("{core_name} inbounds is not an array"))),
        None => {}
    }
    let inbound = cfg["inbounds"]
        .as_array_mut()
        .and_then(|a| {
            a.iter_mut()
                .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
        })
        .ok_or_else(|| invalid(format!("{core_name} inbound tag {tag} not found")))?;
    if !inbound.is_object() {
        return Err(invalid(format!(
            "{core_name} inbound {tag} is not an object"
        )));
    }
    if let Some(st) = inbound.get("settings") {
        if !st.is_object() {
            return Err(invalid(format!(
                "{core_name} inbound {tag} settings is not an object; refusing to overwrite"
            )));
        }
        if let Some(c) = st.get("clients") {
            if !c.is_array() {
                return Err(invalid(format!(
                    "{core_name} inbound {tag} settings.clients is not an array; refusing to overwrite"
                )));
            }
        }
    }
    if let Some(u) = inbound.get("users") {
        if !u.is_array() {
            return Err(invalid(format!(
                "{core_name} inbound {tag} users is not an array; refusing to overwrite"
            )));
        }
    }
    Ok(inbound)
}

pub fn load_registry(root: &Path, core_name: &str, tag: &str) -> io::Result<Option<Value>> {
    let rel = registry_rel(core_name, tag)?;
    let path = root.join(&rel);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_file() {
                return Err(invalid(format!("registry {rel} not a regular file")));
            }
            let v: Value = serde_json::from_str(&crate::safe_open::read_capped_string_nofollow(
                &path,
                crate::safe_open::CAP_CONFIG_BYTES,
            )?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            validate_registry_shape(&v, &rel)?;
            // Identity by content, never filename (Bash users_reg_write).
            if v.get("core").and_then(|x| x.as_str()) != Some(core_name)
                || v.get("tag").and_then(|x| x.as_str()) != Some(tag)
            {
                return Err(invalid(format!(
                    "registry {rel} identity mismatch (content core/tag differ)"
                )));
            }
            Ok(Some(v))
        }
    }
}

pub fn write_registry(root: &Path, reg: &Value) -> io::Result<String> {
    let core_name = reg.get("core").and_then(|v| v.as_str()).unwrap_or("");
    let tag = reg.get("tag").and_then(|v| v.as_str()).unwrap_or("");
    let rel = registry_rel(core_name, tag)?;
    // Refuse to overwrite a file belonging to another identity.
    let path: PathBuf = root.join(&rel);
    // Only NotFound means "new registry". Any other read failure
    // (permission, oversize, invalid UTF-8) leaves the existing
    // identity unknown: fail closed instead of overwriting a
    // file that may belong to another identity (shard-115).
    match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => {
            if let Ok(existing) = serde_json::from_str::<Value>(&text) {
                let ec = existing.get("core").and_then(|v| v.as_str()).unwrap_or("");
                let et = existing.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                if !(ec == core_name && et == tag) {
                    return Err(invalid(format!(
                        "registry {rel} belongs to {ec}/{et}; refusing overwrite"
                    )));
                }
            } else {
                return Err(invalid(format!(
                    "registry {rel} unreadable; refusing overwrite"
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(invalid(format!(
                "registry {rel} unreadable ({e}); refusing overwrite"
            )));
        }
    }
    if fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(invalid(format!("registry {rel} is a symlink; refusing")));
    }
    tx::atomic_write(
        &path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(reg).map_err(io::Error::other)?
        )
        .as_bytes(),
        0o600,
    )?;
    Ok(rel)
}

/// All user registries under etc/ddr/users.d, sorted by file
/// name. Fail-closed (leg2 residual 9): a present-but-unreadable
/// or corrupt registry is an Err, never silently dropped -- a
/// caller syncing from a partial list could delete live users.
/// A missing users.d is the empty list (fresh host). Symlinked
/// registry files are refused by the nofollow read.
pub fn list_registries(root: &Path) -> io::Result<Vec<Value>> {
    let dir = root.join("etc/ddr/users.d");
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names: Vec<String> = Vec::new();
    for e in rd {
        let e = e?;
        let name = e.file_name().into_string().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "non-UTF8 name in users.d; refusing partial registry list",
            )
        })?;
        if name.ends_with(".json") {
            names.push(name);
        }
    }
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let text = crate::safe_open::read_capped_string_nofollow(
            dir.join(&name),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("user registry {name} unreadable: {e}")))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("user registry {name} corrupt: {e}"),
            )
        })?;
        validate_registry_shape(&v, &name)?;
        // R2-1: filename must be the canonical <core>__<tag>.json
        // for the content identity, and identities must be unique.
        // A copy.json twin otherwise unions phantom users into
        // live credentials that remove can never revoke.
        let core_name = v.get("core").and_then(|x| x.as_str()).unwrap_or("");
        let tag = v.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let canonical = format!(
            "{}__{}.json",
            encode_component(core_name),
            encode_component(tag)
        );
        if name != canonical {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "user registry {name} is not the canonical file for {core_name}/{tag} ({canonical}); refusing partial registry list"
                ),
            ));
        }
        if out.iter().any(|r: &Value| {
            r.get("core").and_then(|x| x.as_str()) == Some(core_name)
                && r.get("tag").and_then(|x| x.as_str()) == Some(tag)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate user registry identity {core_name}/{tag}; refusing"),
            ));
        }
        out.push(v);
    }
    Ok(out)
}

/// R2-4: credential need by protocol family. vless/vmess are
/// uuid-only, tuic needs both, everything else secret-only.
/// An empty/unknown protocol needs both (fail closed: a missing
/// uuid must never ride a secret-only gate into a vless live
/// inbound, nor a missing secret into a password inbound).
fn credential_needs(protocol: &str) -> (bool, bool) {
    let p = protocol.to_ascii_lowercase();
    if p.contains("tuic") {
        (true, true)
    } else if p.contains("vless") || p.contains("vmess") {
        (true, false)
    } else if p.is_empty() {
        (true, true)
    } else {
        (false, true)
    }
}

fn check_enabled_credentials(enabled: &[Value], protocol: &str) -> io::Result<()> {
    let (need_uuid, need_secret) = credential_needs(protocol);
    for u in enabled {
        let secret = u.get("secret").and_then(|v| v.as_str()).unwrap_or("");
        let uuid = u.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
        if (need_uuid && uuid.is_empty()) || (need_secret && secret.is_empty()) {
            return Err(invalid(format!(
                "enabled user {} missing credential; refusing sync",
                u.get("name").and_then(|v| v.as_str()).unwrap_or("?")
            )));
        }
    }
    Ok(())
}

fn ensure_registry(root: &Path, core_name: &str, tag: &str, protocol: &str) -> io::Result<Value> {
    if let Some(reg) = load_registry(root, core_name, tag)? {
        return Ok(reg);
    }
    Ok(json!({
        "core": core_name, "tag": tag, "protocol": protocol,
        "server_secret": "", "users": []
    }))
}

fn gen_uuid() -> io::Result<String> {
    use std::io::Read;
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    ))
}

fn gen_password() -> io::Result<String> {
    gen_password_bytes(16)
}

fn gen_password_bytes(n: usize) -> io::Result<String> {
    use std::io::Read;
    let mut b = vec![0u8; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(core::base64_encode(&b))
}

/// H-10: SS2022 EIH key length for a method; None = legacy
/// method (no iPSK/uPSK split, plain password clients).
fn ss2022_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

fn is_ss_protocol(protocol: &str) -> bool {
    let p = protocol.to_ascii_lowercase();
    p.contains("shadowsocks") || p == "ss"
}

/// Method + server password (iPSK) of a live SS inbound, xray
/// (settings.*) or sing-box (top-level) shape.
fn ss_inbound_method_password(ib: &Value) -> (String, String) {
    let method = ib
        .get("method")
        .or_else(|| ib.pointer("/settings/method"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let password = ib
        .get("password")
        .or_else(|| ib.pointer("/settings/password"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (method, password)
}

/// H-10: resolve (method, server_secret) for an SS registry:
/// live inbound is truth, registry capture is the fallback.
/// For SS2022 the server_secret must decode to the method key
/// length; anything else is refused, never minted into a link
/// or live client that cannot authenticate.
fn resolve_ss_server(
    root: &Path,
    core_name: &str,
    tag: &str,
    reg: &Value,
) -> io::Result<Option<(String, String)>> {
    let (mut method, mut server_secret) = match live_inbound(root, core_name, tag) {
        Some(ib) => ss_inbound_method_password(&ib),
        None => (String::new(), String::new()),
    };
    if method.is_empty() {
        method = reg
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
    }
    if server_secret.is_empty() {
        server_secret = reg
            .get("server_secret")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
    }
    if method.is_empty() {
        return Ok(None);
    }
    if let Some(key_len) = ss2022_key_len(&method) {
        match core::base64_decode(&server_secret).map(|b| b.len()) {
            Some(n) if n == key_len => {}
            _ => {
                return Err(invalid(format!(
                    "shadowsocks {core_name}/{tag}: SS2022 method {method} needs a \
                     server_secret (iPSK) of base64({key_len} bytes) from the live \
                     inbound; refusing to mint unusable users/links (H-10)"
                )));
            }
        }
        // Canonical base64 so link/sync bytes match the core's.
        server_secret = core::base64_encode(&core::base64_decode(&server_secret).unwrap());
    }
    Ok(Some((method, server_secret)))
}

fn check_ss_user_secret(method: &str, secret: &str, who: &str) -> io::Result<()> {
    if let Some(key_len) = ss2022_key_len(method) {
        match core::base64_decode(secret).map(|b| b.len()) {
            Some(n) if n == key_len => {}
            _ => {
                return Err(invalid(format!(
                    "shadowsocks user {who}: secret must be base64({key_len} bytes) \
                     for {method} (uPSK, same length as iPSK); refusing (H-10)"
                )));
            }
        }
    }
    Ok(())
}

/// H-09: vision flow only on TCP. Live inbound network wins;
/// without one, the registry protocol string is the only clue
/// (xhttp/ws/grpc named there get no flow).
fn vless_flow_for(root: &Path, core_name: &str, tag: &str, protocol: &str) -> &'static str {
    if let Some(ib) = live_inbound(root, core_name, tag) {
        let network = ib
            .pointer("/streamSettings/network")
            .and_then(|v| v.as_str())
            .or_else(|| ib.pointer("/transport/type").and_then(|v| v.as_str()))
            .unwrap_or("tcp");
        return if network == "tcp" {
            "xtls-rprx-vision"
        } else {
            ""
        };
    }
    let p = protocol.to_ascii_lowercase();
    if p.contains("xhttp") || p.contains("ws") || p.contains("grpc") {
        ""
    } else {
        "xtls-rprx-vision"
    }
}

/// Add a user (generating uuid/secret when not supplied). Duplicate
/// name or duplicate uuid is refused. Returns the user row (secret
/// included; caller decides whether to print it).
#[allow(clippy::too_many_arguments)]
pub fn add_user(
    root: &Path,
    core_name: &str,
    tag: &str,
    protocol: &str,
    name: &str,
    secret: Option<&str>,
    quota_gb: Option<f64>,
) -> io::Result<Value> {
    if !valid_name(name) {
        return Err(invalid(format!("bad user name {name:?}")));
    }
    if let Some(q) = quota_gb {
        if !q.is_finite() || q < 0.0 {
            return Err(invalid("quota_gb must be finite and non-negative"));
        }
    }
    if secret == Some("") {
        return Err(invalid("empty secret supplied; omit it to generate one"));
    }
    if core_name == "shadowsocks" {
        // N-19: shadowsocks-rust serves one shared password; a
        // registry user would mint a link that never worked and
        // a removal that revoked nothing. Refuse honestly.
        return Err(invalid(
            "shadowsocks-rust is single-password; per-user accounts need an \
             xray/sing-box shadowsocks inbound (rotate the SS password to revoke)",
        ));
    }
    let _lock = registry_lock(root)?;
    let mut reg = ensure_registry(root, core_name, tag, protocol)?;
    let reg_protocol = reg
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if reg_protocol.is_empty() {
        reg["protocol"] = json!(protocol);
    } else if !protocol.is_empty() && !reg_protocol.eq_ignore_ascii_case(protocol) {
        return Err(invalid(format!(
            "registry {core_name}/{tag} protocol is {reg_protocol}, not {protocol}; \
             refusing to add a mismatched user"
        )));
    }
    let users = reg["users"].as_array().cloned().unwrap_or_default();
    if users
        .iter()
        .any(|u| u.get("name").and_then(|v| v.as_str()) == Some(name))
    {
        return Err(invalid(format!(
            "user {name} already exists in {core_name}/{tag}"
        )));
    }
    let uuid = gen_uuid()?;
    if users
        .iter()
        .any(|u| u.get("uuid").and_then(|v| v.as_str()) == Some(uuid.as_str()))
    {
        return Err(invalid("uuid collision; retry"));
    }
    // audit19 D2: an operator-supplied secret rides into YAML
    // userpass / JSON configs; control characters (newline above
    // all) are an injection vector, and unbounded length bloats
    // every synced config. Same shape as proto2::check_secret.
    if let Some(s) = secret {
        if s.len() > 512 || s.chars().any(|c| c.is_control()) {
            return Err(invalid("secret too long or contains control characters"));
        }
    }
    // H-10: SS users are minted against the live inbound's
    // method/iPSK (captured into the registry on first add), so
    // the uPSK length matches and links can carry iPSK:uPSK.
    let ss_server = if is_ss_protocol(protocol) || is_ss_protocol(&reg_protocol) {
        match resolve_ss_server(root, core_name, tag, &reg)? {
            Some(v) => Some(v),
            None => {
                return Err(invalid(format!(
                    "shadowsocks {core_name}/{tag}: no live inbound to capture \
                     method/server_secret from; deploy the SS inbound first (H-10)"
                )));
            }
        }
    } else {
        None
    };
    if let Some((method, server_secret)) = &ss_server {
        reg["method"] = json!(method);
        if ss2022_key_len(method).is_some() {
            reg["server_secret"] = json!(server_secret);
        }
    }
    let secret = match secret {
        Some(s) if !s.is_empty() => {
            if let Some((method, _)) = &ss_server {
                check_ss_user_secret(method, s, name)?;
                // Canonical base64 for SS2022 uPSK.
                match ss2022_key_len(method) {
                    Some(_) => core::base64_encode(&core::base64_decode(s).unwrap()),
                    None => s.to_string(),
                }
            } else {
                s.to_string()
            }
        }
        _ => match &ss_server {
            Some((method, _)) => match ss2022_key_len(method) {
                Some(key_len) => gen_password_bytes(key_len)?,
                None => gen_password()?,
            },
            None => gen_password()?,
        },
    };
    // Duplicate secret/login aliases two identities in every
    // owned-set match (sync revocation, Hy2 userpass): refuse.
    // B-C18: a revoked tombstone's secret/login must not be
    // re-minted under a different name (owned-set confusion);
    // same-name re-add is the supersede path.
    let revoked = reg["revoked"].as_array().cloned().unwrap_or_default();
    if revoked.iter().any(|u| {
        u.get("name").and_then(|v| v.as_str()) != Some(name)
            && (u.get("secret").and_then(|v| v.as_str()) == Some(secret.as_str())
                || u.get("login").and_then(|v| v.as_str()) == Some(name))
    }) {
        return Err(invalid(
            "secret or login matches a revoked user; refusing reuse",
        ));
    }
    if users.iter().any(|u| {
        u.get("secret").and_then(|v| v.as_str()) == Some(secret.as_str())
            || u.get("login").and_then(|v| v.as_str()) == Some(name)
    }) {
        return Err(invalid(format!(
            "secret or login already used by another user in {core_name}/{tag}"
        )));
    }
    // H-09: flow only for TCP Vision; xhttp/xhttp-cdn/xhttp-enc
    // clients carry no flow.
    let flow = if protocol.to_ascii_lowercase().contains("vless") {
        vless_flow_for(root, core_name, tag, protocol)
    } else {
        ""
    };
    let mut row = json!({
        "name": name,
        "secret": secret,
        "uuid": uuid,
        "flow": flow,
        "email": format!("{tag}/{name}"),
        "login": name,
        "password_only": false,
        "disabled": false,
        "blocked": "",
    });
    if let Some(q) = quota_gb {
        row["quota_gb"] = json!(q);
    }
    let mut users = users;
    users.push(row.clone());
    reg["users"] = json!(users);
    write_registry(root, &reg)?;
    Ok(row)
}

fn live_config_rel(core_name: &str) -> Option<&'static str> {
    match core_name {
        "xray" => Some("usr/local/etc/xray/config.json"),
        "sing-box" => Some("etc/sing-box/config.json"),
        "hy2" => Some("etc/hysteria/config.yaml"),
        _ => None,
    }
}

/// Sync after a registry mutation when a live config actually
/// carries this tag. No config / no such inbound = nothing live to
/// revoke (the revoked tombstone stays for a later sync); any
/// other sync failure propagates — a removed/disabled credential
/// must never silently stay live (Neon N1).
fn sync_after_change(root: &Path, core_name: &str, tag: &str) -> io::Result<()> {
    let Some(rel) = live_config_rel(core_name) else {
        return Ok(());
    };
    let path = root.join(rel);
    if !path.is_file() {
        return Ok(());
    }
    if core_name != "hy2" {
        if let Ok(text) =
            crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
        {
            if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
                let has_tag = cfg
                    .get("inbounds")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| {
                        a.iter()
                            .any(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
                    });
                if !has_tag {
                    return Ok(());
                }
            }
        }
    }
    sync_users(root, core_name, tag).map(|_| ())
}

pub fn remove_user(root: &Path, core_name: &str, tag: &str, name: &str) -> io::Result<bool> {
    if core_name == "shadowsocks" {
        return Err(invalid(
            "shadowsocks-rust is single-password; removing a registry row \
             revokes nothing -- rotate the SS password to revoke access",
        ));
    }
    let _lock = registry_lock(root)?;
    let Some(mut reg) = load_registry(root, core_name, tag)? else {
        return Ok(false);
    };
    let users = reg["users"].as_array().cloned().unwrap_or_default();
    let removed: Vec<Value> = users
        .iter()
        .filter(|u| u.get("name").and_then(|v| v.as_str()) == Some(name))
        .cloned()
        .collect();
    if removed.is_empty() {
        // v207: a prior remove persisted the tombstone but its
        // sync failed, leaving the live credential. A retry must
        // finish revocation, not report "no user" forever.
        let tombstoned = reg["revoked"].as_array().is_some_and(|a| {
            a.iter()
                .any(|u| u.get("name").and_then(|v| v.as_str()) == Some(name))
        });
        if tombstoned {
            sync_after_change(root, core_name, tag)?;
        }
        return Ok(false);
    }
    let kept: Vec<Value> = users
        .iter()
        .filter(|u| u.get("name").and_then(|v| v.as_str()) != Some(name))
        .cloned()
        .collect();
    reg["users"] = json!(kept);
    // Tombstone the removed identities: sync's owned-set is built
    // from the registry, so without this the removed credential
    // looks "foreign" and survives every later sync (Neon N1).
    // sync_users clears the tombstones once the live config has
    // actually been rewritten without them.
    let mut revoked = reg["revoked"].as_array().cloned().unwrap_or_default();
    for u in &removed {
        revoked.push(json!({
            "name": u.get("name").cloned().unwrap_or(json!("")),
            "login": u.get("login").cloned().unwrap_or(json!("")),
            "uuid": u.get("uuid").cloned().unwrap_or(json!("")),
            "secret": u.get("secret").cloned().unwrap_or(json!("")),
            "email": u.get("email").cloned().unwrap_or(json!("")),
        }));
    }
    reg["revoked"] = json!(revoked);
    write_registry(root, &reg)?;
    sync_after_change(root, core_name, tag)?;
    Ok(true)
}

pub fn set_user_disabled(
    root: &Path,
    core_name: &str,
    tag: &str,
    name: &str,
    disabled: bool,
) -> io::Result<bool> {
    if core_name == "shadowsocks" {
        return Err(invalid(
            "shadowsocks-rust is single-password; disabling a registry row \
             revokes nothing -- rotate the SS password to revoke access",
        ));
    }
    let _lock = registry_lock(root)?;
    let Some(mut reg) = load_registry(root, core_name, tag)? else {
        return Ok(false);
    };
    let mut found = false;
    if let Some(users) = reg["users"].as_array_mut() {
        for u in users.iter_mut() {
            if u.get("name").and_then(|v| v.as_str()) == Some(name) {
                u["disabled"] = json!(disabled);
                found = true;
            }
        }
    }
    if found {
        write_registry(root, &reg)?;
        sync_after_change(root, core_name, tag)?;
    }
    Ok(found)
}

/// Registry-owned identities for sync: current users plus revoked
/// tombstones (removed users whose live credential may not have
/// been purged yet).
fn owned_rows(reg: &Value) -> Vec<Value> {
    let mut rows = reg["users"].as_array().cloned().unwrap_or_default();
    rows.extend(reg["revoked"].as_array().cloned().unwrap_or_default());
    rows
}

fn user_enabled(u: &Value) -> bool {
    u.get("disabled").and_then(|v| v.as_bool()) != Some(true)
        && u.get("blocked")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
}

/// Sync registry users into the live core config.
/// - xray: inbound[tag].settings.clients (vless: id/flow/email;
///   shadowsocks multi-user: password/email when server_secret set)
/// - sing-box: inbound[tag].users (vless uuid/flow/name; hy2/ss password/name)
/// - hy2: config.yaml auth userpass block (managed markers)
///
/// Disabled/blocked users are excluded from live config.
///
/// Returns notes; config file must exist.
/// Pre-flight for `users add`: the sync target must exist before
/// the registry is written, else a typo'd tag leaves an orphan
/// registry that still mints subscription links for a user no
/// live inbound serves.
pub fn validate_sync_target(root: &Path, core_name: &str, tag: &str) -> io::Result<()> {
    let rel = match core_name {
        "xray" => "usr/local/etc/xray/config.json",
        "sing-box" => "etc/sing-box/config.json",
        "hy2" => {
            if root.join("etc/hysteria/config.yaml").is_file() {
                return Ok(());
            }
            return Err(invalid(
                "hysteria config etc/hysteria/config.yaml not found; deploy Hy2 first",
            ));
        }
        // Single-password core: registry is links/quota only.
        "shadowsocks" => return Ok(()),
        other => return Err(invalid(format!("bad users core {other}"))),
    };
    let text =
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .map_err(|e| {
                invalid(format!(
                    "{core_name} config {rel} unreadable ({e}); deploy {core_name} first"
                ))
            })?;
    let cfg: Value = crate::jsonc::parse_jsonc(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let found = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
        });
    if found {
        Ok(())
    } else {
        Err(invalid(format!("{core_name} inbound tag {tag} not found")))
    }
}

pub fn sync_users(root: &Path, core_name: &str, tag: &str) -> io::Result<Vec<String>> {
    let _lock = registry_lock(root)?;
    let mut reg = load_registry(root, core_name, tag)?
        .ok_or_else(|| invalid(format!("no registry {core_name}/{tag}")))?;
    let protocol = reg.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
    let enabled: Vec<Value> = reg["users"]
        .as_array()
        .map(|a| a.iter().filter(|u| user_enabled(u)).cloned().collect())
        .unwrap_or_default();
    // B-C18/R2-4: sync must never write an empty credential.
    // Registry protocol gates first; the live inbound shape
    // re-gates below (empty registry protocol needs both).
    // Empty registry protocol on xray/sing-box defers to the
    // live-shape re-gate in each branch; hy2 has no live
    // protocol to read, so it gates secret-only here.
    if !protocol.is_empty() || core_name == "hy2" {
        check_enabled_credentials(
            &enabled,
            if protocol.is_empty() {
                "hysteria2"
            } else {
                protocol
            },
        )?;
    }
    let mut notes = Vec::new();
    match core_name {
        "xray" => {
            let rel = "usr/local/etc/xray/config.json";
            let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let inbound = unique_inbound_mut(&mut cfg, tag, "xray")?;
            // N-19: the live inbound protocol is truth; the
            // registry string is only a cross-check. Guessing the
            // client shape from a stale registry wrote trojan
            // password clients into vless inbounds.
            let live_protocol = inbound
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if live_protocol.is_empty() {
                return Err(invalid(format!(
                    "xray inbound {tag} has no protocol; refusing to guess user shape"
                )));
            }
            let family = |p: &str| -> &'static str {
                if p.contains("shadowsocks") || p == "ss" {
                    "shadowsocks"
                } else if p.contains("trojan") {
                    "trojan"
                } else if p.contains("vless") {
                    "vless"
                } else if p.contains("vmess") {
                    "vmess"
                } else {
                    "other"
                }
            };
            if !protocol.is_empty()
                && family(&protocol.to_ascii_lowercase()) != family(&live_protocol)
            {
                return Err(invalid(format!(
                    "registry protocol {protocol} conflicts with live xray inbound \
                     {tag} protocol {live_protocol}; refusing sync"
                )));
            }
            let protocol = live_protocol.as_str();
            check_enabled_credentials(&enabled, protocol)?;
            // R4-2 (hardening; the claimed panic was falsified
            // -- serde_json index-assign materialises a missing
            // settings object): make the container explicit
            // instead of relying on that behaviour.
            if inbound.get("settings").is_none() {
                inbound["settings"] = json!({});
            }
            // Clients not owned by this registry (the main
            // credential, foreign entries) survive the sync;
            // registry-owned rows are rebuilt from enabled users
            // so disabled/removed users really lose access.
            let reg_all: Vec<Value> = owned_rows(&reg);
            let owned = |c: &Value| {
                reg_all.iter().any(|u| {
                    let uuid = u.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                    let secret = u.get("secret").and_then(|v| v.as_str()).unwrap_or("");
                    let email = u.get("email").and_then(|v| v.as_str()).unwrap_or("");
                    (!uuid.is_empty() && c.get("id").and_then(|v| v.as_str()) == Some(uuid))
                        || (!secret.is_empty()
                            && c.get("password").and_then(|v| v.as_str()) == Some(secret))
                        || (!email.is_empty()
                            && c.get("email").and_then(|v| v.as_str()) == Some(email))
                })
            };
            let kept_clients: Vec<Value> = inbound
                .pointer("/settings/clients")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter(|c| !owned(c)).cloned().collect())
                .unwrap_or_default();
            if protocol.contains("shadowsocks") || protocol == "ss" {
                // H-10: capture/validate iPSK+method and every
                // uPSK length before writing anything live.
                let (method, server_secret) =
                    resolve_ss_server(root, core_name, tag, &reg)?.ok_or_else(|| {
                        invalid(format!(
                            "shadowsocks {core_name}/{tag}: live inbound has no method; refusing sync (H-10)"
                        ))
                    })?;
                for u in &enabled {
                    check_ss_user_secret(
                        &method,
                        u.get("secret").and_then(|v| v.as_str()).unwrap_or(""),
                        u.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                    )?;
                }
                reg["method"] = json!(method);
                if ss2022_key_len(&method).is_some() {
                    reg["server_secret"] = json!(server_secret);
                    inbound["settings"]["password"] = json!(server_secret);
                }
                inbound["settings"]["method"] = json!(method);
                let mut clients = kept_clients;
                clients.extend(enabled.iter().map(|u| {
                    json!({
                        "password": u.get("secret").cloned().unwrap_or(json!("")),
                        "email": u.get("email").cloned().unwrap_or(json!("")),
                    })
                }));
                inbound["settings"]["clients"] = json!(clients);
            } else if protocol.contains("trojan") {
                let mut clients = kept_clients;
                clients.extend(enabled.iter().map(|u| {
                    json!({
                        "password": u.get("secret").cloned().unwrap_or(json!("")),
                        "email": u.get("email").cloned().unwrap_or(json!("")),
                    })
                }));
                inbound["settings"]["clients"] = json!(clients);
            } else if protocol.contains("vmess") {
                let mut clients = kept_clients;
                clients.extend(enabled.iter().map(|u| {
                    json!({
                        "id": u.get("uuid").cloned().unwrap_or(json!("")),
                        "email": u.get("email").cloned().unwrap_or(json!("")),
                    })
                }));
                inbound["settings"]["clients"] = json!(clients);
            } else if protocol.contains("vless") {
                // H-09: flow only on TCP; xhttp (incl. cdn/enc
                // legs) clients have no flow field at all, like
                // the main xhttp client.
                let network = inbound
                    .pointer("/streamSettings/network")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tcp")
                    .to_string();
                let mut clients = kept_clients;
                clients.extend(enabled.iter().map(|u| {
                    let mut c = json!({
                        "id": u.get("uuid").cloned().unwrap_or(json!("")),
                        "email": u.get("email").cloned().unwrap_or(json!("")),
                    });
                    if network == "tcp" {
                        c["flow"] = u.get("flow").cloned().unwrap_or(json!("xtls-rprx-vision"));
                    }
                    c
                }));
                inbound["settings"]["clients"] = json!(clients);
            } else {
                // Never guess a VLESS shape for an unimplemented
                // live protocol (socks/http/...): refuse the sync
                // with the live config untouched (shard-115).
                return Err(invalid(format!(
                    "xray inbound {tag} protocol {protocol} has no per-user                      client shape; refusing sync"
                )));
            }
            tx::atomic_write(
                &root.join(rel),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
                )
                .as_bytes(),
                0o600,
            )?;
            tx::chown_service_config(root, rel)?;
            notes.push(format!("{rel}: {} enabled user(s) synced", enabled.len()));
        }
        "sing-box" => {
            let rel = "etc/sing-box/config.json";
            let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let inbound = unique_inbound_mut(&mut cfg, tag, "sing-box")?;
            let itype = inbound
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if itype.is_empty() {
                return Err(invalid(format!(
                    "sing-box inbound {tag} has no type; refusing to guess user shape"
                )));
            }
            // Registry/live family cross-check (hy2 == hysteria2).
            let norm = |p: &str| -> String {
                let p = p.to_ascii_lowercase();
                if p.contains("hysteria") || p == "hy2" {
                    "hysteria2".into()
                } else if p.contains("shadowsocks") || p == "ss" {
                    "shadowsocks".into()
                } else {
                    p
                }
            };
            if !protocol.is_empty() && norm(protocol) != norm(&itype) {
                return Err(invalid(format!(
                    "registry protocol {protocol} conflicts with live sing-box \
                     inbound {tag} type {itype}; refusing sync"
                )));
            }
            let reg_all: Vec<Value> = owned_rows(&reg);
            let owned = |c: &Value| {
                reg_all.iter().any(|u| {
                    let name = u.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let uuid = u.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                    let secret = u.get("secret").and_then(|v| v.as_str()).unwrap_or("");
                    (!name.is_empty()
                        && (c.get("name").and_then(|v| v.as_str()) == Some(name)
                            || c.get("username").and_then(|v| v.as_str()) == Some(name)))
                        || (!uuid.is_empty()
                            && c.get("uuid").and_then(|v| v.as_str()) == Some(uuid))
                        || (!secret.is_empty()
                            && (c.get("password").and_then(|v| v.as_str()) == Some(secret)
                                || c.get("auth_str").and_then(|v| v.as_str()) == Some(secret)
                                || c.get("psk").and_then(|v| v.as_str()) == Some(secret)))
                })
            };
            let mut list: Vec<Value> = inbound
                .get("users")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter(|c| !owned(c)).cloned().collect())
                .unwrap_or_default();
            // Explicit whitelist (shard-115 class): an unknown
            // inbound type must refuse, not guess name/password.
            match itype.as_str() {
                "vless" | "vmess" | "tuic" | "socks" | "mixed" | "http" | "snell" | "trojan"
                | "shadowsocks" | "hysteria" | "hysteria2" | "anytls" | "shadowtls" => {}
                other => {
                    return Err(invalid(format!(
                        "sing-box inbound {tag} type {other} has no per-user                          shape; refusing sync"
                    )));
                }
            }
            check_enabled_credentials(&enabled, &itype)?;
            // H-10: sing-box SS capture/validate like xray.
            if itype == "shadowsocks" {
                let (method, server_secret) =
                    resolve_ss_server(root, core_name, tag, &reg)?.ok_or_else(|| {
                        invalid(format!(
                            "shadowsocks {core_name}/{tag}: live inbound has no method; refusing sync (H-10)"
                        ))
                    })?;
                for u in &enabled {
                    check_ss_user_secret(
                        &method,
                        u.get("secret").and_then(|v| v.as_str()).unwrap_or(""),
                        u.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                    )?;
                }
                reg["method"] = json!(method);
                inbound["method"] = json!(method);
                if ss2022_key_len(&method).is_some() {
                    reg["server_secret"] = json!(server_secret);
                    inbound["password"] = json!(server_secret);
                }
            }
            let sb_transport = inbound
                .pointer("/transport/type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            list.extend(enabled.iter().map(|u| {
                let name = u.get("name").cloned().unwrap_or(json!(""));
                let secret = u.get("secret").cloned().unwrap_or(json!(""));
                match itype.as_str() {
                    // H-09: no vision flow over a transport.
                    "vless" => json!({"name": name,
                        "uuid": u.get("uuid").cloned().unwrap_or(json!("")),
                        "flow": if sb_transport.is_empty() {
                            u.get("flow").cloned().unwrap_or(json!("xtls-rprx-vision"))
                        } else {
                            json!("")
                        }}),
                    "vmess" => json!({"name": name,
                        "uuid": u.get("uuid").cloned().unwrap_or(json!(""))}),
                    "tuic" => json!({"name": name,
                        "uuid": u.get("uuid").cloned().unwrap_or(json!("")),
                        "password": secret}),
                    "socks" | "mixed" | "http" => json!({
                        "username": u.get("login").cloned().unwrap_or(name),
                        "password": secret}),
                    "snell" => json!({"name": name, "psk": secret}),
                    // v207: sing-box Hysteria v1 uses auth_str, not
                    // password (hysteria2 keeps password).
                    "hysteria" => json!({"name": name, "auth_str": secret}),
                    // H-11: sing-box Hy2 auth is the password field
                    // verbatim and links carry login:secret (native
                    // Hy2 userpass shape); sync must write
                    // login:secret or the link never authenticates.
                    "hysteria2" => json!({"name": name,
                        "password": format!("{}:{}",
                            u.get("login").and_then(|v| v.as_str())
                                .unwrap_or_else(|| u.get("name").and_then(|v| v.as_str()).unwrap_or("")),
                            u.get("secret").and_then(|v| v.as_str()).unwrap_or(""))}),
                    _ => json!({"name": name, "password": secret}),
                }
            }));
            inbound["users"] = json!(list);
            tx::atomic_write(
                &root.join(rel),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
                )
                .as_bytes(),
                0o600,
            )?;
            tx::chown_service_config(root, rel)?;
            notes.push(format!("{rel}: {} enabled user(s) synced", enabled.len()));
        }
        "hy2" => {
            let rel = "etc/hysteria/config.yaml";
            let text = crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )?;
            let main_pw = core::load_secrets(root).hy2_password;
            // The hysteria auth block is global, but registries
            // are per-tag: syncing one tag from its own rows
            // alone silently wiped every other hy2 tag's users
            // (shard-115). Union all hy2 registries; a corrupt
            // sibling registry fails the sync closed.
            let all_regs = list_registries(root)?;
            let mut hy2_regs: Vec<&Value> = all_regs
                .iter()
                .filter(|r| r.get("core").and_then(|v| v.as_str()) == Some("hy2"))
                .collect();
            if !hy2_regs
                .iter()
                .any(|r| r.get("tag").and_then(|v| v.as_str()) == Some(tag))
            {
                hy2_regs.push(&reg);
            }
            // A registry main row owns the main login -- enabled,
            // disabled, or revoked tombstone: injecting the main
            // credential beside any of them would silently
            // un-revoke a removed/disabled main (shard-115).
            let main_owned = hy2_regs.iter().any(|r| {
                owned_rows(r).iter().any(|u| {
                    u.get("name").and_then(|v| v.as_str()) == Some("main")
                        || u.get("login").and_then(|v| v.as_str()) == Some("main")
                })
            });
            let mut union_enabled: Vec<Value> = Vec::new();
            let mut seen_login: Vec<(String, String)> = Vec::new();
            for r in &hy2_regs {
                if let Some(rows) = r["users"].as_array() {
                    for u in rows.iter().filter(|u| user_enabled(u)) {
                        let login = u
                            .get("login")
                            .and_then(|v| v.as_str())
                            .or_else(|| u.get("name").and_then(|v| v.as_str()))
                            .unwrap_or("")
                            .to_string();
                        let secret = u
                            .get("secret")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if secret.is_empty() || login.is_empty() {
                            return Err(invalid(format!(
                                "enabled hy2 user {} missing credential; refusing sync",
                                u.get("name").and_then(|v| v.as_str()).unwrap_or("?")
                            )));
                        }
                        match seen_login.iter().find(|(l, _)| *l == login) {
                            Some((_, s)) if *s != secret => {
                                return Err(invalid(format!(
                                    "hy2 login {login:?} has conflicting secrets                                      across registries; refusing sync"
                                )));
                            }
                            Some(_) => {}
                            None => {
                                seen_login.push((login, secret));
                                union_enabled.push(u.clone());
                            }
                        }
                    }
                }
            }
            let out = sync_hy2_yaml(&text, &union_enabled, &main_pw, !main_owned)?;
            tx::atomic_write(&root.join(rel), out.as_bytes(), 0o600)?;
            tx::chown_service_config(root, rel)?;
            notes.push(format!(
                "{rel}: {} enabled user(s) synced",
                union_enabled.len()
            ));
        }
        "shadowsocks" => {
            return Err(invalid(
                "shadowsocks-rust is single-password; there is no per-user \
                 live config to sync (rotate the SS password to revoke)",
            ));
        }
        _ => return Err(invalid(format!("bad users core {core_name}"))),
    }
    // H-10: persist captured SS method/server_secret so links
    // keep working even if the live inbound later disappears.
    if reg
        .get("method")
        .and_then(|v| v.as_str())
        .is_some_and(|m| !m.is_empty())
    {
        write_registry(root, &reg)?;
    }
    // Live config rewritten without the revoked identities:
    // tombstones have done their job.
    if let Some(revoked) = reg["revoked"].as_array() {
        if !revoked.is_empty() {
            // The main tombstone is permanent: clearing it would
            // let the next hy2 sync re-inject the global main
            // credential that was deliberately removed
            // (shard-115). Re-adding a main row supersedes it.
            let kept: Vec<Value> = revoked
                .iter()
                .filter(|u| {
                    u.get("name").and_then(|v| v.as_str()) == Some("main")
                        || u.get("login").and_then(|v| v.as_str()) == Some("main")
                })
                .cloned()
                .collect();
            if kept.len() != revoked.len() {
                let mut reg = reg.clone();
                reg["revoked"] = json!(kept);
                write_registry(root, &reg)?;
            }
        }
    }
    let fam = if core_name == "hy2" {
        "hysteria"
    } else {
        core_name
    };
    notes.extend(crate::schema::refresh_recorded_families(root, &[fam]));
    if core_name == "xray" {
        crate::tx::publish_xray_desired(root);
    }
    Ok(notes)
}

const HY2_USERS_BEGIN: &str = "# A-Box users begin (managed)\n";
const HY2_USERS_END: &str = "# A-Box users end\n";

/// Remove every top-level `auth:` block (generated password auth,
/// prior userpass, truncated managed block). Appending a second
/// `auth:` key is invalid YAML / last-wins chaos — the old code
/// claimed to strip it but never did (Neon batch 2).
fn strip_hy2_auth(text: &str) -> String {
    let mut out = text.to_string();
    // R8-3: markers count only at line start (cnblock
    // find_line_marker parity); marker text inside a trailing
    // comment or other foreign content must never trigger a
    // delete of everything up to the end marker.
    let find_marker = |text: &str, marker: &str| -> Option<usize> {
        if text.starts_with(marker) {
            return Some(0);
        }
        text.find(&format!("\n{marker}")).map(|i| i + 1)
    };
    while let Some(start) = find_marker(&out, HY2_USERS_BEGIN) {
        match find_marker(&out[start..], HY2_USERS_END) {
            Some(end_rel) => {
                let end = start + end_rel + HY2_USERS_END.len();
                out = format!("{}{}", &out[..start], &out[end..]);
            }
            None => {
                let line_end = out[start..]
                    .find('\n')
                    .map(|i| start + i + 1)
                    .unwrap_or(out.len());
                out = format!("{}{}", &out[..start], &out[line_end..]);
            }
        }
    }
    loop {
        let lines: Vec<&str> = out.split_inclusive('\n').collect();
        // R6-3: only the exact generated head `auth:` at
        // column 0 strips. Every variant spelling (spaced,
        // quoted, escaped, explicit, BOM, indented, flow) is
        // left in place for the suspicious-key gate in
        // sync_hy2_yaml to refuse by name; stripping a shape
        // we do not generate could delete foreign credentials
        // silently, and appending past it would duplicate.
        let Some(i) = lines.iter().position(|l| {
            l.strip_prefix("auth:")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\n', '\r']))
        }) else {
            return out;
        };
        let mut j = i + 1;
        while j < lines.len() && (lines[j].starts_with([' ', '\t']) || lines[j].trim().is_empty()) {
            j += 1;
        }
        out = lines[..i].concat() + &lines[j..].concat();
    }
}

/// audit19 D2: secrets are emitted into the hysteria YAML;
/// single-quote doubling never stopped a newline from breaking
/// out of the scalar and injecting mappings (extra userpass
/// users). Refuse control characters fail-closed (registry hand
/// edits included) and emit via ops::yaml_quote escaping.
fn check_yaml_secret(what: &str, v: &str) -> io::Result<()> {
    if v.chars().any(|c| c.is_control()) {
        return Err(invalid(format!(
            "hy2 {what} contains control characters; refusing sync"
        )));
    }
    Ok(())
}

/// Gate every emitted userpass username on
/// toolbox::valid_yaml_plain_key: the name is written unquoted
/// as `name: "secret"`, so a crafted registry login (`a: b`,
/// `x\ninjected: y`, ...) would inject whole extra YAML
/// mappings into the hysteria config. Refuse the sync instead
/// of writing a corrupt/injectable config.
fn sync_hy2_yaml(
    text: &str,
    enabled: &[Value],
    main_password: &str,
    inject_main: bool,
) -> io::Result<String> {
    // R8 whitelist gate: any non-generated YAML feature
    // (anchor/alias/tag/merge/block scalar/flow/explicit ?/
    // multi-line scalar/lone CR/...) refuses by name before
    // any strip/append: rewriting it line-wise orphans
    // indented tails or duplicates auth in illegal YAML.
    if let Some(shape) = crate::domain::yaml_hy2_whitelist_shape(text) {
        return Err(invalid(format!(
            "hy2 config has a non-generated YAML shape ({shape}); refusing to rewrite auth"
        )));
    }
    let mut base = strip_hy2_auth(text);
    // B-C18/R6-3: any auth key strip_hy2_auth did not remove
    // is a non-generated spelling (explicit, escaped/quoted,
    // flow, BOM, spaced, indented, anchored/tagged). Appending
    // would duplicate the auth key, so refuse by name instead
    // of appending. Nested auth spellings refuse too: Hy2 has
    // no legitimate nested auth section (a userpass username
    // named auth lives inside the managed/plain auth block
    // strip_hy2_auth already removed).
    if let Some(shape) = crate::domain::yaml_suspicious_top_key(&base, "auth", false) {
        return Err(invalid(format!(
            "hy2 config has a suspicious {shape}; refusing to append a duplicate auth key"
        )));
    }
    let mut block = String::from(HY2_USERS_BEGIN);
    if enabled.is_empty() {
        // No registry users: back to plain password auth for the
        // main credential (an empty userpass locked everyone out).
        if main_password.is_empty() || !inject_main {
            block.push_str("auth:\n  type: userpass\n  userpass: {}\n");
        } else {
            check_yaml_secret("main password", main_password)?;
            block.push_str(&format!(
                "auth:\n  type: password\n  password: {}\n",
                crate::ops::yaml_quote(main_password)
            ));
        }
        block.push_str(HY2_USERS_END);
        if !base.ends_with('\n') && !base.is_empty() {
            base.push('\n');
        }
        base.push_str(&block);
        return Ok(base);
    }
    block.push_str("auth:\n  type: userpass\n  userpass:\n");
    // The main credential rides along as login `main` so the main
    // link (main:<password>) keeps working in userpass mode.
    let has_main = enabled.iter().any(|u| {
        u.get("name").and_then(|v| v.as_str()) == Some("main")
            || u.get("login").and_then(|v| v.as_str()) == Some("main")
    });
    if inject_main && !has_main && !main_password.is_empty() {
        check_yaml_secret("main password", main_password)?;
        block.push_str(&format!(
            "    main: {}\n",
            crate::ops::yaml_quote(main_password)
        ));
    }
    for u in enabled {
        let name = u
            .get("login")
            .and_then(|v| v.as_str())
            .or_else(|| u.get("name").and_then(|v| v.as_str()))
            .unwrap_or("");
        if !crate::toolbox::valid_yaml_plain_key(name) {
            return Err(invalid(format!(
                "hy2 userpass username {name:?} is not a safe YAML plain key; refusing sync"
            )));
        }
        let secret = u.get("secret").and_then(|v| v.as_str()).unwrap_or("");
        check_yaml_secret("user secret", secret)?;
        // S4-1: a scalar-like login (`true`, `123`, `on`)
        // emitted plain re-parses as bool/int/null in YAML
        // 1.1, not as the username string. yaml_plain_or_quote
        // keeps ordinary names byte-identical and quotes the
        // scalar-like ones (same rule as proxy-group names).
        block.push_str(&format!(
            "    {}: {}\n",
            crate::ops::yaml_plain_or_quote(name),
            crate::ops::yaml_quote(secret)
        ));
    }
    block.push_str(HY2_USERS_END);
    if !base.ends_with('\n') && !base.is_empty() {
        base.push('\n');
    }
    base.push_str(&block);
    Ok(base)
}

/// Live inbound (by tag) from a core config, for port/SNI/method
/// truth at link-build time (Bash users_link_combo reads live).
fn live_inbound(root: &Path, core_name: &str, tag: &str) -> Option<Value> {
    let rel = match core_name {
        "xray" => "usr/local/etc/xray/config.json",
        "sing-box" => "etc/sing-box/config.json",
        _ => return None,
    };
    let cfg = crate::jsonc::parse_jsonc(
        &crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .ok()?,
    )
    .ok()?;
    cfg.get("inbounds")?
        .as_array()?
        .iter()
        .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
        .cloned()
}

fn inbound_port(ib: &Value) -> Option<u16> {
    ib.get("port")
        .or_else(|| ib.get("listen_port"))
        .and_then(|v| v.as_u64())
        .filter(|n| (1..=65535).contains(n))
        .map(|n| n as u16)
}

fn inbound_sni(ib: &Value) -> Option<String> {
    ib.pointer("/streamSettings/realitySettings/serverNames/0")
        .or_else(|| ib.pointer("/tls/server_name"))
        .or_else(|| ib.pointer("/tls/reality/handshake/server"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Protocol of the live inbound a registry would sync into, for
/// `users add` without --protocol (N-19: the old default guessed
/// vless for every core/tag). None when it cannot be read.
pub fn live_inbound_protocol(root: &Path, core_name: &str, tag: &str) -> Option<String> {
    match core_name {
        "hy2" => Some("hysteria2".into()),
        "shadowsocks" => Some("shadowsocks".into()),
        "xray" => live_inbound(root, core_name, tag)?
            .get("protocol")
            .and_then(|v| v.as_str())
            .filter(|p| !p.is_empty())
            .map(|p| p.to_ascii_lowercase()),
        "sing-box" => live_inbound(root, core_name, tag)?
            .get("type")
            .and_then(|v| v.as_str())
            .filter(|p| !p.is_empty())
            .map(|p| p.to_ascii_lowercase()),
        _ => None,
    }
}

/// H-09: client encryption descriptor for an enc inbound, from
/// the saved pair file etc/ddr/.vless-enc-pair. Fail-closed:
/// no pair file / malformed descriptor / pair decryption not
/// matching the live inbound means no link is minted (an
/// encryption=none link against ML-KEM decryption never works).
fn enc_encryption_descriptor(root: &Path, live_decryption: &str) -> io::Result<String> {
    let text = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.vless-enc-pair"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map_err(|e| {
        invalid(format!(
            "vless-enc link refused: pair file etc/ddr/.vless-enc-pair unreadable ({e}) (H-09)"
        ))
    })?;
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let (decryption, encryption) = (get("decryption="), get("encryption="));
    let desc_ok = |v: &str, kind: &str| {
        v.strip_prefix(&format!("mlkem768x25519plus.native.{kind}."))
            .is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    };
    if !desc_ok(&decryption, "600s") || !desc_ok(&encryption, "0rtt") {
        return Err(invalid(
            "vless-enc link refused: pair file descriptors malformed (H-09)",
        ));
    }
    if decryption != live_decryption {
        return Err(invalid(
            "vless-enc link refused: pair file decryption does not match the live inbound (H-09)",
        ));
    }
    Ok(encryption)
}

/// H-09: xhttp-cdn link parts from the saved state (clients dial
/// the Cloudflare domain on 443, TLS, packet-up -- never the
/// origin Reality shape). Fail-closed on missing/corrupt/
/// disabled state.
fn xhttp_cdn_link_parts(root: &Path) -> io::Result<(String, String, String)> {
    let text = crate::safe_open::read_capped_string(
        root.join("etc/ddr/xhttp-cdn/state.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map_err(|e| {
        invalid(format!(
            "xhttp-cdn link refused: state etc/ddr/xhttp-cdn/state.env unreadable ({e}) (H-09)"
        ))
    })?;
    let cfg = crate::argo_cdn::XhttpCdnConfig::parse_state(&text).map_err(|e| {
        invalid(format!(
            "xhttp-cdn link refused: state corrupt ({e}) (H-09)"
        ))
    })?;
    if !cfg.enabled {
        return Err(invalid(
            "xhttp-cdn link refused: xhttp-cdn is disabled in state (H-09)",
        ));
    }
    Ok((cfg.domain, cfg.alpn, cfg.path))
}

/// v232 Argo multi-user link: the WS inbounds sit behind
/// cloudflared, so the client dials the .argo-state domain on
/// 443 with the MAIN uuid in the ws path; the per-user uuid is
/// only the credential. Missing/corrupt .argo-state is an
/// explicit error -- never a fabricated direct link. The live
/// sing-box transport path wins when present.
fn argo_user_link(
    root: &Path,
    tag: &str,
    ib: Option<&Value>,
    user_uuid: &str,
    name: &str,
) -> io::Result<String> {
    let text = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.argo-state"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map_err(|e| {
        invalid(format!(
            "argo user link refused: etc/ddr/.argo-state unreadable ({e}); refusing to mint a direct link"
        ))
    })?;
    let cfg = crate::argo_cdn::ArgoConfig::parse_state(&text, crate::argo_cdn::CfProtocol::Http2)
        .map_err(|e| invalid(format!("argo user link refused: .argo-state invalid ({e})")))?;
    let is_vmess = tag == "vmess-ws-in";
    let domain = match cfg.mode {
        crate::argo_cdn::ArgoMode::Temp => {
            if is_vmess {
                cfg.vmess_domain.clone()
            } else {
                cfg.vless_domain.clone()
            }
        }
        crate::argo_cdn::ArgoMode::Fixed => cfg.fixed_domain.clone(),
    }
    .ok_or_else(|| invalid("argo user link refused: no domain in .argo-state"))?;
    let live_path = ib
        .and_then(|i| i.pointer("/transport/path"))
        .and_then(|v| v.as_str())
        .filter(|p| p.starts_with('/'))
        .map(String::from);
    let path = live_path
        .unwrap_or_else(|| format!("/{}-{}", cfg.uuid, if is_vmess { "vmess" } else { "vless" }));
    let frag = core::pct_encode(name);
    if is_vmess {
        let vm = json!({
            "v": "2", "ps": format!("A-Box-{name}"), "add": domain,
            "port": "443", "id": user_uuid, "aid": "0", "scy": "auto",
            "net": "ws", "type": "none", "host": domain, "path": path,
            "tls": "tls", "sni": domain, "fp": "chrome"
        });
        Ok(format!(
            "vmess://{}",
            core::base64_encode(vm.to_string().as_bytes())
        ))
    } else {
        Ok(format!(
            "vless://{}@{domain}:443?encryption=none&security=tls&sni={}&fp=chrome&type=ws&host={}&path={}#A-Box-{frag}",
            core::pct_encode(user_uuid),
            core::pct_encode(&domain),
            core::pct_encode(&domain),
            core::pct_encode(&format!("{path}?ed=2560"))
        ))
    }
}

/// Subscription links for enabled users of a registry, for every
/// protocol a registry can carry. Caller supplies server host +
/// reality public key/short id/sni fallbacks; port, SNI and SS
/// method come from the live inbound when readable. An unknown
/// protocol is an error, never a silently empty link set.
#[allow(clippy::too_many_arguments)]
pub fn user_links(
    root: &Path,
    core_name: &str,
    tag: &str,
    server: &str,
    port: u16,
    sni: &str,
    pbk: &str,
    sid: &str,
) -> io::Result<Vec<String>> {
    user_links_filtered(root, core_name, tag, server, port, sni, pbk, sid, "")
}

#[allow(clippy::too_many_arguments)]
pub fn user_links_filtered(
    root: &Path,
    core_name: &str,
    tag: &str,
    server: &str,
    port: u16,
    sni: &str,
    pbk: &str,
    sid: &str,
    name_filter: &str,
) -> io::Result<Vec<String>> {
    let reg = load_registry(root, core_name, tag)?
        .ok_or_else(|| invalid(format!("no registry {core_name}/{tag}")))?;
    let protocol = reg
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if server.is_empty()
        || !server
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'))
    {
        return Err(invalid(
            "server host required for user links (host/IP literal only)",
        ));
    }
    let host = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    };
    let ib = live_inbound(root, core_name, tag);
    let port = ib.as_ref().and_then(inbound_port).unwrap_or(port);
    let live_sni = ib.as_ref().and_then(inbound_sni);
    let sni = live_sni.as_deref().unwrap_or(sni);
    let env = crate::envfile::parse_env(
        &crate::safe_open::read_capped_string(
            root.join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap_or_default(),
    );
    // N-19: every interpolated link component is percent-encoded;
    // a crafted pbk/sid/uuid/cc containing & or # must not splice
    // extra query parameters into subscription links.
    let pbk = &core::pct_encode(pbk);
    let sid = &core::pct_encode(sid);
    // Validate the protocol before filtering users: an unknown
    // protocol is an error even when no enabled/filtered user
    // would reach the dispatch below (shard-115).
    // H-09: enc registries are supported via the live inbound's
    // decryption descriptor (fail-closed in the branch below).
    let supported = protocol.contains("vless")
        || protocol.contains("vmess")
        || protocol.contains("hysteria")
        || protocol.contains("hy2")
        || protocol.contains("shadowsocks")
        || protocol == "ss"
        || protocol.contains("trojan")
        || protocol.contains("anytls")
        || protocol.contains("tuic")
        || protocol.contains("socks")
        || protocol.contains("mixed")
        || protocol.contains("snell")
        || protocol.contains("shadowtls");
    if !supported {
        return Err(invalid(format!(
            "no subscription link builder for protocol {protocol:?} ({core_name}/{tag})"
        )));
    }
    let mut links = Vec::new();
    for u in reg["users"].as_array().cloned().unwrap_or_default() {
        if !user_enabled(&u) {
            continue;
        }
        let name = u.get("name").and_then(|v| v.as_str()).unwrap_or("");
        // N-28: --name filter (empty = all).
        if !name_filter.is_empty() && name != name_filter {
            continue;
        }
        let secret = u.get("secret").and_then(|v| v.as_str()).unwrap_or("");
        let uuid = u.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
        // R2-4: never mint an empty-credential link. Snell
        // non-main rows are skipped by design, not gated.
        if !(protocol.contains("snell") && name != "main") {
            let (need_uuid, need_secret) = credential_needs(&protocol);
            if (need_uuid && uuid.is_empty()) || (need_secret && secret.is_empty()) {
                return Err(invalid(format!(
                    "enabled user {name} missing credential; refusing to mint link"
                )));
            }
        }
        let frag = core::pct_encode(name);
        let uuid = &core::pct_encode(uuid);
        let link = if matches!(tag, "vless-ws-in" | "vmess-ws-in") {
            argo_user_link(
                root,
                tag,
                ib.as_ref(),
                u.get("uuid").and_then(|v| v.as_str()).unwrap_or(""),
                name,
            )?
        } else if protocol.contains("vless") {
            // H-09: dispatch on the LIVE inbound (network /
            // security / decryption), never tag/protocol
            // substrings: xhttp-cdn is TLS+packet-up via the CF
            // domain, enc legs need the ML-KEM encryption
            // descriptor, flow only rides TCP.
            let network = ib
                .as_ref()
                .and_then(|i| {
                    i.pointer("/streamSettings/network")
                        .and_then(|v| v.as_str())
                        .or_else(|| i.pointer("/transport/type").and_then(|v| v.as_str()))
                })
                .unwrap_or(if protocol.contains("xhttp") {
                    "xhttp"
                } else {
                    "tcp"
                })
                .to_string();
            let security = ib
                .as_ref()
                .and_then(|i| {
                    i.pointer("/streamSettings/security")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .or_else(|| {
                            if i.pointer("/tls/reality/enabled").and_then(|v| v.as_bool())
                                == Some(true)
                            {
                                Some("reality".into())
                            } else if i.pointer("/tls/enabled").and_then(|v| v.as_bool())
                                == Some(true)
                            {
                                Some("tls".into())
                            } else {
                                None
                            }
                        })
                })
                .unwrap_or_else(|| "reality".into());
            let decryption = ib
                .as_ref()
                .and_then(|i| i.pointer("/settings/decryption").and_then(|v| v.as_str()))
                .unwrap_or("none")
                .to_string();
            let flow_q = if network != "tcp" {
                String::new()
            } else {
                match u.get("flow") {
                    None => "&flow=xtls-rprx-vision".to_string(),
                    Some(v) => {
                        let f = v.as_str().unwrap_or("");
                        if f.is_empty() {
                            String::new()
                        } else {
                            format!("&flow={}", core::pct_encode(f))
                        }
                    }
                }
            };
            if decryption != "none" {
                // Enc leg (vision-enc / xhttp-enc).
                let encryption = enc_encryption_descriptor(root, &decryption)?;
                if network == "xhttp" {
                    let path = ib
                        .as_ref()
                        .and_then(|i| {
                            i.pointer("/streamSettings/xhttpSettings/path")
                                .and_then(|v| v.as_str())
                        })
                        .unwrap_or("/xhttp");
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption={}&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=xhttp&host={}&path={}&mode=stream-one#A-Box-{frag}",
                        core::pct_encode(&encryption),
                        core::pct_encode(sni),
                        core::pct_encode(sni),
                        core::pct_encode(path)
                    )
                } else {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption={}{flow_q}&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp&headerType=none#A-Box-{frag}",
                        core::pct_encode(&encryption),
                        core::pct_encode(sni)
                    )
                }
            } else if tag == "xhttp-cdn" {
                let (domain, alpn, path) = xhttp_cdn_link_parts(root)?;
                format!(
                    "vless://{uuid}@{domain}:443?encryption=none&security=tls&sni={}&fp=chrome&alpn={}&type=xhttp&host={}&path={}&mode=packet-up#A-Box-{frag}",
                    core::pct_encode(&domain),
                    core::pct_encode(&alpn),
                    core::pct_encode(&domain),
                    core::pct_encode(&path)
                )
            } else if network == "xhttp" {
                let path = ib
                    .as_ref()
                    .and_then(|i| {
                        i.pointer("/streamSettings/xhttpSettings/path")
                            .and_then(|v| v.as_str())
                    })
                    .unwrap_or("/xhttp");
                let mode = ib
                    .as_ref()
                    .and_then(|i| {
                        i.pointer("/streamSettings/xhttpSettings/mode")
                            .and_then(|v| v.as_str())
                    })
                    .filter(|m| matches!(*m, "auto" | "packet-up" | "stream-up" | "stream-one"))
                    .unwrap_or("stream-one");
                let xhost = ib
                    .as_ref()
                    .and_then(|i| {
                        i.pointer("/streamSettings/xhttpSettings/host")
                            .and_then(|v| v.as_str())
                    })
                    .filter(|h| !h.is_empty())
                    .unwrap_or(sni);
                if security == "tls" {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption=none&security=tls&sni={}&fp=chrome&type=xhttp&host={}&path={}&mode={mode}#A-Box-{frag}",
                        core::pct_encode(sni),
                        core::pct_encode(xhost),
                        core::pct_encode(path)
                    )
                } else {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption=none&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=xhttp&host={}&path={}&mode={mode}#A-Box-{frag}",
                        core::pct_encode(sni),
                        core::pct_encode(xhost),
                        core::pct_encode(path)
                    )
                }
            } else if network == "tcp" {
                if security == "tls" {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption=none{flow_q}&security=tls&sni={}&fp=chrome&type=tcp&headerType=none#A-Box-{frag}",
                        core::pct_encode(sni)
                    )
                } else if security == "none" {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption=none{flow_q}&security=none&type=tcp&headerType=none#A-Box-{frag}"
                    )
                } else {
                    format!(
                        "vless://{uuid}@{host}:{port}?encryption=none{flow_q}&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp&headerType=none#A-Box-{frag}",
                        core::pct_encode(sni)
                    )
                }
            } else {
                // ws/grpc/httpupgrade/...: type from live inbound,
                // no flow, security as configured.
                let sec_q = if security == "reality" {
                    format!(
                        "security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}",
                        core::pct_encode(sni)
                    )
                } else if security == "tls" {
                    format!("security=tls&sni={}&fp=chrome", core::pct_encode(sni))
                } else {
                    "security=none".to_string()
                };
                let extra = match network.as_str() {
                    "ws" => {
                        let path = ib
                            .as_ref()
                            .and_then(|i| {
                                i.pointer("/streamSettings/wsSettings/path")
                                    .and_then(|v| v.as_str())
                            })
                            .unwrap_or("/");
                        format!(
                            "&host={}&path={}",
                            core::pct_encode(sni),
                            core::pct_encode(path)
                        )
                    }
                    "grpc" => {
                        let svc = ib
                            .as_ref()
                            .and_then(|i| {
                                i.pointer("/streamSettings/grpcSettings/serviceName")
                                    .and_then(|v| v.as_str())
                            })
                            .unwrap_or("");
                        format!("&serviceName={}", core::pct_encode(svc))
                    }
                    _ => String::new(),
                };
                format!(
                    "vless://{uuid}@{host}:{port}?encryption=none&{sec_q}&type={}{extra}#A-Box-{frag}",
                    core::pct_encode(&network)
                )
            }
        } else if protocol.contains("hysteria") || protocol.contains("hy2") {
            let login = u.get("login").and_then(|v| v.as_str()).unwrap_or(name);
            // ACME domain: trusted link to the domain. Self-signed:
            // insecure=1 + pinSHA256 of the live pair (a pin-less
            // link is rejected by clients / MITM-able).
            let domain_raw = env.get("HY2_DOMAIN").to_string();
            // A crafted HY2_DOMAIN (@, /, ?, #) must not splice
            // authority/query parts into the link.
            let domain = if !domain_raw.is_empty()
                && domain_raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
            {
                domain_raw
            } else {
                String::new()
            };
            let mport_q = {
                let yaml = crate::safe_open::read_capped_string(
                    root.join("etc/hysteria/config.yaml"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
                .unwrap_or_default();
                match crate::ops::hy2_hop_ports(env.get("HY2_CLASH_PORTS"), &yaml) {
                    Some(r) => format!("&mport={r}"),
                    None => String::new(),
                }
            };
            let obfs_q = if env.get("HY2_OBFS").is_empty() {
                String::new()
            } else {
                format!(
                    "&obfs=salamander&obfs-password={}",
                    core::pct_encode(env.get("HY2_OBFS"))
                )
            };
            let acme = !domain.is_empty()
                && (core_name != "sing-box" || !env.get("HY2_ACME_TYPE").is_empty());
            if acme {
                format!(
                    "hysteria2://{}:{}@{}:{port}?sni={}&insecure=0{obfs_q}{mport_q}#A-Box-{frag}",
                    core::pct_encode(login),
                    core::pct_encode(secret),
                    domain,
                    core::pct_encode(&domain)
                )
            } else {
                let pin = core::cert::hy2_cert_pin_colon(&root.join("etc/hysteria/server.crt"));
                let link_sni = if domain.is_empty() {
                    "localhost".to_string()
                } else {
                    domain.clone()
                };
                match pin {
                    Some(pin) => format!(
                        "hysteria2://{}:{}@{host}:{port}?sni={}&insecure=1&pinSHA256={}{obfs_q}{mport_q}#A-Box-{frag}",
                        core::pct_encode(login),
                        core::pct_encode(secret),
                        core::pct_encode(&link_sni),
                        core::pct_encode(&pin)
                    ),
                    // Fail closed: insecure=1 without pinSHA256
                    // is MITM-able and rejected by clients; a
                    // cert we cannot fingerprint must not mint
                    // an unverifiable link (shard-115).
                    None => {
                        return Err(invalid(
                            "hy2 certificate pin unavailable (etc/hysteria/server.crt);                              refusing to issue a pin-less insecure link",
                        ));
                    }
                }
            }
        } else if protocol.contains("shadowsocks") || protocol == "ss" {
            // H-10: method/iPSK from live inbound (registry
            // capture fallback); SS2022 links carry iPSK:uPSK
            // with both lengths validated, fail-closed.
            let (method, server_secret) = resolve_ss_server(root, core_name, tag, &reg)?
                .ok_or_else(|| {
                    invalid(format!(
                        "shadowsocks {core_name}/{tag}: no live inbound/registry capture \
                         for method/server_secret; refusing link (H-10)"
                    ))
                })?;
            check_ss_user_secret(&method, secret, name)?;
            let pass = if ss2022_key_len(&method).is_some() {
                format!("{server_secret}:{secret}")
            } else {
                secret.to_string()
            };
            // v232 SIP002: SS2022 plain method:pct(iPSK):pct(uPSK).
            let userinfo = core::ss_link_userinfo(&method, &pass);
            format!("ss://{userinfo}@{host}:{port}#A-Box-{frag}")
        } else if protocol.contains("trojan") {
            format!(
                "trojan://{}@{host}:{port}?security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp#A-Box-{frag}",
                core::pct_encode(secret),
                core::pct_encode(sni)
            )
        } else if protocol.contains("anytls") {
            format!(
                "anytls://{}@{host}:{port}?security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}#A-Box-{frag}",
                core::pct_encode(secret),
                core::pct_encode(sni)
            )
        } else if protocol.contains("tuic") {
            let cc = core::pct_encode(
                ib.as_ref()
                    .and_then(|i| i.get("congestion_control").and_then(|v| v.as_str()))
                    .unwrap_or("bbr"),
            );
            // v206: pin the self-signed cert fingerprint as
            // pcs= when the live inbound's cert is readable
            // (Hy2 pinSHA256 parity); absent pin keeps the
            // allow_insecure-only link, never a fabricated pin.
            // v207: fail closed like Hy2 -- allow_insecure=1
            // without pcs is MITM-able; a cert path with `..`
            // must not escape root (fingerprint oracle).
            let pcs = ib
                .as_ref()
                .and_then(|i| i.pointer("/tls/certificate_path"))
                .and_then(|v| v.as_str())
                .map(|p| p.trim_start_matches('/').to_string())
                .filter(|p| {
                    !p.is_empty() && !p.split('/').any(|c| c.is_empty() || c == "." || c == "..")
                })
                .and_then(|rel| crate::cert::hy2_cert_pin_colon(&root.join(rel)))
                .map(|pin| format!("&pcs={}", core::pct_encode(&pin)));
            let Some(pcs) = pcs else {
                return Err(invalid(
                    "tuic certificate pin unavailable; refusing to issue a pin-less allow_insecure link",
                ));
            };
            format!(
                "tuic://{uuid}:{}@{host}:{port}?congestion_control={cc}&alpn=h3&sni={}&allow_insecure=1{pcs}#A-Box-{frag}",
                core::pct_encode(secret),
                core::pct_encode(sni)
            )
        } else if protocol.contains("socks") || protocol.contains("mixed") {
            let login = u.get("login").and_then(|v| v.as_str()).unwrap_or(name);
            format!(
                "socks5://{}:{}@{host}:{port}#A-Box-{frag}",
                core::pct_encode(login),
                core::pct_encode(secret)
            )
        } else if protocol.contains("snell") {
            // Snell is single-psk: only main is exportable (Bash D3).
            if name != "main" {
                continue;
            }
            format!(
                "snell://{}@{host}:{port}?version=6&reuse=true&mode=default#A-Box-{frag}",
                core::pct_encode(secret)
            )
        } else if protocol.contains("shadowtls") {
            // Outer password/SNI/port from the live shadowtls-in.
            let outer_tag = tag.strip_suffix("-ss").unwrap_or("shadowtls-in");
            let outer = live_inbound(root, core_name, outer_tag)
                .ok_or_else(|| invalid(format!("shadowtls outer inbound {outer_tag} not found")))?;
            let oport = inbound_port(&outer).unwrap_or(port);
            let opass = outer
                .pointer("/users/0/password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let osni = outer
                .pointer("/handshake/server")
                .and_then(|v| v.as_str())
                .unwrap_or(sni);
            // H-10: inner SS2022 iPSK from registry capture or
            // the live inner inbound password; link carries
            // iPSK:uPSK, lengths validated fail-closed.
            let method = ib
                .as_ref()
                .and_then(|i| i.get("method").and_then(|v| v.as_str()))
                .unwrap_or("2022-blake3-aes-128-gcm")
                .to_string();
            let mut server_secret = reg
                .get("server_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if server_secret.is_empty() {
                if let Some(i) = &ib {
                    server_secret = ss_inbound_method_password(i).1;
                }
            }
            let eff = if let Some(key_len) = ss2022_key_len(&method) {
                match core::base64_decode(&server_secret).map(|b| b.len()) {
                    Some(n) if n == key_len => {}
                    _ => {
                        return Err(invalid(format!(
                            "shadowtls {core_name}/{tag}: inner SS2022 iPSK missing or \
                             not base64({key_len} bytes); refusing link (H-10)"
                        )));
                    }
                }
                check_ss_user_secret(&method, secret, name)?;
                format!("{server_secret}:{secret}")
            } else {
                secret.to_string()
            };
            // v232: plain SS2022 userinfo (Shadowrocket
            // shadow-tls dialect; see proto2::ShadowTlsSpec::link).
            let ub = format!("{}@{host}:{oport}", core::ss_link_userinfo(&method, &eff));
            let plugin = core::pct_encode(&core::base64_encode(
                json!({"version": "3", "host": osni, "password": opass})
                    .to_string()
                    .as_bytes(),
            ));
            format!("ss://{ub}?shadow-tls={plugin}#A-Box-{frag}")
        } else {
            return Err(invalid(format!(
                "no subscription link builder for protocol {protocol:?} ({core_name}/{tag})"
            )));
        };
        links.push(link);
    }
    Ok(links)
}

#[cfg(test)]
mod hy2_yaml_gate_tests {
    use super::*;

    #[test]
    fn sync_hy2_yaml_refuses_injectable_username() {
        let ok = vec![json!({"name":"alice","login":"alice","secret":"s3cret"})];
        let out = sync_hy2_yaml("listen: :443\n", &ok, "mainpw", true).unwrap();
        assert!(out.contains("    alice: \"s3cret\"\n"), "{out}"); // audit19 D2: yaml_quote
        for bad in ["a: b", "x\ninjected: y", "- item", "a #comment", ""] {
            let users = vec![json!({"name":"x","login":bad,"secret":"s"})];
            assert!(
                sync_hy2_yaml("listen: :443\n", &users, "mainpw", true).is_err(),
                "login {bad:?} must be refused"
            );
        }
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_users {
    use super::*;
    #[test]
    fn audit19_hy2_secret_newline_no_yaml_injection() {
        let users = vec![json!({"name":"alice","login":"alice","secret":"x'\ninjected: 'y"})];
        match sync_hy2_yaml("listen: :443\n", &users, "mainpw", true) {
            Err(_) => {}
            Ok(out) => assert!(!out.contains("\ninjected:"), "YAML injection:\n{out}"),
        }
    }
}

// DeepSeek shard-115 regression fixtures (RED before fix).
#[cfg(test)]
mod ds115_users {
    use super::*;

    fn tmp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("abox-ds115-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn hy2_root(name: &str) -> PathBuf {
        let root = tmp_root(name);
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/hysteria/config.yaml"), "listen: :443\n").unwrap();
        fs::write(root.join("etc/ddr/.env"), "HY2_PASS=mainpw\n").unwrap();
        root
    }

    fn row(name: &str, secret: &str) -> Value {
        json!({"name": name, "login": name, "secret": secret,
               "uuid": format!("11111111-1111-4111-8111-{:012x}", name.bytes().fold(0u64, |a, b| a * 31 + b as u64)),
               "flow": "", "email": format!("t/{name}"),
               "disabled": false, "blocked": ""})
    }

    #[test]
    fn ds115_removed_main_not_reinjected() {
        let root = hy2_root("main");
        let reg = json!({"core":"hy2","tag":"tag1","protocol":"hysteria2",
            "users":[row("main","mainpw"), row("alice","alicepw")]});
        write_registry(&root, &reg).unwrap();
        sync_users(&root, "hy2", "tag1").unwrap();
        assert!(remove_user(&root, "hy2", "tag1", "main").unwrap());
        let yaml = fs::read_to_string(root.join("etc/hysteria/config.yaml")).unwrap();
        assert!(
            !yaml.contains("mainpw"),
            "removed main re-injected:\n{yaml}"
        );
        assert!(yaml.contains("alice"), "{yaml}");
        // Tombstone must survive clearing: a later sync still
        // must not resurrect the main credential.
        sync_users(&root, "hy2", "tag1").unwrap();
        let yaml = fs::read_to_string(root.join("etc/hysteria/config.yaml")).unwrap();
        assert!(
            !yaml.contains("mainpw"),
            "main resurrected on 2nd sync:\n{yaml}"
        );
    }

    #[test]
    fn ds115_hy2_sync_unions_all_tags() {
        let root = hy2_root("union");
        write_registry(
            &root,
            &json!({"core":"hy2","tag":"tagA","protocol":"hysteria2",
            "users":[row("alice","alicepw")]}),
        )
        .unwrap();
        write_registry(
            &root,
            &json!({"core":"hy2","tag":"tagB","protocol":"hysteria2",
            "users":[row("bob","bobpw")]}),
        )
        .unwrap();
        sync_users(&root, "hy2", "tagB").unwrap();
        let yaml = fs::read_to_string(root.join("etc/hysteria/config.yaml")).unwrap();
        assert!(yaml.contains("alice"), "other tag user wiped:\n{yaml}");
        assert!(yaml.contains("bob"), "{yaml}");
        assert!(yaml.contains("mainpw"), "main ride-along lost:\n{yaml}");
    }

    #[test]
    fn ds115_hy2_link_without_pin_refused() {
        let root = tmp_root("pin");
        write_registry(
            &root,
            &json!({"core":"hy2","tag":"tag1","protocol":"hysteria2",
            "users":[row("alice","alicepw")]}),
        )
        .unwrap();
        let r = user_links(&root, "hy2", "tag1", "203.0.113.7", 443, "", "", "");
        assert!(r.is_err(), "pin-less insecure link issued: {r:?}");
    }

    #[test]
    fn ds115_list_registries_rejects_bad_shapes() {
        for (name, body) in [
            ("arr", "[]"),
            ("null", "null"),
            ("empty", "{}"),
            ("badusers", r#"{"core":"hy2","tag":"t","users":{}}"#),
            ("badcore", r#"{"core":"nope","tag":"t","users":[]}"#),
            ("nousers", r#"{"core":"hy2","tag":"t"}"#),
        ] {
            let root = tmp_root(name);
            let dir = root.join("etc/ddr/users.d");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("hy2__t.json"), body).unwrap();
            assert!(list_registries(&root).is_err(), "shape {body} accepted");
        }
        let root = tmp_root("goodshape");
        write_registry(
            &root,
            &json!({"core":"hy2","tag":"t","protocol":"hysteria2","users":[]}),
        )
        .unwrap();
        assert_eq!(list_registries(&root).unwrap().len(), 1);
    }

    #[test]
    fn hy2_legacy_empty_secret_loads_but_other_cores_refused() {
        // Field shape (P1 real-device): hy2 row secret="" with
        // uuid. Loads for status/users; sync still refuses an
        // empty hy2 secret (separate check), and xray keeps
        // the strict rule.
        let root = tmp_root("hy2legacy");
        let dir = root.join("etc/ddr/users.d");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("hy2__hy2-official.json"),
            r#"{"core":"hy2","tag":"hy2-official","protocol":"hysteria2","users":[{"name":"main","secret":"","uuid":"11111111-1111-4111-8111-111111111111","login":"main","disabled":false,"blocked":""}]}"#,
        )
        .unwrap();
        let regs = list_registries(&root).unwrap();
        assert_eq!(regs.len(), 1);
        // Real field shape: secret set, uuid="" placeholder,
        // on hy2 and xray alike.
        fs::write(
            dir.join("hy2__hy2-official.json"),
            r#"{"core":"hy2","tag":"hy2-official","protocol":"hysteria2","users":[{"name":"main","secret":"hy2pw","uuid":"","login":"main","password_only":true,"disabled":false,"blocked":""}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("xray__vless-in.json"),
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"main","secret":"11111111-1111-4111-8111-111111111111","uuid":"","disabled":false,"blocked":""}]}"#,
        )
        .unwrap();
        assert_eq!(list_registries(&root).unwrap().len(), 2);
        // Both credentials empty stays corrupt.
        fs::write(
            dir.join("xray__vless-in.json"),
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"main","secret":"","uuid":"","disabled":false,"blocked":""}]}"#,
        )
        .unwrap();
        assert!(list_registries(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds115_xray_unknown_live_protocol_refused() {
        let root = tmp_root("socks");
        let cfg_rel = "usr/local/etc/xray/config.json";
        fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        let cfg = r#"{"inbounds":[{"tag":"t","protocol":"socks","settings":{"clients":[]}}]}"#;
        fs::write(root.join(cfg_rel), cfg).unwrap();
        write_registry(
            &root,
            &json!({"core":"xray","tag":"t","protocol":"socks",
            "users":[row("alice","alicepw")]}),
        )
        .unwrap();
        assert!(sync_users(&root, "xray", "t").is_err());
        assert_eq!(fs::read_to_string(root.join(cfg_rel)).unwrap(), cfg);
    }

    #[test]
    fn ds115_vless_link_uses_row_flow() {
        let root = tmp_root("flow");
        let mut a = row("alice", "s");
        a["flow"] = json!("");
        let mut b = row("bob", "s");
        b["flow"] = json!("xtls-rprx-vision");
        let mut c = row("carol", "s");
        c.as_object_mut().unwrap().remove("flow");
        write_registry(
            &root,
            &json!({"core":"xray","tag":"vless-in","protocol":"vless",
            "users":[a, b, c]}),
        )
        .unwrap();
        let link = |n: &str| {
            user_links_filtered(
                &root,
                "xray",
                "vless-in",
                "203.0.113.7",
                443,
                "sni.example",
                "pbk",
                "sid",
                n,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        assert!(!link("alice").contains("flow="), "{}", link("alice"));
        assert!(
            link("bob").contains("flow=xtls-rprx-vision"),
            "{}",
            link("bob")
        );
        // Absent flow: sync defaults to vision, link must match.
        assert!(
            link("carol").contains("flow=xtls-rprx-vision"),
            "{}",
            link("carol")
        );
    }

    #[test]
    fn ds115_write_registry_unreadable_existing_refused() {
        let root = tmp_root("unreadable");
        let dir = root.join("etc/ddr/users.d");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hy2__t.json");
        fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        let reg = json!({"core":"hy2","tag":"t","protocol":"hysteria2","users":[]});
        assert!(write_registry(&root, &reg).is_err());
        assert_eq!(fs::read(&path).unwrap(), vec![0xff, 0xfe, 0xfd]);
    }

    #[test]
    fn ds115_unknown_protocol_errors_even_without_users() {
        let root = tmp_root("unkproto");
        write_registry(
            &root,
            &json!({"core":"xray","tag":"t","protocol":"wireguard",
            "users":[]}),
        )
        .unwrap();
        assert!(user_links(&root, "xray", "t", "203.0.113.7", 443, "", "", "").is_err());
        write_registry(
            &root,
            &json!({"core":"xray","tag":"t2","protocol":"wireguard",
            "users":[row("alice","s")]}),
        )
        .unwrap();
        assert!(user_links_filtered(
            &root,
            "xray",
            "t2",
            "203.0.113.7",
            443,
            "",
            "",
            "",
            "nobody"
        )
        .is_err());
    }
}

#[cfg(test)]
mod neon_ch_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("abox-neon-ch-users-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        root
    }
    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    fn row(name: &str, secret: &str) -> Value {
        json!({"name": name, "login": name, "secret": secret,
               "uuid": "11111111-1111-4111-8111-111111111111",
               "flow": "xtls-rprx-vision", "email": format!("t/{name}"),
               "disabled": false, "blocked": ""})
    }
    const B64_32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const B64_32_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const B64_16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    #[test]
    fn h10_ss2022_add_captures_ipsk_and_mints_32b_upsk() {
        let root = tmp("h10add");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            &format!(
                r#"{{"inbounds":[{{"tag":"ss-in","protocol":"shadowsocks","port":8443,"settings":{{"method":"2022-blake3-aes-256-gcm","password":"{B64_32}","clients":[]}}}}]}}"#
            ),
        );
        let added = add_user(&root, "xray", "ss-in", "shadowsocks", "alice", None, None).unwrap();
        let secret = added["secret"].as_str().unwrap();
        assert_eq!(
            core::base64_decode(secret).map(|b| b.len()),
            Some(32),
            "{secret}"
        );
        let reg = load_registry(&root, "xray", "ss-in").unwrap().unwrap();
        assert_eq!(reg["server_secret"], json!(B64_32));
        assert_eq!(reg["method"], json!("2022-blake3-aes-256-gcm"));
        // Operator secret of the wrong length is refused.
        assert!(add_user(
            &root,
            "xray",
            "ss-in",
            "shadowsocks",
            "bob",
            Some(B64_16),
            None
        )
        .is_err());
        // Sync + link carry iPSK:uPSK.
        sync_users(&root, "xray", "ss-in").unwrap();
        let links = user_links(&root, "xray", "ss-in", "203.0.113.7", 8443, "", "", "").unwrap();
        // v232 SIP002 plain form: method:pct(iPSK):pct(uPSK),
        // colon separator kept, +/= percent-encoded.
        let want = format!(
            "ss://2022-blake3-aes-256-gcm:{}:{}@203.0.113.7:8443#",
            core::pct_encode(B64_32),
            core::pct_encode(secret)
        );
        assert!(links[0].starts_with(&want), "{} vs {want}", links[0]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h10_ss_link_without_ipsk_refused() {
        let root = tmp("h10noipsk");
        write_registry(
            &root,
            &json!({"core":"xray","tag":"ss-in","protocol":"shadowsocks",
            "server_secret":"","method":"2022-blake3-aes-256-gcm",
            "users":[row("alice", B64_32_B)]}),
        )
        .unwrap();
        assert!(user_links(&root, "xray", "ss-in", "203.0.113.7", 8443, "", "", "").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h11_singbox_hy2_sync_password_is_login_secret() {
        let root = tmp("h11");
        write(
            &root,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"hysteria2","tag":"hy2-in","listen_port":443,"users":[]}]}"#,
        );
        write_registry(
            &root,
            &json!({"core":"sing-box","tag":"hy2-in","protocol":"hysteria2",
            "users":[row("alice", "alicepw")]}),
        )
        .unwrap();
        sync_users(&root, "sing-box", "hy2-in").unwrap();
        let cfg: Value = serde_json::from_str(
            &fs::read_to_string(root.join("etc/sing-box/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg["inbounds"][0]["users"][0]["password"],
            json!("alice:alicepw")
        );
        assert_eq!(cfg["inbounds"][0]["users"][0]["name"], json!("alice"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h09_xhttp_sync_no_flow_and_cdn_link_from_state() {
        let root = tmp("h09cdn");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"xhttp-cdn","protocol":"vless","port":2083,"settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"mode":"packet-up","path":"/xhttp-cdn"}}}]}"#,
        );
        write(&root, "etc/ddr/xhttp-cdn/state.env",
            "DOMAIN=cdn.example.invalid\nPORT=2083\nPATH=/xhttp-cdn\nUUID=11111111-1111-4111-8111-111111111111\nENABLED=1\nALPN=h2\nLISTEN=0.0.0.0\n");
        write_registry(
            &root,
            &json!({"core":"xray","tag":"xhttp-cdn","protocol":"vless",
            "users":[row("alice", "s")]}),
        )
        .unwrap();
        sync_users(&root, "xray", "xhttp-cdn").unwrap();
        let cfg: Value = serde_json::from_str(
            &fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap(),
        )
        .unwrap();
        let client = &cfg["inbounds"][0]["settings"]["clients"][0];
        assert!(
            client.get("flow").is_none(),
            "xhttp client must have no flow: {client}"
        );
        let links = user_links(
            &root,
            "xray",
            "xhttp-cdn",
            "203.0.113.7",
            2083,
            "sni.example",
            "pbk",
            "sid",
        )
        .unwrap();
        assert!(
            links[0].contains("@cdn.example.invalid:443"),
            "{}",
            links[0]
        );
        assert!(links[0].contains("security=tls"), "{}", links[0]);
        assert!(links[0].contains("mode=packet-up"), "{}", links[0]);
        assert!(!links[0].contains("reality"), "{}", links[0]);
        assert!(!links[0].contains("flow="), "{}", links[0]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h09_enc_link_needs_pair_descriptor() {
        let root = tmp("h09enc");
        let dec = "mlkem768x25519plus.native.600s.SERVERKEY_-1";
        let enc = "mlkem768x25519plus.native.0rtt.CLIENTKEY_-2";
        write(
            &root,
            "usr/local/etc/xray/config.json",
            &format!(
                r#"{{"inbounds":[{{"tag":"xhttp-enc","protocol":"vless","port":2054,"settings":{{"clients":[],"decryption":"{dec}"}},"streamSettings":{{"network":"xhttp","security":"reality","realitySettings":{{"serverNames":["sni.example"]}},"xhttpSettings":{{"mode":"stream-one","path":"/xhttp"}}}}}}]}}"#
            ),
        );
        write_registry(
            &root,
            &json!({"core":"xray","tag":"xhttp-enc","protocol":"vless",
            "users":[row("alice", "s")]}),
        )
        .unwrap();
        // No pair file: fail-closed, never encryption=none.
        assert!(user_links(
            &root,
            "xray",
            "xhttp-enc",
            "203.0.113.7",
            2054,
            "sni.example",
            "pbk",
            "sid"
        )
        .is_err());
        write(
            &root,
            "etc/ddr/.vless-enc-pair",
            &format!("decryption={dec}\nencryption={enc}\n"),
        );
        let links = user_links(
            &root,
            "xray",
            "xhttp-enc",
            "203.0.113.7",
            2054,
            "sni.example",
            "pbk",
            "sid",
        )
        .unwrap();
        assert!(
            links[0].contains(&format!("encryption={enc}")),
            "{}",
            links[0]
        );
        assert!(!links[0].contains("encryption=none"), "{}", links[0]);
        assert!(!links[0].contains("flow="), "{}", links[0]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h09_add_user_xhttp_flow_empty() {
        let root = tmp("h09add");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"xhttp","protocol":"vless","port":2053,"settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"reality"}}]}"#,
        );
        let added = add_user(&root, "xray", "xhttp", "vless", "alice", None, None).unwrap();
        assert_eq!(added["flow"], json!(""));
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sweep_v210_b_users {
    use super::*;
    #[test]
    fn registry_row_shape_fail_closed() {
        for bad in [
            json!({"core":"xray","tag":"t","protocol":"vless","users":[{"name":"alice","secret":"","uuid":"u"}]}),
            json!({"core":"xray","tag":"t","users":[{"name":"alice","secret":"s","uuid":""}]}),
            json!({"core":"xray","tag":"t","users":[{"name":"alice","secret":"s","uuid":"u","quota_gb":-1}]}),
            json!({"core":"xray","tag":"t","users":[{"name":"alice","secret":"s","uuid":"u","disabled":"true"}]}),
            json!({"core":"xray","tag":"t","users":[
                {"name":"alice","secret":"s","uuid":"u1"},
                {"name":"bob","secret":"s","uuid":"u2"}]}),
        ] {
            assert!(validate_registry_shape(&bad, "t").is_err(), "{bad}");
        }
        let ok = json!({"core":"xray","tag":"t","users":[
            {"name":"alice","secret":"s","uuid":"u","quota_gb":1.5}]});
        assert!(validate_registry_shape(&ok, "t").is_ok());
    }
    #[test]
    fn duplicate_tag_and_bad_shape_refused() {
        let mut cfg = json!({"inbounds":[
            {"tag":"vless-in","settings":{"clients":[]}},
            {"tag":"vless-in","settings":{"clients":[]}}]});
        assert!(unique_inbound_mut(&mut cfg, "vless-in", "xray").is_err());
        let mut cfg = json!({"inbounds":[{"tag":"vless-in","settings":"foreign"}]});
        assert!(unique_inbound_mut(&mut cfg, "vless-in", "xray").is_err());
        let mut cfg = json!({"inbounds":[{"tag":"vless-in","settings":{"clients":{}}}]});
        assert!(unique_inbound_mut(&mut cfg, "vless-in", "xray").is_err());
        let mut cfg = json!({"inbounds":[{"tag":"vless-in","users":"foreign"}]});
        assert!(unique_inbound_mut(&mut cfg, "vless-in", "sing-box").is_err());
    }
    #[test]
    fn hy2_auth_odd_shapes() {
        // R6-3: quoted top-level auth is a non-generated
        // spelling: named refusal, never strip-or-append.
        let err = sync_hy2_yaml(
            "listen: :443\n\"auth\":\n  type: password\n  password: old\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("auth"), "{err}");
        // indented auth fails closed
        assert!(sync_hy2_yaml(
            "listen: :443\n  auth:\n    type: password\n",
            &[],
            "mainpw",
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod round2_users {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!("abox-r2-users-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("etc/ddr/users.d")).unwrap();
        r
    }
    #[test]
    fn r2_1_noncanonical_registry_refused() {
        let r = root("copy");
        let reg = json!({"core":"hy2","tag":"hy2-in","protocol":"hysteria2",
            "users":[{"name":"alice","login":"alice","secret":"alicepw"}]});
        write_registry(&r, &reg).unwrap();
        assert_eq!(list_registries(&r).unwrap().len(), 1);
        let twin = json!({"core":"hy2","tag":"hy2-in","protocol":"hysteria2",
            "users":[{"name":"bob","login":"bob","secret":"bobpw"}]});
        fs::write(
            r.join("etc/ddr/users.d/copy.json"),
            serde_json::to_string(&twin).unwrap(),
        )
        .unwrap();
        assert!(list_registries(&r).is_err(), "phantom twin accepted");
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r2_4_empty_protocol_vless_missing_uuid_refused_and_links_gated() {
        let r = root("cred");
        fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        fs::write(
            r.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[]}}]}"#,
        )
        .unwrap();
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"",
            "users":[{"name":"alice","secret":"alicepw","email":"vless-in/alice"}]});
        write_registry(&r, &reg).unwrap();
        assert!(sync_users(&r, "xray", "vless-in").is_err());
        let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(!cfg.contains("\"id\": \"\""), "{cfg}");
        // Links: vless registry, no uuid field.
        let reg2 = json!({"core":"xray","tag":"vless-in","protocol":"vless",
            "users":[{"name":"alice","secret":"alicepw","email":"vless-in/alice"}]});
        write_registry(&r, &reg2).unwrap();
        assert!(user_links(
            &r,
            "xray",
            "vless-in",
            "example.com",
            443,
            "sni.example.com",
            "pbk",
            "sid"
        )
        .is_err());
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod round4_users {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-r4-users-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(r.join("etc/ddr/users.d")).unwrap();
        fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
        r
    }
    #[test]
    fn r4_2_xray_inbound_missing_settings_syncs_not_panics() {
        // Round4 claimed serde_json index-assign through a
        // missing settings key panics; measured: it materialises
        // the object. All client-shape protocols sync cleanly.
        for proto in ["vless", "trojan", "vmess"] {
            let r = root(&format!("nosettings-{proto}"));
            let reg = json!({"core":"xray","tag":"vless-in","protocol":proto,
                "users":[{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","secret":"alicepw","email":"vless-in/alice"}]});
            write_registry(&r, &reg).unwrap();
            fs::write(
                r.join("usr/local/etc/xray/config.json"),
                format!(r#"{{"inbounds":[{{"tag":"vless-in","protocol":"{proto}","port":443}}]}}"#),
            )
            .unwrap();
            sync_users(&r, "xray", "vless-in").unwrap();
            let _ = fs::remove_dir_all(&r);
        }
        let r = root("nosettings");
        let reg = json!({"core":"xray","tag":"vless-in","protocol":"vless",
            "users":[{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","secret":"alicepw","email":"vless-in/alice"}]});
        write_registry(&r, &reg).unwrap();
        fs::write(
            r.join("usr/local/etc/xray/config.json"),
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443}]}"#,
        )
        .unwrap();
        sync_users(&r, "xray", "vless-in").unwrap();
        let cfg: Value = serde_json::from_str(
            &fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg["inbounds"][0]["settings"]["clients"][0]["email"],
            json!("vless-in/alice")
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r4_3_spaced_quoted_auth_key_refused_not_duplicated() {
        // R6-3 supersedes strip-like-plain: every variant head
        // is a named refusal; only exact `auth:` strips.
        for head in ["auth :", "\"auth\" :", "'auth' :", "\"auth\":"] {
            let text = format!("listen: :443\n{head}\n  type: password\n  password: oldpw\n");
            let err = sync_hy2_yaml(&text, &[], "mainpw", true).unwrap_err();
            assert!(err.to_string().contains("auth"), "{head}: {err}");
        }
        // R8 whitelist supersedes the R4 allowance: an inline
        // flow value under an exact auth key is non-generated
        // and refuses by name like every flow shape.
        let err = sync_hy2_yaml(
            "listen: :443\nauth: {type: password, password: oldpw}\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("flow"), "{err}");
        assert!(!err.to_string().contains("oldpw"), "{err}");
        assert!(sync_hy2_yaml(
            "listen: :443\nauth : {type: password, password: oldpw}\n",
            &[],
            "mainpw",
            true
        )
        .is_err());
        assert!(sync_hy2_yaml(
            "{listen: :443, auth : {type: password}}\n",
            &[],
            "mainpw",
            true
        )
        .is_err());
    }
    #[test]
    fn s4_1_scalar_like_username_quoted_in_userpass() {
        for name in ["true", "123", "on", "null", "1.5", "0x1a"] {
            let users = vec![json!({"name":name,"login":name,"secret":"s"})];
            let out = sync_hy2_yaml("listen: :443\n", &users, "mainpw", true).unwrap();
            assert!(
                out.contains(&format!("    \"{name}\": \"s\"\n")),
                "{name}: {out}"
            );
        }
        // Plain names stay plain (byte-stable generated shape).
        let users = vec![json!({"name":"alice","login":"alice","secret":"s"})];
        let out = sync_hy2_yaml("listen: :443\n", &users, "mainpw", true).unwrap();
        assert!(out.contains("    alice: \"s\"\n"), "{out}");
    }
}

#[cfg(test)]
mod round5_users {
    use super::*;
    #[test]
    fn r5_3_flow_comma_no_space_and_bom_auth_not_duplicated() {
        // Flow auth with no space after the comma: fail closed.
        assert!(sync_hy2_yaml(
            "{listen: \":443\",auth: {type: password, password: oldpw}}\n",
            &[],
            "mainpw",
            true
        )
        .is_err());
        // R6-3: BOM-headed auth is a variant spelling: named
        // refusal, not strip-and-append.
        let err = sync_hy2_yaml(
            "\u{feff}auth:\n  type: password\n  password: oldpw\nlisten: :443\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("auth"), "{err}");
    }
}

#[cfg(test)]
mod round6_users {
    use super::*;
    #[test]
    fn r6_3_auth_variants_named_refuse() {
        for text in [
            "? auth\n: {type: password, password: oldpw}\nlisten: :443\n",
            "\"au\\u0074h\":\n  type: password\n  password: oldpw\nlisten: :443\n",
            "{listen: ':443', ? auth : {type: password, password: oldpw}}\n",
            "listen: :443\nauth :\n  type: password\n  password: oldpw\n",
            "listen: :443\n\"auth\":\n  type: password\n  password: oldpw\n",
            "listen: :443\n'auth':\n  type: password\n  password: oldpw\n",
            "\u{feff}auth:\n  type: password\n  password: oldpw\nlisten: :443\n",
            "listen: :443\n  auth:\n    type: password\n    password: oldpw\n",
            "listen: :443\nmasquerade:\n  \"auth\": x\n",
            "&a auth: {type: password, password: oldpw}\nlisten: :443\n",
            "!!str auth: {type: password, password: oldpw}\nlisten: :443\n",
            "{auth}\nlisten: :443\n",
        ] {
            let err = sync_hy2_yaml(text, &[], "mainpw", true).unwrap_err();
            assert!(err.to_string().contains("auth"), "{text:?}: {err}");
            assert!(!err.to_string().contains("oldpw"), "secret in error: {err}");
        }
        // Plain generated auth still strips and is replaced once.
        let out = sync_hy2_yaml(
            "listen: :443\nauth:\n  type: password\n  password: oldpw\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap();
        assert_eq!(out.matches("auth:").count(), 1, "{out}");
        assert!(!out.contains("oldpw"), "{out}");
        // A userpass username literally named auth inside the
        // managed block is not a top-level auth key.
        let managed = "listen: :443\n# A-Box users begin (managed)\nauth:\n  type: userpass\n  userpass:\n    auth: \"oldpw\"\n# A-Box users end\n";
        let out = sync_hy2_yaml(managed, &[], "mainpw", true).unwrap();
        assert!(!out.contains("oldpw"), "{out}");
    }
}

#[cfg(test)]
mod round7_users {
    use super::*;
    #[test]
    fn r7_hy2_exotic_shapes_named_refuse() {
        // R7-1: flow explicit key split across lines.
        // R7-2: multi-line flow continuation at column 0.
        // R7-3: column-0 comment inside the auth block.
        // Plus the same class: flow top-level document (with
        // or without auth), multi-line flow value, nested
        // explicit key, bare cross-line key, multi-line
        // quoted scalar, top-level sequence document.
        for text in [
            "{listen: ':443', ?\nauth\n: {type: password, password: oldpw}}\n",
            "{listen: ':443', ? auth\n: {type: password, password: oldpw}}\n",
            "{listen: ':443',\nauth: {type: password, password: oldpw}}\n",
            "listen: :443\nauth:\n  type: userpass\n# comment\n  userpass:\n    alice: oldpw\n",
            "{listen: ':443'}\n",
            "--- {listen: ':443'}\n",
            "listen: :443\nbandwidth: {up: 1,\n  down: 2}\n",
            "listen: :443\nmasquerade:\n  ? type\n  : proxy\n",
            "listen: :443\nauth\n: {type: password, password: oldpw}\n",
            "listen: :443\nauth:\n  type: password\n  password: \"old\npw\"\n",
            "- auth: oldpw\n",
            "&a {listen: ':443'}\n",
            "listen: :443\u{2028}auth: {type: password, password: oldpw}\n",
            "listen: :443\nbandwidth:\n  up: 1\n# comment\n  down: 2\n",
        ] {
            let err = sync_hy2_yaml(text, &[], "mainpw", true).unwrap_err();
            assert!(err.to_string().contains("non-generated"), "{text:?}: {err}");
            assert!(!err.to_string().contains("oldpw"), "secret in error: {err}");
        }
    }
    #[test]
    fn r7_generated_and_plain_shapes_still_sync() {
        // Quoted secrets may carry ? { } # bytes; a comment
        // between sections and the empty userpass flow map
        // are generated/plain shapes and keep working.
        let out = sync_hy2_yaml(
            "listen: :443\nauth:\n  type: password\n  password: 'old ? {pw} # x'\nbandwidth:\n  up: 1\n# section comment\nmasquerade:\n  type: proxy\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap();
        assert!(!out.contains("old ?"), "{out}");
        assert!(out.contains("# section comment"), "{out}");
        let empty = sync_hy2_yaml(
            "listen: :443\n# A-Box users begin (managed)\nauth:\n  type: userpass\n  userpass: {}\n# A-Box users end\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap();
        assert_eq!(empty.matches("auth:").count(), 1, "{empty}");
        // R8 whitelist: block scalars are non-generated and
        // refuse by name (supersedes the R7 allowance).
        let err = sync_hy2_yaml(
            "listen: :443\nauth:\n  type: password\n  password: |\n    ? {oldpw}\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("block scalar"), "{err}");
    }
}
#[cfg(test)]
mod round8_users {
    use super::*;
    #[test]
    fn r8_whitelist_gate_named_refuse() {
        // R8-1 anchor/tag + multi-line quoted scalar (auth inside
        // the scalar), R8-2 lone CR, plus the whole exotic class
        // the whitelist gate ends: anchor/alias/tag/merge/block
        // scalar/flow/explicit ?/multi-line quote/directive/doc
        // marker/BOM/tab/plain continuation. Every one refuses by
        // name before any strip/append; no secret in the error.
        for (text, shape) in [
            ("listen: :443\nnote: &a \"x\nauth:\n  type: password\n  password: oldpw\"\n", "anchor"),
            ("listen: :443\nnote: !!str \"x\nauth:\n  type: password\n  password: oldpw\"\n", "tag"),
            ("listen: :443\nnote: &a 'x\nauth:\n  type: password\n  password: oldpw'\n", "anchor"),
            ("listen: :443\rauth: {type: password, password: oldpw}\r", "lone CR"),
            ("listen: :443\nauth:\n  type: password\n  password: &a \"oldpw\"\n", "anchor"),
            ("listen: :443\nauth:\n  type: password\n  password: *a\n", "alias"),
            ("listen: :443\nauth:\n  type: password\n  password: !!str oldpw\n", "tag"),
            ("listen: :443\nx:\n  y: &a\n    type: password\n<<: *a\n", "anchor"),
            ("listen: :443\nauth:\n  <<: *a\n  type: password\n", "merge key"),
            ("listen: :443\nauth:\n  \"<<\": *a\n", "merge key"),
            ("listen: :443\nauth:\n  type: password\n  password: |\n    oldpw\n", "block scalar"),
            ("listen: :443\nauth:\n  type: password\n  password: >-\n    oldpw\n", "block scalar"),
            ("listen: :443\nauth: {type: password, password: oldpw}\n", "flow"),
            ("listen: :443\nacme:\n  domains: [example.com]\n", "flow"),
            ("listen: :443\n? auth\n: oldpw\n", "explicit key"),
            ("listen: :443\nauth:\n  type: password\n  password: \"old\npw\"\n", "multi-line quoted"),
            ("%YAML 1.2\n---\nlisten: :443\n", "directive"),
            ("---\nlisten: :443\n", "document marker"),
            ("\u{feff}listen: :443\n", "BOM"),
            ("listen: :443\nauth:\n\ttype: password\n", "tab"),
            ("listen: :443\nnote: some\n  continuation\n", "non-generated line"),
            ("listen: :443\nnote: &a |\n  # A-Box users begin (managed)\n  keepme\n", "anchor"),
            ("listen: :443\nnote: |\n  # A-Box users begin (managed)\n  keepme\n  # A-Box users end\n  tail\n", "block scalar"),
        ] {
            let err = sync_hy2_yaml(text, &[], "mainpw", true).unwrap_err();
            assert!(
                err.to_string().contains(shape),
                "{text:?}: want {shape:?} in {err}"
            );
            assert!(!err.to_string().contains("oldpw"), "secret in error: {err}");
        }
    }
    #[test]
    fn r8_marker_in_comment_preserves_foreign() {
        // R8-3: marker text inside a trailing comment is not a
        // managed block; foreign lines survive sync verbatim.
        let out = sync_hy2_yaml(
            "listen: :443\nnote: x # A-Box users begin (managed)\nkeep: 1\n# A-Box users end\nauth:\n  type: password\n  password: oldpw\n",
            &[],
            "mainpw",
            true,
        )
        .unwrap();
        assert!(out.contains("keep: 1"), "{out}");
        assert!(
            out.contains("note: x # A-Box users begin (managed)"),
            "{out}"
        );
        assert!(!out.contains("oldpw"), "{out}");
        assert_eq!(out.matches("\nauth:").count(), 1, "{out}");
    }
    #[test]
    fn r8_generated_and_common_shapes_still_sync() {
        // Full common shape: listen/tls/auth/acl/outbounds/
        // trafficStats + obfs/bandwidth/masquerade, quoted
        // secrets carrying exotic bytes, plain URL with &,
        // quoted scalar-like userpass name, empty userpass.
        let text = "listen: :443\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\nobfs:\n  type: salamander\n  salamander:\n    password: 'ob ? {x} # y'\nauth:\n  type: userpass\n  userpass:\n    \"true\": \"s3cret & * ! | > { }\"\n    alice@example.com: \"pw\"\nbandwidth:\n  up: 100 mbps\n  down: 50 mbps\nmasquerade:\n  type: proxy\n  proxy:\n    url: https://example.com/?a=1&b=2\n    rewriteHost: true\ntrafficStats:\n  listen: 127.0.0.1:9999\n  secret: \"0123456789abcdef0123456789abcdef\"\nacl:\n  inline:\n    - direct(127.0.0.53)\n    - reject(geosite:cn)\n    - direct(all)\noutbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: 46\n";
        let out = sync_hy2_yaml(text, &[], "mainpw", true).unwrap();
        assert!(out.contains("trafficStats:"), "{out}");
        assert!(out.contains("acl:"), "{out}");
        // Re-sync of our own output (generated shape) works.
        let out2 = sync_hy2_yaml(&out, &[], "mainpw", true).unwrap();
        assert_eq!(out2.matches("\nauth:").count(), 1, "{out2}");
        // ACME variant + quoted IPv6 listen + CRLF file.
        let acme = "listen: \"[2001:db8::1]:443\"\nacme:\n  dir: /etc/hysteria/acme\n  domains:\n    - \"example.com\"\n  email: \"admin@example.com\"\n  type: dns\n  dns:\n    name: cloudflare\n    config:\n      cloudflare_api_token: \"tok ? {x}\"\nauth:\n  type: password\n  password: 'oldpw'\n";
        assert!(sync_hy2_yaml(acme, &[], "mainpw", true).is_ok());
        let crlf = text.replace('\n', "\r\n");
        assert!(sync_hy2_yaml(&crlf, &[], "mainpw", true).is_ok());
    }
}
#[cfg(test)]
mod round9_users {
    use super::*;
    #[test]
    fn r9_whole_file_indent_and_case_variant_refuse() {
        for text in [
            "  listen: :443\n  tls:\n    cert: /x.crt\n    key: /x.key\n",
            "  - name: mine\n    type: direct\n",
            "  listen: :443\n  auth:\n    type: password\n    password: oldpw\n",
            "listen: :443\nAuth:\n  type: password\n  password: oldpw\n",
            "listen: :443\nAUTH:\n  type: password\n  password: oldpw\n",
            "listen: :443\n  Auth:\n    type: password\n    password: oldpw\n",
        ] {
            let err = sync_hy2_yaml(text, &[], "mainpw", true).unwrap_err();
            assert!(!err.to_string().contains("oldpw"), "secret in error: {err}");
        }
    }
}
