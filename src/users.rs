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
    static REGISTRY_LOCK_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}
impl Drop for RegistryLock {
    fn drop(&mut self) {
        REGISTRY_LOCK_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}
fn registry_lock(root: &Path) -> io::Result<RegistryLock> {
    if REGISTRY_LOCK_DEPTH.with(|d| d.get()) > 0 {
        REGISTRY_LOCK_DEPTH.with(|d| d.set(d.get() + 1));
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
    REGISTRY_LOCK_DEPTH.with(|d| d.set(1));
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
fn validate_registry_shape(v: &Value, what: &str) -> io::Result<()> {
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
    Ok(())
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
        out.push(v);
    }
    Ok(out)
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
    use std::io::Read;
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(core::base64_encode(&b))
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
    let secret = match secret {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => gen_password()?,
    };
    // Duplicate secret/login aliases two identities in every
    // owned-set match (sync revocation, Hy2 userpass): refuse.
    if users.iter().any(|u| {
        u.get("secret").and_then(|v| v.as_str()) == Some(secret.as_str())
            || u.get("login").and_then(|v| v.as_str()) == Some(name)
    }) {
        return Err(invalid(format!(
            "secret or login already used by another user in {core_name}/{tag}"
        )));
    }
    let flow = if protocol.contains("vless") {
        "xtls-rprx-vision"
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
    let reg = load_registry(root, core_name, tag)?
        .ok_or_else(|| invalid(format!("no registry {core_name}/{tag}")))?;
    let protocol = reg.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
    let enabled: Vec<Value> = reg["users"]
        .as_array()
        .map(|a| a.iter().filter(|u| user_enabled(u)).cloned().collect())
        .unwrap_or_default();
    let mut notes = Vec::new();
    match core_name {
        "xray" => {
            let rel = "usr/local/etc/xray/config.json";
            let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let inbound = cfg["inbounds"]
                .as_array_mut()
                .and_then(|a| {
                    a.iter_mut()
                        .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
                })
                .ok_or_else(|| invalid(format!("xray inbound tag {tag} not found")))?;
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
                let server_secret = reg
                    .get("server_secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !server_secret.is_empty() {
                    inbound["settings"]["password"] = json!(server_secret);
                }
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
                let mut clients = kept_clients;
                clients.extend(enabled.iter().map(|u| {
                    json!({
                        "id": u.get("uuid").cloned().unwrap_or(json!("")),
                        "flow": u.get("flow").cloned().unwrap_or(json!("xtls-rprx-vision")),
                        "email": u.get("email").cloned().unwrap_or(json!("")),
                    })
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
            let inbound = cfg["inbounds"]
                .as_array_mut()
                .and_then(|a| {
                    a.iter_mut()
                        .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
                })
                .ok_or_else(|| invalid(format!("sing-box inbound tag {tag} not found")))?;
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
            list.extend(enabled.iter().map(|u| {
                let name = u.get("name").cloned().unwrap_or(json!(""));
                let secret = u.get("secret").cloned().unwrap_or(json!(""));
                match itype.as_str() {
                    "vless" => json!({"name": name,
                        "uuid": u.get("uuid").cloned().unwrap_or(json!("")),
                        "flow": u.get("flow").cloned().unwrap_or(json!("xtls-rprx-vision"))}),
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
    while let Some(start) = out.find(HY2_USERS_BEGIN) {
        match out[start..].find(HY2_USERS_END) {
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
        let Some(i) = lines.iter().position(|l| l.starts_with("auth:")) else {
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
    let mut base = strip_hy2_auth(text);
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
        block.push_str(&format!(
            "    {}: {}\n",
            name,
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
    let supported = (protocol.contains("vless") && !protocol.contains("enc"))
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
        let frag = core::pct_encode(name);
        let uuid = &core::pct_encode(uuid);
        let link = if protocol.contains("vless") && !protocol.contains("enc") {
            if tag.contains("xhttp") || protocol.contains("xhttp") {
                let path = ib
                    .as_ref()
                    .and_then(|i| {
                        i.pointer("/streamSettings/xhttpSettings/path")
                            .and_then(|v| v.as_str())
                    })
                    .unwrap_or("/xhttp");
                format!(
                    "vless://{uuid}@{host}:{port}?encryption=none&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=xhttp&host={}&path={}&mode=stream-one#A-Box-{frag}",
                    core::pct_encode(sni),
                    core::pct_encode(sni),
                    core::pct_encode(path)
                )
            } else {
                // Link flow mirrors the synced row flow: absent
                // defaults to vision (as sync does), empty omits
                // the parameter, a custom value rides verbatim
                // (shard-115; hardcoding vision desynced links
                // from live config).
                let flow_q = match u.get("flow") {
                    None => "&flow=xtls-rprx-vision".to_string(),
                    Some(v) => {
                        let f = v.as_str().unwrap_or("");
                        if f.is_empty() {
                            String::new()
                        } else {
                            format!("&flow={}", core::pct_encode(f))
                        }
                    }
                };
                format!(
                    "vless://{uuid}@{host}:{port}?encryption=none{flow_q}&security=reality&sni={}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp&headerType=none#A-Box-{frag}",
                    core::pct_encode(sni)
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
                    "hysteria2://{}@{}:{port}?sni={}&insecure=0{obfs_q}#A-Box-{frag}",
                    core::pct_encode(&format!("{login}:{secret}")),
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
                        "hysteria2://{}@{host}:{port}?sni={}&insecure=1&pinSHA256={}{obfs_q}#A-Box-{frag}",
                        core::pct_encode(&format!("{login}:{secret}")),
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
            let server_secret = reg
                .get("server_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let method = reg
                .get("method")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .map(String::from)
                .or_else(|| {
                    ib.as_ref().and_then(|i| {
                        i.get("method")
                            .or_else(|| i.pointer("/settings/method"))
                            .and_then(|v| v.as_str())
                            .map(String::from)
                    })
                })
                .unwrap_or_else(|| {
                    if secret.len() >= 40 {
                        "2022-blake3-aes-256-gcm".into()
                    } else {
                        "2022-blake3-aes-128-gcm".into()
                    }
                });
            let pass = if server_secret.is_empty() {
                secret.to_string()
            } else {
                format!("{server_secret}:{secret}")
            };
            let userinfo = core::base64_encode(format!("{method}:{pass}").as_bytes())
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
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
            let server_secret = reg
                .get("server_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let eff = if server_secret.is_empty() {
                secret.to_string()
            } else {
                format!("{server_secret}:{secret}")
            };
            let method = ib
                .as_ref()
                .and_then(|i| i.get("method").and_then(|v| v.as_str()))
                .unwrap_or("2022-blake3-aes-128-gcm");
            let ub = core::base64_encode(format!("{method}:{eff}@{host}:{oport}").as_bytes())
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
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
               "uuid": "11111111-1111-4111-8111-111111111111",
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
