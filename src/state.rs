//! Read-only state snapshot: .env, cn-block policy, routing state,
//! managed-core registry, users.d, core config summaries, certificates,
//! core versions/pins/floors. Everything is opened via safe_open.

use crate::cert;
use crate::envfile::{self, EnvFile};
use crate::jsonc;
use crate::safe_open::{self, OpenMethod};
use serde_json::{json, Map, Value};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Release identity, single-sourced from Cargo.toml (see the
/// comment there): `version` is the semver / OTA meta version,
/// `build`/`build_epoch` in [package.metadata.abox] mirror the
/// Bash ABOX_BUILD / ABOX_BUILD_EPOCH. build.rs validates the
/// three agree and re-exports build/build_epoch as env vars, so
/// no version literal lives in src/ any more.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD: &str = env!("ABOX_BUILD");
pub const BUILD_EPOCH: u64 = {
    // const parse of the build.rs-emitted decimal string
    let b = env!("ABOX_BUILD_EPOCH").as_bytes();
    let mut n: u64 = 0;
    let mut i = 0;
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    n
};

pub struct State {
    pub root_display: String,
    pub fs_root_display: String,
    pub open_method: String,
    pub env_present: bool,
    pub env: EnvFile,
    pub env_problems: Vec<String>,
    pub policy_present: bool,
    pub policy: Value,
    pub policy_problems: Vec<String>,
    pub policy_unknown: Vec<String>,
    pub routing_present: bool,
    pub routing: Value,
    pub routing_problems: Vec<String>,
    pub registry_rows: Vec<Vec<String>>,
    pub registry_problems: Vec<String>,
    pub users: Vec<Value>,
    pub users_problems: Vec<String>,
    pub cores: Vec<Value>,
    pub certs: Vec<Value>,
    pub problems: Vec<String>,
}

pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    // core_binary_version greps v?[0-9]+\.[0-9]+\.[0-9]+
    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut parts = Vec::new();
            let mut cur = String::new();
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                if bytes[j] == b'.' {
                    parts.push(cur.clone());
                    cur.clear();
                } else {
                    cur.push(bytes[j] as char);
                }
                j += 1;
            }
            parts.push(cur);
            if parts.len() >= 3 && parts[..3].iter().all(|p| !p.is_empty()) {
                return Some((
                    parts[0].parse().ok()?,
                    parts[1].parse().ok()?,
                    parts[2].parse().ok()?,
                ));
            }
            i = start + 1;
        } else {
            i += 1;
        }
    }
    None
}

/// -1 below, 0 equal, 1 above; None unparseable. Mirrors floor_ok rc 1/0/2.
/// Floor semantics only (N-67): the numeric triple is extracted
/// and any prerelease suffix ignored, like
/// ops::compare_versions_floor -- general ordering with semver
/// prerelease precedence is ops::compare_versions.
pub fn version_cmp(a: &str, b: &str) -> Option<i32> {
    let (x, y) = (parse_version(a)?, parse_version(b)?);
    Some(match x.cmp(&y) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    })
}

fn read_opt(
    root: &File,
    rel: &str,
    max: u64,
    force_fb: bool,
) -> Result<Option<(Vec<u8>, OpenMethod, libc::stat)>, String> {
    match safe_open::read_under(root, rel, max, force_fb) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{rel}: {e}")),
    }
}

pub struct LoadOpts {
    pub force_fallback: bool,
    pub allow_nonroot_state: bool,
    pub now_epoch: i64,
    /// Filesystem root that production paths map under (--root).
    /// "/" in production; a sandbox dir in tests. Core configs,
    /// certs and binaries are read from their real locations under
    /// it (/usr/local/etc/xray, /etc/sing-box, /etc/hysteria,
    /// /etc/shadowsocks, /usr/local/bin/<core>).
    pub fs_root: PathBuf,
}

pub fn load(root_path: &Path, opts: &LoadOpts) -> Result<State, String> {
    let root = safe_open::open_root(root_path)
        .map_err(|e| format!("state dir {}: {e}", root_path.display()))?;
    let mut problems = Vec::new();
    let mut method = "openat2".to_string();

    // ---- .env ----
    let mut env = EnvFile::default();
    let mut env_present = false;
    let mut env_problems = Vec::new();
    match read_opt(&root, ".env", 65536, opts.force_fallback) {
        Ok(Some((bytes, m, st))) => {
            env_present = true;
            method = m.as_str().to_string();
            // load_abox_env: uid/gid 0 and mode & 077 == 0.
            if !opts.allow_nonroot_state && (st.st_uid != 0 || st.st_gid != 0) {
                env_problems.push(format!(
                    ".env owned by {}:{} (Bash requires 0:0)",
                    st.st_uid, st.st_gid
                ));
            }
            if st.st_mode & 0o077 != 0 {
                env_problems.push(format!(
                    ".env mode {:o} grants group/other access (Bash requires &077==0)",
                    st.st_mode & 0o7777
                ));
            }
            match String::from_utf8(bytes) {
                Ok(text) => {
                    env = envfile::parse_env(&text);
                    env_problems.extend(env.problems.iter().cloned());
                }
                Err(_) => env_problems.push(".env is not valid UTF-8".into()),
            }
        }
        Ok(None) => {}
        Err(e) => env_problems.push(e),
    }

    // ---- cn-block policy ----
    let (policy_present, policy, policy_problems, policy_unknown) =
        load_json(&root, ".cn-block-policy.json", opts, &mut method);
    // ---- routing state ----
    let (routing_present, routing, routing_problems, _ru) =
        load_json(&root, ".routing-state", opts, &mut method);

    // ---- managed-core registry TSV (strict Bash rows) ----
    let mut registry_rows = Vec::new();
    let mut registry_problems = Vec::new();
    match read_opt(
        &root,
        ".managed-core-files.tsv",
        4 << 20,
        opts.force_fallback,
    ) {
        Ok(Some((bytes, _, _))) => {
            let text = String::from_utf8_lossy(&bytes);
            match crate::schema::parse_managed_lenient(&text) {
                Ok((rows, legacy)) => {
                    for l in &legacy {
                        registry_problems.push(format!(
                            ".managed-core-files.tsv legacy Phase4 row (run ownership record): {l}"
                        ));
                    }
                    for r in rows {
                        registry_rows.push(vec![r.kind.to_string(), r.srv, r.path, r.hash]);
                    }
                }
                Err(e) => registry_problems.push(format!(".managed-core-files.tsv: {e}")),
            }
        }
        Ok(None) => {}
        Err(e) => registry_problems.push(e),
    }

    // ---- users.d ----
    let mut users = Vec::new();
    let mut users_problems = Vec::new();
    if let Ok(names) = safe_open::list_under(&root, "users.d", opts.force_fallback) {
        for name in names {
            if !name.ends_with(".json") {
                continue;
            }
            match read_opt(
                &root,
                &format!("users.d/{name}"),
                1 << 20,
                opts.force_fallback,
            ) {
                Ok(Some((bytes, _, _))) => {
                    let text = String::from_utf8_lossy(&bytes);
                    match jsonc::parse_jsonc(&text) {
                        Ok(v) => users.push(json!({
                            "file": name,
                            "core": v.get("core").cloned().unwrap_or(Value::Null),
                            "tag": v.get("tag").cloned().unwrap_or(Value::Null),
                            "unknown_keys": jsonc::unknown_keys(&v, &["core","tag","inbound_snapshot","quota_gb","enabled"]),
                        })),
                        Err(e) => users_problems.push(format!("users.d/{name}: {e}")),
                    }
                }
                Ok(None) => {}
                Err(e) => users_problems.push(e),
            }
        }
    }

    // ---- core versions ----
    // Primary source: probe the installed binary under fs_root
    // (usr/local/bin/<core> version). Fallbacks, in order: the
    // managed-core registry version column (dual-track installs),
    // then -- only outside production -- the shadow sample
    // injection versions.json. Production (fs_root=/) never reads
    // the fake sample layout.
    let prod = opts.fs_root == Path::new("/");
    let mut versions = Map::new();
    if !prod {
        if let Ok(Some((bytes, _, _))) =
            read_opt(&root, "versions.json", 65536, opts.force_fallback)
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(map) = v.as_object() {
                    versions = map.clone();
                }
            }
        }
    }
    // Ownership rows carry hashes, not versions (Bash schema);
    // core versions come from the binary probe / sample injection.
    let registry_versions = Map::new();
    let fs_root_file = safe_open::open_root(&opts.fs_root).ok();
    let cores = core_summaries(
        &root,
        fs_root_file.as_ref(),
        opts,
        &versions,
        &registry_versions,
        &mut problems,
    );
    let certs = cert_summaries(&root, fs_root_file.as_ref(), opts, &mut problems);

    Ok(State {
        root_display: root_path.display().to_string(),
        fs_root_display: opts.fs_root.display().to_string(),
        open_method: method,
        env_present,
        env,
        env_problems,
        policy_present,
        policy,
        policy_problems,
        policy_unknown,
        routing_present,
        routing,
        routing_problems,
        registry_rows,
        registry_problems,
        users,
        users_problems,
        cores,
        certs,
        problems,
    })
}

fn load_json(
    root: &File,
    rel: &str,
    opts: &LoadOpts,
    method: &mut String,
) -> (bool, Value, Vec<String>, Vec<String>) {
    match read_opt(root, rel, 4 << 20, opts.force_fallback) {
        Ok(Some((bytes, m, _))) => {
            *method = m.as_str().to_string();
            let text = String::from_utf8_lossy(&bytes);
            match jsonc::parse_jsonc(&text) {
                Ok(v) => {
                    let unknown = if rel.contains("cn-block") {
                        jsonc::unknown_keys(
                            &v,
                            &[
                                "version",
                                "cn_block",
                                "whitelist_enabled",
                                "whitelist_tier",
                                "suggested_enabled",
                                "block_hktwmo",
                                "ip_merge_apnic",
                                "optional_packs",
                                "source",
                                "whitelist",
                                "updated_at",
                            ],
                        )
                    } else {
                        jsonc::unknown_keys(&v, &["version", "rules", "presets", "rule_seq"])
                    };
                    (true, v, Vec::new(), unknown)
                }
                Err(e) => (true, Value::Null, vec![format!("{rel}: {e}")], Vec::new()),
            }
        }
        Ok(None) => (false, Value::Null, Vec::new(), Vec::new()),
        Err(e) => (true, Value::Null, vec![e], Vec::new()),
    }
}

impl State {
    pub fn cn_block_enabled(&self) -> bool {
        // cn_block_enabled: file present, version==1 and cn_block==true.
        self.policy_present
            && self.policy.get("version") == Some(&Value::from(1))
            && self.policy.get("cn_block") == Some(&Value::Bool(true))
    }
    /// Tri-state for status surfaces (see schema::cn_block_state):
    /// present-but-corrupt/unreadable policy is "unknown", not false.
    pub fn cn_block_state(&self) -> &'static str {
        if !self.policy_present {
            "false"
        } else if !self.policy_problems.is_empty()
            || self.policy.get("version") != Some(&Value::from(1))
            || !self.policy.get("cn_block").is_some_and(|b| b.is_boolean())
        {
            "unknown"
        } else if self.cn_block_enabled() {
            "true"
        } else {
            "false"
        }
    }
    pub fn whitelist_tier(&self) -> &'static str {
        match self.policy.get("whitelist_tier").and_then(|v| v.as_str()) {
            Some("essential") => "essential",
            Some("full") => "full",
            Some("off") => "off",
            _ => {
                if self.policy.get("whitelist_enabled") == Some(&Value::Bool(false)) {
                    "off"
                } else {
                    "full"
                }
            }
        }
    }
    pub fn policy_bool(&self, field: &str, default: bool) -> bool {
        match self.policy.get(field) {
            Some(Value::Bool(b)) => *b,
            _ => default,
        }
    }
}

fn inbound_summary(v: &Value, kind: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(inbounds) = v.get("inbounds").and_then(|x| x.as_array()) {
        for ib in inbounds {
            let (tag, proto, port) = match kind {
                "xray" => (
                    ib.get("tag").and_then(|x| x.as_str()).unwrap_or(""),
                    ib.get("protocol").and_then(|x| x.as_str()).unwrap_or(""),
                    ib.get("port").cloned().unwrap_or(Value::Null),
                ),
                _ => (
                    ib.get("tag").and_then(|x| x.as_str()).unwrap_or(""),
                    ib.get("type").and_then(|x| x.as_str()).unwrap_or(""),
                    ib.get("listen_port").cloned().unwrap_or(Value::Null),
                ),
            };
            // Never surface credentials: only tag/protocol/port/listen.
            out.push(json!({
                "tag": tag, "protocol": proto, "port": port,
                "listen": ib.get("listen").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    out
}

/// Probe `<fs_root>/usr/local/bin/<bin> version` (ssserver:
/// --version first) with a hard timeout; parse the first x.y.z.
/// None when the binary is absent, not executable, times out, or
/// prints no version. No shell.
///
/// N31: a symlinked binary (or symlinked `usr`/`usr/local`/
/// `usr/local/bin` ancestor under fs_root) is refused, never
/// executed through -- the probe must not run whatever a planted
/// link points at outside the managed tree. fs_root itself is the
/// operator-chosen root and is not second-guessed.
///
/// Both pipes are drained concurrently by reader threads while
/// the child runs (retaining at most 64 KiB per stream, discarding
/// the rest): waiting for exit before reading deadlocked against
/// a binary printing more than the pipe buffer -- it blocked on
/// write, we blocked on wait, and the version was lost to the
/// timeout kill.
pub(crate) fn probe_binary_version(fs_root: &Path, core: &str, bin: &str) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let mut dir = fs_root.to_path_buf();
    for comp in ["usr", "local", "bin"] {
        dir.push(comp);
        let m = std::fs::symlink_metadata(&dir).ok()?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return None;
        }
    }
    let path = dir.join(bin);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    // N-23: a read-only status probe must not execute whatever
    // was planted at the core path. Only a real ELF binary,
    // not group/other-writable, owned by root (production) or
    // root/the invoking user (sandbox root), is executed; a
    // script or writable/foreign-owned file reports no version.
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 {
            return None;
        }
        let euid = unsafe { libc::geteuid() };
        let prod = fs_root == Path::new("/");
        if meta.uid() != 0 && (prod || meta.uid() != euid) {
            return None;
        }
        let mut magic = [0u8; 4];
        use std::io::Read as _;
        let mut f = std::fs::File::open(&path).ok()?;
        f.read_exact(&mut magic).ok()?;
        if &magic != b"\x7fELF" {
            return None;
        }
    }
    let arg_sets: &[&[&str]] = if core == "shadowsocks" {
        &[&["--version"], &["-V"], &["version"]]
    } else {
        &[&["version"], &["--version"], &["-version"]]
    };
    for args in arg_sets {
        let mut child = crate::safe_open::hardened_command(&path)
            .args(*args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        // Drain stdout+stderr concurrently from spawn: reader
        // threads forward chunks as they arrive, so a chatty
        // binary can never fill a pipe and deadlock against our
        // wait. Retention is capped; excess is read and dropped.
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        for pipe in [
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut pipe = pipe;
                let mut buf = [0u8; 8192];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(tx);
        const RETAIN_CAP: usize = 128 * 1024;
        let mut retained: Vec<u8> = Vec::new();
        let drain_available = |retained: &mut Vec<u8>| {
            while let Ok(chunk) = rx.try_recv() {
                if retained.len() < RETAIN_CAP {
                    let take = (RETAIN_CAP - retained.len()).min(chunk.len());
                    retained.extend_from_slice(&chunk[..take]);
                }
            }
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let status = loop {
            drain_available(&mut retained);
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(_) => break None,
            }
        };
        // N-60: a non-zero exit (glibc/loader error printing a
        // version-looking string) is not a version.
        if status.is_some_and(|st| st.success()) {
            // Collect the tail the readers already pulled from the
            // pipes. EOF disconnects the channel at once in the
            // normal case; a grandchild holding a pipe open only
            // costs one idle grace, never a hang (threads are
            // detached, not joined).
            let grace_end = std::time::Instant::now() + std::time::Duration::from_millis(500);
            loop {
                let remain = grace_end.saturating_duration_since(std::time::Instant::now());
                if remain.is_zero() {
                    break;
                }
                match rx.recv_timeout(remain.min(std::time::Duration::from_millis(100))) {
                    Ok(chunk) => {
                        if retained.len() < RETAIN_CAP {
                            let take = (RETAIN_CAP - retained.len()).min(chunk.len());
                            retained.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break, // Disconnected or Timeout
                }
            }
            let text = String::from_utf8_lossy(&retained);
            if let Some((a, b, c)) = parse_version(&text) {
                return Some(format!("{a}.{b}.{c}"));
            }
        }
    }
    None
}

fn core_summaries(
    root: &File,
    fs_root_file: Option<&File>,
    opts: &LoadOpts,
    versions: &Map<String, Value>,
    registry_versions: &Map<String, Value>,
    problems: &mut Vec<String>,
) -> Vec<Value> {
    // Real production config paths (relative to fs_root), with the
    // legacy shadow-sample path as a non-production-only fallback.
    // (core, real rel, sample rel, kind, binary name)
    let specs: &[(&str, &str, &str, &str, &str)] = &[
        (
            "xray",
            "usr/local/etc/xray/config.json",
            "cores/xray/config.json",
            "jsonc",
            "xray",
        ),
        (
            "sing-box",
            "etc/sing-box/config.json",
            "cores/sing-box/config.json",
            "jsonc",
            "sing-box",
        ),
        (
            "hysteria",
            "etc/hysteria/config.yaml",
            "cores/hysteria/config.yaml",
            "yaml",
            "hysteria",
        ),
        (
            "shadowsocks",
            "etc/shadowsocks/config.json",
            "cores/shadowsocks/config.json",
            "jsonc",
            "ssserver",
        ),
    ];
    let prod = opts.fs_root == Path::new("/");
    let mut out = Vec::new();
    for (core, rel, sample_rel, kind, bin) in specs {
        let mut entry = Map::new();
        entry.insert("core".into(), json!(core));
        entry.insert("config".into(), json!(format!("/{rel}")));
        let (version, version_source) = match probe_binary_version(&opts.fs_root, core, bin) {
            Some(v) => (v, "binary"),
            None => match registry_versions.get(*core).and_then(|v| v.as_str()) {
                Some(v) => (v.to_string(), "registry"),
                None => match versions.get(*core).and_then(|v| v.as_str()) {
                    Some(v) => (v.to_string(), "sample"),
                    None => ("-".to_string(), "none"),
                },
            },
        };
        entry.insert("version_source".into(), json!(version_source));
        let floor = crate::ops::core_version_floor(core).unwrap_or("-");
        let floor_status = if version == "-" {
            "unknown"
        } else {
            match version_cmp(&version, floor) {
                Some(-1) => "below-floor",
                Some(_) => "ok",
                None => "unparseable",
            }
        };
        entry.insert("version".into(), json!(version));
        entry.insert("floor".into(), json!(floor));
        entry.insert("floor_status".into(), json!(floor_status));
        // pin: core-history/<core>.pin (core_pin_get)
        let pin = match read_opt(
            root,
            &format!("core-history/{core}.pin"),
            4096,
            opts.force_fallback,
        ) {
            Ok(Some((bytes, _, _))) => {
                let s = String::from_utf8_lossy(&bytes)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>();
                if s.is_empty() {
                    "-".to_string()
                } else {
                    s
                }
            }
            _ => "-".to_string(),
        };
        entry.insert("pin".into(), json!(pin));

        let config_read = match fs_root_file {
            Some(f) => read_opt(f, rel, 4 << 20, opts.force_fallback),
            None => Ok(None),
        };
        let config_read = match config_read {
            Ok(None) if !prod => read_opt(root, sample_rel, 4 << 20, opts.force_fallback),
            other => other,
        };
        match config_read {
            Ok(Some((bytes, _, _))) => {
                entry.insert("present".into(), json!(true));
                let text = String::from_utf8_lossy(&bytes);
                if *kind == "yaml" {
                    // Top-level listen: :PORT (core_expected_listen_ports).
                    let mut port = json!(443);
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("listen:") {
                            let v = rest.trim().trim_matches('"').trim_matches('\'');
                            let tail = v.rsplit(':').next().unwrap_or("");
                            let first = tail.split('-').next().unwrap_or("");
                            if let Ok(n) = first.parse::<u64>() {
                                port = json!(n);
                            }
                        }
                    }
                    entry.insert(
                        "inbounds".into(),
                        json!([{"tag":"hy2-official","protocol":"hysteria2","port":port}]),
                    );
                    entry.insert(
                        "has_acl".into(),
                        json!(text.lines().any(|l| l.starts_with("acl:"))),
                    );
                } else {
                    match jsonc::parse_jsonc(&text) {
                        Ok(v) => {
                            if *core == "shadowsocks" {
                                entry.insert(
                                    "inbounds".into(),
                                    json!([{
                                        "tag": "ss",
                                        "protocol": "shadowsocks",
                                        "port": v.get("server_port").cloned().unwrap_or(Value::Null),
                                        "method": v.get("method").cloned().unwrap_or(Value::Null),
                                    }]),
                                );
                                entry.insert("has_acl".into(), json!(v.get("acl").is_some()));
                            } else {
                                entry.insert(
                                    "inbounds".into(),
                                    Value::Array(inbound_summary(&v, core)),
                                );
                            }
                            entry.insert(
                                "unknown_top_keys".into(),
                                json!(jsonc::unknown_keys(
                                    &v,
                                    &[
                                        "log",
                                        "api",
                                        "dns",
                                        "routing",
                                        "inbounds",
                                        "outbounds",
                                        "route",
                                        "experimental",
                                        "server",
                                        "server_port",
                                        "method",
                                        "acl",
                                        "mode",
                                        "timeout",
                                    ],
                                )),
                            );
                        }
                        Err(e) => {
                            problems.push(format!("{rel}: {e}"));
                            entry.insert("parse_error".into(), json!(e));
                        }
                    }
                }
            }
            Ok(None) => {
                entry.insert("present".into(), json!(false));
                entry.insert("inbounds".into(), json!([]));
            }
            Err(e) => {
                entry.insert("present".into(), json!(true));
                entry.insert("parse_error".into(), json!(e));
            }
        }
        out.push(Value::Object(entry));
    }
    out
}

fn cert_summaries(
    root: &File,
    fs_root_file: Option<&File>,
    opts: &LoadOpts,
    problems: &mut Vec<String>,
) -> Vec<Value> {
    // Real certificate locations under fs_root. Private keys
    // (*key*.pem) are never parsed as certificates.
    let mut out = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    if let Some(f) = fs_root_file {
        for dir in [
            "etc/hysteria",
            "usr/local/etc/xray",
            "etc/sing-box",
            "etc/shadowsocks",
            "etc/ddr/certs",
        ] {
            let Ok(names) = safe_open::list_under(f, dir, opts.force_fallback) else {
                continue;
            };
            for name in names {
                if !(name.ends_with(".crt") || name.ends_with(".pem"))
                    || name.to_ascii_lowercase().contains("key")
                {
                    continue;
                }
                let rel = format!("{dir}/{name}");
                if seen.contains(&rel) {
                    continue;
                }
                seen.push(rel.clone());
                match read_opt(f, &rel, 1 << 20, opts.force_fallback) {
                    Ok(Some((bytes, _, _))) => {
                        let days = cert::cert_days_remaining(&bytes, opts.now_epoch);
                        if days.is_none() {
                            problems.push(format!("/{rel}: cannot parse certificate validity"));
                        }
                        out.push(json!({
                            "file": format!("/{rel}"),
                            "days_remaining": days,
                            "expiring_soon": days.map(|d| d < 14),
                        }));
                    }
                    Ok(None) => {}
                    Err(e) => problems.push(e),
                }
            }
        }
    }
    // Legacy shadow-sample layout: non-production only, and only
    // when no real certificate was found.
    if out.is_empty() && opts.fs_root != Path::new("/") {
        if let Ok(names) = safe_open::list_under(root, "certs", opts.force_fallback) {
            for name in names {
                if !(name.ends_with(".crt") || name.ends_with(".pem")) {
                    continue;
                }
                match read_opt(root, &format!("certs/{name}"), 1 << 20, opts.force_fallback) {
                    Ok(Some((bytes, _, _))) => {
                        let days = cert::cert_days_remaining(&bytes, opts.now_epoch);
                        if days.is_none() {
                            problems
                                .push(format!("certs/{name}: cannot parse certificate validity"));
                        }
                        out.push(json!({
                            "file": format!("certs/{name}"),
                            "days_remaining": days,
                            "expiring_soon": days.map(|d| d < 14),
                        }));
                    }
                    Ok(None) => {}
                    Err(e) => problems.push(e),
                }
            }
        }
    }
    out
}

impl State {
    pub fn inspect_json(&self) -> Value {
        let env_public: Map<String, Value> = self
            .env
            .values
            .iter()
            .map(|(k, v)| {
                let shown = if envfile::is_secret_key(k) {
                    if v.is_empty() {
                        Value::String(String::new())
                    } else {
                        Value::String("<redacted>".into())
                    }
                } else {
                    Value::String(v.clone())
                };
                (k.clone(), shown)
            })
            .collect();
        let routing_rules = self
            .routing
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        json!({
            "shadow": true,
            "read_only": true,
            "build": BUILD,
            "build_epoch": BUILD_EPOCH,
            "state_dir": self.root_display,
            "fs_root": self.fs_root_display,
            "open_method": self.open_method,
            "env": {
                "present": self.env_present,
                "valid": self.env_problems.is_empty(),
                "problems": self.env_problems,
                "values": env_public,
            },
            "cn_block": {
                "policy_present": self.policy_present,
                "enabled": self.cn_block_enabled(),
                "state": self.cn_block_state(),
                "whitelist_tier": self.whitelist_tier(),
                "whitelist_enabled": self.whitelist_tier() != "off",
                "suggested_enabled": self.whitelist_tier() == "full",
                "block_hktwmo": self.policy_bool("block_hktwmo", false),
                "ip_merge_apnic": self.policy_bool("ip_merge_apnic", true),
                "optional_packs": self.policy.get("optional_packs").cloned().unwrap_or(json!([])),
                "problems": self.policy_problems,
                "unknown_keys": self.policy_unknown,
            },
            "specified_ip": {
                "ss_whitelist_ip": self.env.get("SS_WHITELIST_IP"),
                "note": "firewall rule state is not inspected by the Phase3A shadow",
            },
            "routing": {
                "present": self.routing_present,
                "rules": routing_rules,
                "presets": self.routing.get("presets").cloned().unwrap_or(Value::Null),
                "problems": self.routing_problems,
            },
            "registry": {
                "rows": self.registry_rows.len(),
                "problems": self.registry_problems,
            },
            "users": self.users,
            "users_problems": self.users_problems,
            "cores": self.cores,
            "certificates": self.certs,
            "problems": self.problems,
        })
    }
}

#[cfg(test)]
mod n31_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fs_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-n31-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("usr/local/bin")).unwrap();
        dir
    }

    fn write_bin(root: &Path, name: &str, body: &str) {
        let p = root.join("usr/local/bin").join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn probe_refuses_planted_script_binary() {
        // N-23: a script planted at the core path is never
        // executed by a read-only status probe, however
        // convincing its version output would be.
        let root = fs_root("drain");
        write_bin(&root, "xray", "#!/bin/sh\necho 'Xray 26.11.9 (test)'\n");
        assert_eq!(probe_binary_version(&root, "xray", "xray"), None);
        // Group/other-writable ELF is refused too.
        let elf = root.join("usr/local/bin/xray");
        std::fs::write(&elf, b"\x7fELF-not-a-real-binary").unwrap();
        std::fs::set_permissions(&elf, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(probe_binary_version(&root, "xray", "xray"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_refuses_symlinked_binary_and_ancestor() {
        // Symlinked binary: never executed through.
        let root = fs_root("linkbin");
        let outside = root.join("outside-xray");
        std::fs::write(&outside, "#!/bin/sh\necho 'Xray 99.99.99'\n").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("usr/local/bin/xray")).unwrap();
        assert_eq!(probe_binary_version(&root, "xray", "xray"), None);
        let _ = std::fs::remove_dir_all(&root);

        // Symlinked ancestor (usr/local/bin -> elsewhere): refused
        // even though the binary at the end is a real executable.
        let root = fs_root("linkdir");
        let real_bin = root.join("real-bin");
        std::fs::create_dir_all(&real_bin).unwrap();
        let p = real_bin.join("xray");
        std::fs::write(&p, "#!/bin/sh\necho 'Xray 99.99.99'\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(root.join("usr/local/bin")).unwrap();
        std::os::unix::fs::symlink(&real_bin, root.join("usr/local/bin")).unwrap();
        assert_eq!(probe_binary_version(&root, "xray", "xray"), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
