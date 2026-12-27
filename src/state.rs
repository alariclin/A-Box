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
            // B-C25: exactly 3 parts (a 4-part run is an IP),
            // first component not a calendar year (a date), and
            // overflow continues the scan instead of giving up.
            if parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6) {
                if let (Ok(a), Ok(b), Ok(c)) = (
                    parts[0].parse::<u64>(),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                ) {
                    if a < 1900 {
                        return Some((a, b, c));
                    }
                }
            }
            // Skip the whole digit/dot run: rescanning inside
            // an IP/date finds a spurious 3-part tail.
            i = if j > start + 1 { j } else { start + 1 };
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
        // L5: ELOOP/EXDEV are symlink / cross-mount attack
        // signals from the nofollow opener, not ordinary I/O
        // noise; label them so the problem report distinguishes
        // a planted link from a plain read failure.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::EXDEV)) => Err(
            format!("{rel}: security problem (symlink/cross-mount refused): {e}"),
        ),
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
        Err(e) => {
            // v207: read_opt maps NotFound to Ok(None), so Err is
            // an existing but inaccessible/oversized/non-regular
            // .env -- present, not absent.
            env_present = true;
            env_problems.push(e);
        }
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
            // Strict UTF-8 (ds109): lossy replacement silently
            // rewrites a corrupt registry into a parseable one.
            let text = match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => {
                    registry_problems.push(".managed-core-files.tsv is not valid UTF-8".into());
                    String::new()
                }
            };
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
    // ds109: only NotFound means "no users"; a permission/I/O
    // error must surface, not read as 0 users with no problems.
    let user_names = match safe_open::list_under(&root, "users.d", opts.force_fallback) {
        Ok(names) => names,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            users_problems.push(format!("users.d: {e}"));
            Vec::new()
        }
    };
    {
        let mut names = user_names;
        if names.len() > 1000 {
            users_problems.push(format!(
                "users.d has {} entries; only first 1000 inspected",
                names.len()
            ));
            names.truncate(1000);
        }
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
                    let text = match String::from_utf8(bytes) {
                        Ok(t) => t,
                        Err(_) => {
                            users_problems.push(format!("users.d/{name} is not valid UTF-8"));
                            continue;
                        }
                    };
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
            // Strict UTF-8 (ds109): a bad byte inside a JSON
            // string lossy-decodes to U+FFFD and still parses,
            // so a corrupt policy read as true/false instead of
            // unknown. Encoding error is a problem, full stop.
            let text = match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(_) => {
                    return (
                        true,
                        Value::Null,
                        vec![format!("{rel} is not valid UTF-8")],
                        Vec::new(),
                    )
                }
            };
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
/// Open `<fs_root>/usr/local/bin/<bin>` pinned by fd (ds109):
/// every ancestor is opened `openat(O_NOFOLLOW|O_DIRECTORY)`
/// relative to the previous fd and fstat-checked (real dir,
/// root-owned in production or root/invoking-user in a
/// sandbox; ancestor writability is not refused -- Debian
/// ships /usr/local group-writable 2775, and the fd pin plus
/// the binary owner check already defeat a rename swap: a
/// planted replacement is not root-owned), and the binary is
/// opened `O_NOFOLLOW` and fstat/ELF-checked on that same fd.
/// The caller execs `/proc/self/fd/<fd>`, so a rename/symlink
/// swap after the checks cannot substitute another file --
/// the fd pins the exact inode that was validated.
fn open_pinned_binary(fs_root: &Path, bin: &str) -> Option<File> {
    use std::ffi::CString;
    use std::io::{Read as _, Seek as _};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let prod = fs_root == Path::new("/");
    let euid = unsafe { libc::geteuid() };
    let owner_ok = |uid: u32| uid == 0 || (!prod && uid == euid);
    let fstat = |fd: i32| -> Option<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return None;
        }
        Some(st)
    };
    // fs_root itself is the operator-chosen root ("/" in
    // production, a sandbox dir in tests) and is not
    // second-guessed for symlink-ness; everything under it is.
    let c = CString::new(fs_root.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut cur = unsafe { File::from_raw_fd(fd) };
    for comp in ["usr", "local", "bin"] {
        let c = CString::new(comp).ok()?;
        let fd = unsafe {
            libc::openat(
                cur.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        cur = unsafe { File::from_raw_fd(fd) };
        let st = fstat(cur.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || !owner_ok(st.st_uid) {
            return None;
        }
    }
    let c = CString::new(bin).ok()?;
    let fd = unsafe {
        libc::openat(
            cur.as_raw_fd(),
            c.as_ptr(),
            // v207: O_NONBLOCK so a planted FIFO cannot hang the
            // open before the regular-file check rejects it.
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let st = fstat(file.as_raw_fd())?;
    // N-23: only a real ELF binary, executable, not
    // group/other-writable, acceptably owned, is executed; a
    // script or writable/foreign-owned file reports no version.
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_mode & 0o111 == 0
        || st.st_mode & 0o022 != 0
        || !owner_ok(st.st_uid)
    {
        return None;
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    if &magic != b"\x7fELF" {
        return None;
    }
    file.seek(std::io::SeekFrom::Start(0)).ok()?;
    Some(file)
}

/// Reader thread for one probe pipe (ds109): non-blocking reads
/// so the thread always observes `cancel` and can be joined --
/// a grandchild inheriting the pipe and staying silent must
/// not leak the thread/fd. Forwarding is budget-capped across
/// both streams (`forwarded` never lets more than the retain
/// cap plus one chunk into the bounded channel), excess output
/// is read and dropped, and a full channel drops rather than
/// blocks. Spawn failure is an error, never a panic.
fn spawn_probe_reader(
    pipe: Box<dyn std::io::Read + Send>,
    pipe_fd: i32,
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    forwarded: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    cap: usize,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::sync::atomic::Ordering;
    // O_NONBLOCK on the read end; the child's write end is a
    // separate file description and is unaffected.
    let flags = unsafe { libc::fcntl(pipe_fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(pipe_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    std::thread::Builder::new().spawn(move || {
        let mut pipe = pipe;
        let mut buf = [0u8; 8192];
        let mut pending: Vec<u8> = Vec::new();
        let mut pending_since = std::time::Instant::now();
        let flush = |pending: &mut Vec<u8>| {
            if pending.is_empty() {
                return;
            }
            // Budget: stop forwarding once the retain cap has
            // been sent; the rest is drained and dropped.
            if forwarded.fetch_add(pending.len(), Ordering::Relaxed) < cap {
                // Bounded channel: drop on full instead of
                // blocking past cancel.
                let _ = tx.try_send(std::mem::take(pending));
            } else {
                pending.clear();
            }
        };
        loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if pending.is_empty() {
                        pending_since = std::time::Instant::now();
                    }
                    pending.extend_from_slice(&buf[..n]);
                    if pending.len() >= 4096 {
                        flush(&mut pending);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if !pending.is_empty()
                        && pending_since.elapsed() >= std::time::Duration::from_millis(50)
                    {
                        flush(&mut pending);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if !cancel.load(Ordering::Relaxed) {
            flush(&mut pending);
        }
    })
}

/// Dialect of the xray binary installed under `root`
/// (safe pinned-fd version probe; absent = Legacy, v227).
pub fn xray_dialect_at(root: &Path) -> crate::cnblock::XrayDialect {
    crate::cnblock::xray_dialect_for_version(probe_binary_version(root, "xray", "xray").as_deref())
}

pub(crate) fn probe_binary_version(fs_root: &Path, core: &str, bin: &str) -> Option<String> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    // N31/N-23 checks happen on the pinned fd; exec goes
    // through /proc/self/fd/<fd> (CLOEXEC cleared in the child
    // via pre_exec) so the validated inode is what runs.
    let pinned = open_pinned_binary(fs_root, bin)?;
    // v207: dup to >=3 -- if a std descriptor was closed before
    // the open, the pinned fd can be 0/1/2 and child stdio setup
    // would overwrite it, exec'ing the wrong file.
    let dup_fd = unsafe { libc::fcntl(pinned.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup_fd < 0 {
        return None;
    }
    let pinned = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let pinned_fd = pinned.as_raw_fd();
    let prog = format!("/proc/self/fd/{pinned_fd}");
    let arg_sets: &[&[&str]] = if core == "shadowsocks" {
        &[&["--version"], &["-V"], &["version"]]
    } else {
        &[&["version"], &["--version"], &["-version"]]
    };
    const RETAIN_CAP: usize = 128 * 1024;
    for args in arg_sets {
        let mut cmd = crate::safe_open::hardened_command(&prog);
        cmd.args(*args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // Own process group: timeout killpg reaches
            // grandchildren holding the pipes too (H-04 shape).
            .process_group(0);
        unsafe {
            cmd.pre_exec(move || {
                let flags = libc::fcntl(pinned_fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(pinned_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().ok()?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        let forwarded = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        let mut spawn_failed = false;
        for pipe in [
            child.stdout.take().map(|p| {
                let fd = p.as_raw_fd();
                (Box::new(p) as Box<dyn std::io::Read + Send>, fd)
            }),
            child.stderr.take().map(|p| {
                let fd = p.as_raw_fd();
                (Box::new(p) as Box<dyn std::io::Read + Send>, fd)
            }),
        ]
        .into_iter()
        .flatten()
        {
            match spawn_probe_reader(
                pipe.0,
                pipe.1,
                tx.clone(),
                Arc::clone(&forwarded),
                Arc::clone(&cancel),
                RETAIN_CAP,
            ) {
                Ok(h) => readers.push(h),
                Err(_) => spawn_failed = true,
            }
        }
        drop(tx);
        if spawn_failed {
            unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            cancel.store(true, Ordering::Relaxed);
            for h in readers {
                let _ = h.join();
            }
            return None;
        }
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
                    // Kill the whole group before reaping: the
                    // un-reaped child pins the pgid against reuse.
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
                Err(_) => {
                    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        // N-60: a non-zero exit (glibc/loader error printing a
        // version-looking string) is not a version.
        let mut found = None;
        if status.is_some_and(|st| st.success()) {
            // Collect the tail the readers already pulled from
            // the pipes; one idle grace at most, never a hang.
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
            // Probe stdout is not a file: lossy decode for the
            // version grep is intended here.
            let text = String::from_utf8_lossy(&retained);
            if let Some((a, b, c)) = parse_version(&text) {
                found = Some(format!("{a}.{b}.{c}"));
            }
        }
        // Always cancel + join: no detached reader threads or
        // pipe fds survive the probe, even if a grandchild
        // still holds a pipe open.
        cancel.store(true, Ordering::Relaxed);
        for h in readers {
            let _ = h.join();
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Anchor port of the top-level `listen:` in a hysteria
/// config.yaml: `Ok(None)` when absent (caller defaults),
/// `Err` when present but empty/non-numeric/out of
/// 1..=65535 or a reversed hopping range (ds109). Quoted
/// values, trailing comments, `host:port`, `[::]:port`,
/// `:port,range` and `:start-end` hopping are accepted,
/// mirroring health::hy2_listen_ports plus range anchors.
fn hy2_listen_port(text: &str) -> Result<Option<u16>, String> {
    let mut found: Option<u16> = None;
    // R11-1: any legal document shape; scalar decode covers
    // quoted/escaped/tag/anchor values and trailing comments.
    for rest in crate::domain::yaml_top_values(text, "listen") {
        let rest = crate::domain::yaml_scalar_value(&rest);
        if rest
            .chars()
            .any(|c| !c.is_ascii_graphic() && !crate::domain::yaml_ws(c))
        {
            continue;
        }
        let rest = rest.as_str();
        let bad = || format!("invalid listen value: {rest:?}");
        // `:443,20000-30000` hopping: every comma segment is a
        // port or port range; the anchor is the first segment's
        // first port. An invalid hopping segment is as much a
        // parse error as an invalid anchor.
        let mut anchor_port: Option<u16> = None;
        for (i, seg) in rest.split(',').enumerate() {
            let seg = crate::domain::yaml_trim(seg).trim_matches(|c| c == '"' || c == '\'');
            let tail = if i == 0 {
                crate::domain::yaml_trim(seg.rsplit(':').next().unwrap_or(""))
            } else {
                seg
            };
            let mut parts = tail.split('-');
            let first: u32 = parts
                .next()
                .map(crate::domain::yaml_trim)
                .unwrap_or("")
                .parse()
                .map_err(|_| bad())?;
            if !(1..=65535).contains(&first) {
                return Err(bad());
            }
            if let Some(second) = parts.next() {
                let second: u32 = crate::domain::yaml_trim(second)
                    .parse()
                    .map_err(|_| bad())?;
                if !(1..=65535).contains(&second) || second < first {
                    return Err(bad());
                }
            }
            if parts.next().is_some() {
                return Err(bad());
            }
            if anchor_port.is_none() {
                anchor_port = Some(first as u16);
            }
        }
        found = anchor_port;
    }
    Ok(found)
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
                // Strict UTF-8 (ds109 sweep): a corrupt pin is
                // no pin, not a lossy-rewritten string.
                let s = match String::from_utf8(bytes) {
                    Ok(t) => {
                        let t = t.trim().to_string();
                        if t.chars().any(|c| c.is_whitespace()) {
                            // "abc def" is a corrupt pin, not "abcdef".
                            problems.push(format!(
                                "core-history/{core}.pin contains internal whitespace"
                            ));
                            String::new()
                        } else {
                            t
                        }
                    }
                    Err(_) => {
                        problems.push(format!("core-history/{core}.pin is not valid UTF-8"));
                        String::new()
                    }
                };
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
                // Strict UTF-8 (ds109): a corrupt core config is
                // a parse error, not a lossy-rewritten summary.
                let text = match String::from_utf8(bytes) {
                    Ok(t) => t,
                    Err(_) => {
                        let e = format!("{rel} is not valid UTF-8");
                        problems.push(e.clone());
                        entry.insert("parse_error".into(), json!(e));
                        entry.insert("inbounds".into(), json!([]));
                        out.push(Value::Object(entry));
                        continue;
                    }
                };
                if *kind == "yaml" {
                    // Top-level listen: :PORT. An explicitly
                    // present but invalid listen value is a
                    // parse error (ds109), never silently the
                    // 443 default or an out-of-range port; only
                    // an absent listen defaults to 443.
                    let (port, listen_err) = match hy2_listen_port(&text) {
                        Ok(Some(n)) => (json!(n), None),
                        Ok(None) => (json!(443), None),
                        Err(e) => (Value::Null, Some(e)),
                    };
                    if let Some(e) = listen_err {
                        problems.push(format!("{rel}: {e}"));
                        entry.insert("parse_error".into(), json!(e));
                    }
                    entry.insert(
                        "inbounds".into(),
                        json!([{"tag":"hy2-official","protocol":"hysteria2","port":port}]),
                    );
                    entry.insert(
                        "has_acl".into(),
                        json!(crate::domain::yaml_has_top_key(&text, "acl")),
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
                // v207: aggregate problems too, like parse errors.
                problems.push(format!("{rel}: {e}"));
                entry.insert("present".into(), json!(true));
                entry.insert("parse_error".into(), json!(e));
            }
        }
        out.push(Value::Object(entry));
    }
    out
}

/// Certificate filename filter shared by the real and
/// sample-fallback branches (ds109): private keys
/// (`*key*.pem`, any case) are never parsed as certificates.
fn is_cert_name(name: &str) -> bool {
    // B-C25: structural, not substring: monkey.pem is a cert
    // candidate, private.pem / server_key.pem are keys.
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".crt") || lower.ends_with(".pem")) {
        return false;
    }
    let stem = lower
        .strip_suffix(".crt")
        .or_else(|| lower.strip_suffix(".pem"))
        .unwrap_or(&lower);
    !(stem == "key"
        || stem == "private"
        || stem.ends_with("_key")
        || stem.ends_with("-key")
        || stem.ends_with(".key")
        || stem.contains("private_key")
        || stem.contains("privatekey"))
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
    // ds109: a real cert dir that cannot be enumerated
    // (permission/I/O, not merely absent) is a problem and
    // blocks the sample fallback, which would otherwise mask
    // the unreadable real directory.
    let mut enum_failed = false;
    if let Some(f) = fs_root_file {
        for dir in [
            "etc/hysteria",
            "usr/local/etc/xray",
            "etc/sing-box",
            "etc/shadowsocks",
            "etc/ddr/certs",
        ] {
            let names = match safe_open::list_under(f, dir, opts.force_fallback) {
                Ok(names) => names,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    enum_failed = true;
                    problems.push(format!("/{dir}: {e}"));
                    continue;
                }
            };
            if names.len() > 1000 {
                problems.push(format!(
                    "/{dir} has {} entries; only first 1000 inspected",
                    names.len()
                ));
            }
            for name in names.into_iter().take(1000) {
                if !is_cert_name(&name) {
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
    if out.is_empty() && !enum_failed && opts.fs_root != Path::new("/") {
        let sample_names = match safe_open::list_under(root, "certs", opts.force_fallback) {
            Ok(names) => names,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                problems.push(format!("certs: {e}"));
                Vec::new()
            }
        };
        {
            let names = sample_names;
            for name in names {
                if !is_cert_name(&name) {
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
        fn redact(v: &Value) -> Value {
            match v {
                Value::String(s) => Value::String(
                    s.chars()
                        .map(|c| {
                            if c.is_control()
                                || matches!(c, '\u{202a}'..='\u{202e}'
                                    | '\u{2066}'..='\u{2069}' | '\u{200e}'
                                    | '\u{200f}' | '\u{feff}')
                            {
                                ' '
                            } else {
                                c
                            }
                        })
                        .collect::<String>()
                        .split(' ')
                        .map(|tok| {
                            if let Some((scheme, rest)) = tok.split_once("://") {
                                if let Some((_, host)) = rest.rsplit_once('@') {
                                    return format!("{scheme}://***@{host}");
                                }
                            }
                            tok.to_string()
                        })
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
                Value::Object(m) => Value::Object(
                    m.iter()
                        .map(|(k, val)| {
                            let val = if envfile::is_secret_key(k)
                                && val.as_str().is_some_and(|s| !s.is_empty())
                            {
                                Value::String("<redacted>".into())
                            } else {
                                redact(val)
                            };
                            (k.clone(), val)
                        })
                        .collect(),
                ),
                other => other.clone(),
            }
        }
        redact(&json!({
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
        }))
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
    #[test]
    fn v207_probe_fifo_binary_does_not_hang() {
        let root = fs_root("fifo");
        let bin = root.join("usr/local/bin/xray");
        let c = std::ffi::CString::new(bin.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o755) }, 0);
        // Would block forever pre-v207 (no O_NONBLOCK).
        assert_eq!(probe_binary_version(&root, "xray", "xray"), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod ds109_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-ds109-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn load_at(root: &Path, fs_root: &Path) -> State {
        load(
            root,
            &LoadOpts {
                force_fallback: false,
                allow_nonroot_state: true,
                now_epoch: 0,
                fs_root: fs_root.to_path_buf(),
            },
        )
        .unwrap()
    }

    #[test]
    fn invalid_utf8_policy_is_unknown_not_true() {
        let root = tmp("policy");
        let fs = tmp("policy-fs");
        std::fs::write(
            root.join(".cn-block-policy.json"),
            b"{\"version\":1,\"cn_block\":true,\"source\":\"\xff\"}",
        )
        .unwrap();
        let st = load_at(&root, &fs);
        assert_eq!(st.cn_block_state(), "unknown");
        assert!(!st.policy_problems.is_empty());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn invalid_utf8_users_registry_and_core_config_reported() {
        let root = tmp("utf8");
        let fs = tmp("utf8-fs");
        std::fs::create_dir_all(root.join("users.d")).unwrap();
        std::fs::write(root.join("users.d/a.json"), b"{\"core\":\"x\xff\"}").unwrap();
        std::fs::write(root.join(".managed-core-files.tsv"), b"row\xff\n").unwrap();
        std::fs::create_dir_all(fs.join("etc/hysteria")).unwrap();
        std::fs::write(
            fs.join("etc/hysteria/config.yaml"),
            b"listen: :8443\nnote: \xff\n",
        )
        .unwrap();
        let st = load_at(&root, &fs);
        assert!(
            !st.users_problems.is_empty(),
            "users: {:?}",
            st.users_problems
        );
        assert!(!st.registry_problems.is_empty());
        let hy = st.cores.iter().find(|c| c["core"] == "hysteria").unwrap();
        assert!(hy.get("parse_error").is_some(), "hy: {hy}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn hy2_invalid_listen_not_silently_443() {
        for (tag, yaml) in [
            ("big", "listen: :99999\n"),
            ("nan", "listen: abc\n"),
            ("zero", "listen: :0\n"),
            ("hopbad", "listen: :443,abc\n"),
            ("hoprev", "listen: :443,25000-20000\n"),
        ] {
            let root = tmp(tag);
            let fs = tmp(&format!("{tag}-fs"));
            std::fs::create_dir_all(fs.join("etc/hysteria")).unwrap();
            std::fs::write(fs.join("etc/hysteria/config.yaml"), yaml).unwrap();
            let st = load_at(&root, &fs);
            let hy = st.cores.iter().find(|c| c["core"] == "hysteria").unwrap();
            assert!(hy.get("parse_error").is_some(), "{tag}: {hy}");
            assert_eq!(hy["inbounds"][0]["port"], Value::Null, "{tag}: {hy}");
            let _ = std::fs::remove_dir_all(&root);
            let _ = std::fs::remove_dir_all(&fs);
        }
        // Valid hopping range and absent listen keep working.
        let root = tmp("hop");
        let fs = tmp("hop-fs");
        std::fs::create_dir_all(fs.join("etc/hysteria")).unwrap();
        std::fs::write(
            fs.join("etc/hysteria/config.yaml"),
            "listen: :20000-25000\n",
        )
        .unwrap();
        let st = load_at(&root, &fs);
        let hy = st.cores.iter().find(|c| c["core"] == "hysteria").unwrap();
        assert_eq!(hy["inbounds"][0]["port"], json!(20000));
        assert!(hy.get("parse_error").is_none());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn users_d_not_a_directory_reported() {
        let root = tmp("usersd");
        let fs = tmp("usersd-fs");
        std::fs::write(root.join("users.d"), "not a dir").unwrap();
        let st = load_at(&root, &fs);
        assert!(!st.users_problems.is_empty());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn cert_dir_error_blocks_sample_fallback() {
        let root = tmp("certdir");
        let fs = tmp("certdir-fs");
        std::fs::create_dir_all(fs.join("etc")).unwrap();
        std::fs::write(fs.join("etc/hysteria"), "not a dir").unwrap();
        std::fs::create_dir_all(root.join("certs")).unwrap();
        std::fs::write(root.join("certs/sample.pem"), "garbage").unwrap();
        let st = load_at(&root, &fs);
        assert!(st.certs.is_empty(), "certs: {:?}", st.certs);
        assert!(
            st.problems.iter().any(|p| p.contains("etc/hysteria")),
            "{:?}",
            st.problems
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn sample_fallback_excludes_private_keys() {
        let root = tmp("keypem");
        let fs = tmp("keypem-fs");
        std::fs::create_dir_all(root.join("certs")).unwrap();
        std::fs::write(root.join("certs/key.pem"), "garbage").unwrap();
        std::fs::write(root.join("certs/foo-KEY.pem"), "garbage").unwrap();
        let st = load_at(&root, &fs);
        assert!(st.certs.is_empty(), "certs: {:?}", st.certs);
        assert!(
            !st.problems.iter().any(|p| p.contains("certs/")),
            "{:?}",
            st.problems
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&fs);
    }

    #[test]
    fn probe_real_elf_ok_even_with_writable_ancestor() {
        let curl = Path::new("/usr/bin/curl");
        if !curl.exists() {
            return;
        }
        let root = tmp("probe");
        std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();
        // Ancestors must not be group/other-writable (the test
        // harness umask may create them 0770).
        for d in ["usr", "usr/local", "usr/local/bin"] {
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let dst = root.join("usr/local/bin/xray");
        std::fs::copy(curl, &dst).unwrap();
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(probe_binary_version(&root, "xray", "xray").is_some());
        // Group/other-writable ancestor (Debian /usr/local is
        // 2775): still probes -- the exec runs the pinned fd,
        // and a rename-swapped replacement would fail the
        // binary owner check.
        std::fs::set_permissions(
            root.join("usr/local/bin"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(probe_binary_version(&root, "xray", "xray").is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_reader_cancel_joins_and_forwarding_is_capped() {
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        // Grandchild inherits stdout and stays silent: cancel
        // must let the reader thread exit and join promptly.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = child.stdout.take().unwrap();
        let fd = pipe.as_raw_fd();
        let (tx, _rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        let cancel = Arc::new(AtomicBool::new(false));
        let h = spawn_probe_reader(
            Box::new(pipe),
            fd,
            tx,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&cancel),
            128 * 1024,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let t = std::time::Instant::now();
        cancel.store(true, Ordering::Relaxed);
        h.join().unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        let _ = child.kill();
        let _ = child.wait();

        // Flood: forwarded bytes into the channel stay within
        // cap + one chunk however much the child prints.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "head -c 2000000 /dev/zero"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = child.stdout.take().unwrap();
        let fd = pipe.as_raw_fd();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
        let cancel = Arc::new(AtomicBool::new(false));
        let h = spawn_probe_reader(
            Box::new(pipe),
            fd,
            tx,
            Arc::new(AtomicUsize::new(0)),
            Arc::clone(&cancel),
            128 * 1024,
        )
        .unwrap();
        // Deliberately do not drain until the child is done:
        // the queue itself must stay bounded.
        let _ = child.wait();
        h.join().unwrap();
        let mut total = 0usize;
        while let Ok(chunk) = rx.try_recv() {
            total += chunk.len();
        }
        assert!(total <= 128 * 1024 + 8192, "forwarded {total}");
    }
}

#[cfg(test)]
mod sweep_v210_b_state {
    use super::*;
    #[test]
    fn version_and_cert_name() {
        assert_eq!(parse_version("Xray 26.11.9 (go1.25)"), Some((26, 11, 9)));
        assert_eq!(parse_version("built 2026.12.25 ver 1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("addr 203.0.113.7 only"), None);
        assert!(is_cert_name("monkey.pem"));
        assert!(!is_cert_name("private.pem"));
        assert!(!is_cert_name("server_key.pem"));
        assert!(is_cert_name("server.crt"));
    }
}
