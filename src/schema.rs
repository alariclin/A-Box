//! Phase5A shared-state schema interlock with the Bash baseline.
//!
//! Three files are the contract between Bash and Rust; both sides must
//! read/write them byte-compatibly or the other side fail-closes:
//! - `etc/ddr/.managed-core-files.tsv`: ownership manifest, rows
//!   `F|D<TAB><srv><TAB></abs/path><TAB><sha256|->`, sorted by
//!   (srv, path bytes), mode 0600, <=4MiB (Bash record_core_family_
//!   ownership / _manifest_rows_valid). Phase4 Rust wrote a 3-column
//!   `core<TAB>path<TAB>version` row here, which Bash rejects outright;
//!   this module is the fix, including migration of those legacy rows.
//! - `etc/ddr/.env`: KEY='value' lines, allowlisted keys (envfile.rs),
//!   lossless edit (apply::env_lossless_edit).
//! - `etc/ddr/.cn-block-policy.json`: version=1, source, whitelist
//!   array, updated_at plus policy switches (Bash cn_policy_merge).

use crate::cn_whitelist::{WHITELIST_ESSENTIAL, WHITELIST_SUGGESTED};
use crate::tx;
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const MANAGED_REL: &str = "etc/ddr/.managed-core-files.tsv";
pub const POLICY_REL: &str = "etc/ddr/.cn-block-policy.json";
pub const ENV_REL: &str = "etc/ddr/.env";
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Generated firewall artifacts (live.rs FwPlan files) and the SSH
/// trial rollback timer: runtime state a full uninstall must clean
/// even under --keep-state (the timer lives outside etc/ddr and
/// would otherwise keep firing after uninstall).
pub const FW_DIR_REL: &str = "etc/ddr/fw";
pub const TRIAL_TIMER_REL: &str = "etc/cron.d/abox-ssh-trial";

/// Existing runtime-cleanup paths under root, sorted: every direct
/// non-directory entry of etc/ddr/fw/* plus etc/cron.d/abox-ssh-trial
/// when present. A symlinked fw dir is never enumerated through.
pub fn runtime_cleanup_paths(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let fw = root.join(FW_DIR_REL);
    if fs::symlink_metadata(&fw)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
    {
        if let Ok(rd) = fs::read_dir(&fw) {
            for e in rd.flatten() {
                let is_dir = e
                    .file_type()
                    .map(|t| t.is_dir() && !t.is_symlink())
                    .unwrap_or(false);
                if !is_dir {
                    out.push(format!("{FW_DIR_REL}/{}", e.file_name().to_string_lossy()));
                }
            }
        }
    }
    if fs::symlink_metadata(root.join(TRIAL_TIMER_REL)).is_ok() {
        out.push(TRIAL_TIMER_REL.to_string());
    }
    out.sort();
    out
}
/// Services Bash records ownership for (core_family_paths).
pub const FAMILIES: &[&str] = &[
    "xray",
    "sing-box",
    "hysteria",
    "shadowsocks",
    "xray-latest",
    "cn-block",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Init {
    Systemd,
    OpenRc,
}

impl Init {
    pub fn parse(s: &str) -> io::Result<Init> {
        match s {
            "systemd" => Ok(Init::Systemd),
            "openrc" => Ok(Init::OpenRc),
            other => Err(invalid(format!("bad init {other} (systemd|openrc)"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Init::Systemd => "systemd",
            Init::OpenRc => "openrc",
        }
    }
    /// Detect from a root: production probes /run/systemd/system then
    /// OpenRC markers; a sandbox root is judged by what units exist
    /// (init.d without systemd units => OpenRC), defaulting to systemd
    /// (the majority install) when neither exists yet.
    pub fn detect(root: &Path) -> Init {
        if root == Path::new("/") {
            if Path::new("/run/systemd/system").is_dir() {
                return Init::Systemd;
            }
            // N-30: /etc/init.d exists on systemd hosts too
            // (sysvinit compat); only real OpenRC markers count.
            if Path::new("/sbin/openrc-run").exists() || Path::new("/run/openrc").is_dir() {
                return Init::OpenRc;
            }
            return Init::Systemd;
        }
        let has_systemd = root.join("etc/systemd/system").is_dir();
        let has_openrc = root.join("etc/init.d").is_dir();
        if has_openrc && !has_systemd {
            Init::OpenRc
        } else {
            Init::Systemd
        }
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Bash core_family_paths: logical absolute roots a family owns.
pub fn family_paths(srv: &str, init: Init) -> io::Result<Vec<&'static str>> {
    let mut v: Vec<&'static str> = match srv {
        "xray" => vec![
            "/usr/local/bin/xray",
            "/usr/local/etc/xray",
            "/usr/local/share/xray",
        ],
        "sing-box" => vec!["/usr/local/bin/sing-box", "/etc/sing-box"],
        "hysteria" => vec!["/usr/local/bin/hysteria", "/etc/hysteria"],
        "shadowsocks" => vec!["/usr/local/bin/ssserver", "/etc/shadowsocks"],
        "xray-latest" => vec!["/usr/local/bin/xray-latest", "/etc/ddr/xray-latest"],
        // Derived blacklist artifacts (abox-cn.json, ss-cn.acl, ...);
        // no unit of its own, so no init-family suffix below.
        "cn-block" => vec!["/etc/ddr/cn-block"],
        other => return Err(invalid(format!("unknown family {other}"))),
    };
    match (srv, init) {
        ("xray", Init::Systemd) => v.push("/etc/systemd/system/xray.service"),
        ("xray", Init::OpenRc) => v.extend(["/etc/init.d/xray", "/etc/conf.d/xray"]),
        ("sing-box", Init::Systemd) => v.push("/etc/systemd/system/sing-box.service"),
        ("sing-box", Init::OpenRc) => v.extend(["/etc/init.d/sing-box", "/etc/conf.d/sing-box"]),
        ("hysteria", Init::Systemd) => v.push("/etc/systemd/system/hysteria.service"),
        ("hysteria", Init::OpenRc) => v.extend(["/etc/init.d/hysteria", "/etc/conf.d/hysteria"]),
        ("shadowsocks", Init::Systemd) => v.push("/etc/systemd/system/shadowsocks.service"),
        ("shadowsocks", Init::OpenRc) => {
            v.extend(["/etc/init.d/shadowsocks", "/etc/conf.d/shadowsocks"])
        }
        ("xray-latest", Init::Systemd) => v.push("/etc/systemd/system/xray-latest.service"),
        ("xray-latest", Init::OpenRc) => {
            v.extend(["/etc/init.d/xray-latest", "/etc/conf.d/xray-latest"])
        }
        ("cn-block", _) => {}
        _ => unreachable!(),
    }
    Ok(v)
}

/// Union of both init families (validation allow-set, Bash
/// core_family_paths_union).
pub fn family_paths_union(srv: &str) -> io::Result<Vec<&'static str>> {
    let mut v = family_paths(srv, Init::Systemd)?;
    for p in family_paths(srv, Init::OpenRc)? {
        if !v.contains(&p) {
            v.push(p);
        }
    }
    Ok(v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRow {
    pub kind: char, // 'F' | 'D'
    pub srv: String,
    pub path: String, // logical absolute
    pub hash: String, // sha256 hex for F, "-" for D
}

fn valid_logical_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() > 1
        && !p.contains(['\t', '\n', '\r', '\0'])
        && !p.split('/').any(|c| c == ".." || c == ".")
        && !p.ends_with('/')
}

/// Strict Bash row validation. Any deviation is an error: Bash
/// fail-closes on a malformed manifest, Rust must not be laxer.
pub fn parse_managed(text: &str) -> Result<Vec<ManagedRow>, String> {
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            return Err(format!("line {}: empty", i + 1));
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 4 {
            return Err(format!("line {}: {} columns (want 4)", i + 1, cols.len()));
        }
        let kind = match cols[0] {
            "F" => 'F',
            "D" => 'D',
            other => return Err(format!("line {}: bad kind {other:?}", i + 1)),
        };
        if !FAMILIES.contains(&cols[1]) {
            return Err(format!("line {}: unknown srv {:?}", i + 1, cols[1]));
        }
        if !valid_logical_path(cols[2]) {
            return Err(format!("line {}: bad path {:?}", i + 1, cols[2]));
        }
        // Path must belong to the family's union allow-set.
        let roots = family_paths_union(cols[1]).map_err(|e| e.to_string())?;
        if !roots
            .iter()
            .any(|r| cols[2] == *r || cols[2].starts_with(&format!("{r}/")))
        {
            return Err(format!(
                "line {}: path {} outside {} family",
                i + 1,
                cols[2],
                cols[1]
            ));
        }
        match kind {
            'F' => {
                if cols[3].len() != 64 || !cols[3].bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("line {}: F hash not sha256 hex", i + 1));
                }
            }
            _ => {
                if cols[3] != "-" {
                    return Err(format!("line {}: D hash must be '-'", i + 1));
                }
            }
        }
        let key = (kind, cols[1].to_string(), cols[2].to_string());
        if !seen.insert(key) {
            return Err(format!("line {}: duplicate row", i + 1));
        }
        rows.push(ManagedRow {
            kind,
            srv: cols[1].to_string(),
            path: cols[2].to_string(),
            hash: cols[3].to_ascii_lowercase(),
        });
    }
    Ok(rows)
}

/// Phase4 legacy row: `core<TAB>/path<TAB>version` (3 columns).
pub fn is_legacy_row(line: &str) -> bool {
    let cols: Vec<&str> = line.split('\t').collect();
    cols.len() == 3 && FAMILIES.contains(&cols[0]) && cols[1].starts_with('/')
}

/// Parse tolerating legacy rows: returns (strict rows, legacy lines).
/// Anything else malformed is still an error.
pub fn parse_managed_lenient(text: &str) -> Result<(Vec<ManagedRow>, Vec<String>), String> {
    let mut strict = String::new();
    let mut legacy = Vec::new();
    for line in text.lines() {
        if is_legacy_row(line) {
            legacy.push(line.to_string());
        } else {
            strict.push_str(line);
            strict.push('\n');
        }
    }
    Ok((parse_managed(&strict)?, legacy))
}

pub fn serialize_managed(rows: &[ManagedRow]) -> String {
    let mut sorted: Vec<&ManagedRow> = rows.iter().collect();
    sorted.sort_by(|a, b| {
        a.srv
            .cmp(&b.srv)
            .then_with(|| a.path.as_bytes().cmp(b.path.as_bytes()))
    });
    let mut out = String::new();
    for r in sorted {
        out.push_str(&format!("{}\t{}\t{}\t{}\n", r.kind, r.srv, r.path, r.hash));
    }
    out
}

pub fn load_managed(root: &Path) -> io::Result<(Vec<ManagedRow>, Vec<String>)> {
    // H-16: refuse a symlinked ancestor (etc/ or etc/ddr/) under
    // root, not just a symlinked leaf.
    {
        let mut cur = root.to_path_buf();
        for comp in ["etc", "ddr"] {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(invalid_data(format!(
                        "managed manifest ancestor is a symlink: {}",
                        cur.display()
                    )))
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok((Vec::new(), Vec::new()))
                }
                Err(e) => return Err(e),
            }
        }
    }
    let path = root.join(MANAGED_REL);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(invalid_data("managed manifest is not a regular file"));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(invalid_data("managed manifest >4MiB"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(invalid_data(format!(
            "managed manifest mode {:o} grants group/other (want 0600)",
            meta.mode() & 0o777
        )));
    }
    let text =
        crate::safe_open::read_capped_string_nofollow(&path, crate::safe_open::CAP_CONFIG_BYTES)?;
    parse_managed_lenient(&text).map_err(invalid_data)
}

fn write_managed(root: &Path, rows: &[ManagedRow]) -> io::Result<()> {
    let text = serialize_managed(rows);
    if text.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid_data("managed manifest would exceed 4MiB"));
    }
    tx::atomic_write(&root.join(MANAGED_REL), text.as_bytes(), 0o600)
}

fn walk_family(
    root: &Path,
    srv: &str,
    logical: &str,
    rows: &mut Vec<ManagedRow>,
) -> io::Result<()> {
    walk_family_depth(root, srv, logical, rows, 0)
}

fn walk_family_depth(
    root: &Path,
    srv: &str,
    logical: &str,
    rows: &mut Vec<ManagedRow>,
    depth: usize,
) -> io::Result<()> {
    // Bound recursion (deep/bind-mounted trees) and total rows.
    if depth > 32 || rows.len() > 100_000 {
        return Err(invalid_data(format!(
            "family tree too deep/large at {logical}"
        )));
    }
    if logical.contains(['\t', '\n', '\r']) {
        return Err(invalid_data(format!(
            "path with TSV separator: {logical:?}"
        )));
    }
    let abs: PathBuf = root.join(logical.trim_start_matches('/'));
    let meta = match fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(invalid_data(format!("symlink in family tree: {logical}")));
    }
    if meta.mode() & 0o002 != 0 {
        return Err(invalid_data(format!(
            "world-writable in family tree: {logical}"
        )));
    }
    if ft.is_file() {
        if meta.nlink() != 1 {
            return Err(invalid_data(format!(
                "hardlinked file in family tree: {logical}"
            )));
        }
        let data = crate::safe_open::read_capped(&abs, crate::safe_open::CAP_LARGE_BYTES)?;
        rows.push(ManagedRow {
            kind: 'F',
            srv: srv.to_string(),
            path: logical.to_string(),
            hash: tx::sha256_hex(&data),
        });
    } else if ft.is_dir() {
        rows.push(ManagedRow {
            kind: 'D',
            srv: srv.to_string(),
            path: logical.to_string(),
            hash: "-".into(),
        });
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(&abs)? {
            // Lossy names would record a path that is not the
            // file hashed (uninstall would target a wrong name).
            names.push(
                e?.file_name().into_string().map_err(|_| {
                    invalid_data(format!("non-UTF8 name in family tree: {logical}"))
                })?,
            );
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for name in names {
            walk_family_depth(root, srv, &format!("{logical}/{name}"), rows, depth + 1)?;
        }
    } else {
        return Err(invalid_data(format!(
            "special file in family tree: {logical}"
        )));
    }
    Ok(())
}

/// Record (or refresh) one family's ownership rows, preserving other
/// families' strict rows verbatim. Legacy Phase4 rows are dropped
/// (they were never valid Bash rows) and reported in the notes.
/// Returns human notes; the manifest is rewritten atomically 0600.
pub fn record_family(root: &Path, srv: &str, init: Init) -> io::Result<Vec<String>> {
    let (existing, legacy) = load_managed(root)?;
    let mut notes = Vec::new();
    for l in &legacy {
        notes.push(format!("dropped legacy Phase4 registry row: {l}"));
    }
    let mut rows: Vec<ManagedRow> = existing.into_iter().filter(|r| r.srv != srv).collect();
    let before = rows.len();
    for logical in family_paths(srv, init)? {
        walk_family(root, srv, logical, &mut rows)?;
    }
    notes.push(format!(
        "recorded {} row(s) for {srv} ({} other-family rows kept)",
        rows.len() - before,
        before
    ));
    write_managed(root, &rows)?;
    Ok(notes)
}

/// Record (or refresh) only the named logical paths under one
/// family, preserving every other row (including the same
/// family's). The hy2 self-signed cert pair lives under
/// /etc/hysteria even when sing-box serves hy2-in: recording the
/// whole hysteria family there would claim a foreign/native
/// config+unit+binary, recording nothing made uninstall --family
/// all refuse the whole run (Sydney 2026-12-14 bug 3). A named
/// directory records only the directory row, never its children.
pub fn record_specific_paths(
    root: &Path,
    srv: &str,
    logical_paths: &[&str],
) -> io::Result<Vec<String>> {
    let roots = family_paths_union(srv)?;
    for logical in logical_paths {
        let under = roots
            .iter()
            .any(|r| *logical == *r || logical.starts_with(&format!("{r}/")));
        if !under || logical.contains(['\t', '\n', '\r']) {
            return Err(invalid(format!(
                "specific path {logical} is not under a {srv} family root"
            )));
        }
    }
    let (existing, legacy) = load_managed(root)?;
    let mut notes = Vec::new();
    for l in &legacy {
        notes.push(format!("dropped legacy Phase4 registry row: {l}"));
    }
    let mut rows: Vec<ManagedRow> = existing
        .into_iter()
        .filter(|r| !(r.srv == srv && logical_paths.contains(&r.path.as_str())))
        .collect();
    let mut recorded = 0usize;
    for logical in logical_paths {
        let abs = root.join(logical.trim_start_matches('/'));
        let meta = match fs::symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(invalid_data(format!("symlink at specific path: {logical}")));
        }
        if meta.mode() & 0o002 != 0 {
            return Err(invalid_data(format!(
                "world-writable at specific path: {logical}"
            )));
        }
        if ft.is_dir() {
            rows.push(ManagedRow {
                kind: 'D',
                srv: srv.to_string(),
                path: logical.to_string(),
                hash: "-".into(),
            });
        } else if ft.is_file() {
            if meta.nlink() != 1 {
                return Err(invalid_data(format!(
                    "hardlinked file at specific path: {logical}"
                )));
            }
            let data = crate::safe_open::read_capped(&abs, crate::safe_open::CAP_LARGE_BYTES)?;
            rows.push(ManagedRow {
                kind: 'F',
                srv: srv.to_string(),
                path: logical.to_string(),
                hash: tx::sha256_hex(&data),
            });
        } else {
            return Err(invalid_data(format!(
                "special file at specific path: {logical}"
            )));
        }
        recorded += 1;
    }
    notes.push(format!(
        "recorded {recorded} specific row(s) for {srv} ({})",
        logical_paths.join(",")
    ));
    write_managed(root, &rows)?;
    Ok(notes)
}

/// Keep only `keep_paths` rows of one family, forgetting the rest
/// (uninstall deleted those files; preserved/drifted rows stay so
/// a later run can still prove ownership of what remains).
pub fn retain_family_rows(root: &Path, srv: &str, keep_paths: &[String]) -> io::Result<usize> {
    let (existing, _legacy) = load_managed(root)?;
    let kept: Vec<ManagedRow> = existing
        .iter()
        .filter(|r| r.srv != srv || keep_paths.contains(&r.path))
        .cloned()
        .collect();
    let removed = existing.len() - kept.len();
    if root.join(MANAGED_REL).exists() {
        write_managed(root, &kept)?;
    }
    Ok(removed)
}

/// Remove one family's rows (after uninstall deleted its files).
pub fn forget_family(root: &Path, srv: &str) -> io::Result<usize> {
    let (existing, _legacy) = load_managed(root)?;
    let kept: Vec<ManagedRow> = existing.iter().filter(|r| r.srv != srv).cloned().collect();
    let removed = existing.len() - kept.len();
    if root.join(MANAGED_REL).exists() {
        write_managed(root, &kept)?;
    }
    Ok(removed)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Drift {
    pub missing: Vec<String>,
    pub changed: Vec<String>,
    pub extra: Vec<String>,
    pub type_mismatch: Vec<String>,
}

impl Drift {
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty()
            && self.changed.is_empty()
            && self.extra.is_empty()
            && self.type_mismatch.is_empty()
    }
}

/// Compare recorded rows for a family against the live tree.
/// Extra = present under family roots but not recorded.
pub fn verify_family(root: &Path, srv: &str, init: Init) -> io::Result<Drift> {
    let (rows, legacy) = load_managed(root)?;
    if !legacy.is_empty() {
        return Err(invalid_data(format!(
            "legacy Phase4 registry rows present ({}); run ownership record to migrate",
            legacy.len()
        )));
    }
    let recorded: Vec<&ManagedRow> = rows.iter().filter(|r| r.srv == srv).collect();
    let mut drift = Drift::default();
    for r in &recorded {
        let abs = root.join(r.path.trim_start_matches('/'));
        match fs::symlink_metadata(&abs) {
            // N-67: only NotFound is missing; ELOOP/EACCES/etc are
            // a type/permission mismatch, never "missing".
            Err(e) if e.kind() == io::ErrorKind::NotFound => drift.missing.push(r.path.clone()),
            Err(_) => drift.type_mismatch.push(r.path.clone()),
            Ok(m) => {
                let want_dir = r.kind == 'D';
                if m.file_type().is_symlink() || m.is_dir() != want_dir {
                    drift.type_mismatch.push(r.path.clone());
                } else if r.kind == 'F' {
                    let data =
                        crate::safe_open::read_capped(&abs, crate::safe_open::CAP_LARGE_BYTES)?;
                    if tx::sha256_hex(&data) != r.hash {
                        drift.changed.push(r.path.clone());
                    }
                }
            }
        }
    }
    let mut live: Vec<ManagedRow> = Vec::new();
    for logical in family_paths(srv, init)? {
        // Extra-scan tolerates symlinks/specials by reporting them as
        // extra instead of failing the whole verify.
        collect_paths(root, logical, &mut live);
    }
    let recorded_paths: std::collections::HashSet<&str> =
        recorded.iter().map(|r| r.path.as_str()).collect();
    for l in live {
        if !recorded_paths.contains(l.path.as_str()) {
            drift.extra.push(l.path);
        }
    }
    drift.missing.sort();
    drift.changed.sort();
    drift.extra.sort();
    drift.type_mismatch.sort();
    Ok(drift)
}

fn collect_paths(root: &Path, logical: &str, out: &mut Vec<ManagedRow>) {
    collect_paths_depth(root, logical, out, 0)
}

fn collect_paths_depth(root: &Path, logical: &str, out: &mut Vec<ManagedRow>, depth: usize) {
    // H-09: bounded recursion (a deep planted tree must not
    // stack-overflow the ownership scan).
    if depth > 32 {
        return;
    }
    let abs = root.join(logical.trim_start_matches('/'));
    let Ok(meta) = fs::symlink_metadata(&abs) else {
        return;
    };
    let kind = if meta.is_dir() && !meta.file_type().is_symlink() {
        'D'
    } else {
        'F'
    };
    out.push(ManagedRow {
        kind,
        srv: String::new(),
        path: logical.to_string(),
        hash: "-".into(),
    });
    if kind == 'D' {
        if let Ok(rd) = fs::read_dir(&abs) {
            // Non-UTF8 names cannot round-trip through the TSV
            // registry; skip them instead of inventing a lossy
            // path that would never match (H-09).
            let mut names: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            names.sort();
            for n in names {
                collect_paths_depth(root, &format!("{logical}/{n}"), out, depth + 1);
            }
        }
    }
}

// ------------------------------------------------------------ cn policy

/// Full preset whitelist (essential + suggested), Bash ABOX_CN_WHITELIST.
pub fn preset_whitelist() -> Vec<&'static str> {
    WHITELIST_ESSENTIAL
        .iter()
        .chain(WHITELIST_SUGGESTED.iter())
        .collect()
}

pub fn load_policy(root: &Path) -> Value {
    crate::safe_open::read_capped_string(root.join(POLICY_REL), crate::safe_open::CAP_CONFIG_BYTES)
        .ok()
        .and_then(|t| crate::jsonc::parse_jsonc(&t).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}))
}

/// Bash cn_policy_merge: preserve unknown fields, force version/source/
/// whitelist/updated_at, apply `updates` object on top, atomic 0600.
/// `rules` is routing-state, never policy (stripped).
pub fn merged_policy(mut cur: Value, updates: &Value, now_epoch: i64) -> Value {
    cur["version"] = json!(1);
    cur["source"] = json!("Loyalsoldier/v2ray-rules-dat");
    cur["whitelist"] = json!(preset_whitelist());
    cur["updated_at"] = json!(now_epoch);
    if let Some(obj) = updates.as_object() {
        for (k, v) in obj {
            if k != "rules" {
                cur[k] = v.clone();
            }
        }
    }
    // version can never be downgraded by an update payload.
    cur["version"] = json!(1);
    if let Some(obj) = cur.as_object_mut() {
        obj.remove("rules");
    }
    cur
}

pub fn merge_policy(root: &Path, updates: &Value, now_epoch: i64) -> io::Result<Value> {
    let cur = merged_policy(load_policy(root), updates, now_epoch);
    tx::atomic_write(
        &root.join(POLICY_REL),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&cur).map_err(io::Error::other)?
        )
        .as_bytes(),
        0o600,
    )?;
    Ok(cur)
}

pub fn policy_enabled(policy: &Value) -> bool {
    policy.get("version") == Some(&json!(1)) && policy.get("cn_block") == Some(&json!(true))
}

/// Tri-state cn-block policy reading for status surfaces: a policy
/// file that exists but cannot be read/parsed, or lacks the
/// version/cn_block contract fields, is "unknown" -- never silently
/// "false" (a corrupt policy previously read as disabled, and
/// --cn-block-refresh no-oped with rc 0). Absent file = "false".
pub fn cn_block_state(root: &Path) -> &'static str {
    let path = root.join(POLICY_REL);
    let text = match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
    {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return "false",
        Err(_) => return "unknown",
    };
    match crate::jsonc::parse_jsonc(&text) {
        Ok(v)
            if v.is_object()
                && v.get("version") == Some(&json!(1))
                && v.get("cn_block").is_some_and(|b| b.is_boolean()) =>
        {
            if v.get("cn_block") == Some(&json!(true)) {
                "true"
            } else {
                "false"
            }
        }
        _ => "unknown",
    }
}

pub fn whitelist_tier(policy: &Value) -> &'static str {
    match policy.get("whitelist_tier").and_then(|v| v.as_str()) {
        Some("essential") => "essential",
        Some("full") => "full",
        Some("off") => "off",
        _ => {
            if policy.get("whitelist_enabled") == Some(&json!(false)) {
                "off"
            } else {
                "full"
            }
        }
    }
}

pub fn policy_bool(policy: &Value, field: &str, default: bool) -> bool {
    policy
        .get(field)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

/// Refresh ownership hashes for families that are ALREADY recorded
/// (a config-editing sync must not leave recorded hashes stale, or
/// verify/uninstall see phantom drift). Unrecorded families are
/// never adopted here. Returns notes; failures are notes, not
/// errors, so a refresh problem cannot mask the sync result.
pub fn refresh_recorded_families(root: &Path, families: &[&str]) -> Vec<String> {
    let mut notes = Vec::new();
    let (rows, _legacy) = match load_managed(root) {
        Ok(v) => v,
        Err(e) => return vec![format!("ownership refresh skipped: {e}")],
    };
    let init = Init::detect(root);
    for fam in families {
        if rows.iter().any(|r| r.srv == *fam) {
            match record_family(root, fam, init) {
                Ok(n) => notes.extend(n),
                Err(e) => notes.push(format!("ownership refresh {fam}: {e}")),
            }
        }
    }
    notes
}

/// Bash ROUTING_STATE_FILE (08-argo-traffic.sh): the one routing
/// truth, `{version:1, outbounds:[{tag,xray,singbox}], rules:[...],
/// rule_seq, presets?}`. Rust must not keep a parallel
/// routing-rules.json; absorbed (hand-written, content-equal) sets
/// live in the per-core applied records
/// `.routing-state.applied-xray` / `.applied-singbox`
/// `{outbounds:[tag], rules_xray, rules_singbox, absorbed_xray,
/// absorbed_singbox}` (legacy shared `.routing-state.applied` is
/// read once as migration fallback, writes always per-core).
pub const ROUTING_REL: &str = "etc/ddr/.routing-state";
pub const ROUTING_APPLIED_XRAY_REL: &str = "etc/ddr/.routing-state.applied-xray";
pub const ROUTING_APPLIED_SINGBOX_REL: &str = "etc/ddr/.routing-state.applied-singbox";
pub const ROUTING_APPLIED_LEGACY_REL: &str = "etc/ddr/.routing-state.applied";

/// Load .routing-state as an object; absent/corrupt yields the
/// Bash routing_state_init shape. Unknown fields are preserved by
/// callers that round-trip the returned value.
pub fn load_routing_state(root: &Path) -> Value {
    let v = crate::safe_open::read_capped_string(
        root.join(ROUTING_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok()
    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
    .filter(|v| v.is_object());
    match v {
        Some(mut v) => {
            let o = v.as_object_mut().expect("filtered to is_object above");
            o.entry("version").or_insert_with(|| json!(1));
            if !o.get("outbounds").map(|x| x.is_array()).unwrap_or(false) {
                o.insert("outbounds".into(), json!([]));
            }
            if !o.get("rules").map(|x| x.is_array()).unwrap_or(false) {
                o.insert("rules".into(), json!([]));
            }
            v
        }
        None => json!({"version": 1, "outbounds": [], "rules": []}),
    }
}

pub fn routing_rules(state: &Value) -> Vec<Value> {
    state
        .get("rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// Replace .rules (and rule_seq floor) in a loaded state value,
/// preserving outbounds/presets/unknown fields verbatim.
pub fn routing_state_with_rules(mut state: Value, rules: Vec<Value>) -> Value {
    if !state.is_object() {
        state = json!({"version": 1, "outbounds": [], "rules": []});
    }
    let seq_floor = rules
        .iter()
        .filter_map(|r| r.get("id").and_then(|v| v.as_str()))
        .filter_map(|id| id.strip_prefix('r'))
        .filter_map(|n| n.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    let o = state
        .as_object_mut()
        .expect("non-object state replaced with object above");
    o.insert("version".into(), json!(1));
    if !o.get("outbounds").map(|x| x.is_array()).unwrap_or(false) {
        o.insert("outbounds".into(), json!([]));
    }
    let cur_seq = o.get("rule_seq").and_then(|v| v.as_u64()).unwrap_or(0);
    o.insert("rule_seq".into(), json!(cur_seq.max(seq_floor)));
    o.insert("rules".into(), Value::Array(rules));
    state
}

fn applied_doc(root: &Path, rel: &str) -> Option<Value> {
    crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(|v| v.is_object())
}

/// Absorbed sets (xray, singbox) from the per-core applied
/// records, falling back to the legacy shared record per core.
pub fn load_absorbed(root: &Path) -> (Vec<Value>, Vec<Value>) {
    let legacy = applied_doc(root, ROUTING_APPLIED_LEGACY_REL);
    let pick = |rel: &str, key: &str| -> Vec<Value> {
        applied_doc(root, rel)
            .or_else(|| legacy.clone())
            .and_then(|d| d.get(key).and_then(|v| v.as_array()).cloned())
            .unwrap_or_default()
    };
    (
        pick(ROUTING_APPLIED_XRAY_REL, "absorbed_xray"),
        pick(ROUTING_APPLIED_SINGBOX_REL, "absorbed_singbox"),
    )
}

/// Per-core applied record bodies for a committed routing state,
/// Bash _routing_commit_applied_and_restart shape. Returns
/// (rel, bytes) pairs for the caller's transaction.
pub fn applied_records(
    state: &Value,
    absorbed_xray: &[Value],
    absorbed_singbox: &[Value],
) -> Vec<(String, Vec<u8>)> {
    let tags: Vec<Value> = state
        .get("outbounds")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|o| o.get("tag").cloned()).collect())
        .unwrap_or_default();
    let rules = routing_rules(state);
    let rx: Vec<Value> = rules
        .iter()
        .filter_map(|r| r.get("xray_rule").cloned())
        .collect();
    let rs: Vec<Value> = rules
        .iter()
        .filter_map(|r| r.get("singbox_rule").cloned())
        .collect();
    let body = json!({
        "outbounds": tags,
        "rules_xray": rx,
        "rules_singbox": rs,
        "absorbed_xray": absorbed_xray,
        "absorbed_singbox": absorbed_singbox,
    });
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&body).expect("serializing a serde_json::Value cannot fail")
    )
    .into_bytes();
    vec![
        (ROUTING_APPLIED_XRAY_REL.to_string(), bytes.clone()),
        (ROUTING_APPLIED_SINGBOX_REL.to_string(), bytes),
    ]
}

#[cfg(test)]
mod legf_tests {
    use super::*;

    #[test]
    fn runtime_cleanup_paths_lists_fw_and_trial() {
        let dir = std::env::temp_dir().join(format!("abox-legf-schema-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/ddr/fw/nested")).unwrap();
        fs::create_dir_all(dir.join("etc/cron.d")).unwrap();
        fs::write(dir.join("etc/ddr/fw/abox.nft"), "x").unwrap();
        fs::write(dir.join("etc/ddr/fw/ufw.rules"), "x").unwrap();
        fs::write(dir.join("etc/cron.d/abox-ssh-trial"), "x").unwrap();
        assert_eq!(
            runtime_cleanup_paths(&dir),
            vec![
                "etc/cron.d/abox-ssh-trial".to_string(),
                "etc/ddr/fw/abox.nft".to_string(),
                "etc/ddr/fw/ufw.rules".to_string(),
            ]
        );
        // Absent tree -> empty, no panic.
        let _ = fs::remove_dir_all(&dir);
        assert!(runtime_cleanup_paths(&dir).is_empty());
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n67_h16_verify_eloop_and_managed_ancestor() {
        let d = std::env::temp_dir().join(format!("abox-schema-fixc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("etc/ddr")).unwrap();
        std::fs::create_dir_all(d.join("usr/local")).unwrap();
        // Managed manifest with one xray file row.
        let rows = vec![ManagedRow {
            kind: 'F',
            srv: "xray".into(),
            path: "/usr/local/etc/xray/config.json".into(),
            hash: "0".repeat(64),
        }];
        write_managed(&d, &rows).unwrap();
        // ELOOP ancestor: usr/local/etc -> itself
        std::os::unix::fs::symlink("etc", d.join("usr/local/etc")).unwrap();
        let drift = verify_family(&d, "xray", Init::Systemd).unwrap();
        assert!(
            drift.missing.is_empty(),
            "ELOOP must not be missing: {drift:?}"
        );
        assert!(!drift.type_mismatch.is_empty(), "{drift:?}");
        let _ = std::fs::remove_dir_all(&d);
        // load_managed ancestor symlink refused
        let d = std::env::temp_dir().join(format!("abox-schema-fixc2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("elsewhere")).unwrap();
        std::fs::create_dir_all(d.join("etc")).unwrap();
        std::fs::write(d.join("elsewhere/.managed-core-files.tsv"), "").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                d.join("elsewhere/.managed-core-files.tsv"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("etc/ddr")).unwrap();
        assert!(load_managed(&d).is_err(), "ancestor symlink must refuse");
        let _ = std::fs::remove_dir_all(&d);
    }
}
