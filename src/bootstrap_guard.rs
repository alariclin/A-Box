//! Argo/WARP bootstrap + cron guard bodies (residue leg 2).
//!
//! Bootstrap parity with Bash `install_cloudflared` /
//! `argo_update_cloudflared` / `argo_register_cloudflared`
//! (src/07-core-deploy.sh) and `warp_fetch_wgcf` /
//! `warp_register_profile` (src/08-argo-traffic.sh):
//! - cloudflared: latest-stable first, resolved from the GitHub
//!   release metadata only when tag + asset digest + release-notes
//!   checksum all agree; recorded target / compile-time pin is the
//!   verified fallback and downgrade guard; installed bytes are
//!   identified by digest, never executed to learn their version;
//!   download is mirror-first then upstream against the SAME digest,
//!   SHA-256 + staged `--version` report before the atomic swap;
//!   target is committed before the swap; upa persists the pending
//!   tunnel-restart record before swapping and retries exactly the
//!   recorded units when already current.
//! - wgcf: latest release digest from the API (checksums.txt
//!   fallback), ownership record `<version> <sha256>`; a foreign or
//!   tampered binary is never overwritten or executed; legacy
//!   adoption only when bytes match the exact recorded version's
//!   upstream digest; mirror-first download, ELF + SHA-256 gate,
//!   atomic swap. Registration needs explicit consent
//!   (ABOX_WARP_ENABLE=1 or the caller's confirmed flag) and only
//!   happens when no account is persisted yet.
//!
//! Cron guard parity with src/16-optbatch.sh + user_guard_tick
//! (src/10-users-dns.sh): the generated cron blocks point at this
//! binary's own `guard` runner (ops::CronBlock), never at the old
//! Bash helper scripts. Bodies: trial auto-rollback, Reality SNI
//! patrol (hourly gate, 3 consecutive failures, verified candidate,
//! 6h cooldown), automatic updates (opt-in, never reboot: apt
//! unattended-upgrades / dnf-automatic security-only; Alpine has
//! no security channel, so daily apk upgrade of all packages),
//! Hy2 quota reconciliation (cumulative monthly counters, 80/100%
//! deduped warnings, read-only), plus the probe/geo/traffic/
//! user-guard ticks the four cron blocks invoke.
//!
//! All network/host actions go through the Executor argv seam and
//! are gated by the caller's `live` flag (main: --live +
//! ABOX_RS_ALLOW_LIVE=1; the generated cron lines carry both env
//! factors explicitly). Offline seams for fixtures: `--from-file`
//! (operator-supplied bytes, still digest-gated), `--release-json`
//! (captured GitHub metadata), `--stats-file` (captured counters).

use crate::apply::Executor;
use crate::tx;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}
fn denied(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

/// Strict `x.y.z` (Bash `^[0-9]+\.[0-9]+\.[0-9]+$`).
pub fn valid_version(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 3
        && p.iter()
            .all(|s| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Numeric dotted compare: -1 / 0 / 1, None when unparseable
/// (callers fail closed, Bash core_version_compare contract).
pub fn version_compare(a: &str, b: &str) -> Option<i32> {
    if !valid_version(a) || !valid_version(b) {
        return None;
    }
    // valid_version bounds each component to <=9 digits, so the
    // parse cannot overflow; collect to Option anyway so a future
    // valid_version change degrades to None (fail closed), not panic.
    let pa: Vec<u64> = a
        .split('.')
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    let pb: Vec<u64> = b
        .split('.')
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    for i in 0..3 {
        match pa[i].cmp(&pb[i]) {
            std::cmp::Ordering::Less => return Some(-1),
            std::cmp::Ordering::Greater => return Some(1),
            std::cmp::Ordering::Equal => {}
        }
    }
    Some(0)
}

pub fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// amd64 | arm64 (Bash SB_ARCH for cloudflared/wgcf assets).
pub fn arch_name(input: Option<&str>) -> io::Result<String> {
    let raw = match input {
        Some(v) => v.to_string(),
        None => std::env::consts::ARCH.to_string(),
    };
    match raw.as_str() {
        "x86_64" | "amd64" => Ok("amd64".into()),
        "aarch64" | "arm64" => Ok("arm64".into()),
        other => Err(invalid(format!(
            "cloudflared/wgcf do not support architecture {other}"
        ))),
    }
}

/// Regular non-symlink file bytes, bounded. None = absent;
/// Err = present but unsafe/unreadable (fail closed).
fn read_regular(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(m) => {
            if !m.file_type().is_file() {
                return Err(invalid_data(format!(
                    "{} is not a regular file (symlink/device refused)",
                    path.display()
                )));
            }
            if m.len() > max {
                return Err(invalid_data(format!("{} too large", path.display())));
            }
            // Enforce the CALLER's max on the opened handle
            // (O_NOFOLLOW, same inode): the metadata check above
            // alone is a TOCTOU window, and the global cap both
            // over-reads small-max callers and refuses files
            // within a larger caller max (ds20).
            Ok(Some(crate::safe_open::read_capped_nofollow(path, max)?))
        }
    }
}

/// Streaming SHA-256 of a regular file (64 KiB chunks, constant
/// memory -- never a whole-file read of a up-to-512 MiB binary).
/// None = absent; Err = symlink/non-regular/oversize/unreadable
/// (fail closed, O_NOFOLLOW handle check, no metadata race).
fn sha256_of(path: &Path) -> io::Result<Option<String>> {
    use std::io::Read as _;
    const MAX: u64 = 512 << 20;
    let file = match crate::cert::open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() > MAX {
        return Err(invalid_data(format!("{} too large", path.display())));
    }
    let mut capped = file.take(MAX + 1);
    let digest = crate::cert::sha256_hex_reader(&mut capped)?;
    if capped.limit() == 0 {
        // Grew past the cap while reading: refuse the truncated
        // digest instead of returning a wrong one.
        return Err(invalid_data(format!("{} too large", path.display())));
    }
    Ok(Some(digest))
}

/// Real non-symlink directory, created if absent. Mode is the
/// caller's classification (H-15): etc/ddr goes through
/// safe_open::ensure_state_dir (0711), private subdirs through
/// ensure_private_dir (0700); this generic form remains for
/// lock-file parents already ensured by their caller.
fn ensure_state_dir(dir: &Path) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(dir) {
        if !m.file_type().is_dir() {
            return Err(invalid_data(format!(
                "state dir {} is not a real directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    let m = fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() {
        return Err(invalid_data(format!(
            "state dir {} is not a real directory",
            dir.display()
        )));
    }
    Ok(())
}

/// Non-blocking flock on a state lock file. Ok(None) = contention
/// (another holder); the returned File keeps the lock until drop.
fn try_flock(path: &Path) -> io::Result<Option<fs::File>> {
    use std::os::unix::io::AsRawFd;
    if let Some(parent) = path.parent() {
        ensure_state_dir(parent)?;
    }
    if let Ok(m) = fs::symlink_metadata(path) {
        if !m.file_type().is_file() {
            return Err(invalid_data(format!(
                "lock {} is not a regular file; refusing to follow it",
                path.display()
            )));
        }
    }
    // O_NOFOLLOW: the symlink check above is a TOCTOU window;
    // a swapped-in link must not redirect the flock target.
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(e);
    }
    Ok(Some(file))
}

fn write_state(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            return Err(invalid_data(format!(
                "{} is a symlink; refusing to write through it",
                path.display()
            )));
        }
    }
    tx::atomic_write(path, bytes, mode)
}

/// GitHub API GET via executor curl (https pinned, API headers).
/// GITHUB_TOKEN, when set and charset-safe, rides curl --config
/// stdin, never argv. Retries are curl's own; a non-2xx is an Err
/// from `-f`, matching github_api_get's fail-closed contract for
/// the metadata uses here (callers fall back to verified pins).
pub fn github_api_get(exec: &mut dyn Executor, url: &str) -> io::Result<String> {
    if !url.starts_with("https://api.github.com/") {
        return Err(invalid(format!("refusing non-GitHub-API URL {url}")));
    }
    let token = std::env::var("GITHUB_TOKEN").unwrap_or_default();
    let argv: Vec<&str> = vec![
        "curl",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "10",
        "-m",
        "60",
        "--retry",
        "2",
        "--max-filesize",
        "8388608",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "X-GitHub-Api-Version: 2026-03-10",
        url,
    ];
    if !token.is_empty() {
        if token
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
        {
            return Err(invalid("GITHUB_TOKEN has illegal characters"));
        }
        let cfg = format!("header = \"Authorization: Bearer {token}\"\n");
        let mut with_cfg: Vec<&str> = argv[..argv.len() - 1].to_vec();
        with_cfg.extend(["--config", "-", url]);
        return exec.run_stdin(&with_cfg, cfg.as_bytes());
    }
    exec.run_stdin(&argv, b"")
}

pub const MIRROR_BASE_DEFAULT: &str =
    "https://github.com/alariclin/A-Box/releases/download/core-binaries";

/// Mirror-first fetch (Bash fetch_util_mirror_asset): https-only
/// base, leaf is a plain file name. The caller's digest pin is the
/// trust anchor for both sources.
fn fetch_mirror(
    exec: &mut dyn Executor,
    leaf: &str,
    dest: &Path,
    max_bytes: u64,
) -> io::Result<()> {
    if leaf.is_empty() || leaf.contains('/') || leaf.contains('\\') {
        return Err(invalid(format!("bad mirror leaf {leaf:?}")));
    }
    let base =
        std::env::var("ABOX_CORE_MIRROR_BASE").unwrap_or_else(|_| MIRROR_BASE_DEFAULT.to_string());
    if !base.starts_with("https://") {
        return Err(denied(
            "ABOX_CORE_MIRROR_BASE must use https://; refusing plaintext mirror",
        ));
    }
    let url = format!("{}/{leaf}", base.trim_end_matches('/'));
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let max_filesize = max_bytes.to_string();
    let r = exec.run(&[
        "curl",
        "-fLsS",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "2",
        "--retry-delay",
        "2",
        "--connect-timeout",
        "10",
        "-m",
        "180",
        "--max-filesize",
        &max_filesize,
        &url,
        "-o",
        &tmp_s,
    ]);
    match r {
        Ok(()) => crate::safe_open::finish_download_tmp(&tmp, dest),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn fetch_upstream(
    exec: &mut dyn Executor,
    url: &str,
    dest: &Path,
    max_bytes: u64,
) -> io::Result<()> {
    if !url.starts_with("https://github.com/") {
        return Err(invalid(format!("refusing non-GitHub download URL {url}")));
    }
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let max_filesize = max_bytes.to_string();
    let r = exec.run(&[
        "curl",
        "-fL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "-m",
        "180",
        "--max-filesize",
        &max_filesize,
        "-o",
        &tmp_s,
        url,
    ]);
    match r {
        Ok(()) => crate::safe_open::finish_download_tmp(&tmp, dest),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Download bound to one (version, digest): mirror first, upstream
/// on miss/mismatch, then SHA-256. Returns the staged bytes path
/// content verified; caller owns staging dir cleanup.
fn download_verified(
    exec: &mut dyn Executor,
    mirror_leaf: &str,
    upstream_url: &str,
    want_sha: &str,
    dest: &Path,
) -> io::Result<()> {
    if !valid_sha256_hex(want_sha) {
        return Err(invalid("expected sha256 must be 64 hex chars"));
    }
    let want = want_sha.to_ascii_lowercase();
    if let Some(parent) = dest.parent() {
        // Dest lives in a private stage dir ensured by the caller
        // (stage_dir 0700, symlink ancestors refused); this only
        // materializes the leaf parent inside it.
        fs::create_dir_all(parent)?;
    }
    let mirror_ok = fetch_mirror(exec, mirror_leaf, dest, 512 << 20).is_ok()
        && sha256_of(dest).ok().flatten().as_deref() == Some(want.as_str());
    if !mirror_ok {
        let _ = fs::remove_file(dest);
        fetch_upstream(exec, upstream_url, dest, 512 << 20)?;
    }
    match sha256_of(dest)? {
        Some(got) if got == want => Ok(()),
        Some(got) => Err(invalid_data(format!(
            "sha256 mismatch: got {got}, want {want} (supply-chain integrity protection)"
        ))),
        None => Err(invalid_data("download produced no file")),
    }
}

/// Options shared by the bootstrap legs.
#[derive(Clone, Default)]
pub struct BootstrapOpts {
    pub arch: Option<String>,
    /// Host/network actions allowed (main dual gate).
    pub live: bool,
    /// Operator-supplied bytes instead of downloading (still
    /// digest-gated against the resolved candidate / --sha256).
    pub from_file: Option<PathBuf>,
    /// Explicit version (from-file / register seams).
    pub version: Option<String>,
    /// Operator-supplied digest anchor for --from-file.
    pub sha256: Option<String>,
    /// Captured GitHub release JSON (latest) instead of the API.
    pub release_json: Option<String>,
    /// Captured exact-version release JSON (wgcf legacy adoption).
    pub exact_release_json: Option<String>,
    /// WARP registration consent already confirmed by the caller.
    pub consent: bool,
}

fn stage_dir(root: &Path, name: &str) -> io::Result<PathBuf> {
    // audit19 D3: validate etc/ddr ancestors BEFORE deleting --
    // remove_dir_all through a symlinked etc/ddr deleted inside
    // the link target tree.
    crate::safe_open::ensure_state_dir(root)?;
    let dir = root.join(format!("etc/ddr/.{name}-stage"));
    if let Ok(m) = fs::symlink_metadata(&dir) {
        if !m.file_type().is_dir() {
            return Err(invalid_data(format!(
                "stage dir {} is not a real directory",
                dir.display()
            )));
        }
        let _ = fs::remove_dir_all(&dir);
    }
    crate::safe_open::ensure_private_dir(root, &format!("etc/ddr/.{name}-stage"))
}

fn install_binary_atomic(staged: &Path, dest: &Path) -> io::Result<()> {
    let bytes =
        read_regular(staged, 512 << 20)?.ok_or_else(|| invalid_data("staged binary missing"))?;
    if bytes.is_empty() {
        return Err(invalid_data("staged binary is empty"));
    }
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(invalid_data(format!(
                "{} exists and is not a regular file; refusing to replace it",
                dest.display()
            )));
        }
    }
    // DS2-01 class: a root-installed binary must not inherit
    // a non-root owner from the file it replaces.
    let owner = (unsafe { libc::geteuid() } == 0).then_some((0, 0));
    tx::atomic_write_owned(dest, &bytes, 0o755, owner)
}

// =====================================================================
// cloudflared bootstrap (Bash 07-core-deploy.sh)
// =====================================================================

pub const CF_PIN_VERSION: &str = "2026.12.2";
pub const CF_BIN_REL: &str = "usr/local/bin/cloudflared";
pub const CF_VERSION_REL: &str = "etc/ddr/.abox-cloudflared-version";
pub const CF_OWNED_REL: &str = "etc/ddr/.abox-cloudflared-owned";
pub const CF_PENDING_REL: &str = "etc/ddr/.abox-cloudflared-restart-pending";
pub const CF_UNITS: [&str; 4] = ["argo-vmess", "argo-vless", "argo", "abox-wallos-cftunnel"];

/// Vetted digests (Bash _cf_trusted_sha256). Keep in sync with the
/// Bash table; unknown versions must pass the release-metadata
/// cross-check instead, never TLS alone.
pub fn cf_trusted_sha256(version: &str, arch: &str) -> Option<&'static str> {
    match (version, arch) {
        ("2026.10.2", "amd64") => {
            Some("35fbdd2beb378436c7da377d7358cea8e33f9c94a6705d1d8036bf9b0d6d8005")
        }
        ("2026.10.2", "arm64") => {
            Some("b7e55b4d9702c2ab5f8348f780bb1db044527fc555367714c78e0595750a4665")
        }
        ("2026.11.2", "amd64") => {
            Some("56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf")
        }
        ("2026.11.2", "arm64") => {
            Some("04a7b7f08bce85d56b26ffe1fdbfbb21a074495a363d16f0783c40e25b5c5281")
        }
        ("2026.12.0", "amd64") => {
            Some("55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef")
        }
        ("2026.12.0", "arm64") => {
            Some("113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373")
        }
        // 2026.12.2 (2026-12-17): Go 1.27.5 + crypto/tls patch,
        // edge TLS 1.3 enforced. Digests cross-checked 2026-12-19
        // against the GitHub release API digest and the release
        // notes checksum list (both agree).
        ("2026.12.2", "amd64") => {
            Some("758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2")
        }
        ("2026.12.2", "arm64") => {
            Some("4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947")
        }
        _ => None,
    }
}

pub const CF_KNOWN_VERSIONS: [&str; 4] = ["2026.10.2", "2026.11.2", "2026.12.0", "2026.12.2"];

/// Parse one cloudflared release JSON object -> (version, sha256).
/// Accepted only when stable tag, exactly one linux asset, its
/// GitHub sha256 digest, and exactly one matching release-notes
/// checksum all agree (Bash _cf_release_metadata_digest).
pub fn cf_release_metadata_digest(
    release_json: &str,
    arch: &str,
    expected: Option<&str>,
) -> io::Result<(String, String)> {
    if !matches!(arch, "amd64" | "arm64") {
        return Err(invalid(format!("bad arch {arch}")));
    }
    let v: Value = serde_json::from_str(release_json)
        .map_err(|e| invalid_data(format!("release metadata is not JSON: {e}")))?;
    if v.get("draft").and_then(|x| x.as_bool()) != Some(false)
        || v.get("prerelease").and_then(|x| x.as_bool()) != Some(false)
    {
        return Err(invalid_data("release is draft/prerelease or unmarked"));
    }
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .ok_or_else(|| invalid_data("release metadata has no tag_name"))?;
    if !valid_version(tag) {
        return Err(invalid_data(format!("release tag {tag:?} is not x.y.z")));
    }
    if let Some(exp) = expected {
        if tag != exp {
            return Err(invalid_data(format!("release tag {tag} != expected {exp}")));
        }
    }
    let asset = format!("cloudflared-linux-{arch}");
    let assets = v
        .get("assets")
        .and_then(|x| x.as_array())
        .ok_or_else(|| invalid_data("release metadata has no assets array"))?;
    let matching: Vec<&Value> = assets
        .iter()
        .filter(|a| a.get("name").and_then(|x| x.as_str()) == Some(asset.as_str()))
        .collect();
    if matching.len() != 1 {
        return Err(invalid_data(format!(
            "release must carry exactly one {asset} asset, found {}",
            matching.len()
        )));
    }
    let digest = matching[0]
        .get("digest")
        .and_then(|x| x.as_str())
        .ok_or_else(|| invalid_data("asset has no GitHub digest"))?;
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|h| valid_sha256_hex(h))
        .ok_or_else(|| invalid_data("asset digest is not sha256:<64hex>"))?
        .to_ascii_lowercase();
    let body = v
        .get("body")
        .and_then(|x| x.as_str())
        .ok_or_else(|| invalid_data("release metadata has no body"))?;
    let mut notes: Vec<String> = Vec::new();
    for line in body.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix(&format!("{asset}: ")) {
            if valid_sha256_hex(rest) {
                notes.push(rest.to_ascii_lowercase());
            }
            continue;
        }
        let mut fields = line.split_whitespace();
        if let (Some(first), Some(second)) = (fields.next(), fields.next()) {
            if (second == asset || second == format!("*{asset}")) && valid_sha256_hex(first) {
                notes.push(first.to_ascii_lowercase());
            }
        }
    }
    if notes.len() != 1 || notes[0] != hex {
        return Err(invalid_data(
            "release-notes checksum does not uniquely agree with the asset digest",
        ));
    }
    Ok((tag.to_string(), hex))
}

/// Strict recorded-target read: Ok(None) absent, Err present but
/// unusable (symlink/malformed/multi-line/oversized). Bash
/// _cf_read_target.
fn cf_read_target(root: &Path) -> io::Result<Option<String>> {
    let path = root.join(CF_VERSION_REL);
    let Some(bytes) = read_regular(&path, 1024)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid_data("cloudflared target file is not UTF-8"))?;
    let v = text.strip_suffix('\n').unwrap_or(&text);
    if !valid_version(v) {
        return Err(invalid_data(format!(
            "cloudflared target file {} is malformed",
            path.display()
        )));
    }
    Ok(Some(v.to_string()))
}

/// Effective fallback: recorded override at/above the pin, else the
/// pin (a stale override never holds back a security update).
/// Returns (version, source pin|override, notes).
fn cf_effective_target(root: &Path) -> io::Result<(String, &'static str, Vec<String>)> {
    match cf_read_target(root)? {
        None => Ok((CF_PIN_VERSION.into(), "pin", vec![])),
        Some(ov) => match version_compare(&ov, CF_PIN_VERSION) {
            Some(-1) => Ok((
                CF_PIN_VERSION.into(),
                "pin",
                vec![format!(
                    "cloudflared recorded target {ov} is below pin {CF_PIN_VERSION}; using pin"
                )],
            )),
            Some(_) => Ok((ov, "override", vec![])),
            None => Err(invalid_data("cannot compare cloudflared target with pin")),
        },
    }
}

/// Identify installed bytes by digest only (never executed).
/// Ok(None) = absent, or present with a successfully computed
/// digest matching nothing vetted (foreign/tampered). Err =
/// present but unhashable (unreadable/oversize/symlink): callers
/// must fail closed, never treat a read failure as "foreign"
/// and replace past the downgrade guard (ds20).
fn cf_identify(
    root: &Path,
    arch: &str,
    candidate: Option<(&str, &str)>,
) -> io::Result<Option<String>> {
    let Some(digest) = sha256_of(&root.join(CF_BIN_REL))? else {
        return Ok(None);
    };
    if let Some((ver, sha)) = candidate {
        if digest == sha.to_ascii_lowercase() {
            return Ok(Some(ver.to_string()));
        }
    }
    for ver in CF_KNOWN_VERSIONS {
        if cf_trusted_sha256(ver, arch) == Some(digest.as_str()) {
            return Ok(Some(ver.to_string()));
        }
    }
    Ok(None)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfCandidate {
    pub version: String,
    pub sha256: String,
    pub source: &'static str, // latest | override | pin | file
}

/// Choose the candidate: latest stable at/above the fallback, else
/// the verified fallback. `latest_json` None = metadata unavailable
/// (offline/API failure) -> fallback. Bash _cf_candidate_for_install.
pub fn cf_candidate(
    fallback: &str,
    fallback_src: &'static str,
    arch: &str,
    latest_json: Option<&str>,
) -> io::Result<CfCandidate> {
    if let Some(json_text) = latest_json {
        if let Ok((ver, sha)) = cf_release_metadata_digest(json_text, arch, None) {
            // A vetted version's digest is anchored in the
            // compile-time table: self-consistent metadata
            // (tag+asset+notes from the same API response) with
            // a different digest must not override it. Mismatch
            // falls through to the verified fallback (ds20).
            let vetted_ok = match cf_trusted_sha256(&ver, arch) {
                Some(trusted) => sha == trusted,
                None => true,
            };
            if vetted_ok {
                match version_compare(&ver, fallback) {
                    Some(0) | Some(1) => {
                        return Ok(CfCandidate {
                            version: ver,
                            sha256: sha,
                            source: "latest",
                        })
                    }
                    Some(-1) => {}
                    _ => return Err(invalid_data("cannot compare latest cloudflared")),
                }
            }
        }
    }
    let sha = cf_trusted_sha256(fallback, arch).ok_or_else(|| {
        invalid_data(format!(
            "no trusted sha256 for cloudflared {fallback} ({arch}); refusing TLS-only install"
        ))
    })?;
    Ok(CfCandidate {
        version: fallback.to_string(),
        sha256: sha.to_string(),
        source: fallback_src,
    })
}

/// Fallback decision when the latest candidate cannot be fetched:
/// install-fallback | keep-installed | fail (Bash
/// _cf_fallback_decision; never downgrade an identified install).
pub fn cf_fallback_decision(
    installed: Option<&str>,
    candidate: &CfCandidate,
    fallback: &str,
) -> &'static str {
    if candidate.source != "latest" || candidate.version == fallback {
        return "fail";
    }
    if let Some(inst) = installed {
        match version_compare(inst, fallback) {
            Some(0) | Some(1) => return "keep-installed",
            Some(-1) => {}
            _ => return "fail",
        }
    }
    "install-fallback"
}

fn cf_pending_read(root: &Path) -> io::Result<Vec<String>> {
    let path = root.join(CF_PENDING_REL);
    let Some(bytes) = read_regular(&path, 4096)? else {
        return Ok(vec![]);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid_data("cloudflared restart-pending record is not UTF-8"))?;
    let mut units = Vec::new();
    for tok in text.split_whitespace() {
        if !CF_UNITS.contains(&tok) {
            return Err(invalid_data(format!(
                "cloudflared restart-pending record names unknown unit {tok:?}; inspect or remove {}",
                path.display()
            )));
        }
        if !units.iter().any(|u: &String| u == tok) {
            units.push(tok.to_string());
        }
    }
    Ok(units)
}

fn cf_pending_save(root: &Path, units: &[String]) -> io::Result<()> {
    let path = root.join(CF_PENDING_REL);
    if units.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        write_state(&path, format!("{}\n", units.join(" ")).as_bytes(), 0o600)
    }
}

/// Restart only managed units that exist and are active (never
/// start a stopped tunnel). Returns units that failed to restart.
/// Offline: every existing unit is reported as pending so the
/// record survives until a live run.
fn cf_restart_units(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    only: Option<&[String]>,
    systemd: bool,
) -> Vec<String> {
    let mut failed = Vec::new();
    for unit in CF_UNITS {
        if let Some(list) = only {
            if !list.iter().any(|u| u == unit) {
                continue;
            }
        }
        let unit_file = if systemd {
            root.join(format!("etc/systemd/system/{unit}.service"))
        } else {
            root.join(format!("etc/init.d/{unit}"))
        };
        if !unit_file.is_file() {
            continue;
        }
        if !live {
            failed.push(unit.to_string());
            continue;
        }
        // Tri-state: only an explicit inactive/failed verdict
        // skips the unit. A status-query failure (spawn error,
        // D-Bus down, unexpected code/output) is unknown, not
        // stopped: keep the unit pending so the restart is
        // retried instead of silently dropped (ds20; same
        // discipline as autorecover::Svc::state).
        let state: Option<bool> = if systemd {
            match exec.run_rc(&["systemctl", "is-active", unit], b"") {
                Ok((code, out)) => match out.trim() {
                    "active" => Some(true),
                    "inactive" | "failed" => Some(false),
                    // rc 0 with no output is the sandbox executor.
                    "" if code == 0 => Some(true),
                    _ => None,
                },
                Err(_) => None,
            }
        } else {
            match exec.run_rc(&["rc-service", unit, "status"], b"") {
                Ok((0, _)) => Some(true),
                Ok((3 | 16 | 32, _)) => Some(false),
                _ => None,
            }
        };
        match state {
            Some(true) => {}
            Some(false) => continue,
            None => {
                failed.push(unit.to_string());
                continue;
            }
        }
        let restarted = if systemd {
            exec.run(&["systemctl", "restart", unit]).is_ok()
        } else {
            exec.run(&["rc-service", unit, "restart"]).is_ok()
        };
        if !restarted {
            failed.push(unit.to_string());
        }
    }
    failed
}

/// Staged binary must report the expected version (only run on
/// digest-verified bytes, live executor only).
fn cf_staged_reports(exec: &mut dyn Executor, staged: &Path, version: &str) -> io::Result<()> {
    let staged_s = staged.to_string_lossy().into_owned();
    let out = exec.run_stdin(&[&staged_s, "--version"], b"")?;
    let found = out
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|t| valid_version(t));
    if found == Some(version) {
        Ok(())
    } else {
        Err(invalid_data(format!(
            "downloaded cloudflared reports {found:?}, expected {version}; refusing install"
        )))
    }
}

/// install_cloudflared / argo_update_cloudflared shared body.
/// `upa` additionally restarts managed tunnels (pending-record
/// discipline) and registers an already-current install in place.
pub fn install_cloudflared(
    root: &Path,
    exec: &mut dyn Executor,
    opts: &BootstrapOpts,
    upa: bool,
    systemd: bool,
) -> io::Result<Vec<String>> {
    let arch = arch_name(opts.arch.as_deref())?;
    crate::safe_open::ensure_state_dir(root)?;
    let _lock = try_flock(&root.join("etc/ddr/.abox-cloudflared.lock"))?
        .ok_or_else(|| denied("another cloudflared state operation is in progress"))?;
    let (fallback, fallback_src, mut notes) = cf_effective_target(root)?;

    // Resolve the candidate. Explicit --version/--sha256 (from-file
    // seam) binds the candidate directly; otherwise latest-first.
    let mut candidate = if let Some(ver) = &opts.version {
        if !valid_version(ver) {
            return Err(invalid(format!("bad cloudflared version {ver:?}")));
        }
        let sha = match &opts.sha256 {
            Some(s) if valid_sha256_hex(s) => s.to_ascii_lowercase(),
            Some(_) => return Err(invalid("--sha256 must be 64 hex chars")),
            None => cf_trusted_sha256(ver, &arch)
                .ok_or_else(|| {
                    invalid_data(format!(
                        "no trusted sha256 for cloudflared {ver} ({arch}); pass --sha256 or use a vetted version"
                    ))
                })?
                .to_string(),
        };
        CfCandidate {
            version: ver.clone(),
            sha256: sha,
            source: "file",
        }
    } else {
        let latest_json = match &opts.release_json {
            Some(j) => Some(j.clone()),
            None if opts.live => github_api_get(
                exec,
                "https://api.github.com/repos/cloudflare/cloudflared/releases/latest",
            )
            .ok(),
            None => None,
        };
        cf_candidate(&fallback, fallback_src, &arch, latest_json.as_deref())?
    };

    let bin = root.join(CF_BIN_REL);
    let identified = cf_identify(root, &arch, Some((&candidate.version, &candidate.sha256)))?;
    if let Some(inst) = &identified {
        if *inst == candidate.version {
            // Already the verified install: register target if
            // missing (upa), replay pending restarts, never reinstall.
            if cf_read_target(root)?.as_deref() != Some(inst.as_str()) {
                write_state(
                    &root.join(CF_VERSION_REL),
                    format!("{inst}\n").as_bytes(),
                    0o600,
                )?;
                notes.push(format!("cloudflared {inst} registered as target"));
            }
            notes.push(format!("cloudflared already current: {inst}"));
            if upa {
                let pending = cf_pending_read(root)?;
                if !pending.is_empty() {
                    // Pending restarts only for vetted bytes.
                    let digest_ok = sha256_of(&bin)?.as_deref() == Some(candidate.sha256.as_str());
                    if !digest_ok {
                        return Err(invalid_data(format!(
                            "installed cloudflared {inst} does not match its trusted digest; skipping tunnel restart"
                        )));
                    }
                    let failed = cf_restart_units(root, exec, opts.live, Some(&pending), systemd);
                    cf_pending_save(root, &failed)?;
                    if failed.is_empty() {
                        notes.push("pending tunnel restarts completed".into());
                    } else {
                        notes.push(format!(
                            "tunnel restart still pending for: {} (recorded for retry)",
                            failed.join(" ")
                        ));
                    }
                }
            }
            return Ok(notes);
        }
        match version_compare(inst, &candidate.version) {
            Some(-1) | Some(0) => {}
            Some(1) => {
                return Err(denied(format!(
                    "refusing to downgrade cloudflared: installed {inst}, target {} (source: {}); no binary downloaded or replaced",
                    candidate.version, candidate.source
                )))
            }
            _ => {
                return Err(invalid_data(format!(
                    "cannot compare installed cloudflared {inst} with target {}",
                    candidate.version
                )))
            }
        }
    } else if bin.exists() || fs::symlink_metadata(&bin).is_ok() {
        notes.push(format!(
            "installed cloudflared could not be authenticated; it will not be executed and will be replaced with verified {}",
            candidate.version
        ));
    }

    // Stage + verify. From-file bytes are digest-gated the same way.
    let stage = stage_dir(root, "cloudflared")?;
    let staged = stage.join("cloudflared");
    let fetch = |exec: &mut dyn Executor, cand: &CfCandidate| -> io::Result<()> {
        if let Some(src) = &opts.from_file {
            let bytes = read_regular(src, 512 << 20)?
                .ok_or_else(|| invalid_data(format!("--from-file {} missing", src.display())))?;
            write_state(&staged, &bytes, 0o755)?;
            match sha256_of(&staged)? {
                Some(got) if got == cand.sha256 => Ok(()),
                Some(got) => Err(invalid_data(format!(
                    "sha256 mismatch: got {got}, want {} (supply-chain integrity protection)",
                    cand.sha256
                ))),
                None => Err(invalid_data("staged cloudflared missing")),
            }
        } else if !opts.live {
            Err(denied(
                "cloudflared download requires --live + ABOX_RS_ALLOW_LIVE=1 (or --from-file FILE)",
            ))
        } else {
            download_verified(
                exec,
                &format!("cloudflared-{}-linux-{arch}", cand.version),
                &format!(
                    "https://github.com/cloudflare/cloudflared/releases/download/{}/cloudflared-linux-{arch}",
                    cand.version
                ),
                &cand.sha256,
                &staged,
            )?;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
            cf_staged_reports(exec, &staged, &cand.version)
        }
    };
    if let Err(e) = fetch(exec, &candidate) {
        // Latest failure falls back to the verified floor.
        match cf_fallback_decision(identified.as_deref(), &candidate, &fallback) {
            "keep-installed" => {
                let _ = fs::remove_dir_all(&stage);
                notes.push(format!(
                    "cloudflared latest {} could not be downloaded or verified ({e}); keeping installed verified {}",
                    candidate.version,
                    identified.as_deref().unwrap_or("?")
                ));
                return Ok(notes);
            }
            "install-fallback" => {
                notes.push(format!(
                    "cloudflared latest {} could not be downloaded or verified ({e}); falling back to verified {fallback}",
                    candidate.version
                ));
                candidate = cf_candidate(&fallback, fallback_src, &arch, None)?;
                if let Err(e2) = fetch(exec, &candidate) {
                    let _ = fs::remove_dir_all(&stage);
                    return Err(e2);
                }
            }
            _ => {
                let _ = fs::remove_dir_all(&stage);
                return Err(e);
            }
        }
    }
    if opts.from_file.is_some() {
        notes.push("staged --version report skipped for --from-file (digest-gated only)".into());
    }
    // Commit target BEFORE swapping; upa persists restart intent
    // before the swap too, so an interruption still retries.
    write_state(
        &root.join(CF_VERSION_REL),
        format!("{}\n", candidate.version).as_bytes(),
        0o600,
    )?;
    if upa {
        let all: Vec<String> = CF_UNITS.iter().map(|s| s.to_string()).collect();
        cf_pending_save(root, &all)?;
    }
    install_binary_atomic(&staged, &bin)?;
    let _ = fs::remove_dir_all(&stage);
    // Ownership marker (best-effort, Bash R7C9-01).
    let _ = write_state(&root.join(CF_OWNED_REL), b"", 0o600);
    notes.push(format!(
        "cloudflared {} installed (source: {}, sha256 verified)",
        candidate.version, candidate.source
    ));
    if upa {
        let failed = cf_restart_units(root, exec, opts.live, None, systemd);
        cf_pending_save(root, &failed)?;
        if failed.is_empty() {
            notes.push("managed tunnels restarted (stopped tunnels left stopped)".into());
        } else {
            notes.push(format!(
                "tunnel restart pending for: {} (recorded; next upa retries)",
                failed.join(" ")
            ));
        }
    }
    Ok(notes)
}

/// cf-register: record the installed binary as target, state only.
/// Bytes must hash to a trusted digest; never executed.
pub fn register_cloudflared(root: &Path, arch_in: Option<&str>) -> io::Result<Vec<String>> {
    let arch = arch_name(arch_in)?;
    crate::safe_open::ensure_state_dir(root)?;
    let _lock = try_flock(&root.join("etc/ddr/.abox-cloudflared.lock"))?
        .ok_or_else(|| denied("another cloudflared state operation is in progress"))?;
    let bin = root.join(CF_BIN_REL);
    if sha256_of(&bin)?.is_none() {
        return Err(invalid_data(
            "cloudflared is not installed; cannot register a target version",
        ));
    }
    let inst = cf_identify(root, &arch, None)?.ok_or_else(|| {
        invalid_data(
            "registration refused: installed cloudflared matches no trusted digest (unknown version or tampered); not registered, not executed",
        )
    })?;
    // Re-hash at commit so a swap since identification is refused.
    let want = cf_trusted_sha256(&inst, &arch).ok_or_else(|| {
        invalid_data(format!(
            "registration refused: no trusted digest for cloudflared {inst} ({arch})"
        ))
    })?;
    if sha256_of(&bin)?.as_deref() != Some(want) {
        return Err(invalid_data(format!(
            "registration refused: installed cloudflared {inst} ({arch}) does not match its trusted digest"
        )));
    }
    write_state(
        &root.join(CF_VERSION_REL),
        format!("{inst}\n").as_bytes(),
        0o600,
    )?;
    Ok(vec![format!(
        "registered cloudflared target {inst} (state only; nothing downloaded or restarted)"
    )])
}

// =====================================================================
// wgcf / WARP bootstrap (Bash 08-argo-traffic.sh)
// =====================================================================

pub const WGCF_BIN_REL: &str = "usr/local/bin/wgcf";
pub const WGCF_VERSION_REL: &str = "etc/ddr/.abox-wgcf-version";
pub const WGCF_OWNED_REL: &str = "etc/ddr/.abox-wgcf-owned";
pub const WARP_STATE_REL: &str = "etc/ddr/warp";

/// Parse a wgcf release JSON -> (version, sha256 hex). API digest
/// first; `checksums_text` is the checksums.txt fallback content
/// when the asset carries no digest (Bash wgcf_resolve_latest).
pub fn wgcf_release_digest(
    release_json: &str,
    arch: &str,
    expected: Option<&str>,
    checksums_text: Option<&str>,
) -> io::Result<(String, String)> {
    if !matches!(arch, "amd64" | "arm64") {
        return Err(invalid(format!("bad arch {arch}")));
    }
    let v: Value = serde_json::from_str(release_json)
        .map_err(|e| invalid_data(format!("wgcf release metadata is not JSON: {e}")))?;
    if v.get("draft").and_then(|x| x.as_bool()) != Some(false)
        || v.get("prerelease").and_then(|x| x.as_bool()) != Some(false)
    {
        return Err(invalid_data("wgcf release is draft/prerelease or unmarked"));
    }
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .ok_or_else(|| invalid_data("wgcf release metadata has no tag_name"))?;
    let ver = tag
        .strip_prefix('v')
        .filter(|s| valid_version(s))
        .ok_or_else(|| invalid_data(format!("wgcf release tag {tag:?} is not vX.Y.Z")))?;
    if let Some(exp) = expected {
        if ver != exp {
            return Err(invalid_data(format!(
                "wgcf release tag {tag} != expected v{exp}"
            )));
        }
    }
    let asset = format!("wgcf_{ver}_linux_{arch}");
    let assets = v
        .get("assets")
        .and_then(|x| x.as_array())
        .ok_or_else(|| invalid_data("wgcf release metadata has no assets array"))?;
    let matching: Vec<&Value> = assets
        .iter()
        .filter(|a| a.get("name").and_then(|x| x.as_str()) == Some(asset.as_str()))
        .collect();
    if matching.len() != 1 {
        return Err(invalid_data(format!(
            "wgcf release must carry exactly one {asset} asset, found {}",
            matching.len()
        )));
    }
    if let Some(digest) = matching[0].get("digest").and_then(|x| x.as_str()) {
        // M16: a present-but-malformed API digest is an error,
        // never a silent downgrade to the unsigned checksums.txt.
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|h| valid_sha256_hex(h))
            .ok_or_else(|| {
                invalid_data(format!(
                    "wgcf asset digest {digest:?} is not sha256:<64hex>; refusing fallback (M16)"
                ))
            })?;
        return Ok((ver.to_string(), hex.to_ascii_lowercase()));
    }
    // checksums.txt fallback: exactly one line for the asset.
    let sums = checksums_text.ok_or_else(|| {
        invalid_data("wgcf asset has no API digest and no checksums.txt was fetched")
    })?;
    if sums.len() > 65536 {
        return Err(invalid_data("wgcf checksums.txt too large"));
    }
    let mut found: Vec<String> = Vec::new();
    for line in sums.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 {
            let name = fields[1].strip_prefix('*').unwrap_or(fields[1]);
            if name == asset {
                // M16: extra trailing fields or a malformed hex
                // for OUR asset poison the whole table; neither
                // is silently ignored. (checksums.txt is unsigned
                // and same-origin: transport integrity only.)
                if fields.len() != 2 || !valid_sha256_hex(fields[0]) {
                    return Err(invalid_data(
                        "wgcf checksums.txt has a malformed/extra-field line for the asset (M16)",
                    ));
                }
                found.push(fields[0].to_ascii_lowercase());
            }
        }
    }
    if found.len() != 1 {
        return Err(invalid_data(
            "wgcf checksums.txt does not uniquely list the asset",
        ));
    }
    Ok((ver.to_string(), found[0].clone()))
}

fn wgcf_recorded_version(root: &Path) -> Option<String> {
    let bytes = read_regular(&root.join(WGCF_VERSION_REL), 64)
        .ok()
        .flatten()?;
    let text = String::from_utf8(bytes).ok()?;
    let v = text.trim_end_matches(['\r', '\n']);
    valid_version(v).then(|| v.to_string())
}

fn wgcf_owned_record(root: &Path) -> Option<(String, String)> {
    let bytes = read_regular(&root.join(WGCF_OWNED_REL), 256)
        .ok()
        .flatten()?;
    let text = String::from_utf8(bytes).ok()?;
    let mut it = text.split_whitespace();
    let (ver, sha) = (it.next()?, it.next()?);
    if it.next().is_some() || !valid_version(ver) || !valid_sha256_hex(sha) {
        return None;
    }
    Some((ver.to_string(), sha.to_ascii_lowercase()))
}

fn wgcf_is_owned(root: &Path) -> Option<(String, String)> {
    let (ver, sha) = wgcf_owned_record(root)?;
    let bin_sha = sha256_of(&root.join(WGCF_BIN_REL)).ok().flatten()?;
    (bin_sha == sha).then_some((ver, sha))
}

fn wgcf_write_records(root: &Path, version: &str) -> io::Result<()> {
    let bin_sha = sha256_of(&root.join(WGCF_BIN_REL))?
        .ok_or_else(|| invalid_data("wgcf binary missing after install"))?;
    write_state(
        &root.join(WGCF_VERSION_REL),
        format!("{version}\n").as_bytes(),
        0o600,
    )?;
    write_state(
        &root.join(WGCF_OWNED_REL),
        format!("{version} {bin_sha}\n").as_bytes(),
        0o600,
    )
}

/// checksums.txt staging dir: under etc/ddr (0700, real dir,
/// symlink refused) -- never a predictable world-visible temp
/// path another local user could pre-plant as a symlink and have
/// curl write through / the digest read back from.
fn wgcf_checksums_stage(root: &Path) -> io::Result<PathBuf> {
    crate::safe_open::ensure_state_dir(root)?;
    stage_dir(root, "wgcf-sums")
}

fn resolve_wgcf_latest(
    root: &Path,
    exec: &mut dyn Executor,
    opts: &BootstrapOpts,
    arch: &str,
) -> io::Result<(String, String)> {
    let json_text = match &opts.release_json {
        Some(j) => j.clone(),
        None if opts.live => github_api_get(
            exec,
            "https://api.github.com/repos/ViRb3/wgcf/releases/latest",
        )?,
        None => {
            return Err(denied(
                "wgcf latest resolution requires --live + ABOX_RS_ALLOW_LIVE=1 (or --release-json FILE)",
            ))
        }
    };
    match wgcf_release_digest(&json_text, arch, None, None) {
        Ok(r) => Ok(r),
        Err(first) => {
            // checksums.txt fallback needs the version from the tag.
            let v: Value = match serde_json::from_str(&json_text) {
                Ok(v) => v,
                Err(_) => return Err(first),
            };
            let tag = v.get("tag_name").and_then(|x| x.as_str()).unwrap_or("");
            let ver = tag.strip_prefix('v').filter(|s| valid_version(s));
            let Some(ver) = ver else { return Err(first) };
            if !opts.live {
                return Err(first);
            }
            // M16: only fetch checksums.txt when the release
            // actually lists it as an asset.
            let listed = v.get("assets").and_then(|a| a.as_array()).is_some_and(|a| {
                a.iter()
                    .any(|x| x.get("name").and_then(|n| n.as_str()) == Some("checksums.txt"))
            });
            if !listed {
                return Err(first);
            }
            let stage = wgcf_checksums_stage(root)?;
            let dest = stage.join("checksums.txt");
            let url =
                format!("https://github.com/ViRb3/wgcf/releases/download/v{ver}/checksums.txt");
            let fetched = (|| -> io::Result<String> {
                // Fresh 0700 stage: dest must not pre-exist (a
                // planted symlink would redirect curl's write).
                if fs::symlink_metadata(&dest).is_ok() {
                    return Err(invalid_data(
                        "wgcf checksums staging file pre-exists; refusing",
                    ));
                }
                fetch_upstream(exec, &url, &dest, 1 << 20)?;
                let bytes = read_regular(&dest, 1 << 20)?
                    .ok_or_else(|| invalid_data("wgcf checksums.txt download produced no file"))?;
                String::from_utf8(bytes)
                    .map_err(|_| invalid_data("wgcf checksums.txt is not UTF-8"))
            })();
            let _ = fs::remove_dir_all(&stage);
            let sums = fetched?;
            wgcf_release_digest(&json_text, arch, None, Some(&sums))
        }
    }
}

fn resolve_wgcf_exact(
    exec: &mut dyn Executor,
    opts: &BootstrapOpts,
    arch: &str,
    version: &str,
) -> io::Result<String> {
    let json_text = match &opts.exact_release_json {
        Some(j) => j.clone(),
        None if opts.live => github_api_get(
            exec,
            &format!("https://api.github.com/repos/ViRb3/wgcf/releases/tags/v{version}"),
        )?,
        None => return Err(denied("wgcf exact-version resolution requires live")),
    };
    let (_, sha) = wgcf_release_digest(&json_text, arch, Some(version), None)?;
    Ok(sha)
}

/// warp_fetch_wgcf: ensure a verified, A-Box-owned wgcf binary.
/// Foreign/tampered bytes are never overwritten or executed.
pub fn fetch_wgcf(
    root: &Path,
    exec: &mut dyn Executor,
    opts: &BootstrapOpts,
) -> io::Result<Vec<String>> {
    let arch = arch_name(opts.arch.as_deref())?;
    crate::safe_open::ensure_state_dir(root)?;
    let mut notes = Vec::new();
    let bin = root.join(WGCF_BIN_REL);

    // Explicit from-file seam binds version+digest directly.
    if let Some(src) = &opts.from_file {
        let ver = opts
            .version
            .clone()
            .filter(|v| valid_version(v))
            .ok_or_else(|| invalid("--from-file wgcf needs --version X.Y.Z"))?;
        let want = opts
            .sha256
            .clone()
            .filter(|s| valid_sha256_hex(s))
            .ok_or_else(|| invalid("--from-file wgcf needs --sha256 <64hex>"))?
            .to_ascii_lowercase();
        if let Some((owned_ver, _)) = wgcf_is_owned(root) {
            if version_compare(&owned_ver, &ver).is_some_and(|c| c >= 0) {
                notes.push(format!("wgcf {owned_ver} already owned/current"));
                return Ok(notes);
            }
        } else if bin.exists() {
            return Err(denied(
                "/usr/local/bin/wgcf already exists but is not A-Box-owned; refusing to overwrite or execute it",
            ));
        }
        let bytes = read_regular(src, 512 << 20)?
            .ok_or_else(|| invalid_data(format!("--from-file {} missing", src.display())))?;
        if !bytes.starts_with(b"\x7fELF") {
            return Err(invalid_data("wgcf --from-file is not an ELF binary"));
        }
        if tx::sha256_hex(&bytes) != want {
            return Err(invalid_data(
                "wgcf sha256 mismatch (supply-chain integrity protection)",
            ));
        }
        let stage = stage_dir(root, "wgcf")?;
        let staged = stage.join("wgcf");
        write_state(&staged, &bytes, 0o755)?;
        install_binary_atomic(&staged, &bin)?;
        let _ = fs::remove_dir_all(&stage);
        wgcf_write_records(root, &ver)?;
        notes.push(format!("wgcf {ver} installed from file (sha256 verified)"));
        return Ok(notes);
    }

    let (ver, digest) = match resolve_wgcf_latest(root, exec, opts, &arch) {
        Ok(r) => r,
        Err(e) => {
            // Metadata unavailable: retain an owned binary, else fail
            // closed (never install/execute unverified bytes).
            if let Some((owned_ver, _)) = wgcf_is_owned(root) {
                notes.push(format!(
                    "wgcf latest unavailable ({e}); keeping owned {owned_ver}"
                ));
                return Ok(notes);
            }
            return Err(e);
        }
    };

    if bin.exists() || fs::symlink_metadata(&bin).is_ok() {
        let installed_digest = sha256_of(&bin).ok().flatten().unwrap_or_default();
        if let Some((owned_ver, _)) = wgcf_is_owned(root) {
            match version_compare(&owned_ver, &ver) {
                Some(0) | Some(1) => {
                    let _ = write_state(
                        &root.join(WGCF_VERSION_REL),
                        format!("{owned_ver}\n").as_bytes(),
                        0o600,
                    );
                    notes.push(format!("wgcf {owned_ver} already owned/current"));
                    return Ok(notes);
                }
                Some(-1) => {}
                _ => {
                    notes.push(format!("wgcf {owned_ver} kept (version compare failed)"));
                    return Ok(notes);
                }
            }
        } else if installed_digest == digest {
            // Bytes are exactly the verified latest asset: adopt
            // without executing them.
            wgcf_write_records(root, &ver)?;
            notes.push(format!("wgcf {ver} adopted (bytes match verified digest)"));
            return Ok(notes);
        } else {
            // Legacy adoption via the recorded version's exact digest.
            let legacy = wgcf_recorded_version(root).and_then(|rec| {
                let sha = resolve_wgcf_exact(exec, opts, &arch, &rec).ok()?;
                (installed_digest == sha).then_some(rec)
            });
            match legacy {
                Some(rec) => {
                    wgcf_write_records(root, &rec)?;
                    notes.push(format!("wgcf {rec} legacy-adopted (exact digest match)"));
                    match version_compare(&rec, &ver) {
                        Some(-1) => {}
                        _ => return Ok(notes),
                    }
                }
                None => {
                    return Err(denied(
                        "/usr/local/bin/wgcf already exists but is not A-Box-owned (no ownership record, or its contents were replaced); refusing to overwrite or execute it. Move or remove it first, then retry",
                    ))
                }
            }
        }
    }

    if !opts.live {
        return Err(denied(
            "wgcf download requires --live + ABOX_RS_ALLOW_LIVE=1 (or --from-file FILE --version V --sha256 H)",
        ));
    }
    let stage = stage_dir(root, "wgcf")?;
    let staged = stage.join("wgcf");
    let dl = download_verified(
        exec,
        &format!("wgcf_{ver}_linux_{arch}"),
        &format!("https://github.com/ViRb3/wgcf/releases/download/v{ver}/wgcf_{ver}_linux_{arch}"),
        &digest,
        &staged,
    );
    if let Err(e) = dl {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    let bytes = read_regular(&staged, 512 << 20)?.unwrap_or_default();
    if !bytes.starts_with(b"\x7fELF") {
        let _ = fs::remove_dir_all(&stage);
        return Err(invalid_data("downloaded wgcf is not an ELF binary"));
    }
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
    install_binary_atomic(&staged, &bin)?;
    let _ = fs::remove_dir_all(&stage);
    wgcf_write_records(root, &ver)?;
    notes.push(format!("wgcf {ver} installed (sha256 verified)"));
    Ok(notes)
}

/// chmod 0600 a secret-bearing wgcf file, failing loudly: the
/// account/profile carry credentials and the WireGuard private
/// key, so a silent chmod failure must never ride along with a
/// "0600" success note.
fn wgcf_chmod_600(path: &Path, what: &str) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        invalid_data(format!(
            "wgcf {what} chmod 0600 failed for {}: {e}",
            path.display()
        ))
    })
}

/// warp_register_profile: fetch wgcf, register only with explicit
/// consent and only when no account is persisted, generate the
/// profile into etc/ddr/warp (0700 dir, 0600 files). Returns notes
/// plus the profile path (root-relative). The profile contains the
/// WireGuard private key: never echo it.
pub fn warp_register_profile(
    root: &Path,
    exec: &mut dyn Executor,
    opts: &BootstrapOpts,
) -> io::Result<(Vec<String>, PathBuf)> {
    let mut notes = fetch_wgcf(root, exec, opts)?;
    let state_dir = root.join(WARP_STATE_REL);
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_private_dir(root, WARP_STATE_REL)?;
    let account = state_dir.join("wgcf-account.toml");
    let profile = state_dir.join("wgcf-profile.conf");
    let account_ok = read_regular(&account, 1 << 20)?.is_some();
    // wgcf writes wgcf-account.toml / wgcf-profile.conf into cwd;
    // run_in_dir pins cwd to the state dir like Bash.
    let bin_s = root.join(WGCF_BIN_REL).to_string_lossy().into_owned();
    if !account_ok {
        let consent =
            opts.consent || std::env::var("ABOX_WARP_ENABLE").ok().as_deref() == Some("1");
        if !consent {
            return Err(denied(
                "WARP anonymous registration needs explicit consent (--yes or ABOX_WARP_ENABLE=1)",
            ));
        }
        if !opts.live {
            return Err(denied(
                "WARP registration requires --live + ABOX_RS_ALLOW_LIVE=1",
            ));
        }
        exec.run_in_dir(&state_dir, &[&bin_s, "register", "--accept-tos"])?;
        if read_regular(&account, 1 << 20)?.is_none() {
            return Err(invalid_data(
                "wgcf register produced no account file in the state dir",
            ));
        }
        notes.push("WARP account registered (anonymous, credentials stored locally)".into());
    }
    wgcf_chmod_600(&account, "account")?;
    if opts.live {
        exec.run_in_dir(&state_dir, &[&bin_s, "generate"])?;
    } else {
        notes.push("wgcf generate skipped offline; using persisted profile".into());
    }
    let profile_bytes = read_regular(&profile, 1 << 20)?
        .ok_or_else(|| invalid_data("wgcf profile missing (etc/ddr/warp/wgcf-profile.conf)"))?;
    wgcf_chmod_600(&profile, "profile")?;
    if !String::from_utf8_lossy(&profile_bytes).contains("PrivateKey") {
        return Err(invalid_data("wgcf profile has no PrivateKey"));
    }
    notes.push("WARP profile ready (etc/ddr/warp/wgcf-profile.conf, 0600)".into());
    Ok((notes, profile))
}

// =====================================================================
// Cron guard bodies (Bash 16-optbatch.sh + user_guard_tick)
// =====================================================================

pub const OPT_STATE_REL: &str = "etc/ddr/optbatch";

fn opt_dir(root: &Path) -> PathBuf {
    root.join(OPT_STATE_REL)
}

fn ensure_opt_dir(root: &Path) -> io::Result<PathBuf> {
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_private_dir(root, OPT_STATE_REL)
}

/// Civil (year, month, day, hh, mm) from epoch, UTC.
pub fn civil_utc(epoch: i64) -> (i64, u32, u32, u32, u32) {
    let days = epoch.div_euclid(86400);
    let secs = epoch.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (
        if m <= 2 { y + 1 } else { y },
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
    )
}

/// Local period + HH:MM via `date` when live (Bash uses local
/// time for quota period/window); UTC from `now` otherwise.
pub fn local_period_hhmm(exec: &mut dyn Executor, live: bool, now: i64) -> (String, String) {
    if live {
        if let Ok(out) = exec.run_stdin(&["date", "+%Y-%m %H:%M"], b"") {
            let mut it = out.split_whitespace();
            if let (Some(p), Some(h)) = (it.next(), it.next()) {
                if crate::health::valid_traffic_period(p) && h.len() == 5 && h.as_bytes()[2] == b':'
                {
                    return (p.to_string(), h.to_string());
                }
            }
        }
    }
    let (y, m, _d, hh, mm) = civil_utc(now);
    (format!("{y:04}-{m:02}"), format!("{hh:02}:{mm:02}"))
}

// ---------- notify (deduped, secret-safe) ----------

fn notify_config(root: &Path) -> crate::ops::NotifyConfig {
    let mut cfg = crate::ops::NotifyConfig {
        telegram_token: String::new(),
        telegram_chat_id: String::new(),
        ntfy_url: String::new(),
        webhook_url: String::new(),
        email: String::new(),
    };
    for rel in ["etc/ddr/.notify.json", "etc/ddr/notify.json"] {
        let Some(bytes) = read_regular(&root.join(rel), 1 << 20).ok().flatten() else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        if let Some(tg) = v.get("telegram") {
            cfg.telegram_token = s(tg, "bot_token");
            cfg.telegram_chat_id = s(tg, "chat_id");
        }
        if cfg.telegram_token.is_empty() {
            cfg.telegram_token = s(&v, "telegram_token");
            cfg.telegram_chat_id = s(&v, "telegram_chat_id");
        }
        cfg.ntfy_url = s(&v, "ntfy_url");
        cfg.webhook_url = s(&v, "webhook_url");
        cfg.email = s(&v, "email");
        break;
    }
    cfg
}

/// Deduped notify (Bash opt_notify_once): same key at most once
/// per TTL. Offline: nothing sent, dedupe not recorded, note says
/// so. Secret-bearing URLs ride curl --config stdin, never argv.
#[allow(clippy::too_many_arguments)]
pub fn notify_once(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    key: &str,
    ttl_secs: i64,
    title: &str,
    body: &str,
) -> Vec<String> {
    let cfg = notify_config(root);
    if !cfg.configured() {
        return vec![];
    }
    let dir = match ensure_opt_dir(root) {
        Ok(d) => d,
        Err(e) => return vec![format!("notify state unavailable: {e}")],
    };
    let dedupe_path = dir.join("notify-dedupe.json");
    let mut dedupe: Value = read_regular(&dedupe_path, 1 << 20)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let key = &crate::ops::notify_dedupe_key(key, "");
    let last = dedupe.get(key.as_str()).and_then(|v| v.as_i64());
    if ttl_secs > 0 && !crate::ops::dedupe_should_send(last, now, ttl_secs) {
        return vec![format!("notify {key} deduped (ttl {ttl_secs}s)")];
    }
    if !live {
        return vec![format!(
            "notify {key} skipped offline (needs --live + ABOX_RS_ALLOW_LIVE=1)"
        )];
    }
    let host = crate::safe_open::read_capped_string(
        root.join("etc/hostname"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map(|s| s.trim().to_string())
    .ok()
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "vps".into());
    let (msgs, _skipped) = crate::ops::build_notify_messages(&cfg, &host, title, body);
    let mut sent = false;
    for m in &msgs {
        // One shared shape with the ops path (N-01/H-20): argv
        // is fixed flags only; URL/token/payload ride the
        // escaped --config stdin, invisible to ps.
        let ok = match m {
            crate::ops::NotifyMessage::Email { .. } => crate::ops::send_email_message(m).is_ok(),
            _ => match crate::ops::notify_curl_plan(m, 10) {
                Ok((argv, config)) => {
                    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                    exec.run_stdin(&refs, config.as_bytes()).is_ok()
                }
                Err(_) => false,
            },
        };
        sent |= ok;
    }
    if !sent {
        return vec![format!("notify {key} send failed on all channels")];
    }
    dedupe[key.as_str()] = json!(now);
    let _ = write_state(
        &dedupe_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&dedupe)
                .expect("serializing a serde_json::Value cannot fail")
        )
        .as_bytes(),
        0o600,
    );
    vec![format!("notify {key} sent")]
}

// ---------- trial-run auto-rollback ----------

fn trial_file(root: &Path) -> PathBuf {
    opt_dir(root).join("trial.json")
}
fn trial_snapshot(root: &Path) -> PathBuf {
    opt_dir(root).join("trial-snapshot")
}

/// Map a recorded absolute file path into the sandbox root
/// (prod root=/ keeps it verbatim). Refuses `..` escapes.
fn root_map(root: &Path, abs: &str) -> io::Result<PathBuf> {
    if !abs.starts_with('/') || abs.split('/').any(|p| p == "..") {
        return Err(invalid(format!("trial file path {abs:?} refused")));
    }
    if root == Path::new("/") {
        Ok(PathBuf::from(abs))
    } else {
        Ok(root.join(abs.trim_start_matches('/')))
    }
}

/// opt_trial_begin: snapshot + deadline, single slot. An expired
/// trial is rolled back first; a live unconfirmed trial refuses.
pub fn trial_begin(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    label: &str,
    file_abs: &str,
    minutes: i64,
) -> io::Result<Vec<String>> {
    if !(1..=120).contains(&minutes) {
        return Err(invalid("trial minutes must be 1-120"));
    }
    let file = root_map(root, file_abs)?;
    ensure_opt_dir(root)?;
    // Roll back an expired trial FIRST: it may delete or restore
    // this very file, so metadata/snapshot taken beforehand would
    // record the pre-rollback state (ds21: a restored original was
    // then snapshotted as ABSENT and deleted by the next rollback).
    let mut notes = trial_check(root, exec, live, now)?;
    if trial_file(root).exists() || fs::symlink_metadata(trial_file(root)).is_ok() {
        return Err(denied(
            "a trial is already pending; confirm it or let it roll back first",
        ));
    }
    // N-22 snapshot semantics: a file that does not exist yet
    // snapshots as ABSENT; rollback deletes it again instead of
    // restoring a synthetic empty file.
    let meta = match fs::symlink_metadata(&file) {
        Ok(m) => {
            if !m.file_type().is_file() {
                return Err(invalid_data(format!(
                    "trial file {file_abs} is not a regular file"
                )));
            }
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let (mode, absent) = match &meta {
        Some(m) => {
            let bytes = crate::safe_open::read_capped(&file, crate::safe_open::CAP_LARGE_BYTES)?;
            write_state(&trial_snapshot(root), &bytes, 0o600)?;
            (format!("{:o}", m.permissions().mode() & 0o7777), false)
        }
        None => {
            let _ = fs::remove_file(trial_snapshot(root));
            ("600".to_string(), true)
        }
    };
    let state = json!({
        "label": label,
        "file": file_abs,
        "mode": mode,
        "absent": absent,
        "deadline": now + minutes * 60,
    });
    write_state(&trial_file(root), format!("{}\n", state).as_bytes(), 0o600)?;
    let timer_note = match install_trial_timer(root, exec, live) {
        Ok(note) => note,
        Err(e) => {
            // No rollback timer = no trial: a lockout with no way back
            // is exactly what the trial net exists to prevent.
            let _ = fs::remove_file(trial_file(root));
            let _ = fs::remove_file(trial_snapshot(root));
            return Err(e);
        }
    };
    notes.push(timer_note);
    notes.push(format!(
        "trial '{label}' begun for {file_abs}; auto-rollback at {} unless confirmed",
        now + minutes * 60
    ));
    Ok(notes)
}

pub fn trial_confirm(root: &Path) -> io::Result<Vec<String>> {
    let f = trial_file(root);
    let Some(bytes) = read_regular(&f, 1 << 20)? else {
        return Ok(vec!["no trial pending".into()]);
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    let label = v.get("label").and_then(|x| x.as_str()).unwrap_or("");
    let _ = fs::remove_file(&f);
    let _ = fs::remove_file(trial_snapshot(root));
    let mut notes = remove_trial_timer(root);
    // Legacy menu state file, if present.
    let _ = fs::remove_file(root.join("etc/ddr/ssh-trial.state"));
    notes.push(format!("trial '{label}' confirmed; change kept"));
    Ok(notes)
}

fn sshd_reload(exec: &mut dyn Executor) -> bool {
    for argv in [
        vec!["systemctl", "reload", "ssh"],
        vec!["systemctl", "reload", "sshd"],
        vec!["rc-service", "sshd", "reload"],
        vec!["rc-service", "ssh", "reload"],
    ] {
        if exec.run(&argv).is_ok() {
            return true;
        }
    }
    false
}

/// Rollback notification: success once; reload failure under a
/// distinct dedupe key with an hourly TTL, because the retained
/// trial retries every minute and must neither stay silent nor
/// spam every retry (ds21).
fn trial_rollback_notify(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    deadline: i64,
    label: &str,
    reload_failed: bool,
) -> Vec<String> {
    if reload_failed {
        notify_once(
            root,
            exec,
            live,
            now,
            &format!("trial-rollback-reload-failed-{deadline}"),
            3600,
            "trial rollback sshd reload FAILED",
            &format!(
                "trial '{label}' expired and its file was restored, but sshd -t/reload failed; the running sshd may still use the trial config. Trial state and timer are kept and retry every minute."
            ),
        )
    } else {
        notify_once(
            root,
            exec,
            live,
            now,
            &format!("trial-rollback-{deadline}"),
            0,
            "trial rolled back",
            &format!("trial '{label}' expired unconfirmed and was rolled back"),
        )
    }
}

/// opt_trial_check: restore the snapshot once the deadline passes
/// unconfirmed. SSH drop-in trials reload sshd after `sshd -t`.
pub fn trial_check(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
) -> io::Result<Vec<String>> {
    let f = trial_file(root);
    let Some(bytes) = read_regular(&f, 1 << 20)? else {
        // Legacy menu-only state (deadline only, no snapshot): the
        // snapshot-less form cannot roll back; report honestly and
        // clear it once expired so it cannot wedge forever.
        let legacy = root.join("etc/ddr/ssh-trial.state");
        if let Some(b) = read_regular(&legacy, 1024)? {
            let deadline: i64 = String::from_utf8_lossy(&b).trim().parse().unwrap_or(0);
            if deadline > 0 && now >= deadline {
                let _ = fs::remove_file(&legacy);
                return Ok(vec![
                    "legacy ssh-trial.state expired without snapshot; cleared (no rollback possible from deadline-only record)".into(),
                ]);
            }
        }
        let mut notes = remove_trial_timer(root);
        notes.push("trial: none pending".into());
        return Ok(notes);
    };
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| invalid_data(format!("trial state malformed: {e}")))?;
    let deadline = v.get("deadline").and_then(|x| x.as_i64()).unwrap_or(0);
    let file_abs = v.get("file").and_then(|x| x.as_str()).unwrap_or("");
    let mode_s = v.get("mode").and_then(|x| x.as_str()).unwrap_or("600");
    let label = v.get("label").and_then(|x| x.as_str()).unwrap_or("");
    if deadline <= 0 || file_abs.is_empty() {
        return Err(invalid_data("trial state missing deadline/file"));
    }
    if now < deadline {
        return Ok(vec![format!("trial '{label}' pending until {deadline}")]);
    }
    let snap = trial_snapshot(root);
    let file = root_map(root, file_abs)?;
    let mut notes = Vec::new();
    // ds21: file restored but sshd not reloaded = rollback NOT
    // complete. State/snapshot/timer are kept so the per-minute
    // timer retries instead of the lockout becoming permanent
    // with no record left.
    let mut reload_failed = false;
    if v.get("absent").and_then(|x| x.as_bool()) == Some(true) {
        // Snapshot was absence: rollback removes the file.
        if fs::symlink_metadata(&file)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(invalid_data(format!(
                "trial target {file_abs} became a symlink; refusing rollback delete"
            )));
        }
        match fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            // ds21: never claim "removed" (and clear state) when
            // the delete failed, e.g. target became a directory.
            Err(e) => {
                return Err(invalid_data(format!(
                    "trial rollback delete of {file_abs} failed: {e}; trial state kept for retry"
                )))
            }
        }
        notes.push(format!(
            "trial '{label}' expired unconfirmed; {file_abs} restored from snapshot (absent, removed)"
        ));
        if file_abs.starts_with("/etc/ssh/") && live {
            if exec.run(&["sshd", "-t"]).is_err() {
                reload_failed = true;
                notes.push("sshd -t failed; sshd not reloaded".into());
            } else if sshd_reload(exec) {
                notes.push("sshd reloaded after trial rollback".into());
            } else {
                reload_failed = true;
                notes.push("sshd reload failed after trial rollback".into());
            }
        }
        notes.extend(trial_rollback_notify(
            root,
            exec,
            live,
            now,
            deadline,
            label,
            reload_failed,
        ));
    } else if let Some(snap_bytes) = read_regular(&snap, 64 << 20)? {
        if fs::symlink_metadata(&file)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(invalid_data(format!(
                "trial target {file_abs} became a symlink; refusing rollback write"
            )));
        }
        let mode = u32::from_str_radix(mode_s, 8).unwrap_or(0o600);
        write_state(&file, &snap_bytes, mode)?;
        notes.push(format!(
            "trial '{label}' expired unconfirmed; {file_abs} restored from snapshot"
        ));
        if file_abs.starts_with("/etc/ssh/") {
            if live {
                if exec.run(&["sshd", "-t"]).is_ok() {
                    if sshd_reload(exec) {
                        notes.push("sshd reloaded after trial rollback".into());
                    } else {
                        reload_failed = true;
                        notes.push("sshd reload failed after trial rollback".into());
                    }
                } else {
                    reload_failed = true;
                    notes.push("sshd -t failed; sshd not reloaded".into());
                }
            } else {
                notes.push("sshd reload skipped offline".into());
            }
        }
        notes.extend(trial_rollback_notify(
            root,
            exec,
            live,
            now,
            deadline,
            label,
            reload_failed,
        ));
    } else {
        notes.push(format!(
            "trial '{label}' expired but snapshot missing; state cleared, file left as-is"
        ));
        notes.extend(notify_once(
            root,
            exec,
            live,
            now,
            &format!("trial-rollback-{deadline}"),
            0,
            "trial rollback FAILED",
            &format!(
                "trial '{label}' expired but its snapshot is missing; {file_abs} was left as-is and needs manual restore"
            ),
        ));
    }
    if reload_failed {
        return Err(invalid_data(format!(
            "trial rollback restored {file_abs} but sshd reload failed; trial state, snapshot and timer kept for retry: {}",
            notes.join(" | ")
        )));
    }
    let _ = fs::remove_file(&f);
    let _ = fs::remove_file(&snap);
    notes.extend(remove_trial_timer(root));
    Ok(notes)
}

/// Force-expire the pending trial (immediate rollback).
pub fn trial_rollback_now(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
) -> io::Result<Vec<String>> {
    let f = trial_file(root);
    if let Some(bytes) = read_regular(&f, 1 << 20)? {
        let mut v: Value = serde_json::from_slice(&bytes)
            .map_err(|e| invalid_data(format!("trial state malformed: {e}")))?;
        v["deadline"] = json!(1);
        write_state(&f, format!("{}\n", v).as_bytes(), 0o600)?;
    }
    trial_check(root, exec, live, now)
}

// ---------- SSH authorized_keys validation + trial timer ----------

const TRIAL_TIMER_REL: &str = "etc/cron.d/abox-ssh-trial";
const TRIAL_TIMER_MARKER: &str = "# Managed by A-Box (trial rollback timer)";
const TRIAL_TIMER_CMD_ALPINE: &str = "* * * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard trial-check --root / --live >/dev/null 2>&1";
const TRIAL_TIMER_CMD_CRON_D: &str = "* * * * * root ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard trial-check --root / --live >/dev/null 2>&1";

/// Dedicated per-minute rollback timer, independent of the
/// USERGUARD cron block (only installed for multi-user hosts):
/// a single-user SSH trial previously had NO rollback timer at
/// all once the operator was locked out (Neon N5). Removed on
/// confirm and on rollback; probe_tick also runs trial_check as
/// a second net (PROBE cron is always installed).
fn install_trial_timer(root: &Path, exec: &mut dyn Executor, live: bool) -> io::Result<String> {
    // N-22: Alpine busybox crond never reads /etc/cron.d; its
    // per-minute table is /etc/crontabs/root (no user column).
    // Installing only cron.d there left the trial with no
    // rollback timer at all.
    if detect_distro(root) == Distro::Alpine {
        let path = root.join("etc/crontabs/root");
        crate::safe_open::ensure_dir_mode(
            root,
            "etc/crontabs",
            &crate::safe_open::EnsureDir {
                mode: 0o755,
                chmod_existing: false,
                chown_root: false,
            },
        )?;
        // ds21: only a genuinely absent crontab reads as empty.
        // Any other read failure (permission, oversize, non-UTF8)
        // aborts: treating it as empty would overwrite the shared
        // etc/crontabs/root and delete foreign cron jobs.
        let existing = match crate::safe_open::read_capped_string(
            &path,
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(invalid_data(format!(
                    "etc/crontabs/root unreadable ({e}); refusing to overwrite the shared crontab to install the trial timer"
                )))
            }
        };
        // ds21: the marker alone does not prove the timer exists.
        // Normalise to exactly one canonical marker+command block,
        // preserving every foreign line; a marker with a deleted
        // or corrupted command is repaired, duplicates collapse.
        let mut kept: Vec<&str> = existing
            .lines()
            .filter(|l| {
                !l.contains(TRIAL_TIMER_MARKER)
                    && !(l.contains("guard trial-check") && l.contains("abox-rs"))
            })
            .collect();
        kept.push(TRIAL_TIMER_MARKER);
        kept.push(TRIAL_TIMER_CMD_ALPINE);
        let body = format!("{}\n", kept.join("\n"));
        if body != existing {
            write_state(&path, body.as_bytes(), 0o600)?;
        }
        // M16: a crontabs line under a stopped crond never
        // fires -- the rollback net would be fictional. Live:
        // enable+start+verify crond, roll the timer back on
        // failure (trial_begin then aborts the trial).
        if live {
            let cron_ok = exec.run(&["rc-update", "add", "crond", "default"]).is_ok()
                && (exec
                    .run_status(&["rc-service", "crond", "status"], b"")
                    .map(|(ok, _)| ok)
                    .unwrap_or(false)
                    || exec.run(&["rc-service", "crond", "start"]).is_ok())
                && exec
                    .run_status(&["rc-service", "crond", "status"], b"")
                    .map(|(ok, _)| ok)
                    .unwrap_or(false);
            if !cron_ok {
                let _ = remove_trial_timer(root);
                return Err(invalid_data(
                    "Alpine crond could not be enabled/started/verified; trial timer rolled back (M16)",
                ));
            }
            return Ok(
                "trial rollback timer installed (etc/crontabs/root); crond enabled and running"
                    .into(),
            );
        }
        return Ok(
            "trial rollback timer installed (etc/crontabs/root); crond enable/verify skipped offline"
                .into(),
        );
    }
    let path = root.join(TRIAL_TIMER_REL);
    crate::safe_open::ensure_dir_mode(
        root,
        "etc/cron.d",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )?;
    let body = format!("{TRIAL_TIMER_MARKER}\n{TRIAL_TIMER_CMD_CRON_D}\n");
    write_state(&path, body.as_bytes(), 0o644)?;
    Ok("trial rollback timer installed (etc/cron.d/abox-ssh-trial)".into())
}

/// Remove the trial timer; returns warning notes for anything
/// that could not be removed (ds21 sweep: silently leaving the
/// per-minute timer behind after confirm/rollback, e.g. an
/// unreadable shared crontab, must be visible, not swallowed).
fn remove_trial_timer(root: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    let path = root.join(TRIAL_TIMER_REL);
    match crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => {
            if text.contains(TRIAL_TIMER_MARKER) {
                if let Err(e) = fs::remove_file(&path) {
                    if e.kind() != io::ErrorKind::NotFound {
                        notes.push(format!(
                            "trial timer removal failed: {TRIAL_TIMER_REL}: {e}"
                        ));
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => notes.push(format!(
            "trial timer removal failed: {TRIAL_TIMER_REL} unreadable ({e})"
        )),
    }
    // Alpine form: strip our marker + command lines from the
    // shared crontabs/root, preserving every foreign line.
    let crontabs = root.join("etc/crontabs/root");
    match crate::safe_open::read_capped_string(&crontabs, crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) => {
            if text.contains(TRIAL_TIMER_MARKER) {
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|l| {
                        !l.contains(TRIAL_TIMER_MARKER)
                            && !(l.contains("guard trial-check") && l.contains("abox-rs"))
                    })
                    .collect();
                let body = if kept.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", kept.join("\n"))
                };
                if let Err(e) = write_state(&crontabs, body.as_bytes(), 0o600) {
                    notes.push(format!(
                        "trial timer removal failed: etc/crontabs/root: {e}"
                    ));
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => notes.push(format!(
            "trial timer removal failed: etc/crontabs/root unreadable ({e})"
        )),
    }
    notes
}

fn ssh_blob_fields(blob: &[u8]) -> Option<Vec<&[u8]>> {
    let mut fields = Vec::new();
    let mut rest = blob;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        if rest.len() < len {
            return None;
        }
        fields.push(&rest[..len]);
        rest = &rest[len..];
    }
    Some(fields)
}

/// One authorized_keys line carries a structurally valid,
/// sshd-acceptable public key. Non-empty garbage, a truncated
/// blob, or a type/blob mismatch does not count (Neon N5).
/// Certificate keys do not count: expiry/principals are not
/// verified here, so they cannot be the sole lockout guard.
pub fn valid_authorized_key_line(line: &str) -> bool {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    const TYPES: &[&str] = &[
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa",
    ];
    let Some(i) = tokens.iter().position(|t| TYPES.contains(t)) else {
        return false;
    };
    // ds21: tokens before the key type are authorized_keys
    // options. `cert-authority <key>` authorises a CA, it does
    // not let the bare key log in; unknown/invalid options make
    // sshd reject the line; value options (command=, from=,
    // expiry-time=, principals=, ...) restrict or replace the
    // login in ways this guard cannot verify. Fail closed: only
    // known login-preserving flag options count, in the single
    // comma-separated options field sshd defines.
    if i > 1 {
        return false;
    }
    if i == 1 {
        const SAFE_FLAGS: &[&str] = &[
            "restrict",
            "clear",
            "pty",
            "no-pty",
            "agent-forwarding",
            "no-agent-forwarding",
            "port-forwarding",
            "no-port-forwarding",
            "X11-forwarding",
            "no-X11-forwarding",
            "user-rc",
            "no-user-rc",
            "touch-required",
            "no-touch-required",
            "verify-required",
        ];
        if !tokens[0].split(',').all(|o| SAFE_FLAGS.contains(&o)) {
            return false;
        }
    }
    let (key_type, Some(b64)) = (tokens[i], tokens.get(i + 1)) else {
        return false;
    };
    if b64.len() % 4 != 0
        || !b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let Some(blob) = crate::core::base64_decode(b64) else {
        return false;
    };
    let Some(fields) = ssh_blob_fields(&blob) else {
        return false;
    };
    if fields.first().copied() != Some(key_type.as_bytes()) {
        return false;
    }
    match key_type {
        "ssh-ed25519" => fields.len() == 2 && fields[1].len() == 32,
        "sk-ssh-ed25519@openssh.com" => {
            fields.len() == 3 && fields[1].len() == 32 && !fields[2].is_empty()
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let curve = &key_type["ecdsa-sha2-".len()..];
            let point_len = match curve {
                "nistp256" => 65,
                "nistp384" => 97,
                _ => 133,
            };
            fields.len() == 3
                && fields[1] == curve.as_bytes()
                && fields[2].len() == point_len
                && fields[2].first() == Some(&4)
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            fields.len() == 4
                && fields[1] == b"nistp256"
                && fields[2].len() == 65
                && fields[2].first() == Some(&4)
                && !fields[3].is_empty()
        }
        "ssh-rsa" => fields.len() == 3 && !fields[1].is_empty() && fields[2].len() >= 128,
        _ => false,
    }
}

/// StrictModes judgement for one path (home, .ssh, key file):
/// not group/other-writable, and on the production root owned by
/// the user or root (ds21: home was only checked for
/// other-writable and ownership only on the key file, so sshd
/// would refuse keys this guard counted as usable).
fn strict_modes_path_ok(mode: u32, owner: u32, uid: u32, prod: bool) -> bool {
    mode & 0o022 == 0 && (!prod || owner == uid || owner == 0)
}

/// Users holding at least one valid authorized key sshd would
/// accept: regular non-symlink file, home/.ssh/file not
/// group/other-writable (StrictModes), and on the production
/// root owned by the user or root. Every login user counts, not
/// just root/ubuntu -- a single-user host whose operator is
/// `admin`/`debian`/`alice` was previously refused (or, with a
/// stray root file, waved through on a key nobody can use).
///
/// ds21: when etc/passwd is readable it is authoritative -- a
/// user absent from it, or present with a nologin/false shell,
/// is never resurrected through the root/ubuntu fallback (their
/// stray default-home keys counted as a usable login). The
/// fallback survives only when passwd is absent entirely
/// (sandbox fixtures); a present-but-unreadable passwd yields no
/// candidates (fail closed).
pub fn ssh_valid_key_users(root: &Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let mut candidates: Vec<(String, u32, String)> = Vec::new();
    match crate::safe_open::read_capped_string(
        root.join("etc/passwd"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(passwd) => {
            for line in passwd.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() < 7 {
                    continue;
                }
                let (user, home, shell) = (f[0], f[5], f[6]);
                if user.is_empty()
                    || !home.starts_with('/')
                    || home.split('/').any(|p| p == "..")
                    || shell.ends_with("nologin")
                    || shell.ends_with("/false")
                {
                    continue;
                }
                candidates.push((
                    user.to_string(),
                    f[2].parse().unwrap_or(u32::MAX),
                    home.to_string(),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            candidates.push(("root".to_string(), 0, "/root".to_string()));
            candidates.push(("ubuntu".to_string(), 1000, "/home/ubuntu".to_string()));
        }
        Err(_) => {}
    }
    let prod = root == Path::new("/");
    let mut valid = Vec::new();
    for (user, uid, home) in candidates {
        let home_path = root.join(home.trim_start_matches('/'));
        let ssh_dir = home_path.join(".ssh");
        let dir_ok = fs::symlink_metadata(&ssh_dir)
            .map(|m| m.file_type().is_dir() && strict_modes_path_ok(m.mode(), m.uid(), uid, prod))
            .unwrap_or(false);
        if !dir_ok {
            continue;
        }
        let home_ok = fs::symlink_metadata(&home_path)
            .map(|m| m.file_type().is_dir() && strict_modes_path_ok(m.mode(), m.uid(), uid, prod))
            .unwrap_or(false);
        if !home_ok {
            continue;
        }
        let mut has = false;
        for leaf in ["authorized_keys", "authorized_keys2"] {
            let path = ssh_dir.join(leaf);
            let Ok(m) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !m.file_type().is_file() || !strict_modes_path_ok(m.mode(), m.uid(), uid, prod) {
                continue;
            }
            if let Ok(text) =
                crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
            {
                if text.lines().any(valid_authorized_key_line) {
                    has = true;
                }
            }
        }
        if has {
            valid.push(user);
        }
    }
    valid
}

/// sshd config (main + drop-ins) explicitly forbids root login.
fn permit_root_login_no(root: &Path) -> bool {
    let mut files = vec![root.join("etc/ssh/sshd_config")];
    if let Ok(rd) = fs::read_dir(root.join("etc/ssh/sshd_config.d")) {
        let mut confs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        confs.sort();
        files.extend(confs);
    }
    files.iter().any(|f| {
        crate::safe_open::read_capped_string(f, crate::safe_open::CAP_CONFIG_BYTES)
            .map(|text| {
                text.lines().any(|l| {
                    let l = l.trim();
                    !l.starts_with('#')
                        && l.to_ascii_lowercase()
                            .replace('=', " ")
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .windows(2)
                            .any(|w| w == ["permitrootlogin", "no"])
                })
            })
            .unwrap_or(false)
    })
}

/// Roll back the SSH trial and only report success when the
/// snapshot restore is confirmed in the trial notes. A rollback
/// error, a missing snapshot ("file left as-is"), no pending
/// trial, or a failed sshd reload after restore are all Err:
/// the caller must never claim "trial rolled back" on those.
fn ssh_trial_rollback(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
) -> io::Result<Vec<String>> {
    let notes = trial_rollback_now(root, exec, live, now)
        .map_err(|e| invalid_data(format!("rollback error: {e}")))?;
    let restored = notes.iter().any(|n| n.contains("restored from snapshot"));
    let reload_failed = notes
        .iter()
        .any(|n| n.contains("sshd reload failed") || n.contains("sshd -t failed"));
    if restored && !reload_failed {
        Ok(notes)
    } else {
        Err(invalid_data(format!(
            "rollback not confirmed: {}",
            notes.join(" | ")
        )))
    }
}

/// Error for a failed SSH trial step, stating the rollback
/// outcome truthfully (confirmed vs FAILED with the reason).
fn ssh_trial_failure(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    what: &str,
) -> io::Error {
    match ssh_trial_rollback(root, exec, live, now) {
        Ok(_) => invalid_data(format!("{what}; trial rolled back")),
        Err(e) => invalid_data(format!(
            "{what}; trial rollback FAILED ({e}); the key-only drop-in may still be in effect -- restore etc/ssh/sshd_config.d/00-a-box-key-only.conf manually before closing this session"
        )),
    }
}

/// S5: keyboard-interactive directive name for the installed
/// OpenSSH. `KbdInteractiveAuthentication` exists only since
/// OpenSSH 8.7; older sshd (Debian 10/11 in the support matrix)
/// rejects it as an unknown option and `sshd -t` fails, so the
/// trial could never apply there. `sshd -T` output names the
/// spelling this sshd knows: new versions print
/// `kbdinteractiveauthentication`, old ones
/// `challengeresponseauthentication`. With no probe output
/// (offline), fall back to `ChallengeResponseAuthentication`,
/// which every version accepts (deprecated alias since 8.7).
pub fn kbd_interactive_directive(sshd_t_output: &str) -> &'static str {
    let knows_new = sshd_t_output.lines().any(|l| {
        l.split_whitespace()
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("kbdinteractiveauthentication"))
    });
    if knows_new {
        "KbdInteractiveAuthentication"
    } else {
        "ChallengeResponseAuthentication"
    }
}

/// SSH key-only with trial net (opt_ssh_key_only_trial): verify
/// key material, snapshot the 00- drop-in, apply, verify effective
/// sshd values live, reload; any failure rolls back immediately
/// (and says so only when the rollback is confirmed).
pub fn ssh_key_only_trial(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
) -> io::Result<Vec<String>> {
    let key_users = ssh_valid_key_users(root);
    if key_users.is_empty() {
        return Err(denied(
            "no valid authorized public key for any login user; refusing SSH key-only trial (lockout guard)",
        ));
    }
    if key_users.iter().all(|u| u == "root") && permit_root_login_no(root) {
        return Err(denied(
            "only root holds a valid key but PermitRootLogin is no; refusing SSH key-only trial (lockout guard)",
        ));
    }
    let drop_rel = "etc/ssh/sshd_config.d/00-a-box-key-only.conf";
    let drop = root.join(drop_rel);
    crate::safe_open::ensure_dir_mode(
        root,
        "etc/ssh/sshd_config.d",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: false,
            chown_root: false,
        },
    )?;
    if fs::symlink_metadata(&drop)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(invalid_data("sshd drop-in is a symlink; refusing"));
    }
    // No synthetic empty drop-in: trial_begin snapshots absence
    // as absence, so rollback removes the file (N-22).
    let mut notes = trial_begin(
        root,
        exec,
        live,
        now,
        "ssh-key-only",
        "/etc/ssh/sshd_config.d/00-a-box-key-only.conf",
        10,
    )?;
    // S5: probe which directive spelling this sshd knows
    // before writing (live only; offline uses the alias every
    // version accepts).
    let kbd_directive = if live {
        let probe = exec.run_stdin(&["sshd", "-T"], b"").unwrap_or_default();
        kbd_interactive_directive(&probe)
    } else {
        kbd_interactive_directive("")
    };
    let body = format!(
        "# Managed by A-Box (trial: confirm within 10 minutes)\nPasswordAuthentication no\n{kbd_directive} no\nPubkeyAuthentication yes\nPermitRootLogin prohibit-password\n"
    );
    if let Err(e) = write_state(&drop, body.as_bytes(), 0o600) {
        return Err(ssh_trial_failure(
            root,
            exec,
            live,
            now,
            &format!("sshd drop-in write failed: {e}"),
        ));
    }
    if live {
        let eff = exec.run_stdin(&["sshd", "-T"], b"").unwrap_or_default();
        // Exact key/value judgement, not substring search (ds21).
        let mut eff_map: BTreeMap<String, String> = BTreeMap::new();
        for line in eff.lines() {
            let mut it = line.split_whitespace();
            if let Some(k) = it.next() {
                eff_map
                    .entry(k.to_ascii_lowercase())
                    .or_insert_with(|| it.collect::<Vec<_>>().join(" ").to_ascii_lowercase());
            }
        }
        let get = |k: &str| eff_map.get(k).map(String::as_str);
        // ds21: pubkey auth must actually be on -- with
        // PubkeyAuthentication no every authorized_keys file is
        // useless and disabling passwords is a lockout. Same
        // class: AuthenticationMethods must offer a publickey-only
        // alternative (comma = AND, so publickey,password still
        // needs the password being disabled), and
        // AuthorizedKeysFile must still read the default files
        // this guard validated (none/custom = keys ignored).
        let auth_methods_ok = match get("authenticationmethods") {
            None => true,
            Some(v) => v == "any" || v.split_whitespace().any(|alt| alt == "publickey"),
        };
        let akf_ok = match get("authorizedkeysfile") {
            None => true,
            Some(v) => v.split_whitespace().any(|t| {
                matches!(
                    t,
                    ".ssh/authorized_keys"
                        | ".ssh/authorized_keys2"
                        | "%h/.ssh/authorized_keys"
                        | "%h/.ssh/authorized_keys2"
                )
            }),
        };
        // S5: old sshd reports the value under the
        // challengeresponseauthentication key instead.
        let kbd_disabled = get("kbdinteractiveauthentication") == Some("no")
            || get("challengeresponseauthentication") == Some("no");
        if exec.run(&["sshd", "-t"]).is_err()
            || get("passwordauthentication") != Some("no")
            || !kbd_disabled
            || get("pubkeyauthentication") != Some("yes")
            || !auth_methods_ok
            || !akf_ok
            || (key_users.iter().all(|u| u == "root") && get("permitrootlogin") == Some("no"))
        {
            return Err(ssh_trial_failure(
                root,
                exec,
                live,
                now,
                "sshd effective config does not disable password auth / enable pubkey auth",
            ));
        }
        if !sshd_reload(exec) {
            return Err(ssh_trial_failure(
                root,
                exec,
                live,
                now,
                "sshd reload failed",
            ));
        }
        notes.push("sshd reloaded; key-only effective".into());
    } else {
        notes.push("sshd verify/reload skipped offline".into());
    }
    notes.push(
        "SSH key-only trial applied: confirm within 10 minutes from a new session (guard trial-confirm) or it auto-rolls back".into(),
    );
    Ok(notes)
}

// ---------- Reality SNI patrol ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatrolTarget {
    pub core: String, // xray | sing-box
    pub tag: String,
    pub sni: String,
    /// Reality dest/handshake port the SNI probe must connect to
    /// (dest may be host:8443; probing 443 judges the wrong service).
    pub port: u16,
}

/// Enumerate Reality inbounds from live configs (JSONC-aware).
pub fn patrol_targets(root: &Path) -> Vec<PatrolTarget> {
    let mut out = Vec::new();
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("usr/local/etc/xray/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
            if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
                for ib in inbounds {
                    if let Some(rs) = ib
                        .get("streamSettings")
                        .and_then(|s| s.get("realitySettings"))
                    {
                        let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                        let sni = rs
                            .get("serverNames")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !tag.is_empty() && !sni.is_empty() {
                            let port = ["dest", "target"]
                                .iter()
                                .find_map(|k| {
                                    rs.get(k).and_then(|v| v.as_str()).and_then(|d| {
                                        d.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok())
                                    })
                                })
                                .unwrap_or(443);
                            out.push(PatrolTarget {
                                core: "xray".into(),
                                tag: tag.into(),
                                sni: sni.into(),
                                port,
                            });
                        }
                    }
                }
            }
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/sing-box/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
            if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
                for ib in inbounds {
                    let reality_on = ib
                        .get("tls")
                        .and_then(|t| t.get("reality"))
                        .and_then(|r| r.get("enabled"))
                        .and_then(|v| v.as_bool())
                        == Some(true);
                    if reality_on {
                        let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                        let sni = ib
                            .get("tls")
                            .and_then(|t| t.get("server_name"))
                            .and_then(|v| v.as_str())
                            .or_else(|| {
                                ib.get("tls")
                                    .and_then(|t| t.get("reality"))
                                    .and_then(|r| r.get("handshake"))
                                    .and_then(|h| h.get("server"))
                                    .and_then(|v| v.as_str())
                            })
                            .unwrap_or("");
                        if !tag.is_empty() && !sni.is_empty() {
                            let port = ib
                                .pointer("/tls/reality/handshake/server_port")
                                .and_then(|v| v.as_u64())
                                .and_then(|p| u16::try_from(p).ok())
                                .unwrap_or(443);
                            out.push(PatrolTarget {
                                core: "sing-box".into(),
                                tag: tag.into(),
                                sni: sni.into(),
                                port,
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// Last verified SNI candidates, in priority order: the Bash
/// record etc/ddr/A-Box-sni-last-successful (`sni<TAB>port<TAB>date`,
/// sni_save_last_successful) and the Rust record
/// etc/ddr/.sni-last-successful (one domain line, TSV tolerated).
fn last_successful_snis(root: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for rel in [
        "etc/ddr/A-Box-sni-last-successful",
        "etc/ddr/.sni-last-successful",
    ] {
        let Some(bytes) = read_regular(&root.join(rel), 1024).ok().flatten() else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let Some(first) = text.lines().next() else {
            continue;
        };
        let cand = first
            .split('\t')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if crate::health::valid_sni(&cand) && !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

/// Infrastructure first labels the Bash auto-select pool discards
/// (sni_build_diverse_candidate_pool): never manufactured, never
/// probed as a Reality borrowed site.
const SNI_INFRA_PREFIXES: &[&str] = &[
    "api",
    "status",
    "cdn",
    "assets",
    "static",
    "img",
    "images",
    "auth",
    "login",
    "mail",
    "smtp",
    "metrics",
    "telemetry",
    "edge",
    "mobile",
    "support",
    "help",
    "download",
    "downloads",
    "registry",
    "acme-v02",
];

fn sni_library_ranked<'a>(hosts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // HashSet dedup: the embedded library is hundreds of hosts
    // (746 live-verified 2026-12-21), so a linear `out.contains`
    // scan is quadratic string compares for no benefit.
    let mut seen: HashSet<String> = HashSet::new();
    for h in hosts {
        let cand = h.trim().to_ascii_lowercase();
        if cand.is_empty() || cand.starts_with('#') || !crate::health::valid_sni(&cand) {
            continue;
        }
        let first_label = cand.split('.').next().unwrap_or("");
        if SNI_INFRA_PREFIXES.contains(&first_label) || !seen.insert(cand.clone()) {
            continue;
        }
        out.push(cand);
    }
    // Cheapest penalty first (health::sni_domain_penalty, Bash
    // scoring), then fewer labels, then name: deterministic probe
    // order without a latency round. Cached keys: penalty is
    // computed once per host, not once per comparison.
    out.sort_by_cached_key(|a| {
        (
            crate::health::sni_domain_penalty(a),
            a.matches('.').count(),
            a.clone(),
        )
    });
    out
}

/// Replacement SNI candidates in probe order: last-successful
/// records first, then the auto-select library -- the on-disk
/// cache Bash maintains (etc/ddr/A-Box-sni-candidates.txt, plus
/// etc/ddr/sni-candidates.txt) ranked, then the embedded library
/// (sni_library::SNI_LIBRARY, generated from
/// data/sni-candidates.txt) ranked. Deduped, `exclude` removed.
/// Every candidate still needs a live tier probe (patrol) or the
/// e2e handshake verification (deploy) before it is used.
pub fn sni_candidates(root: &Path, exclude: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let push = |cand: String, out: &mut Vec<String>, seen: &mut HashSet<String>| {
        if !exclude.iter().any(|e| e.eq_ignore_ascii_case(&cand)) && seen.insert(cand.clone()) {
            out.push(cand);
        }
    };
    for cand in last_successful_snis(root) {
        push(cand, &mut out, &mut seen);
    }
    for rel in [
        "etc/ddr/A-Box-sni-candidates.txt",
        "etc/ddr/sni-candidates.txt",
    ] {
        if let Some(bytes) = read_regular(&root.join(rel), 4 << 20).ok().flatten() {
            if let Ok(text) = String::from_utf8(bytes) {
                for cand in sni_library_ranked(text.lines()) {
                    push(cand, &mut out, &mut seen);
                }
            }
        }
    }
    for cand in sni_library_ranked(crate::sni_library::SNI_LIBRARY.iter()) {
        push(cand, &mut out, &mut seen);
    }
    out
}

/// Classify one strict s_client probe output (N-39):
/// - "A": the only pass -- TLS1.3 negotiated, ALPN h2 selected,
///   and certificate verification OK (the argv pins
///   -verify_hostname + -verify_return_error, so a chain or
///   hostname failure cannot reach "Verification: OK").
/// - "D": deterministic incompatibility/failure -- handshake
///   completed without TLS1.3+h2, verification failed, or an
///   explicit connect/DNS refusal. Counts toward patrol fails.
/// - "N": unknown/transient -- empty/garbage output, timeouts,
///   anything without deterministic evidence. Never counts as
///   a failure and never passes a candidate.
pub fn classify_sni_probe_output(out: &str, process_ok: bool) -> &'static str {
    let lower = out.to_ascii_lowercase();
    // Pass evidence must be OpenSSL's own lines, anchored at the
    // line start (ds22): certificate subject/issuer fields are
    // server-controlled and can carry "TLSv1.3", "alpn: h2" and
    // "Verification: OK" as substrings on a subject=/s: line,
    // which the old unanchored contains() checks read as a pass
    // on a failed-verification TLS1.2 handshake.
    let anchored = |pred: &dyn Fn(&str) -> bool| out.lines().any(|l| pred(l.trim()));
    let tls13 = anchored(&|t| {
        t.starts_with("New, TLSv1.3,")
            || t == "Protocol: TLSv1.3"
            || (t.starts_with("Protocol") && t.ends_with(": TLSv1.3"))
    });
    let alpn_h2 = anchored(&|t| t == "ALPN protocol: h2");
    let verify_ok = anchored(&|t| t == "Verification: OK");
    let verify_rc0 = anchored(&|t| t == "Verify return code: 0 (ok)");
    if tls13 && alpn_h2 && verify_ok && (process_ok || verify_rc0) {
        return "A";
    }
    let handshake_evidence = out.contains("CONNECTION ESTABLISHED")
        || verify_ok
        || lower.contains("protocol version:")
        || lower.contains("new, tls")
        || lower.contains("verification error")
        || (lower.contains("verify return code:") && !lower.contains("verify return code: 0"))
        || lower.contains("certificate verify failed")
        || lower.contains("hostname mismatch")
        || (lower.contains("alert")
            && (lower.contains("handshake") || lower.contains("protocol version")));
    let refused = lower.contains("connection refused")
        || lower.contains("connect:errno=111")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("nodename nor servname");
    if handshake_evidence || refused {
        "D"
    } else {
        "N"
    }
}

/// Probe tier for a candidate. Live: strict TLS handshake via
/// openssl s_client (argv, no shell; shape pinned in
/// live::validate_argv). No `-brief`: OpenSSL 3.5 `-brief`
/// writes its summary to stderr and never prints an ALPN line,
/// so tier A was unreachable live and every patrol read N
/// (stdout was empty; InstaBox live verification 2026-12-16).
/// The full output carries `ALPN protocol: h2` on stdout;
/// connect/verify failures land on stderr with a non-zero exit,
/// so both streams are classified regardless of exit status --
/// only a spawn/validator failure reads N. Only tier A passes;
/// see classify_sni_probe_output. Offline/fixture:
/// caller-supplied tier map wins; unknown offline = N (never
/// switch on unverified data).
pub fn sni_probe_tier(
    exec: &mut dyn Executor,
    live: bool,
    domain: &str,
    port: u16,
    fixture: &BTreeMap<String, String>,
) -> String {
    if let Some(t) = fixture.get(domain) {
        return t.clone();
    }
    if !live || !crate::health::valid_sni(domain) {
        return "N".into();
    }
    let connect = format!("{domain}:{port}");
    match exec.run_status_stderr(
        &[
            "openssl",
            "s_client",
            "-connect",
            &connect,
            "-servername",
            domain,
            "-alpn",
            "h2",
            "-verify_hostname",
            domain,
            "-verify_return_error",
        ],
        b"",
    ) {
        Ok((ok, stdout, stderr)) => {
            classify_sni_probe_output(&format!("{stdout}\n{stderr}"), ok).into()
        }
        Err(_) => "N".into(),
    }
}

/// Restore the pre-switch config + link bytes. Returns one
/// failure string per file that could not be restored (empty =
/// rollback fully confirmed); callers must surface these, never
/// claim a clean rollback over a half-restored state.
fn rollback_sni_switch(
    cfg_path: &Path,
    orig_bytes: &[u8],
    link_orig: &[(PathBuf, Vec<u8>)],
) -> Vec<String> {
    let mut failures = Vec::new();
    if let Err(e) = write_state(cfg_path, orig_bytes, 0o600) {
        failures.push(format!("config {}: {e}", cfg_path.display()));
    }
    for (link_path, bytes) in link_orig {
        if let Err(e) = write_state(link_path, bytes, 0o600) {
            failures.push(format!("link {}: {e}", link_path.display()));
        }
    }
    failures
}

/// Rewrite one Reality SNI everywhere it is published (Bash
/// _nsni_apply): core config (exactly one inbound with the tag,
/// live SNI still the probed old value, dest/target host swapped
/// preserving any port suffix, unix/abstract targets untouched),
/// standalone link `sni=` value, .env per-protocol SNI keys
/// (VISION_SNI+VLESS_SNI / XHTTP_SNI; missing key appended, empty
/// or old value rewritten), then subscription rebuild
/// (best-effort like Bash `refresh_subscription_after_deploy ||
/// true`, failure noted). Restart is the caller's live step.
/// Any preflight mismatch refuses before touching anything; a
/// failure after the config commit rolls the config back.
pub fn apply_sni_switch(
    root: &Path,
    target: &PatrolTarget,
    new_sni: &str,
) -> io::Result<Vec<String>> {
    if !crate::health::valid_sni(new_sni) {
        return Err(invalid(format!("invalid SNI {new_sni:?}")));
    }
    let (rel, singbox) = if target.core == "xray" {
        ("usr/local/etc/xray/config.json", false)
    } else {
        ("etc/sing-box/config.json", true)
    };
    let cfg_path = root.join(rel);
    let orig_bytes = read_regular(&cfg_path, 16 << 20)?
        .ok_or_else(|| invalid_data(format!("{rel}: missing")))?;
    let text = String::from_utf8(orig_bytes.clone())
        .map_err(|_| invalid_data(format!("{rel}: not utf8")))?;
    let mut cfg =
        crate::jsonc::parse_jsonc(&text).map_err(|e| invalid_data(format!("{rel}: {e}")))?;
    let inbounds = cfg
        .get_mut("inbounds")
        .and_then(|v| v.as_array_mut())
        .ok_or_else(|| invalid_data(format!("{rel}: inbounds not an array")))?;
    let matches: Vec<usize> = inbounds
        .iter()
        .enumerate()
        .filter(|(_, i)| i.get("tag").and_then(|v| v.as_str()) == Some(target.tag.as_str()))
        .map(|(i, _)| i)
        .collect();
    if matches.len() != 1 {
        return Err(invalid_data(format!(
            "inbound tag {} count {} != 1; refusing SNI switch",
            target.tag,
            matches.len()
        )));
    }
    let ib = &mut inbounds[matches[0]];
    let cur_sni = if singbox {
        ib.pointer("/tls/server_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ib.pointer("/tls/reality/handshake/server")
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("")
            .to_string()
    } else {
        ib.pointer("/streamSettings/realitySettings/serverNames/0")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    if cur_sni != target.sni {
        return Err(invalid_data(format!(
            "live SNI {cur_sni:?} != probed {:?}; refusing SNI switch",
            target.sni
        )));
    }
    // Link preflight: a present link must carry exactly sni=<old>.
    // The generated config tag is vless-in while the published
    // standalone link / menu word is vision (deploy passes
    // vless-in, patrol enumerates the live tag): sync BOTH link
    // files when present, whichever tag the caller used.
    let link_names: &[&str] = match target.tag.as_str() {
        "vless-in" | "vision" => &["vless-in", "vision"],
        _ => &[target.tag.as_str()],
    };
    let mut link_orig: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    for name in link_names {
        let link_path = root
            .join("etc/ddr/standalone-links.d")
            .join(format!("{name}.link"));
        if let Some(bytes) = read_regular(&link_path, 1 << 20)? {
            let link = String::from_utf8_lossy(&bytes);
            // A present link must carry exactly sni=<old> (ds22):
            // a missing sni= is a mismatch too -- the sync leg
            // only rewrites an existing old value, so accepting
            // it would switch the config and silently leave the
            // published link without the new SNI.
            match link_sni_value(&link) {
                Some(v) if v == target.sni => {}
                other => {
                    return Err(invalid_data(format!(
                        "link {name}.link sni={other:?} != probed {:?}; refusing SNI switch",
                        target.sni
                    )));
                }
            }
            link_orig.push((link_path, bytes));
        }
    }
    if singbox {
        if ib.pointer("/tls/server_name").is_some() {
            ib["tls"]["server_name"] = json!(new_sni);
        }
        if ib["tls"]["reality"]["handshake"].is_object() {
            ib["tls"]["reality"]["handshake"]["server"] = json!(new_sni);
        }
        if ib.pointer("/tls/server_name").is_none() {
            ib["tls"]["server_name"] = json!(new_sni);
        }
    } else {
        let names = ib["streamSettings"]["realitySettings"]["serverNames"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut out_names: Vec<Value> = Vec::new();
        for n in names {
            let v = if n.as_str() == Some(target.sni.as_str()) {
                json!(new_sni)
            } else {
                n
            };
            if !out_names.contains(&v) {
                out_names.push(v);
            }
        }
        if out_names.is_empty() {
            out_names.push(json!(new_sni));
        }
        ib["streamSettings"]["realitySettings"]["serverNames"] = Value::Array(out_names);
        for key in ["dest", "target"] {
            if let Some(v) = ib["streamSettings"]["realitySettings"][key]
                .as_str()
                .map(String::from)
            {
                if !v.starts_with('/') && !v.starts_with('@') {
                    // Swap host, preserve ":port" suffix verbatim.
                    let suffix = match v.rsplit_once(':') {
                        Some((_, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                            format!(":{p}")
                        }
                        _ => String::new(),
                    };
                    ib["streamSettings"]["realitySettings"][key] =
                        json!(format!("{new_sni}{suffix}"));
                }
            }
        }
    }
    write_state(
        &cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
        )
        .as_bytes(),
        0o600,
    )?;
    let mut notes = Vec::new();
    let sync = (|| -> io::Result<()> {
        for (link_path, bytes) in &link_orig {
            let link = String::from_utf8_lossy(bytes).into_owned();
            if link_sni_value(&link).as_deref() == Some(target.sni.as_str()) {
                let updated = replace_link_sni(&link, &target.sni, new_sni);
                write_state(link_path, updated.as_bytes(), 0o600)?;
                notes.push(format!(
                    "patrol: link {} sni synced",
                    link_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| target.tag.clone())
                ));
            }
        }
        // .env keys by tag (Bash: vision->VISION_SNI, xhttp->
        // XHTTP_SNI; VLESS_SNI rides along for vision because the
        // Rust subscription rebuild reads it). vless-in is the
        // generated tag for the same inbound: same keys.
        let keys: &[&str] = match target.tag.as_str() {
            "vision" | "vless-in" => &["VISION_SNI", "VLESS_SNI"],
            "xhttp" => &["XHTTP_SNI"],
            _ => &[],
        };
        let env_path = root.join("etc/ddr/.env");
        if !keys.is_empty() {
            if let Some(bytes) = read_regular(&env_path, 1 << 20)? {
                let env_text =
                    String::from_utf8(bytes).map_err(|_| invalid_data(".env: not utf8"))?;
                let mut out: Vec<String> = Vec::new();
                let mut seen: Vec<&str> = Vec::new();
                for line in env_text.lines() {
                    let mut replaced = None;
                    for k in keys {
                        if let Some(rest) = line.strip_prefix(&format!("{k}=")) {
                            seen.push(k);
                            let (q, val) = if rest.len() >= 2
                                && ((rest.starts_with('"') && rest.ends_with('"'))
                                    || (rest.starts_with('\'') && rest.ends_with('\'')))
                            {
                                (&rest[..1], &rest[1..rest.len() - 1])
                            } else {
                                ("", rest)
                            };
                            if val == target.sni || val.is_empty() {
                                replaced = Some(format!("{k}={q}{new_sni}{q}"));
                            } else {
                                // Non-empty foreign value (ds22):
                                // refusing beats marking the key
                                // seen and reporting ".env synced"
                                // while the subscription rebuild
                                // still reads the stale SNI. The
                                // sync error rolls config+links
                                // back; .env is not yet written.
                                return Err(invalid_data(format!(
                                    ".env {k}={val:?} != probed {:?}; refusing SNI switch",
                                    target.sni
                                )));
                            }
                        }
                    }
                    out.push(replaced.unwrap_or_else(|| line.to_string()));
                }
                for k in keys {
                    if !seen.contains(k) {
                        out.push(format!("{k}={new_sni}"));
                    }
                }
                write_state(&env_path, format!("{}\n", out.join("\n")).as_bytes(), 0o600)?;
                notes.push(format!("patrol: .env {} synced", keys.join(",")));
            }
        }
        Ok(())
    })();
    if let Err(e) = sync {
        // Roll the config back so service/link/.env agree on old,
        // and report the rollback outcome with the sync error: a
        // failed restore leaves config/link/.env disagreeing and
        // must not be hidden behind the original error.
        let failures = rollback_sni_switch(&cfg_path, &orig_bytes, &link_orig);
        if failures.is_empty() {
            return Err(invalid_data(format!(
                "patrol SNI switch sync failed: {e}; config and links rolled back to {}",
                target.sni
            )));
        }
        return Err(invalid_data(format!(
            "patrol SNI switch sync failed: {e}; rollback FAILED for {}; config/link/.env may disagree on the SNI -- restore manually",
            failures.join("; ")
        )));
    }
    match crate::toolbox::rebuild_subscription(root, "") {
        Ok(n) => notes.extend(n.into_iter().map(|x| format!("patrol: subscription {x}"))),
        Err(e) => notes.push(format!("patrol: subscription refresh skipped ({e})")),
    }
    Ok(notes)
}

/// apply_sni_switch + core restart as one transaction (ds22):
/// when the restart fails, the switch is applied in reverse
/// (config/link/.env/subscription back to the old SNI, which is
/// what the still-running service uses) and a restart is
/// attempted again; the error reports the rollback outcome.
/// Leaving the new SNI on disk over a service running the old
/// one made patrol/deploy state claim a switch that never took
/// effect. Sync notes (incl. subscription-refresh failures) are
/// returned on success and folded into the error on failure,
/// never discarded.
fn sni_switch_and_restart(
    root: &Path,
    exec: &mut dyn Executor,
    systemd: bool,
    target: &PatrolTarget,
    new_sni: &str,
) -> io::Result<Vec<String>> {
    let mut notes = apply_sni_switch(root, target, new_sni)?;
    let unit = if target.core == "xray" {
        "xray"
    } else {
        "sing-box"
    };
    let restart = |exec: &mut dyn Executor| {
        if systemd {
            exec.run(&["systemctl", "restart", unit]).is_ok()
        } else {
            exec.run(&["rc-service", unit, "restart"]).is_ok()
        }
    };
    if restart(exec) {
        notes.push(format!("{unit} restarted"));
        return Ok(notes);
    }
    let back = PatrolTarget {
        sni: new_sni.to_string(),
        ..target.clone()
    };
    let rollback = apply_sni_switch(root, &back, &target.sni);
    let restarted_back = restart(exec);
    let detail = match rollback {
        Ok(rb_notes) => {
            notes.extend(rb_notes);
            format!(
                "config/link/.env rolled back to {}{}",
                target.sni,
                if restarted_back {
                    format!("; {unit} restarted on the old config")
                } else {
                    format!("; {unit} restart on the old config also FAILED")
                }
            )
        }
        Err(e) => format!(
            "rollback to {} FAILED ({e}); config/link/.env may disagree with the running {unit} -- restore manually",
            target.sni
        ),
    };
    Err(io::Error::other(format!(
        "reality swap: {unit} restart FAILED; {detail}; sync notes: {}",
        notes.join("; ")
    )))
}

/// R4-6: exact `sni` query parameter value in a link. The old
/// substring search read `xsni=old` (or a fragment mention) as
/// the sni, so preflight passed and sync rewrote the wrong
/// parameter while reporting "sni synced". Parse the query:
/// parameter name must be exactly `sni`, value stops at &/#.
/// Duplicate sni parameters with differing values are a
/// mismatch (None), never a guess at which one clients use.
fn link_sni_value(link: &str) -> Option<String> {
    let query = link.split_once('?')?.1;
    let query = query.split(['#', '\n', '\r']).next().unwrap_or("");
    let mut found: Option<String> = None;
    for param in query.split('&') {
        if let Some(v) = param.strip_prefix("sni=") {
            match &found {
                None => found = Some(v.to_string()),
                Some(prev) if prev == v => {}
                Some(_) => return None,
            }
        }
    }
    found
}

fn replace_link_sni(link: &str, old: &str, new: &str) -> String {
    // Rewrite only true `sni=<old>` query parameters; `xsni=`
    // and fragment/path mentions stay byte-identical.
    let Some((head, rest)) = link.split_once('?') else {
        return link.to_string();
    };
    let (query, tail) = match rest.find(['#', '\n', '\r']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let needle = format!("sni={old}");
    let params: Vec<String> = query
        .split('&')
        .map(|p| {
            if p == needle {
                format!("sni={new}")
            } else {
                p.to_string()
            }
        })
        .collect();
    format!("{head}?{}{tail}", params.join("&"))
}

/// opt_reality_patrol: hourly gate (force bypasses), 3 consecutive
/// failures, verified replacement, 6h cooldown, deduped notify.
pub fn reality_patrol(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    force: bool,
    fixture_tiers: &BTreeMap<String, String>,
    systemd: bool,
) -> io::Result<Vec<String>> {
    let dir = ensure_opt_dir(root)?;
    let state_path = dir.join("sni-patrol.json");
    let mut state: Value = read_regular(&state_path, 1 << 20)?
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let last_check = state.get("last_check").and_then(|v| v.as_i64());
    let patrol_task = crate::ops::guard_schedule()
        .iter()
        .find(|task| task.id == "reality-patrol");
    let due = match patrol_task {
        Some(task) => crate::ops::guard_task_due(task, last_check, now),
        None => last_check.is_none_or(|last| now - last >= 3600),
    };
    if !force && !due {
        return Ok(vec![format!(
            "reality patrol: hourly gate (last check {})",
            last_check.unwrap_or(0)
        )]);
    }
    let targets = patrol_targets(root);
    let mut notes = Vec::new();
    if targets.is_empty() {
        notes.push("reality patrol: no Reality inbounds".into());
    }
    for target in &targets {
        let key = format!("{}/{}", target.core, target.tag);
        let bound_sni = state
            .get("fails_sni")
            .and_then(|f| f.get(&key))
            .and_then(|v| v.as_str());
        let mut fails = if bound_sni.is_some_and(|b| b != target.sni) {
            0 // counts belong to the previous SNI, not this one
        } else {
            state
                .get("fails")
                .and_then(|f| f.get(&key))
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        };
        // Non-live with no fixture tier = nothing was probed. It
        // must not accumulate failures (an offline tick would
        // otherwise manufacture a switch) nor stamp last_check
        // (which would hourly-gate the next real probe).
        if !live && !fixture_tiers.contains_key(&target.sni) {
            notes.push(format!(
                "patrol {}/{} sni={} tier=unknown offline; fails unchanged={}",
                target.core, target.tag, target.sni, fails
            ));
            continue;
        }
        let tier = sni_probe_tier(exec, live, &target.sni, target.port, fixture_tiers);
        // N-39: only A (strict TLS1.3+h2+verified) is healthy;
        // D (and legacy fixture B/C weak tiers) is a
        // deterministic failure; N/unknown is transient and
        // must not accumulate fails -- it gets its own counter
        // for visibility, reset by any deterministic verdict.
        let mut unknown = if bound_sni.is_some_and(|b| b != target.sni) {
            0
        } else {
            state
                .get("unknown")
                .and_then(|f| f.get(&key))
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        };
        match tier.as_str() {
            "A" => {
                fails = 0;
                unknown = 0;
            }
            "D" | "B" | "C" => {
                fails += 1;
                unknown = 0;
            }
            _ => {
                unknown += 1;
            }
        }
        if !state.get("fails").is_some_and(|f| f.is_object()) {
            state["fails"] = json!({});
        }
        state["fails"][&key] = json!(fails);
        if !state.get("fails_sni").is_some_and(|f| f.is_object()) {
            state["fails_sni"] = json!({});
        }
        state["fails_sni"][&key] = json!(target.sni);
        if !state.get("unknown").is_some_and(|f| f.is_object()) {
            state["unknown"] = json!({});
        }
        state["unknown"][&key] = json!(unknown);
        state["last_check"] = json!(now);
        write_state(
            &state_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&state).map_err(io::Error::other)?
            )
            .as_bytes(),
            0o600,
        )?;
        notes.push(format!(
            "patrol {}/{} sni={} tier={} fails={}",
            target.core, target.tag, target.sni, tier, fails
        ));
        if fails < crate::ops::PATROL_FAIL_THRESHOLD as i64 {
            continue;
        }
        // Per-inbound cooldown (N-39): last_switch_by_key is the
        // current shape; a legacy global last_switch number is
        // honoured for every key until it ages out (6h), so an
        // upgrade cannot instantly re-switch.
        let last_switch = [
            state
                .get("last_switch_by_key")
                .and_then(|f| f.get(&key))
                .and_then(|v| v.as_i64()),
            state.get("last_switch").and_then(|v| v.as_i64()),
        ]
        .into_iter()
        .flatten()
        .max();
        // Replacement not yet verified here; patrol_should_switch
        // with verified=true isolates the cooldown leg.
        if !crate::ops::patrol_should_switch(fails as u32, last_switch, now, true) {
            notes.push("patrol: switch cooldown (6h) active".into());
            continue;
        }
        // Candidate sources: last-successful records, then the
        // auto-select library (disk cache + embedded). Probe in
        // order, at most one Bash batch (16), first strict-A
        // wins (N-39: weak B/C tiers never switch in). Offline
        // candidates without a fixture tier are unknown, not
        // bad: they are skipped, never switched to.
        let mut candidate: Option<String> = None;
        let mut probed = 0usize;
        let all_cands = sni_candidates(root, &[&target.sni]);
        let cursor = state
            .get("candidate_cursor")
            .and_then(|f| f.get(&key))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let start = if all_cands.is_empty() {
            0
        } else {
            cursor % all_cands.len()
        };
        let rotated: Vec<String> = all_cands[start..]
            .iter()
            .chain(all_cands[..start].iter())
            .cloned()
            .collect();
        for cand in rotated {
            if probed >= 16 {
                break;
            }
            if !live && !fixture_tiers.contains_key(&cand) {
                continue;
            }
            probed += 1;
            let ctier = sni_probe_tier(exec, live, &cand, target.port, fixture_tiers);
            if ctier == "A" {
                candidate = Some(cand);
                break;
            }
            notes.push(format!(
                "patrol: candidate {cand} tier={ctier}; not switching"
            ));
        }
        if !all_cands.is_empty() {
            if !state.get("candidate_cursor").is_some_and(|f| f.is_object()) {
                state["candidate_cursor"] = json!({});
            }
            state["candidate_cursor"][&key] = json!((start + probed) % all_cands.len());
            write_state(
                &state_path,
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&state).map_err(io::Error::other)?
                )
                .as_bytes(),
                0o600,
            )?;
        }
        let Some(candidate) = candidate else {
            notes.push(format!(
                "patrol: SNI {} failing but no verified replacement (probed {probed} candidate(s) from last-successful/auto-select library)",
                target.sni
            ));
            notes.extend(notify_once(
                root,
                exec,
                live,
                now,
                &format!("sni-dead-{}-{}", target.core, target.tag),
                21600,
                "Reality SNI failing",
                &format!("{} {} has no verified replacement", target.core, target.sni),
            ));
            continue;
        };
        // Live: switch+restart is one transaction (ds22) -- a
        // restart failure rolls back to the old SNI and is an
        // Err here, so fails/cooldown/success-notify below only
        // run when the running service really took the new SNI.
        // Offline: config-only switch, restart skipped.
        let switched = if live {
            sni_switch_and_restart(root, exec, systemd, target, &candidate)
        } else {
            apply_sni_switch(root, target, &candidate).map(|mut n| {
                n.push("patrol: restart skipped offline".into());
                n
            })
        };
        match switched {
            Ok(sync_notes) => {
                notes.push(format!(
                    "patrol: switched {}/{} SNI {} -> {}",
                    target.core, target.tag, target.sni, candidate
                ));
                notes.extend(sync_notes);
                state["fails"][&key] = json!(0);
                if !state
                    .get("last_switch_by_key")
                    .is_some_and(|f| f.is_object())
                {
                    state["last_switch_by_key"] = json!({});
                }
                state["last_switch_by_key"][&key] = json!(now);
                write_state(
                    &state_path,
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&state).map_err(io::Error::other)?
                    )
                    .as_bytes(),
                    0o600,
                )?;
                notes.extend(notify_once(
                    root,
                    exec,
                    live,
                    now,
                    &format!("sni-switch-{}-{}-{now}", target.core, target.tag),
                    0,
                    "Reality SNI switched",
                    &format!("{} -> {}", target.sni, candidate),
                ));
            }
            Err(e) => {
                // Switch/restart failed (rolled back where the
                // restart leg failed): fails stay at/above the
                // threshold and no cooldown is stamped, so the
                // next patrol retries instead of reading the
                // state as healthy for 6h (ds22).
                notes.push(format!("patrol: switch failed: {e}"));
                notes.extend(notify_once(
                    root,
                    exec,
                    live,
                    now,
                    &format!("sni-switch-failed-{}-{}", target.core, target.tag),
                    21600,
                    "Reality SNI switch FAILED",
                    &format!("{} -> {}: {e}", target.sni, candidate),
                ));
            }
        }
    }
    Ok(notes)
}

// ---------- Reality end-to-end verification (deploy) ----------

/// b10-2/b10-4: xhttp path from the live inbound itself
/// (streamSettings.xhttpSettings.path of the xray inbound on
/// `inbound_port`), never a guessed `/xhttp` default. Missing,
/// unreadable, non-`/`-prefixed, or ambiguous (two inbounds on
/// the port with different paths) reads as None, and the caller
/// then fails closed as ProbeUnavailable via the auth entry.
fn reality_inbound_xhttp_path(root: &Path, core: &str, inbound_port: u16) -> Option<String> {
    if core != "xray" {
        return None;
    }
    let text = crate::safe_open::read_capped_string(
        root.join("usr/local/etc/xray/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok()?;
    let cfg = crate::jsonc::parse_jsonc(&text).ok()?;
    let mut found: Option<String> = None;
    for ib in cfg.get("inbounds")?.as_array()? {
        let port = match ib.get("port") {
            Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
            Some(Value::String(v)) => v.trim().parse::<u16>().ok(),
            _ => None,
        };
        if port != Some(inbound_port)
            || ib
                .pointer("/streamSettings/network")
                .and_then(|v| v.as_str())
                != Some("xhttp")
        {
            continue;
        }
        let path = ib
            .pointer("/streamSettings/xhttpSettings/path")
            .and_then(|v| v.as_str())
            .filter(|p| p.starts_with('/'))?;
        match &found {
            None => found = Some(path.to_string()),
            Some(prev) if prev == path => {}
            Some(_) => return None,
        }
    }
    found
}

/// One live probe round: temporary same-core client on a loopback
/// SOCKS port (per-round random SOCKS credentials, b10-2; curl
/// presents them via `--config -` stdin, never argv -- C-01:
/// --proxy-user is refused by live::validate_argv and would
/// expose the credential in ps), curl deterministic targets
/// through it, classify. xhttp path is read from the inbound
/// (b10-4), never defaulted.
/// Handshake-failed is confirmed on a second fresh client before
/// it is believed (Bash reality_e2e_probe rc2).
#[allow(clippy::too_many_arguments)]
pub fn reality_e2e_probe_live(
    root: &Path,
    exec: &mut dyn Executor,
    core: &str,
    transport: &str,
    inbound_port: u16,
    sni: &str,
    public_key: &str,
    short_id: &str,
    uuid: &str,
) -> crate::probe::RealityClass {
    use crate::probe::RealityClass;
    let bin = root.join(format!(
        "usr/local/bin/{}",
        if core == "sing-box" {
            "sing-box"
        } else {
            "xray"
        }
    ));
    // N-59: empty shortId is legal Reality; do not refuse.
    if !bin.is_file() || public_key.is_empty() || uuid.is_empty() {
        return RealityClass::ProbeUnavailable;
    }
    let xhttp_path = if transport == "xhttp" {
        reality_inbound_xhttp_path(root, core, inbound_port)
    } else {
        None
    };
    let round = |exec: &mut dyn Executor| -> RealityClass {
        // Exclusive random stage dir (leg2 residual 3): the old
        // fixed .reality-probe name + create_dir_all followed a
        // pre-planted symlink ancestor, and File::create on the
        // fixed log name truncated through a planted link. The
        // client config carries the uuid, so the dir is 0700
        // from birth and removed whole on every exit path.
        struct ProbeDir(std::path::PathBuf);
        impl Drop for ProbeDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let Ok(base) = crate::safe_open::ensure_state_dir(root) else {
            return RealityClass::ProbeUnavailable;
        };
        let mut probe_dir: Option<ProbeDir> = None;
        for _ in 0..64 {
            use std::io::Read as _;
            use std::os::unix::fs::DirBuilderExt as _;
            let mut rand = [0u8; 8];
            if fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut rand))
                .is_err()
            {
                return RealityClass::ProbeUnavailable;
            }
            let dir = base.join(format!(
                ".reality-probe-{}-{:016x}",
                std::process::id(),
                u64::from_le_bytes(rand)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {
                    probe_dir = Some(ProbeDir(dir));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return RealityClass::ProbeUnavailable,
            }
        }
        let Some(probe_dir) = probe_dir else {
            return RealityClass::ProbeUnavailable;
        };
        let dir = probe_dir.0.clone();
        let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => return RealityClass::ProbeUnavailable,
        };
        let socks_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        drop(listener);
        let client = match crate::probe::reality_probe_client_config_auth(
            core,
            transport,
            xhttp_path.as_deref(),
            inbound_port,
            socks_port,
            sni,
            public_key,
            short_id,
            uuid,
        ) {
            Ok(c) => c,
            Err(_) => return RealityClass::ProbeUnavailable,
        };
        let cfg = client.config;
        let proxy_user = format!("{}:{}", client.socks_user, client.socks_pass);
        let cfg_path = dir.join("client.json");
        let log_path = dir.join("client.log");
        if write_state(&cfg_path, cfg.as_bytes(), 0o600).is_err() {
            return RealityClass::ProbeUnavailable;
        }
        let log_file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&log_path)
        {
            Ok(f) => f,
            Err(_) => return RealityClass::ProbeUnavailable,
        };
        let log_err = match log_file.try_clone() {
            Ok(f) => f,
            Err(_) => return RealityClass::ProbeUnavailable,
        };
        let mut cmd = crate::safe_open::hardened_command(&bin);
        if core == "sing-box" {
            cmd.args(["run", "-c"]).arg(&cfg_path);
        } else {
            cmd.args(["run", "-config"]).arg(&cfg_path);
        }
        for k in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            cmd.env_remove(k);
        }
        let mut child = match cmd.stdout(log_file).stderr(log_err).spawn() {
            Ok(c) => c,
            Err(_) => return RealityClass::ProbeUnavailable,
        };
        // Wait <=5s for the SOCKS listener.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut up = false;
        while std::time::Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            if std::net::TcpStream::connect(("127.0.0.1", socks_port)).is_ok() {
                up = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let targets: Vec<String> = std::env::var("ABOX_REALITY_PROBE_TARGETS")
            .ok()
            .map(|v| v.split_whitespace().take(3).map(str::to_string).collect())
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| {
                vec![
                    "https://www.gstatic.com/generate_204".into(),
                    "http://cp.cloudflare.com/generate_204".into(),
                    "http://www.msftconnecttest.com/connecttest.txt".into(),
                ]
            });
        let mut class = RealityClass::Network;
        if up {
            let socks = format!("127.0.0.1:{socks_port}");
            // C-01: proxy credential rides the curl config stdin
            // (hex-only by construction; escape anyway so a future
            // charset change cannot break out of the quoted value).
            let curl_cfg = format!(
                "proxy-user = \"{}\"\n",
                proxy_user.replace('\\', "\\\\").replace('"', "\\\"")
            );
            for target in &targets {
                let code = exec
                    .run_stdin(
                        &[
                            "curl",
                            "-s",
                            "-o",
                            "/dev/null",
                            "-w",
                            "%{http_code}",
                            "--max-time",
                            "8",
                            "--socks5-hostname",
                            &socks,
                            "--config",
                            "-",
                            target,
                        ],
                        curl_cfg.as_bytes(),
                    )
                    .unwrap_or_default();
                let log = crate::safe_open::read_capped_string(
                    &log_path,
                    crate::safe_open::CAP_LARGE_BYTES,
                )
                .unwrap_or_default();
                class = crate::probe::reality_probe_classify(&log, &code);
                if class == RealityClass::Verified {
                    break;
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        // probe_dir Drop removes cfg+log whole.
        class
    };
    let first = round(exec);
    if first == RealityClass::HandshakeFailed {
        // Confirm on a second fresh client; only a repeat counts.
        if round(exec) == RealityClass::HandshakeFailed {
            return RealityClass::HandshakeFailed;
        }
        return RealityClass::Network;
    }
    first
}

/// Deploy-time Reality verification with auto SNI swap (Bash
/// reality_verify_deploy): candidate = next untried from the
/// last-successful records / auto-select library; apply =
/// apply_sni_switch (config+link+.env+subscription) + core restart.
///
/// Returns the structured outcome alongside the notes: callers
/// must judge Verified / HandshakeFailed / Unverified from the
/// outcome, never by sniffing note strings.
#[allow(clippy::too_many_arguments)]
pub fn reality_verify_deploy_outcome(
    root: &Path,
    exec: &mut dyn Executor,
    systemd: bool,
    core: &str,
    tag: &str,
    transport: &str,
    inbound_port: u16,
    sni: &str,
    explicit: bool,
    public_key: &str,
    short_id: &str,
    uuid: &str,
) -> io::Result<(crate::probe::RealityVerifyOutcome, Vec<String>)> {
    let target = PatrolTarget {
        core: core.to_string(),
        tag: tag.to_string(),
        sni: sni.to_string(),
        port: 443,
    };
    let exec_cell = std::cell::RefCell::new(exec);
    // Sync notes from each swap (ds22): the loop's apply leg
    // returns only io::Result<()>, so stash them here and merge
    // into the outcome notes instead of discarding them (a
    // subscription-refresh failure rode in those notes).
    let sync_notes: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    let mut cur = target;
    let result = crate::probe::reality_verify_loop(
        sni,
        explicit,
        |s| {
            reality_e2e_probe_live(
                root,
                &mut **exec_cell.borrow_mut(),
                core,
                transport,
                inbound_port,
                s,
                public_key,
                short_id,
                uuid,
            )
        },
        |tried| {
            let exclude: Vec<&str> = tried.iter().map(|t| t.as_str()).collect();
            sni_candidates(root, &exclude).into_iter().next()
        },
        |old, candidate| {
            cur.sni = old.to_string();
            // Switch+restart transaction (ds22): a restart
            // failure rolls config/link/.env back to `old`
            // before the error propagates, and the sync notes
            // are kept either way.
            match sni_switch_and_restart(
                root,
                &mut **exec_cell.borrow_mut(),
                systemd,
                &cur,
                candidate,
            ) {
                Ok(n) => {
                    sync_notes.borrow_mut().extend(n);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        },
    );
    result.map(|(outcome, mut notes)| {
        notes.extend(sync_notes.into_inner());
        (outcome, notes)
    })
}

/// Notes-only wrapper for existing callers: a HandshakeFailed or
/// Unverified outcome is an `Err` carrying every note, never an
/// `Ok` a caller could mistake for a verified deploy. Only
/// Verified returns `Ok(notes)`.
#[allow(clippy::too_many_arguments)]
pub fn reality_verify_deploy(
    root: &Path,
    exec: &mut dyn Executor,
    systemd: bool,
    core: &str,
    tag: &str,
    transport: &str,
    inbound_port: u16,
    sni: &str,
    explicit: bool,
    public_key: &str,
    short_id: &str,
    uuid: &str,
) -> io::Result<Vec<String>> {
    let (outcome, notes) = reality_verify_deploy_outcome(
        root,
        exec,
        systemd,
        core,
        tag,
        transport,
        inbound_port,
        sni,
        explicit,
        public_key,
        short_id,
        uuid,
    )?;
    match outcome {
        crate::probe::RealityVerifyOutcome::Verified { .. } => Ok(notes),
        _ => Err(io::Error::other(format!(
            "reality verification did not pass: {}",
            notes.join("; ")
        ))),
    }
}

// ---------- automatic security updates ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Distro {
    Debian, // debian|ubuntu
    Rhel,   // centos|fedora
    Alpine,
    Unknown,
}

pub fn detect_distro(root: &Path) -> Distro {
    if root.join("etc/alpine-release").is_file() {
        return Distro::Alpine;
    }
    let text = crate::safe_open::read_capped_string(
        root.join("etc/os-release"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .unwrap_or_default();
    let id = text
        .lines()
        .find_map(|l| l.strip_prefix("ID="))
        .map(|v| v.trim().trim_matches('"').to_ascii_lowercase())
        .unwrap_or_default();
    match id.as_str() {
        "debian" | "ubuntu" => Distro::Debian,
        "centos" | "fedora" | "rhel" | "rocky" | "almalinux" => Distro::Rhel,
        "alpine" => Distro::Alpine,
        _ => Distro::Unknown,
    }
}

pub const AUTOUPDATE_APT_REL: &str = "etc/apt/apt.conf.d/20auto-upgrades";
pub const AUTOUPDATE_APT_NOREBOOT_REL: &str = "etc/apt/apt.conf.d/52a-box-no-reboot";
pub const AUTOUPDATE_PERIODIC_REL: &str = "etc/periodic/daily/abox-apk-upgrade";

/// opt_autoupdate_status. RHEL needs the live timer check; offline
/// it reports unknown (None) instead of guessing.
pub fn autoupdate_status(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    distro: Distro,
) -> Option<bool> {
    match distro {
        Distro::Debian => match crate::safe_open::read_capped_string(
            root.join(AUTOUPDATE_APT_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            // Line-anchored, comment-aware (ds22): a commented
            // `# APT::Periodic::Unattended-Upgrade "1";` is off,
            // and a read failure is unknown (None), not off --
            // only a missing file reads as off.
            Ok(t) => Some(t.lines().any(|l| {
                let code = l.split("//").next().unwrap_or("");
                let code = code.split('#').next().unwrap_or("");
                code.split_whitespace().collect::<Vec<_>>().join(" ")
                    == "APT::Periodic::Unattended-Upgrade \"1\";"
            })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        },
        Distro::Alpine => Some(root.join(AUTOUPDATE_PERIODIC_REL).is_file()),
        Distro::Rhel => {
            if live {
                exec.run_status(&["systemctl", "is-enabled", "dnf-automatic.timer"], b"")
                    .map(|(ok, _)| ok)
                    .ok()
            } else {
                None
            }
        }
        Distro::Unknown => Some(false),
    }
}

/// Rewrite dnf-automatic.conf so [commands] actually carries
/// upgrade_type=security, apply_updates=yes, reboot=never
/// (N-50). Commented, indented, or missing keys do not count as
/// set (upstream defaults are default/no: full upgrades or none,
/// the opposite of the promise); missing keys are inserted into
/// [commands], creating the section when absent. Other lines and
/// sections are preserved verbatim.
fn rhel_automatic_conf(text: &str) -> String {
    const WANT: [(&str, &str); 3] = [
        ("upgrade_type", "security"),
        ("apply_updates", "yes"),
        ("reboot", "never"),
    ];
    let mut written = [false; 3];
    let mut section = String::new();
    let mut commands_end: Option<usize> = None; // line index to insert at
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if section == "commands" && commands_end.is_none() {
                commands_end = Some(out.len());
            }
            section = t[1..t.len() - 1].trim().to_ascii_lowercase();
            out.push(line.to_string());
            continue;
        }
        let mut replaced = false;
        if section == "commands" && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((key, _)) = t.split_once('=') {
                let key = key.trim();
                for (i, (want_key, want_val)) in WANT.iter().enumerate() {
                    if key == *want_key {
                        out.push(format!("{want_key} = {want_val}"));
                        written[i] = true;
                        replaced = true;
                    }
                }
            }
        }
        if !replaced {
            out.push(line.to_string());
        }
    }
    if section == "commands" && commands_end.is_none() {
        commands_end = Some(out.len());
    }
    let missing: Vec<String> = WANT
        .iter()
        .enumerate()
        .filter(|(i, _)| !written[*i])
        .map(|(_, (k, v))| format!("{k} = {v}"))
        .collect();
    if !missing.is_empty() {
        match commands_end {
            Some(at) => {
                for (j, line) in missing.into_iter().enumerate() {
                    out.insert(at + j, line);
                }
            }
            None => {
                out.push("[commands]".into());
                out.extend(missing);
            }
        }
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// opt_autoupdate_enable/disable: security updates only on
/// Debian/RHEL, plain daily upgrade on Alpine (no security
/// channel, N-50), never auto-reboot. Package install / timer
/// enable are live steps;
/// config files land in the root either way (sandbox-verifiable),
/// and Alpine rolls the periodic script back when no cron daemon
/// can be verified live.
pub fn autoupdate_set(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    distro: Distro,
    on: bool,
) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    // Bash has no autoupdate state file; the apt/dnf periodic
    // config written below is the state.
    match (distro, on) {
        (Distro::Debian, true) => {
            if live {
                // N-50: refresh lists first (fresh/stale-lists
                // boxes cannot install otherwise), noninteractive
                // so debconf can never block the guard.
                let frontend = [("DEBIAN_FRONTEND", "noninteractive")];
                exec.run_env(&["apt-get", "update"], &frontend)?;
                exec.run_env(
                    &["apt-get", "install", "-y", "unattended-upgrades"],
                    &frontend,
                )?;
                notes.push("apt lists updated; unattended-upgrades installed".into());
            } else {
                notes.push("package install skipped offline (unattended-upgrades)".into());
            }
            write_state(
                &root.join(AUTOUPDATE_APT_REL),
                b"APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
                0o644,
            )?;
            write_state(
                &root.join(AUTOUPDATE_APT_NOREBOOT_REL),
                b"// Managed by A-Box: security updates only, never auto-reboot.\nUnattended-Upgrade::Automatic-Reboot \"false\";\n",
                0o644,
            )?;
            notes.push("automatic security updates ON (never auto-reboot)".into());
        }
        (Distro::Debian, false) => {
            // Delete failures are errors, not OFF (ds22): only
            // an already-missing file counts as removed. Both
            // files are attempted; any failure is reported.
            let mut failures = Vec::new();
            // shard-23: a failed removal means auto-updates may
            // still be ON; never claim OFF (NotFound = already off).
            for rel in [AUTOUPDATE_APT_REL, AUTOUPDATE_APT_NOREBOOT_REL] {
                match fs::remove_file(root.join(rel)) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => failures.push(format!("{rel}: {e}")),
                }
            }
            if !failures.is_empty() {
                return Err(io::Error::other(format!(
                    "FAILED to turn off automatic security updates; could not remove {}",
                    failures.join("; ")
                )));
            }
            notes.push("automatic security updates OFF".into());
        }
        (Distro::Rhel, true) => {
            if live {
                exec.run(&["dnf", "install", "-y", "dnf-automatic"])?;
                notes.push("dnf-automatic installed".into());
            } else {
                notes.push("package install skipped offline (dnf-automatic)".into());
            }
            let conf = root.join("etc/dnf/automatic.conf");
            match crate::safe_open::read_capped_string(
                &conf,
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(text) => {
                    let out = rhel_automatic_conf(&text);
                    write_state(&conf, out.as_bytes(), 0o644)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && live => {
                    // dnf install normally ships the conf; if it
                    // did not, write the minimal managed one so
                    // ON is true, not just reported.
                    let out = rhel_automatic_conf("");
                    write_state(&conf, out.as_bytes(), 0o644)?;
                    notes.push("etc/dnf/automatic.conf created".into());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // N-50: offline with no conf, nothing was
                    // configured; never report ON.
                    notes.push(
                        "etc/dnf/automatic.conf missing offline; config not written, automatic security updates NOT enabled (install dnf-automatic live first)"
                            .into(),
                    );
                    notes.push("timer enable skipped offline".into());
                    return Ok(notes);
                }
                Err(e) => return Err(e),
            }
            if live {
                exec.run(&["systemctl", "enable", "--now", "dnf-automatic.timer"])?;
                notes.push("dnf-automatic.timer enabled".into());
            } else {
                notes.push("timer enable skipped offline".into());
            }
            notes.push("automatic security updates ON (never auto-reboot)".into());
        }
        (Distro::Rhel, false) => {
            if live {
                exec.run(&["systemctl", "disable", "--now", "dnf-automatic.timer"])
                    .map_err(|e| {
                        io::Error::other(format!(
                            "FAILED to turn off automatic security updates: dnf-automatic.timer disable failed: {e}; automatic updates may still be ON"
                        ))
                    })?;
                notes.push("automatic security updates OFF".into());
            } else {
                notes.push(
                    "timer disable skipped offline; automatic security updates NOT confirmed OFF"
                        .into(),
                );
            }
        }
        (Distro::Alpine, true) => {
            let periodic = root.join(AUTOUPDATE_PERIODIC_REL);
            // N-50: Alpine has no security-only channel, so this
            // is a plain daily `apk upgrade` (all packages, no
            // --available downgrade/pin-breaking), labelled as
            // such instead of "security upgrade".
            write_state(
                &periodic,
                b"#!/bin/sh\n# Managed by A-Box: daily apk upgrade (Alpine has no security-only channel; all packages), never reboot.\napk update >/dev/null 2>&1 && apk upgrade >/dev/null 2>&1\n",
                0o755,
            )?;
            if live {
                // /etc/periodic only runs under a cron daemon:
                // enable+start crond and roll back if unverifiable.
                let cron_ok = exec.run(&["rc-update", "add", "crond", "default"]).is_ok()
                    && (exec.run_status(&["rc-service", "crond", "status"], b"")
                        .map(|(ok, _)| ok)
                        .unwrap_or(false)
                        || exec.run(&["rc-service", "crond", "start"]).is_ok())
                    && exec
                        .run_status(&["rc-service", "crond", "status"], b"")
                        .map(|(ok, _)| ok)
                        .unwrap_or(false);
                if !cron_ok {
                    // shard-23: claim rollback only when the
                    // script is actually gone.
                    return Err(match fs::remove_file(&periodic) {
                        Ok(()) => invalid_data(
                            "no cron daemon could be enabled/verified; periodic script rolled back",
                        ),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => invalid_data(
                            "no cron daemon could be enabled/verified; periodic script rolled back",
                        ),
                        Err(e) => invalid_data(format!(
                            "no cron daemon could be enabled/verified; periodic script rollback FAILED ({e}); script NOT rolled back, remove {} manually",
                            periodic.display()
                        )),
                    });
                }
                notes.push("crond enabled and running".into());
            } else {
                notes.push("crond enable/verify skipped offline".into());
            }
            notes.push(
                "automatic updates ON (Alpine daily apk upgrade, all packages; no security-only channel, never auto-reboot)"
                    .into(),
            );
        }
        (Distro::Alpine, false) => {
            match fs::remove_file(root.join(AUTOUPDATE_PERIODIC_REL)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(io::Error::other(format!(
                        "FAILED to turn off automatic updates: could not remove {AUTOUPDATE_PERIODIC_REL}: {e}; automatic updates may still be ON"
                    )));
                }
            }
            notes.push("automatic updates OFF".into());
        }
        (Distro::Unknown, _) => {
            return Err(invalid_data(
                "automatic security updates unsupported on this distro (need debian/ubuntu, centos/fedora, or alpine)",
            ))
        }
    }
    Ok(notes)
}

// ---------- Hysteria2 quota check (read-only) ----------

pub const HY2_STATS_PORT: u16 = 29173;

/// hy2_stats_secret: persisted hex secret, created 0600 on first
/// use; malformed content is regenerated (Bash semantics).
/// Single source with the config generator: core owns the file
/// (`core::HY2_STATS_SECRET_REL`) and splices this exact secret
/// into the yaml trafficStats block on preserve, so consumer and
/// config can never drift apart.
pub fn hy2_stats_secret(root: &Path) -> io::Result<String> {
    crate::core::hy2_stats_secret(root)
}

/// One stats snapshot {user:{rx,tx}} -> {user:(up,down)}.
/// Direction probed on Hy2 (P4, 2027-01-02): tx = client
/// upload (client->server), rx = client download. The pre-P4
/// mapping was reversed; persisted cumulative entries without
/// a `dir` marker are swapped once by the fold (see below).
/// Fixture file (ABOX_HY2_STATS_FIXTURE equivalent) wins; live
/// curl carries the secret in --config stdin, never argv.
pub fn hy2_stats_snapshot(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    fixture: Option<&Path>,
) -> io::Result<BTreeMap<String, (i64, i64)>> {
    let text = if let Some(f) = fixture {
        crate::safe_open::read_capped_string(f, crate::safe_open::CAP_CONFIG_BYTES)?
    } else if live {
        let secret = hy2_stats_secret(root)?;
        let cfg = format!(
            "url = \"http://127.0.0.1:{HY2_STATS_PORT}/traffic\"\nheader = \"Authorization: {secret}\"\n"
        );
        exec.run_stdin(
            &[
                "curl",
                "-fsS",
                "--max-time",
                "5",
                "--max-filesize",
                "1048576",
                "--config",
                "-",
            ],
            cfg.as_bytes(),
        )?
    } else {
        return Err(denied(
            "hy2 stats need --live + ABOX_RS_ALLOW_LIVE=1 (or a fixture)",
        ));
    };
    let v: Value =
        serde_json::from_str(&text).map_err(|e| invalid_data(format!("hy2 stats JSON: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| invalid_data("hy2 stats not an object"))?;
    let mut out = BTreeMap::new();
    for (user, counters) in obj {
        // shard-23: non-object counters (string/array/number)
        // made Value::get return None and defaulted to (0,0),
        // which fold reads as a core-restart baseline. Refuse.
        if !counters.is_object() {
            return Err(invalid_data(format!(
                "hy2 stats counters for {user} are not an object"
            )));
        }
        // N-52: a present counter must be a non-negative integer;
        // negative/float/oversize values are refused here instead
        // of deducting from (or zeroing) the cumulative in fold.
        let counter = |key: &str| -> io::Result<i64> {
            match counters.get(key) {
                None => Ok(0),
                Some(v) => v.as_i64().filter(|n| *n >= 0).ok_or_else(|| {
                    invalid_data(format!(
                        "hy2 stats counter {user}.{key} is not a non-negative integer"
                    ))
                }),
            }
        };
        out.insert(user.clone(), (counter("tx")?, counter("rx")?));
    }
    Ok(out)
}

/// Persisted hy2 cumulative state. Absent = empty; present but
/// corrupt/non-object = Err naming the file (N-52): silently
/// resetting it destroyed a month of cumulative counters, and
/// the original bytes stay on disk for manual recovery.
fn read_hy2_traffic_state(path: &Path) -> io::Result<Value> {
    match read_regular(path, 4 << 20)? {
        None => Ok(json!({})),
        Some(bytes) => {
            let v: Value = serde_json::from_slice(&bytes).map_err(|e| {
                invalid_data(format!(
                    "{} is corrupt ({e}); cumulative counters preserved on disk, fix or remove the file manually to resume hy2 quota accounting",
                    path.display()
                ))
            })?;
            // R4-5: a non-object per-user entry (`{"alice":"x"}`)
            // panicked traffic reset at entry["up"]= (rc101).
            // Same corrupt-state contract as the top level:
            // named Err, bytes preserved for manual recovery.
            if let Some(obj) = v.as_object() {
                if let Some((user, _)) = obj.iter().find(|(_, e)| !e.is_object()) {
                    return Err(invalid_data(format!(
                        "{} entry for {user} is not a JSON object; cumulative counters preserved on disk, fix or remove the file manually to resume hy2 quota accounting",
                        path.display()
                    )));
                }
                Ok(v)
            } else {
                Err(invalid_data(format!(
                    "{} is not a JSON object; cumulative counters preserved on disk, fix or remove the file manually to resume hy2 quota accounting",
                    path.display()
                )))
            }
        }
    }
}

/// hy2_stats_cumulative: fold a raw snapshot into the persisted
/// per-user monthly cumulative (restart-reset aware, flock-held).
pub fn hy2_cumulative_fold(
    root: &Path,
    snapshot: &BTreeMap<String, (i64, i64)>,
    period: &str,
) -> io::Result<BTreeMap<String, (i64, i64)>> {
    let dir = ensure_opt_dir(root)?;
    let path = dir.join("hy2-traffic.json");
    // N26: Ok(None) is lock contention, not a held lock. Folding
    // anyway races the holder's read-modify-write of the cumulative
    // counters (lost/duplicated deltas), so refuse like the
    // cloudflared state ops instead of proceeding unlocked.
    let Some(_lock) = try_flock(&dir.join(".hy2-traffic.lock"))? else {
        return Err(denied(
            "another hy2 traffic fold is in progress; cumulative counters not updated",
        ));
    };
    let mut state: Value = read_hy2_traffic_state(&path)?;
    let mut out = BTreeMap::new();
    // shard-23: seed out with persisted cumulative so a user
    // absent from this snapshot (core restarted, API reports
    // only active users) still reports/warns on the persisted
    // total instead of 0. Prior-period entries read as 0; absent
    // entries are not rewritten in state.
    if let Some(obj) = state.as_object() {
        for (user, entry) in obj {
            let month = entry.get("month").and_then(|v| v.as_str()).unwrap_or("");
            let g = |k: &str| entry.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
            // P4 direction fix: pre-P4 entries stored up/down
            // swapped (rx as up). No `dir` marker = legacy:
            // report swapped back; total (quota) is unchanged.
            let legacy = entry.get("dir").and_then(|v| v.as_str()) != Some("tx-up");
            let v = if !month.is_empty() && month != period {
                (0, 0)
            } else if legacy {
                (g("down"), g("up"))
            } else {
                (g("up"), g("down"))
            };
            out.insert(user.clone(), v);
        }
    }
    for (user, (raw_up, raw_down)) in snapshot {
        // N-52: clamp at the fold too (callers may bypass the
        // snapshot entry point); a negative raw counter must
        // never deduct from the cumulative.
        let (raw_up, raw_down) = ((*raw_up).max(0), (*raw_down).max(0));
        let prev = state.get(user).cloned().unwrap_or_else(|| json!({}));
        let g = |k: &str| prev.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        let month = prev.get("month").and_then(|v| v.as_str()).unwrap_or("");
        let legacy = prev.get("dir").and_then(|v| v.as_str()) != Some("tx-up");
        let (mut up, mut down) = if legacy {
            (g("down"), g("up"))
        } else {
            (g("up"), g("down"))
        };
        let (last_up, last_down) = if legacy {
            (g("last_down"), g("last_up"))
        } else {
            (g("last_up"), g("last_down"))
        };
        let seen = prev.get("last_up").is_some();
        if !month.is_empty() && month != period {
            up = 0;
            down = 0;
        }
        if seen {
            let delta = |raw: i64, last: i64| {
                if raw >= last {
                    raw - last
                } else {
                    raw // core restarted: counter reset
                }
            };
            up = up.saturating_add(delta(raw_up, last_up));
            down = down.saturating_add(delta(raw_down, last_down));
        } else {
            up = raw_up;
            down = raw_down;
        }
        state[user] = json!({
            "up": up, "down": down,
            "last_up": raw_up, "last_down": raw_down,
            "month": period, "dir": "tx-up",
        });
        out.insert(user.clone(), (up, down));
    }
    write_state(
        &path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&state).map_err(io::Error::other)?
        )
        .as_bytes(),
        0o600,
    )?;
    Ok(out)
}

/// N-57: clear one user's persisted hy2 cumulative (menu traffic
/// reset). Holds the same flock as the fold; corrupt state fails
/// closed (N-52) instead of being overwritten. `keys` are the
/// candidate state keys (login and/or name). Returns true when an
/// entry was cleared. last_up/last_down are kept as the baseline
/// so the next fold does not re-bill the whole raw counter; only
/// up/down zero. When no entry exists this is a no-op.
pub fn hy2_traffic_reset_user(root: &Path, keys: &[&str]) -> io::Result<bool> {
    let dir = ensure_opt_dir(root)?;
    let path = dir.join("hy2-traffic.json");
    let Some(_lock) = try_flock(&dir.join(".hy2-traffic.lock"))? else {
        return Err(denied(
            "another hy2 traffic fold is in progress; cumulative counters not reset",
        ));
    };
    let mut state: Value = read_hy2_traffic_state(&path)?;
    let mut cleared = false;
    if let Some(obj) = state.as_object_mut() {
        for k in keys {
            if let Some(entry) = obj.get_mut(*k) {
                if entry.get("up").and_then(|v| v.as_i64()).unwrap_or(0) != 0
                    || entry.get("down").and_then(|v| v.as_i64()).unwrap_or(0) != 0
                {
                    cleared = true;
                }
                entry["up"] = json!(0);
                entry["down"] = json!(0);
            }
        }
    }
    if cleared {
        write_state(
            &path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&state).map_err(io::Error::other)?
            )
            .as_bytes(),
            0o600,
        )?;
    }
    Ok(cleared)
}

/// hy2_quota_reconcile: usage lines + 80/100% deduped warnings.
/// Blocking itself is the user guard's job (P4: cumulative is
/// folded into guard quota evaluation; this stays warn-only).
pub fn hy2_quota_reconcile(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    fixture: Option<&Path>,
) -> io::Result<Vec<String>> {
    let mut hy2_users: Vec<(String, String, f64)> = Vec::new();
    for reg in crate::users::list_registries(root)? {
        if reg.get("core").and_then(|v| v.as_str()) != Some("hy2") {
            continue;
        }
        if let Some(arr) = reg.get("users").and_then(|v| v.as_array()) {
            for u in arr {
                let name = u.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                let login = u
                    .get("login")
                    .and_then(|v| v.as_str())
                    .filter(|l| !l.is_empty())
                    .unwrap_or(name)
                    .to_string();
                let quota = u.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
                hy2_users.push((name.to_string(), login, quota));
            }
        }
    }
    if hy2_users.is_empty() {
        return Ok(vec!["hy2 quota: no hysteria2 users".into()]);
    }
    let (period, _hhmm) = local_period_hhmm(exec, live, now);
    let mut offline_note: Option<String> = None;
    let cumulative = match hy2_stats_snapshot(root, exec, live, fixture) {
        Ok(snapshot) => hy2_cumulative_fold(root, &snapshot, &period)?,
        Err(e) if !live && fixture.is_none() => {
            // Menu/offline view: persisted cumulative only.
            offline_note = Some(format!(
                "hy2 stats offline ({e}); showing persisted cumulative"
            ));
            // Corrupt persisted state fails visible here too
            // (N-52), never displayed as 0 usage.
            let state: Value = read_hy2_traffic_state(&opt_dir(root).join("hy2-traffic.json"))?;
            let mut map = BTreeMap::new();
            if let Some(obj) = state.as_object() {
                for (user, c) in obj {
                    let g = |k: &str| c.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
                    let legacy = c.get("dir").and_then(|v| v.as_str()) != Some("tx-up");
                    map.insert(
                        user.clone(),
                        if legacy {
                            (g("down"), g("up"))
                        } else {
                            (g("up"), g("down"))
                        },
                    );
                }
            }
            map
        }
        Err(e) => return Err(e),
    };
    let mut notes = Vec::new();
    if let Some(n) = offline_note {
        notes.push(n);
    }
    for (name, login, quota) in &hy2_users {
        let (up, down) = cumulative.get(login).copied().unwrap_or((0, 0));
        let used_bytes = up.saturating_add(down);
        let used_gib = (used_bytes as f64) / 1073741824.0;
        let pct = if *quota > 0.0 {
            ((used_bytes as f64) * 100.0 / (quota * 1073741824.0)) as i64
        } else {
            0
        };
        notes.push(format!(
            "hy2 user {name} used {used_gib:.2} GiB / {quota} GiB ({pct}%)"
        ));
        if *quota > 0.0 && pct >= 80 {
            let bucket = if pct >= 100 { 100 } else { 80 };
            notes.extend(notify_once(
                root,
                exec,
                live,
                now,
                &format!("hy2quota-{name}-{bucket}"),
                86400,
                "Hysteria2 quota warning",
                &format!("{name} at {pct}% of {quota} GiB"),
            ));
        }
    }
    Ok(notes)
}

// ---------- P4 online / kick (Hy2 + Xray, probed 2027-01-02) ----------

fn hy2_api(
    root: &Path,
    exec: &mut dyn Executor,
    path: &str,
    body: Option<&str>,
) -> io::Result<String> {
    let secret = hy2_stats_secret(root)?;
    let mut cfg = format!(
        "url = \"http://127.0.0.1:{HY2_STATS_PORT}{path}\"\nheader = \"Authorization: {secret}\"\n"
    );
    if let Some(b) = body {
        // Body rides the --config stdin too: login names never
        // enter argv. JSON-escaped via serde for the config line.
        cfg.push_str(&format!(
            "request = \"POST\"\nheader = \"Content-Type: application/json\"\ndata = {}\n",
            serde_json::to_string(b).unwrap_or_default()
        ));
    }
    exec.run_stdin(
        &[
            "curl",
            "-fsS",
            "--max-time",
            "5",
            "--max-filesize",
            "1048576",
            "--config",
            "-",
        ],
        cfg.as_bytes(),
    )
}

/// Parse Hy2 `GET /online`: {"login": instance_count}. Count is
/// connection instances, not streams; disappearance lags ~30s
/// (probed). Non-object / bad counts fail closed.
pub fn parse_hy2_online(text: &str) -> io::Result<BTreeMap<String, i64>> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| invalid_data(format!("hy2 online: {e}")))?;
    let obj = v
        .as_object()
        .ok_or_else(|| invalid_data("hy2 online not an object"))?;
    let mut out = BTreeMap::new();
    for (user, n) in obj {
        let n = n
            .as_i64()
            .filter(|n| *n >= 0)
            .ok_or_else(|| invalid_data(format!("hy2 online {user} invalid")))?;
        out.insert(user.clone(), n);
    }
    Ok(out)
}

pub fn hy2_online_snapshot(
    root: &Path,
    exec: &mut dyn Executor,
) -> io::Result<BTreeMap<String, i64>> {
    parse_hy2_online(&hy2_api(root, exec, "/online", None)?)
}

/// Kick ONE Hy2 login. Caller MUST have just verified the user
/// is online: kicking an offline login poisons it (probed:
/// irreversible until core restart) and a kick only drops one
/// connection after a delay, so this is an accelerator on top
/// of blocked+sync+restart, never the enforcement itself.
pub fn hy2_kick(root: &Path, exec: &mut dyn Executor, login: &str) -> io::Result<String> {
    let body = json!([login]).to_string();
    hy2_api(root, exec, "/kick", Some(&body))
}

/// Parse `xray api statsonlineiplist -all` output into
/// email -> distinct source IPs (loopback excluded: probed
/// invisible anyway, excluded defensively). Tolerant shapes:
/// {"users":[{"email":..,"ips":[..]}]}, {"email":[ips]},
/// stat-array names user>>>email>>>online, and NotFound /
/// empty meaning nobody online (zero counts are omitted).
pub fn parse_xray_online(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(v) = serde_json::from_str::<Value>(text.trim()) else {
        return out; // NotFound / plain text: nobody reported
    };
    if let Some(users) = v.get("users").and_then(|u| u.as_array()) {
        for u in users {
            let email = u.get("email").and_then(|e| e.as_str()).unwrap_or("");
            if email.is_empty() {
                continue;
            }
            let entry = out.entry(email.to_string()).or_default();
            for key in ["ips", "ip_list", "iplist"] {
                if let Some(ips) = u.get(key).and_then(|i| i.as_array()) {
                    // Real shape (probed): [{"ip":..,"lastSeen":..}]
                    for ip in ips
                        .iter()
                        .filter_map(|i| i.as_str().or_else(|| i.get("ip").and_then(|v| v.as_str())))
                    {
                        if !matches!(ip, "127.0.0.1" | "::1") && !entry.iter().any(|x| x == ip) {
                            entry.push(ip.to_string());
                        }
                    }
                }
            }
        }
    } else if let Some(arr) = v.get("stat").and_then(|s| s.as_array()) {
        for item in arr {
            let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() == 3
                && parts[0] == "user"
                && parts[2].starts_with("online")
                && item.get("value").and_then(stats_counter).unwrap_or(0) > 0
            {
                out.entry(parts[1].to_string()).or_default();
            }
        }
    }
    out
}

pub fn xray_online_snapshot(
    root: &Path,
    exec: &mut dyn Executor,
) -> io::Result<BTreeMap<String, Vec<String>>> {
    let api_server = format!("127.0.0.1:{}", crate::core::xray_api_port(root));
    // rc is unreliable here (NotFound shapes); a spawn failure
    // still surfaces, an API-level refusal parses as empty and
    // the caller labels the source accordingly.
    let out = exec.run_stdin(
        &[
            "xray",
            "api",
            "statsonlineiplist",
            "--server",
            &api_server,
            "-all",
        ],
        b"",
    )?;
    Ok(parse_xray_online(&out))
}

/// `xray api rmu` exits 0 even when nothing was removed
/// (probed); the truth is the Removed/Added counts in stdout.
pub fn parse_rmu_counts(text: &str) -> (Option<i64>, Option<i64>) {
    let grab = |label: &str| -> Option<i64> {
        let at = text.find(label)? + label.len();
        text[at..]
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|n| n.parse().ok())
    };
    (grab("Removed"), grab("Added"))
}

// ---------- user guard (quota / window / expiry enforcement) ----------

/// "HH:MM" inside [start, end) window "HH:MM-HH:MM" (overnight
/// wraps). Malformed window = never inside (Bash guard).
pub fn window_contains(window: &str, hhmm: &str) -> bool {
    let mut parts = window.split('-');
    let (Some(start), Some(end), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    // shard-23: u32::parse accepts a leading '+', so "+9:00"
    // passed as valid and lexicographic compare then put
    // "08:00" inside "+9:00-17:00". Require ASCII digits.
    let valid = |s: &str| {
        let b = s.as_bytes();
        s.len() == 5
            && b[2] == b':'
            && [b[0], b[1], b[3], b[4]].iter().all(|c| c.is_ascii_digit())
            && s[..2].parse::<u32>().map(|h| h < 24).unwrap_or(false)
            && s[3..].parse::<u32>().map(|m| m < 60).unwrap_or(false)
    };
    if !valid(start) || !valid(end) || !valid(hhmm) {
        return false;
    }
    if start <= end {
        hhmm >= start && hhmm < end
    } else {
        hhmm >= start || hhmm < end
    }
}

pub type CoreTag = (String, String);

/// Hot-remove one newly blocked xray user (Bash users_hot_remove):
/// disk client removal first (SS last client / single-password SS
/// deletes the whole inbound after snapshotting it into the
/// registry for later rebuild), then live `xray api rmu` (+ `rmi`
/// when the SS inbound left the file). Best-effort: the caller's
/// sync+restart is the backstop that ends established connections.
pub fn hot_remove_user(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    core: &str,
    tag: &str,
    email: &str,
) -> Vec<String> {
    if core != "xray" || email.is_empty() {
        return vec![format!(
            "user guard: hot-remove skipped for {core}/{tag} (no xray api)"
        )];
    }
    let cfg_path = root.join("usr/local/etc/xray/config.json");
    let Ok(Some(bytes)) = read_regular(&cfg_path, 16 << 20) else {
        return vec![format!(
            "user guard: hot-remove {email}: xray config unreadable"
        )];
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return vec![format!("user guard: hot-remove {email}: config not utf8")];
    };
    let Ok(mut cfg) = crate::jsonc::parse_jsonc(&text) else {
        return vec![format!(
            "user guard: hot-remove {email}: config unparseable"
        )];
    };
    // Protocol from the registry (users.d/<core>__<tag>.json).
    // R3-2: canonical filename is %-encoded (users::registry_rel);
    // the raw form read/wrote a phantom file for tags with % or /.
    let reg_path = root.join("etc/ddr/users.d").join(format!(
        "{}__{}.json",
        crate::users::encode_component(core),
        crate::users::encode_component(tag)
    ));
    let mut reg: Value =
        crate::safe_open::read_capped_string(&reg_path, crate::safe_open::CAP_CONFIG_BYTES)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| json!({}));
    let proto = reg
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some(inbounds) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) else {
        return vec![format!("user guard: hot-remove {email}: no inbounds")];
    };
    let Some(pos) = inbounds
        .iter()
        .position(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
    else {
        return vec![format!(
            "user guard: hot-remove {email}: inbound {tag} absent"
        )];
    };
    let mut inbound_gone = false;
    let mut ss_no_clients = false;
    match proto.as_str() {
        "vless" | "trojan" => {
            if let Some(clients) = inbounds[pos]
                .pointer_mut("/settings/clients")
                .and_then(|v| v.as_array_mut())
            {
                clients.retain(|c| c.get("email").and_then(|v| v.as_str()) != Some(email));
            }
        }
        "shadowsocks" => {
            let has_clients = inbounds[pos]
                .pointer("/settings/clients")
                .is_some_and(|v| v.is_array());
            let remaining = if has_clients {
                inbounds[pos]
                    .pointer("/settings/clients")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter(|c| c.get("email").and_then(|v| v.as_str()) != Some(email))
                            .count()
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            if !has_clients {
                ss_no_clients = true;
            }
            if !has_clients || remaining == 0 {
                // Snapshot before deletion or re-enable cannot rebuild.
                reg["inbound_snapshot"] = inbounds[pos].clone();
                if write_state(
                    &reg_path,
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&reg)
                            .expect("serializing a serde_json::Value cannot fail")
                    )
                    .as_bytes(),
                    0o600,
                )
                .is_err()
                {
                    return vec![format!(
                        "user guard: hot-remove {email}: snapshot persist failed; inbound kept"
                    )];
                }
                inbounds.remove(pos);
                inbound_gone = true;
            } else if let Some(clients) = inbounds[pos]
                .pointer_mut("/settings/clients")
                .and_then(|v| v.as_array_mut())
            {
                clients.retain(|c| c.get("email").and_then(|v| v.as_str()) != Some(email));
            }
        }
        _ => {
            return vec![format!(
                "user guard: hot-remove {email}: protocol {proto:?} unsupported"
            )]
        }
    }
    if write_state(
        &cfg_path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&cfg)
                .expect("serializing a serde_json::Value cannot fail")
        )
        .as_bytes(),
        0o600,
    )
    .is_err()
    {
        return vec![format!(
            "user guard: hot-remove {email}: config write failed"
        )];
    }
    let mut notes = vec![format!(
        "user guard: hot-removed {email} from {core}/{tag} on disk{}",
        if inbound_gone {
            " (inbound deleted)"
        } else {
            ""
        }
    )];
    if ss_no_clients {
        notes.push("user guard: single-password SS; api rmu skipped, sync restart reloads".into());
        return notes;
    }
    if live {
        let api_server = format!("127.0.0.1:{}", crate::core::xray_api_port(root));
        match exec.run_stdin(
            &[
                "xray",
                "api",
                "rmu",
                "--server",
                &api_server,
                "-tag",
                tag,
                email,
            ],
            b"",
        ) {
            // rc is always 0 (probed); Removed count is truth.
            Ok(out) => notes.push(format!(
                "user guard: api rmu {email} removed={:?} added={:?}",
                parse_rmu_counts(&out).0,
                parse_rmu_counts(&out).1
            )),
            Err(e) => notes.push(format!(
                "user guard: api rmu {email} failed ({e}); sync restart is backstop"
            )),
        }
        if inbound_gone {
            match exec.run(&["xray", "api", "rmi", "--server", &api_server, tag]) {
                Ok(()) => notes.push(format!("user guard: api rmi {tag} ok")),
                Err(e) => notes.push(format!("user guard: api rmi {tag} failed ({e})")),
            }
        }
    } else {
        notes.push("user guard: api rmu skipped offline".into());
    }
    notes
}

/// Fold xray stats + evaluate blocked state for every registry.
/// Returns (notes, changed_cores, newly_blocked (core,tag,email),
/// sync-pending marker path per blocked-changed core,
/// malformed-registry failure). Malformed registries are
/// reported in the failure slot and make the tick fail, but
/// (shard-23) they must not discard the valid registries'
/// already-committed blocked changes: the caller still
/// hot-removes/syncs/restarts those, then fails the tick.
pub type UserGuardEval = (
    Vec<String>,
    Vec<CoreTag>,
    Vec<(String, String, String)>,
    Vec<(CoreTag, PathBuf)>,
    Option<String>,
);

/// shard-23: a stats counter must be a non-negative integer
/// (xray api may render int64 as a decimal string; accept that
/// exact shape too). Negative/float/other = malformed snapshot.
fn stats_counter(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return (n >= 0).then_some(n);
    }
    let t = v.as_str()?;
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<i64>().ok()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn user_guard_eval(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    period_override: Option<&str>,
    hhmm_override: Option<&str>,
    stats_fixture: Option<&Path>,
    hy2_fixture: Option<&Path>,
) -> io::Result<UserGuardEval> {
    let dir = root.join("etc/ddr/users.d");
    let mut notes = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut changed: Vec<CoreTag> = Vec::new();
    let mut newly_blocked: Vec<(String, String, String)> = Vec::new();
    let mut marker_paths: Vec<(CoreTag, PathBuf)> = Vec::new();
    if !dir.is_dir() {
        return Ok((
            vec!["user guard: no users".into()],
            changed,
            newly_blocked,
            marker_paths,
            None,
        ));
    }
    // Stats: fixture file {email:{up,down}} or live xray api.
    let mut stats: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut have_stats = false;
    if let Some(f) = stats_fixture {
        let text = crate::safe_open::read_capped_string(f, crate::safe_open::CAP_CONFIG_BYTES)?;
        let v: Value =
            serde_json::from_str(&text).map_err(|e| invalid_data(format!("stats fixture: {e}")))?;
        // shard-23: malformed fixture shape / negative counters
        // discard the whole snapshot (reported), never deduct.
        let mut invalid_reason: Option<String> = None;
        match v.as_object() {
            Some(obj) => {
                for (email, c) in obj {
                    if !c.is_object() {
                        invalid_reason = Some(format!("counters for {email} not an object"));
                        break;
                    }
                    let up = c.get("up").map(stats_counter).unwrap_or(Some(0));
                    let down = c.get("down").map(stats_counter).unwrap_or(Some(0));
                    match (up, down) {
                        (Some(up), Some(down)) => {
                            stats.insert(email.clone(), (up, down));
                        }
                        _ => {
                            invalid_reason =
                                Some(format!("counter for {email} not a non-negative integer"));
                            break;
                        }
                    }
                }
            }
            None => invalid_reason = Some("fixture not an object".into()),
        }
        match invalid_reason {
            Some(reason) => {
                stats.clear();
                notes.push(format!(
                    "xray stats invalid ({reason}); snapshot discarded, expiry/window still enforced"
                ));
            }
            None => have_stats = true,
        }
    } else if live {
        let api_server = format!("127.0.0.1:{}", crate::core::xray_api_port(root));
        match exec.run_stdin(
            &[
                "xray",
                "api",
                "statsquery",
                "--server",
                &api_server,
                "-pattern",
                "user>>>",
            ],
            b"",
        ) {
            Ok(out) => {
                // shard-23: only a successfully parsed `stat`
                // array counts as stats. Garbage / missing stat /
                // negative or non-integer user counters discard
                // the snapshot (reported) instead of silently
                // reading as empty stats or deducting usage.
                let mut invalid_reason: Option<String> = None;
                match serde_json::from_str::<Value>(&out) {
                    Ok(v) => match v.get("stat").and_then(|s| s.as_array()) {
                        Some(arr) => {
                            for item in arr {
                                let name = item.get("name").and_then(|n| n.as_str()).unwrap_or("");
                                let parts: Vec<&str> = name.split(">>>").collect();
                                if parts.len() == 4
                                    && parts[0] == "user"
                                    && matches!(parts[3], "uplink" | "downlink")
                                {
                                    match item.get("value").and_then(stats_counter) {
                                        Some(value) => {
                                            let entry =
                                                stats.entry(parts[1].to_string()).or_insert((0, 0));
                                            if parts[3] == "uplink" {
                                                entry.0 = value;
                                            } else {
                                                entry.1 = value;
                                            }
                                        }
                                        None => {
                                            invalid_reason = Some(format!(
                                                "counter {name} not a non-negative integer"
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        None => invalid_reason = Some("missing stat array".into()),
                    },
                    Err(e) => invalid_reason = Some(format!("unparseable JSON: {e}")),
                }
                match invalid_reason {
                    Some(reason) => {
                        stats.clear();
                        notes.push(format!(
                            "xray stats invalid ({reason}); snapshot discarded, expiry/window still enforced"
                        ));
                    }
                    None => have_stats = true,
                }
            }
            Err(e) => notes.push(format!(
                "xray stats unavailable ({e}); expiry/window still enforced"
            )),
        }
    }
    let (period, hhmm) = match (period_override, hhmm_override) {
        (Some(p), Some(h)) => (p.to_string(), h.to_string()),
        _ => local_period_hhmm(exec, live, now),
    };
    // P4: Hy2 cumulative joins quota evaluation (was warn-only).
    // Only when a hy2 registry exists; a stats failure keeps
    // persisted used_* and expiry/window enforcement, noted.
    let mut hy2_cum: Option<BTreeMap<String, (i64, i64)>> = None;
    if fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("hy2__"))
        })
        .unwrap_or(false)
        && (live || hy2_fixture.is_some())
    {
        match hy2_stats_snapshot(root, exec, live, hy2_fixture)
            .and_then(|snap| hy2_cumulative_fold(root, &snap, &period))
        {
            Ok(cum) => hy2_cum = Some(cum),
            Err(e) => notes.push(format!("hy2 stats unavailable ({e}); persisted usage used")),
        }
    }
    let mut names: Vec<String> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    for name in names {
        let path = dir.join(&name);
        let bytes = match read_regular(&path, 4 << 20) {
            Ok(Some(b)) => b,
            _ => {
                failures.push(name.clone());
                continue;
            }
        };
        let mut reg: Value = match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) if v.is_object() => v,
            _ => {
                failures.push(name.clone());
                continue;
            }
        };
        let core = reg
            .get("core")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let tag = reg
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // M16: only cores sync_users can actually sync, and the
        // JSON core/tag must match the <core>__<tag>.json filename
        // (eval writes this file, sync loads by JSON core/tag --
        // a mismatch syncs the wrong registry or none).
        // shadowsocks/hysteria spellings are refused here with a
        // named failure instead of retrying sync forever.
        // R3-2/R3-3: only the canonical %-encoded
        // <core>__<tag>.json name sync_users/list_registries
        // accept. The raw form rejected encoded tags (a/b) and
        // the legacy single-dash form was committed here then
        // failed sync forever (phantom registry, blocked user
        // stayed live, marker never cleared).
        let canonical = format!(
            "{}__{}.json",
            crate::users::encode_component(&core),
            crate::users::encode_component(&tag)
        );
        if !matches!(core.as_str(), "xray" | "sing-box" | "hy2")
            || tag.is_empty()
            || name != canonical
        {
            failures.push(format!(
                "{name} (core={core:?} tag={tag:?}: unsupported core or filename mismatch; canonical name is {canonical})"
            ));
            continue;
        }
        // R3-1: row shape gate before any index assignment --
        // a non-object row ("x", 1, []) panicked the tick at
        // u["used_up"]= (rc101, no enforcement for any registry
        // sorted after it). Wrong-typed counters likewise read
        // as 0 and silently reset usage. Malformed = named
        // failure, other registries still enforce (DS23).
        let row_shape_ok = reg
            .get("users")
            .and_then(|v| v.as_array())
            .is_some_and(|rows| {
                rows.iter().all(|u| {
                    u.is_object()
                        && ["used_up", "used_down", "last_up", "last_down", "expire_at"]
                            .iter()
                            .all(|k| u.get(k).is_none_or(|v| v.as_i64().is_some_and(|n| n >= 0)))
                        && ["email", "period", "blocked", "window"]
                            .iter()
                            .all(|k| u.get(k).is_none_or(|v| v.is_string()))
                        && ["disabled", "baseline_stale"]
                            .iter()
                            .all(|k| u.get(k).is_none_or(|v| v.is_boolean()))
                        && u.get("quota_gb")
                            .is_none_or(|v| v.as_f64().is_some_and(|q| q.is_finite() && q >= 0.0))
                })
            });
        if !row_shape_ok {
            failures.push(format!("{name} (malformed user row shape)"));
            continue;
        }
        let users_arr = match reg.get_mut("users").and_then(|v| v.as_array_mut()) {
            Some(a) => a,
            None => {
                failures.push(name.clone());
                continue;
            }
        };
        let mut reg_changed = false;
        let mut blocked_changed = false;
        // R4-4: per-registry notes/changes merge only after the
        // mutated registry passes sync's full shape validation.
        let mut reg_notes: Vec<String> = Vec::new();
        let mut reg_newly: Vec<(String, String, String)> = Vec::new();
        for u in users_arr.iter_mut() {
            let email = u
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let gi = |u: &Value, k: &str| u.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
            let u_period = u
                .get("period")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let (raw_up, raw_down, have) = if have_stats {
                match stats.get(&email) {
                    Some((a, b)) => (*a, *b, true),
                    None => (0, 0, false),
                }
            } else {
                (0, 0, false)
            };
            let (mut used_up, mut used_down) = (gi(u, "used_up"), gi(u, "used_down"));
            let (last_up, last_down) = (gi(u, "last_up"), gi(u, "last_down"));
            let mut new_last = (last_up, last_down);
            let mut baseline_stale = u
                .get("baseline_stale")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let period_changed = u_period != period;
            if period_changed {
                used_up = 0;
                used_down = 0;
                if have {
                    new_last = (raw_up, raw_down);
                    baseline_stale = false;
                } else {
                    baseline_stale = true;
                }
            } else if have && baseline_stale {
                // First stats after a period roll with no stats at
                // roll time: baseline only, never bill the delta
                // against last period's counters (N-07).
                new_last = (raw_up, raw_down);
                baseline_stale = false;
            } else if have {
                // R3-4: persisted counters near i64::MAX
                // overflowed += (panic in debug, wrap to
                // negative = quota bypass in release).
                used_up = used_up.saturating_add(if raw_up >= last_up {
                    raw_up - last_up
                } else {
                    raw_up
                });
                used_down = used_down.saturating_add(if raw_down >= last_down {
                    raw_down - last_down
                } else {
                    raw_down
                });
                new_last = (raw_up, raw_down);
                baseline_stale = false;
            }
            if core == "hy2" {
                if let Some(cum) = &hy2_cum {
                    let login = u
                        .get("login")
                        .and_then(|v| v.as_str())
                        .filter(|l| !l.is_empty())
                        .unwrap_or_else(|| u.get("name").and_then(|v| v.as_str()).unwrap_or(""))
                        .to_string();
                    if let Some((up, down)) = cum.get(&login) {
                        // Cumulative is already period-scoped and
                        // direction-corrected; it replaces the
                        // delta fold for hy2 rows outright.
                        used_up = *up;
                        used_down = *down;
                        baseline_stale = false;
                    }
                }
            }
            let disabled = u.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let old_blocked = u
                .get("blocked")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let expire_at = gi(u, "expire_at");
            let quota_gb = u.get("quota_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let window = u
                .get("window")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let new_blocked = if disabled {
                old_blocked.clone()
            } else if expire_at > 0 && now >= expire_at {
                "expired".to_string()
            } else if quota_gb > 0.0
                && used_up.saturating_add(used_down) as f64 >= quota_gb * 1073741824.0
            {
                // shard-23: no unconditional no-stats retention
                // branch. Persisted used_* is unchanged when stats
                // are absent, so a genuinely over-quota user stays
                // blocked by the condition above; the old branch
                // only fired when the admin raised/removed the
                // quota (or usage was reset) -- exactly when the
                // block must clear. Period roll resets used_* to
                // 0 above (N-07), so it clears too.
                "quota".to_string()
            } else if !window.is_empty() && !window_contains(&window, &hhmm) {
                "window".to_string()
            } else {
                String::new()
            };
            let before = u.clone();
            u["used_up"] = json!(used_up);
            u["used_down"] = json!(used_down);
            u["last_up"] = json!(new_last.0);
            u["last_down"] = json!(new_last.1);
            u["period"] = json!(period);
            u["baseline_stale"] = json!(baseline_stale);
            u["blocked"] = json!(new_blocked);
            if *u != before {
                reg_changed = true;
            }
            if new_blocked != old_blocked {
                blocked_changed = true;
                reg_notes.push(format!(
                    "user guard: {email} blocked {old_blocked:?} -> {new_blocked:?}"
                ));
                if old_blocked.is_empty() && !new_blocked.is_empty() && !disabled {
                    let who = if core == "hy2" {
                        u.get("login")
                            .and_then(|v| v.as_str())
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| u.get("name").and_then(|v| v.as_str()).unwrap_or(""))
                            .to_string()
                    } else {
                        email.clone()
                    };
                    reg_newly.push((core.clone(), tag.clone(), who));
                }
            }
        }
        // R4-4: the row gate above checks only fields guard
        // itself reads; sync loads through the full
        // validate_registry_shape (name, duplicate identity,
        // protocol/revoked shape, credential strings, tag
        // charset). Committing blocked + planting a marker for
        // a registry sync can never load retried forever while
        // the blocked user stayed live. Validate the mutated
        // registry (post-block, so a row guard just blocked is
        // judged as sync will see it); on failure commit
        // nothing, plant no marker, name the registry, and let
        // the other registries enforce.
        if let Err(e) = crate::users::validate_registry_shape(&reg, &name) {
            failures.push(format!("{name} (sync cannot load registry: {e})"));
            continue;
        }
        notes.extend(reg_notes);
        if blocked_changed {
            let pair = (core.clone(), tag.clone());
            if !changed.contains(&pair) {
                changed.push(pair);
            }
            newly_blocked.extend(reg_newly);
        }
        if reg_changed {
            // Plant sync-pending before commit ONLY when a
            // blocked state changed (N-35): that is the change
            // sync must propagate to the live config, and the
            // marker is what the next tick scans to retry after
            // a crash between commit and sync. Counter-only
            // changes plant nothing (the old shape left dead
            // markers no reader ever consumed). A marker failure
            // does not block the commit+sync in this tick
            // (enforcement must not stall on it), but it removes
            // the crash window protection, so it is reported in
            // the tick notes instead of swallowed.
            if blocked_changed {
                let pending = dir.join(format!("{name}.sync-pending"));
                // shard-23: hand the marker path to the tick even
                // when planting fails, so a later sync/restart
                // failure can re-plant it instead of leaving the
                // committed change with no retry record.
                let pair = (core.clone(), tag.clone());
                if !marker_paths.iter().any(|(p, _)| *p == pair) {
                    marker_paths.push((pair, pending.clone()));
                }
                if let Err(e) = write_state(&pending, b"", 0o600) {
                    notes.push(format!(
                        "user guard: sync-pending marker for {name} FAILED ({e}); registry committed without crash marker"
                    ));
                }
            }
            write_state(
                &path,
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&reg).map_err(io::Error::other)?
                )
                .as_bytes(),
                0o600,
            )?;
        }
    }
    let failure = if failures.is_empty() {
        None
    } else {
        Some(format!(
            "user guard: malformed registry file(s): {}",
            failures.join(", ")
        ))
    };
    Ok((notes, changed, newly_blocked, marker_paths, failure))
}

// ---------- periodic checks + ticks ----------

fn cert_expiry_notes(root: &Path, exec: &mut dyn Executor, live: bool, now: i64) -> Vec<String> {
    // Inventory: the real cert locations (N-26: etc/ddr holds no
    // .crt, so the old scan never fired). Reuse the ops inventory
    // patterns, expanding the one-level `*` forms.
    let mut notes = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    for pat in crate::ops::CERT_INVENTORY_ROOTS {
        let rel = pat.trim_start_matches('/');
        if let Some((dir, file)) = rel.rsplit_once('/') {
            if let Some((pre, suf)) = file.split_once('*') {
                if let Ok(rd) = fs::read_dir(root.join(dir)) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if name.starts_with(pre) && name.ends_with(suf) {
                            paths.push(e.path());
                        }
                    }
                }
                continue;
            }
        }
        let p = root.join(rel);
        if p.is_file() {
            paths.push(p);
        }
    }
    paths.sort();
    paths.dedup();
    for path in paths {
        let name = path
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string_lossy().into_owned());
        if !live {
            notes.push(format!("cert {name}: expiry check skipped offline"));
            continue;
        }
        let path_s = path.to_string_lossy().into_owned();
        match exec.run_stdin(
            &["openssl", "x509", "-noout", "-enddate", "-in", &path_s],
            b"",
        ) {
            Ok(out) => {
                // notAfter=Mon DD HH:MM:SS YYYY GMT; parse via
                // checkend instead for the <14d decision.
                let _ = out;
                let soon = exec
                    .run_status(
                        &[
                            "openssl",
                            "x509",
                            "-noout",
                            "-checkend",
                            "1209600",
                            "-in",
                            &path_s,
                        ],
                        b"",
                    )
                    .map(|(ok, _)| !ok)
                    .unwrap_or(false);
                if soon {
                    notes.push(format!("cert {name} expires within 14 days"));
                    notes.extend(notify_once(
                        root,
                        exec,
                        live,
                        now,
                        &format!("cert-expiry-{name}"),
                        86400,
                        "certificate expiring",
                        &format!("{name} expires within 14 days"),
                    ));
                }
            }
            Err(_) => notes.push(format!("cert {name}: unreadable")),
        }
    }
    notes
}

/// opt_periodic_checks: trial -> reboot-required -> cert expiry ->
/// Hy2 quota -> Reality patrol. Best-effort, never fails the tick.
pub fn periodic_checks(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    systemd: bool,
    hy2_fixture: Option<&Path>,
) -> Vec<String> {
    let mut notes = Vec::new();
    match trial_check(root, exec, live, now) {
        Ok(n) => notes.extend(n),
        Err(e) => notes.push(format!("trial check failed: {e}")),
    }
    if root.join("var/run/reboot-required").exists() || root.join("run/reboot-required").exists() {
        notes.push("reboot required (pending kernel/library update)".into());
        notes.extend(notify_once(
            root,
            exec,
            live,
            now,
            "reboot-required",
            86400,
            "reboot required",
            "a reboot is pending on this host",
        ));
    }
    notes.extend(cert_expiry_notes(root, exec, live, now));
    match hy2_quota_reconcile(root, exec, live, now, hy2_fixture) {
        Ok(n) => notes.extend(n),
        Err(e) => notes.push(format!("hy2 quota check skipped: {e}")),
    }
    match reality_patrol(root, exec, live, now, false, &BTreeMap::new(), systemd) {
        Ok(n) => notes.extend(n),
        Err(e) => notes.push(format!("reality patrol failed: {e}")),
    }
    notes
}

/// Leftover `.sync-pending` markers (N-35): a crash between the
/// registry commit and sync/restart leaves one per registry;
/// the next tick must retry those (core, tag) pairs or a blocked
/// user stays in the live config forever. Returns
/// ((core, tag), marker path) per readable marker plus one
/// problem string per orphan/malformed marker (kept, surfaced).
type PendingSyncMarkers = (Vec<((String, String), PathBuf)>, Vec<String>);

fn pending_sync_markers(root: &Path) -> PendingSyncMarkers {
    let udir = root.join("etc/ddr/users.d");
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let Ok(entries) = fs::read_dir(&udir) else {
        return (out, problems);
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".sync-pending"))
        .collect();
    names.sort();
    for name in names {
        let marker = udir.join(&name);
        let reg_name = name.trim_end_matches(".sync-pending");
        let pair = read_regular(&udir.join(reg_name), 4 << 20)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|reg| {
                let core = reg.get("core").and_then(|v| v.as_str())?.to_string();
                let tag = reg.get("tag").and_then(|v| v.as_str())?.to_string();
                // R3-3: a marker on a non-canonical (legacy)
                // registry can never sync; surface as orphan
                // instead of retrying a phantom pair forever.
                let canonical = format!(
                    "{}__{}.json",
                    crate::users::encode_component(&core),
                    crate::users::encode_component(&tag)
                );
                if core.is_empty() || tag.is_empty() || reg_name != canonical {
                    None
                } else {
                    Some((core, tag))
                }
            });
        match pair {
            Some(pair) => out.push((pair, marker)),
            None => problems.push(format!(
                "user guard: sync-pending marker {name} has no readable registry; kept for manual check"
            )),
        }
    }
    (out, problems)
}

/// USERGUARD tick: guard lock (contention = silent skip), eval,
/// sync changed cores, restart live, periodic best-effort.
/// Registry eval failure fails the tick after periodic checks.
#[allow(clippy::too_many_arguments)]
pub fn guard_tick(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    systemd: bool,
    period_override: Option<&str>,
    hhmm_override: Option<&str>,
    stats_fixture: Option<&Path>,
    hy2_fixture: Option<&Path>,
) -> io::Result<Vec<String>> {
    let dir = ensure_opt_dir(root)?;
    let Some(_lock) = try_flock(&dir.join(".user-guard.lock"))? else {
        return Ok(vec![
            "user guard: another tick holds the lock; skipped".into()
        ]);
    };
    let eval = user_guard_eval(
        root,
        exec,
        live,
        now,
        period_override,
        hhmm_override,
        stats_fixture,
        hy2_fixture,
    );
    let mut notes = Vec::new();
    let mut eval_err: Option<io::Error> = None;
    match eval {
        Ok((n, mut changed, newly_blocked, eval_markers, eval_failure)) => {
            notes.extend(n);
            // shard-23: malformed registries fail the tick, but
            // only after the valid cores below are synced.
            if let Some(failure) = eval_failure {
                eval_err = Some(invalid_data(failure));
            }
            // N-35: retry leftover sync-pending markers from a
            // crashed tick even when this eval changed nothing.
            let (markers, marker_problems) = pending_sync_markers(root);
            for problem in marker_problems {
                notes.push(problem);
                if eval_err.is_none() {
                    eval_err = Some(invalid_data(
                        "user guard: orphan sync-pending marker (see notes)",
                    ));
                }
            }
            for (pair, _marker) in &markers {
                if !changed.contains(pair) {
                    notes.push(format!(
                        "user guard: retrying pending sync {}/{}",
                        pair.0, pair.1
                    ));
                    changed.push(pair.clone());
                }
            }
            // Hot-remove newly blocked xray users before sync:
            // rmu drops them from the live daemon now; sync+restart
            // still runs to end established connections.
            for (core, tag, email) in &newly_blocked {
                notes.extend(hot_remove_user(root, exec, live, core, tag, email));
            }
            if !changed.is_empty() {
                let mut sync_err: Option<io::Error> = None;
                let mut synced: Vec<(String, String)> = Vec::new();
                for (core, tag) in &changed {
                    match crate::users::sync_users(root, core, tag) {
                        Ok(_) => {
                            notes.push(format!("user guard: synced {core}/{tag}"));
                            synced.push((core.clone(), tag.clone()));
                        }
                        Err(e) => {
                            notes.push(format!("user guard: sync {core}/{tag} failed: {e}"));
                            sync_err = Some(e);
                        }
                    }
                }
                // Restart only units whose sync landed; a restart
                // failure keeps that unit's markers and fails the
                // tick (N-35: the old shape deleted every marker
                // before restarting and swallowed the failure, so
                // established connections survived with no retry).
                let mut restart_failed_units: Vec<&str> = Vec::new();
                if live {
                    // P4: kick newly blocked Hy2 users only if
                    // online right now, immediately before the
                    // restart that makes the block stick. An
                    // offline kick poisons the login (probed),
                    // so unknown/offline = never kick.
                    let kicks: Vec<&str> = newly_blocked
                        .iter()
                        .filter(|(c, _, _)| c == "hy2")
                        .map(|(_, _, login)| login.as_str())
                        .collect();
                    if !kicks.is_empty() && synced.iter().any(|(c, _)| c == "hy2") {
                        match hy2_online_snapshot(root, exec) {
                            Ok(online) => {
                                for login in kicks {
                                    if online.get(login).copied().unwrap_or(0) > 0 {
                                        match hy2_kick(root, exec, login) {
                                            Ok(_) => {
                                                notes.push(format!("user guard: hy2 kick {login}"))
                                            }
                                            Err(e) => notes.push(format!(
                                                "user guard: hy2 kick {login} failed ({e})"
                                            )),
                                        }
                                    } else {
                                        notes.push(format!(
                                            "user guard: hy2 kick {login} skipped (offline)"
                                        ));
                                    }
                                }
                            }
                            Err(e) => notes.push(format!(
                                "user guard: hy2 online unknown ({e}); kick skipped"
                            )),
                        }
                    }
                    let mut units: Vec<&str> = Vec::new();
                    for (core, _tag) in &synced {
                        let Some(unit) = crate::service::unit_name(core) else {
                            continue;
                        };
                        if !units.contains(&unit) {
                            units.push(unit);
                        }
                    }
                    for unit in units {
                        let ok = if systemd {
                            exec.run(&["systemctl", "restart", unit]).is_ok()
                        } else {
                            exec.run(&["rc-service", unit, "restart"]).is_ok()
                        };
                        notes.push(if ok {
                            format!("user guard: {unit} restarted")
                        } else {
                            format!(
                                "user guard: {unit} restart FAILED; sync-pending kept for retry"
                            )
                        });
                        if !ok {
                            restart_failed_units.push(unit);
                        }
                    }
                } else if !synced.is_empty() {
                    notes.push("user guard: restart skipped offline".into());
                }
                // Clear markers per pair: synced AND (offline, no
                // unit, or its unit restarted). Everything else
                // stays for the next tick.
                for (pair, marker) in &markers {
                    if !synced.contains(pair) {
                        continue;
                    }
                    let unit = crate::service::unit_name(&pair.0);
                    if live && unit.is_some_and(|u| restart_failed_units.contains(&u)) {
                        continue;
                    }
                    let _ = fs::remove_file(marker);
                }
                // shard-23: a pair whose sync or restart failed
                // must leave a retry marker behind. The eval-time
                // plant may have failed (or the marker vanished);
                // re-plant now, and report loudly if even that
                // fails, instead of losing the retry record while
                // the registry already shows the new blocked state.
                let mut marker_map: Vec<(CoreTag, PathBuf)> = markers.clone();
                for entry in &eval_markers {
                    if !marker_map.iter().any(|(pair, _)| pair == &entry.0) {
                        marker_map.push(entry.clone());
                    }
                }
                for pair in &changed {
                    let unit = crate::service::unit_name(&pair.0);
                    let failed = !synced.contains(pair)
                        || (live && unit.is_some_and(|u| restart_failed_units.contains(&u)));
                    if !failed {
                        continue;
                    }
                    let Some((_, marker)) = marker_map.iter().find(|(p, _)| p == pair) else {
                        notes.push(format!(
                            "user guard: sync-pending marker for {}/{} unknown; retry record missing",
                            pair.0, pair.1
                        ));
                        if sync_err.is_none() {
                            sync_err = Some(invalid_data(
                                "user guard: sync-pending retry record missing",
                            ));
                        }
                        continue;
                    };
                    let present = fs::symlink_metadata(marker)
                        .map(|m| m.file_type().is_file())
                        .unwrap_or(false);
                    if !present {
                        match write_state(marker, b"", 0o600) {
                            Ok(()) => notes.push(format!(
                                "user guard: sync-pending marker re-planted for {}/{} after sync/restart failure",
                                pair.0, pair.1
                            )),
                            Err(e) => {
                                notes.push(format!(
                                    "user guard: sync-pending marker re-plant for {}/{} FAILED ({e}); committed change has no retry record",
                                    pair.0, pair.1
                                ));
                                if sync_err.is_none() {
                                    sync_err = Some(invalid_data(
                                        "user guard: sync-pending marker re-plant FAILED",
                                    ));
                                }
                            }
                        }
                    }
                }
                if !restart_failed_units.is_empty() && sync_err.is_none() {
                    sync_err = Some(invalid_data(format!(
                        "user guard: restart failed for {}; established connections may survive, sync-pending kept",
                        restart_failed_units.join(",")
                    )));
                }
                if let Some(e) = sync_err {
                    if eval_err.is_none() {
                        eval_err = Some(e);
                    }
                }
            }
        }
        Err(e) => eval_err = Some(e),
    }
    notes.extend(periodic_checks(root, exec, live, now, systemd, hy2_fixture));
    match eval_err {
        Some(e) => Err(invalid_data(format!("{} | {}", e, notes.join(" | ")))),
        None => Ok(notes),
    }
}

/// Expected listening sockets from live configs: (unit, proto, port).
/// xray inbounds (kcp/quic = udp, else tcp; api inbound skipped),
/// sing-box inbounds (udp network / tuic / hysteria2 = udp),
/// hysteria `listen: :port` (udp).
pub fn expected_sockets(root: &Path) -> Vec<(String, String, u16)> {
    let mut out: Vec<(String, String, u16)> = Vec::new();
    let mut push = |unit: &str, proto: &str, port: u16| {
        let e = (unit.to_string(), proto.to_string(), port);
        if port > 0 && !out.contains(&e) {
            out.push(e);
        }
    };
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("usr/local/etc/xray/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
            let api_tag = cfg
                .pointer("/api/tag")
                .and_then(|v| v.as_str())
                .unwrap_or("__no_api__");
            for ib in cfg
                .get("inbounds")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                if ib.get("tag").and_then(|v| v.as_str()) == Some(api_tag) {
                    continue;
                }
                let net = ib
                    .pointer("/streamSettings/network")
                    .and_then(|v| v.as_str())
                    .unwrap_or("tcp");
                let proto = if matches!(net, "kcp" | "mkcp" | "quic") {
                    "udp"
                } else {
                    "tcp"
                };
                // Port may be a number, a single string, a comma
                // list, or a range ("9000-9002"): enumerate every
                // port, not just the range start (ds24).
                let mut ports: Vec<u16> = Vec::new();
                match ib.get("port") {
                    Some(Value::Number(n)) => {
                        if let Some(p) = n.as_u64().and_then(|p| u16::try_from(p).ok()) {
                            ports.push(p);
                        }
                    }
                    Some(Value::String(s)) => {
                        for part in s.split(',') {
                            let part = part.trim();
                            if let Some((a, b)) = part.split_once('-') {
                                if let (Ok(a), Ok(b)) =
                                    (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                                {
                                    if a <= b {
                                        ports.extend(a..=b);
                                    }
                                }
                            } else if let Ok(p) = part.parse::<u16>() {
                                ports.push(p);
                            }
                        }
                    }
                    _ => {}
                }
                // M16: SS honours settings.network tcp/udp limit;
                // absent = tcp+udp (xray SS default, ds24).
                let is_ss = ib.get("protocol").and_then(|v| v.as_str()) == Some("shadowsocks");
                let ss_net = ib
                    .pointer("/settings/network")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !(is_ss && ss_net == "udp") {
                    for p in &ports {
                        push("xray", proto, *p);
                    }
                }
                if is_ss && ss_net != "tcp" {
                    for p in &ports {
                        push("xray", "udp", *p);
                    }
                }
            }
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/sing-box/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
            for ib in cfg
                .get("inbounds")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let Some(p) = ib
                    .get("listen_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                else {
                    continue;
                };
                let ty = ib.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let net = ib.get("network").and_then(|v| v.as_str()).unwrap_or("");
                let udp_only = net == "udp" || matches!(ty, "tuic" | "hysteria2" | "hysteria");
                if !udp_only {
                    push("sing-box", "tcp", p);
                }
                // M16: SS/snell serve udp too unless network=tcp.
                if udp_only || (matches!(ty, "shadowsocks" | "snell") && net != "tcp") {
                    push("sing-box", "udp", p);
                }
            }
        }
    }
    // M16: standalone shadowsocks (etc/shadowsocks/config.json)
    // was never in the expected set, so a dead SS listener was
    // invisible to probe. server_port may be a numeric string;
    // mode tcp_only/udp_only/tcp_and_udp (absent = both).
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/shadowsocks/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = crate::jsonc::parse_jsonc(&text) {
            let port = cfg
                .get("server_port")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .and_then(|p| u16::try_from(p).ok());
            if let Some(p) = port {
                let mode = cfg.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                if mode != "udp_only" {
                    push("shadowsocks", "tcp", p);
                }
                if mode != "tcp_only" {
                    push("shadowsocks", "udp", p);
                }
            }
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/hysteria/config.yaml"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        // Shared parser (N-07/N-34): top-level listen only --
        // the indented trafficStats listen (127.0.0.1:29173,
        // TCP) must never become a UDP expectation, or every
        // probe tick finds 29173/udp "missing" and restarts
        // hysteria. Quotes/comment/port-hopping handled there.
        for p in crate::health::hy2_listen_ports(&text) {
            push("hysteria", "udp", p);
        }
    }
    out
}

/// Ports listening in `ss -tlnp`/`-ulnp` output (Local column
/// only, header-pinned; N-33 shared parser).
pub fn ss_listening_ports(text: &str) -> Vec<u16> {
    crate::health::ss_local_ports(text)
}

/// Argo temp-domain drift repair (Bash B6 + argo_refresh_temp_domains):
/// last FRESH allocation banner in each unit log vs .argo-state
/// (N-51: fresh = banner timestamp at/after the state file's
/// mtime, i.e. allocated after the recorded domains were written;
/// a dead tunnel's older banner never reports drift); on drift,
/// live-verify the new domain answers at the edge (http code not
/// 000/530) before rewriting state + standalone link + subscription.
/// Offline/unverified drift is reported, never published. Logs are
/// tail-read (bounded) and truncated in place live past
/// ARGO_LOG_MAX_BYTES, with a note either way -- never silent.
pub fn refresh_argo_temp_domains(root: &Path, exec: &mut dyn Executor, live: bool) -> Vec<String> {
    let state_path = root.join("etc/ddr/.argo-state");
    let Ok(Some(bytes)) = read_regular(&state_path, 1 << 20) else {
        return Vec::new();
    };
    let fresh_since = fs::symlink_metadata(&state_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|| crate::argo_cdn::argo_capture_fresh_since(now_epoch()));
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !text.lines().any(|l| l.trim() == "mode=temp") {
        return Vec::new();
    }
    let proto = crate::argo_cdn::CfProtocol::parse_persisted(
        &crate::safe_open::read_capped_string(
            root.join("etc/ddr/.abox-cf-protocol"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap_or_default(),
    );
    let Ok(mut cfg) = crate::argo_cdn::ArgoConfig::parse_state(&text, proto) else {
        return vec!["probe: argo state unparseable; refresh skipped".into()];
    };
    let mut notes = Vec::new();
    let mut drifted: Vec<(&str, String)> = Vec::new();
    for (unit, key, cur) in [
        ("argo-vmess", "vmess_domain", cfg.vmess_domain.clone()),
        ("argo-vless", "vless_domain", cfg.vless_domain.clone()),
    ] {
        let log_path = root.join(format!("etc/ddr/{unit}.log"));
        let (log, total) =
            match crate::argo_cdn::read_log_tail(&log_path, crate::argo_cdn::ARGO_LOG_TAIL_BYTES) {
                Ok(Some(v)) => v,
                Ok(None) => continue, // no log yet: nothing allocated
                Err(e) => {
                    notes.push(format!(
                        "probe: argo {unit}.log unreadable ({e}); drift check skipped"
                    ));
                    continue;
                }
            };
        let log = String::from_utf8_lossy(&log);
        let last = crate::argo_cdn::capture_trycloudflare_domain(&log, fresh_since);
        if total > crate::argo_cdn::ARGO_LOG_MAX_BYTES {
            if live {
                match crate::argo_cdn::truncate_log_to_tail(
                    &log_path,
                    crate::argo_cdn::ARGO_LOG_TAIL_BYTES,
                ) {
                    Ok(Some(new_len)) => notes.push(format!(
                        "probe: argo {unit}.log truncated {total} -> {new_len} bytes (tail kept)"
                    )),
                    Ok(None) => {}
                    Err(e) => notes.push(format!(
                        "probe: argo {unit}.log is {total} bytes and truncation failed ({e})"
                    )),
                }
            } else {
                notes.push(format!(
                    "probe: argo {unit}.log is {total} bytes (over {} MiB cap); tail read, truncation deferred to live probe",
                    crate::argo_cdn::ARGO_LOG_MAX_BYTES >> 20
                ));
            }
        }
        if let (Some(live_dom), Some(cur_dom)) = (last, cur) {
            if live_dom != cur_dom {
                notes.push(format!("probe: argo {key} drift {cur_dom} -> {live_dom}"));
                drifted.push((key, live_dom));
            }
        }
    }
    if drifted.is_empty() {
        return notes;
    }
    if !live {
        notes.push("probe: argo refresh skipped offline (drift unverified)".into());
        return notes;
    }
    for (key, dom) in &drifted {
        let url = format!("https://{dom}/");
        let code = exec
            .run_stdin(
                &[
                    "curl",
                    "-s",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--max-time",
                    "8",
                    &url,
                ],
                b"",
            )
            .unwrap_or_default();
        let code = code.trim();
        if code.is_empty() || code == "000" || code == "530" {
            notes.push(format!(
                "probe: argo {key} {dom} unverified (http {code}); links kept"
            ));
            return notes;
        }
    }
    for (key, dom) in drifted {
        match key {
            "vmess_domain" => cfg.vmess_domain = Some(dom),
            _ => cfg.vless_domain = Some(dom),
        }
    }
    match cfg.render_state() {
        Ok(state) => {
            if write_state(&state_path, state.as_bytes(), 0o600).is_err() {
                notes.push("probe: argo state write failed".into());
                return notes;
            }
            notes.push("probe: argo temp domains refreshed in state".into());
            // ds24: a failed link rebuild must be reported and
            // must block the subscription refresh -- publishing
            // would ship the stale argo.link domains as fresh.
            let link_ok = match (&cfg.vmess_domain, &cfg.vless_domain) {
                (Some(vm), Some(vl)) => {
                    match crate::argo_cdn::build_argo_links(vm, vl, &cfg.uuid) {
                        Ok((a, b)) => {
                            let link = root.join("etc/ddr/standalone-links.d/argo.link");
                            let dirs = crate::safe_open::ensure_state_dir(root).and_then(|_| {
                                crate::safe_open::ensure_private_dir(
                                    root,
                                    "etc/ddr/standalone-links.d",
                                )
                            });
                            match dirs.and_then(|_| {
                                write_state(&link, format!("{a}\n{b}\n").as_bytes(), 0o600)
                            }) {
                                Ok(()) => {
                                    notes.push("probe: argo link rebuilt".into());
                                    true
                                }
                                Err(e) => {
                                    notes.push(format!("probe: argo link rebuild FAILED ({e})"));
                                    false
                                }
                            }
                        }
                        Err(e) => {
                            notes.push(format!("probe: argo link build FAILED ({e})"));
                            false
                        }
                    }
                }
                _ => {
                    notes.push("probe: argo link rebuild FAILED (incomplete temp domains)".into());
                    false
                }
            };
            if link_ok {
                match crate::toolbox::rebuild_subscription(root, "") {
                    Ok(_) => notes.push("probe: subscription refreshed after argo drift".into()),
                    Err(e) => notes.push(format!("probe: subscription refresh skipped ({e})")),
                }
            } else {
                notes.push("probe: subscription refresh deferred (argo link not updated)".into());
            }
        }
        Err(e) => notes.push(format!("probe: argo state render failed: {e}")),
    }
    notes
}

pub(crate) fn now_epoch() -> i64 {
    // F8/v207: time-override hook is test/fault-injection only,
    // like tx fault hooks; production builds ignore the env.
    #[cfg(any(test, feature = "fault-injection", fault_injection))]
    if let Ok(v) = std::env::var("ABOX_RS_NOW_EPOCH") {
        if let Ok(n) = v.parse::<i64>() {
            return n;
        }
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Is `unit` an A-Box-owned service under the ACTIVE init
/// family (N-36)? The unit file for that family must carry the
/// exact `# Managed by A-Box` marker line (templates in
/// service.rs/argo_cdn.rs all do). A same-named foreign unit --
/// or a unit file for the other init family -- is never driven:
/// probe/traffic stopping or restarting it would break a service
/// A-Box does not own. Legacy unmarked units read as foreign
/// (fail-safe; redeploy/apply rewrites them with the marker).
fn owns_service(root: &Path, unit: &str, systemd: bool) -> bool {
    let rel = if systemd {
        format!("etc/systemd/system/{unit}.service")
    } else {
        format!("etc/init.d/{unit}")
    };
    crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
        .map(|t| {
            t.lines()
                .any(|l| l.trim_end_matches('\r') == "# Managed by A-Box")
        })
        .unwrap_or(false)
}

/// Unit file present for the active init family (owned or not):
/// distinguishes "not deployed" from "foreign, skipped".
fn unit_file_present(root: &Path, unit: &str, systemd: bool) -> bool {
    if systemd {
        root.join(format!("etc/systemd/system/{unit}.service"))
            .is_file()
    } else {
        root.join(format!("etc/init.d/{unit}")).is_file()
    }
}

/// PROBE tick (Bash socket_probe.sh): desired-state gate
/// (MANUAL_STOPPED stops ghost cores, TRAFFIC_BLOCKED/MAINTENANCE
/// owned elsewhere), deep health = unit active AND every expected
/// config socket listening (ss), restart of the failed unit live,
/// Argo temp-domain drift refresh when nothing failed.
pub fn probe_tick(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    systemd: bool,
) -> io::Result<Vec<String>> {
    let dir = ensure_opt_dir(root)?;
    let Some(_lock) = try_flock(&dir.join(".probe.lock"))? else {
        return Ok(vec!["probe: another run holds the lock; skipped".into()]);
    };
    // Trial rollback net: PROBE cron runs every minute on every
    // host, USERGUARD only on multi-user hosts. An expired SSH
    // trial must roll back even on a single-user box (Neon N5),
    // before any desired-state gate below.
    let mut trial_notes = Vec::new();
    match trial_check(root, exec, live, now_epoch()) {
        Ok(n) => trial_notes.extend(
            n.into_iter()
                .filter(|x| x != "trial: none pending" && !x.contains("pending until")),
        ),
        Err(e) => trial_notes.push(format!("probe: trial check failed: {e}")),
    }
    // N-42: retry a leftover desired-config publish before any
    // desired-state gate (file-only, safe in every state). The
    // deploy note promises "guard will retry"; probe is the
    // per-minute guard on every host. Without this, autorecover
    // defers forever on the pending marker.
    if root.join("etc/ddr/.xray-desired-publish-pending").exists() {
        if crate::tx::publish_xray_desired(root) {
            trial_notes.push(
                "probe: desired-config publish-pending retried, desired config published".into(),
            );
        } else {
            trial_notes
                .push("probe: desired-config publish-pending retry FAILED; marker kept".into());
        }
    }
    let units = [
        "xray",
        "sing-box",
        "hysteria",
        "shadowsocks",
        "argo",
        "argo-vmess",
        "argo-vless",
    ];
    // N-36: only A-Box-owned units of the active init family are
    // driven; a foreign same-named unit is named and skipped.
    let present = |unit: &str| owns_service(root, unit, systemd);
    let desired = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.desired_state"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t.trim().to_string(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            // Unreadable desired state is UNKNOWN, never RUNNING:
            // restarting a MANUAL_STOPPED/TRAFFIC_BLOCKED fleet on a
            // read error breaks the interlock.
            trial_notes.push(format!(
                "probe: desired_state unreadable ({e}); state unknown, no units driven"
            ));
            return Ok(trial_notes);
        }
    };
    let mut notes = Vec::new();
    if desired == "MANUAL_STOPPED" {
        for unit in units {
            if !present(unit) && unit_file_present(root, unit, systemd) {
                notes.push(format!(
                    "probe: {unit} unit present but not A-Box managed; skipped"
                ));
                continue;
            }
            if present(unit) {
                if live {
                    // ds24: never claim stopped when stop failed.
                    let stopped = if systemd {
                        exec.run(&["systemctl", "stop", unit])
                    } else {
                        exec.run(&["rc-service", unit, "stop"])
                    };
                    match stopped {
                        Ok(()) => {
                            notes.push(format!("probe: MANUAL_STOPPED, stopped ghost {unit}"))
                        }
                        Err(e) => notes.push(format!(
                            "probe: MANUAL_STOPPED, stopping ghost {unit} FAILED ({e})"
                        )),
                    }
                } else {
                    notes.push(format!(
                        "probe: MANUAL_STOPPED, ghost {unit} stop skipped offline"
                    ));
                }
            }
        }
        if notes.is_empty() {
            notes.push("probe: MANUAL_STOPPED, no ghost units".into());
        }
        trial_notes.extend(notes);
        return Ok(trial_notes);
    }
    if matches!(desired.as_str(), "TRAFFIC_BLOCKED" | "MAINTENANCE") {
        trial_notes.push(format!(
            "probe: desired={desired}; owned by traffic/maintenance, skipped"
        ));
        return Ok(trial_notes);
    }
    // M14: iptables/nft specified-IP rules vanish on reboot;
    // reconcile every probe tick (live only).
    if live {
        notes.extend(crate::apply::live::fw_reconcile(root, exec));
    }
    let sockets = expected_sockets(root);
    // ss failure = UNKNOWN, never "no sockets" (N-07): the old
    // unwrap_or_default made every unit look socket-missing and
    // restarted the whole fleet on an ss hiccup.
    let ss_ports = |exec: &mut dyn Executor, flag: &str| -> Option<Vec<u16>> {
        match exec.run_status(&["ss", flag], b"") {
            Ok((true, out)) => Some(ss_listening_ports(&out)),
            _ => None,
        }
    };
    let (tcp_ports, udp_ports) = if live {
        (ss_ports(exec, "-tlnp"), ss_ports(exec, "-ulnp"))
    } else {
        (None, None)
    };
    // Restart cooldown/budget state (N-07): at most one probe
    // restart per unit per 5 minutes, at most 3 per hour. systemd
    // Restart=always already retries; probe must not hammer.
    let restart_state_path = dir.join(".probe-restarts.json");
    let (mut restart_state, restart_state_unknown): (Value, bool) =
        match read_regular(&restart_state_path, 1 << 20) {
            Ok(None) => (json!({}), false),
            Ok(Some(b)) => match serde_json::from_slice::<Value>(&b) {
                Ok(v) if v.is_object() => (v, false),
                _ => (json!({}), true),
            },
            Err(_) => (json!({}), true),
        };
    if restart_state_unknown {
        notes.push(
            "probe: restart budget state unreadable/corrupt FAILED; restarts suppressed, state kept"
                .into(),
        );
    }
    let mut restart_state_dirty = false;
    let mut failed: Vec<String> = Vec::new();
    for unit in units {
        if !present(unit) {
            if unit_file_present(root, unit, systemd) {
                notes.push(format!(
                    "probe: {unit} unit present but not A-Box managed; skipped"
                ));
            }
            continue;
        }
        if !live {
            let mine: Vec<String> = sockets
                .iter()
                .filter(|(u, _, _)| u == unit)
                .map(|(_, p, port)| format!("{port}/{p}"))
                .collect();
            notes.push(format!(
                "probe {unit}: state unknown offline{}",
                if mine.is_empty() {
                    String::new()
                } else {
                    format!(" (expected sockets {})", mine.join(","))
                }
            ));
            continue;
        }
        let active: Option<bool> = if systemd {
            exec.run_status(&["systemctl", "is-active", unit], b"")
                .map(|(ok, out)| ok && out.trim() == "active")
                .ok()
        } else {
            exec.run_status(&["rc-service", unit, "status"], b"")
                .map(|(ok, _)| ok)
                .ok()
        };
        let Some(active) = active else {
            // Query failure != inactive: never restart on unknown.
            notes.push(format!("probe {unit}: state unknown (status query failed)"));
            continue;
        };
        // Only judge sockets ss actually reported on; a failed ss
        // leg makes that protocol unknown, not missing.
        let missing: Vec<String> = sockets
            .iter()
            .filter(|(u, proto, port)| {
                u == unit
                    && match proto.as_str() {
                        "udp" => udp_ports.as_ref().is_some_and(|v| !v.contains(port)),
                        _ => tcp_ports.as_ref().is_some_and(|v| !v.contains(port)),
                    }
            })
            .map(|(_, p, port)| format!("{port}/{p}"))
            .collect();
        let ss_unknown = sockets.iter().any(|(u, proto, _)| {
            u == unit
                && match proto.as_str() {
                    "udp" => udp_ports.is_none(),
                    _ => tcp_ports.is_none(),
                }
        });
        if active && missing.is_empty() {
            notes.push(format!(
                "probe {unit}: active, sockets {}",
                if ss_unknown {
                    "unknown (ss failed)"
                } else {
                    "ok"
                }
            ));
        } else {
            failed.push(unit.to_string());
            notes.push(format!(
                "probe {unit}: {} {}",
                if active {
                    "active but deep-health failed"
                } else {
                    "inactive"
                },
                if missing.is_empty() {
                    String::new()
                } else {
                    format!("missing sockets {}", missing.join(","))
                }
            ));
            let now = now_epoch();
            let history: Vec<i64> = restart_state
                .get(unit)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_i64())
                        .filter(|t| now - *t < 3600)
                        .collect()
                })
                .unwrap_or_default();
            let last_restart = history.iter().max().copied();
            if restart_state_unknown
                || last_restart.is_some_and(|t| now - t < 300)
                || history.len() >= 3
            {
                notes.push(format!(
                    "probe {unit}: restart suppressed (cooldown/budget: {} in last hour)",
                    history.len()
                ));
            } else {
                let ok = if systemd {
                    exec.run(&["systemctl", "restart", unit]).is_ok()
                } else {
                    exec.run(&["rc-service", unit, "restart"]).is_ok()
                };
                let mut history = history;
                history.push(now);
                restart_state[unit] = json!(history);
                restart_state_dirty = true;
                notes.push(if ok {
                    format!("probe {unit}: restarted")
                } else {
                    format!("probe {unit}: restart FAILED")
                });
            }
        }
    }
    if restart_state_dirty {
        // ds24: losing the restart history silently voids the
        // cooldown/budget; surface the failure.
        if let Err(e) = write_state(
            &restart_state_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&restart_state)
                    .expect("serializing a serde_json::Value cannot fail")
            )
            .as_bytes(),
            0o600,
        ) {
            notes.push(format!(
                "probe: restart state persist FAILED ({e}); cooldown/budget history may be lost"
            ));
        }
    }
    if notes.is_empty() {
        notes.push("probe: no managed units".into());
    }
    // Argo refresh only when no service failed (B6-GPT8).
    if failed.is_empty() {
        notes.extend(refresh_argo_temp_domains(root, exec, live));
    } else {
        notes.push("probe: argo refresh deferred (failed units present)".into());
    }
    trial_notes.extend(notes);
    Ok(trial_notes)
}

/// GEO tick: Loyalsoldier dat refresh via the toolbox body.
pub fn geo_tick(root: &Path, exec: &mut dyn Executor, live: bool) -> io::Result<Vec<String>> {
    let dir = ensure_opt_dir(root)?;
    let Some(_lock) = try_flock(&dir.join(".geo.lock"))? else {
        return Ok(vec!["geo: another run holds the lock; skipped".into()]);
    };
    if !live {
        return Err(denied(
            "geo update downloads dat files; needs --live + ABOX_RS_ALLOW_LIVE=1",
        ));
    }
    // N-15/N-38: refreshed geo data reaches the running cores
    // only after a restart -- xray + hysteria read the dat pair,
    // sing-box reads the derived abox-cn.json rule-set,
    // shadowsocks reads ss-cn.acl. Restart only when the bytes
    // actually changed and the core is deployed; a restart
    // failure is reported, never silently claimed as applied.
    let geo_bytes = |root: &Path| -> Vec<Option<Vec<u8>>> {
        ["geosite.dat", "geoip.dat"]
            .iter()
            .map(|f| {
                crate::safe_open::read_capped(
                    root.join("usr/local/share/xray").join(f),
                    crate::safe_open::CAP_LARGE_BYTES,
                )
                .ok()
            })
            .collect()
    };
    let before = geo_bytes(root);
    let mut notes = crate::toolbox::geo_update(root, exec)?;
    // ds24: a previous tick whose restart failed left a pending
    // marker; unchanged bytes must still retry those restarts,
    // or the cores keep old geo data forever.
    let pending = root.join("etc/ddr/.geo-restart-pending");
    if geo_bytes(root) == before && !pending.exists() {
        notes.push("geo: data unchanged; restart not needed".into());
        return Ok(notes);
    }
    let init = crate::schema::Init::detect(root);
    let (restart_notes, failures) = geo_restart_cores(root, exec, init);
    notes.extend(restart_notes);
    if failures.is_empty() {
        let _ = fs::remove_file(&pending);
        Ok(notes)
    } else {
        // Persist the retry obligation before reporting failure.
        if let Err(e) = write_state(&pending, b"pending\n", 0o600) {
            notes.push(format!(
                "geo: restart-pending marker write FAILED ({e}); retry not guaranteed"
            ));
        }
        Err(invalid_data(format!(
            "{} | geo data updated but restarting {} failed (running cores still use old geo data); will retry next geo tick",
            notes.join(" | "),
            failures.join(", ")
        )))
    }
}

/// Restart deployed cores for new geo data (ds24). Only
/// A-Box-owned units of the active init family that are
/// currently active are restarted: a foreign same-named unit is
/// never driven, and a stopped core (MANUAL_STOPPED /
/// TRAFFIC_BLOCKED / MAINTENANCE, or simply inactive) is never
/// resurrected -- it reads the new data on its next start.
/// Every core is attempted; failures are collected, not fatal
/// to the remaining cores.
fn geo_restart_cores(
    root: &Path,
    exec: &mut dyn Executor,
    init: crate::schema::Init,
) -> (Vec<String>, Vec<String>) {
    let mut notes = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let systemd = matches!(init, crate::schema::Init::Systemd);
    let desired = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.desired_state"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map(|t| t.trim().to_string())
    .unwrap_or_default();
    if matches!(
        desired.as_str(),
        "MANUAL_STOPPED" | "TRAFFIC_BLOCKED" | "MAINTENANCE"
    ) {
        notes.push(format!(
            "geo: desired={desired}; cores not restarted (new geo data loads on next start)"
        ));
        return (notes, failures);
    }
    for (unit, rel) in [
        ("xray", "usr/local/etc/xray/config.json"),
        ("hysteria", "etc/hysteria/config.yaml"),
        ("sing-box", "etc/sing-box/config.json"),
        ("shadowsocks", "etc/shadowsocks/config.json"),
    ] {
        if !root.join(rel).is_file() {
            continue;
        }
        if !owns_service(root, unit, systemd) {
            if unit_file_present(root, unit, systemd) {
                notes.push(format!(
                    "geo: {unit} unit present but not A-Box managed; skipped"
                ));
            } else {
                notes.push(format!("geo: {unit} config present but no unit; skipped"));
            }
            continue;
        }
        let active = if systemd {
            exec.run_status(&["systemctl", "is-active", unit], b"")
                .map(|(ok, out)| ok && out.trim() == "active")
                .unwrap_or(false)
        } else {
            exec.run_status(&["rc-service", unit, "status"], b"")
                .map(|(ok, _)| ok)
                .unwrap_or(false)
        };
        if !active {
            notes.push(format!(
                "geo: {unit} not active; restart skipped (new geo data loads on next start)"
            ));
            continue;
        }
        let argv: Vec<&str> = match init {
            crate::schema::Init::Systemd => vec!["systemctl", "restart", unit],
            crate::schema::Init::OpenRc => vec!["rc-service", unit, "restart"],
        };
        match exec.run(&argv) {
            Ok(()) => notes.push(format!("geo: {unit} restarted for new geo data")),
            Err(e) => {
                notes.push(format!("geo: {unit} restart FAILED ({e})"));
                failures.push(unit.to_string());
            }
        }
    }
    (notes, failures)
}

/// TRAFFIC tick: monthly cap enforcement. Bash truth: limit in
/// etc/ddr/.env (TRAFFIC_LIMIT_GB / TRAFFIC_LIMIT_MODE), blocked
/// period as one line in etc/ddr/.traffic-block-state. Live usage
/// from vnstat --json; fixture file {used_gb} seam.
pub fn traffic_tick(
    root: &Path,
    exec: &mut dyn Executor,
    live: bool,
    now: i64,
    systemd: bool,
    fixture: Option<&Path>,
) -> io::Result<Vec<String>> {
    let dir = ensure_opt_dir(root)?;
    let Some(_lock) = try_flock(&dir.join(".traffic.lock"))? else {
        return Ok(vec!["traffic: another run holds the lock; skipped".into()]);
    };
    let read_state_string = |path: &Path| -> io::Result<String> {
        match crate::safe_open::read_capped_string(path, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(e),
        }
    };
    let env = crate::envfile::parse_env(&read_state_string(&root.join("etc/ddr/.env"))?);
    let limit_raw = env.get("TRAFFIC_LIMIT_GB").trim();
    let limit_gb: f64 = if limit_raw.is_empty() {
        0.0
    } else {
        match limit_raw.parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => {
                return Err(invalid_data(format!(
                    "traffic: invalid TRAFFIC_LIMIT_GB {limit_raw:?}; refusing to guess"
                )))
            }
        }
    };
    if limit_gb <= 0.0 {
        return Ok(vec!["traffic: no limit configured".into()]);
    }
    let mode = {
        let m = env.get("TRAFFIC_LIMIT_MODE").trim();
        match m {
            "" | "total" => "total".to_string(),
            "rx" | "tx" => m.to_string(),
            _ => {
                return Err(invalid_data(format!(
                    "traffic: invalid TRAFFIC_LIMIT_MODE {m:?}; refusing to guess"
                )))
            }
        }
    };
    let state_path = root.join("etc/ddr/.traffic-block-state");
    let blocked_period = read_state_string(&state_path)?.trim().to_string();
    let (period, _hhmm) = local_period_hhmm(exec, live, now);
    let used_gb: Option<f64> = if let Some(f) = fixture {
        let v: Value = serde_json::from_slice(&crate::safe_open::read_capped(
            f,
            crate::safe_open::CAP_LARGE_BYTES,
        )?)
        .map_err(|e| invalid_data(format!("traffic fixture: {e}")))?;
        v.get("used_gb").and_then(|x| x.as_f64())
    } else if live {
        // Live query, never a cache dump: `vnstat -i <iface>
        // --json` parsed by the same health parser as the CLI,
        // for the LOCAL billing period, counted per
        // TRAFFIC_LIMIT_MODE (total|rx|tx). N-46: the interface
        // is the default-route interface -- on a multi-NIC box
        // interfaces[0] is often lo and quota judged on it both
        // misses real overage and can false-trip. No default
        // route (or vnstat refusing the interface) reads as
        // usage UNKNOWN: the existing quota semantics hold --
        // unknown never stops services (no false overage) and
        // never resumes a blocked period early; the note below
        // says unknown instead of dressing a guess as a number.
        let iface = crate::health::default_route_iface(root);
        let out = match &iface {
            Some(name) => exec.run_stdin(&["vnstat", "-i", name, "--json"], b""),
            None => exec.run_stdin(&["vnstat", "--json"], b""),
        };
        match out {
            Ok(out) => {
                let (y, m) = (
                    period[..4].parse::<i64>().unwrap_or(0),
                    period[5..].parse::<u32>().unwrap_or(0),
                );
                // With a default-route name, select it in the
                // document too (vnstat -i already filtered, the
                // name check proves the document agrees). Without
                // one, None only parses a single-interface
                // document; multi-interface refuses -> unknown.
                crate::health::parse_vnstat_month(&out, iface.as_deref(), y, m)
                    .ok()
                    .map(|t| {
                        let bytes = match mode.as_str() {
                            "rx" => t.rx_bytes as u128,
                            "tx" => t.tx_bytes as u128,
                            _ => t.total_bytes(),
                        };
                        bytes as f64 / 1073741824.0
                    })
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let mut notes = Vec::new();
    let over = used_gb
        .map(|u| limit_gb > 0.0 && u >= limit_gb)
        .unwrap_or(false);
    enum Act {
        Resume,
        Stop,
        Stay,
        None,
    }
    let act = if blocked_period.is_empty() {
        if over {
            Act::Stop
        } else {
            Act::None
        }
    } else {
        match crate::health::block_period_action(Some(&blocked_period), &period) {
            crate::health::BlockPeriodAction::Rollover => Act::Resume,
            _ => Act::Stay,
        }
    };
    // Desired-state interlock with probe_tick: without
    // TRAFFIC_BLOCKED in etc/ddr/.desired_state the per-minute
    // probe restarts everything traffic just stopped (Neon N3).
    // N-37: legacy desired=RUNNING is a running state, not a
    // hands-off state -- stop/stay must overwrite it with
    // TRAFFIC_BLOCKED and resume must start under it; only
    // MANUAL_STOPPED/MAINTENANCE are preserved. Units driven
    // are A-Box-owned units of the active init family only
    // (N-36 marker gate), shadowsocks included.
    let desired_path = root.join("etc/ddr/.desired_state");
    let desired_now = read_state_string(&desired_path)?.trim().to_string();
    let traffic_owned_desired = matches!(desired_now.as_str(), "" | "RUNNING" | "TRAFFIC_BLOCKED");
    let drive_units = |exec: &mut dyn Executor, action: &str, notes: &mut Vec<String>| {
        for unit in ["xray", "sing-box", "hysteria", "shadowsocks"] {
            if !owns_service(root, unit, systemd) {
                if unit_file_present(root, unit, systemd) {
                    notes.push(format!(
                        "traffic: {unit} unit present but not A-Box managed; skipped"
                    ));
                }
                continue;
            }
            let ok = if systemd {
                exec.run(&["systemctl", action, unit]).is_ok()
            } else {
                exec.run(&["rc-service", unit, action]).is_ok()
            };
            notes.push(format!(
                "traffic: {unit} {action} {}",
                if ok { "ok" } else { "FAILED" }
            ));
        }
    };
    match act {
        Act::Resume => {
            // ds24: clear the desired-state interlock FIRST and
            // check both removals. If the block-state went first
            // and desired removal failed (or the process died
            // between), blocked_period reads empty next tick,
            // Act::None never reconciles, and TRAFFIC_BLOCKED
            // sticks forever. Desired-first is self-healing: a
            // surviving block-state re-enters Resume next tick.
            let mut desired_cleared = true;
            if desired_now == "TRAFFIC_BLOCKED" {
                if let Err(e) = fs::remove_file(&desired_path) {
                    desired_cleared = false;
                    notes.push(format!(
                        "traffic: clearing TRAFFIC_BLOCKED desired state FAILED ({e}); block state kept for retry"
                    ));
                }
            }
            if desired_cleared {
                if let Err(e) = fs::remove_file(&state_path) {
                    notes.push(format!(
                        "traffic: clearing block state FAILED ({e}); will retry next tick"
                    ));
                }
            }
            notes.push(format!("traffic: new period {period}; resuming services"));
            if traffic_owned_desired && desired_cleared {
                if live {
                    drive_units(exec, "start", &mut notes);
                } else {
                    notes.push("traffic: start skipped offline".into());
                }
            } else {
                // MANUAL_STOPPED/MAINTENANCE took over while blocked:
                // a traffic resume must not resurrect those cores.
                notes.push(format!(
                    "traffic: desired={desired_now}; not starting services"
                ));
            }
        }
        Act::Stop => {
            write_state(&state_path, format!("{period}\n").as_bytes(), 0o600)?;
            if traffic_owned_desired {
                write_state(&desired_path, b"TRAFFIC_BLOCKED\n", 0o600)?;
            } else {
                notes.push(format!(
                    "traffic: desired={desired_now} kept (not overwritten)"
                ));
            }
            notes.push(format!(
                "traffic: used {:.2} GiB >= limit {limit_gb} GiB (mode {mode}); stopping services",
                used_gb.unwrap_or(0.0)
            ));
            if live {
                drive_units(exec, "stop", &mut notes);
            } else {
                notes.push("traffic: stop skipped offline".into());
            }
            notes.extend(notify_once(
                root,
                exec,
                live,
                now,
                &format!("traffic-limit-{period}"),
                0,
                "traffic limit reached",
                &format!("monthly traffic cap {limit_gb} GiB reached"),
            ));
        }
        Act::Stay => {
            notes.push(format!(
                "traffic: still blocked for period {blocked_period}"
            ));
            // Re-assert the interlock + stop every tick: a core
            // restarted by hand (or by an old probe) during the
            // blocked period goes back down. RUNNING is
            // overwritten too (N-37); MANUAL_STOPPED/MAINTENANCE
            // keep ownership.
            if traffic_owned_desired && desired_now != "TRAFFIC_BLOCKED" {
                let _ = write_state(&desired_path, b"TRAFFIC_BLOCKED\n", 0o600);
            }
            if live && traffic_owned_desired {
                drive_units(exec, "stop", &mut notes);
            }
        }
        Act::None => {
            // ds24: orphan interlock -- no block-state and not
            // over limit, yet desired still says TRAFFIC_BLOCKED
            // (interrupted resume / failed removal). Reconcile
            // instead of leaving probe skipping services forever.
            if desired_now == "TRAFFIC_BLOCKED" {
                match fs::remove_file(&desired_path) {
                    Ok(()) => notes.push(
                        "traffic: orphan TRAFFIC_BLOCKED desired state cleared (no active block)"
                            .into(),
                    ),
                    Err(e) => notes.push(format!(
                        "traffic: clearing orphan TRAFFIC_BLOCKED desired state FAILED ({e})"
                    )),
                }
            }
            notes.push(match used_gb {
                Some(u) => format!("traffic: used {u:.2} GiB / {limit_gb} GiB"),
                None => "traffic: usage unknown (offline or vnstat unavailable)".into(),
            });
        }
    }
    Ok(notes)
}

#[cfg(test)]
mod loop3_tests {
    use super::*;

    #[test]
    fn sni_candidates_embedded_library_ranked_and_filtered() {
        // Live-verified pool (scripts/refresh-sni-library.py):
        // size moves with each refresh, so assert the refresh
        // gate floor, never an exact frozen count.
        assert!(crate::sni_library::SNI_LIBRARY.len() >= 100);
        let dir = std::env::temp_dir().join(format!("abox-loop3-lib-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cands = sni_candidates(&dir, &["old.example.com"]);
        // Embedded library alone yields a full ranked pool: no
        // infra prefixes, no duplicates, penalties non-decreasing
        // within the library segment.
        assert!(
            cands.len() * 2 >= crate::sni_library::SNI_LIBRARY.len(),
            "{}",
            cands.len()
        );
        assert!(cands
            .iter()
            .all(|c| { !SNI_INFRA_PREFIXES.contains(&c.split('.').next().unwrap_or("")) }));
        let mut sorted = cands.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), cands.len());
        assert!(!cands.contains(&"old.example.com".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod leg_g_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-bg-legg-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn leg_g_apply_sni_switch_vless_in_tag_env_link() {
        let root = tempdir("vlessin");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","port":443,"protocol":"vless","streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":["abcd"]}}}]}"#,
        );
        write(
            &root,
            "etc/ddr/.env",
            "VLESS_SNI='old.example.com'\nVISION_SNI='old.example.com'\n",
        );
        // Menu-word link file (vision.link) is the published one.
        write(
            &root,
            "etc/ddr/standalone-links.d/vision.link",
            "vless://u@203.0.113.9:443?security=reality&sni=old.example.com#Vision\n",
        );
        write(
            &root,
            "etc/ddr/standalone-links.d/vless-in.link",
            "vless://u@203.0.113.9:443?security=reality&sni=old.example.com#V\n",
        );
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vless-in".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        apply_sni_switch(&root, &target, "new.example.com").unwrap();
        let cfg = crate::safe_open::read_capped_string(
            root.join("usr/local/etc/xray/config.json"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(cfg.contains("new.example.com"), "{cfg}");
        assert!(!cfg.contains("old.example.com"), "{cfg}");
        let env = crate::safe_open::read_capped_string(
            root.join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(env.contains("VLESS_SNI='new.example.com'"), "{env}");
        assert!(env.contains("VISION_SNI='new.example.com'"), "{env}");
        for rel in [
            "etc/ddr/standalone-links.d/vision.link",
            "etc/ddr/standalone-links.d/vless-in.link",
        ] {
            let link = crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap();
            assert!(link.contains("sni=new.example.com"), "{rel}: {link}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_g_sha256_of_streaming_and_symlink_refused() {
        let root = tempdir("sha");
        let data: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
        let f = root.join("bin");
        fs::write(&f, &data).unwrap();
        assert_eq!(
            sha256_of(&f).unwrap().unwrap(),
            crate::cert::sha256_hex_reader(&data[..]).unwrap()
        );
        assert_eq!(sha256_of(&root.join("absent")).unwrap(), None);
        let link = root.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(sha256_of(&link).is_err(), "symlink must be refused");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_g_wgcf_checksums_stage_under_etc_ddr_0700_no_symlink() {
        // Stage helper: etc/ddr-rooted, 0700, symlink refused.
        let root = tempdir("wgcfstage");
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        let stage = wgcf_checksums_stage(&root).unwrap();
        assert!(
            stage.starts_with(root.join("etc/ddr")),
            "{}",
            stage.display()
        );
        assert_eq!(
            fs::metadata(&stage).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = fs::remove_dir_all(&stage);
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), &stage).unwrap();
        assert!(
            wgcf_checksums_stage(&root).is_err(),
            "symlink stage refused"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_g_reality_verify_deploy_outcome_and_err() {
        // No core binary / empty keys: probe unavailable =>
        // Unverified outcome, and the notes-only wrapper is Err
        // (never an Ok riding a failed verification).
        let root = tempdir("reality");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","streamSettings":{"realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}]}"#,
        );
        let mut exec = crate::apply::RecordExecutor::new();
        let (outcome, notes) = reality_verify_deploy_outcome(
            &root,
            &mut exec,
            true,
            "xray",
            "vless-in",
            "tcp",
            443,
            "old.example.com",
            false,
            "",
            "",
            "",
        )
        .unwrap();
        assert!(
            matches!(
                outcome,
                crate::probe::RealityVerifyOutcome::Unverified { .. }
            ),
            "{outcome:?}"
        );
        assert!(!notes.is_empty());
        let mut exec = crate::apply::RecordExecutor::new();
        let err = reality_verify_deploy(
            &root,
            &mut exec,
            true,
            "xray",
            "vless-in",
            "tcp",
            443,
            "old.example.com",
            false,
            "",
            "",
            "",
        )
        .unwrap_err();
        assert!(err.to_string().contains("UNVERIFIED"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn b10_2_xhttp_path_from_inbound_fail_closed() {
        let root = tempdir("xhttppath");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[
              {"tag":"vless-in","port":443,"streamSettings":{"network":"tcp"}},
              {"tag":"xhttp","port":2053,"streamSettings":{"network":"xhttp","xhttpSettings":{"mode":"auto","path":"/custom-7f3"}}}
            ]}"#,
        );
        assert_eq!(
            reality_inbound_xhttp_path(&root, "xray", 2053).as_deref(),
            Some("/custom-7f3")
        );
        // Wrong port / non-xray: no guessed default.
        assert_eq!(reality_inbound_xhttp_path(&root, "xray", 443), None);
        assert_eq!(reality_inbound_xhttp_path(&root, "sing-box", 2053), None);
        // Ambiguous duplicate paths on the port: fail closed.
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[
              {"tag":"xhttp","port":2053,"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/a"}}},
              {"tag":"xhttp2","port":"2053","streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/b"}}}
            ]}"#,
        );
        assert_eq!(reality_inbound_xhttp_path(&root, "xray", 2053), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n26_hy2_fold_refuses_on_lock_contention() {
        let root = tempdir("n26hy2lock");
        let dir = ensure_opt_dir(&root).unwrap();
        // Hold the fold lock the way a concurrent tick would.
        let held = try_flock(&dir.join(".hy2-traffic.lock")).unwrap();
        assert!(held.is_some());
        let snapshot: BTreeMap<String, (i64, i64)> =
            [("alice".to_string(), (100, 200))].into_iter().collect();
        let err = hy2_cumulative_fold(&root, &snapshot, "2026-12").unwrap_err();
        assert!(
            err.to_string().contains("another hy2 traffic fold"),
            "{err}"
        );
        // No unlocked fold happened behind the holder's back.
        assert!(!dir.join("hy2-traffic.json").exists());
        drop(held);
        // Lock free again: the fold proceeds and persists.
        let out = hy2_cumulative_fold(&root, &snapshot, "2026-12").unwrap();
        assert_eq!(out.get("alice"), Some(&(100, 200)));
        assert!(dir.join("hy2-traffic.json").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    /// Executor that sabotages the trial drop-in (replaces it with
    /// a symlink) when sshd -T runs, so the subsequent rollback
    /// write is refused: the failure must be reported as a FAILED
    /// rollback, never as "trial rolled back".
    struct SabotageExec {
        root: PathBuf,
        log: Vec<String>,
    }
    impl Executor for SabotageExec {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            if argv == ["sshd", "-T"] {
                let drop = self
                    .root
                    .join("etc/ssh/sshd_config.d/00-a-box-key-only.conf");
                let _ = fs::remove_file(&drop);
                std::os::unix::fs::symlink("/etc/hostname", &drop).unwrap();
                return Ok("passwordauthentication yes\n".into());
            }
            Ok(String::new())
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn ssh_trial_rollback_failure_is_not_reported_as_rolled_back() {
        let root = tempdir("ssh-rb-fail");
        write(
            &root,
            "root/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f fixture\n",
        );
        for (rel, mode) in [
            ("root", 0o755),
            ("root/.ssh", 0o700),
            ("root/.ssh/authorized_keys", 0o600),
        ] {
            fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).unwrap();
        }
        let mut exec = SabotageExec {
            root: root.clone(),
            log: Vec::new(),
        };
        let err = ssh_key_only_trial(&root, &mut exec, true, 1_700_000_000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("rollback FAILED"), "{err}");
        assert!(!err.contains("; trial rolled back"), "{err}");
        assert!(err.contains("manually"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn patrol_sync_failure_reports_rollback_outcome() {
        // .env non-UTF8 makes the sync leg fail after the config
        // commit; rollback succeeds and the error must say so,
        // with the config restored to the old SNI.
        let root = tempdir("patrol-rb");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","streamSettings":{"realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}]}"#,
        );
        let env_path = root.join("etc/ddr/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        fs::write(&env_path, [0xff, 0xfe, b'\n']).unwrap();
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vless-in".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        let err = apply_sni_switch(&root, &target, "new.example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("sync failed"), "{err}");
        assert!(err.contains("rolled back to old.example.com"), "{err}");
        let cfg = crate::safe_open::read_capped_string(
            root.join("usr/local/etc/xray/config.json"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(cfg.contains("old.example.com"), "{cfg}");
        assert!(!cfg.contains("new.example.com"), "{cfg}");

        // Rollback helper itself: symlink targets are refused and
        // each failure is listed (not swallowed).
        let link = root.join("vision.link");
        std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
        let cfg_link = root.join("cfg-link.json");
        std::os::unix::fs::symlink("/etc/hostname", &cfg_link).unwrap();
        let failures = rollback_sni_switch(&cfg_link, b"{}", &[(link, b"x".to_vec())]);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(
            failures.iter().all(|f| f.contains("symlink")),
            "{failures:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_pending_marker_failure_is_reported_in_notes() {
        let root = tempdir("sync-pending");
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","email":"a@example.com","expire_at":1,"period":"2026-12"}]}"#,
        );
        // Plant a symlink where the marker must be written:
        // write_state refuses it, and that must surface in notes
        // while the registry commit still happens.
        let marker = root.join("etc/ddr/users.d/xray__vless-in.json.sync-pending");
        std::os::unix::fs::symlink("/etc/hostname", &marker).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let (notes, _changed, _newly, _markers, _failure) = user_guard_eval(
            &root,
            &mut exec,
            false,
            1_700_000_000,
            Some("2026-12"),
            Some("1200"),
            None,
            None,
        )
        .unwrap();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("sync-pending marker") && n.contains("FAILED")),
            "{notes:?}"
        );
        let reg = crate::safe_open::read_capped_string(
            root.join("etc/ddr/users.d/xray__vless-in.json"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(reg.contains("\"blocked\": \"expired\""), "{reg}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n39_sni_probe_strict_classification_and_argv_accepted() {
        // Strict pass needs TLS1.3 + ALPN h2 + Verification OK.
        // Real non-brief s_client stdout shape (InstaBox OpenSSL
        // 3.5, 2026-12-16): -brief never emits the ALPN line and
        // writes to stderr, which made tier A unreachable live.
        let good = "Verification: OK\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\nALPN protocol: h2\nVerify return code: 0 (ok)\n";
        assert_eq!(classify_sni_probe_output(good, true), "A");
        // TLS1.2 / no-h2 / garbage never pass (old B/C hole).
        let tls12 = "Verification: OK\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nProtocol: TLSv1.2\nALPN protocol: h2\n";
        assert_eq!(classify_sni_probe_output(tls12, true), "D");
        let no_h2 = "Verification: OK\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\nNo ALPN negotiated\n";
        assert_eq!(classify_sni_probe_output(no_h2, true), "D");
        assert_eq!(classify_sni_probe_output("total garbage\n", true), "N");
        assert_eq!(classify_sni_probe_output("", true), "N");
        assert_eq!(classify_sni_probe_output("connect:errno=111\n", false), "D");
        // The live argv must pass validate_argv (RecordExecutor
        // validates): the old shape was refused and read N with
        // an empty log.
        let mut exec = crate::apply::RecordExecutor::new().respond("openssl s_client", good);
        let tier = sni_probe_tier(&mut exec, true, "good.example.com", 443, &BTreeMap::new());
        assert_eq!(tier, "A");
        let log = crate::apply::Executor::log(&exec);
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].contains("-alpn h2"), "{log:?}");
        assert!(!log[0].contains("-brief"), "brief hides ALPN: {log:?}");
        assert!(
            log[0].contains("-verify_hostname good.example.com"),
            "{log:?}"
        );
    }

    #[test]
    fn ds22_sni_probe_cert_subject_cannot_fake_tier_a() {
        // Hostile cert subject carrying all three pass strings,
        // while the real handshake is TLS1.2, no ALPN, verify
        // failed: must not classify A.
        let evil = "subject=O = TLSv1.3, OU = alpn: h2, CN = Verification: OK\nissuer=CN = evil\nVerification error: self-signed certificate\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nNo ALPN negotiated\nVerify return code: 21 (unable to verify the first certificate)\n";
        assert_eq!(classify_sni_probe_output(evil, false), "D");
        // Anchored pass lines but the process failed and no
        // anchored verify-return-code-0 line: not a pass.
        let failed_proc =
            "Verification: OK\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nALPN protocol: h2\n";
        assert_eq!(classify_sni_probe_output(failed_proc, false), "D");
        assert_eq!(classify_sni_probe_output(failed_proc, true), "A");
    }

    #[test]
    fn ds22_apply_sni_switch_env_other_value_refused_and_rolled_back() {
        let root = tempdir("ds22-env-other");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","streamSettings":{"realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}]}"#,
        );
        write(
            &root,
            "etc/ddr/.env",
            "VISION_SNI=other.example.com\nVLESS_SNI=old.example.com\n",
        );
        write(
            &root,
            "etc/ddr/standalone-links.d/vision.link",
            "vless://u@203.0.113.9:443?security=reality&sni=old.example.com#Vision\n",
        );
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vless-in".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        let err = apply_sni_switch(&root, &target, "new.example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("VISION_SNI"), "{err}");
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains("old.example.com") && !cfg.contains("new.example.com"),
            "{cfg}"
        );
        let link = fs::read_to_string(root.join("etc/ddr/standalone-links.d/vision.link")).unwrap();
        assert!(link.contains("sni=old.example.com"), "{link}");
        let env = fs::read_to_string(root.join("etc/ddr/.env")).unwrap();
        assert!(env.contains("other.example.com"), "{env}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds22_apply_sni_switch_link_without_sni_refused() {
        let root = tempdir("ds22-link-nosni");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","streamSettings":{"realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}]}"#,
        );
        write(
            &root,
            "etc/ddr/standalone-links.d/vision.link",
            "vless://u@203.0.113.9:443?security=reality#Vision\n",
        );
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vless-in".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        let err = apply_sni_switch(&root, &target, "new.example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("vision.link"), "{err}");
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains("old.example.com") && !cfg.contains("new.example.com"),
            "{cfg}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds22_autoupdate_status_comment_and_read_error() {
        let root = tempdir("ds22-au-status");
        let mut exec = crate::apply::RecordExecutor::new();
        // Commented-out enable line is not enabled.
        write(
            &root,
            AUTOUPDATE_APT_REL,
            "# APT::Periodic::Unattended-Upgrade \"1\";\n// APT::Periodic::Unattended-Upgrade \"1\";\n",
        );
        assert_eq!(
            autoupdate_status(&root, &mut exec, false, Distro::Debian),
            Some(false)
        );
        write(
            &root,
            AUTOUPDATE_APT_REL,
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
        );
        assert_eq!(
            autoupdate_status(&root, &mut exec, false, Distro::Debian),
            Some(true)
        );
        // Missing file = off; unreadable (a directory) = unknown.
        fs::remove_file(root.join(AUTOUPDATE_APT_REL)).unwrap();
        assert_eq!(
            autoupdate_status(&root, &mut exec, false, Distro::Debian),
            Some(false)
        );
        fs::create_dir_all(root.join(AUTOUPDATE_APT_REL)).unwrap();
        assert_eq!(
            autoupdate_status(&root, &mut exec, false, Distro::Debian),
            None
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds22_autoupdate_off_delete_failure_is_error_not_off() {
        let root = tempdir("ds22-au-off");
        // A directory where the file should be: remove_file fails.
        fs::create_dir_all(root.join(AUTOUPDATE_APT_REL)).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let err = autoupdate_set(&root, &mut exec, false, Distro::Debian, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("20auto-upgrades"), "{err}");
        assert!(root.join(AUTOUPDATE_APT_REL).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds22_patrol_restart_failure_keeps_fails_and_rolls_back() {
        let root = tempdir("ds22-patrol-restart");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}],"outbounds":[]}"#,
        );
        write(&root, "etc/ddr/.sni-last-successful", "new.example.com\n");
        write(
            &root,
            "etc/ddr/optbatch/sni-patrol.json",
            "{\"fails\":{\"xray/vless-in\":2},\"last_check\":0}\n",
        );
        let fixture: BTreeMap<String, String> = [
            ("old.example.com".to_string(), "D".to_string()),
            ("new.example.com".to_string(), "A".to_string()),
        ]
        .into_iter()
        .collect();
        let mut exec =
            crate::apply::RecordExecutor::new().fail_on("systemctl restart", "unit failed");
        let notes =
            reality_patrol(&root, &mut exec, true, 1_700_000_000, true, &fixture, true).unwrap();
        let joined = notes.join("\n");
        assert!(joined.contains("restart FAILED"), "{joined}");
        assert!(!joined.contains("Reality SNI switched"), "{joined}");
        // Config rolled back to the SNI the running service uses.
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains("old.example.com") && !cfg.contains("new.example.com"),
            "{cfg}"
        );
        // Fails not cleared, no switch cooldown stamped.
        let state = fs::read_to_string(root.join("etc/ddr/optbatch/sni-patrol.json")).unwrap();
        assert!(state.contains("\"xray/vless-in\": 3"), "{state}");
        assert!(!state.contains("last_switch_by_key"), "{state}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds22_switch_and_restart_rolls_back_and_keeps_sync_notes() {
        let root = tempdir("ds22-swap-tx");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","streamSettings":{"realitySettings":{"dest":"old.example.com:443","serverNames":["old.example.com"]}}}]}"#,
        );
        write(&root, "etc/ddr/.env", "VISION_SNI=old.example.com\n");
        write(
            &root,
            "etc/ddr/standalone-links.d/vision.link",
            "vless://u@203.0.113.9:443?security=reality&sni=old.example.com#Vision\n",
        );
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vless-in".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        // Restart failure: error, everything back on the old SNI.
        let mut exec =
            crate::apply::RecordExecutor::new().fail_on("systemctl restart", "unit failed");
        let err = sni_switch_and_restart(&root, &mut exec, true, &target, "new.example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("restart FAILED"), "{err}");
        assert!(err.contains("rolled back to old.example.com"), "{err}");
        // Sync notes ride in the error, not discarded.
        assert!(err.contains("subscription refresh skipped"), "{err}");
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains("old.example.com") && !cfg.contains("new.example.com"),
            "{cfg}"
        );
        let link = fs::read_to_string(root.join("etc/ddr/standalone-links.d/vision.link")).unwrap();
        assert!(link.contains("sni=old.example.com"), "{link}");
        let env = fs::read_to_string(root.join("etc/ddr/.env")).unwrap();
        assert!(env.contains("VISION_SNI=old.example.com"), "{env}");
        // Success: sync notes (incl. subscription skip) returned.
        let mut exec = crate::apply::RecordExecutor::new();
        let notes =
            sni_switch_and_restart(&root, &mut exec, true, &target, "new.example.com").unwrap();
        let joined = notes.join("\n");
        assert!(joined.contains("subscription refresh skipped"), "{joined}");
        assert!(joined.contains("xray restarted"), "{joined}");
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(cfg.contains("new.example.com"), "{cfg}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n36_foreign_units_never_driven_live() {
        // Foreign xray.service + MANUAL_STOPPED, live: no stop.
        let root = tempdir("n36-foreign");
        write(&root, "etc/ddr/.desired_state", "MANUAL_STOPPED\n");
        write(
            &root,
            "etc/systemd/system/xray.service",
            "[Unit]\nDescription=foreign\n",
        );
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("not A-Box managed")),
            "{notes:?}"
        );
        assert!(
            crate::apply::Executor::log(&exec).is_empty(),
            "{:?}",
            crate::apply::Executor::log(&exec)
        );
        // init.d-only unit under systemd=true: family mismatch,
        // never systemctl-driven even when marked.
        let root2 = tempdir("n36-family");
        write(&root2, "etc/ddr/.desired_state", "MANUAL_STOPPED\n");
        write(
            &root2,
            "etc/init.d/xray",
            "#!/sbin/openrc-run\n# Managed by A-Box\n",
        );
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = probe_tick(&root2, &mut exec, true, true).unwrap();
        assert!(
            crate::apply::Executor::log(&exec).is_empty(),
            "{notes:?} {:?}",
            crate::apply::Executor::log(&exec)
        );
        // Traffic over-limit with foreign unit: no stop either.
        let root3 = tempdir("n36-traffic");
        write(&root3, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=1\n");
        write(
            &root3,
            "etc/systemd/system/xray.service",
            "[Unit]\nDescription=foreign\n",
        );
        let fixture = root3.join("traffic.json");
        fs::write(&fixture, r#"{"used_gb": 5.0}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let notes =
            traffic_tick(&root3, &mut exec, true, 1_797_292_800, true, Some(&fixture)).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("not A-Box managed")),
            "{notes:?}"
        );
        assert!(
            !crate::apply::Executor::log(&exec)
                .iter()
                .any(|l| l.contains("stop xray")),
            "{:?}",
            crate::apply::Executor::log(&exec)
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
        let _ = fs::remove_dir_all(&root3);
    }

    #[test]
    fn n35_restart_failure_keeps_marker_and_fails_tick() {
        let root = tempdir("n35-restart");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"main"}]}}],"outbounds":[]}"#,
        );
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"","expire_at":1,"period":"2026-12"}]}"#,
        );
        let mut exec =
            crate::apply::RecordExecutor::new().fail_on("systemctl restart xray", "boom");
        let err = guard_tick(
            &root,
            &mut exec,
            true,
            1_700_000_000,
            true,
            Some("2026-12"),
            Some("1200"),
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("restart FAILED"), "{err}");
        assert!(
            root.join("etc/ddr/users.d/xray__vless-in.json.sync-pending")
                .exists(),
            "marker deleted despite restart failure"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // ---- Neon round-2 fix batch B (N-50..N-52) regressions ----

    #[test]
    fn n50_autoupdate_apt_update_first_and_frontend_env() {
        let root = tempdir("n50-apt");
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = autoupdate_set(&root, &mut exec, true, Distro::Debian, true).unwrap();
        let log = exec.log();
        let upd = log.iter().position(|l| l.contains("apt-get update"));
        let inst = log
            .iter()
            .position(|l| l.contains("apt-get install -y unattended-upgrades"));
        assert!(upd.is_some() && inst.is_some() && upd < inst, "{log:?}");
        assert!(
            log.iter()
                .any(|l| l.contains("DEBIAN_FRONTEND=noninteractive")),
            "{log:?}"
        );
        assert!(notes.join(" ").contains("ON"), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n50_autoupdate_rhel_commented_missing_keys_completed() {
        let root = tempdir("n50-rhel");
        write(
            &root,
            "etc/dnf/automatic.conf",
            "[commands]\n# upgrade_type = default\n# reboot = never\napply_updates = no\n",
        );
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = autoupdate_set(&root, &mut exec, false, Distro::Rhel, true).unwrap();
        let conf = fs::read_to_string(root.join("etc/dnf/automatic.conf")).unwrap();
        for want in [
            "upgrade_type = security",
            "apply_updates = yes",
            "reboot = never",
        ] {
            assert!(
                conf.lines().any(|l| l.trim() == want),
                "missing {want} in:\n{conf}"
            );
        }
        assert!(notes.join(" ").contains("ON"), "{notes:?}");
        // Indented keys are completed too; a conf with only one
        // key gains the other two inside [commands].
        write(
            &root,
            "etc/dnf/automatic.conf",
            "[commands]\n  reboot = when-needed\n",
        );
        autoupdate_set(&root, &mut exec, false, Distro::Rhel, true).unwrap();
        let conf = fs::read_to_string(root.join("etc/dnf/automatic.conf")).unwrap();
        for want in [
            "upgrade_type = security",
            "apply_updates = yes",
            "reboot = never",
        ] {
            assert!(conf.lines().any(|l| l.trim() == want), "{want}:\n{conf}");
        }
        // Missing conf offline: never claim ON for a config that
        // was not written.
        let root2 = tempdir("n50-rhel-missing");
        let notes = autoupdate_set(&root2, &mut exec, false, Distro::Rhel, true).unwrap();
        assert!(
            !notes.join(" ").contains("security updates ON"),
            "{notes:?}"
        );
        assert!(
            notes.join(" ").contains("automatic.conf"),
            "note must name the missing conf: {notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn n50_autoupdate_alpine_no_available_and_honest_notes() {
        let root = tempdir("n50-alpine");
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = autoupdate_set(&root, &mut exec, false, Distro::Alpine, true).unwrap();
        let script = fs::read_to_string(root.join(AUTOUPDATE_PERIODIC_REL)).unwrap();
        assert!(script.contains("apk upgrade"), "{script}");
        assert!(!script.contains("--available"), "{script}");
        assert!(!script.contains("security upgrade"), "{script}");
        let joined = notes.join(" ");
        assert!(
            joined.contains("Alpine") && !joined.contains("security updates ON"),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n51_argo_stale_banner_ignored_fresh_banner_drifts() {
        let root = tempdir("n51-stale");
        write(
            &root,
            "etc/ddr/.argo-state",
            "mode=temp\nuuid=11111111-1111-4111-8111-111111111111\nvmess_port=10001\nvless_port=10002\nvmess_domain=old-lake-1111.trycloudflare.com\nvless_domain=old-lake-2222.trycloudflare.com\n",
        );
        // State written "now"; the only banner predates it (dead
        // tunnel from before the state was recorded).
        write(
            &root,
            "etc/ddr/argo-vmess.log",
            "2026-12-14T00:00:00Z INF https://stale-dead-9999.trycloudflare.com\n",
        );
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = refresh_argo_temp_domains(&root, &mut exec, false);
        assert!(
            !notes.join(" ").contains("drift"),
            "stale banner reported as drift: {notes:?}"
        );
        // A banner after the state write is a real drift.
        let state = root.join("etc/ddr/.argo-state");
        let f = fs::File::options().write(true).open(&state).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
            .unwrap();
        drop(f);
        write(
            &root,
            "etc/ddr/argo-vmess.log",
            "2026-12-14T00:00:00Z INF https://new-lake-3333.trycloudflare.com\n",
        );
        let notes = refresh_argo_temp_domains(&root, &mut exec, false);
        assert!(notes.join(" ").contains("drift old-lake-1111"), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n51_argo_oversize_log_tail_read_note_and_truncate_live() {
        let root = tempdir("n51-biglog");
        write(
            &root,
            "etc/ddr/.argo-state",
            "mode=temp\nuuid=11111111-1111-4111-8111-111111111111\nvmess_port=10001\nvless_port=10002\nvmess_domain=old-lake-1111.trycloudflare.com\nvless_domain=old-lake-2222.trycloudflare.com\n",
        );
        let state = root.join("etc/ddr/.argo-state");
        let f = fs::File::options().write(true).open(&state).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
            .unwrap();
        drop(f);
        // >8 MiB of filler, fresh banner at the very end.
        let mut log = vec![b'x'; (8 << 20) + 1024];
        log.extend_from_slice(
            b"\n2026-12-14T00:00:00Z INF https://new-lake-3333.trycloudflare.com\n",
        );
        let log_path = root.join("etc/ddr/argo-vmess.log");
        fs::write(&log_path, &log).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        // Offline: tail is read (drift seen) and oversize is
        // reported, never silent; file untouched offline.
        let notes = refresh_argo_temp_domains(&root, &mut exec, false);
        let joined = notes.join(" ");
        assert!(joined.contains("drift old-lake-1111"), "{notes:?}");
        assert!(joined.contains("argo-vmess.log"), "{notes:?}");
        assert!(fs::metadata(&log_path).unwrap().len() > (8 << 20));
        // Live: log is truncated to a bounded tail in place
        // (same inode semantics for the append fd), banner kept.
        let notes = refresh_argo_temp_domains(&root, &mut exec, true);
        let joined = notes.join(" ");
        assert!(joined.contains("truncat"), "{notes:?}");
        let after = fs::read(&log_path).unwrap();
        assert!(after.len() <= (256 << 10), "tail {} bytes", after.len());
        assert!(
            String::from_utf8_lossy(&after).contains("new-lake-3333.trycloudflare.com"),
            "banner lost in truncation"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n52_hy2_traffic_corrupt_state_fails_closed_preserved() {
        let root = tempdir("n52-corrupt");
        let dir = root.join(OPT_STATE_REL);
        fs::create_dir_all(&dir).unwrap();
        let corrupt = "{\"alice\":{\"up\":999999999,\"down\":1},";
        fs::write(dir.join("hy2-traffic.json"), corrupt).unwrap();
        let snap: BTreeMap<String, (i64, i64)> =
            [("alice".to_string(), (100, 200))].into_iter().collect();
        let err = hy2_cumulative_fold(&root, &snap, "2026-12").unwrap_err();
        assert!(err.to_string().contains("hy2-traffic.json"), "{err}");
        // Original bytes preserved for manual recovery.
        assert_eq!(
            fs::read_to_string(dir.join("hy2-traffic.json")).unwrap(),
            corrupt
        );
        // Non-object state is equally fail-closed.
        fs::write(dir.join("hy2-traffic.json"), "[1,2,3]").unwrap();
        assert!(hy2_cumulative_fold(&root, &snap, "2026-12").is_err());
        assert_eq!(
            fs::read_to_string(dir.join("hy2-traffic.json")).unwrap(),
            "[1,2,3]"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn n52_hy2_negative_raw_clamped_and_overflow_saturates() {
        let root = tempdir("n52-neg");
        let dir = root.join(OPT_STATE_REL);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("hy2-traffic.json"),
            r#"{"alice":{"up":1000,"down":1000,"last_up":500,"last_down":500,"month":"2026-12","dir":"tx-up"}}"#,
        )
        .unwrap();
        let snap: BTreeMap<String, (i64, i64)> =
            [("alice".to_string(), (-100, -50))].into_iter().collect();
        let out = hy2_cumulative_fold(&root, &snap, "2026-12").unwrap();
        assert_eq!(out["alice"], (1000, 1000), "negative raw must not deduct");
        // First sight of a negative counter clamps to 0.
        let root2 = tempdir("n52-neg-first");
        let out = hy2_cumulative_fold(&root2, &snap, "2026-12").unwrap();
        assert_eq!(out["alice"], (0, 0));
        // Overflow saturates, never panics/wraps.
        fs::write(
            dir.join("hy2-traffic.json"),
            format!(
                r#"{{"alice":{{"up":{},"down":0,"last_up":0,"last_down":0,"month":"2026-12","dir":"tx-up"}}}}"#,
                i64::MAX - 7
            ),
        )
        .unwrap();
        let snap: BTreeMap<String, (i64, i64)> =
            [("alice".to_string(), (1000, 0))].into_iter().collect();
        let out = hy2_cumulative_fold(&root, &snap, "2026-12").unwrap();
        assert_eq!(out["alice"].0, i64::MAX);
        // Snapshot entry point rejects negative counters outright.
        let fixture = root.join("stats.json");
        fs::write(&fixture, r#"{"alice":{"rx":-1,"tx":0}}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        assert!(hy2_stats_snapshot(&root, &mut exec, false, Some(&fixture)).is_err());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn wgcf_chmod_600_failure_is_an_error() {
        let root = tempdir("wgcf-chmod");
        let f = root.join("wgcf-profile.conf");
        fs::write(&f, "PrivateKey = x\n").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        wgcf_chmod_600(&f, "profile").unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let err = wgcf_chmod_600(&root.join("absent.conf"), "profile")
            .unwrap_err()
            .to_string();
        assert!(err.contains("chmod 0600 failed"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_bootstrap {
    use super::*;
    #[test]
    fn audit19_stage_dir_symlinked_state_dir_no_delete() {
        let base = std::env::temp_dir().join(format!("abox-audit19-bs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let victim = base.join("victim/.cloudflared-stage");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep"), b"keep").unwrap();
        std::fs::create_dir_all(base.join("root/etc")).unwrap();
        std::os::unix::fs::symlink(base.join("victim"), base.join("root/etc/ddr")).unwrap();
        let _ = stage_dir(&base.join("root"), "cloudflared");
        let kept = victim.join("keep").exists();
        let _ = std::fs::remove_dir_all(&base);
        assert!(kept, "stage_dir deleted through symlinked etc/ddr");
    }
}

// DeepSeek shard-20 regression fixtures (RED first, 2026-12-19)
#[cfg(test)]
mod ds20_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("abox-ds20-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ds20_cf_candidate_known_version_metadata_digest_must_match_trusted() {
        // Self-consistent metadata (tag+asset+notes agree) for a
        // vetted version but with a digest that is NOT the vetted
        // one must not become the candidate.
        let fake = "a".repeat(64);
        let json = format!(
            r#"{{"draft":false,"prerelease":false,"tag_name":"2026.12.2","assets":[{{"name":"cloudflared-linux-amd64","digest":"sha256:{fake}"}}],"body":"cloudflared-linux-amd64: {fake}"}}"#
        );
        let cand = cf_candidate(CF_PIN_VERSION, "pin", "amd64", Some(&json)).unwrap();
        assert_ne!(cand.sha256, fake, "unvetted digest accepted: {cand:?}");
        assert_eq!(
            cand.sha256,
            cf_trusted_sha256(CF_PIN_VERSION, "amd64").unwrap()
        );
    }

    #[test]
    fn ds20_install_refuses_when_installed_binary_unhashable() {
        // Installed regular binary too large to hash (>512 MiB):
        // identify fails; that must fail closed, never replace.
        let root = tempdir("unhashable");
        let bin = root.join(CF_BIN_REL);
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        let f = fs::File::create(&bin).unwrap();
        f.set_len((512 << 20) + 1).unwrap();
        drop(f);
        let fixture = root.join("cf.bin");
        fs::write(&fixture, b"fake-cloudflared").unwrap();
        let sha = crate::cert::sha256_hex_reader(&b"fake-cloudflared"[..]).unwrap();
        let opts = BootstrapOpts {
            arch: Some("amd64".into()),
            live: false,
            from_file: Some(fixture),
            version: Some("2026.12.2".into()),
            sha256: Some(sha),
            release_json: None,
            exact_release_json: None,
            consent: false,
        };
        let mut exec = crate::apply::RecordExecutor::new();
        let res = install_cloudflared(&root, &mut exec, &opts, false, true);
        let len_after = fs::metadata(&bin).unwrap().len();
        let _ = fs::remove_dir_all(&root);
        assert!(
            res.is_err(),
            "unhashable installed binary replaced: {res:?}"
        );
        assert_eq!(len_after, (512 << 20) + 1, "installed binary touched");
    }

    #[test]
    fn ds20_cf_restart_status_query_failure_stays_pending() {
        let root = tempdir("restart");
        fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        fs::write(root.join("etc/systemd/system/argo.service"), "[Unit]\n").unwrap();
        // Status query itself fails: unknown, not inactive -> pending.
        let mut exec =
            crate::apply::RecordExecutor::new().fail_on("systemctl is-active", "dbus down");
        let failed = cf_restart_units(&root, &mut exec, true, None, true);
        assert_eq!(
            failed,
            vec!["argo".to_string()],
            "query failure dropped retry"
        );
        // Explicitly inactive: skipped, no restart attempted.
        let mut exec =
            crate::apply::RecordExecutor::new().respond("systemctl is-active", "inactive");
        let failed = cf_restart_units(&root, &mut exec, true, None, true);
        assert!(failed.is_empty(), "{failed:?}");
        assert!(
            !exec.log().iter().any(|l| l.contains("restart")),
            "inactive unit restarted: {:?}",
            exec.log()
        );
        // Active: restarted.
        let mut exec = crate::apply::RecordExecutor::new().respond("systemctl is-active", "active");
        let failed = cf_restart_units(&root, &mut exec, true, None, true);
        assert!(failed.is_empty(), "{failed:?}");
        assert!(
            exec.log().iter().any(|l| l == "systemctl restart argo"),
            "active unit not restarted: {:?}",
            exec.log()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds20_read_regular_honors_caller_max() {
        // Caller max (512 MiB) above the global CAP_LARGE (256 MiB):
        // a file within caller max must read; the bound enforced
        // must be the caller's, on the opened handle.
        let root = tempdir("readmax");
        let p = root.join("big.bin");
        let f = fs::File::create(&p).unwrap();
        f.set_len((256 << 20) + 1).unwrap();
        drop(f);
        let got = read_regular(&p, 512 << 20);
        let small = root.join("small.bin");
        fs::write(&small, b"12345").unwrap();
        let over = read_regular(&small, 4);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(
            got.unwrap().map(|b| b.len()),
            Some((256 << 20) + 1),
            "within caller max refused"
        );
        assert!(over.is_err(), "over caller max accepted");
    }
}

#[cfg(test)]
mod arena_b_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("abox-arena-b-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn reality_cfg(root: &Path, sni: &str, dest: &str, names: &str) {
        write(
            root,
            "usr/local/etc/xray/config.json",
            &format!(
                r#"{{"inbounds":[{{"tag":"vision","port":443,"protocol":"vless","streamSettings":{{"network":"tcp","security":"reality","realitySettings":{{"dest":"{dest}","serverNames":{names}}}}}}}]}}"#
            ),
        );
        let _ = sni;
    }
    #[derive(Default)]
    struct Stub {
        log: Vec<String>,
        status_err: bool,
    }
    impl Executor for Stub {
        fn run(&mut self, argv: &[&str]) -> io::Result<()> {
            self.log.push(argv.join(" "));
            Ok(())
        }
        fn run_stdin(&mut self, argv: &[&str], _s: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            Ok(String::new())
        }
        fn run_status(&mut self, argv: &[&str], _s: &[u8]) -> io::Result<(bool, String)> {
            self.log.push(argv.join(" "));
            if argv.contains(&"is-active") && self.status_err {
                return Err(io::Error::other("dbus unavailable"));
            }
            if argv.first() == Some(&"ss") {
                return Ok((true, String::new()));
            }
            Ok((false, "inactive".into()))
        }
        fn run_status_stderr(
            &mut self,
            argv: &[&str],
            _s: &[u8],
        ) -> io::Result<(bool, String, String)> {
            self.log.push(argv.join(" "));
            Ok((false, "connect:errno=111\n".into(), String::new()))
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }
    fn managed_xray(root: &Path) {
        write(
            root,
            "etc/systemd/system/xray.service",
            "[Unit]\n# Managed by A-Box\n",
        );
    }

    #[test]
    fn arena_b_sni_fails_bound_to_sni() {
        let root = tempdir("fails-bound");
        reality_cfg(
            &root,
            "old.example.com",
            "old.example.com:443",
            r#"["old.example.com"]"#,
        );
        write(
            &root,
            "etc/ddr/optbatch/sni-patrol.json",
            r#"{"last_check":0,"fails":{"xray/vision":2},"fails_sni":{"xray/vision":"previous.example.com"},"last_switch":0}"#,
        );
        write(
            &root,
            "etc/ddr/A-Box-sni-candidates.txt",
            "lib.example.com\n",
        );
        let fixture: BTreeMap<String, String> = [
            ("old.example.com".into(), "D".into()),
            ("lib.example.com".into(), "A".into()),
        ]
        .into_iter()
        .collect();
        let mut exec = Stub::default();
        let notes =
            reality_patrol(&root, &mut exec, false, 1_700_000_000, true, &fixture, true).unwrap();
        assert!(notes.iter().any(|n| n.contains("fails=1")), "{notes:?}");
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains("old.example.com"),
            "must not switch on inherited fails: {cfg}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_server_names_preserve_alternates() {
        let root = tempdir("servernames");
        reality_cfg(
            &root,
            "old.example.com",
            "old.example.com:443",
            r#"["old.example.com","alt.example.com"]"#,
        );
        let target = PatrolTarget {
            core: "xray".into(),
            tag: "vision".into(),
            sni: "old.example.com".into(),
            port: 443,
        };
        apply_sni_switch(&root, &target, "new.example.com").unwrap();
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(cfg.contains("new.example.com"), "{cfg}");
        assert!(
            cfg.contains("alt.example.com"),
            "alternate serverName dropped: {cfg}"
        );
        assert!(!cfg.contains("old.example.com"), "{cfg}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_candidate_cursor_advances_past_first_batch() {
        let root = tempdir("cursor");
        reality_cfg(
            &root,
            "old.example.com",
            "old.example.com:443",
            r#"["old.example.com"]"#,
        );
        let cands = sni_candidates(&root, &["old.example.com"]);
        let pick = cands[20].clone();
        write(
            &root,
            "etc/ddr/optbatch/sni-patrol.json",
            r#"{"last_check":0,"fails":{"xray/vision":2},"candidate_cursor":{"xray/vision":20},"last_switch":0}"#,
        );
        let fixture: BTreeMap<String, String> = [
            ("old.example.com".into(), "D".into()),
            (pick.clone(), "A".into()),
        ]
        .into_iter()
        .collect();
        let mut exec = Stub::default();
        let notes =
            reality_patrol(&root, &mut exec, true, 1_700_000_000, true, &fixture, true).unwrap();
        let cfg = fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(
            cfg.contains(&pick),
            "cursor candidate {pick} not reached: {notes:?} {cfg}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_sni_probe_uses_dest_port() {
        let root = tempdir("destport");
        reality_cfg(
            &root,
            "old.example.com",
            "old.example.com:8443",
            r#"["old.example.com"]"#,
        );
        let mut exec = Stub::default();
        let _ = reality_patrol(
            &root,
            &mut exec,
            true,
            1_700_000_000,
            true,
            &BTreeMap::new(),
            true,
        )
        .unwrap();
        assert!(
            exec.log
                .iter()
                .any(|l| l.contains("-connect old.example.com:8443")),
            "probe must use dest port: {:?}",
            exec.log
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_probe_unreadable_desired_state_no_restart() {
        let root = tempdir("probe-desired");
        managed_xray(&root);
        let p = root.join("etc/ddr/.desired_state");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, [0xff, 0xfe]).unwrap();
        let mut exec = Stub::default();
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        assert!(
            !exec.log.iter().any(|l| l.contains("restart")),
            "{:?} {notes:?}",
            exec.log
        );
        assert!(notes.iter().any(|n| n.contains("desired")), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_probe_status_query_failure_is_unknown_not_inactive() {
        let root = tempdir("probe-status");
        managed_xray(&root);
        let mut exec = Stub {
            status_err: true,
            ..Default::default()
        };
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        assert!(
            !exec.log.iter().any(|l| l.contains("restart")),
            "{:?} {notes:?}",
            exec.log
        );
        assert!(notes.iter().any(|n| n.contains("unknown")), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_probe_corrupt_restart_budget_not_reset() {
        let root = tempdir("probe-budget");
        managed_xray(&root);
        write(&root, "etc/ddr/optbatch/.probe-restarts.json", "{corrupt");
        let mut exec = Stub::default();
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        assert!(
            !exec.log.iter().any(|l| l.contains("restart")),
            "{:?} {notes:?}",
            exec.log
        );
        assert_eq!(
            fs::read_to_string(root.join("etc/ddr/optbatch/.probe-restarts.json")).unwrap(),
            "{corrupt",
            "corrupt budget state must not be overwritten/reset"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn arena_b_traffic_invalid_limit_and_unreadable_state_fail_closed() {
        // NaN limit must not silently mean "no limit / never over".
        let root = tempdir("traffic-nan");
        write(&root, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=NaN\n");
        let mut exec = Stub::default();
        assert!(traffic_tick(&root, &mut exec, false, 1_700_000_000, true, None).is_err());
        // Unreadable block-state must not read as "not blocked".
        let root2 = tempdir("traffic-blocked");
        write(&root2, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=10\n");
        let p = root2.join("etc/ddr/.traffic-block-state");
        fs::write(&p, [0xff, 0xfe]).unwrap();
        let mut exec = Stub::default();
        assert!(traffic_tick(&root2, &mut exec, false, 1_700_000_000, true, None).is_err());
        // Unreadable desired_state must not be treated as traffic-owned/empty.
        let root3 = tempdir("traffic-desired");
        write(&root3, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=10\n");
        let p = root3.join("etc/ddr/.desired_state");
        fs::write(&p, [0xff, 0xfe]).unwrap();
        let fixture = root3.join("used.json");
        fs::write(&fixture, r#"{"used_gb":99}"#).unwrap();
        let mut exec = Stub::default();
        assert!(traffic_tick(
            &root3,
            &mut exec,
            false,
            1_700_000_000,
            true,
            Some(&fixture)
        )
        .is_err());
        assert_eq!(
            fs::read(&p).unwrap(),
            vec![0xff, 0xfe],
            "desired_state overwritten"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
        let _ = fs::remove_dir_all(&root3);
    }
}

#[cfg(test)]
mod ds23_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds23-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn read(root: &Path, rel: &str) -> String {
        fs::read_to_string(root.join(rel)).unwrap()
    }

    // 1: one malformed registry must not discard a valid
    // registry's committed blocked change: tick still syncs the
    // valid core (and retries pending markers), then fails.
    #[test]
    fn ds23_malformed_registry_does_not_block_valid_sync() {
        let root = tempdir("malformed-sync");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"guest"}]}}],"outbounds":[]}"#,
        );
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"","expire_at":1,"period":"2026-12"}]}"#,
        );
        write(&root, "etc/ddr/users.d/broken.json", "{not json");
        let mut exec = crate::apply::RecordExecutor::new();
        let err = guard_tick(
            &root,
            &mut exec,
            false,
            1_700_000_000,
            true,
            Some("2026-12"),
            Some("12:00"),
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("malformed"), "{err}");
        // Valid core was synced despite the malformed sibling:
        // the expired guest is gone from the live config.
        let cfg = read(&root, "usr/local/etc/xray/config.json");
        assert!(!cfg.contains("guest"), "valid sync discarded: {cfg}");
        assert!(err.contains("synced xray/vless-in"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds23_malformed_registry_does_not_block_pending_retry() {
        let root = tempdir("malformed-pending");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"guest"}]}}],"outbounds":[]}"#,
        );
        // Already blocked (no eval change); leftover marker only.
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"expired","expire_at":1,"period":"2026-12"}]}"#,
        );
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json.sync-pending",
            "",
        );
        write(&root, "etc/ddr/users.d/broken.json", "{not json");
        let mut exec = crate::apply::RecordExecutor::new();
        let err = guard_tick(
            &root,
            &mut exec,
            false,
            1_700_000_000,
            true,
            Some("2026-12"),
            Some("12:00"),
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("malformed"), "{err}");
        let cfg = read(&root, "usr/local/etc/xray/config.json");
        assert!(!cfg.contains("guest"), "pending retry discarded: {cfg}");
        assert!(
            !root
                .join("etc/ddr/users.d/xray__vless-in.json.sync-pending")
                .exists(),
            "marker not cleared after successful retry sync"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 2: marker plant fails (symlink sabotage) and restart then
    // fails: tick must re-plant the retry marker instead of
    // leaving the committed blocked change with no retry record.
    struct UnlinkMarkerFailRestart {
        marker: PathBuf,
        log: Vec<String>,
    }
    impl Executor for UnlinkMarkerFailRestart {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            if argv == ["systemctl", "restart", "xray"] {
                // Sabotage gone by restart time; restart fails.
                let _ = fs::remove_file(&self.marker);
                return Err(invalid_data("boom"));
            }
            Ok(String::new())
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn ds23_marker_replanted_when_restart_fails() {
        let root = tempdir("marker-replant");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"guest"}]}}],"outbounds":[]}"#,
        );
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"","expire_at":1,"period":"2026-12"}]}"#,
        );
        let marker = root.join("etc/ddr/users.d/xray__vless-in.json.sync-pending");
        std::os::unix::fs::symlink("/etc/hostname", &marker).unwrap();
        let mut exec = UnlinkMarkerFailRestart {
            marker: marker.clone(),
            log: Vec::new(),
        };
        let err = guard_tick(
            &root,
            &mut exec,
            true,
            1_700_000_000,
            true,
            Some("2026-12"),
            Some("12:00"),
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("restart FAILED"), "{err}");
        assert!(
            marker.is_file() && !marker.is_symlink(),
            "no retry marker re-planted after restart failure"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 3: quota block must clear when the admin raises/removes the
    // quota, even with no stats (hot-removed user); a still-over
    // quota keeps the block.
    #[test]
    fn ds23_quota_block_clears_when_quota_raised_or_removed() {
        for (quota, want_blocked) in [(0.0, ""), (10.0, ""), (1.0, "quota")] {
            let root = tempdir("quota-unlock");
            write(
                &root,
                "etc/ddr/users.d/xray__vless-in.json",
                &format!(
                    r#"{{"core":"xray","tag":"vless-in","protocol":"vless","users":[{{"name":"guest","email":"guest","blocked":"quota","quota_gb":{quota},"used_up":2147483648,"used_down":0,"last_up":0,"last_down":0,"period":"2026-12"}}]}}"#
                ),
            );
            let mut exec = crate::apply::RecordExecutor::new();
            let _ = user_guard_eval(
                &root,
                &mut exec,
                false,
                1_700_000_000,
                Some("2026-12"),
                Some("12:00"),
                None,
                None,
            )
            .unwrap();
            let reg: Value =
                serde_json::from_str(&read(&root, "etc/ddr/users.d/xray__vless-in.json")).unwrap();
            assert_eq!(
                reg["users"][0]["blocked"].as_str().unwrap_or("?"),
                want_blocked,
                "quota_gb={quota}"
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    // 4: malformed live stats / negative counters must not be
    // silently treated as empty stats or deduct from usage.
    #[test]
    fn ds23_malformed_or_negative_xray_stats_rejected() {
        for (tag, stdout) in [
            ("garbage", "not json at all"),
            ("nostat", r#"{"other":[]}"#),
            (
                "negative",
                r#"{"stat":[{"name":"user>>>guest>>>traffic>>>uplink","value":-500}]}"#,
            ),
            (
                "float",
                r#"{"stat":[{"name":"user>>>guest>>>traffic>>>uplink","value":1.5}]}"#,
            ),
        ] {
            let root = tempdir(tag);
            write(
                &root,
                "etc/ddr/users.d/xray__vless-in.json",
                r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"","quota_gb":1,"used_up":1000,"used_down":0,"last_up":1000,"last_down":0,"period":"2026-12"}]}"#,
            );
            let mut exec =
                crate::apply::RecordExecutor::new().respond("xray api statsquery", stdout);
            let (notes, _, _, _, _) = user_guard_eval(
                &root,
                &mut exec,
                true,
                1_700_000_000,
                Some("2026-12"),
                Some("12:00"),
                None,
                None,
            )
            .unwrap();
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("stats") && n.contains("invalid")),
                "{tag}: malformed stats not reported: {notes:?}"
            );
            let reg: Value =
                serde_json::from_str(&read(&root, "etc/ddr/users.d/xray__vless-in.json")).unwrap();
            assert_eq!(
                reg["users"][0]["used_up"].as_i64(),
                Some(1000),
                "{tag}: usage deducted/changed by malformed stats"
            );
            let _ = fs::remove_dir_all(&root);
        }
        // Fixture path: negative counter likewise rejected.
        let root = tempdir("fixture-negative");
        write(
            &root,
            "etc/ddr/users.d/xray__vless-in.json",
            r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"guest","email":"guest","blocked":"","quota_gb":1,"used_up":1000,"used_down":0,"last_up":1000,"last_down":0,"period":"2026-12"}]}"#,
        );
        let fixture = root.join("stats.json");
        fs::write(&fixture, r#"{"guest":{"up":-500,"down":0}}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let (notes, _, _, _, _) = user_guard_eval(
            &root,
            &mut exec,
            false,
            1_700_000_000,
            Some("2026-12"),
            Some("12:00"),
            Some(&fixture),
            None,
        )
        .unwrap();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("stats") && n.contains("invalid")),
            "fixture: {notes:?}"
        );
        let reg: Value =
            serde_json::from_str(&read(&root, "etc/ddr/users.d/xray__vless-in.json")).unwrap();
        assert_eq!(reg["users"][0]["used_up"].as_i64(), Some(1000));
        let _ = fs::remove_dir_all(&root);
    }

    // 5: fold must surface persisted cumulative for users absent
    // from the snapshot (same period), not 0.
    #[test]
    fn ds23_hy2_fold_surfaces_absent_persisted_user() {
        let root = tempdir("hy2-absent");
        let dir = root.join(OPT_STATE_REL);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("hy2-traffic.json"),
            r#"{"alice":{"up":900,"down":100,"last_up":900,"last_down":100,"month":"2026-12","dir":"tx-up"}}"#,
        )
        .unwrap();
        let snap: BTreeMap<String, (i64, i64)> =
            [("bob".to_string(), (10, 20))].into_iter().collect();
        let out = hy2_cumulative_fold(&root, &snap, "2026-12").unwrap();
        assert_eq!(out.get("alice"), Some(&(900, 100)), "{out:?}");
        assert_eq!(out.get("bob"), Some(&(10, 20)), "{out:?}");
        // Prior-period persisted entry reads as 0 this period.
        let out = hy2_cumulative_fold(&root, &snap, "2027-01").unwrap();
        assert_eq!(out.get("alice"), Some(&(0, 0)), "{out:?}");
        let _ = fs::remove_dir_all(&root);
    }

    // 6: non-object per-user counters are malformed, not (0,0).
    #[test]
    fn ds23_hy2_non_object_counters_rejected() {
        let root = tempdir("hy2-nonobject");
        let mut exec = crate::apply::RecordExecutor::new();
        for body in [
            r#"{"alice":"x"}"#,
            r#"{"alice":[1,2]}"#,
            r#"{"alice":5}"#,
            r#"{"alice":null}"#,
        ] {
            let fixture = root.join("stats.json");
            fs::write(&fixture, body).unwrap();
            assert!(
                hy2_stats_snapshot(&root, &mut exec, false, Some(&fixture)).is_err(),
                "non-object counters accepted: {body}"
            );
        }
        // Missing rx/tx keys keep the existing default-0 semantics.
        let fixture = root.join("stats.json");
        fs::write(&fixture, r#"{"alice":{"rx":7}}"#).unwrap();
        let out = hy2_stats_snapshot(&root, &mut exec, false, Some(&fixture)).unwrap();
        assert_eq!(out.get("alice"), Some(&(0, 7)), "rx is down (P4)");
        let _ = fs::remove_dir_all(&root);
    }

    // 7: autoupdate OFF / rollback failures are reported, never
    // claimed as OFF / rolled back.
    struct AlpineSabotageExec {
        periodic: PathBuf,
        log: Vec<String>,
    }
    impl Executor for AlpineSabotageExec {
        fn run_stdin(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<String> {
            self.log.push(argv.join(" "));
            if argv.first() == Some(&"rc-update") {
                // Replace the periodic script with a directory so
                // the rollback remove_file fails; cron unverifiable.
                let _ = fs::remove_file(&self.periodic);
                fs::create_dir_all(&self.periodic).unwrap();
                return Err(invalid_data("no crond"));
            }
            Ok(String::new())
        }
        fn run_status(&mut self, argv: &[&str], _stdin: &[u8]) -> io::Result<(bool, String)> {
            self.log.push(argv.join(" "));
            Ok((false, String::new()))
        }
        fn log(&self) -> Vec<String> {
            self.log.clone()
        }
    }

    #[test]
    fn ds23_autoupdate_off_failures_not_claimed_off() {
        // RHEL live: systemctl disable fails.
        let root = tempdir("au-rhel-off");
        let mut exec = crate::apply::RecordExecutor::new()
            .fail_on("systemctl disable --now dnf-automatic.timer", "boom");
        let err = autoupdate_set(&root, &mut exec, true, Distro::Rhel, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("FAILED"), "{err}");
        assert!(!err.contains("updates OFF"), "{err}");
        // RHEL offline: cannot confirm OFF.
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = autoupdate_set(&root, &mut exec, false, Distro::Rhel, false).unwrap();
        assert!(
            !notes.join(" ").contains("security updates OFF"),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&root);

        // Debian OFF: config path is a directory, removal fails.
        let root = tempdir("au-debian-off");
        fs::create_dir_all(root.join(AUTOUPDATE_APT_REL)).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let err = autoupdate_set(&root, &mut exec, false, Distro::Debian, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("FAILED"), "{err}");
        let _ = fs::remove_dir_all(&root);

        // Alpine OFF: periodic path is a directory.
        let root = tempdir("au-alpine-off");
        fs::create_dir_all(root.join(AUTOUPDATE_PERIODIC_REL)).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let err = autoupdate_set(&root, &mut exec, false, Distro::Alpine, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("FAILED"), "{err}");
        let _ = fs::remove_dir_all(&root);

        // Alpine ON rollback: cron unverifiable and rollback
        // removal fails -> must say rollback FAILED / not rolled back.
        let root = tempdir("au-alpine-rollback");
        let mut exec = AlpineSabotageExec {
            periodic: root.join(AUTOUPDATE_PERIODIC_REL),
            log: Vec::new(),
        };
        let err = autoupdate_set(&root, &mut exec, true, Distro::Alpine, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("rollback FAILED") || err.contains("NOT rolled back"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // 8: malformed window (leading +) is never inside.
    #[test]
    fn ds23_window_plus_sign_malformed() {
        assert!(!window_contains("+9:00-17:00", "08:00"));
        assert!(!window_contains("09:00-17:00", "+8:00"));
        assert!(!window_contains("09:00-+7:00", "10:00"));
        assert!(window_contains("09:00-17:00", "10:00"));
        assert!(!window_contains("09:00-17:00", "08:00"));
        assert!(window_contains("22:00-06:00", "23:30"));
    }
}

#[cfg(test)]
mod ds24_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds24-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn ds24_expected_sockets_string_range_and_ss_udp() {
        let root = tempdir("sockets");
        write(
            &root,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"ss-in","protocol":"shadowsocks","port":"8388, 9000-9002"}]}"#,
        );
        let got = expected_sockets(&root);
        for p in [8388u16, 9000, 9001, 9002] {
            for proto in ["tcp", "udp"] {
                assert!(
                    got.contains(&("xray".into(), proto.into(), p)),
                    "missing {p}/{proto} in {got:?}"
                );
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds24_manual_stopped_stop_failure_reported() {
        let root = tempdir("ghost");
        write(&root, "etc/ddr/.desired_state", "MANUAL_STOPPED\n");
        write(
            &root,
            "etc/systemd/system/xray.service",
            "# Managed by A-Box\n[Unit]\n",
        );
        let mut exec = crate::apply::RecordExecutor::new().fail_on("systemctl stop xray", "boom");
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        let joined = notes.join(" ");
        assert!(joined.contains("FAILED"), "{notes:?}");
        assert!(!joined.contains("stopped ghost"), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds24_restart_state_write_failure_reported() {
        let root = tempdir("restart-state");
        write(
            &root,
            "etc/systemd/system/xray.service",
            "# Managed by A-Box\n[Unit]\n",
        );
        let dir = root.join(OPT_STATE_REL);
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", dir.join(".probe-restarts.json")).unwrap();
        let mut exec =
            crate::apply::RecordExecutor::new().respond("systemctl is-active", "inactive\n");
        let notes = probe_tick(&root, &mut exec, true, true).unwrap();
        let joined = notes.join(" ");
        assert!(
            joined.contains("restart") && joined.contains("FAILED") && joined.contains("state"),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds24_traffic_orphan_blocked_desired_reconciled() {
        let root = tempdir("orphan");
        write(&root, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=100\n");
        write(&root, "etc/ddr/.desired_state", "TRAFFIC_BLOCKED\n");
        let fixture = root.join("traffic.json");
        fs::write(&fixture, r#"{"used_gb": 1.0}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let notes =
            traffic_tick(&root, &mut exec, false, 1_797_292_800, true, Some(&fixture)).unwrap();
        assert!(
            !root.join("etc/ddr/.desired_state").exists(),
            "orphan TRAFFIC_BLOCKED kept: {notes:?}"
        );
        assert!(notes.join(" ").contains("TRAFFIC_BLOCKED"), "{notes:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds24_geo_restart_gates_and_continues_on_failure() {
        // Foreign unit + config: never restarted.
        let root = tempdir("geo-foreign");
        write(&root, "usr/local/etc/xray/config.json", "{}");
        write(
            &root,
            "etc/systemd/system/xray.service",
            "[Unit]\nforeign\n",
        );
        let mut exec =
            crate::apply::RecordExecutor::new().respond("systemctl is-active", "active\n");
        let (notes, failures) = geo_restart_cores(&root, &mut exec, crate::schema::Init::Systemd);
        assert!(failures.is_empty(), "{notes:?}");
        assert!(
            !crate::apply::Executor::log(&exec)
                .iter()
                .any(|l| l.contains("restart")),
            "{:?}",
            crate::apply::Executor::log(&exec)
        );
        // MANUAL_STOPPED: owned+active cores are not resurrected.
        write(&root, "etc/ddr/.desired_state", "MANUAL_STOPPED\n");
        write(
            &root,
            "etc/systemd/system/xray.service",
            "# Managed by A-Box\n[Unit]\n",
        );
        let mut exec =
            crate::apply::RecordExecutor::new().respond("systemctl is-active", "active\n");
        let (notes, failures) = geo_restart_cores(&root, &mut exec, crate::schema::Init::Systemd);
        assert!(
            failures.is_empty() && notes.join(" ").contains("MANUAL_STOPPED"),
            "{notes:?}"
        );
        assert!(
            !crate::apply::Executor::log(&exec)
                .iter()
                .any(|l| l.contains("restart")),
            "{:?}",
            crate::apply::Executor::log(&exec)
        );
        let _ = fs::remove_dir_all(&root);

        // First core restart fails: remaining cores still tried,
        // failure collected (pending-marker retry in geo_tick).
        let root = tempdir("geo-continue");
        for (rel, unit) in [
            ("usr/local/etc/xray/config.json", "xray"),
            ("etc/sing-box/config.json", "sing-box"),
        ] {
            write(&root, rel, "{}");
            write(
                &root,
                &format!("etc/systemd/system/{unit}.service"),
                "# Managed by A-Box\n[Unit]\n",
            );
        }
        let mut exec = crate::apply::RecordExecutor::new()
            .respond("systemctl is-active", "active\n")
            .fail_on("systemctl restart xray", "boom");
        let (notes, failures) = geo_restart_cores(&root, &mut exec, crate::schema::Init::Systemd);
        assert_eq!(failures, vec!["xray".to_string()], "{notes:?}");
        assert!(
            notes.join(" ").contains("sing-box restarted"),
            "later core not restarted after xray failure: {notes:?}"
        );
        // Inactive owned core: skipped, not started.
        let mut exec =
            crate::apply::RecordExecutor::new().respond("systemctl is-active", "inactive\n");
        let (notes, failures) = geo_restart_cores(&root, &mut exec, crate::schema::Init::Systemd);
        assert!(failures.is_empty(), "{notes:?}");
        assert!(
            !crate::apply::Executor::log(&exec)
                .iter()
                .any(|l| l.contains("restart")),
            "{:?}",
            crate::apply::Executor::log(&exec)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds24_argo_link_write_failure_blocks_subscription() {
        let root = tempdir("argo-link");
        write(
            &root,
            "etc/ddr/.argo-state",
            "mode=temp\nuuid=11111111-1111-4111-8111-111111111111\nvmess_port=10001\nvless_port=10002\nvmess_domain=old-lake-1111.trycloudflare.com\nvless_domain=old-lake-2222.trycloudflare.com\n",
        );
        let state = root.join("etc/ddr/.argo-state");
        let f = fs::File::options().write(true).open(&state).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
            .unwrap();
        drop(f);
        write(
            &root,
            "etc/ddr/argo-vmess.log",
            "2026-12-14T00:00:00Z INF https://new-lake-3333.trycloudflare.com\n",
        );
        fs::create_dir_all(root.join("etc/ddr/standalone-links.d")).unwrap();
        std::os::unix::fs::symlink(
            "/etc/hostname",
            root.join("etc/ddr/standalone-links.d/argo.link"),
        )
        .unwrap();
        let mut exec = crate::apply::RecordExecutor::new().respond("curl", "200");
        let notes = refresh_argo_temp_domains(&root, &mut exec, true);
        let joined = notes.join(" ");
        assert!(
            joined.contains("argo link") && joined.contains("FAILED"),
            "{notes:?}"
        );
        assert!(
            !joined.contains("subscription refreshed")
                && !joined.contains("subscription refresh skipped"),
            "subscription must not publish stale argo link: {notes:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod ds21_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f fixture\n";
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds21-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn mode(root: &Path, rel: &str, m: u32) {
        fs::set_permissions(root.join(rel), fs::Permissions::from_mode(m)).unwrap();
    }
    fn plant_key(root: &Path, home_rel: &str) {
        write(root, &format!("{home_rel}/.ssh/authorized_keys"), KEY);
        mode(root, home_rel, 0o755);
        mode(root, &format!("{home_rel}/.ssh"), 0o700);
        mode(root, &format!("{home_rel}/.ssh/authorized_keys"), 0o600);
    }
    fn plant_trial(root: &Path, file_abs: &str, absent: bool, snapshot: Option<&str>) {
        write(
            root,
            "etc/ddr/optbatch/trial.json",
            &format!(
                "{{\"label\":\"t\",\"file\":\"{file_abs}\",\"mode\":\"600\",\"absent\":{absent},\"deadline\":1600000000}}\n"
            ),
        );
        if let Some(s) = snapshot {
            write(root, "etc/ddr/optbatch/trial-snapshot", s);
        }
    }

    #[test]
    fn ds21_alpine_crontabs_read_error_not_overwritten() {
        let root = tempdir("alpine-readerr");
        write(&root, "etc/alpine-release", "3.20\n");
        let p = root.join("etc/crontabs/root");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let orig: &[u8] = b"0 3 * * * foreign-job \xff\xfe\n";
        fs::write(&p, orig).unwrap();
        let err = install_trial_timer(&root, &mut crate::apply::RecordExecutor::new(), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("crontabs"), "{err}");
        assert_eq!(fs::read(&p).unwrap(), orig, "shared crontab overwritten");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_alpine_marker_without_command_repaired() {
        for (tag, existing) in [
            ("marker-only", "# Managed by A-Box (trial rollback timer)\n0 3 * * * foreign\n"),
            (
                "corrupt-cmd",
                "# Managed by A-Box (trial rollback timer)\n0 3 * * * /usr/local/bin/abox-rs guard trial-check --root / --live\n0 4 * * * foreign\n",
            ),
        ] {
            let root = tempdir(tag);
            write(&root, "etc/alpine-release", "3.20\n");
            write(&root, "etc/crontabs/root", existing);
            install_trial_timer(&root, &mut crate::apply::RecordExecutor::new(), false).unwrap();
            let body = fs::read_to_string(root.join("etc/crontabs/root")).unwrap();
            let canonical = "* * * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard trial-check --root / --live >/dev/null 2>&1";
            assert_eq!(
                body.lines().filter(|l| *l == canonical).count(),
                1,
                "{tag}: {body}"
            );
            assert!(body.contains("foreign"), "{tag}: {body}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn ds21_trial_begin_snapshots_after_expired_rollback() {
        let root = tempdir("begin-after-rollback");
        // Expired trial whose snapshot is the original file; the
        // target is currently absent (deleted during the trial).
        plant_trial(
            &root,
            "/etc/ssh/sshd_config.d/00-a-box-key-only.conf",
            false,
            Some("orig\n"),
        );
        let mut exec = crate::apply::RecordExecutor::new();
        trial_begin(
            &root,
            &mut exec,
            false,
            1_700_000_000,
            "next",
            "/etc/ssh/sshd_config.d/00-a-box-key-only.conf",
            10,
        )
        .unwrap();
        // Rolling back the NEW trial must restore "orig" (the state
        // after the expired rollback), not delete it as absent.
        trial_rollback_now(&root, &mut exec, false, 1_700_000_000).unwrap();
        let drop = root.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf");
        assert_eq!(fs::read_to_string(&drop).unwrap(), "orig\n");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_absent_rollback_remove_failure_keeps_state() {
        let root = tempdir("absent-remove-fail");
        plant_trial(
            &root,
            "/etc/ssh/sshd_config.d/00-a-box-key-only.conf",
            true,
            None,
        );
        // Target became a directory: remove_file must fail loudly.
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf")).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        assert!(trial_check(&root, &mut exec, false, 1_700_000_000).is_err());
        assert!(
            root.join("etc/ddr/optbatch/trial.json").exists(),
            "trial state cleared despite failed rollback delete"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_sshd_reload_failure_keeps_trial_state_and_timer() {
        let root = tempdir("reload-fail");
        plant_trial(
            &root,
            "/etc/ssh/sshd_config.d/00-a-box-key-only.conf",
            false,
            Some("orig\n"),
        );
        write(
            &root,
            "etc/ssh/sshd_config.d/00-a-box-key-only.conf",
            "PasswordAuthentication no\n",
        );
        write(
            &root,
            "etc/cron.d/abox-ssh-trial",
            "# Managed by A-Box (trial rollback timer)\n* * * * * root /usr/local/bin/abox-rs guard trial-check --root / --live >/dev/null 2>&1\n",
        );
        let mut exec = crate::apply::RecordExecutor::new().fail_on("sshd -t", "bad config");
        let err = trial_check(&root, &mut exec, true, 1_700_000_000)
            .unwrap_err()
            .to_string();
        assert!(err.contains("sshd"), "{err}");
        // File restored, but state/snapshot/timer retained for retry.
        assert_eq!(
            fs::read_to_string(root.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf")).unwrap(),
            "orig\n"
        );
        for rel in [
            "etc/ddr/optbatch/trial.json",
            "etc/ddr/optbatch/trial-snapshot",
            "etc/cron.d/abox-ssh-trial",
        ] {
            assert!(root.join(rel).exists(), "{rel} cleared on reload failure");
        }
        // Retry once sshd is healthy: succeeds and clears everything.
        let mut exec = crate::apply::RecordExecutor::new();
        trial_check(&root, &mut exec, true, 1_700_000_060).unwrap();
        for rel in [
            "etc/ddr/optbatch/trial.json",
            "etc/ddr/optbatch/trial-snapshot",
            "etc/cron.d/abox-ssh-trial",
        ] {
            assert!(!root.join(rel).exists(), "{rel} not cleared after retry");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_nologin_or_absent_user_not_fallback_counted() {
        // ubuntu exists in passwd but cannot log in: its key must
        // not be counted via the fallback path.
        let root = tempdir("nologin");
        write(
            &root,
            "etc/passwd",
            "root:x:0:0:root:/root:/usr/sbin/nologin\nubuntu:x:1000:1000::/home/ubuntu:/usr/sbin/nologin\nalice:x:1001:1001::/home/alice:/bin/bash\n",
        );
        plant_key(&root, "home/ubuntu");
        plant_key(&root, "root");
        assert_eq!(ssh_valid_key_users(&root), Vec::<String>::new());
        let _ = fs::remove_dir_all(&root);
        // passwd readable, root/ubuntu absent entirely: stray keys
        // under their default homes do not count.
        let root = tempdir("absent-user");
        write(
            &root,
            "etc/passwd",
            "alice:x:1001:1001::/home/alice:/bin/bash\n",
        );
        plant_key(&root, "home/ubuntu");
        plant_key(&root, "root");
        assert_eq!(ssh_valid_key_users(&root), Vec::<String>::new());
        // alice with a key does count (positive control).
        plant_key(&root, "home/alice");
        assert_eq!(ssh_valid_key_users(&root), vec!["alice".to_string()]);
        let _ = fs::remove_dir_all(&root);
        // passwd absent (sandbox fixture): root fallback preserved.
        let root = tempdir("no-passwd");
        plant_key(&root, "root");
        assert_eq!(ssh_valid_key_users(&root), vec!["root".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_cert_authority_and_unknown_options_rejected() {
        let blob = KEY.split_whitespace().nth(1).unwrap();
        assert!(valid_authorized_key_line(KEY.trim()));
        assert!(!valid_authorized_key_line(&format!(
            "cert-authority ssh-ed25519 {blob} ca"
        )));
        assert!(!valid_authorized_key_line(&format!(
            "bogus-option ssh-ed25519 {blob} x"
        )));
        assert!(!valid_authorized_key_line(&format!(
            "command=\"id\" ssh-ed25519 {blob} x"
        )));
        assert!(!valid_authorized_key_line(&format!(
            "from=\"10.0.0.0/8\" ssh-ed25519 {blob} x"
        )));
        // Known login-preserving flag options still count.
        assert!(valid_authorized_key_line(&format!(
            "restrict,pty ssh-ed25519 {blob} x"
        )));
    }

    #[test]
    fn ds21_home_group_writable_rejected() {
        let root = tempdir("home-gw");
        plant_key(&root, "root");
        mode(&root, "root", 0o775); // group-writable home: StrictModes refuses
        assert_eq!(ssh_valid_key_users(&root), Vec::<String>::new());
        mode(&root, "root", 0o755);
        assert_eq!(ssh_valid_key_users(&root), vec!["root".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds21_pubkey_disabled_effective_config_rolls_back() {
        for (tag, eff, should_pass) in [
            (
                "pubkey-no",
                "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication no\npermitrootlogin yes\n",
                false,
            ),
            (
                "authmethods-and",
                "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin yes\nauthenticationmethods publickey,password\n",
                false,
            ),
            (
                "pubkey-yes",
                "passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin yes\nauthenticationmethods any\n",
                true,
            ),
            (
                // S5: OpenSSH <8.7 reports/writes the old name.
                "old-openssh",
                "passwordauthentication no\nchallengeresponseauthentication no\npubkeyauthentication yes\npermitrootlogin yes\n",
                true,
            ),
        ] {
            let root = tempdir(tag);
            plant_key(&root, "root");
            let mut exec = crate::apply::RecordExecutor::new().respond("sshd -T", eff);
            let res = ssh_key_only_trial(&root, &mut exec, true, 1_700_000_000);
            let drop = root.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf");
            if should_pass {
                res.unwrap();
                let body = fs::read_to_string(&drop).unwrap();
                assert!(body.contains("PubkeyAuthentication yes"), "{body}");
                // S5: directive spelling matches the probed sshd.
                if tag == "old-openssh" {
                    assert!(
                        body.contains("ChallengeResponseAuthentication no"),
                        "{body}"
                    );
                    assert!(!body.contains("KbdInteractive"), "{body}");
                } else {
                    assert!(
                        body.contains("KbdInteractiveAuthentication no"),
                        "{body}"
                    );
                }
            } else {
                assert!(res.is_err(), "{tag} must refuse/roll back");
                assert!(!drop.exists(), "{tag}: drop-in left in place");
                assert!(
                    !root.join("etc/ddr/optbatch/trial.json").exists(),
                    "{tag}: trial state left pending after rollback"
                );
            }
            let _ = fs::remove_dir_all(&root);
        }
    }
}

#[cfg(test)]
mod ds21_strict_modes_tests {
    use super::strict_modes_path_ok;
    #[test]
    fn ds21_strict_modes_owner_and_group_write() {
        // Production: owner must be the user or root, no group/other write.
        assert!(strict_modes_path_ok(0o755, 1000, 1000, true));
        assert!(strict_modes_path_ok(0o700, 0, 1000, true));
        assert!(!strict_modes_path_ok(0o755, 1001, 1000, true));
        assert!(!strict_modes_path_ok(0o775, 1000, 1000, true));
        assert!(!strict_modes_path_ok(0o757, 1000, 1000, true));
        // Sandbox: ownership is the fixture runner's, mode still judged.
        assert!(strict_modes_path_ok(0o755, 1001, 1000, false));
        assert!(!strict_modes_path_ok(0o775, 1001, 1000, false));
    }
}

#[cfg(test)]
mod neon_v209_tests {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-v209-bg-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    #[test]
    fn m16_expected_sockets_standalone_ss_and_network_limits() {
        let r = root("socks");
        write(
            &r,
            "etc/shadowsocks/config.json",
            r#"{"server_port":"8443","mode":"tcp_only"}"#,
        );
        write(
            &r,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"shadowsocks","tag":"ss","listen_port":9000,"network":"tcp"},{"type":"snell","tag":"sn","listen_port":9001}]}"#,
        );
        write(
            &r,
            "usr/local/etc/xray/config.json",
            r#"{"inbounds":[{"tag":"ss-in","protocol":"shadowsocks","port":9002,"settings":{"network":"udp"}}]}"#,
        );
        let got = expected_sockets(&r);
        assert!(
            got.contains(&("shadowsocks".into(), "tcp".into(), 8443)),
            "{got:?}"
        );
        assert!(
            !got.contains(&("shadowsocks".into(), "udp".into(), 8443)),
            "{got:?}"
        );
        assert!(
            !got.contains(&("sing-box".into(), "udp".into(), 9000)),
            "{got:?}"
        );
        assert!(
            got.contains(&("sing-box".into(), "udp".into(), 9001)),
            "{got:?}"
        );
        assert!(
            got.contains(&("xray".into(), "udp".into(), 9002)),
            "{got:?}"
        );
        assert!(
            !got.contains(&("xray".into(), "tcp".into(), 9002)),
            "{got:?}"
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn m16_wgcf_checksums_strict_and_digest_malformed() {
        let asset = "wgcf_2.2.22_linux_amd64";
        let hex = "a".repeat(64);
        let rel = |digest: &str| {
            format!(
                r#"{{"draft":false,"prerelease":false,"tag_name":"v2.2.22","assets":[{{"name":"{asset}"{digest}}}]}}"#
            )
        };
        // malformed API digest: error, no fallback
        assert!(wgcf_release_digest(
            &rel(r#","digest":"sha256:zz""#),
            "amd64",
            None,
            Some(&format!("{hex}  {asset}\n"))
        )
        .is_err());
        // extra field / bad hex line for asset poison table
        assert!(wgcf_release_digest(
            &rel(""),
            "amd64",
            None,
            Some(&format!("{hex}  {asset} extra\n"))
        )
        .is_err());
        assert!(wgcf_release_digest(
            &rel(""),
            "amd64",
            None,
            Some(&format!("zz  {asset}\n{hex}  {asset}\n"))
        )
        .is_err());
        assert!(
            wgcf_release_digest(&rel(""), "amd64", None, Some(&format!("{hex}  {asset}\n")))
                .is_ok()
        );
    }
}

#[cfg(test)]
mod round3_guard {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-r3-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
        d
    }
    fn eval(r: &Path) -> UserGuardEval {
        let mut exec = crate::apply::RecordExecutor::new();
        user_guard_eval(
            r,
            &mut exec,
            false,
            1_700_000_000,
            Some("2026-12"),
            Some("12:00"),
            None,
            None,
        )
        .unwrap()
    }
    #[test]
    fn r3_1_non_object_row_no_panic_named_failure() {
        let r = root("row");
        fs::write(
            r.join("etc/ddr/users.d/xray__vless-in.json"),
            r#"{"core":"xray","tag":"vless-in","users":["x"]}"#,
        )
        .unwrap();
        let (_, _, _, _, failure) = eval(&r);
        assert!(failure.unwrap().contains("malformed user row"),);
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r3_2_encoded_tag_canonical_accepted() {
        let r = root("enc");
        fs::write(
            r.join("etc/ddr/users.d/xray__a%2Fb.json"),
            r#"{"core":"xray","tag":"a/b","protocol":"vless","users":[{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","email":"a/b/alice","expire_at":1,"period":"2026-12"}]}"#,
        )
        .unwrap();
        let (_, changed, newly, _, failure) = eval(&r);
        assert!(failure.is_none(), "{failure:?}");
        assert_eq!(changed, vec![("xray".into(), "a/b".into())]);
        assert_eq!(newly.len(), 1);
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r3_3_legacy_dash_name_rejected_not_committed() {
        let r = root("legacy");
        let p = r.join("etc/ddr/users.d/xray-vless-in.json");
        let body = r#"{"core":"xray","tag":"vless-in","users":[{"email":"vless-in/alice","expire_at":1,"period":"2026-12"}]}"#;
        fs::write(&p, body).unwrap();
        let (_, changed, _, markers, failure) = eval(&r);
        assert!(failure.unwrap().contains("xray__vless-in.json"));
        assert!(changed.is_empty() && markers.is_empty());
        assert_eq!(fs::read_to_string(&p).unwrap(), body);
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r3_4_i64_max_counters_saturate_quota_blocks() {
        let r = root("overflow");
        fs::write(
            r.join("etc/ddr/users.d/xray__vless-in.json"),
            format!(
                r#"{{"core":"xray","tag":"vless-in","protocol":"vless","users":[{{"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","email":"vless-in/alice","period":"2026-12","used_up":{},"used_down":1,"quota_gb":1}}]}}"#,
                i64::MAX
            ),
        )
        .unwrap();
        let (_, changed, newly, _, failure) = eval(&r);
        assert!(failure.is_none(), "{failure:?}");
        assert_eq!(changed.len(), 1);
        assert_eq!(newly.len(), 1);
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod round4_guard {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-r4-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|x| x.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
        d
    }
    #[test]
    fn r4_4_sync_unloadable_registry_not_committed_no_marker() {
        // name missing: guard row gate passes, sync
        // validate_registry_shape refuses. Guard must not
        // commit blocked or plant a marker sync can never clear.
        let r = root("unloadable");
        let p = r.join("etc/ddr/users.d/xray__vless-in.json");
        let body = r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"email":"vless-in/alice","uuid":"11111111-1111-1111-1111-111111111111","expire_at":1,"period":"2026-12"}]}"#;
        fs::write(&p, body).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let (_, changed, newly, markers, failure) = user_guard_eval(
            &r,
            &mut exec,
            false,
            1_700_000_000,
            Some("2026-12"),
            Some("12:00"),
            None,
            None,
        )
        .unwrap();
        assert!(failure.is_some(), "expected named failure");
        assert!(changed.is_empty() && newly.is_empty() && markers.is_empty());
        assert_eq!(fs::read_to_string(&p).unwrap(), body, "registry mutated");
        assert!(!r
            .join("etc/ddr/users.d/xray__vless-in.json.sync-pending")
            .exists());
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn r4_5_hy2_traffic_nonobject_entry_clean_err_not_panic() {
        for shape in [r#"{"alice":"x"}"#, r#"{"alice":1}"#, r#"{"alice":[]}"#] {
            let r = root("traffic");
            let dir = ensure_opt_dir(&r).unwrap();
            fs::write(dir.join("hy2-traffic.json"), shape).unwrap();
            let res = hy2_traffic_reset_user(&r, &["alice"]);
            assert!(res.is_err(), "{shape}: {res:?}");
            let _ = fs::remove_dir_all(&r);
        }
    }
    #[test]
    fn r4_6_link_sni_param_boundary() {
        let link = "vless://u@h:443?security=reality&xsni=old.example&sni=other.example#n";
        assert_eq!(link_sni_value(link).as_deref(), Some("other.example"));
        // No true sni param: xsni/fragment mentions do not count.
        assert_eq!(
            link_sni_value("vless://u@h:443?security=reality&xsni=old.example#sni=old.example"),
            None
        );
        // Replace touches only the true sni param.
        let out = replace_link_sni(
            "vless://u@h:443?xsni=old.example&sni=old.example#n",
            "old.example",
            "new.example",
        );
        assert_eq!(out, "vless://u@h:443?xsni=old.example&sni=new.example#n");
        // Normal generated shape unchanged.
        assert_eq!(
            link_sni_value("vless://u@h:443?security=reality&sni=old.example&fp=chrome#n")
                .as_deref(),
            Some("old.example")
        );
    }
}

#[cfg(test)]
mod p4_tests {
    use super::*;
    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-p4-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
        d
    }

    #[test]
    fn p4_hy2_direction_tx_is_up_rx_is_down() {
        let root = tempdir("dir");
        let fixture = root.join("hy2.json");
        fs::write(&fixture, r#"{"alice":{"tx":300,"rx":700}}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let snap = hy2_stats_snapshot(&root, &mut exec, false, Some(&fixture)).unwrap();
        assert_eq!(snap["alice"], (300, 700), "tx=up rx=down");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p4_hy2_legacy_cumulative_swapped_once() {
        let root = tempdir("legacy");
        let dir = ensure_opt_dir(&root).unwrap();
        // Pre-P4 entry: up holds rx total, down holds tx total.
        fs::write(
            dir.join("hy2-traffic.json"),
            r#"{"alice":{"up":700,"down":300,"last_up":700,"last_down":300,"month":"2027-01"}}"#,
        )
        .unwrap();
        let mut snap = BTreeMap::new();
        snap.insert("alice".to_string(), (350, 750)); // (tx, rx) now
        let out = hy2_cumulative_fold(&root, &snap, "2027-01").unwrap();
        assert_eq!(out["alice"], (350, 750));
        // Second fold must not swap again.
        let out = hy2_cumulative_fold(&root, &snap, "2027-01").unwrap();
        assert_eq!(out["alice"], (350, 750));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p4_hy2_quota_blocks_via_guard() {
        let root = tempdir("block");
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\nauth:\n  type: userpass\n  userpass:\n    alice: pw\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/ddr/users.d/hy2__hy2-in.json"),
            r#"{"core":"hy2","tag":"hy2-in","protocol":"hysteria2","users":[{"name":"alice","login":"alice","secret":"pw","uuid":"11111111-1111-4111-8111-111111111111","email":"hy2-in/alice","quota_gb":0.000000001,"blocked":"","disabled":false,"period":"2027-01","used_up":0,"used_down":0}]}"#,
        )
        .unwrap();
        let fixture = root.join("hy2.json");
        fs::write(&fixture, r#"{"alice":{"tx":2000,"rx":3000}}"#).unwrap();
        let mut exec = crate::apply::RecordExecutor::new();
        let notes = guard_tick(
            &root,
            &mut exec,
            false,
            1_800_000_000,
            true,
            Some("2027-01"),
            Some("12:00"),
            None,
            Some(&fixture),
        )
        .unwrap();
        let reg = fs::read_to_string(root.join("etc/ddr/users.d/hy2__hy2-in.json")).unwrap();
        assert!(reg.contains(r#""blocked": "quota""#), "{reg} {notes:?}");
        assert!(reg.contains(r#""used_up": 2000"#), "{reg}");
        assert!(reg.contains(r#""used_down": 3000"#), "{reg}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn p4_online_parsers_and_rmu_counts() {
        assert_eq!(parse_hy2_online(r#"{"alice":2}"#).unwrap()["alice"], 2);
        assert!(parse_hy2_online(r#"{"alice":-1}"#).is_err());
        let m = parse_xray_online(
            r#"{"users":[{"email":"vless-in/a","ips":[{"ip":"1.2.3.4","lastSeen":1},{"ip":"1.2.3.4"},{"ip":"127.0.0.1"},{"ip":"::1"},{"ip":"5.6.7.8"}]}]}"#,
        );
        assert_eq!(m["vless-in/a"], vec!["1.2.3.4", "5.6.7.8"]);
        assert!(parse_xray_online("rpc error: NotFound").is_empty());
        assert!(parse_xray_online("{}").is_empty());
        let m = parse_xray_online(
            r#"{"stat":[{"name":"user>>>vless-in/a>>>online","value":"2"},{"name":"user>>>vless-in/b>>>online","value":"0"}]}"#,
        );
        assert!(m.contains_key("vless-in/a") && !m.contains_key("vless-in/b"));
        assert_eq!(
            parse_rmu_counts("Removed 1 user(s) from inbound\nAdded 0"),
            (Some(1), Some(0))
        );
        assert_eq!(parse_rmu_counts(""), (None, None));
    }
}
