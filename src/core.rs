//! Phase4 leg2: core download/install + config generation + subscription
//! links. Self-contained except `crate::tx` (Tx, sha256_hex) and
//! `crate::apply::Executor`. Dependencies stay serde_json + libc.
//!
//! Wired into main.rs as `mod core;` (no dead-code allowance).
//!
//! Entry points:
//! - `asset_spec(core, version, arch)` -> validated GitHub release asset
//!   (URL + archive kind + whitelisted member). Version is strict
//!   `x.y.z` (optional `v`, hysteria also `app/v`); anything else is
//!   rejected before it can reach a URL or argv.
//! - `download(exec, &spec, dest)` -> curl via Executor argv (no shell).
//! - `install_core(root, &spec, archive, expected_sha256)` -> sha256
//!   check, whitelisted-member extraction via system unzip/tar, ELF
//!   sanity, then one Tx: previous binary retained under
//!   `etc/ddr/core-history/<core>/<old-sha16>/binary`, new binary
//!   atomically written to `usr/local/bin/<bin>` mode 0755.
//! - `DeploySpec::from_manifest(&manifest)` + `Secrets` (fill_missing
//!   generates uuid / SS2022 password / short_id from /dev/urandom;
//!   reality keys must be supplied by the caller, e.g. `xray x25519`).
//! - Pure generators `xray_config` / `singbox_config` (serde_json::Value),
//!   `hysteria_yaml` (String), `shadowsocks_config` (Value),
//!   `subscription_links` (Vec<String>). The `_with_pin` variants take
//!   the hy2 self-signed cert's pinSHA256 and emit
//!   `sni=localhost&insecure=1&pinSHA256=<colon-hex>` (Bash
//!   `hy2_standalone_url`); a malformed pin is refused, never emitted.
//! - hy2 self-signed cert provisioning (`ensure_hy2_self_signed_cert`
//!   / `provision_hy2_self_signed_cert`, cert.rs at Bash
//!   `generate_self_signed_cert_atomically` parity) for
//!   `etc/hysteria/server.key` + `server.crt`, the paths every hy2
//!   config here points at. A trusted/ACME hy2_domain on a native
//!   core provisions nothing and links carry no pin.
//! - `apply_configs(root, &spec, &mut secrets)` -> fills missing
//!   secrets, ensures the hy2 self-signed pair when the mode serves
//!   hy2 without a trusted domain, writes the config set for
//!   core/mode plus `etc/ddr/subscribe/uri-list.txt` (pin embedded) in one
//!   Tx (all mode 0600: configs and links embed secrets). Generated
//!   secrets persist to `etc/ddr/.env` (0600, Bash write_env keys) in the same
//!   Tx so a re-run does not rotate them; load them back with
//!   `load_secrets(root)`. Test-only since the integration pass:
//!   production deploy is main::deploy_converge, a superset that
//!   also writes state files, cn-block artifacts and units in the
//!   same Tx; wiring this narrower path back in would duplicate
//!   that Tx and drop those legs. Kept under cfg(test) so the
//!   integration tests keep exercising the config-write set.
//!
//! Out of scope here: geoip/geosite .dat deployment (xray/hysteria
//! cn_block routing needs the dat files beside the binary or
//! XRAY_LOCATION_ASSET), hy2 ACME issuance (trusted-domain branch),
//! shadowsocks cn_block ACL file (ssserver takes it via --acl, not
//! config), service restart. Callers that bypass `apply_configs`
//! (deploy_atomic in main.rs, subscription rebuild in toolbox.rs)
//! call `ensure_hy2_self_signed_cert` and pass the pin to the
//! `_with_pin` generators, so no hy2 link keeps the legacy
//! pin-less `insecure=1` form.

use crate::apply::Executor;
use crate::tx::{self, Tx};

/// Single crate-root cert instance (leg3 dedup, 2026-12-13); the
/// former #[path] duplicate compiled cert.rs (and its nested
/// ed25519.rs) twice. Test harnesses that mount core.rs declare
/// the crate-root cert module too.
pub(crate) use crate::cert;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAX_ARCHIVE_BYTES: u64 = 512 << 20;
const MAX_BINARY_BYTES: u64 = 256 << 20;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

// ---------------------------------------------------------------- cores

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CoreKind {
    Xray,
    SingBox,
    Hysteria,
    Shadowsocks,
}

impl CoreKind {
    pub fn parse(name: &str) -> io::Result<CoreKind> {
        match name {
            "xray" => Ok(CoreKind::Xray),
            "sing-box" | "singbox" => Ok(CoreKind::SingBox),
            "hysteria" | "hy2" => Ok(CoreKind::Hysteria),
            "shadowsocks" | "ssserver" | "ss" => Ok(CoreKind::Shadowsocks),
            other => Err(invalid(format!("unknown core {other}"))),
        }
    }
    /// Canonical name (history dir, reports).
    pub fn name(self) -> &'static str {
        match self {
            CoreKind::Xray => "xray",
            CoreKind::SingBox => "sing-box",
            CoreKind::Hysteria => "hysteria",
            CoreKind::Shadowsocks => "shadowsocks",
        }
    }
    /// Binary file name under usr/local/bin (matches apply.rs units).
    pub fn bin_name(self) -> &'static str {
        match self {
            CoreKind::Xray => "xray",
            CoreKind::SingBox => "sing-box",
            CoreKind::Hysteria => "hysteria",
            CoreKind::Shadowsocks => "ssserver",
        }
    }
    /// Config path relative to root (matches apply.rs service units).
    pub fn config_rel(self) -> &'static str {
        match self {
            CoreKind::Xray => "usr/local/etc/xray/config.json",
            CoreKind::SingBox => "etc/sing-box/config.json",
            CoreKind::Hysteria => "etc/hysteria/config.yaml",
            CoreKind::Shadowsocks => "etc/shadowsocks/config.json",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn parse(name: &str) -> io::Result<Arch> {
        match name {
            "x86_64" | "amd64" => Ok(Arch::X86_64),
            "aarch64" | "arm64" => Ok(Arch::Aarch64),
            other => Err(invalid(format!("unsupported arch {other}"))),
        }
    }
    pub fn detect() -> io::Result<Arch> {
        Arch::parse(std::env::consts::ARCH)
    }
}

/// Host libc: shadowsocks-rust publishes gnu and musl builds; a gnu
/// binary does not run on Alpine/musl (and vice versa is wasteful).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Libc {
    Gnu,
    Musl,
}

impl Libc {
    pub fn detect() -> Libc {
        if cfg!(target_env = "musl") {
            return Libc::Musl;
        }
        // Running a gnu-built abox-rs on a musl host (or vice versa):
        // the musl loader / Alpine os-release is the ground truth.
        if std::path::Path::new("/lib/ld-musl-x86_64.so.1").exists()
            || std::path::Path::new("/lib/ld-musl-aarch64.so.1").exists()
        {
            return Libc::Musl;
        }
        if let Ok(os) = crate::safe_open::read_capped_string(
            "/etc/os-release",
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            if os.lines().any(|l| l == "ID=alpine" || l == "ID=\"alpine\"") {
                return Libc::Musl;
            }
        }
        Libc::Gnu
    }
    fn triple(self) -> &'static str {
        match self {
            Libc::Gnu => "unknown-linux-gnu",
            Libc::Musl => "unknown-linux-musl",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArchiveKind {
    Zip,
    TarGz,
    TarXz,
    /// The asset itself is the binary (hysteria).
    Raw,
}

/// A validated release asset. Construct only via `asset_spec`.
#[derive(Clone, Debug)]
pub struct AssetSpec {
    pub core: CoreKind,
    /// Normalized bare version, e.g. "26.11.9".
    pub version: String,
    /// Release tag as published, e.g. "v26.11.9" / "app/v2.9.2".
    pub tag: String,
    pub asset_name: String,
    pub url: String,
    pub archive: ArchiveKind,
    /// The single archive member allowed to become the binary.
    /// None for Raw assets.
    pub member: Option<String>,
}

/// Strict version gate: optional core-specific prefix, then exactly
/// three dot-separated decimal components (1-5 digits each). This is
/// the injection barrier for URL/argv construction: no slash, dash,
/// shell or URL metacharacters can pass.
fn normalize_version(core: CoreKind, input: &str) -> io::Result<String> {
    let mut s = input;
    if core == CoreKind::Hysteria {
        s = s.strip_prefix("app/").unwrap_or(s);
    }
    let s = s.strip_prefix('v').unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    let ok = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        return Err(invalid(format!(
            "version {input:?} rejected: want x.y.z (optional v{})",
            if core == CoreKind::Hysteria {
                " or app/v"
            } else {
                ""
            }
        )));
    }
    Ok(s.to_string())
}

/// Build the GitHub release asset for a core/version/arch.
///
/// Asset naming (upstream release conventions):
/// - xray: XTLS/Xray-core, Xray-linux-64.zip / Xray-linux-arm64-v8a.zip,
///   member `xray`.
/// - sing-box: SagerNet/sing-box, sing-box-<ver>-linux-{amd64,arm64}.tar.gz,
///   member `sing-box-<ver>-linux-<arch>/sing-box`.
/// - hysteria: apernet/hysteria tag app/v<ver>, raw binary
///   hysteria-linux-{amd64,arm64} (tag slash percent-encoded in URL).
/// - shadowsocks: shadowsocks/shadowsocks-rust,
///   shadowsocks-v<ver>.{x86_64,aarch64}-unknown-linux-{gnu,musl}.tar.xz
///   (libc chosen by Libc::detect / asset_spec_libc),
///   member `ssserver`.
pub fn asset_spec(core: CoreKind, version: &str, arch: Arch) -> io::Result<AssetSpec> {
    asset_spec_libc(core, version, arch, Libc::detect())
}

pub fn asset_spec_libc(
    core: CoreKind,
    version: &str,
    arch: Arch,
    libc: Libc,
) -> io::Result<AssetSpec> {
    let ver = normalize_version(core, version)?;
    let (repo, tag, asset_name, archive, member) = match (core, arch) {
        (CoreKind::Xray, Arch::X86_64) => (
            "XTLS/Xray-core",
            format!("v{ver}"),
            "Xray-linux-64.zip".to_string(),
            ArchiveKind::Zip,
            Some("xray".to_string()),
        ),
        (CoreKind::Xray, Arch::Aarch64) => (
            "XTLS/Xray-core",
            format!("v{ver}"),
            "Xray-linux-arm64-v8a.zip".to_string(),
            ArchiveKind::Zip,
            Some("xray".to_string()),
        ),
        (CoreKind::SingBox, a) => {
            let a = if a == Arch::X86_64 { "amd64" } else { "arm64" };
            let suffix = if libc == Libc::Musl { "-musl" } else { "" };
            (
                "SagerNet/sing-box",
                format!("v{ver}"),
                format!("sing-box-{ver}-linux-{a}{suffix}.tar.gz"),
                ArchiveKind::TarGz,
                Some(format!("sing-box-{ver}-linux-{a}{suffix}/sing-box")),
            )
        }
        (CoreKind::Hysteria, a) => {
            let a = if a == Arch::X86_64 { "amd64" } else { "arm64" };
            (
                "apernet/hysteria",
                format!("app/v{ver}"),
                format!("hysteria-linux-{a}"),
                ArchiveKind::Raw,
                None,
            )
        }
        (CoreKind::Shadowsocks, a) => {
            let a = if a == Arch::X86_64 {
                "x86_64"
            } else {
                "aarch64"
            };
            (
                "shadowsocks/shadowsocks-rust",
                format!("v{ver}"),
                format!("shadowsocks-v{ver}.{a}-{}.tar.xz", libc.triple()),
                ArchiveKind::TarXz,
                Some("ssserver".to_string()),
            )
        }
    };
    let url = format!(
        "https://github.com/{repo}/releases/download/{}/{asset_name}",
        tag.replace('/', "%2F")
    );
    Ok(AssetSpec {
        core,
        version: ver,
        tag,
        asset_name,
        url,
        archive,
        member,
    })
}

/// Download the asset to `dest` via Executor argv (no shell anywhere):
/// `curl -fL --proto =https --proto-redir =https -o <dest> <url>`,
/// size-capped at MAX_ARCHIVE_BYTES during the transfer (not just
/// checked after a hostile mirror fills the disk).
/// Fails if dest is missing/empty afterwards, so a recording executor
/// cannot silently pretend a download happened.
pub fn download(exec: &mut dyn Executor, spec: &AssetSpec, dest: &Path) -> io::Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    // curl -o follows symlinks: a planted link at the predictable
    // download dest would truncate its target as root before the
    // digest gate ever runs.
    if let Ok(m) = fs::symlink_metadata(dest) {
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(invalid_data(format!(
                "download dest {} is a symlink/non-regular file; refusing",
                dest.display()
            )));
        }
    }
    // curl writes to an unpredictable O_EXCL tmp, renamed over
    // dest only after success (leg2 residual 4 swap race).
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let max_filesize = MAX_ARCHIVE_BYTES.to_string();
    let r = exec.run(&[
        "curl",
        "-fL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "3",
        "--max-filesize",
        &max_filesize,
        "-o",
        &tmp_s,
        &spec.url,
    ]);
    match r {
        Ok(()) => crate::safe_open::finish_download_tmp(&tmp, dest)?,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    let meta = fs::metadata(dest)
        .map_err(|e| invalid_data(format!("download produced no file {}: {e}", dest.display())))?;
    if meta.len() == 0 || meta.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid_data(format!(
            "download size {} out of bounds",
            meta.len()
        )));
    }
    Ok(())
}

/// Verify a file against an expected sha256 hex digest (case-insensitive,
/// must be exactly 64 hex chars). None = caller opted out (documented
/// at the call site; upstream .dgst/checksum fetch is a wiring concern).
pub fn verify_sha256(path: &Path, expected: Option<&str>) -> io::Result<String> {
    // O_NOFOLLOW handle + fstat: no symlink_metadata-then-read race,
    // and the digest streams in 64 KiB chunks (Q7) instead of
    // reading a whole (up to 512 MiB) archive into memory.
    let mut f = cert::open_regular_nofollow(path)
        .map_err(|e| invalid_data(format!("{}: {e}", path.display())))?;
    if f.metadata()?.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid_data("file too large to verify"));
    }
    let mut h = cert::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARCHIVE_BYTES {
            return Err(invalid_data("file too large to verify"));
        }
        h.update(&buf[..n]);
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if let Some(want) = expected {
        let want = want.trim().to_ascii_lowercase();
        if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("expected sha256 must be 64 hex chars"));
        }
        if got != want {
            return Err(invalid_data(format!(
                "sha256 mismatch: got {got}, want {want}"
            )));
        }
    }
    Ok(got)
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fresh private extraction dir under the system temp dir:
/// exclusive create (never create_dir_all, which follows a
/// pre-planted symlink), mode 0700 from birth, urandom suffix so
/// the name is not pid+clock predictable (N16/N20).
fn make_extract_temp_dir(core_name: &str) -> io::Result<TempDir> {
    use std::os::unix::fs::DirBuilderExt;
    for _ in 0..64 {
        let mut rand = [0u8; 8];
        fs::File::open("/dev/urandom")?.read_exact(&mut rand)?;
        let dir = std::env::temp_dir().join(format!(
            "abox-core-{}-{core_name}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(rand)
        ));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(TempDir(dir)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(invalid_data("cannot create extraction temp dir"))
}

/// Archive listing/extraction capture: bounded output + deadline
/// (leg2 residual 1: `.output()` buffered a hostile archive's
/// whole listing before any size check, with no timeout).
/// Listings are names only; 16 MiB is generous. Tar extraction
/// writes to disk, so its stdout stays small too.
fn run_capture(argv: &[&str]) -> io::Result<String> {
    let (code, stdout, stderr) = crate::safe_open::run_bounded(
        argv[0],
        &argv[1..],
        None,
        std::time::Duration::from_secs(300),
        16 << 20,
        1 << 20,
    )?;
    if code != 0 {
        let err = String::from_utf8_lossy(&stderr);
        let err: String = err.chars().take(300).collect();
        return Err(invalid_data(format!("{} failed: {}", argv[0], err.trim())));
    }
    String::from_utf8(stdout)
        .map_err(|_| invalid_data(format!("{} output is not valid UTF-8", argv[0])))
}

/// Extract exactly the whitelisted member into a fresh temp dir and
/// return the binary bytes. Listing is checked first: the member must
/// be present exactly once; other entries (including `../` tricks)
/// are never extracted. Extracted result must be a regular,
/// non-symlink, single-link file.
/// Zip member names via `unzip -Z1`, falling back to parsing
/// `unzip -l` (BusyBox). -l lines: "<len> <date> <time> <name>"
/// between dashed separators; names may contain spaces.
fn zip_member_names(archive_s: &str) -> io::Result<Vec<String>> {
    if let Ok(listing) = run_capture(&["unzip", "-Z1", archive_s]) {
        let names: Vec<String> = listing
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if !names.is_empty() {
            return Ok(names);
        }
    }
    let listing = run_capture(&["unzip", "-l", archive_s])?;
    let mut names = Vec::new();
    let mut in_body = false;
    for line in listing.lines() {
        let t = line.trim();
        if t.starts_with("---") {
            in_body = !in_body;
            continue;
        }
        if !in_body {
            continue;
        }
        // len date time name... (BusyBox date may be MM-DD-YYYY)
        let fields: Vec<&str> = t.split_whitespace().collect();
        if fields.len() >= 4
            && fields[0].bytes().all(|b| b.is_ascii_digit())
            && !fields[3].is_empty()
        {
            names.push(fields[3..].join(" "));
        }
    }
    if names.is_empty() {
        return Err(invalid_data(
            "zip listing empty (unzip -Z1/-l both unusable)",
        ));
    }
    Ok(names)
}

// ------------------------------------------------------- pure-Rust zip
//
// No external unzip needed for the common case (stored/deflate,
// no zip64): central-directory parse + RFC1951 inflate + CRC32.
// Anything unsupported returns Err and the caller falls back to
// system unzip (BusyBox -l/-p path), so this is strictly additive.

fn crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xedb8_8320
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}
impl<'a> BitReader<'a> {
    fn bits(&mut self, n: u32) -> io::Result<u32> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| invalid_data("inflate: truncated"))?;
            v |= (((byte >> self.bit) & 1) as u32) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.pos += 1;
            }
        }
        Ok(v)
    }
    fn align_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.pos += 1;
        }
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}
impl Huffman {
    fn new(lengths: &[u8]) -> io::Result<Huffman> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(invalid_data("inflate: bad code length"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Kraft inequality: an over-subscribed code (sum 2^-len > 1)
        // has no valid prefix assignment; puff-style decode would
        // index symbols out of the intended range. Reject it.
        // Incomplete codes stay legal (RFC1951 one-code distance).
        let mut left: i32 = 1;
        for &count in &counts[1..16] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(invalid_data("inflate: over-subscribed huffman code"));
            }
        }
        let mut offs = [0u16; 16];
        for i in 1..16 {
            offs[i] = offs[i - 1] + counts[i - 1];
        }
        let total: usize = counts.iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }
    fn decode(&self, br: &mut BitReader) -> io::Result<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                let at = index + (code - first);
                return self
                    .symbols
                    .get(usize::try_from(at).unwrap_or(usize::MAX))
                    .copied()
                    .ok_or_else(|| invalid_data("inflate: bad huffman code"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(invalid_data("inflate: bad huffman code"))
    }
}

const LENGTH_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u32; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut br = BitReader {
        data,
        pos: 0,
        bit: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = br.bits(1)?;
        match br.bits(2)? {
            0 => {
                br.align_byte();
                let len = u16::from_le_bytes([
                    *data
                        .get(br.pos)
                        .ok_or_else(|| invalid_data("inflate: truncated"))?,
                    *data
                        .get(br.pos + 1)
                        .ok_or_else(|| invalid_data("inflate: truncated"))?,
                ]) as usize;
                br.pos += 4; // LEN + NLEN
                let end = br.pos + len;
                if end > data.len() || out.len() + len > limit {
                    return Err(invalid_data("inflate: stored block out of bounds"));
                }
                out.extend_from_slice(&data[br.pos..end]);
                br.pos = end;
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 {
                    let mut lit_len = [8u8; 288];
                    lit_len[144..256].fill(9);
                    lit_len[256..280].fill(7);
                    (Huffman::new(&lit_len)?, Huffman::new(&[5u8; 30])?)
                } else {
                    let hlit = br.bits(5)? as usize + 257;
                    let hdist = br.bits(5)? as usize + 1;
                    let hclen = br.bits(4)? as usize + 4;
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                    ];
                    let mut cl = [0u8; 19];
                    for &i in ORDER.iter().take(hclen) {
                        cl[i] = br.bits(3)? as u8;
                    }
                    let cl_huff = Huffman::new(&cl)?;
                    let mut lengths = vec![0u8; hlit + hdist];
                    let mut i = 0;
                    while i < lengths.len() {
                        let sym = cl_huff.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                lengths[i] = sym as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err(invalid_data("inflate: repeat with no prev"));
                                }
                                let prev = lengths[i - 1];
                                let rep = 3 + br.bits(2)? as usize;
                                if i + rep > lengths.len() {
                                    return Err(invalid_data("inflate: repeat overflow"));
                                }
                                lengths[i..i + rep].fill(prev);
                                i += rep;
                            }
                            17 => {
                                let rep = 3 + br.bits(3)? as usize;
                                if i + rep > lengths.len() {
                                    return Err(invalid_data("inflate: repeat overflow"));
                                }
                                i += rep;
                            }
                            18 => {
                                let rep = 11 + br.bits(7)? as usize;
                                if i + rep > lengths.len() {
                                    return Err(invalid_data("inflate: repeat overflow"));
                                }
                                i += rep;
                            }
                            _ => return Err(invalid_data("inflate: bad length symbol")),
                        }
                    }
                    (
                        Huffman::new(&lengths[..hlit])?,
                        Huffman::new(&lengths[hlit..])?,
                    )
                };
                loop {
                    let sym = lit.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            out.push(sym as u8);
                            if out.len() > limit {
                                return Err(invalid_data("inflate: output over limit"));
                            }
                        }
                        256 => break,
                        257..=285 => {
                            let idx = (sym - 257) as usize;
                            let len = LENGTH_BASE[idx] + br.bits(LENGTH_EXTRA[idx])?;
                            let dsym = dist.decode(&mut br)? as usize;
                            if dsym >= 30 {
                                return Err(invalid_data("inflate: bad distance symbol"));
                            }
                            let d = (DIST_BASE[dsym] + br.bits(DIST_EXTRA[dsym])?) as usize;
                            if d > out.len() || out.len() + len as usize > limit {
                                return Err(invalid_data("inflate: distance out of bounds"));
                            }
                            let start = out.len() - d;
                            if d >= len as usize {
                                out.extend_from_within(start..start + len as usize);
                            } else {
                                for k in 0..len as usize {
                                    let b = out[start + k];
                                    out.push(b);
                                }
                            }
                        }
                        _ => return Err(invalid_data("inflate: bad literal symbol")),
                    }
                }
            }
            _ => return Err(invalid_data("inflate: reserved block type")),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn u16le(d: &[u8], o: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes([
        *d.get(o).ok_or_else(|| invalid_data("zip: truncated"))?,
        *d.get(o + 1).ok_or_else(|| invalid_data("zip: truncated"))?,
    ]))
}
fn u32le(d: &[u8], o: usize) -> io::Result<u32> {
    let b = d
        .get(o..o + 4)
        .ok_or_else(|| invalid_data("zip: truncated"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Extract one member from zip bytes, pure Rust. Member match is on
/// the `./`-normalized name and must be unique. CRC32 and size are
/// verified; zip64 / unknown methods return Err (caller falls back
/// to system unzip).
pub fn zip_extract_member(zip: &[u8], member: &str) -> io::Result<Vec<u8>> {
    // End of central directory: scan the tail for the signature.
    let tail_start = zip.len().saturating_sub(22 + 65536);
    let mut eocd = None;
    for i in (tail_start..zip.len().saturating_sub(21)).rev() {
        if zip[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| invalid_data("zip: no end-of-central-directory"))?;
    let count = u16le(zip, eocd + 10)? as usize;
    let cd_size = u32le(zip, eocd + 12)? as usize;
    let cd_off = u32le(zip, eocd + 16)? as usize;
    if count == 0xffff
        || cd_off == 0xffff_ffff
        || cd_off
            .checked_add(cd_size)
            .is_none_or(|end| end > zip.len())
    {
        return Err(invalid_data("zip: zip64 unsupported (fallback)"));
    }
    let mut found: Vec<(u16, u32, usize, usize, usize)> = Vec::new(); // method,crc,comp,uncomp,local_off
    let mut p = cd_off;
    for _ in 0..count {
        if u32le(zip, p)? != 0x0201_4b50 {
            return Err(invalid_data("zip: bad central directory entry"));
        }
        let method = u16le(zip, p + 10)?;
        let crc = u32le(zip, p + 16)?;
        let comp = u32le(zip, p + 20)? as usize;
        let uncomp = u32le(zip, p + 24)? as usize;
        let name_len = u16le(zip, p + 28)? as usize;
        let extra_len = u16le(zip, p + 30)? as usize;
        let comment_len = u16le(zip, p + 32)? as usize;
        let local_off = u32le(zip, p + 42)? as usize;
        let name = zip
            .get(
                p.checked_add(46)
                    .and_then(|a| a.checked_add(name_len).map(|b| a..b))
                    .ok_or_else(|| invalid_data("zip: truncated name"))?,
            )
            .ok_or_else(|| invalid_data("zip: truncated name"))?;
        let name = String::from_utf8_lossy(name);
        if name.trim_start_matches("./") == member {
            found.push((method, crc, comp, uncomp, local_off));
        }
        p = p
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or_else(|| invalid_data("zip: central directory overflow"))?;
    }
    if found.len() != 1 {
        return Err(invalid_data(format!(
            "zip member {member} found {} times, want exactly 1",
            found.len()
        )));
    }
    let (method, crc, comp, uncomp, local_off) = found[0];
    if uncomp as u64 > MAX_BINARY_BYTES || comp == 0xffff_ffff {
        return Err(invalid_data("zip: member size out of bounds"));
    }
    if u32le(zip, local_off)? != 0x0403_4b50 {
        return Err(invalid_data("zip: bad local header"));
    }
    let lname = u16le(zip, local_off + 26)? as usize;
    let lextra = u16le(zip, local_off + 28)? as usize;
    let data_off = local_off
        .checked_add(30 + lname + lextra)
        .ok_or_else(|| invalid_data("zip: truncated member data"))?;
    let data = zip
        .get(
            data_off
                .checked_add(comp)
                .map(|end| data_off..end)
                .ok_or_else(|| invalid_data("zip: truncated member data"))?,
        )
        .ok_or_else(|| invalid_data("zip: truncated member data"))?;
    let out = match method {
        0 => data.to_vec(),
        8 => inflate(data, MAX_BINARY_BYTES as usize)?,
        other => {
            return Err(invalid_data(format!(
                "zip: compression method {other} unsupported (fallback)"
            )))
        }
    };
    if out.len() != uncomp {
        return Err(invalid_data("zip: member size mismatch"));
    }
    if crc32(&out) != crc {
        return Err(invalid_data("zip: member CRC32 mismatch"));
    }
    Ok(out)
}

fn extract_binary(spec: &AssetSpec, archive: &Path) -> io::Result<Vec<u8>> {
    let Some(member) = &spec.member else {
        // Raw asset: the file itself is the binary.
        return cert::read_regular_nofollow_capped(archive, MAX_BINARY_BYTES)
            .map_err(|_| invalid_data("raw asset is not a plausible binary file"));
    };
    let archive_s = archive.to_string_lossy().into_owned();
    if spec.archive == ArchiveKind::Zip {
        // Pure-Rust first (no unzip dependency at all); fall back to
        // system unzip only for shapes it refuses (zip64, exotic
        // compression). A member-count/CRC refusal is definitive,
        // not a fallback trigger.
        if let Ok(bytes) = crate::safe_open::read_capped(archive, crate::safe_open::CAP_LARGE_BYTES)
        {
            match zip_extract_member(&bytes, member) {
                Ok(out) => {
                    if out.is_empty() || out.len() as u64 > MAX_BINARY_BYTES {
                        return Err(invalid_data("extracted binary size out of bounds"));
                    }
                    return Ok(out);
                }
                Err(e) if e.to_string().contains("unsupported") => {}
                Err(e) => return Err(e),
            }
        }
        // BusyBox unzip (Alpine) has neither -Z1 (zipinfo mode) nor
        // -j: list with -Z1 when available, else parse `unzip -l`;
        // extract the one whitelisted member to stdout with -p
        // (supported by both Info-ZIP and BusyBox), never to disk.
        let names = zip_member_names(&archive_s)?;
        let actual: Vec<&str> = names
            .iter()
            .map(|l| l.as_str())
            .filter(|l| l.trim_start_matches("./") == member)
            .collect();
        if actual.len() != 1 {
            return Err(invalid_data(format!(
                "zip member {member} found {} times, want exactly 1",
                actual.len()
            )));
        }
        // Bounded streaming capture: a zip member that expands
        // past the binary cap is refused during the drain, not
        // after buffering the whole expansion (leg2 residual 1).
        let (code, stdout, stderr) = crate::safe_open::run_bounded(
            "unzip",
            &["-p", &archive_s, actual[0]],
            None,
            std::time::Duration::from_secs(300),
            MAX_BINARY_BYTES as usize,
            1 << 20,
        )?;
        if code != 0 {
            return Err(invalid_data(format!(
                "unzip -p failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            )));
        }
        if stdout.is_empty() || stdout.len() as u64 > MAX_BINARY_BYTES {
            return Err(invalid_data("extracted binary size out of bounds"));
        }
        return Ok(stdout);
    }
    // Tar extraction is the only path that lands bytes on disk:
    // private 0700 exclusive temp dir (see make_extract_temp_dir).
    let dir = make_extract_temp_dir(spec.core.name())?;
    let dir_s = dir.0.to_string_lossy().into_owned();
    let extracted = match spec.archive {
        ArchiveKind::Zip => unreachable!("handled above"),
        ArchiveKind::TarGz | ArchiveKind::TarXz => {
            let listing = run_capture(&["tar", "-tf", &archive_s])?;
            // GNU tar writes ./ssserver for some upstream tarballs;
            // requesting the bare member then fails "Not found in
            // archive". Match normalized, extract by actual name,
            // and the file lands at dir/<normalized member>.
            let actual: Vec<&str> = listing
                .lines()
                .map(|l| l.trim())
                .filter(|l| l.trim_start_matches("./") == member)
                .collect();
            if actual.len() != 1 {
                return Err(invalid_data(format!(
                    "tar member {member} found {} times, want exactly 1",
                    actual.len()
                )));
            }
            // GNU/BSD tar auto-detect gz/xz from content with -xf.
            run_capture(&["tar", "-xf", &archive_s, "-C", &dir_s, actual[0]])?;
            dir.0.join(member)
        }
        ArchiveKind::Raw => unreachable!("member is None for raw"),
    };
    // O_NOFOLLOW handle: check and read the same inode (a tar
    // member swapped for a symlink after listing cannot redirect).
    let mut f = cert::open_regular_nofollow(&extracted)
        .map_err(|_| invalid_data("extracted member is not a regular file"))?;
    let meta = f.metadata()?;
    if meta.nlink() > 1 {
        return Err(invalid_data("extracted member is a hardlink, refused"));
    }
    if meta.len() == 0 || meta.len() > MAX_BINARY_BYTES {
        return Err(invalid_data("extracted binary size out of bounds"));
    }
    let mut out = Vec::with_capacity(meta.len() as usize);
    io::Read::by_ref(&mut f)
        .take(MAX_BINARY_BYTES + 1)
        .read_to_end(&mut out)?;
    if out.is_empty() || out.len() as u64 > MAX_BINARY_BYTES {
        return Err(invalid_data("extracted binary size out of bounds"));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct InstallReport {
    pub core: CoreKind,
    pub version: String,
    /// Installed path relative to root, e.g. usr/local/bin/xray.
    pub bin_rel: String,
    /// sha256 of the installed binary.
    pub sha256: String,
    /// Retained previous generation, if one existed and differed.
    pub history_rel: Option<String>,
    /// True when the identical binary was already installed (no write).
    pub unchanged: bool,
    /// Ownership manifest (Bash .managed-core-files.tsv) updated after install.
    pub registry_rel: String,
}

/// Install a downloaded archive: sha256 gate first (before any write),
/// whitelisted extraction, ELF magic check, then a single Tx that
/// retains the previous binary in core-history and atomically swaps
/// in the new one (0755). Any failure leaves the old binary untouched.
pub fn install_core(
    root: &Path,
    spec: &AssetSpec,
    archive: &Path,
    expected_sha256: Option<&str>,
) -> io::Result<InstallReport> {
    verify_sha256(archive, expected_sha256)?;
    let bytes = extract_binary(spec, archive)?;
    if bytes.len() < 4 || &bytes[..4] != b"\x7fELF" {
        return Err(invalid_data("extracted member is not an ELF binary"));
    }
    let new_sha = tx::sha256_hex(&bytes);
    let bin_rel = format!("usr/local/bin/{}", spec.core.bin_name());
    let registry_rel = crate::schema::MANAGED_REL.to_string();
    let old =
        crate::safe_open::read_capped(root.join(&bin_rel), crate::safe_open::CAP_LARGE_BYTES).ok();
    if let Some(old_bytes) = &old {
        if tx::sha256_hex(old_bytes) == new_sha
            && crate::schema::verify_family(
                root,
                spec.core.name(),
                crate::schema::Init::detect(root),
            )
            .map(|d| d.is_clean())
            .unwrap_or(false)
        {
            return Ok(InstallReport {
                core: spec.core,
                version: spec.version.clone(),
                bin_rel,
                sha256: new_sha,
                history_rel: None,
                unchanged: true,
                registry_rel,
            });
        }
    }
    let unchanged = old
        .as_ref()
        .map(|b| tx::sha256_hex(b) == new_sha)
        .unwrap_or(false);
    let mut tx = Tx::begin(root)?;
    let mut history_rel = None;
    let r = (|| -> io::Result<()> {
        if !unchanged {
            if let Some(old_bytes) = &old {
                let rel = format!(
                    "etc/ddr/core-history/{}/{}/binary",
                    spec.core.name(),
                    &tx::sha256_hex(old_bytes)[..16]
                );
                tx.write(&rel, old_bytes, 0o755)?;
                history_rel = Some(rel);
            }
        }
        if !unchanged {
            tx.write(&bin_rel, &bytes, 0o755)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            let _ = fs::set_permissions(root.join(&bin_rel), fs::Permissions::from_mode(0o755));
            // Phase5A interlock: record real Bash ownership rows
            // (F/D + sha256) for the whole family tree, migrating any
            // legacy Phase4 3-column rows. Failure here leaves the
            // binary installed but unrecorded; surface it loudly.
            crate::schema::record_family(
                root,
                spec.core.name(),
                crate::schema::Init::detect(root),
            )?;
            Ok(InstallReport {
                core: spec.core,
                version: spec.version.clone(),
                bin_rel,
                sha256: new_sha,
                history_rel,
                unchanged,
                registry_rel,
            })
        }
        Err(e) => {
            let _ = tx.rollback();
            Err(e)
        }
    }
}

// ------------------------------------------------------------- spec/secrets

/// Deploy parameters for config generation. Mirrors manifest
/// `deploy.{core,mode,ports,sni,hy2_domain,cn_block}` plus `server`
/// (public host/IP used in subscription links; manifest key
/// `deploy.server` is tolerated-but-unknown upstream, wiring may also
/// set the field directly).
#[derive(Clone, Debug)]
pub struct DeploySpec {
    pub core: CoreKind,
    /// ALL | VISION | VLESS_SS | SS | HY2 | XHTTP (xray only;
    /// ALL is the 3-in-1 and carries no XHTTP leg, as in Bash).
    pub mode: String,
    pub vless_port: u16,
    /// VLESS-XHTTP-Reality listen port (Bash XHTTP_PORT, def 2053).
    pub xhttp_port: u16,
    pub ss_port: u16,
    pub hy2_port: u16,
    /// Xray loopback management API port (dokodemo-door).
    /// Default 10085 (Bash); configurable so a second xray on
    /// the same host (sandbox/migration parallel run) does not
    /// die on bind conflict (leg4). Consumers read the actual
    /// port from the live config, never assume the default.
    pub api_port: u16,
    pub sni: String,
    pub hy2_domain: String,
    /// ACME challenge for the hy2 domain cert: "" (native core:
    /// http default when a domain is set; sing-box: self-signed,
    /// Bash parity) | "http" (HTTP-01 altPort 80) | "dns"
    /// (DNS-01, Cloudflare only).
    pub acme_type: String,
    pub acme_provider: String,
    /// Cloudflare token for DNS-01. Secret-bearing: persisted only
    /// in .env / the 0600 hy2 config, never echoed in notes.
    pub acme_token: String,
    pub cn_block: bool,
    /// Hy2 bandwidth caps (Bash HY2_UP/HY2_DOWN prompts, defaults
    /// 100/1000 mbps) and masquerade URL (HY2_MASQ_URL, default
    /// https://www.samsung.com/). Bash always emits obfs +
    /// bandwidth + masquerade in the Hy2 server config.
    pub hy2_up_mbps: u32,
    pub hy2_down_mbps: u32,
    pub hy2_masq_url: String,
    pub server: String,
    /// Inbound listen address. Default "::" (dual-stack: v4+v6);
    /// manifest deploy.listen may pin "0.0.0.0" or a specific IP.
    pub listen: String,
}

impl Default for DeploySpec {
    fn default() -> Self {
        DeploySpec {
            core: CoreKind::Xray,
            mode: "ALL".to_string(),
            vless_port: 443,
            xhttp_port: 2053,
            ss_port: 8443,
            hy2_port: 443,
            api_port: XRAY_API_PORT,
            sni: "www.microsoft.com".to_string(),
            hy2_domain: String::new(),
            acme_type: String::new(),
            acme_provider: String::new(),
            acme_token: String::new(),
            cn_block: false,
            hy2_up_mbps: 100,
            hy2_down_mbps: 1000,
            hy2_masq_url: "https://www.samsung.com/".to_string(),
            server: String::new(),
            listen: "::".to_string(),
        }
    }
}

impl DeploySpec {
    pub fn from_manifest(m: &Value) -> io::Result<DeploySpec> {
        let dep = m.get("deploy").cloned().unwrap_or_else(|| json!({}));
        let mut spec = DeploySpec::default();
        if let Some(c) = dep.get("core").and_then(|v| v.as_str()) {
            spec.core = CoreKind::parse(c)?;
        }
        if let Some(mode) = dep.get("mode").and_then(|v| v.as_str()) {
            spec.mode = mode.to_ascii_uppercase();
        }
        if let Some(ports) = dep.get("ports").and_then(|v| v.as_object()) {
            for (k, slot) in [
                ("vless", &mut spec.vless_port),
                ("xhttp", &mut spec.xhttp_port),
                ("ss", &mut spec.ss_port),
                ("hy2", &mut spec.hy2_port),
                ("api", &mut spec.api_port),
            ] {
                if let Some(v) = ports.get(k) {
                    let n = v
                        .as_u64()
                        .filter(|n| (1..=65535).contains(n))
                        .ok_or_else(|| {
                            invalid(format!("deploy.ports.{k} must be integer 1-65535"))
                        })?;
                    *slot = n as u16;
                }
            }
        }
        if let Some(s) = dep.get("sni").and_then(|v| v.as_str()) {
            if !s.is_empty() {
                spec.sni = s.to_ascii_lowercase();
            }
        }
        if let Some(s) = dep.get("hy2_domain").and_then(|v| v.as_str()) {
            spec.hy2_domain = s.to_ascii_lowercase();
        }
        for (key, slot) in [
            ("acme_type", &mut spec.acme_type),
            ("acme_provider", &mut spec.acme_provider),
            ("acme_token", &mut spec.acme_token),
        ] {
            if let Some(v) = dep.get(key).and_then(|v| v.as_str()) {
                *slot = v.to_string();
            } else if let Some(v) = dep
                .get("acme")
                .and_then(|a| a.get(key.trim_start_matches("acme_")))
                .and_then(|v| v.as_str())
            {
                *slot = v.to_string();
            }
        }
        spec.acme_type = spec.acme_type.to_ascii_lowercase();
        spec.acme_provider = spec.acme_provider.to_ascii_lowercase();
        if let Some(b) = dep.get("cn_block").and_then(|v| v.as_bool()) {
            spec.cn_block = b;
        }
        for (key, slot) in [
            ("hy2_up_mbps", &mut spec.hy2_up_mbps),
            ("hy2_down_mbps", &mut spec.hy2_down_mbps),
        ] {
            if let Some(v) = dep.get(key) {
                let n = v
                    .as_u64()
                    .filter(|n| (1..=100_000).contains(n))
                    .ok_or_else(|| invalid(format!("deploy.{key} must be integer 1-100000")))?;
                *slot = n as u32;
            }
        }
        if let Some(s) = dep.get("hy2_masq_url").and_then(|v| v.as_str()) {
            if !s.is_empty() {
                spec.hy2_masq_url = s.to_string();
            }
        }
        if let Some(s) = dep.get("server").and_then(|v| v.as_str()) {
            spec.server = s.to_string();
        }
        if let Some(s) = dep.get("listen").and_then(|v| v.as_str()) {
            if !s.is_empty() {
                spec.listen = s.to_string();
            }
        }
        spec.validate()?;
        Ok(spec)
    }

    pub fn wants_xhttp(&self) -> bool {
        self.mode == "XHTTP"
    }
    pub fn wants_vless(&self) -> bool {
        matches!(self.mode.as_str(), "ALL" | "VISION" | "VLESS_SS")
    }
    pub fn wants_ss(&self) -> bool {
        matches!(self.mode.as_str(), "ALL" | "VLESS_SS" | "SS")
    }
    pub fn wants_hy2(&self) -> bool {
        matches!(self.mode.as_str(), "ALL" | "HY2")
    }
    /// Firewall openings for this deploy (Bash deploy allowPort
    /// block): Vision/XHTTP tcp, Hy2 udp (+80/tcp for HTTP-01
    /// ACME), SS tcp+udp. Deduped, order-stable.
    pub fn deploy_port_allows(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut push = |port: u16, proto: &str| {
            let e = (port.to_string(), proto.to_string());
            if port > 0 && !out.contains(&e) {
                out.push(e);
            }
        };
        if self.wants_vless() {
            push(self.vless_port, "tcp");
        }
        if self.wants_xhttp() {
            push(self.xhttp_port, "tcp");
        }
        if self.wants_hy2() {
            if self.acme_active() && self.acme_challenge() == "http" {
                push(80, "tcp");
            }
            push(self.hy2_port, "udp");
        }
        if self.wants_ss() {
            push(self.ss_port, "tcp");
            push(self.ss_port, "udp");
        }
        out
    }
    /// ACME issuance owns the hy2 cert: a domain on a native core
    /// (xray+hysteria / hysteria) is ACME by default (Bash), and
    /// sing-box only when acme_type is explicit (Bash sing-box
    /// builtin hy2 is self-signed). "" type means http here.
    pub fn acme_active(&self) -> bool {
        self.wants_hy2()
            && !self.hy2_domain.is_empty()
            && (self.core != CoreKind::SingBox || !self.acme_type.is_empty())
    }
    pub fn acme_challenge(&self) -> &'static str {
        if self.acme_type == "dns" {
            "dns"
        } else {
            "http"
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if !matches!(
            self.mode.as_str(),
            "ALL" | "VISION" | "VLESS_SS" | "SS" | "HY2" | "XHTTP"
        ) {
            return Err(invalid(format!(
                "mode {} unsupported here (ALL|VISION|VLESS_SS|SS|HY2|XHTTP)",
                self.mode
            )));
        }
        // Bash: XHTTP is deploy_xray-only (sing-box has no XHTTP
        // transport); other cores must refuse, never silently drop it.
        if self.wants_xhttp() && self.core != CoreKind::Xray {
            return Err(invalid(format!(
                "mode XHTTP requires core xray, not {}",
                self.core.name()
            )));
        }
        if self.vless_port == 0
            || self.xhttp_port == 0
            || self.ss_port == 0
            || self.hy2_port == 0
            || self.api_port == 0
        {
            return Err(invalid("ports must be 1-65535"));
        }
        // Port collisions within the deploy: two TCP inbounds (or
        // two UDP listeners) on one port can never both bind, and
        // a TCP inbound on the xray api port (10085, dokodemo-door
        // in the same config) collides with the api inbound.
        // TCP+UDP sharing a number (ALL default vless 443/tcp +
        // hy2 443/udp) is fine and stays allowed.
        let mut tcp: Vec<(&str, u16)> = Vec::new();
        if self.wants_vless() {
            tcp.push(("vless", self.vless_port));
        }
        if self.wants_xhttp() {
            tcp.push(("xhttp", self.xhttp_port));
        }
        if self.wants_ss() {
            tcp.push(("ss", self.ss_port));
        }
        for i in 0..tcp.len() {
            for j in i + 1..tcp.len() {
                if tcp[i].1 == tcp[j].1 {
                    return Err(invalid(format!(
                        "port collision: {} and {} both use {}/tcp",
                        tcp[i].0, tcp[j].0, tcp[i].1
                    )));
                }
            }
            if self.core == CoreKind::Xray && tcp[i].1 == self.api_port {
                return Err(invalid(format!(
                    "port collision: {} uses {}/tcp, the xray api port",
                    tcp[i].0, tcp[i].1
                )));
            }
        }
        if self.wants_hy2() && self.wants_ss() && self.hy2_port == self.ss_port {
            return Err(invalid(format!(
                "port collision: hy2 and ss both use {}/udp",
                self.hy2_port
            )));
        }
        if (self.wants_vless() || self.wants_xhttp()) && !valid_domain(&self.sni) {
            return Err(invalid(format!("sni {:?} is not a valid domain", self.sni)));
        }
        if !self.hy2_domain.is_empty() && !valid_domain(&self.hy2_domain) {
            return Err(invalid(format!(
                "hy2_domain {:?} is not a valid domain",
                self.hy2_domain
            )));
        }
        match self.acme_type.as_str() {
            "" | "http" => {
                if !self.acme_provider.is_empty() || !self.acme_token.is_empty() {
                    return Err(invalid("HTTP-01 ACME must not carry a DNS provider/token"));
                }
            }
            "dns" => {
                if self.acme_provider != "cloudflare" {
                    return Err(invalid("only Cloudflare DNS-01 ACME is built in"));
                }
                if self.acme_token.is_empty()
                    || self.acme_token.len() > 512
                    || self.acme_token.chars().any(|c| c.is_control())
                {
                    return Err(invalid(
                        "Cloudflare API token missing or not single-line (<=512)",
                    ));
                }
            }
            other => {
                return Err(invalid(format!(
                    "acme_type {other:?} unsupported (http|dns)"
                )))
            }
        }
        if !self.acme_type.is_empty() && self.hy2_domain.is_empty() {
            return Err(invalid("ACME requires hy2_domain"));
        }
        if self.listen.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(format!(
                "listen {:?} is not an IP literal (want ::, 0.0.0.0, or a specific IP)",
                self.listen
            )));
        }
        if self.hy2_up_mbps == 0 || self.hy2_down_mbps == 0 {
            return Err(invalid("hy2 bandwidth caps must be >= 1 mbps"));
        }
        if !self.hy2_masq_url.starts_with("https://")
            || self.hy2_masq_url.len() > 512
            || self
                .hy2_masq_url
                .chars()
                .any(|c| c.is_control() || c == ' ')
        {
            return Err(invalid(format!(
                "hy2_masq_url {:?} must be an https URL",
                self.hy2_masq_url
            )));
        }
        if !self.server.is_empty() && !valid_host(&self.server) {
            return Err(invalid(format!(
                "server {:?} is not a valid host/IP",
                self.server
            )));
        }
        Ok(())
    }
}

/// Lowercase domain, >=1 dot, labels [a-z0-9-] not starting/ending '-'.
fn valid_domain(v: &str) -> bool {
    v.len() >= 3
        && v.len() <= 253
        && v.contains('.')
        && v.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Domain, IPv4, or bare IPv6 literal (no brackets, no zone).
fn valid_host(v: &str) -> bool {
    if v.contains(':') {
        // IPv6 literal: hex groups and colons only, parseable.
        return v.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return v.parse::<std::net::Ipv4Addr>().is_ok();
    }
    valid_domain(&v.to_ascii_lowercase())
}

fn host_for_link(server: &str) -> String {
    if server.contains(':') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

/// Secrets for config generation. `password` is the SS2022 PSK
/// only (base64 of 16 or 32 bytes, Bash SS_PASS); the hysteria2
/// auth password and salamander obfs password are independent
/// secrets (Bash HY2_PASS=rand_alnum 20, HY2_OBFS=rand_alnum 16)
/// -- sharing one value would leak the SS PSK to every Hy2 link
/// holder and vice versa. Reality keys are base64url X25519
/// (43 chars, optional padding).
#[derive(Clone, Debug, Default)]
pub struct Secrets {
    pub uuid: String,
    pub password: String,
    pub hy2_password: String,
    pub hy2_obfs: String,
    pub reality_private_key: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
}

impl Secrets {
    /// Keys: uuid, password, reality_private_key / private_key,
    /// reality_public_key / public_key, reality_short_id / short_id.
    pub fn from_json(v: &Value) -> Secrets {
        let get = |keys: &[&str]| -> String {
            keys.iter()
                .find_map(|k| v.get(k).and_then(|x| x.as_str()))
                .unwrap_or_default()
                .to_string()
        };
        Secrets {
            uuid: get(&["uuid"]),
            password: get(&["password", "ss_pass"]),
            hy2_password: get(&["hy2_password", "hy2_pass"]),
            hy2_obfs: get(&["hy2_obfs"]),
            reality_private_key: get(&["reality_private_key", "private_key"]),
            reality_public_key: get(&["reality_public_key", "public_key"]),
            reality_short_id: get(&["reality_short_id", "short_id"]),
        }
    }

    /// Generate every missing secret (uuid v4, SS PSK base64-32,
    /// Hy2 password rand_alnum 20, Hy2 obfs rand_alnum 16,
    /// short_id 16 hex). Returns generated field names.
    pub fn fill_missing(&mut self) -> io::Result<Vec<&'static str>> {
        self.fill_missing_for(true, true, true)
    }

    /// Generate only the secrets the deploy mode actually serves:
    /// a HY2-only deploy must not mint (and persist) an unused
    /// UUID/Reality/SS PSK, and an SS-only deploy no Hy2 secret.
    pub fn fill_missing_for(
        &mut self,
        want_vless: bool,
        want_ss: bool,
        want_hy2: bool,
    ) -> io::Result<Vec<&'static str>> {
        let mut filled = Vec::new();
        if want_vless && self.uuid.is_empty() {
            let mut b = urandom(16)?;
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            self.uuid = format!(
                "{}-{}-{}-{}-{}",
                hex(&b[0..4]),
                hex(&b[4..6]),
                hex(&b[6..8]),
                hex(&b[8..10]),
                hex(&b[10..16])
            );
            filled.push("uuid");
        }
        if want_ss && self.password.is_empty() {
            self.password = base64_encode(&urandom(32)?);
            filled.push("password");
        }
        if want_hy2 && self.hy2_password.is_empty() {
            self.hy2_password = rand_alnum(20)?;
            filled.push("hy2_password");
        }
        if want_hy2 && self.hy2_obfs.is_empty() {
            self.hy2_obfs = rand_alnum(16)?;
            filled.push("hy2_obfs");
        }
        if want_vless && self.reality_short_id.is_empty() {
            self.reality_short_id = hex(&urandom(8)?);
            filled.push("reality_short_id");
        }
        Ok(filled)
    }

    fn require_uuid(&self) -> io::Result<&str> {
        if valid_uuid(&self.uuid) {
            Ok(&self.uuid)
        } else {
            Err(invalid("uuid missing or not a valid UUID"))
        }
    }
    fn require_reality(&self) -> io::Result<(&str, &str, &str)> {
        for (name, key) in [
            ("reality_private_key", &self.reality_private_key),
            ("reality_public_key", &self.reality_public_key),
        ] {
            if !valid_reality_key(key) {
                return Err(invalid(format!(
                    "{name} missing/invalid: supply base64url X25519 key (e.g. xray x25519)"
                )));
            }
        }
        let sid = &self.reality_short_id;
        if sid.is_empty()
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid(
                "reality_short_id must be even-length hex, <=16 chars",
            ));
        }
        Ok((&self.reality_private_key, &self.reality_public_key, sid))
    }
    /// SS2022 method implied by the password PSK length.
    fn ss_method(&self) -> io::Result<&'static str> {
        match base64_decode(&self.password).map(|b| b.len()) {
            Some(32) => Ok("2022-blake3-aes-256-gcm"),
            Some(16) => Ok("2022-blake3-aes-128-gcm"),
            _ => Err(invalid(
                "password must be base64 of 16 or 32 bytes for SS2022",
            )),
        }
    }
    fn require_password(&self) -> io::Result<&str> {
        if self.password.is_empty() || self.password.contains(['\n', '\r']) {
            Err(invalid("password missing"))
        } else {
            Ok(&self.password)
        }
    }
    /// Hy2 auth password: any control character (tab, ESC, DEL,
    /// NUL, ...) is refused, never YAML/JSON-escaped into a config
    /// the operator cannot type back or that smuggles terminal
    /// escapes into logs. Ordinary punctuation/space stays legal.
    fn require_hy2_password(&self) -> io::Result<&str> {
        // Legacy fallback: pre-separation deployments stored one
        // shared secret as both SS_PASS and HY2_PASS; load_secrets
        // now splits them, so this only covers hand-built Secrets.
        let pw = if !self.hy2_password.is_empty() {
            &self.hy2_password
        } else {
            &self.password
        };
        if pw.is_empty() || pw.chars().any(|c| c.is_control()) {
            return Err(invalid(
                "hysteria2 password missing or contains control characters; refusing",
            ));
        }
        Ok(pw)
    }
    /// Salamander obfs password; empty = legacy config without
    /// obfs (generators omit the block rather than inventing one
    /// clients do not know).
    fn hy2_obfs(&self) -> io::Result<&str> {
        if self.hy2_obfs.chars().any(|c| c.is_control()) {
            return Err(invalid(
                "hysteria2 obfs password contains control characters; refusing",
            ));
        }
        Ok(&self.hy2_obfs)
    }
}

/// One Reality key candidate from a live core config: the main
/// inbound's (private key, first short id). Add-on inbounds
/// (trojan-reality, vless-enc, foreign) may carry their own key;
/// taking the first `privateKey` anywhere in the tree stole that
/// key for the main inbound while .env kept the main public key,
/// silently breaking the pair on redeploy (best-v196 leg1).
/// Preference: a main-tagged inbound (vless-in/vision/xhttp);
/// otherwise a lone candidate (legacy untagged config); several
/// non-main candidates are ambiguous and yield None rather than
/// a guess.
fn reality_candidate_xray(cfg: &Value) -> Option<(String, String)> {
    let inbounds = cfg.get("inbounds")?.as_array()?;
    let mut candidates: Vec<(bool, String, String)> = Vec::new();
    for ib in inbounds {
        let Some(rs) = ib.pointer("/streamSettings/realitySettings") else {
            continue;
        };
        let Some(pk) = rs.get("privateKey").and_then(|v| v.as_str()) else {
            continue;
        };
        if pk.is_empty() {
            continue;
        }
        let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let sid = rs
            .get("shortIds")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        candidates.push((
            matches!(tag, "vless-in" | "vision" | "xhttp"),
            pk.to_string(),
            sid,
        ));
    }
    pick_reality_candidate(candidates)
}

fn reality_candidate_singbox(cfg: &Value) -> Option<(String, String)> {
    let inbounds = cfg.get("inbounds")?.as_array()?;
    let mut candidates: Vec<(bool, String, String)> = Vec::new();
    for ib in inbounds {
        let Some(reality) = ib.pointer("/tls/reality") else {
            continue;
        };
        let Some(pk) = reality.get("private_key").and_then(|v| v.as_str()) else {
            continue;
        };
        if pk.is_empty() {
            continue;
        }
        let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        let sid = reality
            .get("short_id")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        candidates.push((tag == "vless-in", pk.to_string(), sid));
    }
    pick_reality_candidate(candidates)
}

fn pick_reality_candidate(candidates: Vec<(bool, String, String)>) -> Option<(String, String)> {
    if let Some((_, pk, sid)) = candidates.iter().find(|(main, _, _)| *main) {
        return Some((pk.clone(), sid.clone()));
    }
    match candidates.len() {
        1 => candidates.into_iter().next().map(|(_, pk, sid)| (pk, sid)),
        _ => None,
    }
}

/// Load persisted secrets from the Bash truth: etc/ddr/.env
/// (UUID / SS_PASS / HY2_PASS / PUBLIC_KEY / SHORT_ID, written by
/// Bash write_env) plus the Reality private key from the live
/// core config (xray `privateKey` / sing-box `private_key`; Bash
/// keeps it only there, never in .env). Reading only the xray
/// config made every sing-box redeploy mint a fresh Reality
/// keypair and break existing clients (best-v196 leg1). The
/// Rust-invented etc/ddr/.secrets.json is read only as a legacy
/// migration fallback for fields the Bash files do not carry;
/// nothing writes it any more.
pub fn load_secrets(root: &Path) -> Secrets {
    let env = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map(|t| crate::envfile::parse_env(&t))
    .unwrap_or_default();
    // SS_PASS and HY2_PASS are distinct Bash secrets; never let
    // one stand in for the other (a redeploy would silently
    // rotate the Hy2 password to the SS PSK and break clients).
    let mut out = Secrets {
        uuid: env.get("UUID").to_string(),
        password: env.get("SS_PASS").to_string(),
        hy2_password: env.get("HY2_PASS").to_string(),
        hy2_obfs: env.get("HY2_OBFS").to_string(),
        reality_private_key: String::new(),
        reality_public_key: env.get("PUBLIC_KEY").to_string(),
        reality_short_id: env.get("SHORT_ID").to_string(),
    };
    // Reality private key + short id from the live core config.
    // The deployed core (.env CORE) wins when both configs exist
    // (a stale other-core config must not resurrect its old key);
    // unknown CORE keeps the historical xray-first order.
    let read_cfg = |rel: &str| -> Option<Value> {
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .ok()
            .and_then(|t| crate::jsonc::parse_jsonc(&t).ok())
    };
    let xray_candidate = || {
        read_cfg("usr/local/etc/xray/config.json")
            .as_ref()
            .and_then(reality_candidate_xray)
    };
    let singbox_candidate = || {
        read_cfg("etc/sing-box/config.json")
            .as_ref()
            .and_then(reality_candidate_singbox)
    };
    let candidate = if env.get("CORE") == "singbox" {
        singbox_candidate().or_else(xray_candidate)
    } else {
        xray_candidate().or_else(singbox_candidate)
    };
    if let Some((pk, sid)) = candidate {
        out.reality_private_key = pk;
        if out.reality_short_id.is_empty() {
            out.reality_short_id = sid;
        }
    }
    // Legacy Rust-only file: fill still-empty fields only.
    if let Some(legacy) = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.secrets.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok()
    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
    .map(|v| Secrets::from_json(&v))
    {
        if out.uuid.is_empty() {
            out.uuid = legacy.uuid;
        }
        if out.password.is_empty() {
            out.password = legacy.password;
        }
        if out.hy2_password.is_empty() {
            out.hy2_password = legacy.hy2_password;
        }
        if out.hy2_obfs.is_empty() {
            out.hy2_obfs = legacy.hy2_obfs;
        }
        if out.reality_private_key.is_empty() {
            out.reality_private_key = legacy.reality_private_key;
            if out.reality_public_key.is_empty() {
                out.reality_public_key = legacy.reality_public_key;
            }
        }
        if out.reality_short_id.is_empty() {
            out.reality_short_id = legacy.reality_short_id;
        }
    }
    // Pair consistency: when the private key is a real 32-byte
    // X25519 scalar, the public key is derivable; a stale .env
    // PUBLIC_KEY that does not match it would publish links no
    // client can handshake with. The live private key is truth.
    if let Some(raw) = base64_decode(&out.reality_private_key) {
        if let Ok(seed) = <[u8; 32]>::try_from(raw.as_slice()) {
            let derived = base64_encode(&crate::ed25519::x25519_public(&seed))
                .replace('+', "-")
                .replace('/', "_")
                .trim_end_matches('=')
                .to_string();
            if out.reality_public_key != derived {
                out.reality_public_key = derived;
            }
        }
    }
    out
}

/// .env pairs persisting these secrets the Bash way (write_env
/// keys): SS_PASS / HY2_PASS / HY2_OBFS are independent values;
/// the Reality private key is deliberately NOT an .env key.
pub fn secrets_env_pairs(secrets: &Secrets) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut push = |k: &str, v: &str| {
        if !v.is_empty() {
            pairs.push((k.to_string(), v.to_string()));
        }
    };
    push("UUID", &secrets.uuid);
    push("PUBLIC_KEY", &secrets.reality_public_key);
    push("SHORT_ID", &secrets.reality_short_id);
    push("SS_PASS", &secrets.password);
    push("HY2_PASS", &secrets.hy2_password);
    push("HY2_OBFS", &secrets.hy2_obfs);
    pairs
}

/// Current .env text with secrets merged in (lossless edit).
/// Test-only: production deploy (main::deploy_converge) merges
/// secrets over its in-memory .env set, not the on-disk text, so
/// this disk-reading helper has no production caller.
#[cfg(test)]
pub fn env_with_secrets(root: &Path, secrets: &Secrets) -> Vec<u8> {
    let cur = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .unwrap_or_default();
    crate::apply::env_lossless_edit_checked(&cur, &secrets_env_pairs(secrets))
        .expect("secret env pairs are valid")
        .into_bytes()
}

fn urandom(n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Bash rand_alnum: [A-Za-z0-9] rejection-sampled from urandom.
fn rand_alnum(n: usize) -> io::Result<String> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in urandom(32)? {
            if b < 248 && out.len() < n {
                out.push(A[(b % 62) as usize] as char);
            }
        }
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, p)| p.len() == *len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_reality_key(v: &str) -> bool {
    let core = v.trim_end_matches('=');
    core.len() == 43
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let v = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(B64[(v >> 18) as usize & 63] as char);
        out.push(B64[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 {
            B64[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            B64[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Base64url without padding (SIP002 userinfo).
fn base64url_nopad(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

/// Lenient decode: standard or url alphabet, padding optional.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s
        .bytes()
        .filter(|b| *b != b'=' && !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 == 1 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut v: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            v |= val(*b)? << (18 - 6 * i);
        }
        out.push((v >> 16) as u8);
        if chunk.len() > 2 {
            out.push((v >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(v as u8);
        }
    }
    Some(out)
}

/// Percent-encode everything except RFC3986 unreserved.
pub fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Subscription file ownership/merge rules (leg3). subscribe/uri-list.txt
/// is shared by every protocol leg and the multi-user registries;
/// no writer may replace it wholesale. A link's identity is
/// (scheme, fragment name) — vmess carries its name in the base64
/// JSON `ps` field. Writers strip/replace only identities they own
/// and preserve everything else verbatim; txt and .b64 always move
/// together in the same Tx/write set.
pub mod subscription {
    use super::*;

    pub const TXT_REL: &str = "etc/ddr/subscribe/uri-list.txt";
    pub const B64_REL: &str = "etc/ddr/subscribe/subscription.base64";
    /// Main-stack link identities owned by a deploy/rebuild.
    pub const MAIN: &[(&str, &str)] = &[
        ("vless", "A-Box-VLESS"),
        // XHTTP-mode main link (fragment #XHTTP, core.rs
        // subscription_links_with_pin): owned by the main stack,
        // so a redeploy away from XHTTP strips the stale link
        // instead of leaving a dead node in the subscription.
        ("vless", "XHTTP"),
        ("ss", "A-Box-SS2022"),
        ("hysteria2", "A-Box-Hy2"),
    ];
    /// Add-on main-link identities (never registry-user links).
    pub const ADDON: &[(&str, &str)] = &[
        ("trojan", "Trojan-Reality"),
        ("socks5", "A-Box-SOCKS5"),
        ("tuic", "TUIC"),
        ("anytls", "AnyTLS-Reality"),
        ("ss", "ShadowTLS"),
        ("snell", "Snell-V6"),
        ("vless", "vision-enc-main"),
        ("vless", "xhttp-enc-main"),
        ("vless", "VLESS-Argo"),
        ("vmess", "VMess-Argo"),
        ("vless", "XHTTP-CDN"),
    ];

    pub fn identity(link: &str) -> (String, String) {
        let (scheme, rest) = link.split_once("://").unwrap_or(("", link));
        if scheme == "vmess" {
            let body = rest.split('#').next().unwrap_or(rest);
            if let Some(raw) = base64_decode(body) {
                if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                    if let Some(ps) = v.get("ps").and_then(|x| x.as_str()) {
                        return (scheme.to_string(), ps.to_string());
                    }
                }
            }
        }
        let name = rest.rsplit_once('#').map(|(_, f)| f).unwrap_or("");
        (scheme.to_string(), name.to_string())
    }

    /// Registry-user link identity: A-Box-<name> under any scheme,
    /// excluding the main/add-on names that share the prefix.
    pub fn is_user_identity(id: &(String, String)) -> bool {
        id.1.starts_with("A-Box-")
            && !MAIN.iter().any(|(s, n)| *s == id.0 && *n == id.1)
            && !ADDON.iter().any(|(s, n)| *s == id.0 && *n == id.1)
    }

    pub fn render(links: &[String]) -> String {
        let mut seen: Vec<&String> = Vec::new();
        for l in links {
            if !l.trim().is_empty() && !seen.contains(&l) {
                seen.push(l);
            }
        }
        if seen.is_empty() {
            String::new()
        } else {
            format!(
                "{}\n",
                seen.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        }
    }

    /// Preserve existing lines except stripped identities and the
    /// identities being replaced by `new_links`; append new links.
    /// Multiple new links may share one identity (snell variants).
    pub fn merge(existing: &str, strip: &[(&str, &str)], new_links: &[String]) -> String {
        let replaced: Vec<(String, String)> = new_links.iter().map(|l| identity(l)).collect();
        let mut out: Vec<String> = existing
            .lines()
            .map(|l| l.trim_end().to_string())
            .filter(|l| !l.trim().is_empty())
            .filter(|l| {
                let id = identity(l);
                !strip.iter().any(|(s, n)| *s == id.0 && *n == id.1) && !replaced.contains(&id)
            })
            .collect();
        out.extend(new_links.iter().cloned());
        render(&out)
    }

    pub fn merge_owned(existing: &str, strip: &[(String, String)], new_links: &[String]) -> String {
        let refs: Vec<(&str, &str)> = strip
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        merge(existing, &refs, new_links)
    }

    pub fn strip(existing: &str, strip: &[(&str, &str)]) -> String {
        merge(existing, strip, &[])
    }

    pub fn read_existing(root: &Path) -> String {
        // Legacy Rust path etc/ddr/subscription.txt migrates on
        // first merge so an upgrade never loses issued links.
        crate::safe_open::read_capped_string(root.join(TXT_REL), crate::safe_open::CAP_CONFIG_BYTES)
            .or_else(|_| {
                crate::safe_open::read_capped_string(
                    root.join("etc/ddr/subscription.txt"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                )
            })
            .unwrap_or_default()
    }

    /// (rel, bytes) pair: txt + base64 of the same text.
    pub fn files(text: &str) -> Vec<(String, Vec<u8>)> {
        vec![
            (TXT_REL.to_string(), text.as_bytes().to_vec()),
            (
                B64_REL.to_string(),
                format!("{}\n", base64_encode(text.as_bytes())).into_bytes(),
            ),
        ]
    }

    pub fn count(text: &str) -> usize {
        text.lines().filter(|l| !l.trim().is_empty()).count()
    }
}

// ------------------------------------------------------------ config gen

/// Xray management API (N11): loopback dokodemo-door inbound the
/// user guard / stats consumers already dial (`xray api rmu/rmi/
/// statsquery --server 127.0.0.1:10085`). Without it those calls
/// fail against a config this generator wrote.
pub const XRAY_API_LISTEN: &str = "127.0.0.1";
pub const XRAY_API_PORT: u16 = 10085;
pub const XRAY_API_TAG: &str = "api";

/// Actual management API port from the live xray config under
/// `root` (api inbound), defaulting to 10085 when no config /
/// no api inbound is readable. Guard/stats consumers must dial
/// this, not the constant, once the port is configurable.
pub fn xray_api_port(root: &Path) -> u16 {
    let Ok(text) = crate::safe_open::read_capped_string(
        root.join("usr/local/etc/xray/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) else {
        return XRAY_API_PORT;
    };
    let Ok(cfg) = crate::jsonc::parse_jsonc(&text) else {
        return XRAY_API_PORT;
    };
    cfg.get("inbounds")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|ib| ib.get("tag").and_then(|t| t.as_str()) == Some(XRAY_API_TAG))
        })
        .and_then(|ib| ib.get("port").and_then(|p| p.as_u64()))
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p >= 1)
        .unwrap_or(XRAY_API_PORT)
}

/// Xray config: VLESS+Reality+Vision and/or SS2022 inbounds per mode,
/// plus the loopback API inbound + `api`/`stats`/`policy` blocks
/// (per-user counters keyed by client `email`, `<tag>/main` for the
/// main credential, matching the registry `<tag>/<name>` shape).
/// cn_block adds routing with the gstatic whitelist FIRST (Loyalsoldier
/// geosite:cn mis-includes gstatic.com), then geosite:cn / geoip:cn
/// to blackhole. Head rules mirror Bash build_xray_config: api,
/// loopback block, bittorrent block, geosite:category-ads-all
/// block; domainStrategy IPOnDemand so the ip guard also covers
/// domains resolving to loopback (AsIs would bypass it).
pub fn xray_config(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Value> {
    spec.validate()?;
    let mut inbounds = Vec::new();
    if spec.wants_vless() {
        let uuid = secrets.require_uuid()?;
        let (priv_key, _pub_key, short_id) = secrets.require_reality()?;
        inbounds.push(json!({
            "tag": "vless-in",
            "listen": spec.listen,
            "port": spec.vless_port,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": uuid, "flow": "xtls-rprx-vision",
                             "email": "vless-in/main"}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "target": format!("{}:443", spec.sni),
                    "serverNames": [spec.sni],
                    "privateKey": priv_key,
                    "shortIds": [short_id],
                    "minClientVer": "1.8.2"
                }
            },
            "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
        }));
    }
    if spec.wants_xhttp() {
        // Bash build_xray_config `xhttp` def verbatim: tag xhttp,
        // email xhttp/main, network xhttp + security reality,
        // xhttpSettings mode auto path /xhttp, realitySettings
        // target <sni>:443 + minClientVer 1.8.2, sniffing routeOnly.
        let uuid = secrets.require_uuid()?;
        let (priv_key, _pub_key, short_id) = secrets.require_reality()?;
        inbounds.push(json!({
            "listen": spec.listen,
            "port": spec.xhttp_port,
            "protocol": "vless",
            "tag": "xhttp",
            "settings": {
                "clients": [{"id": uuid, "email": "xhttp/main"}],
                "decryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "xhttpSettings": {"mode": "auto", "path": "/xhttp"},
                "realitySettings": {
                    "target": format!("{}:443", spec.sni),
                    "serverNames": [spec.sni],
                    "privateKey": priv_key,
                    "shortIds": [short_id],
                    "minClientVer": "1.8.2"
                }
            },
            "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
        }));
    }
    if spec.wants_ss() {
        // No settings.clients email here: adding a client turns
        // the SS2022 password into the server iPSK and the main
        // link's single PSK would no longer authenticate (Bash
        // ss def likewise carries no clients; multi-user rows are
        // synced by users::sync_users with their own secrets).
        inbounds.push(json!({
            "tag": "ss-in",
            "listen": spec.listen,
            "port": spec.ss_port,
            "protocol": "shadowsocks",
            "settings": {
                "method": secrets.ss_method()?,
                "password": secrets.require_password()?,
                "network": "tcp,udp"
            }
        }));
    }
    if inbounds.is_empty() {
        return Err(invalid(format!(
            "mode {} yields no xray inbound",
            spec.mode
        )));
    }
    // Management API inbound, hardcoded loopback (Bash
    // build_xray_config): the gRPC API has no authentication, so
    // listen is never derived from spec.listen (may be ::/0.0.0.0).
    inbounds.push(json!({
        "tag": XRAY_API_TAG,
        "listen": XRAY_API_LISTEN,
        "port": spec.api_port,
        "protocol": "dokodemo-door",
        "settings": {"address": XRAY_API_LISTEN}
    }));
    // cn-block segment is owned by cnblock::inject_xray (Bash shape);
    // generator emits the api + loopback head rules it inserts after.
    // Api rule first: proxy clients must not reach loopback (the
    // second rule), while the control plane itself is unaffected.
    let rules = vec![
        json!({"type": "field", "inboundTag": [XRAY_API_TAG],
               "outboundTag": XRAY_API_TAG}),
        json!({"type": "field", "ip": ["127.0.0.0/8", "::1/128"],
               "outboundTag": "block"}),
        json!({"type": "field", "protocol": ["bittorrent"],
               "outboundTag": "block"}),
        json!({"type": "field", "domain": ["geosite:category-ads-all"],
               "outboundTag": "block"}),
    ];
    Ok(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": XRAY_API_TAG,
                "services": ["HandlerService", "LoggerService", "StatsService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": true,
                             "statsUserDownlink": true}},
            "system": {"statsInboundUplink": true,
                       "statsInboundDownlink": true}
        },
        "inbounds": inbounds,
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": XRAY_API_TAG, "protocol": "freedom"}
        ],
        "routing": {"domainStrategy": "IPOnDemand", "rules": rules}
    }))
}

/// sing-box config: vless-reality / shadowsocks / hysteria2 inbounds
/// per mode in one process. cn_block uses remote binary rule-sets
/// (geosite-cn / geoip-cn .srs) with the gstatic whitelist first.
pub fn singbox_config(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Value> {
    spec.validate()?;
    let mut inbounds = Vec::new();
    if spec.wants_vless() {
        let uuid = secrets.require_uuid()?;
        let (priv_key, _pub_key, short_id) = secrets.require_reality()?;
        inbounds.push(json!({
            "type": "vless",
            "tag": "vless-in",
            "listen": spec.listen,
            "listen_port": spec.vless_port,
            "tcp_fast_open": true,
            "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": true,
                "server_name": spec.sni,
                "reality": {
                    "enabled": true,
                    "handshake": {"server": spec.sni, "server_port": 443},
                    "private_key": priv_key,
                    "short_id": [short_id]
                }
            }
        }));
    }
    if spec.wants_ss() {
        inbounds.push(json!({
            "type": "shadowsocks",
            "tag": "ss-in",
            "listen": spec.listen,
            "listen_port": spec.ss_port,
            "tcp_fast_open": true,
            "method": secrets.ss_method()?,
            "password": secrets.require_password()?
        }));
    }
    if spec.wants_hy2() {
        let tls = if spec.acme_active() {
            // Explicit ACME opt-in for sing-box builtin hy2:
            // CertMagic inside sing-box issues/renews; HTTP-01 on
            // alt port 80, DNS-01 via Cloudflare token.
            let mut acme = json!({
                "domain": [spec.hy2_domain],
                "email": format!("admin@{}", spec.hy2_domain),
                "data_directory": "/etc/sing-box/acme",
                "alternative_http_port": 80
            });
            if spec.acme_challenge() == "dns" {
                acme["dns01_challenge"] = json!({
                    "provider": "cloudflare",
                    "api_token": spec.acme_token
                });
            }
            json!({
                "enabled": true,
                "server_name": spec.hy2_domain,
                "acme": acme
            })
        } else {
            json!({
                "enabled": true,
                "server_name": hy2_server_name(spec),
                "certificate_path": "/etc/hysteria/server.crt",
                "key_path": "/etc/hysteria/server.key"
            })
        };
        // Bash hy2 def: up_mbps=HY2_DOWN (server->client),
        // down_mbps=HY2_UP, salamander obfs, masquerade, alpn h3.
        let mut hy2_in = json!({
            "type": "hysteria2",
            "tag": "hy2-in",
            "listen": spec.listen,
            "listen_port": spec.hy2_port,
            "up_mbps": spec.hy2_down_mbps,
            "down_mbps": spec.hy2_up_mbps,
            "users": [{"password": secrets.require_hy2_password()?}],
            "masquerade": spec.hy2_masq_url,
            "tls": tls
        });
        hy2_in["tls"]["alpn"] = json!(["h3"]);
        let obfs = secrets.hy2_obfs()?;
        if !obfs.is_empty() {
            hy2_in["obfs"] = json!({"type": "salamander", "password": obfs});
        }
        inbounds.push(hy2_in);
    }
    if inbounds.is_empty() {
        return Err(invalid(format!(
            "mode {} yields no sing-box inbound",
            spec.mode
        )));
    }
    // cn-block segment owned by cnblock::inject_singbox. Head
    // rules mirror Bash: sniff, resolve (so the loopback ip_cidr
    // reject also covers domains), loopback reject, BT reject.
    let route = json!({"final": "direct", "auto_detect_interface": true,
        "rules": [{"network": ["tcp"], "action": "sniff"},
                  {"action": "resolve"},
                  {"ip_cidr": ["127.0.0.0/8", "::1/128"], "action": "reject"},
                  {"protocol": "bittorrent", "action": "reject"}]});
    Ok(json!({
        "log": {"level": "warn", "timestamp": true},
        "inbounds": inbounds,
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": route
    }))
}

fn hy2_server_name(spec: &DeploySpec) -> String {
    if !spec.hy2_domain.is_empty() {
        spec.hy2_domain.clone()
    } else if !spec.server.is_empty() && valid_domain(&spec.server.to_ascii_lowercase()) {
        spec.server.to_ascii_lowercase()
    } else {
        spec.sni.clone()
    }
}

/// Hy2 traffic-stats API (Bash hy2_stats_yaml_block): loopback
/// only, secret-authenticated. The secret's single source is the
/// persisted file below -- the same file the quota consumer
/// (`bootstrap_guard::hy2_stats_secret`, Bash hy2_stats_secret)
/// reads -- never derived from the hy2 auth password (clients know
/// that) and never rotated by a redeploy.
pub const HY2_STATS_LISTEN: &str = "127.0.0.1:29173";
pub const HY2_STATS_SECRET_REL: &str = "etc/ddr/optbatch/hy2-stats-secret";

fn valid_hy2_stats_secret(s: &str) -> bool {
    s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Persisted hy2 stats secret, created 0600 (dir 0700) on first
/// use; malformed content is regenerated (Bash semantics).
/// Symlinked dir/file is refused, never followed.
pub fn hy2_stats_secret(root: &Path) -> io::Result<String> {
    let dir = root.join("etc/ddr/optbatch");
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(invalid_data(format!(
                "hy2 stats state dir {} is not a real directory",
                dir.display()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(&dir)?;
            if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
                return Err(invalid_data("hy2 stats state dir is not a real directory"));
            }
        }
        Err(e) => return Err(e),
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let path = root.join(HY2_STATS_SECRET_REL);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => {
            let text =
                crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)?;
            let text = text.trim();
            if valid_hy2_stats_secret(text) {
                return Ok(text.to_string());
            }
        }
        Ok(_) => {
            return Err(invalid_data(format!(
                "hy2 stats secret {} is not a regular file; refusing",
                path.display()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let secret = hex(&urandom(32)?);
    tx::atomic_write(&path, format!("{secret}\n").as_bytes(), 0o600)?;
    Ok(secret)
}

/// Adopt a live yaml trafficStats secret into the persisted file
/// when the file has no valid secret yet (first Rust redeploy of a
/// Bash deployment): the live secret is kept, not clobbered, and
/// becomes the single source from then on. Returns the secret to
/// emit. A valid persisted secret always wins over the live yaml.
fn hy2_stats_secret_preserving(root: &Path, live_yaml: Option<&str>) -> io::Result<String> {
    let path = root.join(HY2_STATS_SECRET_REL);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if m.file_type().is_file() {
            if let Ok(text) =
                crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
            {
                let text = text.trim();
                if valid_hy2_stats_secret(text) {
                    return Ok(text.to_string());
                }
            }
        } else {
            return Err(invalid_data(format!(
                "hy2 stats secret {} is not a regular file; refusing",
                path.display()
            )));
        }
    }
    if let Some(live) = live_yaml {
        if let Some(block) = yaml_top_block(live, "trafficStats") {
            for line in block.lines() {
                if let Some(rest) = line.trim().strip_prefix("secret:") {
                    let v = rest.trim().trim_matches(['"', '\'']);
                    if valid_hy2_stats_secret(v) {
                        // Persist the adopted secret (0600) via the
                        // same creation path, then return it.
                        let dir = root.join("etc/ddr/optbatch");
                        match fs::symlink_metadata(&dir) {
                            Ok(m) if m.file_type().is_dir() => {}
                            Ok(_) => {
                                return Err(invalid_data(
                                    "hy2 stats state dir is not a real directory",
                                ))
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                                fs::create_dir_all(&dir)?;
                            }
                            Err(e) => return Err(e),
                        }
                        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                        tx::atomic_write(&path, format!("{v}\n").as_bytes(), 0o600)?;
                        return Ok(v.to_string());
                    }
                }
            }
        }
    }
    hy2_stats_secret(root)
}

/// Canonical trafficStats yaml block (Bash hy2_stats_yaml_block).
pub fn hy2_traffic_stats_block(secret: &str) -> String {
    format!("trafficStats:\n  listen: {HY2_STATS_LISTEN}\n  secret: \"{secret}\"\n")
}

/// Hysteria2 server config.yaml. cn_block ACL puts the gstatic
/// whitelist first, then reject(geosite:cn)/reject(geoip:cn)
/// (fleet-verified syntax). TLS cert/key paths are fixed; the
/// self-signed pair is provisioned by
/// `ensure_hy2_self_signed_cert`.
///
/// The trafficStats secret here is a fresh random placeholder:
/// this generator is pure (no root), so the persisted same-source
/// secret is spliced in by `preserve_existing` /
/// `hysteria_yaml_with_stats_secret` before any real write. A
/// placeholder that somehow lands unwritten-through-preserve is
/// unknown to everyone (stats auth fails closed), never a known
/// or password-derived value.
pub fn hysteria_yaml(spec: &DeploySpec, secrets: &Secrets) -> io::Result<String> {
    let placeholder = hex(&urandom(32)?);
    hysteria_yaml_with_stats_secret(spec, secrets, &placeholder)
}

/// As `hysteria_yaml`, with the persisted stats secret (see
/// `hy2_stats_secret`). A malformed secret is refused.
pub fn hysteria_yaml_with_stats_secret(
    spec: &DeploySpec,
    secrets: &Secrets,
    stats_secret: &str,
) -> io::Result<String> {
    if !valid_hy2_stats_secret(stats_secret) {
        return Err(invalid("hy2 trafficStats secret must be >=32 hex chars"));
    }
    spec.validate()?;
    let password = secrets.require_hy2_password()?;
    let listen = if spec.listen == "::" {
        format!(":{}", spec.hy2_port)
    } else if spec.listen.contains(':') {
        format!("[{}]:{}", spec.listen, spec.hy2_port)
    } else {
        format!("{}:{}", spec.listen, spec.hy2_port)
    };
    // ACME domain: CertMagic inside hysteria issues/renews into
    // /etc/hysteria/acme; tls: and acme: are mutually exclusive,
    // so the self-signed pair paths must NOT appear here (the old
    // generator emitted tls: + a trusted insecure=0 link, a cert
    // that could never validate).
    let tls_block = if spec.acme_active() {
        let q = |v: &str| serde_json::to_string(v).map_err(io::Error::other);
        let mut b = format!(
            "acme:\n  dir: /etc/hysteria/acme\n  domains:\n    - {}\n  email: {}\n",
            q(&spec.hy2_domain)?,
            q(&format!("admin@{}", spec.hy2_domain))?
        );
        if spec.acme_challenge() == "dns" {
            b.push_str(&format!(
                "  type: dns\n  dns:\n    name: cloudflare\n    config:\n      cloudflare_api_token: {}\n",
                q(&spec.acme_token)?
            ));
        } else {
            b.push_str("  type: http\n  http:\n    altPort: 80\n");
        }
        b
    } else {
        "tls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\n".to_string()
    };
    // Bash build_hysteria_config order: listen, tls/acme, obfs,
    // auth, bandwidth, masquerade, trafficStats. Bandwidth up is
    // server->client (HY2_DOWN), down is client->server (HY2_UP).
    let mut out = format!("listen: {listen}\n{tls_block}");
    let obfs = secrets.hy2_obfs()?;
    if !obfs.is_empty() {
        out.push_str(&format!(
            "obfs:\n  type: salamander\n  salamander:\n    password: '{}'\n",
            obfs.replace('\'', "''")
        ));
    }
    out.push_str(&format!(
        "auth:\n  type: password\n  password: '{}'\n",
        password.replace('\'', "''")
    ));
    out.push_str(&format!(
        "bandwidth:\n  up: {} mbps\n  down: {} mbps\n",
        spec.hy2_down_mbps, spec.hy2_up_mbps
    ));
    out.push_str(&format!(
        "masquerade:\n  type: proxy\n  proxy:\n    url: {}\n    rewriteHost: true\n",
        serde_json::to_string(&spec.hy2_masq_url).map_err(io::Error::other)?
    ));
    out.push_str(&hy2_traffic_stats_block(stats_secret));
    // acl cn-block block owned by cnblock::inject_hy2_yaml.
    Ok(out)
}

/// shadowsocks-rust (ssserver) config.json, tcp_and_udp.
/// cn_block is not expressible here (ssserver --acl file, wiring leg).
pub fn shadowsocks_config(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Value> {
    spec.validate()?;
    Ok(json!({
        "server": spec.listen,
        "server_port": spec.ss_port,
        "password": secrets.require_password()?,
        "method": secrets.ss_method()?,
        "mode": "tcp_and_udp",
        "timeout": 300,
        "fast_open": false
    }))
}

/// Subscription links for the inbounds this core/mode actually serves:
/// vless:// (Reality+Vision), ss:// (SIP002 base64url userinfo),
/// hysteria2://. Requires spec.server. Legacy pin-less form; prefer
/// `subscription_links_with_pin` whenever hy2 is self-signed.
pub fn subscription_links(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Vec<String>> {
    subscription_links_with_pin(spec, secrets, None)
}

/// As `subscription_links`, with the hy2 certificate pinSHA256
/// (colon-hex or plain 64-hex; normalized here, malformed refused).
/// A pin means the hy2 cert is self-signed, so the link is
/// `insecure=1&pinSHA256=<pin>` with `sni=localhost` (no domain,
/// Bash standalone shape) or `sni=<hy2_domain>` (sing-box builtin
/// self-signed for that domain). Without a pin, a hy2_domain is
/// treated as publicly trusted (`insecure=0`, ACME) and no domain
/// keeps the legacy pin-less `insecure=1`.
pub fn subscription_links_with_pin(
    spec: &DeploySpec,
    secrets: &Secrets,
    hy2_pin: Option<&str>,
) -> io::Result<Vec<String>> {
    let hy2_pin =
        match hy2_pin {
            Some(p) => Some(cert::normalize_pin(p).ok_or_else(|| {
                invalid(format!("hy2 pinSHA256 {p:?} is not a SHA256 fingerprint"))
            })?),
            None => None,
        };
    spec.validate()?;
    if spec.server.is_empty() {
        return Err(invalid(
            "server host required for subscription links (deploy.server)",
        ));
    }
    let host = host_for_link(&spec.server);
    let mut links = Vec::new();
    let serve_vless = spec.wants_vless() && matches!(spec.core, CoreKind::Xray | CoreKind::SingBox);
    let serve_ss = spec.wants_ss()
        && matches!(
            spec.core,
            CoreKind::Xray | CoreKind::SingBox | CoreKind::Shadowsocks
        );
    let serve_hy2 = spec.wants_hy2()
        && matches!(
            spec.core,
            CoreKind::Xray | CoreKind::SingBox | CoreKind::Hysteria
        );
    if serve_vless {
        let uuid = secrets.require_uuid()?;
        let (_priv, pub_key, short_id) = secrets.require_reality()?;
        links.push(format!(
            "vless://{uuid}@{host}:{}?encryption=none&flow=xtls-rprx-vision\
             &security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp\
             &headerType=none#A-Box-VLESS",
            spec.vless_port,
            pct_encode(&spec.sni),
            pct_encode(pub_key),
            pct_encode(short_id)
        ));
    }
    if spec.wants_xhttp() && spec.core == CoreKind::Xray {
        // Bash 13-clients XHTTP_URL shape: stream-one client mode,
        // host = Reality SNI, path /xhttp, fragment #XHTTP.
        let uuid = secrets.require_uuid()?;
        let (_priv, pub_key, short_id) = secrets.require_reality()?;
        links.push(format!(
            "vless://{uuid}@{host}:{}?encryption=none&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=xhttp&host={}&path=%2Fxhttp&mode=stream-one#XHTTP",
            spec.xhttp_port,
            pct_encode(&spec.sni),
            pct_encode(pub_key),
            pct_encode(short_id),
            pct_encode(&spec.sni)
        ));
    }
    if serve_ss {
        let userinfo = base64url_nopad(
            format!("{}:{}", secrets.ss_method()?, secrets.require_password()?).as_bytes(),
        );
        links.push(format!(
            "ss://{userinfo}@{host}:{}#A-Box-SS2022",
            spec.ss_port
        ));
    }
    if serve_hy2 {
        let pass = pct_encode(secrets.require_hy2_password()?);
        let obfs = secrets.hy2_obfs()?;
        let obfs_q = if obfs.is_empty() {
            String::new()
        } else {
            format!("&obfs=salamander&obfs-password={}", pct_encode(obfs))
        };
        if spec.acme_active() {
            // Publicly trusted cert for the domain: connect to the
            // domain itself (Bash host priority), never pin/insecure.
            links.push(format!(
                "hysteria2://{pass}@{}:{}?sni={}&insecure=0{obfs_q}#A-Box-Hy2",
                host_for_link(&spec.hy2_domain),
                spec.hy2_port,
                pct_encode(&spec.hy2_domain)
            ));
        } else if let Some(pin) = &hy2_pin {
            // Self-signed: pin the whole cert; SNI is the cert CN
            // (localhost, or the domain for sing-box builtin).
            let sni = if spec.hy2_domain.is_empty() {
                "localhost"
            } else {
                &spec.hy2_domain
            };
            links.push(format!(
                "hysteria2://{pass}@{host}:{}?sni={}&insecure=1&pinSHA256={}{obfs_q}#A-Box-Hy2",
                spec.hy2_port,
                pct_encode(sni),
                pct_encode(pin)
            ));
        } else {
            let insecure = if spec.hy2_domain.is_empty() { 1 } else { 0 };
            links.push(format!(
                "hysteria2://{pass}@{host}:{}?sni={}&insecure={insecure}{obfs_q}#A-Box-Hy2",
                spec.hy2_port,
                pct_encode(&hy2_server_name(spec))
            ));
        }
    }
    if links.is_empty() {
        return Err(invalid(format!(
            "core {} mode {} yields no subscription link",
            spec.core.name(),
            spec.mode
        )));
    }
    Ok(links)
}

/// The (rel-path, bytes) set apply_configs writes, without the
/// secrets file: config(s) for core/mode + etc/ddr/subscribe/uri-list.txt.
/// - xray core: xray config, plus hysteria yaml when mode wants hy2.
/// - sing-box core: sing-box config only (hy2 is an inbound there).
/// - hysteria / shadowsocks core: that config only.
pub fn config_files(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Vec<(String, Vec<u8>)>> {
    config_files_with_pin(spec, secrets, None)
}

/// As `config_files`, embedding the hy2 pinSHA256 in the
/// subscription link (see `subscription_links_with_pin`).
pub fn config_files_with_pin(
    spec: &DeploySpec,
    secrets: &Secrets,
    hy2_pin: Option<&str>,
) -> io::Result<Vec<(String, Vec<u8>)>> {
    spec.validate()?;
    let pretty = |v: &Value| -> io::Result<Vec<u8>> {
        Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(v).map_err(io::Error::other)?
        )
        .into_bytes())
    };
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    match spec.core {
        CoreKind::Xray => {
            files.push((
                CoreKind::Xray.config_rel().to_string(),
                pretty(&xray_config(spec, secrets)?)?,
            ));
            if spec.wants_hy2() {
                files.push((
                    CoreKind::Hysteria.config_rel().to_string(),
                    hysteria_yaml(spec, secrets)?.into_bytes(),
                ));
            }
        }
        CoreKind::SingBox => files.push((
            CoreKind::SingBox.config_rel().to_string(),
            pretty(&singbox_config(spec, secrets)?)?,
        )),
        CoreKind::Hysteria => files.push((
            CoreKind::Hysteria.config_rel().to_string(),
            hysteria_yaml(spec, secrets)?.into_bytes(),
        )),
        CoreKind::Shadowsocks => files.push((
            CoreKind::Shadowsocks.config_rel().to_string(),
            pretty(&shadowsocks_config(spec, secrets)?)?,
        )),
    }
    let links = subscription_links_with_pin(spec, secrets, hy2_pin)?;
    files.push((
        "etc/ddr/subscribe/uri-list.txt".to_string(),
        format!("{}\n", links.join("\n")).into_bytes(),
    ));
    Ok(files)
}

// ------------------------------------------------- hy2 self-signed cert

/// Rel paths of the hy2 TLS pair every generated config points at
/// (`/etc/hysteria/server.crt` + `server.key`).
pub const HY2_CERT_REL: &str = "etc/hysteria/server.crt";
pub const HY2_KEY_REL: &str = "etc/hysteria/server.key";

/// Does this spec serve hy2 from a self-signed cert? Bash: native
/// hysteria with a domain is ACME (trusted, no pin); sing-box
/// builtin hy2 is always self-signed (CN = domain when set, else
/// localhost); no domain is always self-signed CN=localhost.
fn hy2_self_signed(spec: &DeploySpec) -> bool {
    spec.wants_hy2()
        && matches!(
            spec.core,
            CoreKind::Xray | CoreKind::SingBox | CoreKind::Hysteria
        )
        && !spec.acme_active()
}

/// Production-only (root == "/") ownership normalization, Bash
/// `prepare_abox_runtime_permissions` end state: dir root:group
/// 0750, key/cert root:group 0640, group = the reading service's.
/// Sandbox roots and missing accounts are a no-op; a failed chown
/// as root is an error (the service could not read its key).
fn normalize_hy2_cert_perms(root: &Path, spec: &DeploySpec) -> io::Result<()> {
    if root != Path::new("/") || unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let user = if spec.core == CoreKind::SingBox {
        "abox-singbox"
    } else {
        "abox-hysteria"
    };
    let Some((_uid, gid)) = tx::service_account(user) else {
        return Ok(());
    };
    for (rel, mode) in [
        ("etc/hysteria", 0o750),
        (HY2_KEY_REL, 0o640),
        (HY2_CERT_REL, 0o640),
    ] {
        // fchown+fchmod on O_NOFOLLOW handle: symlink target untouched.
        crate::safe_open::chown_nofollow(&root.join(rel), 0, gid, Some(mode))?;
    }
    Ok(())
}

fn hy2_cert_inner(
    root: &Path,
    spec: &DeploySpec,
    force_regenerate: bool,
) -> io::Result<Option<(String, bool)>> {
    spec.validate()?;
    if !hy2_self_signed(spec) {
        return Ok(None);
    }
    let key = root.join(HY2_KEY_REL);
    let crt = root.join(HY2_CERT_REL);
    if !force_regenerate {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Some(pin) = cert::existing_pair_pin(&key, &crt, now) {
            normalize_hy2_cert_perms(root, spec)?;
            return Ok(Some((pin, false)));
        }
    }
    // Bash call sites: CN=localhost (native) or the hy2 domain
    // (sing-box builtin), extra SAN host = public IPv4 when known.
    let cn = if spec.core == CoreKind::SingBox && !spec.hy2_domain.is_empty() {
        spec.hy2_domain.as_str()
    } else {
        "localhost"
    };
    let extra = if spec.server.parse::<std::net::Ipv4Addr>().is_ok() {
        spec.server.as_str()
    } else {
        ""
    };
    let pin = cert::generate_self_signed_cert_atomically(&key, &crt, cn, extra)?;
    normalize_hy2_cert_perms(root, spec)?;
    Ok(Some((pin, true)))
}

/// Ensure the hy2 self-signed pair exists and is usable, returning
/// its pinSHA256 colon-hex for the subscription link. `Ok(None)`
/// when hy2 is not served self-signed (no hy2, or trusted/ACME
/// domain on a native core). A still-valid matching pair is reused
/// so re-applying configs does not rotate the pin under issued
/// links (Bash fresh-deploy regenerates; use
/// `provision_hy2_self_signed_cert` for that).
pub fn ensure_hy2_self_signed_cert(root: &Path, spec: &DeploySpec) -> io::Result<Option<String>> {
    Ok(hy2_cert_inner(root, spec, false)?.map(|(pin, _)| pin))
}

/// Always generate a fresh hy2 self-signed pair (Bash deploy
/// behavior), returning the new pin. `Ok(None)` as above.
#[cfg(test)] // fresh-deploy variant; production reuses via ensure_ (pin stability)
pub fn provision_hy2_self_signed_cert(
    root: &Path,
    spec: &DeploySpec,
) -> io::Result<Option<String>> {
    Ok(hy2_cert_inner(root, spec, true)?.map(|(pin, _)| pin))
}

/// Enabled registry rows under etc/ddr/users.d (content-truth, like
/// users::list_registries; duplicated here to avoid a core<->users
/// cycle in the standalone test crates).
fn registry_rows(root: &Path) -> io::Result<Vec<Value>> {
    // Same fail-closed contract as users::list_registries
    // (leg2 residual 9): corrupt/unreadable registry = Err,
    // never a partial list a redeploy would sync from.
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
        out.push(v);
    }
    Ok(out)
}

fn user_enabled_row(u: &Value) -> bool {
    u.get("disabled").and_then(|v| v.as_bool()) != Some(true)
        && u.get("blocked")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .is_empty()
}

/// Merge one generated core config with what is already live:
/// add-on inbounds (tags the generator does not own) survive a
/// redeploy, and enabled registry users are re-synced into the
/// generated main inbounds next to the main credential. Without
/// this a redeploy silently deleted trojan/tuic/argo/... inbounds
/// and every multi-user client while their links stayed issued.
fn preserve_json_config(root: &Path, rel: &str, generated: &[u8]) -> io::Result<Vec<u8>> {
    let core_name = if rel.contains("sing-box") {
        "sing-box"
    } else {
        "xray"
    };
    let mut cfg: Value = serde_json::from_slice(generated)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let existing: Option<Value> =
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .ok()
            .filter(|t| !t.trim().is_empty())
            .and_then(|t| crate::jsonc::parse_jsonc(&t).ok());
    let gen_tags: Vec<String> = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.get("tag").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    // Registry users into generated inbounds.
    for reg in registry_rows(root)? {
        if reg.get("core").and_then(|v| v.as_str()) != Some(core_name) {
            continue;
        }
        let tag = reg.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        // Bash registry tags (vision/ss/hy2) map onto the Rust
        // inbound tags; without the alias a Bash-deployed user
        // registry is silently dropped on the first Rust deploy.
        let tag = match tag {
            "vision" if !gen_tags.iter().any(|t| t == "vision") => "vless-in",
            "ss" if !gen_tags.iter().any(|t| t == "ss") => "ss-in",
            "hy2" if !gen_tags.iter().any(|t| t == "hy2") => "hy2-in",
            other => other,
        };
        let protocol = reg.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        let Some(inbound) = cfg
            .get_mut("inbounds")
            .and_then(|v| v.as_array_mut())
            .and_then(|a| {
                a.iter_mut()
                    .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
            })
        else {
            continue;
        };
        let users: Vec<&Value> = reg
            .get("users")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter(|u| user_enabled_row(u)).collect())
            .unwrap_or_default();
        if users.is_empty() {
            continue;
        }
        let get = |u: &Value, k: &str| u.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        if core_name == "xray" {
            let clients = inbound
                .pointer_mut("/settings/clients")
                .and_then(|v| v.as_array_mut());
            if let Some(clients) = clients {
                for u in &users {
                    let entry = if protocol.contains("vless") {
                        json!({"id": get(u, "uuid"),
                               "flow": if get(u,"flow").is_empty() { "xtls-rprx-vision".into() } else { get(u,"flow") },
                               "email": get(u, "email")})
                    } else {
                        json!({"password": get(u, "secret"), "email": get(u, "email")})
                    };
                    let key = if protocol.contains("vless") {
                        "id"
                    } else {
                        "password"
                    };
                    if !clients
                        .iter()
                        .any(|c| c.get(key).and_then(|v| v.as_str()) == entry[key].as_str())
                    {
                        clients.push(entry);
                    }
                }
            }
        } else {
            let itype = inbound
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(list) = inbound.get_mut("users").and_then(|v| v.as_array_mut()) {
                for u in &users {
                    let entry = match itype.as_str() {
                        "vless" => json!({"name": get(u,"name"), "uuid": get(u,"uuid"),
                        "flow": if get(u,"flow").is_empty() { "xtls-rprx-vision".into() } else { get(u,"flow") }}),
                        "tuic" => json!({"name": get(u,"name"), "uuid": get(u,"uuid"),
                        "password": get(u,"secret")}),
                        "socks" | "mixed" => json!({"username": get(u,"login"),
                        "password": get(u,"secret")}),
                        "snell" => json!({"name": get(u,"name"), "psk": get(u,"secret")}),
                        _ => json!({"name": get(u,"name"), "password": get(u,"secret")}),
                    };
                    if !list.iter().any(|e| e == &entry) {
                        list.push(entry);
                    }
                }
            }
        }
    }
    // Add-on inbounds from the live config (main tags the new mode
    // no longer serves are dropped, not preserved as stale nodes).
    const MAIN_TAGS: &[&str] = &[
        "vless-in", "ss-in", "hy2-in", "xhttp", "api",
        // Legacy Bash main tags: superseded by the generated
        // inbounds above, never preserved as add-on duplicates.
        "vision", "ss", "hy2",
    ];
    if let Some(old) = existing {
        if let Some(old_inbounds) = old.get("inbounds").and_then(|v| v.as_array()) {
            if let Some(inbounds) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
                for ib in old_inbounds {
                    let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                    if !tag.is_empty()
                        && !gen_tags.iter().any(|t| t == tag)
                        && !MAIN_TAGS.contains(&tag)
                    {
                        inbounds.push(ib.clone());
                    }
                }
            }
        }
    }
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
    )
    .into_bytes())
}

/// Top-level YAML block (`acme:` / `auth:` / `tls:`) extraction.
pub fn yaml_top_block(text: &str, key: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with(&format!("{key}:")) {
            inside = true;
            out.push(line);
            continue;
        }
        if inside && (line.starts_with(' ') || line.starts_with('\t')) {
            out.push(line);
            continue;
        }
        if inside {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(format!("{}\n", out.join("\n")))
    }
}

pub fn yaml_strip_top_block(text: &str, key: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with(&format!("{key}:")) {
            inside = true;
            continue;
        }
        if inside && (line.starts_with(' ') || line.starts_with('\t')) {
            continue;
        }
        inside = false;
        out.push(line);
    }
    let mut s = out.join("\n");
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// Hysteria yaml preservation: a live acme: block (set by
/// `acme apply`) and a managed multi-user auth block survive a
/// redeploy whose spec does not itself carry them; generated
/// acme:/auth: always win when present. A generated tls: block is
/// an explicit self-signed spec (ACME -> self-signed switch): it
/// must win over the live acme: block, never be stripped to keep
/// ACME alive against the operator's switch. Only a generated
/// config carrying neither acme: nor tls: inherits the live acme:.
///
/// trafficStats is always (re)spliced with the persisted
/// same-source secret (`hy2_stats_secret_preserving`): the
/// generator's placeholder never lands, a valid persisted secret
/// is never rotated by a redeploy, and a live-only secret is
/// adopted into the file instead of clobbered. This runs even on
/// first deploy (no live config) so the written yaml and the
/// quota consumer agree from the start.
fn preserve_hy2_yaml(root: &Path, generated: &[u8]) -> io::Result<Vec<u8>> {
    let gen = String::from_utf8_lossy(generated).into_owned();
    let cur = crate::safe_open::read_capped_string(
        root.join("etc/hysteria/config.yaml"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok();
    let mut out = gen.clone();
    if let Some(cur) = &cur {
        if yaml_top_block(&out, "acme").is_none() && yaml_top_block(&out, "tls").is_none() {
            if let Some(acme) = yaml_top_block(cur, "acme") {
                out = yaml_strip_top_block(&out, "tls");
                out.push_str(&acme);
            }
        }
        let cur_auth = yaml_top_block(cur, "auth").unwrap_or_default();
        if cur_auth.contains("userpass") && !out.contains("userpass") {
            out = yaml_strip_top_block(&out, "auth");
            // Managed markers ride along so users::sync_hy2_yaml can
            // find/replace the block later.
            if cur.contains("# A-Box users begin (managed)") {
                out.push_str("# A-Box users begin (managed)\n");
                out.push_str(&cur_auth);
                out.push_str("# A-Box users end\n");
            } else {
                out.push_str(&cur_auth);
            }
        }
    }
    let secret = hy2_stats_secret_preserving(root, cur.as_deref())?;
    out = yaml_strip_top_block(&out, "trafficStats");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&hy2_traffic_stats_block(&secret));
    Ok(out.into_bytes())
}

/// Apply the shared-state preservation rules to a generated file
/// set before it is written: subscription merge (+.b64), add-on
/// inbound + registry-user merge, hy2 acme/auth preservation.
/// Returns notes. Used by apply_configs and deploy_atomic so both
/// deploy paths behave identically.
pub fn preserve_existing(
    root: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    let mut sub_b64: Option<Vec<u8>> = None;
    for (rel, data) in files.iter_mut() {
        match rel.as_str() {
            subscription::TXT_REL => {
                let generated = String::from_utf8_lossy(data).into_owned();
                let new_links: Vec<String> = generated.lines().map(String::from).collect();
                let existing = subscription::read_existing(root);
                let before = subscription::count(&existing);
                let merged = subscription::merge(&existing, subscription::MAIN, &new_links);
                let after = subscription::count(&merged);
                if before > 0 {
                    notes.push(format!(
                        "subscription merged: {before} existing -> {after} link(s) (add-on/user links preserved)"
                    ));
                }
                sub_b64 = Some(format!("{}\n", base64_encode(merged.as_bytes())).into_bytes());
                *data = merged.into_bytes();
            }
            "usr/local/etc/xray/config.json" | "etc/sing-box/config.json" => {
                *data = preserve_json_config(root, rel, data)?;
            }
            "etc/hysteria/config.yaml" => {
                *data = preserve_hy2_yaml(root, data)?;
            }
            _ => {}
        }
    }
    if let Some(b64) = sub_b64 {
        files.retain(|(r, _)| r != subscription::B64_REL);
        files.push((subscription::B64_REL.to_string(), b64));
    }
    Ok(notes)
}

/// Renewal-check timer units written whenever ACME is deployed
/// (same content as wallos_acme::acme_renew_timer_units; duplicated
/// here so core stays standalone in test crates).
pub fn acme_timer_files() -> Vec<(String, Vec<u8>)> {
    vec![
        (
            "etc/systemd/system/abox-acme-renew.service".into(),
            // --live alone never opens live: the renew run also
            // needs both env gates, baked into the unit (same
            // pattern as the guard cron lines in ops.rs).
            b"[Unit]\nDescription=A-Box ACME certificate renewal check\nAfter=network-online.target\n\n[Service]\nType=oneshot\nEnvironment=ABOX_RS_ALLOW_LIVE=1\nEnvironment=ABOX_RS_ALLOW_PROD_APPLY=1\nExecStart=/usr/local/bin/abox-rs acme renew --root / --live\n".to_vec(),
        ),
        (
            "etc/systemd/system/abox-acme-renew.timer".into(),
            b"[Unit]\nDescription=Daily A-Box ACME renewal check\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".to_vec(),
        ),
    ]
}

/// Service user that runs the ACME-issuing core and must own its
/// CertMagic storage (units run as abox-*; a root-owned 0700 dir
/// locks issuance out entirely).
pub fn acme_service_user(spec: &DeploySpec) -> &'static str {
    if spec.core == CoreKind::SingBox {
        "abox-singbox"
    } else {
        "abox-hysteria"
    }
}

/// ACME storage dir for the active challenge (hysteria CertMagic
/// or sing-box), created 0700 so issued keys are not world-readable.
/// A symlinked dir is refused, never followed or chowned.
/// Production only (root == "/", euid 0, account exists): the dir
/// is chowned to the service user/group (0700 kept) and its parent
/// to root:service-group 0750 so the service can traverse to it --
/// same end state as `normalize_hy2_cert_perms`. Sandbox roots and
/// missing accounts are a chown no-op; a failed chown as root is
/// an error (issuance would fail later, less clearly).
pub fn ensure_acme_dir(root: &Path, spec: &DeploySpec) -> io::Result<Option<String>> {
    if !spec.acme_active() {
        return Ok(None);
    }
    let rel = if spec.core == CoreKind::SingBox {
        "etc/sing-box/acme"
    } else {
        "etc/hysteria/acme"
    };
    let dir = root.join(rel);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(invalid_data(format!(
                "acme dir {} is not a real directory; refusing",
                dir.display()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(&dir)?;
            if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
                return Err(invalid_data("acme dir is not a real directory"));
            }
        }
        Err(e) => return Err(e),
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    if root == Path::new("/") && unsafe { libc::geteuid() } == 0 {
        if let Some((uid, gid)) = tx::service_account(acme_service_user(spec)) {
            let chown = |path: &Path, uid: u32, gid: u32, mode: u32| -> io::Result<()> {
                crate::safe_open::chown_nofollow(path, uid, gid, Some(mode))
            };
            if let Some(parent) = dir.parent() {
                if fs::symlink_metadata(parent)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false)
                {
                    chown(parent, 0, gid, 0o750)?;
                }
            }
            chown(&dir, uid, gid, 0o700)?;
        }
    }
    Ok(Some(rel.to_string()))
}

/// Generate + write configs and subscription in one Tx (0600 each).
/// Missing secrets are generated first, then the hy2 self-signed
/// pair is ensured (its own atomic pair-write in cert.rs; a reused
/// pair is untouched, a regenerated one only replaces a missing /
/// expired / mismatched pair whose pin was already unusable) so the
/// subscription link can embed the pin. If any secrets were
/// generated (or a secrets file already exists) the full set
/// persists to etc/ddr/.env (Bash keys) in the same Tx. Returns
/// written rel paths (cert/key included when newly generated).
/// Test-only (see module header): production uses
/// main::deploy_converge.
#[cfg(test)]
pub fn apply_configs(
    root: &Path,
    spec: &DeploySpec,
    secrets: &mut Secrets,
) -> io::Result<Vec<String>> {
    let filled = secrets.fill_missing()?;
    // Fail before touching the cert pair when links cannot be built.
    spec.validate()?;
    if spec.server.is_empty() {
        return Err(invalid(
            "server host required for subscription links (deploy.server)",
        ));
    }
    let cert_state = hy2_cert_inner(root, spec, false)?;
    let pin = cert_state.as_ref().map(|(pin, _)| pin.as_str());
    let mut files = config_files_with_pin(spec, secrets, pin)?;
    let preserve_notes = preserve_existing(root, &mut files)?;
    let acme_dir = ensure_acme_dir(root, spec)?;
    if acme_dir.is_some() {
        files.extend(acme_timer_files());
    }
    {
        // Bash truth: secrets persist as .env keys, never a
        // Rust-only .secrets.json. Always merge (lossless), even
        // when every secret was supplied by the caller: otherwise
        // a later subscription rebuild cannot find the uuid/keys.
        let _ = &filled;
        files.retain(|(r, _)| r != "etc/ddr/.env");
        files.push(("etc/ddr/.env".to_string(), env_with_secrets(root, secrets)));
    }
    let mut tx = Tx::begin(root)?;
    let mut changed = preserve_notes;
    if let Some(rel) = acme_dir {
        changed.push(format!(
            "acme {} {} dir={rel} (issuance on service start; verify with `acme status`)",
            spec.acme_challenge(),
            spec.hy2_domain
        ));
    }
    if let Some((_, true)) = &cert_state {
        changed.push(HY2_KEY_REL.to_string());
        changed.push(HY2_CERT_REL.to_string());
    }
    let r = (|| -> io::Result<()> {
        for (rel, data) in &files {
            tx.write_owned(rel, data, 0o600, tx::owned_for_rel(root, rel))?;
            changed.push(rel.clone());
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            for rel in &changed {
                tx::chown_service_config(root, rel)?;
            }
            Ok(changed)
        }
        Err(e) => {
            let _ = tx.rollback();
            Err(e)
        }
    }
}

#[cfg(test)]
mod hy2_cert_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-core-hy2cert-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn spec(core: CoreKind, hy2_domain: &str) -> DeploySpec {
        DeploySpec {
            core,
            mode: "ALL".into(),
            hy2_domain: hy2_domain.into(),
            server: "203.0.113.7".into(),
            ..Default::default()
        }
    }

    fn secrets() -> Secrets {
        Secrets {
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            password: base64_encode(&[7u8; 32]),
            hy2_password: "hy2password123456789".into(),
            hy2_obfs: "obfspassword1234".into(),
            reality_private_key: "a".repeat(43),
            reality_public_key: "b".repeat(43),
            reality_short_id: "0123abcd".into(),
        }
    }

    #[test]
    fn pin_link_shape_and_bad_pin_refused() {
        let pin = vec!["AB"; 32].join(":");
        let links =
            subscription_links_with_pin(&spec(CoreKind::Xray, ""), &secrets(), Some(&pin)).unwrap();
        let hy2 = links
            .iter()
            .find(|l| l.starts_with("hysteria2://"))
            .unwrap();
        assert!(
            hy2.contains("?sni=localhost&insecure=1&pinSHA256=AB%3AAB%3A"),
            "{hy2}"
        );
        // Plain 64-hex (.env form) normalizes to the same link.
        let plain = "ab".repeat(32);
        let links2 =
            subscription_links_with_pin(&spec(CoreKind::Xray, ""), &secrets(), Some(&plain))
                .unwrap();
        assert_eq!(links, links2);
        // Sing-box builtin with domain: sni=domain, still pinned.
        let links = subscription_links_with_pin(
            &spec(CoreKind::SingBox, "hy2.example.com"),
            &secrets(),
            Some(&pin),
        )
        .unwrap();
        let hy2 = links
            .iter()
            .find(|l| l.starts_with("hysteria2://"))
            .unwrap();
        assert!(
            hy2.contains("?sni=hy2.example.com&insecure=1&pinSHA256="),
            "{hy2}"
        );
        // Malformed pin refused, never emitted.
        assert!(
            subscription_links_with_pin(&spec(CoreKind::Xray, ""), &secrets(), Some("zz")).is_err()
        );
    }

    #[test]
    fn ensure_provision_reuse_and_trusted_branch() {
        let root = tempdir("ensure");
        // Native core + domain = ACME/trusted: nothing provisioned.
        assert_eq!(
            ensure_hy2_self_signed_cert(&root, &spec(CoreKind::Hysteria, "hy2.example.com"))
                .unwrap(),
            None
        );
        assert!(!root.join(HY2_CERT_REL).exists());
        // No domain: generate, then reuse (same pin, same bytes).
        let s = spec(CoreKind::Xray, "");
        let pin = ensure_hy2_self_signed_cert(&root, &s).unwrap().unwrap();
        assert_eq!(
            cert::hy2_cert_pin_colon(&root.join(HY2_CERT_REL)).unwrap(),
            pin
        );
        let cert_bytes = crate::safe_open::read_capped(
            root.join(HY2_CERT_REL),
            crate::safe_open::CAP_LARGE_BYTES,
        )
        .unwrap();
        assert_eq!(
            ensure_hy2_self_signed_cert(&root, &s).unwrap().unwrap(),
            pin
        );
        assert_eq!(
            crate::safe_open::read_capped(
                root.join(HY2_CERT_REL),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            cert_bytes
        );
        // Force provision rotates.
        let pin2 = provision_hy2_self_signed_cert(&root, &s).unwrap().unwrap();
        assert_ne!(pin, pin2);
        // Corrupt cert -> ensure regenerates a matching pair.
        fs::write(root.join(HY2_CERT_REL), b"garbage").unwrap();
        let pin3 = ensure_hy2_self_signed_cert(&root, &s).unwrap().unwrap();
        assert!(cert::key_matches_cert(
            &root.join(HY2_KEY_REL),
            &root.join(HY2_CERT_REL)
        ));
        assert_eq!(
            cert::hy2_cert_pin_colon(&root.join(HY2_CERT_REL)).unwrap(),
            pin3
        );
        // Sing-box + domain is self-signed CN=domain.
        let root2 = tempdir("singbox");
        let pin = ensure_hy2_self_signed_cert(&root2, &spec(CoreKind::SingBox, "hy2.example.com"))
            .unwrap()
            .unwrap();
        assert_eq!(pin.len(), 95);
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn apply_configs_embeds_pin_and_is_idempotent() {
        let root = tempdir("apply");
        let s = spec(CoreKind::Xray, "");
        let mut sec = secrets();
        let changed = apply_configs(&root, &s, &mut sec).unwrap();
        assert!(changed.iter().any(|c| c == HY2_CERT_REL), "{changed:?}");
        assert!(changed.iter().any(|c| c == HY2_KEY_REL), "{changed:?}");
        let sub = crate::safe_open::read_capped_string(
            root.join("etc/ddr/subscribe/uri-list.txt"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        let pin = cert::hy2_cert_pin_colon(&root.join(HY2_CERT_REL)).unwrap();
        assert!(
            sub.contains(&format!(
                "sni=localhost&insecure=1&pinSHA256={}",
                pct_encode(&pin)
            )),
            "{sub}"
        );
        // Config points at the provisioned pair.
        let yaml = crate::safe_open::read_capped_string(
            root.join("etc/hysteria/config.yaml"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(yaml.contains("cert: /etc/hysteria/server.crt"), "{yaml}");
        // Re-apply: same pin, same subscription, no cert rewrite.
        let changed2 = apply_configs(&root, &s, &mut sec).unwrap();
        assert!(!changed2.iter().any(|c| c == HY2_CERT_REL), "{changed2:?}");
        assert_eq!(
            crate::safe_open::read_capped_string(
                root.join("etc/ddr/subscribe/uri-list.txt"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            sub
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn xhttp_reality_main_mode_bash_shape() {
        // Bash deploy_xray XHTTP: single xhttp inbound (+ the
        // loopback api inbound, N11), Reality stream, stream-one
        // client link; ALL carries no XHTTP leg.
        let mut s = spec(CoreKind::Xray, "");
        s.mode = "XHTTP".into();
        s.xhttp_port = 2053;
        let cfg = xray_config(&s, &secrets()).unwrap();
        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2, "{cfg}");
        assert_eq!(inbounds[1]["tag"], "api");
        assert_eq!(inbounds[1]["port"], 10085);
        let ib = &inbounds[0];
        assert_eq!(ib["tag"], "xhttp");
        assert_eq!(ib["port"], 2053);
        assert_eq!(ib["settings"]["clients"][0]["email"], "xhttp/main");
        assert_eq!(ib["settings"]["decryption"], "none");
        assert_eq!(ib["streamSettings"]["network"], "xhttp");
        assert_eq!(ib["streamSettings"]["security"], "reality");
        assert_eq!(ib["streamSettings"]["xhttpSettings"]["mode"], "auto");
        assert_eq!(ib["streamSettings"]["xhttpSettings"]["path"], "/xhttp");
        assert_eq!(
            ib["streamSettings"]["realitySettings"]["target"],
            "www.microsoft.com:443"
        );
        assert_eq!(
            ib["streamSettings"]["realitySettings"]["minClientVer"],
            "1.8.2"
        );
        assert_eq!(ib["sniffing"]["routeOnly"], true);
        let links = subscription_links(&s, &secrets()).unwrap();
        assert_eq!(links.len(), 1, "{links:?}");
        assert!(
            links[0].contains(":2053?encryption=none&security=reality")
                && links[0].contains("&type=xhttp&host=www.microsoft.com")
                && links[0].contains("&path=%2Fxhttp&mode=stream-one#XHTTP"),
            "{}",
            links[0]
        );
        // sing-box has no XHTTP transport: refuse, never drop.
        let mut sb = spec(CoreKind::SingBox, "");
        sb.mode = "XHTTP".into();
        assert!(sb.validate().is_err());
        assert!(singbox_config(&sb, &secrets()).is_err());
        // Manifest ports.xhttp lands in the spec.
        let m = json!({"deploy": {"core": "xray", "mode": "XHTTP",
            "ports": {"xhttp": 9443}}});
        assert_eq!(DeploySpec::from_manifest(&m).unwrap().xhttp_port, 9443);
    }
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn leg_d_huffman_oversubscribed_rejected() {
        // 3 codes of length 1: Kraft sum 3/2 > 1.
        assert!(Huffman::new(&[1, 1, 1]).is_err());
        // 5 codes of length 2: Kraft sum 5/4 > 1.
        assert!(Huffman::new(&[2, 2, 2, 2, 2]).is_err());
        // 1x len1 + 3x len2: 1/2 + 3/4 > 1.
        assert!(Huffman::new(&[1, 2, 2, 2]).is_err());
        // Complete codes still accepted.
        assert!(Huffman::new(&[1, 1]).is_ok());
        assert!(Huffman::new(&[2, 2, 2, 2]).is_ok());
        assert!(Huffman::new(&[1, 2, 3, 3]).is_ok());
        // Incomplete single code (RFC1951 allows one-code distance).
        assert!(Huffman::new(&[1]).is_ok());
        assert!(Huffman::new(&[0, 0]).is_ok());
    }

    #[test]
    fn leg_d_inflate_oversubscribed_dynamic_rejected() {
        // Dynamic block whose code-length code is over-subscribed:
        // BFINAL=1 BTYPE=10, HLIT/HDIST/HCLEN minimal, then cl
        // lengths of 1 for three symbols. Must Err, never panic/OOB.
        // Build bitstream LSB-first.
        let mut bits: Vec<u32> = Vec::new();
        let mut push = |v: u32, n: u32| {
            for i in 0..n {
                bits.push((v >> i) & 1);
            }
        };
        push(1, 1); // BFINAL
        push(2, 2); // BTYPE dynamic
        push(0, 5); // HLIT 257
        push(0, 5); // HDIST 1
        push(15, 4); // HCLEN 19
                     // ORDER: 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
                     // give length 1 to first three entries -> over-subscribed.
        for i in 0..19 {
            push(if i < 3 { 1 } else { 0 }, 3);
        }
        push(0, 32);
        let mut data = vec![0u8; bits.len().div_ceil(8)];
        for (i, b) in bits.iter().enumerate() {
            data[i / 8] |= (*b as u8) << (i % 8);
        }
        assert!(inflate(&data, 1024).is_err());
    }
}

#[cfg(test)]
mod leg_d_tests2 {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn leg_d_extract_temp_dir_private_exclusive() {
        let dir = make_extract_temp_dir("legd").unwrap();
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!fs::symlink_metadata(&dir.0)
            .unwrap()
            .file_type()
            .is_symlink());
        let dir2 = make_extract_temp_dir("legd").unwrap();
        assert_ne!(dir.0, dir2.0);
    }

    #[test]
    fn leg_d_verify_sha256_streaming_and_symlink_refused() {
        let dir = std::env::temp_dir().join(format!(
            "abox-core-legd-sha-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        // >64 KiB so the streaming loop iterates; content pattern.
        let data: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
        let f = dir.join("archive.bin");
        fs::write(&f, &data).unwrap();
        let want = cert::sha256_hex_reader(&data[..]).unwrap();
        assert_eq!(verify_sha256(&f, Some(&want)).unwrap(), want);
        assert!(verify_sha256(&f, Some(&"0".repeat(64))).is_err());
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(verify_sha256(&link, Some(&want)).is_err());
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
            "abox-core-legg-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn spec() -> DeploySpec {
        DeploySpec {
            core: CoreKind::Xray,
            mode: "ALL".into(),
            server: "203.0.113.7".into(),
            ..Default::default()
        }
    }
    fn secrets() -> Secrets {
        Secrets {
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            password: base64_encode(&[7u8; 32]),
            hy2_password: "hy2password123456789".into(),
            hy2_obfs: "obfspassword1234".into(),
            reality_private_key: "a".repeat(43),
            reality_public_key: "b".repeat(43),
            reality_short_id: "0123abcd".into(),
        }
    }

    #[test]
    fn leg_g_xray_api_stats_policy_and_client_email() {
        let cfg = xray_config(&spec(), &secrets()).unwrap();
        assert_eq!(cfg["api"]["tag"], "api", "{cfg}");
        let services: Vec<&str> = cfg["api"]["services"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(services.contains(&"StatsService"), "{services:?}");
        assert!(services.contains(&"HandlerService"), "{services:?}");
        assert!(cfg["stats"].is_object(), "{cfg}");
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserUplink"], true);
        assert_eq!(cfg["policy"]["levels"]["0"]["statsUserDownlink"], true);
        assert_eq!(cfg["policy"]["system"]["statsInboundUplink"], true);
        assert_eq!(cfg["policy"]["system"]["statsInboundDownlink"], true);
        let inbounds = cfg["inbounds"].as_array().unwrap();
        let api = inbounds.iter().find(|i| i["tag"] == "api").unwrap();
        assert_eq!(api["listen"], "127.0.0.1");
        assert_eq!(api["port"], 10085);
        assert_eq!(api["protocol"], "dokodemo-door");
        let vless = inbounds.iter().find(|i| i["tag"] == "vless-in").unwrap();
        assert_eq!(
            vless["settings"]["clients"][0]["email"], "vless-in/main",
            "{vless}"
        );
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["inboundTag"][0] == "api" && r["outboundTag"] == "api"),
            "{rules:?}"
        );
        // SS-only xray still gets the api leg (user guard/stats).
        let mut ss = spec();
        ss.mode = "SS".into();
        let cfg = xray_config(&ss, &secrets()).unwrap();
        assert!(
            cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["tag"] == "api" && i["port"] == 10085),
            "{cfg}"
        );
    }

    #[test]
    fn leg_g_hy2_traffic_stats_secret_same_source_preserve() {
        let yaml = hysteria_yaml(&spec(), &secrets()).unwrap();
        assert!(yaml.contains("trafficStats:"), "{yaml}");
        assert!(yaml.contains("listen: 127.0.0.1:29173"), "{yaml}");
        assert!(yaml.contains("secret:"), "{yaml}");
        // Preserve: persisted secret file is the single source;
        // redeploy must not rotate/clobber it.
        let root = tempdir("hy2stats");
        let secret = "ab".repeat(32);
        let dir = root.join("etc/ddr/optbatch");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("hy2-stats-secret"), format!("{secret}\n")).unwrap();
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\ntrafficStats:\n  listen: 127.0.0.1:29173\n  secret: 'oldsecretoldsecretoldsecretoldsecret'\n",
        )
        .unwrap();
        let mut files = vec![(
            "etc/hysteria/config.yaml".to_string(),
            yaml.clone().into_bytes(),
        )];
        preserve_existing(&root, &mut files).unwrap();
        let out = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(out.contains(&secret), "file secret must win: {out}");
        assert!(!out.contains("oldsecret"), "{out}");
        assert_eq!(out.matches("trafficStats:").count(), 1, "{out}");
        // Live-only secret (no file): adopted into the file, kept.
        let root2 = tempdir("hy2adopt");
        fs::create_dir_all(root2.join("etc/hysteria")).unwrap();
        let live_secret = "cd".repeat(32);
        fs::write(
            root2.join("etc/hysteria/config.yaml"),
            format!(
                "listen: :443\ntrafficStats:\n  listen: 127.0.0.1:29173\n  secret: {live_secret}\n"
            ),
        )
        .unwrap();
        let mut files = vec![("etc/hysteria/config.yaml".to_string(), yaml.into_bytes())];
        preserve_existing(&root2, &mut files).unwrap();
        let out = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(out.contains(&live_secret), "live secret kept: {out}");
        let persisted = crate::safe_open::read_capped_string(
            root2.join("etc/ddr/optbatch/hy2-stats-secret"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert_eq!(persisted.trim(), live_secret);
        assert_eq!(
            fs::metadata(root2.join("etc/ddr/optbatch/hy2-stats-secret"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }

    #[test]
    fn leg_g_hy2_password_control_chars_refused() {
        for bad in ["a\tb", "a\u{7}b", "a\u{1b}[31m", "a\u{7f}b", "a\rb"] {
            let mut sec = secrets();
            sec.hy2_password = bad.into();
            assert!(hysteria_yaml(&spec(), &sec).is_err(), "{bad:?}");
            let mut sb = spec();
            sb.core = CoreKind::SingBox;
            assert!(singbox_config(&sb, &sec).is_err(), "singbox {bad:?}");
        }
        // Ordinary punctuation/space passwords still work.
        let mut sec = secrets();
        sec.hy2_password = "p@ss word!'".into();
        assert!(hysteria_yaml(&spec(), &sec).is_ok());
    }

    #[test]
    fn leg_g_ensure_acme_dir_service_user_mapping() {
        // Mapping is the chown target on production roots; the
        // sandbox root itself stays a chown no-op but dir is 0700.
        assert_eq!(acme_service_user(&spec()), "abox-hysteria");
        let mut sb = spec();
        sb.core = CoreKind::SingBox;
        sb.acme_type = "http".into();
        sb.hy2_domain = "hy2.example.com".into();
        assert_eq!(acme_service_user(&sb), "abox-singbox");
        let root = tempdir("acme");
        let mut s = spec();
        s.hy2_domain = "hy2.example.com".into();
        assert_eq!(
            ensure_acme_dir(&root, &s).unwrap().as_deref(),
            Some("etc/hysteria/acme")
        );
        assert_eq!(
            fs::metadata(root.join("etc/hysteria/acme"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // Symlinked acme dir refused, never followed/chowned.
        let root2 = tempdir("acmelink");
        fs::create_dir_all(root2.join("etc/hysteria")).unwrap();
        fs::create_dir_all(root2.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root2.join("elsewhere"), root2.join("etc/hysteria/acme"))
            .unwrap();
        assert!(ensure_acme_dir(&root2, &s).is_err());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }
}
