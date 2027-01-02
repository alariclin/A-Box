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
    pub fn parse(name: &str) -> io::Result<Libc> {
        match name {
            "gnu" | "glibc" => Ok(Libc::Gnu),
            "musl" => Ok(Libc::Musl),
            other => Err(invalid(format!("unsupported libc {other} (want gnu|musl)"))),
        }
    }

    /// Probe ONE root's libc from evidence inside it: musl loader /
    /// Alpine os-release => Musl; glibc loader / known glibc distro
    /// => Gnu; no evidence => None. Never cfg!(target_env): the
    /// shipped abox-rs is a static musl binary, so the build env
    /// says nothing about the host (N-06 -- it used to pick musl
    /// assets on every glibc host).
    fn probe_root(root: &Path) -> Option<Libc> {
        // Only the native arch's loaders are evidence: a foreign
        // arch compat loader (multiarch/qemu roots carry both)
        // must not outvote the native libc (arena-c).
        let (musl_loaders, gnu_loaders): (&[&str], &[&str]) = match Arch::detect() {
            Ok(Arch::X86_64) => (
                &["lib/ld-musl-x86_64.so.1", "usr/lib/ld-musl-x86_64.so.1"],
                &[
                    "lib64/ld-linux-x86-64.so.2",
                    "lib/ld-linux-x86-64.so.2",
                    "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                    "usr/lib/ld-linux-x86-64.so.2",
                    "usr/lib64/ld-linux-x86-64.so.2",
                ],
            ),
            Ok(Arch::Aarch64) => (
                &["lib/ld-musl-aarch64.so.1", "usr/lib/ld-musl-aarch64.so.1"],
                &[
                    "lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
                    "lib64/ld-linux-aarch64.so.1",
                    "lib/ld-linux-aarch64.so.1",
                    "usr/lib/ld-linux-aarch64.so.1",
                    "usr/lib64/ld-linux-aarch64.so.1",
                ],
            ),
            Err(_) => (&[], &[]),
        };
        let has_musl = musl_loaders.iter().any(|rel| root.join(rel).exists());
        let has_gnu = gnu_loaders.iter().any(|rel| root.join(rel).exists());
        if has_musl && !has_gnu {
            return Some(Libc::Musl);
        }
        if has_gnu && !has_musl {
            return Some(Libc::Gnu);
        }
        // Both loaders installed (e.g. musl toolchain on Ubuntu):
        // the distro identity below decides, not loader order.
        // R24-6: /etc/os-release first, /usr/lib/os-release
        // fallback; both missing is empty identity (the
        // both-loaders gnu fallback below stays reachable).
        let os = crate::safe_open::read_capped_string(
            root.join("etc/os-release"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .or_else(|_| {
            crate::safe_open::read_capped_string(
                root.join("usr/lib/os-release"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
        })
        .unwrap_or_default();
        let mut id = "";
        let mut id_like = "";
        for line in os.lines() {
            if let Some(v) = line.strip_prefix("ID=") {
                id = v.trim().trim_matches(['"', '\'']);
            } else if let Some(v) = line.strip_prefix("ID_LIKE=") {
                id_like = v.trim().trim_matches(['"', '\'']);
            }
        }
        if id == "alpine" || id_like.split_whitespace().any(|x| x == "alpine") {
            return Some(Libc::Musl);
        }
        // gentoo/void/nixos ship musl variants, so their ID
        // alone is not glibc evidence; loader evidence above or
        // an explicit --libc decides (arena-c).
        const GLIBC_IDS: &[&str] = &[
            "debian",
            "ubuntu",
            "centos",
            "rhel",
            "fedora",
            "rocky",
            "almalinux",
            "arch",
            "manjaro",
            "opensuse",
            "sles",
            "amzn",
            "ol",
            "kali",
            "raspbian",
            "linuxmint",
            "pop",
            "elementary",
            "zorin",
        ];
        if GLIBC_IDS.contains(&id)
            || id_like
                .split_whitespace()
                .any(|x| GLIBC_IDS.contains(&x) || x == "rhel" || x == "fedora")
        {
            return Some(Libc::Gnu);
        }
        // Both loaders but unknown distro: either asset family
        // runs; prefer gnu.
        if has_musl && has_gnu {
            return Some(Libc::Gnu);
        }
        None
    }

    /// Libc of the target root (N-06). Evidence inside `root` wins;
    /// a staging/sandbox root without evidence falls back to the
    /// host it will run on (this machine); no evidence anywhere is
    /// fail-closed Err, never a guessed asset family.
    pub fn detect_at(root: &Path) -> io::Result<Libc> {
        if let Some(l) = Self::probe_root(root) {
            return Ok(l);
        }
        if root != Path::new("/") {
            if let Some(l) = Self::probe_root(Path::new("/")) {
                return Ok(l);
            }
        }
        Err(invalid(
            "cannot determine target libc (no musl/glibc loader or known \
             os-release under root); pass --libc gnu|musl explicitly",
        ))
    }

    /// Host libc. Kept for callers without a root; fail-closed
    /// internally, Gnu only as the documented last resort for the
    /// asset_spec convenience wrapper (prefer detect_at).
    #[cfg(test)] // convenience wrapper; detect_at is preferred (audit19)
    #[allow(dead_code)] // caller is tests/core_gen.rs, not bin tests
    pub fn detect() -> Libc {
        Self::detect_at(Path::new("/")).unwrap_or(Libc::Gnu)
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
#[cfg(test)] // host-libc convenience; asset_spec_libc is preferred (audit19)
#[allow(dead_code)] // caller is tests/core_gen.rs, not bin tests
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
            // Bash asset naming: -musl on Alpine, -glibc elsewhere
            // (the bare name was the pre-split upstream shape).
            let suffix = if libc == Libc::Musl {
                "-musl"
            } else {
                "-glibc"
            };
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

/// Free-space reserve kept after a core archive download
/// (deepseek-31 #3): the old gate only required this much free
/// yet let curl write up to MAX_ARCHIVE_BYTES, so a filesystem
/// with between-reserve-and-cap free space was filled to zero.
const DOWNLOAD_RESERVE_BYTES: u64 = 64 << 20;

/// Effective --max-filesize for a download given the destination
/// filesystem's available bytes (None = statvfs unknown, keep the
/// archive cap, matching safe_open::check_free_space's
/// unknown=allow). The cap is lowered so the reserve survives
/// the transfer; at or below the reserve the download is
/// refused up front instead of filling the disk.
fn download_cap(avail: Option<u64>) -> io::Result<u64> {
    match avail {
        None => Ok(MAX_ARCHIVE_BYTES),
        Some(a) if a <= DOWNLOAD_RESERVE_BYTES => Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "insufficient free space for core download: {a} bytes available, \
                 need more than the {DOWNLOAD_RESERVE_BYTES}-byte reserve"
            ),
        )),
        Some(a) => Ok(MAX_ARCHIVE_BYTES.min(a - DOWNLOAD_RESERVE_BYTES)),
    }
}

/// statvfs available bytes for `dir`; None when unknown. Local
/// copy of safe_open::check_free_space's probe (that API only
/// answers need-or-refuse; the download cap needs the number).
fn free_space_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 || st.f_frsize == 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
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
            // Callers ensure the download dir first
            // (etc/ddr/.core-download 0700, symlink ancestors
            // refused); this only materializes it if absent.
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
    // Cap the transfer at what the filesystem can hold while
    // keeping DOWNLOAD_RESERVE_BYTES free (deepseek-31 #3).
    let cap = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => download_cap(free_space_bytes(parent))?,
        _ => MAX_ARCHIVE_BYTES,
    };
    let tmp = crate::safe_open::create_download_tmp(dest)?;
    let tmp_s = tmp.to_string_lossy().into_owned();
    let max_filesize = cap.to_string();
    let r = exec.run(&[
        "curl",
        "-fL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        "3",
        // N-29: bounded connect/total (executor budget is 240s;
        // a hung mirror must not hold the install lock forever).
        "--connect-timeout",
        "15",
        "--max-time",
        "230",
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
    if meta.len() == 0 || meta.len() > cap {
        return Err(invalid_data(format!(
            "download size {} out of bounds",
            meta.len()
        )));
    }
    Ok(())
}

/// GitHub repo for a core's releases (digest lookup).
fn core_repo(core: CoreKind) -> &'static str {
    match core {
        CoreKind::Xray => "XTLS/Xray-core",
        CoreKind::SingBox => "SagerNet/sing-box",
        CoreKind::Hysteria => "apernet/hysteria",
        CoreKind::Shadowsocks => "shadowsocks/shadowsocks-rust",
    }
}

/// Extract `sha256:<hex>` digest for `asset_name` from a GitHub
/// release JSON document. Pure; None when absent/malformed.
pub fn parse_release_digest(release_json: &str, asset_name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(release_json).ok()?;
    for asset in v.get("assets")?.as_array()? {
        if asset.get("name").and_then(|n| n.as_str()) == Some(asset_name) {
            let d = asset.get("digest").and_then(|d| d.as_str())?;
            let hex = d.strip_prefix("sha256:")?;
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hex.to_ascii_lowercase());
            }
            return None;
        }
    }
    None
}

/// Fetch the upstream-published digest for the asset from the
/// GitHub releases API (N-06: live download without --sha256 is
/// verified against this, fail-closed when unavailable).
pub fn fetch_asset_digest(exec: &mut dyn Executor, spec: &AssetSpec) -> io::Result<String> {
    let url = format!(
        "https://api.github.com/repos/{}/releases/tags/{}",
        core_repo(spec.core),
        spec.tag.replace('/', "%2F")
    );
    let out = exec.run_stdin(
        &[
            "curl",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "30",
            "--max-filesize",
            "4194304",
            "-H",
            "Accept: application/vnd.github+json",
            &url,
        ],
        b"",
    )?;
    parse_release_digest(&out, &spec.asset_name).ok_or_else(|| {
        invalid_data(format!(
            "upstream release {} publishes no sha256 digest for {}; \
             pass --sha256 explicitly",
            spec.tag, spec.asset_name
        ))
    })
}

/// Verify a file against an expected sha256 hex digest (case-insensitive,
/// must be exactly 64 hex chars). None = compute-only (callers that
/// install must go through install_core, which refuses None).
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
fn zip_member_names(archive_s: &str, unzip: &str) -> io::Result<Vec<String>> {
    if let Ok(listing) = run_capture(&[unzip, "-Z1", archive_s]) {
        let names: Vec<String> = listing
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if !names.is_empty() {
            return Ok(names);
        }
    }
    let listing = run_capture(&[unzip, "-l", archive_s])?;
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

/// Raw DEFLATE inflate with output cap, via the shared
/// table-driven decoder (Q4 merge, measured 2026-12-15:
/// Huffman path 4.2x the old bit-by-bit decoder on 8MiB,
/// stored path bulk-copy; NLEN verified there).
fn inflate(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    crate::inflate::inflate_limit(data, limit)
        .ok_or_else(|| invalid_data("inflate: corrupt or over limit"))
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
        if zip[i..i + 4] != [0x50, 0x4b, 0x05, 0x06] {
            continue;
        }
        // deepseek-31 #5: a signature inside the archive comment
        // is not an EOCD. Only a candidate whose declared
        // comment_len lands exactly on EOF is the real record;
        // keep scanning past embedded signatures instead of
        // misparsing them and refusing a legitimate archive.
        let comment_len = u16le(zip, i + 20)? as usize;
        if i + 22 + comment_len == zip.len() {
            eocd = Some(i);
            break;
        }
    }
    let eocd =
        eocd.ok_or_else(|| invalid_data("zip: no valid end-of-central-directory (unsupported)"))?;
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

/// `unzip` is the program name/path for the system-unzip fallback.
/// Production always passes the bare name "unzip", which
/// hardened_command resolves in trusted dirs only (caller PATH is
/// never consulted); the parameter exists so tests can point at a
/// fake BusyBox unzip by absolute path (ds123) -- a PATH-injected
/// fake could never be reached through the trusted resolution.
#[cfg(test)]
fn extract_binary(spec: &AssetSpec, archive: &Path) -> io::Result<Vec<u8>> {
    extract_binary_with_unzip(spec, archive, "unzip")
}

fn extract_binary_with_unzip(spec: &AssetSpec, archive: &Path, unzip: &str) -> io::Result<Vec<u8>> {
    let Some(member) = &spec.member else {
        // Raw asset: the file itself is the binary.
        return cert::read_regular_nofollow_capped(archive, MAX_BINARY_BYTES)
            .map_err(|_| invalid_data("raw asset is not a plausible binary file"));
    };
    // Absolute archive path: a leading '/' puts a slash before any
    // colon, so GNU tar never reads it as remote-shell syntax --
    // without --force-local, which BusyBox tar (Alpine) rejects
    // outright (live OpenRC verification 2026-12-16).
    let archive_s = std::path::absolute(archive)
        .unwrap_or_else(|_| archive.to_path_buf())
        .to_string_lossy()
        .into_owned();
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
        let names = zip_member_names(&archive_s, unzip)?;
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
            unzip,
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
    // Tar member: stream to stdout under the binary cap
    // (deepseek-31 #2). The old shape extracted to disk first
    // and size-checked afterwards, so a compressed member far
    // past MAX_BINARY_BYTES filled the filesystem before the
    // check ran. run_bounded refuses during the drain; a
    // symlink/hardlink/dir member streams zero bytes and is
    // refused by the size check below (GNU tar verified).
    debug_assert!(matches!(
        spec.archive,
        ArchiveKind::TarGz | ArchiveKind::TarXz
    ));
    let listing = run_capture(&["tar", "-tf", &archive_s])?;
    // GNU tar writes ./ssserver for some upstream tarballs;
    // requesting the bare member then fails "Not found in
    // archive". Match normalized, extract by actual name.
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
    // GNU/BSD/BusyBox tar auto-detect gz/xz from content with
    // -xf/-xOf (BusyBox via its gzip/unxz applets).
    let (code, stdout, stderr) = crate::safe_open::run_bounded(
        "tar",
        &["-xOf", &archive_s, "--", actual[0]],
        None,
        std::time::Duration::from_secs(300),
        MAX_BINARY_BYTES as usize,
        1 << 20,
    )?;
    if code != 0 {
        let err = String::from_utf8_lossy(&stderr);
        if tar_unknown_option(&err) {
            // Exotic tar without -O: disk extraction, but only
            // after the verbose listing proves the member is a
            // regular file within the cap.
            return extract_tar_member_disk(spec, &archive_s, member, actual[0]);
        }
        return Err(invalid_data(format!("tar -xOf failed: {}", err.trim())));
    }
    if stdout.is_empty() || stdout.len() as u64 > MAX_BINARY_BYTES {
        return Err(invalid_data("extracted binary size out of bounds"));
    }
    Ok(stdout)
}

/// True when tar rejected an option outright (no -O support),
/// as opposed to failing on the archive itself. Only this
/// shape may fall back to disk extraction; a cap/timeout Err
/// from run_bounded never reaches here, so a tar bomb cannot
/// fall through to the unbounded path.
fn tar_unknown_option(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    [
        "unknown option",
        "invalid option",
        "unrecognized option",
        "bad option",
    ]
    .iter()
    .any(|p| e.contains(p))
}

/// Member size from a `tar -tvf` verbose listing line for
/// `actual`, when that line describes a regular file. GNU:
/// "-rwxr-xr-x user/group 123 2024-01-01 00:00 ssserver";
/// BusyBox keeps the size in the same field. Anything
/// unparseable is None (caller refuses).
fn tar_verbose_member_size(listing: &str, actual: &str) -> Option<u64> {
    for line in listing.lines() {
        let t = line.trim();
        if !t.ends_with(actual) || !t.starts_with('-') {
            continue;
        }
        let fields: Vec<&str> = t.split_whitespace().collect();
        if fields.len() >= 4 {
            if let Ok(size) = fields[2].parse::<u64>() {
                return Some(size);
            }
        }
    }
    None
}

/// Disk-extraction fallback for tar without -O. The member
/// size is proven from the verbose listing BEFORE extraction
/// (deepseek-31 #2), then the extracted file is checked and
/// read through one O_NOFOLLOW handle as before.
fn extract_tar_member_disk(
    spec: &AssetSpec,
    archive_s: &str,
    member: &str,
    actual: &str,
) -> io::Result<Vec<u8>> {
    let verbose = run_capture(&["tar", "-tvf", archive_s])?;
    match tar_verbose_member_size(&verbose, actual) {
        Some(size) if size > 0 && size <= MAX_BINARY_BYTES => {}
        _ => {
            return Err(invalid_data(
                "tar member size unproven or out of bounds; refusing disk extraction",
            ))
        }
    }
    let dir = make_extract_temp_dir(spec.core.name())?;
    let dir_s = dir.0.to_string_lossy().into_owned();
    run_capture(&["tar", "-xf", archive_s, "-C", &dir_s, "--", actual])?;
    let extracted = dir.0.join(member);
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
    // N-06 fail-closed: no expected digest, no install. TLS alone
    // never vouches for a core binary. The explicit opt-out is
    // install_core_allow_unverified (local archive, operator-flagged).
    let Some(expected) = expected_sha256 else {
        return Err(invalid(
            "core install refused: expected archive SHA-256 is required              (--sha256, or the upstream release digest on live download;              --allow-unverified-archive only for a local archive you trust)",
        ));
    };
    install_core_inner(root, spec, archive, Some(expected), "unzip")
}

/// Explicit unverified install for a LOCAL archive the operator
/// vouches for (CLI --allow-unverified-archive). Never used for
/// downloads.
pub fn install_core_allow_unverified(
    root: &Path,
    spec: &AssetSpec,
    archive: &Path,
) -> io::Result<InstallReport> {
    install_core_inner(root, spec, archive, None, "unzip")
}

/// Test-only seam (ds123): same unverified install, but the
/// system-unzip fallback runs `unzip` (absolute path to a fake
/// BusyBox unzip in tests). cfg(test) only, so no production
/// binary can be pointed at an untrusted unzip.
#[cfg(test)]
// Used by integration harnesses mounting core.rs; unused in
// the bin's own unit-test build.
#[allow(dead_code)]
pub fn install_core_allow_unverified_with_unzip(
    root: &Path,
    spec: &AssetSpec,
    archive: &Path,
    unzip: &str,
) -> io::Result<InstallReport> {
    install_core_inner(root, spec, archive, None, unzip)
}

/// Stage the archive into a private 0700 temp dir, hashing the
/// exact bytes staged, and verify the digest against them
/// (deepseek-31 #1). The old shape verified by path, then
/// extract_binary reopened the same path: swapping the archive
/// between the two opens bypassed the SHA-256 gate. Extraction
/// now only ever reads the staged copy, which no other uid can
/// reach or replace. The returned TempDir must outlive
/// extraction.
fn stage_verified_archive(
    spec: &AssetSpec,
    archive: &Path,
    expected_sha256: Option<&str>,
) -> io::Result<(TempDir, PathBuf)> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut src = cert::open_regular_nofollow(archive)
        .map_err(|e| invalid_data(format!("{}: {e}", archive.display())))?;
    if src.metadata()?.len() > MAX_ARCHIVE_BYTES {
        return Err(invalid_data("file too large to verify"));
    }
    let dir = make_extract_temp_dir(spec.core.name())?;
    // Keep the original file name (extension included): unzip
    // wrappers and tar sniffing key off it.
    let staged_name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty() && !n.contains('/'))
        .unwrap_or_else(|| "archive".into());
    let staged = dir.0.join(staged_name);
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    let mut h = cert::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARCHIVE_BYTES {
            return Err(invalid_data("file too large to verify"));
        }
        h.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    dst.sync_all()?;
    drop(dst);
    if let Some(want) = expected_sha256 {
        let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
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
    Ok((dir, staged))
}

/// Ensure the installed binary is 0755 through an O_NOFOLLOW
/// handle whose content hash matches the binary just installed
/// (deepseek-31 #4). The old post-commit fs::set_permissions
/// followed symlinks, so a path swapped after commit let root
/// chmod an arbitrary target; tx.write already sets 0755, this
/// only repairs mode drift on the unchanged path. Best-effort:
/// a mismatch or error leaves the mode untouched.
fn ensure_installed_mode(path: &Path, want_sha256: &str) {
    let Ok(mut f) = cert::open_regular_nofollow(path) else {
        return;
    };
    let Ok(meta) = f.metadata() else { return };
    if meta.mode() & 0o777 == 0o755 {
        return;
    }
    let mut h = cert::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return,
        }
    }
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got == want_sha256 {
        // File::set_permissions is fchmod on the opened inode.
        let _ = f.set_permissions(fs::Permissions::from_mode(0o755));
    }
}

fn install_core_inner(
    root: &Path,
    spec: &AssetSpec,
    archive: &Path,
    expected_sha256: Option<&str>,
    unzip: &str,
) -> io::Result<InstallReport> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    // Verify-and-stage in one pass; extract only the staged
    // private copy (deepseek-31 #1 TOCTOU).
    let (_stage_dir, staged) = stage_verified_archive(spec, archive, expected_sha256)?;
    // Extract only the staged private copy (ds31 TOCTOU), with
    // the caller-supplied unzip fallback (ds123).
    let bytes = extract_binary_with_unzip(spec, &staged, unzip)?;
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
            ensure_installed_mode(&root.join(&bin_rel), &new_sha);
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
        Err(e) => Err(match tx.rollback() {
            Ok(()) => e,
            Err(rb) => io::Error::new(
                e.kind(),
                format!("{e}; rollback ALSO failed (journal kept): {rb}"),
            ),
        }),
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
    /// Hy2 port-hopping range "20000-30000" (HY2_CLASH_PORTS /
    /// hysteria listen range); empty = no hopping. Links carry
    /// it as &mport= (Shadowrocket/v2rayN/Surge extension).
    pub hy2_hop_ports: String,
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
            hy2_hop_ports: String::new(),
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
        // Present-but-wrong-typed fields are errors, never silent
        // defaults: {"core":3} deploying the default core, or a
        // numeric acme_token reading as absent, hides operator
        // error behind a successful-looking deploy (arena-c).
        let dep = match m.get("deploy") {
            None => json!({}),
            Some(d) if d.is_object() => d.clone(),
            Some(_) => return Err(invalid("deploy must be an object")),
        };
        for k in [
            "core",
            "mode",
            "sni",
            "hy2_domain",
            "acme_type",
            "acme_provider",
            "acme_token",
            "hy2_masq_url",
            "server",
            "listen",
        ] {
            if let Some(v) = dep.get(k) {
                // null = absent (manifest contract); other
                // wrong types are errors.
                if !v.is_string() && !v.is_null() {
                    return Err(invalid(format!("deploy.{k} must be a string")));
                }
            }
        }
        if let Some(v) = dep.get("cn_block") {
            if !v.is_boolean() && !v.is_null() {
                return Err(invalid("deploy.cn_block must be a boolean"));
            }
        }
        if let Some(v) = dep.get("ports") {
            if !v.is_object() && !v.is_null() {
                return Err(invalid("deploy.ports must be an object"));
            }
        }
        if let Some(a) = dep.get("acme").filter(|a| !a.is_null()) {
            if !a.is_object() {
                return Err(invalid("deploy.acme must be an object"));
            }
            for k in ["type", "provider", "token"] {
                if let Some(v) = a.get(k) {
                    if !v.is_string() && !v.is_null() {
                        return Err(invalid(format!("deploy.acme.{k} must be a string")));
                    }
                }
            }
        }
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
        // ACME HTTP-01 binds TCP 80 (sing-box alternative_http_port,
        // native hysteria altPort): a TCP inbound or the xray api
        // listener on 80 can never co-bind with the challenge.
        if self.acme_active() && self.acme_challenge() == "http" {
            for (name, port) in &tcp {
                if *port == 80 {
                    return Err(invalid(format!(
                        "port collision: {name} uses 80/tcp, the ACME HTTP-01 challenge port"
                    )));
                }
            }
            if self.core == CoreKind::Xray && self.api_port == 80 {
                return Err(invalid(
                    "port collision: xray api uses 80/tcp, the ACME HTTP-01 challenge port",
                ));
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
        if !(1..=100_000).contains(&self.hy2_up_mbps)
            || !(1..=100_000).contains(&self.hy2_down_mbps)
        {
            return Err(invalid("hy2 bandwidth caps must be 1-100000 mbps"));
        }
        if self.hy2_masq_url.len() > 512 || !valid_https_url(&self.hy2_masq_url) {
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
    crate::domain::valid_domain(v, crate::domain::ROUTING)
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

/// Strict https URL for the hy2 masquerade proxy target: scheme,
/// non-empty authority with a valid host (domain labels, IPv4, or
/// bracketed IPv6; single-label localhost allowed), optional
/// 1-65535 port, no userinfo. A bare prefix check let
/// "https://", "https://#" and "https://[" through to the core
/// config, where they fail at service start (ds32).
fn valid_https_url(v: &str) -> bool {
    if v.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return false;
    }
    let Some(rest) = v.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((h, tail)) = stripped.split_once(']') else {
            return false;
        };
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match tail.strip_prefix(':') {
            Some(p) => (h, Some(p)),
            None if tail.is_empty() => (h, None),
            None => return false,
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return false;
                }
                (h, Some(p))
            }
            None => (authority, None),
        }
    };
    if let Some(p) = port {
        if p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u32>()
                .map(|n| !(1..=65535).contains(&n))
                .unwrap_or(true)
        {
            return false;
        }
    }
    if host.starts_with('[') || host.contains(':') {
        return true; // bracketed IPv6 already parsed above
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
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
    fn require_reality(&self) -> io::Result<(String, String, &str)> {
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
        // Emit the unpadded form: a single trailing '=' is accepted
        // input, but cores decode Reality keys as raw base64url.
        Ok((
            self.reality_private_key.trim_end_matches('=').to_string(),
            self.reality_public_key.trim_end_matches('=').to_string(),
            sid,
        ))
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
    /// SS2022 PSK in canonical standard base64. ss_method's
    /// decoder is lenient (url-safe alphabet, whitespace, stray
    /// padding), so emitting the raw text could hand cores and
    /// clients a non-canonical PSK they reject or decode
    /// differently; decode once and re-encode (ds32).
    fn ss_password(&self) -> io::Result<String> {
        match base64_decode(&self.password) {
            Some(raw) if matches!(raw.len(), 16 | 32) => Ok(base64_encode(&raw)),
            _ => Err(invalid(
                "password must be base64 of 16 or 32 bytes for SS2022",
            )),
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
    let mut candidates: Vec<(bool, bool, String, String)> = Vec::new();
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
            tag.is_empty(),
            pk.to_string(),
            sid,
        ));
    }
    pick_reality_candidate(candidates)
}

fn reality_candidate_singbox(cfg: &Value) -> Option<(String, String)> {
    let inbounds = cfg.get("inbounds")?.as_array()?;
    let mut candidates: Vec<(bool, bool, String, String)> = Vec::new();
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
        candidates.push((tag == "vless-in", tag.is_empty(), pk.to_string(), sid));
    }
    pick_reality_candidate(candidates)
}

fn pick_reality_candidate(
    candidates: Vec<(bool, bool, String, String)>,
) -> Option<(String, String)> {
    if let Some((_, _, pk, sid)) = candidates.iter().find(|(main, _, _, _)| *main) {
        return Some((pk.clone(), sid.clone()));
    }
    // Lone-candidate fallback is only for a legacy untagged
    // inbound: a lone explicitly tagged non-main inbound
    // (trojan-reality, vless-enc, foreign) carries its own key,
    // and adopting it would replace the main keypair and break
    // existing main clients on redeploy (ds32).
    match candidates.len() {
        1 => candidates
            .into_iter()
            .next()
            .filter(|(_, untagged, _, _)| *untagged)
            .map(|(_, _, pk, sid)| (pk, sid)),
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
    // Canonical SS2022 PSK text (see Secrets::ss_password): a
    // lenient-decodable but non-canonical SS_PASS is normalized
    // once here so every consumer (core configs, links, clash
    // nodes, persisted .env) emits the same standard base64.
    if let Some(raw) = base64_decode(&out.password) {
        if matches!(raw.len(), 16 | 32) {
            out.password = base64_encode(&raw);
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
    // 43-char unpadded base64url, or the same with exactly one
    // trailing '=' (44 chars). Arbitrary padding is not a legal
    // 32-byte key encoding (ds32).
    let core = v.strip_suffix('=').unwrap_or(v);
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

/// SIP002 userinfo for an ss:// link (v232). SS2022 methods
/// MUST use the plain form `method:pct(psk)` -- base64 userinfo
/// is rejected/misparsed by SS2022 clients; a multi-user
/// password `iPSK:uPSK` keeps its colon separator with each
/// part percent-encoded (+/= encoded). Non-2022 methods keep
/// the classic base64url(method:password) userinfo.
pub fn ss_link_userinfo(method: &str, password: &str) -> String {
    if method.starts_with("2022-") {
        let parts: Vec<String> = password.split(':').map(pct_encode).collect();
        format!("{method}:{}", parts.join(":"))
    } else {
        base64url_nopad(format!("{method}:{password}").as_bytes())
    }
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

    /// Checked variant: only NotFound reads as "no links yet".
    /// A permission/oversize/non-regular read error must not be
    /// conflated with an empty subscription, or the next merge
    /// overwrites every issued link (arena-c).
    pub fn read_existing_checked(root: &Path) -> io::Result<String> {
        match crate::safe_open::read_capped_string(
            root.join(TXT_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match crate::safe_open::read_capped_string(
                    root.join("etc/ddr/subscription.txt"),
                    crate::safe_open::CAP_CONFIG_BYTES,
                ) {
                    Ok(t) => Ok(t),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    pub fn read_existing(root: &Path) -> String {
        // Legacy Rust path etc/ddr/subscription.txt migrates on
        // first merge so an upgrade never loses issued links.
        read_existing_checked(root).unwrap_or_default()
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
                "password": secrets.ss_password()?,
                "network": "tcp,udp"
            },
            // N-29: same sniffing as vless-in; without it the
            // domain cn-block rules never see SS traffic domains.
            "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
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
        // v213: stub-resolver 127.0.0.53:53 direct exception.
        crate::cnblock::xray_local_dns_rule(),
        // Private-space depth (v211): full private reject in
        // the base head, cn-block on or off.
        json!({"type": "field", "ip": crate::cnblock::XRAY_PRIVATE_CIDRS,
               "outboundTag": "block"}),
        json!({"type": "field", "protocol": ["bittorrent"],
               "outboundTag": "block"}),
    ];
    Ok(json!({
        "log": {"loglevel": "none"},
        "api": {"tag": XRAY_API_TAG,
                "services": ["HandlerService", "LoggerService", "StatsService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": true,
                             "statsUserDownlink": true,
                             "statsUserOnline": true}},
            "system": {"statsInboundUplink": true,
                       "statsInboundDownlink": true}
        },
        "inbounds": inbounds,
        "outbounds": [
            // Legacy dialect here (version unknown at pure
            // generation); deploy/winbounds injection converts
            // to the installed core's dialect (v227).
            crate::cnblock::xray_direct_outbound(crate::cnblock::XrayDialect::Legacy),
            crate::cnblock::xray_block_outbound(crate::cnblock::XrayDialect::Legacy),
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
            "password": secrets.ss_password()?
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
            if spec.acme_challenge() != "dns" {
                // HTTP-01 on alt port 80 is the challenge; leaving
                // TLS-ALPN enabled makes CertMagic also want
                // 443/tcp, fighting a vless inbound there (arena-c).
                acme["disable_tls_alpn_challenge"] = json!(true);
            }
            if spec.acme_challenge() == "dns" {
                // N-29: DNS-01 must not also open HTTP/TLS-ALPN
                // challenge listeners (sing-box docs fields
                // disable_http_challenge/disable_tls_alpn_challenge,
                // checked 2026-12-15); drop the alt port too.
                acme.as_object_mut()
                    .expect("acme object")
                    .remove("alternative_http_port");
                acme["disable_http_challenge"] = json!(true);
                acme["disable_tls_alpn_challenge"] = json!(true);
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
                  {"network": ["udp"], "port": [443], "action": "sniff", "sniffer": ["quic"]},
                  {"action": "resolve"},
                  crate::cnblock::sb_local_dns_rule(),
                  {"ip_cidr": crate::cnblock::PRIVATE_CIDRS, "action": "reject"},
                  {"protocol": "bittorrent", "action": "reject"}]});
    Ok(json!({
        "log": {"disabled": true, "level": "panic", "timestamp": true},
        "inbounds": inbounds,
        // S2: no sing-box "block" outbound. It is deprecated
        // since sing-box 1.11 (removed in later releases) and
        // nothing references it: every block rule here and in
        // cnblock::inject_singbox uses route action "reject".
        "outbounds": [
            {"type": "direct", "tag": "direct"}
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

/// Blocking flock serializing stats-secret check/create/adopt
/// across processes (ds33: deploy vs quota-consumer first-create
/// race -- two creators each returned their own secret while the
/// last rename won the file, so the first caller's yaml and the
/// persisted secret disagreed). The lock file lives in the
/// already-validated 0700 optbatch dir and is opened O_NOFOLLOW,
/// so a planted symlink refuses instead of redirecting the lock.
fn hy2_stats_secret_lock(root: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let path = root.join("etc/ddr/optbatch/.hy2-stats-secret.lock");
    let f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// Persisted hy2 stats secret, created 0600 (dir 0700) on first
/// use; malformed content is regenerated (Bash semantics).
/// Symlinked dir/file is refused, never followed.
pub fn hy2_stats_secret(root: &Path) -> io::Result<String> {
    // H-15: state dir 0711 + optbatch 0700, symlinks refused.
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_private_dir(root, "etc/ddr/optbatch")?;
    let _lock = hy2_stats_secret_lock(root)?;
    hy2_stats_secret_locked(root)
}

/// `hy2_stats_secret` body; caller holds `hy2_stats_secret_lock`
/// and has validated the ancestor dirs.
fn hy2_stats_secret_locked(root: &Path) -> io::Result<String> {
    let path = root.join(HY2_STATS_SECRET_REL);
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => {
            // O_NOFOLLOW handle: a leaf swapped for a symlink
            // after the lstat above refuses here, never follows.
            let text = crate::safe_open::read_capped_string_nofollow(
                &path,
                crate::safe_open::CAP_CONFIG_BYTES,
            )?;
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
    // Validate every ancestor BEFORE any read (ds33: this path
    // used to read first, so a symlinked etc/ddr/optbatch
    // ancestor was followed and only the leaf was checked).
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_private_dir(root, "etc/ddr/optbatch")?;
    let _lock = hy2_stats_secret_lock(root)?;
    let path = root.join(HY2_STATS_SECRET_REL);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if m.file_type().is_file() {
            // O_NOFOLLOW: a leaf swapped for a symlink after the
            // lstat fails this read and the atomic_write below
            // refuses a symlink target -- fail closed either way.
            if let Ok(text) = crate::safe_open::read_capped_string_nofollow(
                &path,
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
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
                // R10-1: nested `Secret:`/`"secret" :` is the
                // same field; exact-spelling read silently
                // rotated the live stats secret instead of
                // adopting it.
                if let Some(raw) = crate::domain::yaml_nested_value(line, "secret") {
                    let v = crate::domain::yaml_scalar_value(&raw);
                    if valid_hy2_stats_secret(&v) {
                        // Persist the adopted secret (0600), then
                        // return it. Ancestors validated and the
                        // lock held above.
                        tx::atomic_write(&path, format!("{v}\n").as_bytes(), 0o600)?;
                        return Ok(v);
                    }
                }
            }
        }
    }
    hy2_stats_secret_locked(root)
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
/// H-04: base Hy2 ACL every native config carries, cn-block on
/// or off: loopback destinations are rejected before direct(all)
/// (Xray/sing-box have a base loopback head; Hy2 had none, so
/// cn-block off left loopback reachable). cnblock::inject_hy2_yaml
/// strips this marked block before injecting the cn ACL and
/// re-appends it on strip, so exactly one `acl:` key exists.
pub fn hy2_base_acl_yaml() -> String {
    crate::cnblock::hy2_base_acl_yaml()
}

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
    // A bracketed IPv6 listen must be quoted: unquoted
    // `listen: [2001:db8::1]:443` is a YAML flow sequence and
    // the config fails to parse (ds33). `:443` / IPv4 forms stay
    // byte-identical to Bash.
    let listen_yaml = if listen.starts_with('[') {
        serde_json::to_string(&listen).map_err(io::Error::other)?
    } else {
        listen
    };
    let mut out = format!("listen: {listen_yaml}\n{tls_block}");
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
    // H-04: base loopback ACL always; cnblock::inject_hy2_yaml
    // swaps it for the cn ACL when cn-block is on.
    out.push_str(&hy2_base_acl_yaml());
    out.push_str(crate::cnblock::HY2_OUTBOUNDS_YAML);
    Ok(out)
}

/// shadowsocks-rust (ssserver) config.json, tcp_and_udp.
/// cn_block is not expressible here (ssserver --acl file, wiring leg).
pub fn shadowsocks_config(spec: &DeploySpec, secrets: &Secrets) -> io::Result<Value> {
    spec.validate()?;
    Ok(json!({
        "server": spec.listen,
        "server_port": spec.ss_port,
        "password": secrets.ss_password()?,
        "method": secrets.ss_method()?,
        "mode": "tcp_and_udp",
        "timeout": 300,
        "fast_open": false,
        "no_delay": true
    }))
}

/// Subscription links for the inbounds this core/mode actually serves:
/// vless:// (Reality+Vision), ss:// (SIP002 plain SS2022 userinfo),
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
            pct_encode(&pub_key),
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
            pct_encode(&pub_key),
            pct_encode(short_id),
            pct_encode(&spec.sni)
        ));
    }
    if serve_ss {
        let userinfo = ss_link_userinfo(secrets.ss_method()?, &secrets.ss_password()?);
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
        // Port hopping extension (lossy on the official Hy2
        // CLI, which ignores mport): only a valid range rides.
        let hop_ok = spec.hy2_hop_ports.split_once('-').is_some_and(|(a, b)| {
            matches!(
                (a.parse::<u32>(), b.parse::<u32>()),
                (Ok(lo), Ok(hi)) if lo >= 1 && lo < hi && hi <= 65535
            )
        });
        let mport_q = if hop_ok {
            format!("&mport={}", spec.hy2_hop_ports)
        } else {
            String::new()
        };
        if spec.acme_active() {
            // Publicly trusted cert for the domain: connect to the
            // domain itself (Bash host priority), never pin/insecure.
            links.push(format!(
                "hysteria2://{pass}@{}:{}?sni={}&insecure=0{obfs_q}{mport_q}#A-Box-Hy2",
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
                "hysteria2://{pass}@{host}:{}?sni={}&insecure=1&pinSHA256={}{obfs_q}{mport_q}#A-Box-Hy2",
                spec.hy2_port,
                pct_encode(sni),
                pct_encode(pin)
            ));
        } else {
            // No pin and no ACME means the pair is self-signed
            // (sing-box builtin with a domain included): claiming
            // insecure=0 publishes a link that can never verify.
            let insecure = 1;
            links.push(format!(
                "hysteria2://{pass}@{host}:{}?sni={}&insecure={insecure}{obfs_q}{mport_q}#A-Box-Hy2",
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
        // Schema gate (arena-c): a non-object row, non-array
        // users, or wrong-typed credential fields used to sync
        // as empty-credential clients or vanish silently.
        let bad = |what: &str| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("user registry {name} schema: {what}"),
            )
        };
        if !v.is_object() {
            return Err(bad("top level must be an object"));
        }
        for k in ["core", "tag", "protocol"] {
            if let Some(x) = v.get(k) {
                if !x.is_string() {
                    return Err(bad(&format!("{k} must be a string")));
                }
            }
        }
        if let Some(users) = v.get("users") {
            let users = users
                .as_array()
                .ok_or_else(|| bad("users must be an array"))?;
            for u in users {
                if !u.is_object() {
                    return Err(bad("user row must be an object"));
                }
                for k in [
                    "name", "email", "uuid", "secret", "login", "flow", "psk", "password",
                    "blocked",
                ] {
                    if let Some(x) = u.get(k) {
                        if !x.is_string() {
                            return Err(bad(&format!("user {k} must be a string")));
                        }
                    }
                }
                if let Some(x) = u.get("disabled") {
                    if !x.is_boolean() {
                        return Err(bad("user disabled must be a boolean"));
                    }
                }
            }
        }
        // R2-1 twin: canonical filename + unique identity, same
        // contract as users::list_registries.
        let core_name = v.get("core").and_then(|x| x.as_str()).unwrap_or("");
        let tag = v.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        let enc = |x: &str| x.replace('%', "%25").replace('/', "%2F");
        let canonical = format!("{}__{}.json", enc(core_name), enc(tag));
        if core_name.is_empty() || tag.is_empty() || name != canonical {
            return Err(bad(&format!(
                "not the canonical registry file for {core_name}/{tag} ({canonical})"
            )));
        }
        if out.iter().any(|r: &Value| {
            r.get("core").and_then(|x| x.as_str()) == Some(core_name)
                && r.get("tag").and_then(|x| x.as_str()) == Some(tag)
        }) {
            return Err(bad(&format!(
                "duplicate registry identity {core_name}/{tag}"
            )));
        }
        out.push(v);
    }
    Ok(out)
}

fn ss2022_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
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
    // Only an absent (or empty placeholder) live config means
    // "nothing to preserve": a read/parse failure conflated with
    // absent silently deleted every add-on inbound (arena-c).
    let existing: Option<Value> = match crate::safe_open::read_capped_string(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) if t.trim().is_empty() => None,
        Ok(t) => Some(crate::jsonc::parse_jsonc(&t).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("existing {rel} unparseable, refusing to drop add-on inbounds: {e}"),
            )
        })?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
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
            // The generated SS2022 inbound carries no clients
            // array (main PSK shape); registry users still sync
            // into it, creating the array like users::sync_users
            // does -- skipping here silently dropped every SS
            // registry user on redeploy (arena-c).
            if inbound
                .get("settings")
                .and_then(|v| v.as_object())
                .is_none()
            {
                inbound["settings"] = json!({});
            }
            if inbound
                .pointer("/settings/clients")
                .and_then(|v| v.as_array())
                .is_none()
            {
                inbound["settings"]["clients"] = json!([]);
            }
            if protocol.contains("shadowsocks") || protocol == "ss" {
                let method = inbound
                    .pointer("/settings/method")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| reg.get("method").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_string();
                if let Some(key_len) = ss2022_key_len(&method) {
                    let server_secret = reg
                        .get("server_secret")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if base64_decode(server_secret).map(|b| b.len()) != Some(key_len) {
                        return Err(invalid_data(format!(
                            "shadowsocks {tag}: registry users present but no valid server_secret (iPSK); refusing preserve sync (M12)"
                        )));
                    }
                    for u in &users {
                        if base64_decode(&get(u, "secret")).map(|b| b.len()) != Some(key_len) {
                            return Err(invalid_data(format!(
                                "shadowsocks {tag}: user {:?} secret length wrong for {method}; refusing (M12)",
                                get(u, "name")
                            )));
                        }
                    }
                    inbound["settings"]["password"] = json!(server_secret);
                }
            }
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
                    if entry[key].as_str().unwrap_or("").is_empty() {
                        return Err(invalid_data(format!(
                            "registry user {:?} has an empty {key}; refusing to sync an empty-credential client",
                            get(u, "name")
                        )));
                    }
                    // M12: credential-key dedup plus identity
                    // conflict: same email with a different
                    // credential is a registry/live conflict,
                    // never a second client.
                    let email = entry["email"].as_str().unwrap_or("");
                    if !email.is_empty()
                        && clients.iter().any(|c| {
                            c.get("email").and_then(|v| v.as_str()) == Some(email)
                                && c.get(key).and_then(|v| v.as_str()) != entry[key].as_str()
                        })
                    {
                        return Err(invalid_data(format!(
                            "registry user {email:?} conflicts with live client credential; refusing preserve sync (M12)"
                        )));
                    }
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
            // M12 SS users mode: once users[] exist the inbound
            // password is the server iPSK and user links are
            // iPSK:uPSK. Without a captured server_secret the
            // generated main password would silently become an
            // iPSK no link carries -- refuse. With one, pin it
            // and validate uPSK length against the method.
            if itype == "shadowsocks" {
                let method = inbound
                    .get("method")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| reg.get("method").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_string();
                if let Some(key_len) = ss2022_key_len(&method) {
                    let server_secret = reg
                        .get("server_secret")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if base64_decode(server_secret).map(|b| b.len()) != Some(key_len) {
                        return Err(invalid_data(format!(
                            "shadowsocks {tag}: registry users present but no valid server_secret (iPSK, base64 {key_len} bytes) captured; refusing preserve sync that would break main+user links (M12)"
                        )));
                    }
                    for u in &users {
                        if base64_decode(&get(u, "secret")).map(|b| b.len()) != Some(key_len) {
                            return Err(invalid_data(format!(
                                "shadowsocks {tag}: user {:?} secret is not base64({key_len} bytes) for {method}; refusing (M12)",
                                get(u, "name")
                            )));
                        }
                    }
                    inbound["password"] = json!(server_secret);
                }
            }
            if inbound.get("users").and_then(|v| v.as_array()).is_none() {
                inbound["users"] = json!([]);
            }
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
                    let cred_keys: &[&str] = match itype.as_str() {
                        "vless" => &["uuid"],
                        "tuic" => &["uuid", "password"],
                        "socks" | "mixed" => &["username", "password"],
                        "snell" => &["psk"],
                        _ => &["password"],
                    };
                    if cred_keys
                        .iter()
                        .any(|k| entry[*k].as_str().unwrap_or("").is_empty())
                    {
                        return Err(invalid_data(format!(
                            "registry user {:?} has an empty credential; refusing to sync",
                            get(u, "name")
                        )));
                    }
                    // M12: dedup by credential key(s), not whole
                    // entry; same identity (name/username) with
                    // different credentials is a conflict.
                    let ident = entry
                        .get("name")
                        .or_else(|| entry.get("username"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let same_cred = |e: &Value| {
                        cred_keys
                            .iter()
                            .all(|k| e.get(k).and_then(|v| v.as_str()) == entry[*k].as_str())
                    };
                    let any_cred = |e: &Value| {
                        cred_keys
                            .iter()
                            .any(|k| e.get(k).and_then(|v| v.as_str()) == entry[*k].as_str())
                    };
                    if list.iter().any(|e| {
                        !ident.is_empty()
                            && (e.get("name").and_then(|v| v.as_str()) == Some(ident)
                                || e.get("username").and_then(|v| v.as_str()) == Some(ident))
                            && !same_cred(e)
                    }) {
                        return Err(invalid_data(format!(
                            "registry user {ident:?} conflicts with live {itype} user credential; refusing preserve sync (M12)"
                        )));
                    }
                    if !list.iter().any(|e| same_cred(e) || any_cred(e)) {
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
                let mut seen_addon: Vec<String> = Vec::new();
                for ib in old_inbounds {
                    let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
                    if !tag.is_empty()
                        && !gen_tags.iter().any(|t| t == tag)
                        && !MAIN_TAGS.contains(&tag)
                    {
                        // M12: duplicate add-on tags in the old
                        // config would be copied verbatim and
                        // fail core startup; refuse instead.
                        if seen_addon.iter().any(|t| t == tag) {
                            return Err(invalid_data(format!(
                                "existing {rel} has duplicate add-on inbound tag {tag:?}; refusing preserve (M12)"
                            )));
                        }
                        seen_addon.push(tag.to_string());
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
    let (a, b) = yaml_top_block_range(text, key)?;
    let lines: Vec<&str> = text.lines().collect();
    Some(format!("{}\n", lines[a..b].join("\n")))
}

/// Line range [start, end) of a top-level `key:` block. Blank
/// lines and column-0 comments inside the block do not end it
/// when an indented line follows (both are legal YAML inside a
/// mapping); trailing blanks/comments stay outside the block
/// (arena-c; blank-line case was ds33).
fn yaml_top_block_range(text: &str, key: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    // R4-3: spaced/quoted header spellings (`acme :`,
    // `"acme":`) are the same top-level block.
    let start = lines
        .iter()
        .position(|l| crate::domain::yaml_top_key(l) == Some(key))?;
    let mut end = start + 1;
    let mut i = start + 1;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with(' ') || line.starts_with('\t') {
            i += 1;
            end = i;
        } else if line.trim().is_empty() || line.trim_start().starts_with('#') {
            // Look ahead: only part of the block if an indented
            // line follows before the next top-level key.
            let mut j = i;
            while j < lines.len()
                && (lines[j].trim().is_empty() || lines[j].trim_start().starts_with('#'))
            {
                j += 1;
            }
            if j < lines.len() && (lines[j].starts_with(' ') || lines[j].starts_with('\t')) {
                i = j;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    Some((start, end))
}

pub fn yaml_strip_top_block(text: &str, key: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    while let Some((a, b)) = yaml_top_block_range(&lines.join("\n"), key) {
        lines.drain(a..b);
    }
    let mut s = lines.join("\n");
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

/// True when an extracted `auth:` block declares
/// `type: userpass` (quoted spellings included).
fn yaml_auth_type_is_userpass(block: &str) -> bool {
    // R10-1: nested spelling variants (`Type:`, `"type" :`)
    // are the same field to Hy2's decoder; exact-spelling
    // judgement dropped every userpass credential on
    // redeploy. The shallowest `type:` line is auth.type;
    // deeper lookalikes (a userpass username named `type`)
    // do not decide.
    let mut best: Option<(usize, String)> = None;
    for l in block.lines() {
        let indent = l.len() - l.trim_start_matches([' ', '\t']).len();
        if indent == 0 {
            continue;
        }
        if let Some(v) = crate::domain::yaml_nested_value(l, "type") {
            if best.as_ref().is_none_or(|(i, _)| indent < *i) {
                best = Some((indent, crate::domain::yaml_scalar_value(&v)));
            }
        }
    }
    best.is_some_and(|(_, v)| v == "userpass")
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
        // R8 whitelist gate: a live config carrying any
        // non-generated YAML feature refuses the redeploy by
        // name instead of splicing acme/auth/trafficStats out
        // of a shape line extraction cannot read safely.
        if let Some(shape) = crate::domain::yaml_hy2_whitelist_shape(cur) {
            return Err(invalid(format!(
                "live hysteria config has a non-generated YAML shape ({shape}); refusing to rewrite it on redeploy"
            )));
        }
        // R9-1 second gate (four-consumer unification): a
        // spelling of acme/auth/tls/trafficStats the extractor
        // cannot see (escaped-quoted, indented-orphan,
        // case-variant) would be silently dropped on redeploy
        // -- userpass credentials, ACME state or the stats
        // secret lost with no error. Refuse by name; recognised
        // plain/spaced/quoted heads still preserve, and clearly
        // nested keys (a userpass username named `auth`) pass.
        for key in ["acme", "auth", "tls", "trafficStats"] {
            if let Some(shape) = crate::domain::yaml_unstrippable_top_key(cur, key, true) {
                return Err(invalid(format!(
                    "live hysteria config has a suspicious {shape}; refusing to rewrite it on redeploy"
                )));
            }
        }
        if yaml_top_block(&out, "acme").is_none() && yaml_top_block(&out, "tls").is_none() {
            if let Some(acme) = yaml_top_block(cur, "acme") {
                out = yaml_strip_top_block(&out, "tls");
                out.push_str(&acme);
            }
        }
        // Judge userpass by the auth block's own `type:` line,
        // never by document substring (ds33: a generated password
        // / masquerade URL containing "userpass" used to drop the
        // live managed block, and a live simple password
        // containing it was misread as a managed block).
        let cur_auth = yaml_top_block(cur, "auth").unwrap_or_default();
        let out_auth = yaml_top_block(&out, "auth").unwrap_or_default();
        if yaml_auth_type_is_userpass(&cur_auth) && !yaml_auth_type_is_userpass(&out_auth) {
            out = yaml_strip_top_block(&out, "auth");
            // Managed markers ride along so users::sync_hy2_yaml can
            // find/replace the block later. The marker counts only
            // directly above the live auth block, not anywhere in
            // the document.
            let managed = cur.lines().zip(cur.lines().skip(1)).any(|(prev, line)| {
                prev == "# A-Box users begin (managed)"
                    && crate::domain::yaml_top_key(line) == Some("auth")
            });
            if managed {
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
                let existing = subscription::read_existing_checked(root)?;
                let before = subscription::count(&existing);
                let merged = subscription::merge(&existing, subscription::MAIN, &new_links);
                let after = subscription::count(&merged);
                if before > 0 {
                    notes.push(format!(
                        "subscription merged: {before} existing -> {after} link(s) (add-on/user links preserved)"
                    ));
                }
                if merged.len() as u64 > crate::safe_open::CAP_CONFIG_BYTES {
                    return Err(invalid_data(
                        "merged subscription exceeds the read cap; refusing to write a file the next merge cannot read back",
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

/// N-65: OpenRC daily periodic script, the renewal-check
/// equivalent of the systemd timer (same command + env gates as
/// the unit's ExecStart/Environment). Executable 0755, marker
/// line for uninstall ownership. Same content as
/// wallos_acme::acme_renew_periodic_file; duplicated here so
/// core stays standalone in test crates.
pub const ACME_PERIODIC_REL: &str = "etc/periodic/daily/abox-acme-renew";
pub fn acme_periodic_file() -> (String, Vec<u8>, u32) {
    (
        ACME_PERIODIC_REL.into(),
        b"#!/bin/sh\n# Managed by A-Box: daily ACME renewal check (OpenRC periodic).\nexport ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1\nexec /usr/local/bin/abox-rs acme renew --root / --live\n".to_vec(),
        0o755,
    )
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
            b"# Managed by A-Box\n[Unit]\nDescription=A-Box ACME certificate renewal check\nAfter=network-online.target\n\n[Service]\nType=oneshot\nEnvironment=ABOX_RS_ALLOW_LIVE=1\nEnvironment=ABOX_RS_ALLOW_PROD_APPLY=1\nExecStart=/usr/local/bin/abox-rs acme renew --root / --live\n".to_vec(),
        ),
        (
            "etc/systemd/system/abox-acme-renew.timer".into(),
            b"# Managed by A-Box\n[Unit]\nDescription=Daily A-Box ACME renewal check\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".to_vec(),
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
    // H-15: 0700 exact, ancestor symlinks refused (a symlinked
    // etc/hysteria must not redirect issued keys outside).
    let dir =
        crate::safe_open::ensure_dir_mode(root, rel, &crate::safe_open::EnsureDir::exact(0o700))?;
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
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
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
        Err(e) => Err(match tx.rollback() {
            Ok(()) => e,
            Err(rb) => io::Error::new(
                e.kind(),
                format!("{e}; rollback ALSO failed (journal kept): {rb}"),
            ),
        }),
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
    fn leg_d_inflate_stored_nlen_and_limit() {
        // Q4 merge: shared decoder verifies NLEN (old core
        // decoder did not) and enforces the output cap.
        let mut good = vec![1u8, 3, 0, 0xfc, 0xff];
        good.extend_from_slice(b"abc");
        assert_eq!(inflate(&good, 16).unwrap(), b"abc");
        let mut bad = good.clone();
        bad[3] = 0x00; // NLEN no longer complements LEN
        assert!(inflate(&bad, 16).is_err());
        assert!(inflate(&good, 2).is_err());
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
    fn r8_generated_hy2_yaml_passes_whitelist_gate() {
        // Every generated variant (tls, acme http/dns, IPv6
        // listen, exotic bytes inside quoted secrets) is inside
        // the whitelist: the gate must never refuse our own
        // output. A live exotic config refuses preserve by name.
        let mut sec = secrets();
        sec.hy2_password = "p ? {&*!|>} # x".into();
        let yaml = hysteria_yaml(&spec(), &sec).unwrap();
        assert_eq!(
            crate::domain::yaml_hy2_whitelist_shape(&yaml),
            None,
            "{yaml}"
        );
        let mut acme = spec();
        acme.core = CoreKind::Hysteria;
        acme.hy2_domain = "hy2.example.com".into();
        acme.acme_type = "dns".into();
        acme.acme_provider = "cloudflare".into();
        acme.acme_token = "tok-123".into();
        acme.listen = "2001:db8::1".into();
        let yaml = hysteria_yaml(&acme, &sec).unwrap();
        assert!(yaml.contains("acme:"), "{yaml}");
        assert_eq!(
            crate::domain::yaml_hy2_whitelist_shape(&yaml),
            None,
            "{yaml}"
        );
        let root = tempdir("r8preserve");
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\nnote: &a \"x\nauth:\n  type: password\n  password: oldpw\"\n",
        )
        .unwrap();
        let mut files = vec![(
            "etc/hysteria/config.yaml".to_string(),
            hysteria_yaml(&spec(), &secrets()).unwrap().into_bytes(),
        )];
        let err = preserve_existing(&root, &mut files).unwrap_err();
        assert!(err.to_string().contains("anchor"), "{err}");
        assert!(!err.to_string().contains("oldpw"), "{err}");
        let _ = fs::remove_dir_all(&root);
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

#[cfg(test)]
mod ds31_tests {
    use super::*;

    fn stored_zip(member: &str, data: &[u8], comment: &[u8]) -> Vec<u8> {
        let crc = crc32(data);
        let mut z = Vec::new();
        let push16 = |z: &mut Vec<u8>, v: u16| z.extend_from_slice(&v.to_le_bytes());
        let push32 = |z: &mut Vec<u8>, v: u32| z.extend_from_slice(&v.to_le_bytes());
        // local header
        push32(&mut z, 0x0403_4b50);
        push16(&mut z, 20);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push32(&mut z, crc);
        push32(&mut z, data.len() as u32);
        push32(&mut z, data.len() as u32);
        push16(&mut z, member.len() as u16);
        push16(&mut z, 0);
        z.extend_from_slice(member.as_bytes());
        z.extend_from_slice(data);
        let cd_off = z.len();
        // central directory
        push32(&mut z, 0x0201_4b50);
        push16(&mut z, 20);
        push16(&mut z, 20);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push32(&mut z, crc);
        push32(&mut z, data.len() as u32);
        push32(&mut z, data.len() as u32);
        push16(&mut z, member.len() as u16);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push32(&mut z, 0);
        push32(&mut z, 0);
        z.extend_from_slice(member.as_bytes());
        let cd_size = z.len() - cd_off;
        // EOCD + comment
        push32(&mut z, 0x0605_4b50);
        push16(&mut z, 0);
        push16(&mut z, 0);
        push16(&mut z, 1);
        push16(&mut z, 1);
        push32(&mut z, cd_size as u32);
        push32(&mut z, cd_off as u32);
        push16(&mut z, comment.len() as u16);
        z.extend_from_slice(comment);
        z
    }

    #[test]
    fn ds31_zip_comment_fake_eocd_not_selected() {
        // Comment embeds PK\x05\x06 + 18 zero bytes + tail: the
        // embedded signature is not a valid EOCD (its comment_len
        // does not reach EOF) and must be skipped.
        let mut comment = b"PK\x05\x06".to_vec();
        comment.extend_from_slice(&[0u8; 18]);
        comment.extend_from_slice(b"tail");
        let z = stored_zip("xray", b"\x7fELFhello", &comment);
        assert_eq!(zip_extract_member(&z, "xray").unwrap(), b"\x7fELFhello");
        // Plain comment still works.
        let z = stored_zip("xray", b"\x7fELFhello", b"release notes");
        assert_eq!(zip_extract_member(&z, "xray").unwrap(), b"\x7fELFhello");
    }
}

#[cfg(test)]
mod ds31_tests2 {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-ds31-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn tar_spec() -> AssetSpec {
        AssetSpec {
            core: CoreKind::Shadowsocks,
            version: "1.0.0".into(),
            tag: "v1.0.0".into(),
            asset_name: "fixture.tar.gz".into(),
            url: "https://example.invalid/fixture.tar.gz".into(),
            archive: ArchiveKind::TarGz,
            member: Some("ssserver".into()),
        }
    }

    /// python3 tarfile fixture: kind reg|sym|bomb, member name.
    fn make_tar(dir: &Path, kind: &str, member: &str) -> PathBuf {
        let out = dir.join(format!("{kind}.tar.gz"));
        let script = r#"
import sys, tarfile, io
kind, out, member = sys.argv[1], sys.argv[2], sys.argv[3]
with tarfile.open(out, "w:gz") as t:
    if kind == "reg":
        data = b"\x7fELFhello"
        ti = tarfile.TarInfo(member); ti.size = len(data); ti.mode = 0o755
        t.addfile(ti, io.BytesIO(data))
    elif kind == "sym":
        ti = tarfile.TarInfo(member); ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"; t.addfile(ti)
    elif kind == "bomb":
        ti = tarfile.TarInfo(member); ti.size = 257 * 1024 * 1024; ti.mode = 0o755
        t.addfile(ti, io.BytesIO(b"\0" * ti.size))
"#;
        let st = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(kind)
            .arg(&out)
            .arg(member)
            .status()
            .unwrap();
        assert!(st.success());
        out
    }

    #[test]
    fn ds31_download_cap_keeps_reserve() {
        assert_eq!(download_cap(None).unwrap(), MAX_ARCHIVE_BYTES);
        assert_eq!(
            download_cap(Some(MAX_ARCHIVE_BYTES + DOWNLOAD_RESERVE_BYTES)).unwrap(),
            MAX_ARCHIVE_BYTES
        );
        assert_eq!(
            download_cap(Some(200 << 20)).unwrap(),
            (200 << 20) - DOWNLOAD_RESERVE_BYTES
        );
        assert!(download_cap(Some(DOWNLOAD_RESERVE_BYTES)).is_err());
        assert!(download_cap(Some(1)).is_err());
    }

    #[test]
    fn ds31_tar_streaming_regular_dot_slash_and_symlink() {
        let dir = tempdir("tar");
        let spec = tar_spec();
        let a = make_tar(&dir, "reg", "ssserver");
        assert_eq!(extract_binary(&spec, &a).unwrap(), b"\x7fELFhello");
        let a = make_tar(&dir, "reg", "./ssserver");
        assert_eq!(extract_binary(&spec, &a).unwrap(), b"\x7fELFhello");
        let a = make_tar(&dir, "sym", "ssserver");
        assert!(extract_binary(&spec, &a).is_err(), "symlink member refused");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds31_tar_bomb_refused_during_stream() {
        // 257 MiB of zeros compresses to ~260 KiB; the member
        // must be refused by the streaming cap, never landed.
        let dir = tempdir("bomb");
        let a = make_tar(&dir, "bomb", "ssserver");
        assert!(fs::metadata(&a).unwrap().len() < (1 << 20));
        let r = extract_binary(&tar_spec(), &a);
        assert!(r.is_err(), "bomb member must be refused");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds31_tar_verbose_size_and_unknown_option() {
        let listing = "-rwxr-xr-x user/group 12345 2024-01-01 00:00 ssserver\n\
                       lrwxrwxrwx user/group 0 2024-01-01 00:00 link -> /etc/passwd\n";
        assert_eq!(tar_verbose_member_size(listing, "ssserver"), Some(12345));
        assert_eq!(tar_verbose_member_size(listing, "link"), None);
        assert_eq!(tar_verbose_member_size(listing, "missing"), None);
        assert!(tar_unknown_option("tar: invalid option -- 'O'"));
        assert!(tar_unknown_option("tar: unknown option -- O"));
        assert!(!tar_unknown_option("tar: ssserver: Not found in archive"));
    }

    #[test]
    fn ds31_stage_verified_archive_immune_to_swap() {
        let dir = tempdir("stage");
        let archive = dir.join("a.zip");
        fs::write(&archive, b"verified-bytes").unwrap();
        let want = cert::sha256_hex_reader(&b"verified-bytes"[..]).unwrap();
        let spec = tar_spec();
        let (_guard, staged) = stage_verified_archive(&spec, &archive, Some(&want)).unwrap();
        // Swap the original after staging: staged copy is fixed.
        fs::write(&archive, b"attacker-bytes").unwrap();
        assert_eq!(fs::read(&staged).unwrap(), b"verified-bytes");
        assert_eq!(
            fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Wrong digest refused; symlink archive refused.
        assert!(stage_verified_archive(&spec, &archive, Some(&want)).is_err());
        let link = dir.join("link.zip");
        std::os::unix::fs::symlink(&archive, &link).unwrap();
        assert!(stage_verified_archive(&spec, &link, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ds31_ensure_installed_mode_no_symlink_follow() {
        let dir = tempdir("mode");
        let target = dir.join("target");
        fs::write(&target, b"secret").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let sha = cert::sha256_hex_reader(&b"secret"[..]).unwrap();
        ensure_installed_mode(&link, &sha);
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600,
            "symlink target must not be chmodded"
        );
        // Real file with matching hash: mode repaired.
        let bin = dir.join("realbin");
        fs::write(&bin, b"\x7fELFhello").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o600)).unwrap();
        let sha = cert::sha256_hex_reader(&b"\x7fELFhello"[..]).unwrap();
        ensure_installed_mode(&bin, &sha);
        assert_eq!(
            fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // Hash mismatch: untouched.
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o600)).unwrap();
        ensure_installed_mode(&bin, &"0".repeat(64));
        assert_eq!(
            fs::metadata(&bin).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod arena_c_tests {
    use super::*;
    fn tdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-arenac-core-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn secrets() -> Secrets {
        Secrets {
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            password: base64_encode(&[7u8; 32]),
            hy2_password: "hy2pass".into(),
            hy2_obfs: String::new(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            reality_short_id: "abcd".into(),
        }
    }
    #[test]
    fn arena_c_libc_probe_ignores_foreign_arch_and_musl_distros() {
        // Foreign-arch musl loader + native glibc evidence must not
        // flip the verdict to musl; the native loader decides.
        let r = tdir("libc");
        let (foreign, native) = if Arch::detect().unwrap() == Arch::X86_64 {
            ("lib/ld-musl-aarch64.so.1", "lib64/ld-linux-x86-64.so.2")
        } else {
            ("lib/ld-musl-x86_64.so.1", "lib64/ld-linux-aarch64.so.1")
        };
        for rel in [foreign, native] {
            let p = r.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"x").unwrap();
        }
        assert_eq!(Libc::detect_at(&r).unwrap(), Libc::Gnu);
        let _ = fs::remove_dir_all(&r);
        // Both native loaders (musl toolchain on a glibc distro):
        // distro identity decides.
        let native_musl = if Arch::detect().unwrap() == Arch::X86_64 {
            "lib/ld-musl-x86_64.so.1"
        } else {
            "lib/ld-musl-aarch64.so.1"
        };
        for (id, want) in [("ubuntu", Libc::Gnu), ("alpine", Libc::Musl)] {
            let r = tdir(&format!("libc-both-{id}"));
            for rel in [native_musl, native] {
                let p = r.join(rel);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, b"x").unwrap();
            }
            fs::create_dir_all(r.join("etc")).unwrap();
            fs::write(r.join("etc/os-release"), format!("ID={id}\n")).unwrap();
            assert_eq!(Libc::probe_root(&r), Some(want), "{id}");
            let _ = fs::remove_dir_all(&r);
        }
        // void/nixos/gentoo ship musl variants: ID alone is not
        // glibc evidence, and no loader means fail-closed.
        for id in ["void", "nixos", "gentoo"] {
            let r = tdir(id);
            fs::create_dir_all(r.join("etc")).unwrap();
            fs::write(r.join("etc/os-release"), format!("ID={id}\n")).unwrap();
            // detect_at falls back to host evidence for sandbox
            // roots, so probe the root directly.
            assert_eq!(Libc::probe_root(&r), None, "{id}");
            let _ = fs::remove_dir_all(&r);
        }
    }
    #[test]
    fn arena_c_singbox_acme_http_disables_tls_alpn() {
        let spec = DeploySpec {
            core: CoreKind::SingBox,
            hy2_domain: "hy2.example.com".into(),
            acme_type: "http".into(),
            ..DeploySpec::default()
        };
        let cfg = singbox_config(&spec, &secrets()).unwrap();
        let acme = cfg
            .pointer("/inbounds/2/tls/acme")
            .unwrap_or_else(|| panic!("no acme block: {cfg}"));
        assert_eq!(acme["alternative_http_port"], json!(80));
        assert_eq!(
            acme["disable_tls_alpn_challenge"],
            json!(true),
            "TLS-ALPN would fight the 443/tcp vless inbound: {acme}"
        );
    }
    #[test]
    fn neon_c_s2_singbox_config_has_no_block_outbound() {
        // S2: deprecated sing-box block outbound removed; block
        // rules use route action "reject", nothing references it.
        let spec = DeploySpec {
            core: CoreKind::SingBox,
            hy2_domain: "hy2.example.com".into(),
            ..DeploySpec::default()
        };
        let cfg = singbox_config(&spec, &secrets()).unwrap();
        let outs = cfg["outbounds"].as_array().unwrap();
        assert!(
            outs.iter().all(|o| o["type"] != "block"),
            "block outbound present: {outs:?}"
        );
        assert!(outs.iter().any(|o| o["tag"] == "direct"));
        assert!(
            cfg["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["action"] == "reject"),
            "reject-action rules missing: {cfg}"
        );
    }
    #[test]
    fn arena_c_hy2_self_signed_link_insecure_without_pin() {
        let spec = DeploySpec {
            core: CoreKind::SingBox,
            mode: "HY2".into(),
            server: "203.0.113.9".into(),
            hy2_domain: "hy2.example.com".into(),
            ..DeploySpec::default()
        };
        // sing-box builtin hy2 without explicit acme_type is
        // self-signed; a pin-less link must not claim insecure=0.
        let links = subscription_links_with_pin(&spec, &secrets(), None).unwrap();
        assert!(links[0].contains("insecure=1"), "{}", links[0]);
    }
    #[test]
    fn arena_c_manifest_wrong_types_refused() {
        for m in [
            json!({"deploy": "xray"}),
            json!({"deploy": {"core": 3}}),
            json!({"deploy": {"sni": ["www.example.com"]}}),
            json!({"deploy": {"cn_block": "yes"}}),
            json!({"deploy": {"ports": [443]}}),
            json!({"deploy": {"acme_token": 42}}),
        ] {
            assert!(DeploySpec::from_manifest(&m).is_err(), "{m}");
        }
    }
    #[test]
    fn arena_c_preserve_corrupt_existing_and_registry_schema() {
        let r = tdir("preserve");
        let p = r.join("usr/local/etc/xray/config.json");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"{corrupt addon config").unwrap();
        let gen = br#"{"inbounds":[{"tag":"vless-in","settings":{"clients":[]}}]}"#;
        assert!(
            preserve_json_config(&r, "usr/local/etc/xray/config.json", gen).is_err(),
            "corrupt live config must not silently drop add-on inbounds"
        );
        let _ = fs::remove_dir_all(&r);
        // Registry schema: non-object row / users not array /
        // enabled user with empty credential are errors, not
        // silently synced empty clients.
        for (tag, body) in [
            ("row", "[1,2]"),
            (
                "users",
                r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":{}}"#,
            ),
            (
                "emptyuuid",
                r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"a","uuid":"","email":"vless-in/a"}]}"#,
            ),
            (
                "badtype",
                r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"a","uuid":7,"email":"vless-in/a"}]}"#,
            ),
        ] {
            let r = tdir(tag);
            let d = r.join("etc/ddr/users.d");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("vless-in.json"), body).unwrap();
            assert!(
                preserve_json_config(&r, "usr/local/etc/xray/config.json", gen).is_err(),
                "{tag}"
            );
            let _ = fs::remove_dir_all(&r);
        }
    }
    #[test]
    fn arena_c_yaml_block_comment_inside() {
        let text = "listen: :443\nauth:\n  type: userpass\n# managed users\n  userpass:\n    alice: pw\nbandwidth:\n  up: 1 mbps\n";
        let block = yaml_top_block(text, "auth").unwrap();
        assert!(block.contains("alice"), "{block}");
        let stripped = yaml_strip_top_block(text, "auth");
        assert!(!stripped.contains("alice"), "{stripped}");
        assert!(stripped.contains("bandwidth"), "{stripped}");
    }
    #[test]
    fn arena_c_subscription_unreadable_existing_not_overwritten() {
        let r = tdir("sub");
        let p = r.join(subscription::TXT_REL);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        // A directory where the file belongs: read fails with a
        // non-NotFound error and must not read as "no links".
        fs::create_dir_all(&p).unwrap();
        let mut files = vec![(
            subscription::TXT_REL.to_string(),
            b"vless://x#new\n".to_vec(),
        )];
        assert!(preserve_existing(&r, &mut files).is_err());
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds33_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-core-ds33-{tag}-{}-{n}-{:x}",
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
            password: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
            hy2_password: "mainpass123".into(),
            hy2_obfs: String::new(),
            reality_private_key: "a".repeat(43),
            reality_public_key: "b".repeat(43),
            reality_short_id: "0123abcd".into(),
        }
    }

    #[test]
    fn ds33_hy2_ipv6_listen_is_yaml_quoted() {
        let mut s = spec();
        s.listen = "2001:db8::1".into();
        let yaml = hysteria_yaml(&s, &secrets()).unwrap();
        assert!(
            yaml.starts_with("listen: \"[2001:db8::1]:443\"\n"),
            "unquoted [..] is a YAML flow sequence: {yaml}"
        );
        // Byte-stable legacy forms stay unquoted.
        let yaml = hysteria_yaml(&spec(), &secrets()).unwrap();
        assert!(yaml.starts_with("listen: :443\n"), "{yaml}");
        let mut s4 = spec();
        s4.listen = "0.0.0.0".into();
        let yaml = hysteria_yaml(&s4, &secrets()).unwrap();
        assert!(yaml.starts_with("listen: 0.0.0.0:443\n"), "{yaml}");
    }

    #[test]
    fn ds33_stats_secret_symlinked_ancestor_refused_both_paths() {
        let outside = tempdir("outside");
        let planted = "cd".repeat(32);
        fs::write(outside.join("hy2-stats-secret"), format!("{planted}\n")).unwrap();
        for preserving in [false, true] {
            let root = tempdir(if preserving { "pres" } else { "plain" });
            fs::create_dir_all(root.join("etc/ddr")).unwrap();
            std::os::unix::fs::symlink(&outside, root.join("etc/ddr/optbatch")).unwrap();
            let got = if preserving {
                hy2_stats_secret_preserving(&root, None)
            } else {
                hy2_stats_secret(&root)
            };
            assert!(
                got.is_err(),
                "preserving={preserving}: symlinked ancestor must refuse, got {got:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
        // Final-component symlink refused on both paths too.
        for preserving in [false, true] {
            let root = tempdir(if preserving { "presleaf" } else { "plainleaf" });
            fs::create_dir_all(root.join("etc/ddr/optbatch")).unwrap();
            std::os::unix::fs::symlink(
                outside.join("hy2-stats-secret"),
                root.join("etc/ddr/optbatch/hy2-stats-secret"),
            )
            .unwrap();
            let got = if preserving {
                hy2_stats_secret_preserving(&root, None)
            } else {
                hy2_stats_secret(&root)
            };
            assert!(
                got.is_err(),
                "preserving={preserving}: leaf symlink: {got:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn ds33_userpass_preserve_not_fooled_by_substring() {
        // Managed userpass live; generated password contains the
        // substring "userpass" -- the managed block must survive.
        let root = tempdir("upkeep");
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\n# A-Box users begin (managed)\nauth:\n  type: userpass\n  userpass:\n    alice: \"alice-secret\"\n# A-Box users end\n",
        )
        .unwrap();
        let mut sec = secrets();
        sec.hy2_password = "my-userpass-pw".into();
        let yaml = hysteria_yaml(&spec(), &sec).unwrap();
        assert!(yaml.contains("userpass"), "fixture premise: {yaml}");
        let mut files = vec![("etc/hysteria/config.yaml".to_string(), yaml.into_bytes())];
        preserve_existing(&root, &mut files).unwrap();
        let out = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(out.contains("alice-secret"), "managed userpass lost: {out}");
        assert!(out.contains("# A-Box users begin (managed)"), "{out}");
        let _ = fs::remove_dir_all(&root);

        // Live simple password containing "userpass" is NOT a
        // managed block: the generated password must win.
        let root = tempdir("upclobber");
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\nauth:\n  type: password\n  password: 'old-userpass-pw'\n",
        )
        .unwrap();
        let yaml = hysteria_yaml(&spec(), &secrets()).unwrap();
        let mut files = vec![("etc/hysteria/config.yaml".to_string(), yaml.into_bytes())];
        preserve_existing(&root, &mut files).unwrap();
        let out = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(out.contains("mainpass123"), "generated auth lost: {out}");
        assert!(!out.contains("old-userpass-pw"), "stale auth kept: {out}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds33_yaml_top_block_blank_line_inside_block() {
        let text = "listen: :443\nauth:\n  type: userpass\n\n  userpass:\n    alice: \"s\"\nbandwidth:\n  up: 1 mbps\n";
        let block = yaml_top_block(text, "auth").unwrap();
        assert!(
            block.contains("alice"),
            "block truncated at blank: {block:?}"
        );
        let stripped = yaml_strip_top_block(text, "auth");
        assert!(
            !stripped.contains("alice"),
            "strip left orphan: {stripped:?}"
        );
        assert!(stripped.contains("bandwidth:"), "{stripped:?}");
        // Trailing blank before the next top-level key is not
        // swallowed into the block / not eaten by strip.
        let text2 = "auth:\n  type: password\n\nlisten: :443\n";
        let block = yaml_top_block(text2, "auth").unwrap();
        assert_eq!(block, "auth:\n  type: password\n");
        let stripped = yaml_strip_top_block(text2, "auth");
        assert!(stripped.contains("listen: :443"), "{stripped:?}");
        assert!(!stripped.contains("type: password"), "{stripped:?}");
    }

    #[test]
    fn ds33_stats_secret_concurrent_first_create_agrees() {
        for round in 0..30 {
            let root = tempdir(&format!("race{round}"));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let r = root.clone();
                let b = barrier.clone();
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    hy2_stats_secret(&r)
                }));
            }
            let mut vals: Vec<String> = handles
                .into_iter()
                .map(|h| h.join().unwrap().unwrap())
                .collect();
            vals.sort();
            vals.dedup();
            assert_eq!(vals.len(), 1, "round {round}: callers diverged: {vals:?}");
            let persisted = fs::read_to_string(root.join(HY2_STATS_SECRET_REL)).unwrap();
            assert_eq!(persisted.trim(), vals[0], "round {round}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn ds33_xray_ss2022_method_is_inbound_level() {
        // Premise of the falsification: generated ss-in always
        // carries an SS2022 settings.method, which Xray unifies
        // for all clients (per-user method unsupported there).
        let cfg = xray_config(&spec(), &secrets()).unwrap();
        let ss = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "ss-in")
            .unwrap();
        assert_eq!(ss["settings"]["method"], "2022-blake3-aes-128-gcm", "{ss}");
    }
}

#[cfg(test)]
mod ds32_tests {
    use super::*;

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
    fn ds32_xray_api_tag_shape() {
        // api.tag == freedom outbound tag == dokodemo inbound tag is
        // the Xray commander pattern: Commander.Start removes any
        // outbound handler with api.tag and registers its own gRPC
        // outbound under it, so the freedom entry is a placeholder,
        // not a duplicate-handler conflict.
        let cfg = xray_config(&spec(), &secrets()).unwrap();
        assert_eq!(cfg["api"]["tag"], "api");
        assert!(cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == "api" && i["protocol"] == "dokodemo-door"));
        assert!(cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "api" && o["protocol"] == "freedom"));
        assert!(cfg["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["inboundTag"][0] == "api" && r["outboundTag"] == "api"));
    }

    #[test]
    fn ds32_lone_nonmain_reality_candidate_refused_untagged_adopted() {
        // Main-tagged wins; several non-main are ambiguous.
        let cands = vec![
            (false, false, "addon".to_string(), "aa".to_string()),
            (true, false, "main".to_string(), "bb".to_string()),
        ];
        assert_eq!(
            pick_reality_candidate(cands),
            Some(("main".to_string(), "bb".to_string()))
        );
        let cands = vec![
            (false, false, "one".to_string(), "aa".to_string()),
            (false, false, "two".to_string(), "bb".to_string()),
        ];
        assert_eq!(pick_reality_candidate(cands), None);
        // A lone explicitly tagged non-main candidate (trojan
        // add-on) must not be adopted as the main key: doing so
        // re-derives PUBLIC_KEY from the add-on private key and
        // breaks existing main clients on redeploy.
        let cands = vec![(false, false, "addon".to_string(), "aa".to_string())];
        assert_eq!(pick_reality_candidate(cands), None);
        // A lone untagged candidate is the legacy shape and is
        // adopted, with PUBLIC_KEY re-derived from that private
        // key so the published pair is always consistent.
        let seed = [7u8; 32];
        let priv_key = base64url_nopad(&seed);
        let want_pub = base64url_nopad(&crate::ed25519::x25519_public(&seed));
        let root = std::env::temp_dir().join(format!(
            "abox-ds32-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        fs::write(
            root.join("etc/ddr/.env"),
            format!("PUBLIC_KEY={}\n", "b".repeat(43)),
        )
        .unwrap();
        let cfg = json!({"inbounds": [{
            "tag": "trojan-landing",
            "streamSettings": {"realitySettings": {
                "privateKey": priv_key, "shortIds": ["abcd"]}}
        }]});
        fs::write(root.join("usr/local/etc/xray/config.json"), cfg.to_string()).unwrap();
        let loaded = load_secrets(&root);
        assert_eq!(loaded.reality_private_key, "");
        assert_eq!(loaded.reality_public_key, "b".repeat(43));
        // Same key on an untagged inbound: adopted, pair derived.
        let cfg = json!({"inbounds": [{
            "streamSettings": {"realitySettings": {
                "privateKey": priv_key, "shortIds": ["abcd"]}}
        }]});
        fs::write(root.join("usr/local/etc/xray/config.json"), cfg.to_string()).unwrap();
        let loaded = load_secrets(&root);
        assert_eq!(loaded.reality_private_key, priv_key);
        assert_eq!(loaded.reality_public_key, want_pub);
        assert_eq!(loaded.reality_short_id, "abcd");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds32_acme_http80_collision_refused() {
        // Native core + domain = HTTP-01 altPort 80 (hysteria yaml).
        let mut s = spec();
        s.hy2_domain = "hy2.example.com".into();
        s.vless_port = 80;
        let e = s.validate().unwrap_err().to_string();
        assert!(e.contains("ACME"), "{e}");
        let mut s = spec();
        s.hy2_domain = "hy2.example.com".into();
        s.ss_port = 80;
        assert!(s.validate().is_err());
        let mut s = spec();
        s.hy2_domain = "hy2.example.com".into();
        s.api_port = 80;
        assert!(s.validate().is_err());
        // sing-box explicit HTTP-01 alternative_http_port 80.
        let mut s = spec();
        s.core = CoreKind::SingBox;
        s.hy2_domain = "hy2.example.com".into();
        s.acme_type = "http".into();
        s.vless_port = 80;
        assert!(s.validate().is_err());
        // DNS-01 opens no 80 listener; no domain = no ACME.
        let mut s = spec();
        s.hy2_domain = "hy2.example.com".into();
        s.acme_type = "dns".into();
        s.acme_provider = "cloudflare".into();
        s.acme_token = "token".into();
        s.vless_port = 80;
        assert!(s.validate().is_ok(), "{:?}", s.validate());
        let mut s = spec();
        s.vless_port = 80;
        assert!(s.validate().is_ok());
    }

    #[test]
    fn ds32_ss_password_emitted_canonical() {
        let canonical = base64_encode(&[251u8; 32]);
        assert!(canonical.contains('+') && canonical.contains('/'));
        let variants = [
            canonical.trim_end_matches('=').to_string(),
            canonical.replace('+', "-").replace('/', "_"),
            format!("{} {}", &canonical[..8], &canonical[8..]),
            format!("{canonical}=="),
            format!("{}={}", &canonical[..8], &canonical[8..]),
        ];
        for v in variants {
            let mut sec = secrets();
            sec.password = v.clone();
            let mut s = spec();
            s.mode = "SS".into();
            let cfg = xray_config(&s, &sec).unwrap();
            let ss = cfg["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["tag"] == "ss-in")
                .unwrap();
            assert_eq!(ss["settings"]["password"], canonical, "variant {v:?}");
            assert_eq!(ss["settings"]["method"], "2022-blake3-aes-256-gcm");
            let sb = shadowsocks_config(&s, &sec).unwrap();
            assert_eq!(sb["password"], canonical, "variant {v:?}");
        }
    }

    #[test]
    fn ds32_reality_key_padding_bounded_and_trimmed() {
        let key = "a".repeat(43);
        assert!(valid_reality_key(&key));
        assert!(valid_reality_key(&format!("{key}=")));
        assert!(!valid_reality_key(&format!("{key}==")));
        assert!(!valid_reality_key(&format!("{key}=====")));
        let mut sec = secrets();
        sec.reality_private_key = format!("{key}=");
        sec.reality_public_key = format!("{}=", "b".repeat(43));
        let (priv_key, pub_key, _sid) = sec.require_reality().unwrap();
        assert_eq!(&*priv_key, key.as_str());
        assert_eq!(&*pub_key, "b".repeat(43).as_str());
        sec.reality_private_key = format!("{key}==");
        assert!(sec.require_reality().is_err());
    }

    #[test]
    fn ds32_hy2_masq_url_host_validated() {
        for bad in [
            "https://",
            "https://#",
            "https://[",
            "https://?x=1",
            "https://:443/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://exa_mple.com/",
            "https://-bad.com/",
            "https://example..com/",
            "https://[::1/",
            "https://999.1.1.1/",
        ] {
            let mut s = spec();
            s.hy2_masq_url = bad.into();
            assert!(s.validate().is_err(), "{bad} must be refused");
        }
        for good in [
            "https://www.samsung.com/",
            "https://example.com:8443/path?q=1",
            "https://127.0.0.1/",
            "https://[::1]:8443/",
            "https://localhost/",
        ] {
            let mut s = spec();
            s.hy2_masq_url = good.into();
            assert!(s.validate().is_ok(), "{good} must pass: {:?}", s.validate());
        }
    }
}

#[cfg(test)]
mod neon_ch_tests {
    use super::*;

    #[test]
    fn h04_native_hy2_yaml_carries_base_loopback_acl() {
        // v211: base ACL is the full private set + mode-46
        // direct outbound, cn-block on or off.
        let base = hy2_base_acl_yaml();
        for cidr in crate::cnblock::PRIVATE_CIDRS {
            assert!(base.contains(&format!("reject({cidr})")), "{base}");
        }
        let spec = DeploySpec {
            core: CoreKind::Hysteria,
            mode: "HY2".into(),
            server: "203.0.113.7".into(),
            ..Default::default()
        };
        let secrets = Secrets {
            hy2_password: "hy2password123".into(),
            ..Default::default()
        };
        let yaml = hysteria_yaml(&spec, &secrets).unwrap();
        assert!(yaml.contains(&base), "{yaml}");
        assert!(yaml.contains("mode: 46"), "{yaml}");
        assert_eq!(yaml.matches("\nacl:").count(), 1, "{yaml}");
    }
}

#[cfg(test)]
mod neon_v209_tests {
    use super::*;
    fn root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-v209-core-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
        fs::create_dir_all(d.join("etc/sing-box")).unwrap();
        d
    }
    fn reg(root: &Path, body: &str) {
        fs::write(root.join("etc/ddr/users.d/sing-box__ss-in.json"), body).unwrap();
    }
    const B64_32: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const B64_32B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    #[test]
    fn m12_preserve_ss_users_pin_ipsk_and_dedup_by_credential() {
        let r = root("ss");
        reg(
            &r,
            &format!(
                r#"{{"core":"sing-box","tag":"ss-in","protocol":"shadowsocks","method":"2022-blake3-aes-256-gcm","server_secret":"{B64_32}","users":[{{"name":"a","secret":"{B64_32B}"}},{{"name":"b","secret":"{B64_32B}"}}]}}"#
            ),
        );
        let gen = format!(
            r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss-in","method":"2022-blake3-aes-256-gcm","password":"{B64_32B}","users":[{{"name":"old","password":"{B64_32B}"}}]}}]}}"#
        );
        let out = preserve_json_config(&r, "etc/sing-box/config.json", gen.as_bytes()).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["inbounds"][0]["password"], json!(B64_32), "iPSK pinned");
        assert_eq!(
            v["inbounds"][0]["users"].as_array().unwrap().len(),
            1,
            "same credential deduped: {v}"
        );
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn m12_preserve_ss_without_ipsk_and_name_conflict_refused() {
        let r = root("ss-noipsk");
        reg(
            &r,
            &format!(
                r#"{{"core":"sing-box","tag":"ss-in","protocol":"shadowsocks","method":"2022-blake3-aes-256-gcm","server_secret":"","users":[{{"name":"a","secret":"{B64_32B}"}}]}}"#
            ),
        );
        let gen = format!(
            r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss-in","method":"2022-blake3-aes-256-gcm","password":"{B64_32}"}}]}}"#
        );
        assert!(preserve_json_config(&r, "etc/sing-box/config.json", gen.as_bytes()).is_err());
        // name conflict: live user a with different password
        reg(
            &r,
            &format!(
                r#"{{"core":"sing-box","tag":"ss-in","protocol":"shadowsocks","method":"2022-blake3-aes-256-gcm","server_secret":"{B64_32}","users":[{{"name":"a","secret":"{B64_32B}"}}]}}"#
            ),
        );
        let gen2 = format!(
            r#"{{"inbounds":[{{"type":"shadowsocks","tag":"ss-in","method":"2022-blake3-aes-256-gcm","password":"{B64_32}","users":[{{"name":"a","password":"{B64_32}"}}]}}]}}"#
        );
        assert!(preserve_json_config(&r, "etc/sing-box/config.json", gen2.as_bytes()).is_err());
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn m12_preserve_duplicate_addon_tag_refused() {
        let r = root("duptag");
        fs::write(
            r.join("etc/sing-box/config.json"),
            r#"{"inbounds":[{"type":"trojan","tag":"t1"},{"type":"trojan","tag":"t1"}]}"#,
        )
        .unwrap();
        let gen = r#"{"inbounds":[{"type":"vless","tag":"vless-in"}]}"#;
        assert!(preserve_json_config(&r, "etc/sing-box/config.json", gen.as_bytes()).is_err());
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod round4_core {
    use super::*;
    #[test]
    fn r4_3_spaced_quoted_top_block_recognised() {
        for head in ["acme :", "\"acme\" :", "'acme':", "acme:"] {
            let text =
                format!("listen: :443\n{head}\n  domains:\n    - example.com\ntls:\n  cert: x\n");
            let block = yaml_top_block(&text, "acme").unwrap_or_else(|| panic!("{head}"));
            assert!(block.contains("example.com"), "{head}: {block}");
            let stripped = yaml_strip_top_block(&text, "acme");
            assert!(!stripped.contains("example.com"), "{head}: {stripped}");
            assert!(stripped.contains("tls:"), "{head}: {stripped}");
        }
        // Nested acme is not top-level.
        assert!(yaml_top_block("masquerade:\n  acme :\n    x: y\n", "acme").is_none());
    }
}

#[cfg(test)]
mod round9_core {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-core-r9-{tag}-{}-{n}-{:x}",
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
            password: "pw".into(),
            hy2_password: "hy2pw".into(),
            hy2_obfs: "obfspassword1234".into(),
            reality_private_key: "a".repeat(43),
            reality_public_key: "b".repeat(43),
            reality_short_id: "0123abcd".into(),
        }
    }
    #[test]
    fn r9_preserve_suspicious_gate_unified() {
        // R9-1: preserve joins cn-block/users under the
        // suspicious gate: spellings the extractor cannot see
        // (escaped-quoted, indented-orphan, case-variant) of
        // the sections it splices (acme/auth/tls/trafficStats)
        // refuse by name instead of being silently dropped on
        // redeploy. Plain/spaced/quoted原文形 the extractor
        // recognises still preserve normally (round9 fixture).
        for (live, key) in [
            ("listen: :443\n\"ac\\u006de\":\n  domains:\n    - example.com\n", "acme"),
            ("listen: :443\n  acme:\n    domains:\n      - example.com\n", "acme"),
            ("listen: :443\nAcme:\n  domains:\n    - example.com\n", "acme"),
            ("listen: :443\n\"au\\u0074h\":\n  type: userpass\n  userpass:\n    alice: \"pw\"\n", "auth"),
            ("listen: :443\nAuth:\n  type: userpass\n  userpass:\n    alice: \"pw\"\n", "auth"),
            ("listen: :443\n\"tl\\u0073\":\n  cert: /x.crt\n  key: /x.key\n", "tls"),
            ("listen: :443\nTLS:\n  cert: /x.crt\n  key: /x.key\n", "tls"),
            ("listen: :443\nTrafficStats:\n  listen: 127.0.0.1:9999\n  secret: \"0123456789abcdef0123456789abcdef\"\n", "trafficStats"),
            ("  listen: :443\n  auth:\n    type: userpass\n    userpass:\n      alice: \"pw\"\n", "auth"),
        ] {
            let root = tempdir("r9preserve");
            fs::create_dir_all(root.join("etc/hysteria")).unwrap();
            fs::write(root.join("etc/hysteria/config.yaml"), live).unwrap();
            let mut files = vec![(
                "etc/hysteria/config.yaml".to_string(),
                hysteria_yaml(&spec(), &secrets()).unwrap().into_bytes(),
            )];
            let err = preserve_existing(&root, &mut files).unwrap_err();
            assert!(
                err.to_string().contains(key) || err.to_string().contains("indentation"),
                "{live:?}: want {key} named in {err}"
            );
            let _ = fs::remove_dir_all(&root);
        }
        // Recognised spellings still preserve: quoted/spaced
        // acme and userpass auth survive the redeploy splice.
        for live in [
            "listen: :443\n\"acme\":\n  domains:\n    - example.com\n",
            "listen: :443\nacme :\n  domains:\n    - example.com\n",
        ] {
            let root = tempdir("r9preserve-ok");
            fs::create_dir_all(root.join("etc/hysteria")).unwrap();
            fs::write(root.join("etc/hysteria/config.yaml"), live).unwrap();
            // Generated shape carrying neither acme nor tls
            // inherits the live acme block.
            let gen = yaml_strip_top_block(&hysteria_yaml(&spec(), &secrets()).unwrap(), "tls");
            let mut files = vec![("etc/hysteria/config.yaml".to_string(), gen.into_bytes())];
            preserve_existing(&root, &mut files).unwrap();
            let out = String::from_utf8(files[0].1.clone()).unwrap();
            assert!(out.contains("example.com"), "{live:?}: {out}");
            let _ = fs::remove_dir_all(&root);
        }
        // A userpass username literally named `auth` is nested,
        // not a suspicious top-level key: preserve still works.
        let root = tempdir("r9preserve-nested");
        fs::create_dir_all(root.join("etc/hysteria")).unwrap();
        fs::write(
            root.join("etc/hysteria/config.yaml"),
            "listen: :443\n# A-Box users begin (managed)\nauth:\n  type: userpass\n  userpass:\n    auth: \"pw\"\n# A-Box users end\n",
        )
        .unwrap();
        let mut files = vec![(
            "etc/hysteria/config.yaml".to_string(),
            hysteria_yaml(&spec(), &secrets()).unwrap().into_bytes(),
        )];
        preserve_existing(&root, &mut files).unwrap();
        let out = String::from_utf8(files[0].1.clone()).unwrap();
        assert!(out.contains("auth: \"pw\""), "{out}");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod round10_core {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn tempdir(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-core-r10-{tag}-{}-{n}-{:x}",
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
            password: "pw".into(),
            hy2_password: "hy2pw".into(),
            hy2_obfs: "obfspassword1234".into(),
            reality_private_key: "a".repeat(43),
            reality_public_key: "b".repeat(43),
            reality_short_id: "0123abcd".into(),
        }
    }
    #[test]
    fn r10_nested_auth_type_and_stats_secret_preserved() {
        // R10-1: nested `Type: userpass` / `"type" : userpass`
        // is the same field to Hy2's decoder; judging it
        // non-userpass dropped every userpass credential on
        // redeploy. Nested `Secret:` likewise must be adopted,
        // not silently rotated.
        let live_secret = "0123456789abcdef0123456789abcdef";
        for auth_head in [
            "  Type: userpass\n",
            "  \"type\" : userpass\n",
            "  TYPE: 'userpass'\n",
        ] {
            let root = tempdir("preserve");
            fs::create_dir_all(root.join("etc/hysteria")).unwrap();
            fs::write(
                root.join("etc/hysteria/config.yaml"),
                format!(
                    "listen: :443\n# A-Box users begin (managed)\nauth:\n{auth_head}  userpass:\n    alice: \"alice-secret\"\n# A-Box users end\ntrafficStats:\n  listen: 127.0.0.1:9999\n  Secret: \"{live_secret}\"\n"
                ),
            )
            .unwrap();
            let mut files = vec![(
                "etc/hysteria/config.yaml".to_string(),
                hysteria_yaml(&spec(), &secrets()).unwrap().into_bytes(),
            )];
            preserve_existing(&root, &mut files).unwrap();
            let out = String::from_utf8(files[0].1.clone()).unwrap();
            assert!(out.contains("alice-secret"), "{auth_head:?}: {out}");
            assert!(out.contains(live_secret), "{auth_head:?}: {out}");
            let _ = fs::remove_dir_all(&root);
        }
        // A nested username/type lookalike inside userpass must
        // not flip a password auth block to userpass.
        assert!(!yaml_auth_type_is_userpass(
            "auth:\n  type: password\n  password: \"userpass\"\n"
        ));
    }
}
