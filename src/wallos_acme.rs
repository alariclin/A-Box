//! A-Box Rust equivalence leg 2: Wallos / ACME pure layer.
//!
//! Everything here is a pure function over caller-supplied values:
//! no filesystem, no network, no process execution, no clock reads
//! (`now_epoch` is always an argument). The live legs (docker,
//! systemd-resolved restart, dnscrypt-proxy, ACME issuance by
//! Hysteria itself) stay with the caller; this module only decides
//! *what* would be written / kept / rolled back, so the decisions
//! can be unit-tested without a host.
//!
//! Bash sources mirrored (read 2026-12-11):
//! - Wallos: `src/12-wallos.sh` (`_wallos_pub_spec`,
//!   `wallos_write_state`, `wallos_create_backup`,
//!   `wallos_validate_backup`, `wallos_version_is_older`),
//!   `src/01-bootstrap.sh` (`WALLOS_DIR`, `WALLOS_DOCKER_HARDENING`),
//!   `src/11-dns-backup.sh` (`wallos_state_value`).
//! - ACME: `src/07-core-deploy.sh` (HY2 `acme:` TLS_CONFIG for
//!   DNS-01 Cloudflare vs HTTP-01 `altPort: 80`),
//!   `src/03-validate.sh` (`valid_domain`,
//!   `valid_single_line_secret`, HY2_ACME_* gates),
//!   `src/05-firewall.sh` (`hy2_http01_port_still_needed`, 30-day
//!   renewal window `openssl -checkend 2592000`).
//!
//! Deliberate divergences, all documented at the item:
//! - Bash launches Wallos with `docker run`, never compose;
//!   [`wallos_compose_yaml`] is the equivalent compose rendering of
//!   exactly that argv (same hardening, volumes, label, restart).
//! - Backup-manifest validation collects every violation instead of
//!   Bash's fail-fast `return 1`, so a plan can show all problems.
//! - DNS live gate/resolv rendering live in dns.rs (the DNS
//!   runtime); the duplicate pure layer that used to sit here was
//!   deleted in the leg-C unwired-items cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

// ---------------------------------------------------------------- errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for Invalid {}

fn invalid<T>(msg: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(msg.into()))
}

pub type PResult<T> = Result<T, Invalid>;

// ------------------------------------------------------------ validators

/// Bash `valid_domain` (src/03): total <= 253, labels 1-63 of
/// `[A-Za-z0-9-]` not starting/ending with `-`, at least one dot,
/// TLD `[A-Za-z]{2,63}` or an `xn--` punycode label.
pub fn valid_domain(domain: &str) -> bool {
    crate::domain::valid_domain(domain, crate::domain::STRICT_WALLOS)
}

/// Bash `valid_single_line_secret` (src/03): non-empty, length cap,
/// no control characters. The value itself is never stored in any
/// plan struct in this module except the rendered ACME YAML the
/// caller explicitly asked for.
pub fn valid_single_line_secret(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.chars().count() <= max_len
        && !value
            .chars()
            .any(|c| c.is_control() || c == '\u{7f}' || c.is_whitespace())
}

/// `x.y.z` with digit components (Bash `^[0-9]+\.[0-9]+\.[0-9]+$`).
pub fn valid_semver3(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Bash `wallos_version_is_older`: `Some(true)` iff `older` is
/// strictly older than `newer`, `Some(false)` if equal/newer,
/// `None` if either is not `x.y.z` (Bash rc 2). Comparison is by
/// zero-stripped decimal length then lexicographically, so huge
/// components cannot wrap (same reason as the Bash comment).
pub fn wallos_version_is_older(older: &str, newer: &str) -> Option<bool> {
    let older = older.strip_prefix('v').unwrap_or(older);
    let newer = newer.strip_prefix('v').unwrap_or(newer);
    if !valid_semver3(older) || !valid_semver3(newer) {
        return None;
    }
    for (a, b) in older.split('.').zip(newer.split('.')) {
        let a = a.trim_start_matches('0');
        let b = b.trim_start_matches('0');
        let a = if a.is_empty() { "0" } else { a };
        let b = if b.is_empty() { "0" } else { b };
        match a.len().cmp(&b.len()).then_with(|| a.cmp(b)) {
            std::cmp::Ordering::Less => return Some(true),
            std::cmp::Ordering::Greater => return Some(false),
            std::cmp::Ordering::Equal => {}
        }
    }
    Some(false)
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    let bare = s
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(s);
    bare.parse::<IpAddr>().ok()
}

fn yaml_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// JSON string escaping, matching Bash `json_escape` usage for YAML
/// scalar values in the HY2 config (quoted, control chars escaped).
fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------- Wallos

pub const WALLOS_DIR: &str = "/opt/wallos";
pub const WALLOS_IMAGE_REPO: &str = "bellamy/wallos";
/// Pinned Wallos release the runtime installs by default. The
/// image is referenced by its multi-arch index digest, never by
/// the mutable `latest` (or version) tag: a tag repoint must not
/// silently change what a fresh install runs. Verified
/// 2026-12-21: Docker Hub registry index for
/// `bellamy/wallos:6.2.0` hashes to this digest, and its
/// per-arch child digests (amd64/arm64/armv7) match the signed
/// `wallos-mirror` manifest `wallos-manifest-v6.2.0.txt`
/// (Ed25519 `wallos-manifest.txt.sig` / `SHA256SUMS.sig`
/// verified against the release-2026 key). Bump procedure: let
/// update-mirrors.yml publish + sign the new manifest first,
/// cross-check the registry index digest and child digests
/// against it, then update version + digest here together.
pub const WALLOS_PINNED_VERSION: &str = "6.2.0";
pub const WALLOS_PINNED_IMAGE: &str = "bellamy/wallos@sha256:\
    2bafb54e0068af7a7841a4d88769c485ae6d155c4b7fcfcf3f1086dfb6621842";
pub const WALLOS_CONTAINER: &str = "wallos";
pub const WALLOS_LABEL: &str = "com.alariclin.abox.managed=true";
/// Bash `WALLOS_DOCKER_HARDENING` (src/01): deliberately narrow.
/// No `--read-only`, no cap-drop ALL: unproven against the real
/// image, per the Bash comment. Do not "improve" here.
pub const WALLOS_CAP_DROP: &[&str] = &["NET_RAW"];
pub const WALLOS_SECURITY_OPT: &[&str] = &["no-new-privileges:true"];
pub const WALLOS_DB_VOLUME: &str = "/var/www/html/db";
pub const WALLOS_LOGOS_VOLUME: &str = "/var/www/html/images/uploads/logos";
pub const WALLOS_STATE_FILE: &str = ".abox-state";
pub const WALLOS_BACKUP_KEEP: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WallosMode {
    Local,
    Http,
    Https,
    CfTunnel,
}

impl WallosMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WallosMode::Local => "local",
            WallosMode::Http => "http",
            WallosMode::Https => "https",
            WallosMode::CfTunnel => "cftunnel",
        }
    }
    pub fn parse(s: &str) -> Option<WallosMode> {
        match s {
            "local" => Some(WallosMode::Local),
            "http" => Some(WallosMode::Http),
            "https" => Some(WallosMode::Https),
            "cftunnel" => Some(WallosMode::CfTunnel),
            _ => None,
        }
    }
}

/// One Wallos container definition, mirroring the arguments every
/// Bash launch site passes to `docker run` plus the state fields
/// `wallos_write_state` persists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WallosSpec {
    /// `bellamy/wallos:<tag>`, `bellamy/wallos@sha256:<64hex>`, or a
    /// bare `sha256:<64hex>` image ID (rollback recovery launches by
    /// ID). Anything else is refused: A-Box only ever runs Wallos.
    pub image: String,
    pub port: u16,
    pub tz: String,
    /// Host bind for `port:80/tcp`; default `127.0.0.1` in Bash.
    pub bind: String,
    /// Optional second publication (IPv6), same host port.
    pub bind6: Option<String>,
    pub mode: Option<WallosMode>,
    /// Public HTTPS-front port; only meaningful in https mode.
    pub pubport: Option<u16>,
    /// Cloudflare tunnel hostname; only meaningful in cftunnel mode.
    pub cfhost: Option<String>,
    /// `x.y.z` without the leading `v`.
    pub version: Option<String>,
    /// Host data root; Bash `WALLOS_DIR`.
    pub dir: String,
}

impl Default for WallosSpec {
    fn default() -> Self {
        WallosSpec {
            image: WALLOS_PINNED_IMAGE.to_string(),
            port: 8282,
            tz: "UTC".to_string(),
            bind: "127.0.0.1".to_string(),
            bind6: None,
            mode: None,
            pubport: None,
            cfhost: None,
            version: Some(WALLOS_PINNED_VERSION.to_string()),
            dir: WALLOS_DIR.to_string(),
        }
    }
}

pub fn valid_wallos_image(image: &str) -> bool {
    if let Some(hex) = image.strip_prefix("sha256:") {
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(rest) = image.strip_prefix(&format!("{WALLOS_IMAGE_REPO}@sha256:")) {
        return rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(tag) = image.strip_prefix(&format!("{WALLOS_IMAGE_REPO}:")) {
        return !tag.is_empty()
            && tag.len() <= 128
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && tag.as_bytes()[0].is_ascii_alphanumeric();
    }
    false
}

fn valid_tz(tz: &str) -> bool {
    // Zoneinfo names / UTC / POSIX-ish offsets; no spaces or shell
    // or YAML metacharacters ever reach the container env.
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('/')
        && !tz.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        && tz
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'.'))
}

impl WallosSpec {
    pub fn validate(&self) -> PResult<()> {
        if !valid_wallos_image(&self.image) {
            return invalid(format!("not a Wallos image reference: {:?}", self.image));
        }
        if self.port == 0 {
            return invalid("wallos port must be 1-65535");
        }
        if !valid_tz(&self.tz) {
            return invalid(format!("invalid TZ {:?}", self.tz));
        }
        if parse_ip(&self.bind).is_none() {
            return invalid(format!("invalid bind address {:?}", self.bind));
        }
        if let Some(b6) = &self.bind6 {
            match parse_ip(b6) {
                Some(IpAddr::V6(_)) => {}
                _ => return invalid(format!("bind6 is not an IPv6 address: {b6:?}")),
            }
        }
        if self.pubport == Some(0) {
            return invalid("pubport must be 1-65535");
        }
        if let Some(h) = &self.cfhost {
            if !valid_domain(h) {
                return invalid(format!("invalid CFHOST {h:?}"));
            }
        }
        if let Some(v) = &self.version {
            if !valid_semver3(v) {
                return invalid(format!("invalid VERSION {v:?} (want x.y.z)"));
            }
        }
        if !self.dir.starts_with('/')
            || self.dir.contains(':')
            || self.dir.chars().any(|c| c.is_control())
            || self.dir.split('/').any(|p| p == "..")
        {
            return invalid(format!("invalid wallos dir {:?}", self.dir));
        }
        Ok(())
    }

    /// Container environment, in Bash launch order (`-e TZ=...` is
    /// the only variable A-Box sets; no PUID/PGID by design).
    pub fn container_env(&self) -> Vec<(String, String)> {
        vec![("TZ".to_string(), self.tz.clone())]
    }

    /// Published port specs: primary bind, then IPv6 bind if any.
    pub fn port_specs(&self) -> Vec<String> {
        let mut v = vec![wallos_pub_spec(&self.bind, self.port)];
        if let Some(b6) = &self.bind6 {
            v.push(wallos_pub_spec(b6, self.port));
        }
        v
    }
}

/// Bash `_wallos_pub_spec`: a specific IPv6 bind is bracketed, the
/// `::` wildcard is left unbracketed (`:::port:80/tcp`, the form
/// Docker accepts), an already-bracketed bind passes through.
pub fn wallos_pub_spec(bind: &str, port: u16) -> String {
    if bind.contains(':') && bind != "::" && !(bind.starts_with('[') && bind.ends_with(']')) {
        format!("[{bind}]:{port}:80/tcp")
    } else {
        format!("{bind}:{port}:80/tcp")
    }
}

/// Equivalent compose rendering of the Bash `docker run` launch.
/// Not a Bash artifact: Bash has no compose file for Wallos. Field
/// set is exactly the argv set — image, name, managed label,
/// hardening, TZ, publications, db/logos volumes,
/// `--restart unless-stopped` — nothing added.
pub fn wallos_compose_yaml(spec: &WallosSpec) -> PResult<String> {
    spec.validate()?;
    let dir = spec.dir.trim_end_matches('/');
    let mut out = String::new();
    out.push_str("# Managed by A-Box (compose rendering of the docker run launch)\n");
    out.push_str("services:\n  wallos:\n");
    out.push_str(&format!("    image: {}\n", yaml_single_quote(&spec.image)));
    out.push_str(&format!("    container_name: {WALLOS_CONTAINER}\n"));
    out.push_str("    restart: unless-stopped\n");
    out.push_str("    labels:\n");
    out.push_str(&format!("      - {}\n", yaml_single_quote(WALLOS_LABEL)));
    out.push_str("    cap_drop:\n");
    for cap in WALLOS_CAP_DROP {
        out.push_str(&format!("      - {cap}\n"));
    }
    out.push_str("    security_opt:\n");
    for opt in WALLOS_SECURITY_OPT {
        out.push_str(&format!("      - {}\n", yaml_single_quote(opt)));
    }
    out.push_str("    environment:\n");
    for (k, v) in spec.container_env() {
        out.push_str(&format!("      {k}: {}\n", yaml_single_quote(&v)));
    }
    out.push_str("    ports:\n");
    for p in spec.port_specs() {
        out.push_str(&format!("      - {}\n", yaml_single_quote(&p)));
    }
    out.push_str("    volumes:\n");
    out.push_str(&format!(
        "      - {}\n",
        yaml_single_quote(&format!("{dir}/db:{WALLOS_DB_VOLUME}"))
    ));
    out.push_str(&format!(
        "      - {}\n",
        yaml_single_quote(&format!("{dir}/logos:{WALLOS_LOGOS_VOLUME}"))
    ));
    Ok(out)
}

/// `.abox-state` content, byte-for-byte the `wallos_write_state`
/// line set and order: IMAGE/PORT/TZ/BIND always; MODE only when a
/// known mode; CFHOST only in cftunnel mode with a valid host;
/// PUBPORT only in https mode (a stale PUBPORT is never carried
/// into other modes); VERSION only when `x.y.z`. Carry-over of
/// omitted fields from the previous state is the caller's job,
/// exactly as Bash reads them before calling the writer.
pub fn wallos_state_text(spec: &WallosSpec) -> PResult<String> {
    spec.validate()?;
    let mut out = format!(
        "IMAGE={}\nPORT={}\nTZ={}\nBIND={}\n",
        spec.image, spec.port, spec.tz, spec.bind
    );
    // B-C19: bind6 must round-trip or repair silently drops
    // the IPv6 publication.
    if let Some(b6) = &spec.bind6 {
        out.push_str(&format!("BIND6={b6}\n"));
    }
    if let Some(mode) = spec.mode {
        out.push_str(&format!("MODE={}\n", mode.as_str()));
        if mode == WallosMode::CfTunnel {
            if let Some(h) = &spec.cfhost {
                if valid_domain(h) {
                    out.push_str(&format!("CFHOST={h}\n"));
                }
            }
        }
        if mode == WallosMode::Https {
            if let Some(p) = spec.pubport {
                out.push_str(&format!("PUBPORT={p}\n"));
            }
        }
    }
    if let Some(v) = &spec.version {
        if valid_semver3(v) {
            out.push_str(&format!("VERSION={v}\n"));
        }
    }
    Ok(out)
}

/// Parse `.abox-state` text with `wallos_state_value` semantics:
/// first `KEY=` line wins, value is everything after the first
/// `=`, and an empty value counts as missing. The first
/// occurrence wins even when empty (ds116): a later duplicate
/// must not resurrect a key the first line left unset, or two
/// readers of the same state file can disagree on the value.
pub fn wallos_parse_state(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if seen.insert(k) && !v.is_empty() {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

/// Rebuild a spec from parsed state, applying Bash fallbacks
/// (TZ=UTC, BIND=127.0.0.1) only where Bash callers do.
pub fn wallos_spec_from_state(state: &BTreeMap<String, String>) -> PResult<WallosSpec> {
    let get = |k: &str| state.get(k).map(|s| s.as_str());
    // ds116: a present-but-unparseable MODE is corrupt state, not
    // an unset mode; silently dropping it would reclassify the
    // deployment (e.g. https -> modeless) on the next repair.
    let mode = match get("MODE") {
        None => None,
        Some(s) => Some(
            WallosMode::parse(s).ok_or_else(|| Invalid(format!("state MODE invalid: {s:?}")))?,
        ),
    };
    // Same for PUBPORT where it is meaningful (https): a corrupt
    // value must not be silently discarded. In other modes a
    // stale PUBPORT is dropped by design, parseable or not.
    let pubport = match get("PUBPORT") {
        None => None,
        Some(p) => match p.parse::<u16>() {
            Ok(n) => Some(n),
            Err(_) if mode == Some(WallosMode::Https) => {
                return invalid(format!("state PUBPORT invalid: {p:?}"));
            }
            Err(_) => None,
        },
    };
    let mut spec = WallosSpec {
        image: get("IMAGE").unwrap_or_default().to_string(),
        port: get("PORT")
            .and_then(|p| p.parse::<u16>().ok())
            .ok_or_else(|| Invalid("state PORT missing/invalid".into()))?,
        tz: get("TZ").unwrap_or("UTC").to_string(),
        bind: get("BIND").unwrap_or("127.0.0.1").to_string(),
        bind6: get("BIND6").map(|s| s.to_string()),
        mode,
        pubport,
        cfhost: get("CFHOST").map(|s| s.to_string()),
        version: get("VERSION").map(|s| s.to_string()),
        ..WallosSpec::default()
    };
    if spec.mode != Some(WallosMode::Https) {
        spec.pubport = None;
    }
    if spec.mode != Some(WallosMode::CfTunnel) {
        spec.cfhost = None;
    }
    spec.validate()?;
    Ok(spec)
}

// ------------------------------------------------------- Wallos backups

pub const WALLOS_BACKUP_MAX_MEMBERS: usize = 10_000;
pub const WALLOS_BACKUP_MAX_FILE_BYTES: u64 = 536_870_912; // 512 MiB
pub const WALLOS_BACKUP_MAX_TOTAL_BYTES: u64 = 1_073_741_824; // 1 GiB

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupMemberKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Special,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupMember {
    pub path: String,
    pub kind: BackupMemberKind,
    pub size: u64,
}

impl BackupMember {
    pub fn file(path: &str, size: u64) -> Self {
        BackupMember {
            path: path.into(),
            kind: BackupMemberKind::File,
            size,
        }
    }
    pub fn dir(path: &str) -> Self {
        BackupMember {
            path: path.into(),
            kind: BackupMemberKind::Dir,
            size: 0,
        }
    }
    /// Manifest kind token (`symlink|hardlink|special`); the
    /// validator refuses all three, this only lets a manifest
    /// express them so the refusal is explicit.
    pub fn with_kind_token(path: &str, size: u64, token: &str) -> Option<Self> {
        let kind = match token {
            "file" => BackupMemberKind::File,
            "dir" => BackupMemberKind::Dir,
            "symlink" => BackupMemberKind::Symlink,
            "hardlink" => BackupMemberKind::Hardlink,
            "special" => BackupMemberKind::Special,
            _ => return None,
        };
        Some(BackupMember {
            path: path.into(),
            kind,
            size,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSummary {
    pub members: usize,
    pub total_bytes: u64,
    pub db_bytes: u64,
    pub version: Option<String>,
}

/// Manifest-level equivalent of `wallos_validate_backup`: the
/// caller lists the tar members (name, type char, size) and this
/// applies every check Bash makes before extraction, plus the two
/// staged-tree checks expressible from the manifest (`db/` and
/// `logos/` present as directories, `db/wallos.db` a non-empty
/// regular file). Extraction itself stays with the caller.
///
/// Rules: 1..=10000 members; no absolute path; no dot-only path
/// component (`.`, `..`, `...`); allowlist `db`, `db/...`,
/// `logos`, `logos/...`, `.abox-state`, `docker-compose.yml`
/// only (ds82: the backup leg bundles the compose file, so the
/// validator must accept the bundle it produces); exactly one
/// `.abox-state` (duplicates screen/restore differently in tar);
/// at most one `docker-compose.yml`; only regular files and
/// directories (no links/specials); per-file <= 512 MiB; total
/// <= 1 GiB. All violations are collected (Bash fails fast on
/// the first).
/// `logos`, `logos/...`, `.abox-state` only; no duplicate member
/// path (ds116: a later duplicate must not mask an earlier
/// member of a different kind -- e.g. `db/wallos.db` as dir then
/// file -- since tar extraction of same-name entries is
/// order-dependent; `db` and `db/` count as the same path);
/// exactly one `.abox-state`;
/// only regular files and directories (no links/specials);
/// per-file <= 512 MiB; total <= 1 GiB. All violations are
/// collected (Bash fails fast on the first).
pub fn wallos_validate_backup_manifest(
    members: &[BackupMember],
    state_text: Option<&str>,
) -> Result<BackupSummary, Vec<String>> {
    let mut errs: Vec<String> = Vec::new();
    if members.is_empty() {
        errs.push("empty member listing (tar failed or empty archive)".into());
    }
    if members.len() > WALLOS_BACKUP_MAX_MEMBERS {
        errs.push(format!(
            "too many members: {} > {WALLOS_BACKUP_MAX_MEMBERS}",
            members.len()
        ));
    }
    let mut seen_db = false;
    let mut seen_logos = false;
    let mut state_count = 0usize;
    let mut compose_count = 0usize;
    let mut db_file: Option<&BackupMember> = None;
    let mut total: u64 = 0;
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    for m in members {
        let p = m.path.as_str();
        // v207: collapse repeated slashes before duplicate checks
        // ("db//x" vs "db/x" bypassed it; tar extraction of the
        // pair is order-dependent).
        let normalized = p
            .split('/')
            .filter(|c| !c.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        if p.contains("//") {
            errs.push(format!("repeated slash in member path: {p:?}"));
        }
        if !seen_paths.insert(normalized) {
            errs.push(format!("duplicate member path: {p:?}"));
        }
        if p.starts_with('/') {
            errs.push(format!("absolute member path: {p:?}"));
        }
        if p.split('/')
            .any(|c| !c.is_empty() && c.bytes().all(|b| b == b'.'))
        {
            errs.push(format!("dot-only path component: {p:?}"));
        }
        let allowed = p == ".abox-state"
            || p == "docker-compose.yml"
            || p == "db"
            || p.starts_with("db/")
            || p == "logos"
            || p.starts_with("logos/");
        if !allowed {
            errs.push(format!(
                "member outside allowlist (db/, logos/, .abox-state, docker-compose.yml): {p:?}"
            ));
        }
        match p {
            "db" | "db/" => {
                seen_db = true;
                if m.kind != BackupMemberKind::Dir {
                    errs.push("db is not a directory".into());
                }
            }
            "logos" | "logos/" => {
                seen_logos = true;
                if m.kind != BackupMemberKind::Dir {
                    errs.push("logos is not a directory".into());
                }
            }
            ".abox-state" => {
                state_count += 1;
                if m.kind != BackupMemberKind::File {
                    errs.push(".abox-state is not a regular file".into());
                }
            }
            "docker-compose.yml" => {
                compose_count += 1;
                if m.kind != BackupMemberKind::File {
                    errs.push("docker-compose.yml is not a regular file".into());
                }
            }
            "db/wallos.db" => db_file = Some(m),
            _ => {}
        }
        match m.kind {
            BackupMemberKind::File | BackupMemberKind::Dir => {}
            BackupMemberKind::Symlink => errs.push(format!("symlink member refused: {p:?}")),
            BackupMemberKind::Hardlink => errs.push(format!("hardlink member refused: {p:?}")),
            BackupMemberKind::Special => errs.push(format!("special-file member refused: {p:?}")),
        }
        if m.size > WALLOS_BACKUP_MAX_FILE_BYTES {
            errs.push(format!("member over 512 MiB: {p:?} ({} bytes)", m.size));
        }
        total = total.saturating_add(m.size);
    }
    if total > WALLOS_BACKUP_MAX_TOTAL_BYTES {
        errs.push(format!("total decompressed size over 1 GiB: {total}"));
    }
    if !seen_db {
        errs.push("missing db/ directory member".into());
    }
    if !seen_logos {
        errs.push("missing logos/ directory member".into());
    }
    if state_count != 1 {
        errs.push(format!(
            "exactly one .abox-state member required, found {state_count}"
        ));
    }
    if compose_count > 1 {
        errs.push(format!(
            "at most one docker-compose.yml member allowed, found {compose_count}"
        ));
    }
    let db_bytes = match db_file {
        Some(m) if m.kind == BackupMemberKind::File && m.size > 0 => m.size,
        Some(_) => {
            errs.push("db/wallos.db is not a non-empty regular file".into());
            0
        }
        None => {
            errs.push("missing db/wallos.db".into());
            0
        }
    };
    if !errs.is_empty() {
        return Err(errs);
    }
    let version = state_text
        .map(wallos_parse_state)
        .and_then(|s| s.get("VERSION").cloned())
        .filter(|v| valid_semver3(v));
    Ok(BackupSummary {
        members: members.len(),
        total_bytes: total,
        db_bytes,
        version,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupEntry {
    pub path: String,
    pub mtime_epoch: i64,
    /// Directory/file and not a symlink (rotation filter).
    pub regular_not_link: bool,
}

/// Rotation plan from `wallos_create_backup`, adapted to the
/// Rust directory backups (`wallos-<epoch>`; Bash wrote tar.gz):
/// among `wallos-<digits>` non-link entries keep the newest
/// [`WALLOS_BACKUP_KEEP`] by mtime; return the paths to delete.
/// The just-created backup and an active upgrade journal's backup
/// are never deleted even if they fall outside the newest five.
/// (Bash/Python tie order is listdir-dependent; ties break by path
/// descending here so the plan is deterministic.)
pub fn wallos_backup_rotation_delete(
    entries: &[BackupEntry],
    just_created: &str,
    journal_ref: Option<&str>,
) -> Vec<String> {
    let mut cands: Vec<&BackupEntry> = entries
        .iter()
        .filter(|e| {
            e.regular_not_link
                && e.path
                    .rsplit('/')
                    .next()
                    .map(|n| {
                        n.strip_prefix("wallos-")
                            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                    })
                    .unwrap_or(false)
        })
        .collect();
    // B-S08: duplicate paths count once.
    cands.sort_by(|a, b| a.path.cmp(&b.path));
    cands.dedup_by(|a, b| a.path == b.path);
    cands.sort_by(|a, b| {
        b.mtime_epoch
            .cmp(&a.mtime_epoch)
            .then_with(|| b.path.cmp(&a.path))
    });
    cands
        .iter()
        .skip(WALLOS_BACKUP_KEEP)
        .map(|e| e.path.clone())
        .filter(|p| p != just_created && Some(p.as_str()) != journal_ref)
        .collect()
}

// ------------------------------------------------------------------ ACME

pub const ACME_DIR: &str = "/etc/hysteria/acme";
pub const ACME_HTTP_ALT_PORT: u16 = 80;
/// 30 days: Bash `openssl x509 -checkend 2592000` renewal window.
pub const CERT_RENEWAL_WINDOW_SECS: i64 = 2_592_000;
/// 14 days: optbatch certificate-expiry alert threshold.
pub const CERT_ALERT_WINDOW_SECS: i64 = 14 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcmeChallenge {
    /// HTTP-01 via Hysteria `type: http`, `altPort: 80`.
    Http01,
    /// DNS-01 via Hysteria `type: dns`, Cloudflare only (the only
    /// provider A-Box builds in; anything else dies in Bash).
    Dns01Cloudflare,
}

impl AcmeChallenge {
    pub fn hy2_type(self) -> &'static str {
        match self {
            AcmeChallenge::Http01 => "http",
            AcmeChallenge::Dns01Cloudflare => "dns",
        }
    }
    pub fn needs_port_80(self) -> bool {
        matches!(self, AcmeChallenge::Http01)
    }
}

/// Order parameters for one HY2 ACME issuance. Carries no secret:
/// the Cloudflare token is passed only to [`acme_hy2_yaml`] at
/// render time and never stored in a plan struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcmeOrder {
    pub domain: String,
    pub email: String,
    pub challenge: AcmeChallenge,
    pub dir: String,
    /// DNS-01 TXT name (standard ACME; Hysteria/CertMagic creates
    /// the record, Bash never spells it out).
    pub txt_record: Option<String>,
    /// HTTP-01 challenge path prefix (standard ACME).
    pub http_challenge_prefix: Option<&'static str>,
    pub alt_port: Option<u16>,
}

/// Build/validate order parameters from the persisted HY2_ACME_*
/// settings, mirroring the src/03 + src/07 gates: type is `http`
/// (default when empty) or `dns`; dns requires provider
/// `cloudflare` and a valid single-line token (presence/shape
/// only — pass `token` for validation, it is not retained);
/// http must not carry a provider/token (Bash clears both).
pub fn acme_order(
    domain: &str,
    acme_type: &str,
    dns_provider: &str,
    cf_token: &str,
) -> PResult<AcmeOrder> {
    if !valid_domain(domain) {
        return invalid(format!("invalid ACME domain {domain:?}"));
    }
    // N-65: type is case-insensitive (DNS == dns).
    let acme_type_lc = acme_type.trim().to_ascii_lowercase();
    let challenge = match acme_type_lc.as_str() {
        "" | "http" => {
            if !dns_provider.is_empty() || !cf_token.is_empty() {
                return invalid(
                    "HTTP-01 ACME must not carry a DNS provider/token (Bash clears both)",
                );
            }
            AcmeChallenge::Http01
        }
        "dns" => {
            if !dns_provider.trim().eq_ignore_ascii_case("cloudflare") {
                return invalid("only Cloudflare DNS-01 ACME is built in");
            }
            if !valid_single_line_secret(cf_token, 512) {
                return invalid("Cloudflare API token missing or not single-line (<=512)");
            }
            AcmeChallenge::Dns01Cloudflare
        }
        other => return invalid(format!("invalid HY2_ACME_TYPE {other:?} (want http|dns)")),
    };
    Ok(AcmeOrder {
        domain: domain.to_string(),
        email: format!("admin@{domain}"),
        challenge,
        dir: ACME_DIR.to_string(),
        txt_record: match challenge {
            AcmeChallenge::Dns01Cloudflare => Some(format!("_acme-challenge.{domain}")),
            AcmeChallenge::Http01 => None,
        },
        http_challenge_prefix: match challenge {
            AcmeChallenge::Http01 => Some("/.well-known/acme-challenge/"),
            AcmeChallenge::Dns01Cloudflare => None,
        },
        alt_port: match challenge {
            AcmeChallenge::Http01 => Some(ACME_HTTP_ALT_PORT),
            AcmeChallenge::Dns01Cloudflare => None,
        },
    })
}

/// The Hysteria `acme:` block exactly as src/07 renders it
/// (`json_escape`d scalars). For DNS-01 the token is embedded —
/// the caller must treat the returned text as secret-bearing and
/// write it with the same care Bash does (0600 config).
pub fn acme_hy2_yaml(order: &AcmeOrder, cf_token: &str) -> PResult<String> {
    if !valid_domain(&order.domain) {
        return invalid(format!("invalid ACME domain {:?}", order.domain));
    }
    let head = format!(
        "acme:\n  dir: {}\n  domains:\n    - {}\n  email: {}\n",
        json_quote(&order.dir),
        json_quote(&order.domain),
        json_quote(&order.email)
    );
    match order.challenge {
        AcmeChallenge::Dns01Cloudflare => {
            if !valid_single_line_secret(cf_token, 512) {
                return invalid("Cloudflare API token missing or not single-line (<=512)");
            }
            Ok(format!(
                "{head}  type: dns\n  dns:\n    name: cloudflare\n    config:\n      cloudflare_api_token: {}\n",
                json_quote(cf_token)
            ))
        }
        AcmeChallenge::Http01 => Ok(format!(
            "{head}  type: http\n  http:\n    altPort: {}\n",
            ACME_HTTP_ALT_PORT
        )),
    }
}

/// R23-1: explicit-key spelling (`'type'`, `&a type`,
/// `!!str type`, `type #c`) decoded to the bare key name.
/// R25-1: text is only anchor/tag/comment (`&a`, `!!str #c`).
fn prefix_or_comment_only(text: &str) -> bool {
    let t = crate::domain::yaml_trim(text);
    let t = t.split(" #").next().unwrap_or(t);
    crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(t)).is_empty()
}

fn explicit_key_name(text: &str) -> String {
    let t = crate::domain::yaml_trim(text);
    let t = crate::domain::yaml_value_without_prefix(t);
    let t = t.split(" #").next().unwrap_or(t);
    let t = crate::domain::yaml_trim(t);
    // R24-1: `type : dns` is a mapping key, not the field;
    // its scalar text never equals a bare key name.
    crate::domain::yaml_scalar_value(t)
}

/// R23-4: decoded altPort scalar is exactly 80 (decimal with
/// leading zeros / `+` / underscores / hex, as Go yaml int
/// decoding accepts); quotes or `#` in the decoded text are
/// content, not syntax, and never count.
fn altport_value_is_80(value: &str) -> bool {
    let decoded = crate::domain::yaml_scalar_value(value);
    let t = crate::domain::yaml_trim(&decoded);
    let t = t.strip_prefix('+').unwrap_or(t);
    // R24-4: a leading underscore is string content (`_80`,
    // `+_80`), never an integer spelling.
    // R26-4: underscores between `0` and the radix letter
    // (`0__x50`) are string content, not an integer spelling.
    let zero_underscore_radix = t.starts_with('0')
        && t[1..].starts_with('_')
        && t[1..]
            .trim_start_matches('_')
            .starts_with(['x', 'X', 'b', 'B', 'o', 'O']);
    if t.starts_with('_') || zero_underscore_radix {
        return false;
    }
    let cleaned: String = t.chars().filter(|c| *c != '_').collect();
    let parsed = if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        u64::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        u64::from_str_radix(bin, 2).ok()
    } else if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        // Go yaml: leading-zero all-octal-digit is octal
        // (`0120` = 80); containing 8/9 it is decimal (`080`).
        if cleaned.len() > 1
            && cleaned.starts_with('0')
            && cleaned.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u64::from_str_radix(&cleaned, 8).ok()
        } else {
            cleaned.parse::<u64>().ok()
        }
    } else {
        None
    };
    parsed == Some(80)
}

/// Does a Hysteria config text carry `altPort: 80` (the grep in
/// `_wallos_hy2_http01_keeps_80` / `hy2_http01_port_still_needed`:
/// optional quotes, leading zeros allowed, trailing comment ok)?
pub fn hy2_config_altport80(config_text: &str) -> bool {
    // R11-2: flow shape (`http: {altPort: 80}`, incl. inside
    // a flow acme/document) is the same field; the per-line
    // nested scan below cannot see it.
    let flow_hit = config_text.match_indices('{').any(|(i, _)| {
        crate::domain::yaml_flow_entries(&config_text[i..])
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("altPort") && altport_value_is_80(v))
    });
    if flow_hit {
        return true;
    }
    let all_lines: Vec<&str> = config_text.lines().collect();
    // R23-1: explicit-key altPort (`? altPort` / `: 80`,
    // quoted/prefixed/bare-`?` spellings) is the same field.
    let mut pending_explicit: Option<usize> = None;
    let mut pending_bare: Option<usize> = None;
    let mut pending_suppress: Option<usize> = None;
    let mut suppress_lex = crate::domain::YamlLex::default();
    for (idx, line) in all_lines.iter().enumerate() {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        let t = crate::domain::yaml_trim(line);
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(base) = pending_suppress {
            // R26-3: unclosed flow/quoted key node dedents
            // freely; lex state, not indent, bounds it.
            if !suppress_lex.clean() {
                suppress_lex.feed_line(line);
                continue;
            }
            if indent > base {
                suppress_lex.feed_line(line);
                continue;
            }
            if indent == base && t.starts_with(':') {
                pending_suppress = None;
                continue;
            }
            if indent == base && (t.starts_with(['}', ']']) || t == "-" || t.starts_with("- ")) {
                suppress_lex.feed_line(line);
                continue;
            }
            pending_suppress = None;
        }
        if let Some(base) = pending_bare.take() {
            if indent == base && (t == "-" || t.starts_with("- ")) {
                // Indentless sequence key node.
                pending_suppress = Some(base);
                suppress_lex = crate::domain::YamlLex::default();
                suppress_lex.feed_line(line);
                continue;
            }
            if indent > base {
                // R25-1: prefix/comment-only line keeps pending.
                if prefix_or_comment_only(t) {
                    pending_bare = Some(base);
                    continue;
                }
                // R24-1/R25-2: consume the whole explicit key
                // node; a mapping/flow key is not a field.
                let decoded = crate::domain::yaml_decode_key_node(t, &all_lines, idx + 1, base)
                    .unwrap_or_else(|| explicit_key_name(t));
                if decoded.eq_ignore_ascii_case("altPort") {
                    pending_explicit = Some(base);
                } else {
                    pending_suppress = Some(base);
                    suppress_lex = crate::domain::YamlLex::default();
                    suppress_lex.feed_line(line);
                }
                continue;
            }
        }
        if let Some(base) = pending_explicit {
            if !t.starts_with(':') {
                continue;
            }
            pending_explicit = None;
            if let Some(v) = t.strip_prefix(':') {
                let mut value = crate::domain::yaml_trim(v).to_string();
                if let Some(joined) =
                    crate::domain::yaml_join_block_scalar_value(&value, &all_lines, idx + 1, base)
                {
                    value = joined;
                } else if let Some(joined) =
                    crate::domain::yaml_join_unclosed_value(&value, &all_lines, idx + 1)
                {
                    value = joined;
                } else if crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(&value))
                    .is_empty()
                {
                    if let Some(joined) =
                        crate::domain::yaml_join_scalar_continuation(&all_lines, idx + 1, base)
                    {
                        value = joined;
                    }
                }
                if altport_value_is_80(&value) {
                    return true;
                }
                continue;
            }
        }
        if let Some(r) = t.strip_prefix('?') {
            let r = crate::domain::yaml_trim(r);
            if r.is_empty() || prefix_or_comment_only(r) {
                pending_bare = Some(indent);
                continue;
            }
            let decoded = crate::domain::yaml_decode_key_node(r, &all_lines, idx + 1, indent)
                .unwrap_or_else(|| explicit_key_name(r));
            if decoded.eq_ignore_ascii_case("altPort") {
                pending_explicit = Some(indent);
            } else {
                pending_suppress = Some(indent);
                suppress_lex = crate::domain::YamlLex::default();
                suppress_lex.feed_line(r);
            }
            continue;
        }
        // R10-3: nested `AltPort:`/`"altPort" :` is the same
        // field to Hy2's decoder.
        let Some(mut value) = crate::domain::yaml_nested_value(line, "altPort") else {
            continue;
        };
        // R19-1/R22-2/R22-3/R23-2: node on a deeper
        // continuation line (own prefix included), or inline
        // block-scalar head with deeper content.
        if crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(&value)).is_empty() {
            if let Some(joined) =
                crate::domain::yaml_join_scalar_continuation(&all_lines, idx + 1, indent)
            {
                value = joined;
            }
        } else if let Some(joined) =
            crate::domain::yaml_join_block_scalar_value(&value, &all_lines, idx + 1, indent)
        {
            value = joined;
        } else if let Some(joined) =
            crate::domain::yaml_join_unclosed_value(&value, &all_lines, idx + 1)
        {
            value = joined;
        }
        if altport_value_is_80(&value) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertStatus {
    /// No cert / unreadable / validity unknown: fail closed.
    Unknown,
    NotYetValid,
    Expired,
    /// Valid but inside the 30-day renewal window.
    RenewalDue,
    /// Valid beyond the renewal window.
    Valid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertAssessment {
    pub status: CertStatus,
    /// Floor `(not_after - now) / 86400` (N-25, as cert.rs).
    pub days_remaining: Option<i64>,
    pub secs_remaining: Option<i64>,
    /// Inside the 14-day alert window, already expired, not yet
    /// valid, or unknown: anything not usable-and-comfortable.
    pub alert: bool,
}

/// Certificate expiry判定 from validity epochs (extract them with
/// cert.rs `validity_epochs`); `None` epochs = missing/unreadable.
pub fn assess_cert(
    not_before: Option<i64>,
    not_after: Option<i64>,
    now_epoch: i64,
) -> CertAssessment {
    let Some(na) = not_after else {
        return CertAssessment {
            status: CertStatus::Unknown,
            days_remaining: None,
            secs_remaining: None,
            alert: true,
        };
    };
    let secs = na.saturating_sub(now_epoch);
    // v207: missing/unparseable not_before fails closed (Unknown),
    // never "valid by expiry alone".
    if not_before.is_none() && secs > 0 {
        return CertAssessment {
            status: CertStatus::Unknown,
            days_remaining: Some(secs.div_euclid(86_400)),
            secs_remaining: Some(secs),
            alert: true,
        };
    }
    let status = if not_before.map(|nb| now_epoch < nb).unwrap_or(false) {
        CertStatus::NotYetValid
    } else if secs <= 0 {
        CertStatus::Expired
    } else if secs <= CERT_RENEWAL_WINDOW_SECS {
        CertStatus::RenewalDue
    } else {
        CertStatus::Valid
    };
    CertAssessment {
        status,
        days_remaining: Some(secs.div_euclid(86_400)),
        secs_remaining: Some(secs),
        // N-49: NotYetValid is unusable now, like Unknown/Expired;
        // it must alert even though expiry is far away.
        alert: matches!(
            status,
            CertStatus::Unknown | CertStatus::NotYetValid | CertStatus::Expired
        ) || secs <= CERT_ALERT_WINDOW_SECS,
    }
}

/// Bash `hy2_http01_port_still_needed`, as a pure decision:
/// HTTP-01 disabled -> port not needed. Config unreadable/missing
/// (`config_altport80 == None`) or carrying `altPort: 80` -> keep
/// 80/tcp (fail closed, regardless of cert age). Only a readable
/// config without altPort falls through to the cert check, where
/// anything but a cert valid beyond the 30-day window keeps it.
pub fn http01_port_still_needed(
    http01_enabled: bool,
    config_altport80: Option<bool>,
    cert: CertStatus,
) -> bool {
    if !http01_enabled {
        return false;
    }
    match config_altport80 {
        None | Some(true) => true,
        Some(false) => cert != CertStatus::Valid,
    }
}

/// Parsed `acme:` block from a live hysteria config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcmeConfigFacts {
    pub domain: String,
    pub email: String,
    pub challenge: String, // http | dns | ""
    pub dir: String,
    pub alt_port_80: bool,
    pub has_tls_block: bool,
}

pub fn parse_hy2_acme_config(text: &str) -> AcmeConfigFacts {
    let mut f = AcmeConfigFacts {
        alt_port_80: hy2_config_altport80(text),
        // R11-2: tls presence in any legal document shape.
        has_tls_block: crate::domain::yaml_has_top_key(text, "tls"),
        ..Default::default()
    };
    // R11-2: acme block in any legal shape -- block mapping,
    // whole-file-indented, explicit key, flow value/document.
    // Scanning column-0 `acme:` lines only judged the other
    // shapes not-configured (renew never restarted, cert
    // expired). Values decode through yaml_scalar_value, so
    // tag/anchor prefixes (`type: !!str dns`, `dir: &a /p`)
    // and quoted/escaped spellings read as the real scalar.
    let Some((value, block)) = crate::domain::yaml_top_block(text, "acme") else {
        return f;
    };
    let value =
        crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(&value)).to_string();
    let apply = |f: &mut AcmeConfigFacts, key: &str, raw: &str| {
        let v = crate::domain::yaml_trim(&crate::domain::yaml_scalar_value(raw)).to_string();
        match key.to_ascii_lowercase().as_str() {
            "dir" => f.dir = v,
            "email" => f.email = v,
            "type" => {
                if f.challenge.is_empty() {
                    f.challenge = v;
                }
            }
            "domains" if f.domain.is_empty() => {
                // R25-5: comment `]`/`,` must not truncate.
                let stripped = crate::domain::yaml_strip_comments(raw);
                let raw =
                    crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(&stripped));
                let first = if let Some(inner) = raw.strip_prefix('[') {
                    crate::domain::yaml_flow_first_item(inner)
                } else {
                    raw
                };
                f.domain = crate::domain::yaml_scalar_value(first);
            }
            _ => {}
        }
    };
    if value.starts_with('{') {
        for (k, v) in crate::domain::yaml_flow_entries(&value) {
            apply(&mut f, &k, &v);
        }
    } else {
        let mut in_domains = false;
        let mut pending_explicit_key: Option<String> = None;
        let mut pending_bare_explicit: Option<usize> = None;
        let mut pending_suppress: Option<usize> = None;
        let mut suppress_lex = crate::domain::YamlLex::default();
        for (bidx, line) in block.iter().enumerate() {
            let t = crate::domain::yaml_trim(line);
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            {
                let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                if let Some(base) = pending_suppress {
                    if !suppress_lex.clean() {
                        suppress_lex.feed_line(line);
                        continue;
                    }
                    if indent > base {
                        suppress_lex.feed_line(line);
                        continue;
                    }
                    if indent == base && t.starts_with(':') {
                        pending_suppress = None;
                        continue;
                    }
                    if indent == base
                        && (t.starts_with(['}', ']']) || t == "-" || t.starts_with("- "))
                    {
                        suppress_lex.feed_line(line);
                        continue;
                    }
                    pending_suppress = None;
                }
            }
            if let Some(base) = pending_bare_explicit.take() {
                let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                if indent == base && (t == "-" || t.starts_with("- ")) {
                    pending_suppress = Some(base);
                    suppress_lex = crate::domain::YamlLex::default();
                    suppress_lex.feed_line(line);
                    continue;
                }
                if indent > base {
                    if prefix_or_comment_only(t) {
                        pending_bare_explicit = Some(base);
                        continue;
                    }
                    // R24-1/R25-2: consume the whole explicit
                    // key node; mapping/flow key is not a field.
                    let k = crate::domain::yaml_decode_key_node(t, &block, bidx + 1, base)
                        .unwrap_or_else(|| explicit_key_name(t));
                    if ["dir", "domains", "email", "type"]
                        .iter()
                        .any(|key| k.eq_ignore_ascii_case(key))
                    {
                        pending_explicit_key = Some(k.to_ascii_lowercase());
                    } else {
                        pending_suppress = Some(base);
                        suppress_lex = crate::domain::YamlLex::default();
                        suppress_lex.feed_line(line);
                    }
                    continue;
                }
            }
            if let Some(key) = pending_explicit_key.clone() {
                if !t.starts_with(':') {
                    continue;
                }
                pending_explicit_key = None;
                if let Some(v) = t.strip_prefix(':') {
                    let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                    let mut value = crate::domain::yaml_trim(v).to_string();
                    if let Some(joined) = crate::domain::yaml_join_block_scalar_value(
                        &value,
                        &block,
                        bidx + 1,
                        indent,
                    ) {
                        value = joined;
                    } else if let Some(joined) =
                        crate::domain::yaml_join_unclosed_value(&value, &block, bidx + 1)
                    {
                        value = joined;
                    } else if crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(
                        &value,
                    ))
                    .is_empty()
                    {
                        if let Some(joined) =
                            crate::domain::yaml_join_scalar_continuation(&block, bidx + 1, indent)
                        {
                            value = joined;
                        }
                    }
                    apply(&mut f, &key, &value);
                    in_domains = key == "domains" && f.domain.is_empty();
                    continue;
                }
            }
            if let Some(r) = t.strip_prefix('?') {
                let r = crate::domain::yaml_trim(r);
                let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                if r.is_empty() || prefix_or_comment_only(r) {
                    pending_bare_explicit = Some(indent);
                    continue;
                }
                let k = crate::domain::yaml_decode_key_node(r, &block, bidx + 1, indent)
                    .unwrap_or_else(|| explicit_key_name(r));
                if ["dir", "domains", "email", "type"]
                    .iter()
                    .any(|key| k.eq_ignore_ascii_case(key))
                {
                    pending_explicit_key = Some(k.to_ascii_lowercase());
                } else {
                    pending_suppress = Some(indent);
                    suppress_lex = crate::domain::YamlLex::default();
                    suppress_lex.feed_line(r);
                }
                continue;
            }
            let mut matched = false;
            for key in ["dir", "domains", "email", "type"] {
                if let Some(mut v) = crate::domain::yaml_nested_value(t, key) {
                    {
                        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                        if crate::domain::yaml_value_without_prefix(crate::domain::yaml_trim(&v))
                            .is_empty()
                        {
                            if let Some(joined) = crate::domain::yaml_join_scalar_continuation(
                                &block,
                                bidx + 1,
                                indent,
                            ) {
                                v = joined;
                            }
                        } else if let Some(joined) = crate::domain::yaml_join_block_scalar_value(
                            &v,
                            &block,
                            bidx + 1,
                            indent,
                        ) {
                            v = joined;
                        } else if let Some(joined) =
                            crate::domain::yaml_join_unclosed_value(&v, &block, bidx + 1)
                        {
                            v = joined;
                        }
                    }
                    apply(&mut f, key, &v);
                    in_domains = key == "domains" && f.domain.is_empty();
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
            if in_domains && t.starts_with("- ") {
                if f.domain.is_empty() {
                    f.domain = crate::domain::yaml_scalar_value(t.strip_prefix("- ").unwrap_or(t));
                }
                in_domains = f.domain.is_empty();
            }
        }
    }
    if f.dir.is_empty() && !f.domain.is_empty() {
        f.dir = ACME_DIR.to_string();
    }
    f
}

/// Renewal decision for `acme renew`: CertMagic inside hysteria
/// renews on its own schedule while running; a restart is the
/// lever when the cert is missing/expired/inside the window or
/// the service may not have run since issuance was configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewAction {
    /// Cert valid beyond the renewal window: do nothing.
    None,
    /// Restart hysteria to trigger issuance/renewal, then verify.
    RestartAndVerify,
    /// No acme block configured: nothing to renew.
    NotConfigured,
}

pub fn renew_action(configured: bool, cert: CertStatus) -> RenewAction {
    if !configured {
        return RenewAction::NotConfigured;
    }
    match cert {
        CertStatus::Valid => RenewAction::None,
        _ => RenewAction::RestartAndVerify,
    }
}

/// N-65: OpenRC daily periodic script, the renewal-check
/// equivalent of the systemd timer: same command and env gates
/// as the unit's ExecStart/Environment, executable 0755, marker
/// line for uninstall ownership (foreign same-name files are
/// kept). Same content as core::acme_periodic_file.
pub const ACME_PERIODIC_REL: &str = "etc/periodic/daily/abox-acme-renew";
pub fn acme_renew_periodic_file(binary: &str) -> (String, String, u32) {
    // Shell-quote the binary path when it is not a plain word.
    let binary = if binary
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        binary.to_string()
    } else {
        format!("'{}'", binary.replace('\'', "'\\''"))
    };
    (
        ACME_PERIODIC_REL.into(),
        format!(
            "#!/bin/sh\n# Managed by A-Box: daily ACME renewal check (OpenRC periodic).\nexport ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1\nexec {binary} acme renew --root / --live\n"
        ),
        0o755,
    )
}

/// Renewal-check files for the host init: OpenRC gets the
/// periodic script only (no systemd units), systemd gets the
/// unit+timer only.
pub fn acme_renew_files(binary: &str, openrc: bool) -> Vec<(String, String, u32)> {
    if openrc {
        vec![acme_renew_periodic_file(binary)]
    } else {
        acme_renew_timer_units(binary)
    }
}

/// Daily renewal-check timer (systemd). CertMagic auto-renews
/// in-process; this is the belt-and-braces check that restarts
/// hysteria when a cert is due and reports if issuance is stuck.
/// `--live` alone never opens live in main.rs: the unit must also
/// carry both env gates or every timer run is a recorded no-op.
pub fn acme_renew_timer_units(binary: &str) -> Vec<(String, String, u32)> {
    // N-65: quote the binary path for systemd when it contains
    // whitespace/quotes (ExecStart word-splitting).
    // ds116: quoting does not stop systemd specifier (`%a`) or
    // environment (`${HOME}`) expansion, so `%`/`$` are doubled
    // (the documented literal escapes) before quoting; control
    // characters (a newline would inject a new unit directive)
    // are written as `\xNN` inside the quoted word, which at
    // worst makes ExecStart fail visibly instead of splitting.
    let escaped = binary.replace('%', "%%").replace('$', "$$");
    let binary = if escaped
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c.is_control())
    {
        let mut quoted = String::from("\"");
        for c in escaped.chars() {
            match c {
                '\\' => quoted.push_str("\\\\"),
                '"' => quoted.push_str("\\\""),
                c if c.is_control() => {
                    quoted.push_str(&format!("\\x{:02x}", c as u32));
                }
                c => quoted.push(c),
            }
        }
        quoted.push('"');
        quoted
    } else {
        escaped
    };
    vec![
        (
            "etc/systemd/system/abox-acme-renew.service".into(),
            format!(
                "# Managed by A-Box\n[Unit]\nDescription=A-Box ACME certificate renewal check\nAfter=network-online.target\n\n[Service]\nType=oneshot\nEnvironment=ABOX_RS_ALLOW_LIVE=1\nEnvironment=ABOX_RS_ALLOW_PROD_APPLY=1\nExecStart={} acme renew --root / --live\n",
                binary
            ),
            0o644,
        ),
        (
            "etc/systemd/system/abox-acme-renew.timer".into(),
            "# Managed by A-Box\n[Unit]\nDescription=Daily A-Box ACME renewal check\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
                .into(),
            0o644,
        ),
    ]
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> WallosSpec {
        WallosSpec {
            image: "bellamy/wallos:v4.9.0".into(),
            port: 8282,
            tz: "America/Los_Angeles".into(),
            bind: "127.0.0.1".into(),
            mode: Some(WallosMode::Https),
            pubport: Some(8443),
            version: Some("4.9.0".into()),
            ..WallosSpec::default()
        }
    }

    #[test]
    fn default_image_is_digest_pinned_not_latest() {
        // Runtime default must be the signed v6.2.0 image pinned by
        // its multi-arch index digest, never the mutable `latest`
        // tag: a tag repoint would silently change what a fresh
        // install runs. Digest verified 2026-12-21 against the
        // Docker Hub registry (bellamy/wallos:6.2.0 index) and the
        // signed wallos-mirror manifest (per-arch child digests).
        let s = WallosSpec::default();
        assert_eq!(
            s.image,
            "bellamy/wallos@sha256:\
             2bafb54e0068af7a7841a4d88769c485ae6d155c4b7fcfcf3f1086dfb6621842"
        );
        assert!(!s.image.contains("latest"));
        assert_eq!(s.version.as_deref(), Some("6.2.0"));
        assert!(s.validate().is_ok());
        let state = wallos_state_text(&s).unwrap();
        assert!(state.contains(&format!("IMAGE={}\n", s.image)), "{state}");
        assert!(state.contains("VERSION=6.2.0\n"), "{state}");
        let compose = wallos_compose_yaml(&s).unwrap();
        assert!(compose.contains(&s.image), "{compose}");
        assert!(!compose.contains("latest"), "{compose}");
    }

    #[test]
    fn pub_spec_ipv6_forms() {
        assert_eq!(wallos_pub_spec("127.0.0.1", 8282), "127.0.0.1:8282:80/tcp");
        assert_eq!(wallos_pub_spec("0.0.0.0", 80), "0.0.0.0:80:80/tcp");
        assert_eq!(wallos_pub_spec("::", 8282), ":::8282:80/tcp");
        assert_eq!(
            wallos_pub_spec("2001:db8::1", 8282),
            "[2001:db8::1]:8282:80/tcp"
        );
        assert_eq!(
            wallos_pub_spec("[2001:db8::1]", 8282),
            "[2001:db8::1]:8282:80/tcp"
        );
    }

    #[test]
    fn compose_matches_docker_run_argv_set() {
        let mut s = spec();
        s.bind6 = Some("::".into());
        let y = wallos_compose_yaml(&s).unwrap();
        for needle in [
            "image: 'bellamy/wallos:v4.9.0'",
            "container_name: wallos",
            "restart: unless-stopped",
            "'com.alariclin.abox.managed=true'",
            "- NET_RAW",
            "'no-new-privileges:true'",
            "TZ: 'America/Los_Angeles'",
            "'127.0.0.1:8282:80/tcp'",
            "':::8282:80/tcp'",
            "'/opt/wallos/db:/var/www/html/db'",
            "'/opt/wallos/logos:/var/www/html/images/uploads/logos'",
        ] {
            assert!(y.contains(needle), "missing {needle} in:\n{y}");
        }
        // Hardening profile is deliberately narrow (src/01).
        assert!(!y.contains("read_only"));
        assert!(!y.contains("ALL"));
    }

    #[test]
    fn spec_validation_refuses_foreign_and_bad() {
        let mut s = spec();
        s.image = "nginx:latest".into();
        assert!(s.validate().is_err());
        s.image = format!("sha256:{}", "a".repeat(64));
        assert!(s.validate().is_ok());
        s.image = format!("bellamy/wallos@sha256:{}", "A".repeat(64));
        assert!(s.validate().is_ok());
        s.image = "bellamy/wallos:".into();
        assert!(s.validate().is_err());
        s = spec();
        s.tz = "UTC; rm -rf /".into();
        assert!(s.validate().is_err());
        s = spec();
        s.bind6 = Some("127.0.0.1".into());
        assert!(s.validate().is_err());
        s = spec();
        s.version = Some("v4.9.0".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn state_text_conditional_lines() {
        let s = spec();
        assert_eq!(
            wallos_state_text(&s).unwrap(),
            "IMAGE=bellamy/wallos:v4.9.0\nPORT=8282\nTZ=America/Los_Angeles\n\
             BIND=127.0.0.1\nMODE=https\nPUBPORT=8443\nVERSION=4.9.0\n"
        );
        // PUBPORT never leaks into non-https modes; CFHOST only cftunnel.
        let mut s = spec();
        s.mode = Some(WallosMode::Local);
        s.cfhost = Some("wallos.example.com".into());
        let t = wallos_state_text(&s).unwrap();
        assert!(!t.contains("PUBPORT"));
        assert!(!t.contains("CFHOST"));
        s.mode = Some(WallosMode::CfTunnel);
        let t = wallos_state_text(&s).unwrap();
        assert!(t.contains("CFHOST=wallos.example.com\n"));
        assert!(!t.contains("PUBPORT"));
    }

    #[test]
    fn state_roundtrip_and_first_wins() {
        let text = "IMAGE=bellamy/wallos:v4.9.0\nIMAGE=bellamy/wallos:v0.0.1\n\
                    PORT=8282\nTZ=\nMODE=https\nPUBPORT=8443\nVERSION=4.9.0\n";
        let map = wallos_parse_state(text);
        assert_eq!(map["IMAGE"], "bellamy/wallos:v4.9.0");
        assert!(!map.contains_key("TZ")); // empty counts as missing
        let s = wallos_spec_from_state(&map).unwrap();
        assert_eq!(s.tz, "UTC");
        assert_eq!(s.bind, "127.0.0.1");
        assert_eq!(s.pubport, Some(8443));
        // Stale PUBPORT in a local-mode state is dropped.
        let map = wallos_parse_state(
            "IMAGE=bellamy/wallos:v4.9.0\nPORT=8282\nMODE=local\nPUBPORT=8443\n",
        );
        assert_eq!(wallos_spec_from_state(&map).unwrap().pubport, None);
    }

    #[test]
    fn version_compare_no_wrap() {
        assert_eq!(wallos_version_is_older("v4.9.0", "4.10.0"), Some(true));
        assert_eq!(wallos_version_is_older("4.10.0", "4.9.0"), Some(false));
        assert_eq!(wallos_version_is_older("4.9.0", "4.9.0"), Some(false));
        assert_eq!(wallos_version_is_older("04.09.0", "4.9.0"), Some(false));
        assert_eq!(
            wallos_version_is_older("99999999999999999999.0.0", "2.0.0"),
            Some(false)
        );
        assert_eq!(wallos_version_is_older("4.9", "4.9.0"), None);
        assert_eq!(wallos_version_is_older("latest", "4.9.0"), None);
    }

    fn good_manifest() -> Vec<BackupMember> {
        vec![
            BackupMember::dir("db/"),
            BackupMember::file("db/wallos.db", 4096),
            BackupMember::dir("logos/"),
            BackupMember::file("logos/a.png", 128),
            BackupMember::file(".abox-state", 96),
        ]
    }

    #[test]
    fn backup_manifest_good() {
        let sum = wallos_validate_backup_manifest(
            &good_manifest(),
            Some("IMAGE=bellamy/wallos:v4.9.0\nVERSION=4.9.0\n"),
        )
        .unwrap();
        assert_eq!(sum.members, 5);
        assert_eq!(sum.db_bytes, 4096);
        assert_eq!(sum.version.as_deref(), Some("4.9.0"));
    }

    #[test]
    fn backup_manifest_rejects_each_bash_rule() {
        let cases: Vec<Vec<BackupMember>> = vec![
            vec![], // empty listing
            // traversal / absolute / outside allowlist
            {
                let mut m = good_manifest();
                m.push(BackupMember::file("../etc/passwd", 1));
                m
            },
            {
                let mut m = good_manifest();
                m.push(BackupMember::file("/etc/passwd", 1));
                m
            },
            {
                let mut m = good_manifest();
                m.push(BackupMember::file("db/../../x", 1));
                m
            },
            {
                let mut m = good_manifest();
                m.push(BackupMember::file("config.php", 1));
                m
            },
            // duplicate .abox-state (screen/restore divergence)
            {
                let mut m = good_manifest();
                m.push(BackupMember::file(".abox-state", 96));
                m
            },
            // symlink / hardlink / special
            {
                let mut m = good_manifest();
                m.push(BackupMember {
                    path: "logos/link".into(),
                    kind: BackupMemberKind::Symlink,
                    size: 0,
                });
                m
            },
            // missing / empty db
            vec![
                BackupMember::dir("db/"),
                BackupMember::dir("logos/"),
                BackupMember::file(".abox-state", 1),
            ],
            {
                let mut m = good_manifest();
                m[1].size = 0;
                m
            },
            // oversized single file
            {
                let mut m = good_manifest();
                m[3].size = WALLOS_BACKUP_MAX_FILE_BYTES + 1;
                m
            },
            // total over 1 GiB with each file under the cap
            {
                let mut m = good_manifest();
                m[1].size = WALLOS_BACKUP_MAX_FILE_BYTES;
                m[3].size = WALLOS_BACKUP_MAX_FILE_BYTES;
                m.push(BackupMember::file("logos/b.png", 4096));
                m
            },
        ];
        for (i, m) in cases.iter().enumerate() {
            assert!(
                wallos_validate_backup_manifest(m, None).is_err(),
                "case {i} must be refused"
            );
        }
        // Member-count cap.
        let mut m = good_manifest();
        for i in 0..WALLOS_BACKUP_MAX_MEMBERS {
            m.push(BackupMember::file(&format!("logos/{i}.png"), 1));
        }
        assert!(wallos_validate_backup_manifest(&m, None).is_err());
    }

    #[test]
    fn backup_rotation_keeps_newest_five_and_protected() {
        let entries: Vec<BackupEntry> = (0..8)
            .map(|i| BackupEntry {
                path: format!("/opt/wallos/backups/wallos-{}", 20261200 + i),
                mtime_epoch: 1000 + i,
                regular_not_link: true,
            })
            .chain([
                BackupEntry {
                    path: "/opt/wallos/backups/wallos-link".into(),
                    mtime_epoch: 9999,
                    regular_not_link: false,
                },
                BackupEntry {
                    path: "/opt/wallos/backups/other".into(),
                    mtime_epoch: 9999,
                    regular_not_link: true,
                },
            ])
            .collect();
        let del = wallos_backup_rotation_delete(
            &entries,
            "/opt/wallos/backups/wallos-20261200",
            Some("/opt/wallos/backups/wallos-20261201"),
        );
        // Oldest three fall out; two are protected, one is deleted.
        assert_eq!(del, vec!["/opt/wallos/backups/wallos-20261202"]);
    }

    #[test]
    fn acme_http01_order_and_yaml() {
        let o = acme_order("hy2.example.com", "", "", "").unwrap();
        assert_eq!(o.challenge, AcmeChallenge::Http01);
        assert_eq!(o.email, "admin@hy2.example.com");
        assert_eq!(o.alt_port, Some(80));
        assert!(o.challenge.needs_port_80());
        assert_eq!(
            acme_hy2_yaml(&o, "").unwrap(),
            "acme:\n  dir: \"/etc/hysteria/acme\"\n  domains:\n    - \"hy2.example.com\"\n  \
             email: \"admin@hy2.example.com\"\n  type: http\n  http:\n    altPort: 80\n"
        );
        // HTTP-01 carrying DNS credentials is refused, not ignored.
        assert!(acme_order("hy2.example.com", "http", "cloudflare", "tok").is_err());
    }

    #[test]
    fn acme_dns01_order_and_yaml() {
        let o = acme_order("hy2.example.com", "dns", "cloudflare", "tok-123").unwrap();
        assert_eq!(
            o.txt_record.as_deref(),
            Some("_acme-challenge.hy2.example.com")
        );
        assert!(!o.challenge.needs_port_80());
        let y = acme_hy2_yaml(&o, "tok-123").unwrap();
        assert!(y.contains("  type: dns\n  dns:\n    name: cloudflare\n    config:\n"));
        assert!(y.contains("      cloudflare_api_token: \"tok-123\"\n"));
        // Only Cloudflare is built in; token shape is gated.
        assert!(acme_order("hy2.example.com", "dns", "route53", "tok").is_err());
        assert!(acme_order("hy2.example.com", "dns", "cloudflare", "").is_err());
        assert!(acme_order("hy2.example.com", "dns", "cloudflare", "a\nb").is_err());
        assert!(acme_order("not a domain", "http", "", "").is_err());
        assert!(acme_order("hy2.example.com", "tls-alpn", "", "").is_err());
    }

    #[test]
    fn altport80_grep_equivalent() {
        assert!(hy2_config_altport80("  http:\n    altPort: 80\n"));
        assert!(hy2_config_altport80("altPort: \"080\" # http-01\n"));
        assert!(!hy2_config_altport80("altPort: 8080\n"));
        assert!(!hy2_config_altport80("altPort: 80x\n"));
        assert!(!hy2_config_altport80("# altPort: 80\n"));
        assert!(!hy2_config_altport80("type: dns\n"));
    }

    #[test]
    fn cert_expiry_windows() {
        let now = 1_800_000_000;
        let day = 86_400;
        assert_eq!(assess_cert(None, None, now).status, CertStatus::Unknown);
        assert_eq!(
            assess_cert(Some(now + day), Some(now + 90 * day), now).status,
            CertStatus::NotYetValid
        );
        assert_eq!(
            assess_cert(Some(now - day), Some(now - 1), now).status,
            CertStatus::Expired
        );
        // Exactly at the 30-day boundary: checkend fails -> due.
        let a = assess_cert(Some(now - day), Some(now + CERT_RENEWAL_WINDOW_SECS), now);
        assert_eq!(a.status, CertStatus::RenewalDue);
        assert_eq!(a.days_remaining, Some(30));
        assert!(!a.alert);
        let a = assess_cert(
            Some(now - day),
            Some(now + CERT_RENEWAL_WINDOW_SECS + 1),
            now,
        );
        assert_eq!(a.status, CertStatus::Valid);
        let a = assess_cert(Some(now - day), Some(now + 13 * day), now);
        assert_eq!(a.status, CertStatus::RenewalDue);
        assert!(a.alert);
    }

    #[test]
    fn http01_port_decision_fail_closed() {
        // Disabled: never needed.
        assert!(!http01_port_still_needed(false, None, CertStatus::Unknown));
        // altPort present or config unreadable: keep, any cert age.
        assert!(http01_port_still_needed(
            true,
            Some(true),
            CertStatus::Valid
        ));
        assert!(http01_port_still_needed(true, None, CertStatus::Valid));
        // Readable config without altPort: cert decides.
        assert!(!http01_port_still_needed(
            true,
            Some(false),
            CertStatus::Valid
        ));
        assert!(http01_port_still_needed(
            true,
            Some(false),
            CertStatus::RenewalDue
        ));
        assert!(http01_port_still_needed(
            true,
            Some(false),
            CertStatus::Unknown
        ));
        assert!(http01_port_still_needed(
            true,
            Some(false),
            CertStatus::Expired
        ));
    }

    #[test]
    fn n48_hy2_acme_inline_array_comments_and_top_comment() {
        // Inline flow array (hysteria's own example shape), multi
        // and single: first domain wins, no bracket/comma junk.
        let f = parse_hy2_acme_config(
            "acme:\n  domains: [a.example.com, b.example.com]\n  email: x@example.com\n  type: http\n",
        );
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config("acme:\n  domains: [a.example.com]\n");
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config("acme:\n  domains: [\"a.example.com\", 'b.example.com']\n");
        assert_eq!(f.domain, "a.example.com");
        // Top-level comment inside the block must not end it.
        let f = parse_hy2_acme_config(
            "acme:\n# note\n  domains:\n    - a.example.com\n  type: http\nlisten: :443\n",
        );
        assert_eq!(f.domain, "a.example.com");
        assert_eq!(f.challenge, "http");
        // Trailing comments never pollute values.
        let f = parse_hy2_acme_config(
            "acme:\n  domains:\n    - a.example.com # main\n  email: x@example.com # mail\n  type: http # default\n  dir: /etc/hysteria/acme # store\n",
        );
        assert_eq!(f.domain, "a.example.com");
        assert_eq!(f.email, "x@example.com");
        assert_eq!(f.challenge, "http");
        assert_eq!(f.dir, "/etc/hysteria/acme");
        // Combined Neon case.
        let f = parse_hy2_acme_config(
            "acme:\n# c\n  domains: [a.example.com] # main\n  type: dns # cf\n",
        );
        assert_eq!(f.domain, "a.example.com");
        assert_eq!(f.challenge, "dns");
        // A `#` glued to the value is part of it (YAML rule).
        let f = parse_hy2_acme_config(
            "acme:\n  dir: /etc/hysteria/ac#me\n  domains: [a.example.com]\n",
        );
        assert_eq!(f.dir, "/etc/hysteria/ac#me");
    }

    #[test]
    fn n49_assess_cert_not_yet_valid_alerts() {
        let now = 1_800_000_000;
        let a = assess_cert(Some(now + 3_600), Some(now + 90 * 86_400), now);
        assert_eq!(a.status, CertStatus::NotYetValid);
        assert!(a.alert, "not-yet-valid cert must alert");
        // Extremes saturate (hardening).
        let a = assess_cert(None, Some(i64::MIN), 1);
        assert_eq!(a.status, CertStatus::Expired);
        assert!(a.alert);
        // v207: missing not_before + future expiry = Unknown.
        let a = assess_cert(None, Some(now + 90 * 86_400), now);
        assert_eq!(a.status, CertStatus::Unknown);
        assert!(a.alert);
    }

    #[test]
    fn domain_validator_bash_shape() {
        assert!(valid_domain("dns.google"));
        assert!(valid_domain("cloudflare-dns.com"));
        assert!(valid_domain("xn--nxasmq6b.example"));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("-bad.example.com"));
        assert!(!valid_domain("bad-.example.com"));
        assert!(!valid_domain("example.c"));
        assert!(!valid_domain("example.123"));
        assert!(!valid_domain("a..example.com"));
    }

    #[test]
    fn ds116_backup_manifest_rejects_duplicate_members() {
        // Same path declared dir first, then file: the later file
        // must not mask the earlier directory member.
        let mut m = good_manifest();
        m.insert(1, BackupMember::dir("db/wallos.db"));
        assert!(wallos_validate_backup_manifest(&m, None).is_err());
        // Any duplicate path is refused, incl. db vs db/ spelling.
        let mut m = good_manifest();
        m.push(BackupMember::dir("db"));
        assert!(wallos_validate_backup_manifest(&m, None).is_err());
        let mut m = good_manifest();
        m.push(BackupMember::file("logos/a.png", 64));
        assert!(wallos_validate_backup_manifest(&m, None).is_err());
    }

    #[test]
    fn ds116_state_present_but_invalid_mode_pubport() {
        let base = "IMAGE=bellamy/wallos:v4.9.0\nPORT=8282\n";
        // Present-but-unparseable MODE is corrupt state, not unset.
        let map = wallos_parse_state(&format!("{base}MODE=bogus\n"));
        assert!(wallos_spec_from_state(&map).is_err());
        // https + unparseable PUBPORT must not silently drop it.
        let map = wallos_parse_state(&format!("{base}MODE=https\nPUBPORT=65536\n"));
        assert!(wallos_spec_from_state(&map).is_err());
        // Absent MODE/PUBPORT still fine; stale PUBPORT in a
        // non-https mode is still dropped (existing design).
        let map = wallos_parse_state(base);
        assert_eq!(wallos_spec_from_state(&map).unwrap().mode, None);
        let map = wallos_parse_state(&format!("{base}MODE=local\nPUBPORT=65536\n"));
        assert_eq!(wallos_spec_from_state(&map).unwrap().pubport, None);
    }

    #[test]
    fn ds116_state_first_occurrence_wins_even_if_empty() {
        let map = wallos_parse_state("IMAGE=\nIMAGE=bellamy/wallos:v4.9.0\nPORT=8282\n");
        assert!(!map.contains_key("IMAGE"));
    }

    #[test]
    fn ds116_systemd_unit_escapes_specifiers_and_controls() {
        let units = acme_renew_timer_units("/opt/%a/${HOME}/abox-rs");
        assert!(
            units[0]
                .1
                .contains("ExecStart=/opt/%%a/$${HOME}/abox-rs acme renew"),
            "{}",
            units[0].1
        );
        // A newline in the path must not break the unit line.
        let units = acme_renew_timer_units("/opt/abox\nExecStart=/bin/evil");
        let exec_lines: Vec<&str> = units[0]
            .1
            .lines()
            .filter(|l| l.starts_with("ExecStart="))
            .collect();
        assert_eq!(exec_lines.len(), 1, "{}", units[0].1);
        assert!(!units[0].1.contains("\nExecStart=/bin/evil"));
        // Plain production path unchanged.
        let units = acme_renew_timer_units("/usr/local/bin/abox-rs");
        assert!(units[0]
            .1
            .contains("ExecStart=/usr/local/bin/abox-rs acme renew --root / --live\n"));
    }
}

#[cfg(test)]
mod sweep_v210_b_wallos {
    use super::*;
    #[test]
    fn bind6_round_trips() {
        let spec = WallosSpec {
            bind6: Some("::1".into()),
            ..WallosSpec::default()
        };
        let text = wallos_state_text(&spec).unwrap();
        assert!(text.contains("BIND6=::1\n"), "{text}");
        let back = wallos_spec_from_state(&wallos_parse_state(&text)).unwrap();
        assert_eq!(back.bind6.as_deref(), Some("::1"));
        assert_eq!(back.port_specs().len(), 2);
    }
}
#[cfg(test)]
mod round10_wallos {
    use super::*;
    #[test]
    fn r10_acme_nested_and_top_spellings_read() {
        // R10-3 read side: `Acme:`/`Domains:`/`Type:` etc are
        // the same fields to Hy2's decoder; status/renew must
        // not report not-configured.
        for text in [
            "Acme:\n  Domains:\n    - a.example.com\n  Email: x@example.com\n  Type: http\n  Dir: /etc/hysteria/acme\n",
            "\"acme\":\n  \"domains\" : [a.example.com]\n  'type': dns\n",
            "acme :\n  domains :\n    - a.example.com\n  type : http\n",
        ] {
            let f = parse_hy2_acme_config(text);
            assert_eq!(f.domain, "a.example.com", "{text:?}");
            assert!(!f.challenge.is_empty(), "{text:?}");
        }
        let f = parse_hy2_acme_config("TLS:\n  cert: /x.crt\n");
        assert!(f.has_tls_block);
        assert!(hy2_config_altport80("acme:\n  AltPort: 80\n"));
        assert!(hy2_config_altport80("acme:\n  \"altPort\" : 80\n"));
    }
}
#[cfg(test)]
mod round11_wallos {
    use super::*;
    #[test]
    fn r11_acme_all_shapes_and_value_prefixes() {
        // R11-2: flow / indented / explicit acme read as
        // not-configured; tag/anchor values misread.
        for text in [
            "acme: {domains: [a.example.com], type: dns, dir: /etc/hysteria/acme}\n",
            "{acme: {domains: [a.example.com], type: dns, dir: /etc/hysteria/acme}}\n",
            "  acme:\n    domains:\n      - a.example.com\n    type: dns\n    dir: /etc/hysteria/acme\n",
            "? acme\n:\n  domains:\n    - a.example.com\n  type: dns\n  dir: /etc/hysteria/acme\n",
            "acme:\n  domains:\n    - a.example.com\n  type: !!str dns\n  dir: &a /etc/hysteria/acme\n",
        ] {
            let f = parse_hy2_acme_config(text);
            assert_eq!(f.domain, "a.example.com", "{text:?}");
            assert_eq!(f.challenge, "dns", "{text:?}");
            assert_eq!(f.dir, "/etc/hysteria/acme", "{text:?}");
        }
        assert!(hy2_config_altport80("acme:\n  http: {altPort: 80}\n"));
        assert!(hy2_config_altport80(
            "acme: {type: http, http: {altPort: 80}}\n"
        ));
        assert!(!hy2_config_altport80("acme:\n  http: {altPort: 8080}\n"));
    }
}

#[cfg(test)]
mod round12_wallos {
    use super::*;
    #[test]
    fn r12_acme_marker_multiline_comment_apostrophe() {
        // R12-1/2: marker+indent, explicit-key comment,
        // multiline flow value, flow comment and a plain
        // apostrophe in dir all read as not-configured or
        // lost fields.
        for text in [
            "---\n  acme:\n    domains: [a.example.com]\n    type: dns\n    dir: /etc/hysteria/acme\n",
            "? acme # mine\n:\n  domains: [a.example.com]\n  type: dns\n  dir: /etc/hysteria/acme\n",
            "acme: {type: dns,\n  domains: [a.example.com], dir: /etc/hysteria/acme}\nlisten: :8443\n",
            "acme: { # mine }\n  domains: [a.example.com], type: dns, dir: /etc/hysteria/acme}\n",
        ] {
            let f = parse_hy2_acme_config(text);
            assert_eq!(f.domain, "a.example.com", "{text:?}");
            assert_eq!(f.challenge, "dns", "{text:?}");
            assert_eq!(f.dir, "/etc/hysteria/acme", "{text:?}");
        }
        let f = parse_hy2_acme_config(
            "acme: {domains: [a.example.com], type: dns, dir: /etc/it's/acme, email: a@example.com}\n",
        );
        assert_eq!(f.dir, "/etc/it's/acme");
        assert_eq!(f.email, "a@example.com");
    }
}

#[cfg(test)]
mod round19_wallos {
    use super::*;
    #[test]
    fn r19_block_continuation_acme() {
        assert!(hy2_config_altport80("http:\n  altPort: &x #a\n    80\n"));
        let f = parse_hy2_acme_config(
            "acme:\n  type: &x #a\n    dns\n  domains: &x #a\n    [a.example.com]\n",
        );
        assert_eq!(f.challenge, "dns");
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config("acme: {domains: &x, type: dns}\n");
        assert_eq!(f.domain, "");
    }
}

#[cfg(test)]
mod round20_wallos {
    use super::*;
    #[test]
    fn r20_collection_continuation() {
        let f =
            parse_hy2_acme_config("acme: &x #a\n  type: dns\n  domains:\n    - a.example.com\n");
        assert_eq!(f.challenge, "dns");
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config("acme:\n  domains: &x #a\n    - a.example.com\n");
        assert_eq!(f.domain, "a.example.com");
    }
}

#[cfg(test)]
mod round21_wallos {
    use super::*;
    #[test]
    fn r21_explicit_mapping_continuation() {
        let f =
            parse_hy2_acme_config("acme: &x\n  ? type\n  : dns\n  domains:\n    - a.example.com\n");
        assert_eq!(f.challenge, "dns");
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config("acme:\n  type: &x\n    |\n      dns\n");
        assert_eq!(f.challenge, "dns");
    }
}

#[cfg(test)]
mod round22_wallos {
    use super::*;
    #[test]
    fn r22_quoted_key_index_and_inline_block() {
        let f = parse_hy2_acme_config("acme: &x\n  'type': dns\n  domains:\n    - a.example.com\n");
        assert_eq!(f.challenge, "dns");
        assert_eq!(f.domain, "a.example.com");
        for text in [
            "acme:\n  http:\n    altPort: &x\n\n      80\n",
            "acme:\n  http:\n    altPort: &x\n      #c\n      80\n",
            "acme:\n  http:\n    altPort: &x |\n      80\n",
        ] {
            assert!(hy2_config_altport80(text), "{text:?}");
        }
        let f = parse_hy2_acme_config("acme:\n  type: &x\n\n    dns\n");
        assert_eq!(f.challenge, "dns");
        let f = parse_hy2_acme_config("acme:\n  type: &x |\n    dns\n");
        assert_eq!(f.challenge, "dns");
    }
}

#[cfg(test)]
mod round23_wallos {
    use super::*;
    #[test]
    fn r23_explicit_prefix_on_node_and_altport_strict() {
        for text in [
            "acme:\n  http:\n    ? altPort\n    : 80\n",
            "acme:\n  http:\n    ? altPort\n    : |\n      80\n",
            "acme:\n  http:\n    ? 'altPort'\n    : 80\n",
            "acme:\n  http:\n    altPort:\n      &x 80\n",
            "acme:\n  http:\n    altPort: 80 #c\n",
            "acme:\n  http:\n    altPort: '80'\n",
        ] {
            assert!(hy2_config_altport80(text), "{text:?}");
        }
        for text in [
            "acme:\n  http:\n    altPort: \"'80'\"\n",
            "acme:\n  http:\n    altPort: '80 #c'\n",
            "acme:\n  http:\n    altPort: |\n      80 #c\n",
        ] {
            assert!(!hy2_config_altport80(text), "{text:?}");
        }
        for text in [
            "acme:\n  ? 'type'\n  : dns\n  domains:\n    - a.example.com\n",
            "acme:\n  ? &a type\n  : dns\n  domains:\n    - a.example.com\n",
            "acme:\n  ?\n    type\n  : dns\n  domains:\n    - a.example.com\n",
            "acme:\n  type:\n    !!str dns\n",
            "acme: &x\n  {type: dns,\ndomains: [a.example.com]}\n",
        ] {
            let f = parse_hy2_acme_config(text);
            assert_eq!(f.challenge, "dns", "{text:?}");
        }
        let f = parse_hy2_acme_config("acme: &x\n  {type: dns,\ndomains: [a.example.com]}\n");
        assert_eq!(f.domain, "a.example.com");
    }
}

#[cfg(test)]
mod round24_wallos {
    use super::*;
    #[test]
    fn r24_explicit_mapping_altport_grammar_and_nested_unclosed() {
        let f = parse_hy2_acme_config("acme:\n  ? type : dns\n  domains: [a.example.com]\n");
        assert_eq!(f.challenge, "");
        let f = parse_hy2_acme_config("acme:\n  ?\n    type: dns\n  : x\n");
        assert_eq!(f.challenge, "");
        for text in [
            "acme:\n  http:\n    ? altPort : 80\n",
            "acme:\n  http:\n    ?\n      altPort: 80\n    : x\n",
            "acme:\n  http:\n    altPort: _80\n",
            "acme:\n  http:\n    altPort: +_80\n",
        ] {
            assert!(!hy2_config_altport80(text), "{text:?}");
        }
        for text in [
            "acme:\n  http:\n    altPort: 0120\n",
            "acme:\n  http:\n    altPort: 0b1010000\n",
            "acme:\n  http:\n    altPort: 0o120\n",
            "acme:\n  http:\n    altPort:\n    |\n      80\n",
            "acme:\n  http:\n    altPort: '80\n'\n",
        ] {
            assert!(hy2_config_altport80(text), "{text:?}");
        }
        for text in [
            "acme:\n  type: dns\n  domains: [\n    a.example.com]\n",
            "acme:\n  type: dns\n  domains: [\na.example.com]\n",
            "acme:\n  type: dns\n  ? domains\n  : [\n      a.example.com]\n",
        ] {
            let f = parse_hy2_acme_config(text);
            assert_eq!(f.domain, "a.example.com", "{text:?}");
        }
        let f = parse_hy2_acme_config("acme:\n  type:\n  |\n    dns\n");
        assert_eq!(f.challenge, "dns");
        let f = parse_hy2_acme_config("acme:\n  type: 'dns\n'\n");
        assert_eq!(f.challenge, "dns");
    }
}

#[cfg(test)]
mod round25_wallos {
    use super::*;
    #[test]
    fn r25_explicit_prefix_key_suppress_altport_domains() {
        for text in [
            "acme:\n  ? #c\n    type\n  : dns\n  domains: [a.example.com]\n",
            "acme:\n  ? &a\n    type\n  : dns\n",
            "acme:\n  ? !!str\n    'type'\n  : dns\n",
            "acme:\n  ?\n    &a\n    type\n  : dns\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "dns", "{text:?}");
        }
        let f = parse_hy2_acme_config("acme:\n  ? &a\n    domains\n  : [a.example.com]\n");
        assert_eq!(f.domain, "a.example.com");
        assert!(hy2_config_altport80(
            "acme:\n  http:\n    ? #c\n      altPort\n    : 80\n"
        ));
        for text in [
            "acme:\n  ?\n    foo: bar\n    type: dns\n  : x\n  domains: [a.example.com]\n",
            "acme:\n  ? foo: bar\n    type: dns\n  : x\n",
            "acme:\n  ?\n    {\n    type: dns\n    }\n  : x\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "", "{text:?}");
        }
        assert!(!hy2_config_altport80(
            "acme:\n  http:\n    ?\n      foo: bar\n      altPort: 80\n    : x\n"
        ));
        for text in [
            "acme:\n  http:\n    altPort: 0_x50\n",
            "acme:\n  http:\n    altPort: 0_b1010000\n",
            "acme:\n  http:\n    altPort: +0_o120\n",
        ] {
            assert!(!hy2_config_altport80(text), "{text:?}");
        }
        for text in [
            "acme:\n  type: dns\n  domains: [ # ]\n    a.example.com]\n",
            "acme:\n  type: dns\n  domains: [ # ,\n    a.example.com]\n",
            "acme:\n  type: dns\n  domains: [#]\n    a.example.com]\n",
        ] {
            assert_eq!(
                parse_hy2_acme_config(text).domain,
                "a.example.com",
                "{text:?}"
            );
        }
    }
}

#[cfg(test)]
mod round26_wallos {
    use super::*;
    #[test]
    fn r26_block_key_suppress_dedent_altport_domains() {
        for text in [
            "acme:\n  ? >-\n    type\n  : dns\n",
            "acme:\n  ? \"ty\\\n    pe\"\n  : dns\n",
            "acme:\n  ?\n    >-\n    type\n  : dns\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "dns", "{text:?}");
        }
        assert!(hy2_config_altport80(
            "acme:\n  http:\n    ? >-\n      altPort\n    : 80\n"
        ));
        for text in [
            "acme:\n  ?\n    {\n  type: dns\n    }\n  : x\n",
            "acme:\n  ? {\ntype: dns\n  }\n  : x\n",
            "acme:\n  ?\n  - foo: bar\n    type: dns\n  : x\n",
            "acme:\n  ?\n    \"foo\n  type: dns\n    \"\n  : x\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "", "{text:?}");
        }
        for text in [
            "acme:\n  http:\n    altPort: 0__x50\n",
            "acme:\n  http:\n    altPort: +0__o120\n",
        ] {
            assert!(!hy2_config_altport80(text), "{text:?}");
        }
        let f = parse_hy2_acme_config("acme:\n  type: dns\n  domains: ['a,b.example.com']\n");
        assert_eq!(f.domain, "a,b.example.com");
        let f = parse_hy2_acme_config("acme:\n  type: dns\n  domains: [\"a].example.com\"]\n");
        assert_eq!(f.domain, "a].example.com");
    }
}

#[cfg(test)]
mod round27_wallos {
    use super::*;
    #[test]
    fn r27_indentless_multi_key_exact_and_domains_lex() {
        let f = parse_hy2_acme_config(
            "acme:\n  ?\n  - foo\n  - bar:\n      type: dns\n  : x\n  domains: [a.example.com]\n",
        );
        assert_eq!(f.challenge, "");
        for text in [
            "acme:\n  ? >\n    type\n  : dns\n",
            "acme:\n  ? |\n    type\n  : dns\n",
            "acme:\n  ? |-\n    type  \n  : dns\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "", "{text:?}");
        }
        let f = parse_hy2_acme_config("acme:\n  ? |2-\n    type\n   #c\n  : dns\n");
        assert_eq!(f.challenge, "dns");
        let f = parse_hy2_acme_config(
            "acme:\n  type: dns\n  domains: [!<tag:example.com,2026:foo> a.example.com]\n",
        );
        assert_eq!(f.domain, "a.example.com");
        let f = parse_hy2_acme_config(
            "acme:\n  type: dns\n  domains: [a'b.example.com, c.example.com]\n",
        );
        assert_eq!(f.domain, "a'b.example.com");
    }
}

#[cfg(test)]
mod round28_wallos {
    use super::*;
    #[test]
    fn r28_shorthand_tag_and_bare_bang() {
        for text in [
            "acme:\n  type: dns\n  domains: [!foo,bar a.example.com]\n",
            "acme:\n  type: dns\n  domains: [!foo]bar a.example.com]\n",
            "acme:\n  type: dns\n  domains: [! a.example.com]\n",
        ] {
            assert_eq!(
                parse_hy2_acme_config(text).domain,
                "a.example.com",
                "{text:?}"
            );
        }
        let f = parse_hy2_acme_config("acme: {type: !foo,bar dns, domains: [a.example.com]}\n");
        assert_eq!(f.challenge, "dns");
        for text in [
            "acme:\n  ? ! |-\n    type\n  : dns\n",
            "acme:\n  ? ! type\n  : dns\n",
            "acme:\n  type: ! dns\n",
        ] {
            assert_eq!(parse_hy2_acme_config(text).challenge, "dns", "{text:?}");
        }
    }
}
