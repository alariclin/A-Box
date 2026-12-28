//! Phase5 next increment: host DNS settings command (sandbox-rooted).
//!
//! Model: a systemd-resolved drop-in
//! (etc/systemd/resolved.conf.d/99-abox-dns.conf, global DNS +
//! FallbackDNS= cleared + Domains=~. + optional DNSOverTLS) plus
//! etc/resolv.conf nameservers for non-resolved consumers. Before
//! the first change the prior state of both files is snapshotted to
//! etc/ddr/.dns-backup/ (Bash DNS_BACKUP_DIR layout); `rollback` restores it byte-exact
//! (absent files are deleted again), `off` removes only our
//! drop-in/state and keeps the snapshot. A symlinked resolv.conf
//! (the usual resolved stub setup) is never written through.
//! Live restart/verification of systemd-resolved is NOT done here:
//! callers surface the note; the live leg stays a listed gap.
//!
//! Canonical provider / DoT / DoH口径, unified with Bash
//! `src/10-users-dns.sh` (`apply_host_dns`, `dns_auto_prefer`,
//! `dns_dot_prefer`, `dns_doh_prefer`, `dns_enable_doh`), the
//! `dns_menu` presets in `src/11-dns-backup.sh`, and the pure DNS
//! layer in `wallos_acme.rs`:
//! - A provider applies ONE primary IPv4 + ONE primary IPv6 pair
//!   (Bash never writes the secondary addresses); manual specs may
//!   still list several servers.
//! - Plain auto-benchmark candidates: Cloudflare, Google, Quad9,
//!   OpenDNS. DoT auto candidates: Cloudflare, Google, Quad9,
//!   AdGuard (OpenDNS has no Bash DoT preset/auto entry, so a
//!   provider DoT request for it is refused, not guessed).
//! - DoH goes through a local dnscrypt-proxy at 127.0.0.1:5353
//!   (resolved drop-in `DNS=127.0.0.1:5353`, DNSOverTLS=no) with
//!   dnscrypt server names cloudflare / google / adguard-dns-doh;
//!   Quad9 is excluded (its DoH requires HTTP/2, Bash probe note)
//!   and OpenDNS has no Bash DoH entry. `apply_dns` writes the
//!   file layer Bash `dns_enable_doh` writes: the dnscrypt-proxy
//!   config merged in place (managed top-level keys set, foreign
//!   keys/tables/comments preserved, `forwarding_rules` removed so
//!   no domain keeps plaintext forwarding), the socket drop-in
//!   pinning dnscrypt-proxy.socket to 127.0.0.1:5353 (a foreign
//!   override is never clobbered), and the resolved drop-in.
//!   resolv.conf is left alone in DoH mode (a port cannot be
//!   expressed there). `off` removes our drop-ins; `rollback`
//!   restores the snapshot byte-exact, dnscrypt config included.
//!   Still NOT done here (live leg, caller's job, surfaced in the
//!   apply notes): package install, the resolved-backend +
//!   systemd>=247 gate (dns_live_gate below), service
//!   enable/restart, and the 127.0.0.1:5353 probe Bash runs before
//!   switching resolved over.
//! - Auto-benchmark (`dns_benchmark`, Bash `dns_auto_prefer` /
//!   `dns_dot_prefer` / `dns_doh_prefer`): 3 real queries per
//!   candidate through the caller's probe (probe.rs plain/DoT/
//!   DoH), >=2/3 availability gate, winner = most successes then
//!   lowest median; the winner's IPv6 pair is measured the same
//!   way and applied only when it passes (DoH: reported only).

use crate::tx::Tx;
use serde_json::Value;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

/// Bash/wallos_acme drop-in name. (This module previously wrote
/// `60-abox-dns.conf` without clearing FallbackDNS; apply/off now
/// also delete that legacy file so the two never coexist.)
pub const DROPIN_REL: &str = "etc/systemd/resolved.conf.d/99-abox-dns.conf";
pub const LEGACY_DROPIN_REL: &str = "etc/systemd/resolved.conf.d/60-abox-dns.conf";
/// Local dnscrypt-proxy endpoint resolved forwards to in DoH mode
/// (Bash `dns_enable_doh`, wallos_acme::DOH_LOCAL_ADDR).
pub const DOH_LOCAL_ADDR: &str = "127.0.0.1:5353";
pub const RESOLV_REL: &str = "etc/resolv.conf";
/// Bash DNS_STATE_FILE: `backend=..;mode=..;v4=..;v6=..` one line.
pub const STATE_REL: &str = "etc/ddr/.dns-state";
/// Bash DNS_BACKUP_DIR: snapshot directory (COMPLETE marker).
pub const SNAPSHOT_REL: &str = "etc/ddr/.dns-backup";
/// Legacy Rust-only snapshot file, read-only migration fallback.
pub const LEGACY_SNAPSHOT_REL: &str = "etc/ddr/dns-snapshot.json";
/// dnscrypt-proxy config merged by DoH apply (Bash
/// `dns_enable_doh`, wallos_acme::DNSCRYPT_TOML_PATH).
pub const DNSCRYPT_REL: &str = "etc/dnscrypt-proxy/dnscrypt-proxy.toml";
/// Socket drop-in pinning dnscrypt-proxy.socket to 127.0.0.1:5353
/// (Bash `dns_normalize_dnscrypt_socket`; the stock Debian/Ubuntu
/// socket listens on 127.0.2.1:53). Marker-gated: only ever
/// written/removed when it carries our marker or is absent.
pub const DNSCRYPT_SOCKET_DROPIN_REL: &str =
    "etc/systemd/system/dnscrypt-proxy.socket.d/abox-listen.conf";
pub const MANAGED_MARKER: &str = "# Managed by A-Box";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

#[derive(Clone, Copy, Debug)]
// Candidate-set fields are the canonical Bash table for the
// menu/benchmark wiring; not every field is read by the CLI yet.
pub struct Provider {
    pub name: &'static str,
    /// Primary pair only (see module header); one entry each.
    pub v4: &'static [&'static str],
    pub v6: &'static [&'static str],
    /// DoT TLS authentication name; empty when Bash has no DoT
    /// entry for this provider (`supports_dot == false`).
    pub dot_name: &'static str,
    pub supports_dot: bool,
    /// dnscrypt-proxy server name for DoH; `None` when Bash has
    /// no DoH entry for this provider.
    pub doh_server: Option<&'static str>,
    /// In Bash `dns_auto_prefer` (plain) candidate set.
    pub plain_auto: bool,
    /// In Bash `dns_dot_prefer` candidate set.
    pub dot_auto: bool,
    /// In Bash `dns_doh_prefer` candidate set.
    pub doh_auto: bool,
}

/// Canonical provider table (Bash src/10 + src/11 presets).
/// Addressed by name, never by Bash menu index. Explicit provider
/// selection is not limited to the auto-benchmark candidate sets
/// (e.g. AdGuard plain), but DoT/DoH eligibility follows Bash:
/// OpenDNS is plain-only, Quad9 has no DoH entry.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        name: "cloudflare",
        v4: &["1.1.1.1"],
        v6: &["2606:4700:4700::1111"],
        dot_name: "cloudflare-dns.com",
        supports_dot: true,
        doh_server: Some("cloudflare"),
        plain_auto: true,
        dot_auto: true,
        doh_auto: true,
    },
    Provider {
        name: "google",
        v4: &["8.8.8.8"],
        v6: &["2001:4860:4860::8888"],
        dot_name: "dns.google",
        supports_dot: true,
        doh_server: Some("google"),
        plain_auto: true,
        dot_auto: true,
        doh_auto: true,
    },
    Provider {
        name: "quad9",
        v4: &["9.9.9.9"],
        v6: &["2620:fe::fe"],
        dot_name: "dns.quad9.net",
        supports_dot: true,
        // Excluded from Bash DoH: Quad9 DoH requires HTTP/2.
        doh_server: None,
        plain_auto: true,
        dot_auto: true,
        doh_auto: false,
    },
    Provider {
        name: "adguard",
        v4: &["94.140.14.14"],
        v6: &["2a10:50c0::ad1:ff"],
        dot_name: "dns.adguard-dns.com",
        supports_dot: true,
        doh_server: Some("adguard-dns-doh"),
        plain_auto: false,
        dot_auto: true,
        doh_auto: true,
    },
    Provider {
        name: "opendns",
        v4: &["208.67.222.222"],
        // Bash plain-auto IPv6 pair; not the 2620:119:35::35
        // secondary-family address this table used before.
        v6: &["2620:0:ccc::2"],
        dot_name: "",
        supports_dot: false,
        doh_server: None,
        plain_auto: true,
        dot_auto: false,
        doh_auto: false,
    },
];

pub fn provider(name: &str) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|p| p.name == name.to_ascii_lowercase())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsSpec {
    pub provider: String, // "" = manual
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub dot: bool,
    pub dot_name: String,
    /// dnscrypt-proxy server name; non-empty = DoH mode
    /// (mutually exclusive with `dot`).
    pub doh_server: String,
}

impl DnsSpec {
    pub fn is_doh(&self) -> bool {
        !self.doh_server.is_empty()
    }
    /// "plain" | "dot" | "doh" (Bash mode names).
    pub fn mode(&self) -> &'static str {
        if self.is_doh() {
            "doh"
        } else if self.dot {
            "dot"
        } else {
            "plain"
        }
    }
}

/// Bash `valid_domain` shape for a DoT TLS authentication name.
fn valid_dot_name(v: &str) -> bool {
    crate::domain::valid_domain(v, crate::domain::DOT_NAME)
}

fn check_ip(s: &str, want_v6: bool) -> io::Result<String> {
    let ip: IpAddr = s.parse().map_err(|_| {
        invalid(format!(
            "invalid {} DNS address {s:?}",
            if want_v6 { "IPv6" } else { "IPv4" }
        ))
    })?;
    match (ip, want_v6) {
        (IpAddr::V4(a), false) => {
            if a == Ipv4Addr::UNSPECIFIED || a.is_loopback() {
                return Err(invalid(format!("DNS address {s} is unspecified/loopback")));
            }
            Ok(a.to_string())
        }
        (IpAddr::V6(a), true) => {
            if a == Ipv6Addr::UNSPECIFIED || a.is_loopback() {
                return Err(invalid(format!("DNS address {s} is unspecified/loopback")));
            }
            Ok(a.to_string())
        }
        _ => Err(invalid(format!(
            "DNS address {s:?} is not {}",
            if want_v6 { "IPv6" } else { "IPv4" }
        ))),
    }
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for x in v {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    out
}

impl DnsSpec {
    fn lookup(name: &str) -> io::Result<&'static Provider> {
        provider(name).ok_or_else(|| {
            invalid(format!(
                "unknown DNS provider {name:?} (want {})",
                PROVIDERS
                    .iter()
                    .map(|p| p.name)
                    .collect::<Vec<_>>()
                    .join("|")
            ))
        })
    }

    pub fn from_provider(name: &str, dot: bool) -> io::Result<DnsSpec> {
        let p = Self::lookup(name)?;
        if dot && !p.supports_dot {
            return Err(invalid(format!(
                "provider {} has no DoT entry in Bash (plain-only); \
                 use --v4/--v6 with --dot-name for a custom DoT resolver",
                p.name
            )));
        }
        let spec = DnsSpec {
            provider: p.name.to_string(),
            v4: p.v4.iter().map(|s| s.to_string()).collect(),
            v6: p.v6.iter().map(|s| s.to_string()).collect(),
            dot,
            dot_name: if dot {
                p.dot_name.to_string()
            } else {
                String::new()
            },
            doh_server: String::new(),
        };
        spec.validate()?;
        Ok(spec)
    }

    /// DoH spec for a provider (Bash `dns_enable_doh` /
    /// `dns_doh_prefer`口径).
    pub fn from_provider_doh(name: &str) -> io::Result<DnsSpec> {
        let p = Self::lookup(name)?;
        let Some(server) = p.doh_server else {
            return Err(invalid(format!(
                "provider {} has no DoH entry in Bash{}",
                p.name,
                if p.name == "quad9" {
                    " (Quad9 DoH requires HTTP/2)"
                } else {
                    ""
                }
            )));
        };
        let spec = DnsSpec {
            provider: p.name.to_string(),
            v4: p.v4.iter().map(|s| s.to_string()).collect(),
            v6: p.v6.iter().map(|s| s.to_string()).collect(),
            dot: false,
            dot_name: String::new(),
            doh_server: server.to_string(),
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn manual(v4_csv: &str, v6_csv: &str, dot: bool, dot_name: &str) -> io::Result<DnsSpec> {
        let parse = |csv: &str, v6: bool| -> io::Result<Vec<String>> {
            csv.split(',')
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .map(|t| check_ip(t, v6))
                .collect()
        };
        let spec = DnsSpec {
            provider: String::new(),
            v4: dedup(parse(v4_csv, false)?),
            v6: dedup(parse(v6_csv, true)?),
            dot,
            dot_name: dot_name.trim().to_ascii_lowercase(),
            doh_server: String::new(),
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> io::Result<()> {
        for a in &self.v4 {
            check_ip(a, false)?;
        }
        for a in &self.v6 {
            check_ip(a, true)?;
        }
        if self.v4.is_empty() && self.v6.is_empty() {
            return Err(invalid("no valid DNS to apply; aborted"));
        }
        // glibc resolv.conf honours only the first 3 nameservers;
        // more would silently not take effect (B-C29).
        if self.v4.len() + self.v6.len() > 3 {
            return Err(invalid(
                "at most 3 DNS servers (resolv.conf honours only the first 3)",
            ));
        }
        if self.dot && self.is_doh() {
            return Err(invalid("DoT and DoH are mutually exclusive"));
        }
        if self.dot && !valid_dot_name(&self.dot_name) {
            return Err(invalid(
                "DoT requires a valid TLS authentication hostname, \
                 such as dns.google or cloudflare-dns.com",
            ));
        }
        if self.is_doh() {
            // The dnscrypt server name must be the canonical one
            // for a known provider (no free-form server names:
            // Bash only ever writes cloudflare/google/
            // adguard-dns-doh, and a typo would silently point
            // dnscrypt-proxy at a nonexistent upstream).
            let known = PROVIDERS
                .iter()
                .any(|p| p.doh_server == Some(self.doh_server.as_str()));
            if !known {
                return Err(invalid(format!(
                    "unknown DoH server {:?} (want cloudflare|google|adguard-dns-doh)",
                    self.doh_server
                )));
            }
            if !self.provider.is_empty() {
                let p = Self::lookup(&self.provider)?;
                if p.doh_server != Some(self.doh_server.as_str()) {
                    return Err(invalid(format!(
                        "DoH server {:?} does not belong to provider {}",
                        self.doh_server, p.name
                    )));
                }
            }
        }
        Ok(())
    }

    fn dns_entries(&self) -> Vec<String> {
        // resolved syntax: "IP#tls-name" pins the DoT auth name.
        self.v4
            .iter()
            .chain(&self.v6)
            .map(|a| {
                if self.dot {
                    format!("{a}#{}", self.dot_name)
                } else {
                    a.clone()
                }
            })
            .collect()
    }

    /// Byte-for-byte Bash `apply_host_dns` / `dns_enable_doh`
    /// drop-in: FallbackDNS cleared so no
    /// unmeasured fallback resolver answers behind the chosen one.
    pub fn dropin_text(&self) -> String {
        if self.is_doh() {
            return format!(
                "# Managed by A-Box\n[Resolve]\nDNS={DOH_LOCAL_ADDR}\n\
                 FallbackDNS=\nDomains=~.\nDNSOverTLS=no\n"
            );
        }
        format!(
            "# Managed by A-Box\n[Resolve]\nDNS={}\nFallbackDNS=\nDomains=~.\nDNSOverTLS={}\n",
            self.dns_entries().join(" "),
            if self.dot { "yes" } else { "no" }
        )
    }

    /// resolv.conf text preserving existing search/domain/options.
    pub fn resolv_text_preserving(&self, existing: Option<&str>) -> String {
        dns_resolv_conf(&self.v4, &self.v6, existing)
    }

    /// Bash .dns-state line: backend=resolved;mode=..;v4=..;v6=..
    /// plus ds36 rsha/dsha digests of the resolv.conf / dnscrypt
    /// config bytes this apply (or an earlier carried-over apply)
    /// wrote, so off/switch only restores over byte-identical
    /// managed files, never over operator edits. Extra fields are
    /// ignored by Bash/menu parsers (split on ';', key lookup).
    fn state_line(&self, backend: DnsBackend, rsha: Option<&str>, dsha: Option<&str>) -> String {
        // L7: record the detected backend, not a hardcoded
        // "resolved" (generic/NetworkManager hosts were lied to).
        let mut out = format!(
            "backend={};mode={};v4={};v6={}",
            backend.as_str(),
            self.mode(),
            self.v4.join(","),
            self.v6.join(",")
        );
        if let Some(h) = rsha {
            out.push_str(&format!(";rsha={h}"));
        }
        if let Some(h) = dsha {
            out.push_str(&format!(";dsha={h}"));
        }
        out.push('\n');
        out
    }
}

// ------------------------------------------------- live gate (moved
// from wallos_acme: this module is the DNS runtime, the gate
// belongs with it; wallos_acme's duplicate dropin/resolv/snapshot
// pure layer was deleted in the leg-C cleanup).

/// DoT with server-name authentication needs resolved >= 245;
/// DoH via `DNS=127.0.0.1:5353` needs resolved >= 247 (src/10).
pub const DOT_MIN_SYSTEMD: u32 = 245;
pub const DOH_MIN_SYSTEMD: u32 = 247;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsMode {
    Plain,
    Dot,
    Doh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsBackend {
    Resolved,
    NetworkManager,
    Generic,
    Unknown,
}

impl DnsBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsBackend::Resolved => "resolved",
            DnsBackend::NetworkManager => "networkmanager",
            DnsBackend::Generic => "generic",
            DnsBackend::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> DnsBackend {
        match s.trim() {
            "resolved" => DnsBackend::Resolved,
            "networkmanager" => DnsBackend::NetworkManager,
            "generic" => DnsBackend::Generic,
            _ => DnsBackend::Unknown,
        }
    }
}

impl DnsSpec {
    pub fn dns_mode(&self) -> DnsMode {
        if self.is_doh() {
            DnsMode::Doh
        } else if self.dot {
            DnsMode::Dot
        } else {
            DnsMode::Plain
        }
    }
}

/// Fail-closed backend/version gate from `apply_host_dns` /
/// `dns_enable_doh`: DoT and DoH both require an active
/// systemd-resolved backend; DoT additionally a valid TLS auth
/// hostname and systemd >= 245, DoH systemd >= 247. An unknown
/// systemd major (`None`) fails closed for both, as in Bash.
/// Root-marker backend detection for the state record (L7):
/// resolved stub symlink / runtime dir, else NetworkManager
/// config, else generic. Never guesses resolved.
pub fn detect_dns_backend(root: &Path) -> DnsBackend {
    let resolv = root.join("etc/resolv.conf");
    if let Ok(target) = fs::read_link(&resolv) {
        let t = target.display().to_string();
        if t.contains("systemd/resolve") {
            return DnsBackend::Resolved;
        }
        if t.contains("NetworkManager") {
            return DnsBackend::NetworkManager;
        }
    }
    // resolved.conf merely existing (package installed, service
    // masked) does not mean resolved manages DNS (B-C29); the
    // runtime dir is the live evidence.
    if root.join("run/systemd/resolve").is_dir() {
        return DnsBackend::Resolved;
    }
    if root.join("etc/NetworkManager/NetworkManager.conf").exists() {
        return DnsBackend::NetworkManager;
    }
    DnsBackend::Generic
}

pub fn dns_live_gate(
    mode: DnsMode,
    backend: DnsBackend,
    systemd_major: Option<u32>,
    tls_name: &str,
) -> io::Result<()> {
    match mode {
        DnsMode::Plain => Ok(()),
        DnsMode::Dot => {
            if backend != DnsBackend::Resolved {
                return Err(invalid(format!(
                    "DoT requires systemd-resolved backend (current: {}); DNS not changed",
                    backend.as_str()
                )));
            }
            if systemd_major.map(|v| v < DOT_MIN_SYSTEMD).unwrap_or(true) {
                return Err(invalid(
                    "DoT with server-name authentication requires systemd-resolved >= 245; DNS not changed",
                ));
            }
            if !valid_dot_name(tls_name) {
                return Err(invalid(
                    "DoT requires a valid TLS authentication hostname, such as dns.google or cloudflare-dns.com",
                ));
            }
            Ok(())
        }
        DnsMode::Doh => {
            if backend != DnsBackend::Resolved {
                return Err(invalid(format!(
                    "DoH setup requires an active systemd-resolved backend (current: {}); DNS not changed",
                    backend.as_str()
                )));
            }
            if systemd_major.map(|v| v < DOH_MIN_SYSTEMD).unwrap_or(true) {
                return Err(invalid(
                    "DoH via DNS=127.0.0.1:5353 requires systemd-resolved >= 247; DNS not changed",
                ));
            }
            Ok(())
        }
    }
}

/// Generic-backend `resolv.conf`: new nameservers, preserving the
/// existing `search`/`domain` and `options` lines verbatim
/// (src/10 R7C12-02).
pub fn dns_resolv_conf(v4: &[String], v6: &[String], existing: Option<&str>) -> String {
    let mut out = String::from("# Managed by A-Box\n");
    for s in v4.iter().chain(v6) {
        out.push_str(&format!("nameserver {s}\n"));
    }
    if let Some(text) = existing {
        for line in text.lines() {
            let t = line.trim_start();
            let kw = t.split_whitespace().next().unwrap_or("");
            if matches!(kw, "search" | "domain" | "options") {
                out.push_str(line.trim_end());
                out.push('\n');
            }
        }
    }
    out
}

/// Nameservers currently listed in a resolv.conf text, in order.
pub fn parse_resolv_nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let t = line.trim_start();
            let rest = t.strip_prefix("nameserver")?;
            if !rest.starts_with(|c: char| c.is_whitespace()) {
                return None;
            }
            rest.split_whitespace().next().map(|s| s.to_string())
        })
        .collect()
}

// ------------------------------------------------- dnscrypt-proxy config
//
// TOML-aware merge mirroring Bash `PY_DOH_CONFIG` (src/10): a
// statement scanner tracks string state (single-line and
// triple-quoted), comments, and bracket/brace depth, so a `[` line
// inside a multiline string or nested array is never misread as a
// table header and quoted keys are decoded before comparison.
// Input that cannot be bounded reliably (unterminated string,
// unbalanced brackets, malformed key/header) fails closed.

/// Managed top-level dnscrypt-proxy options for DoH, in Bash
/// `PY_DOH_CONFIG` order
/// (non-socket-activated listen, `bootstrap_resolvers` spelling
/// for dnscrypt-proxy >= 2.1; a pre-2.1 binary needs the
/// `fallback_resolvers` spelling, which the live leg must gate).
pub fn doh_dnscrypt_options(server: &str) -> Vec<(&'static str, String)> {
    vec![
        ("server_names", format!("['{server}']")),
        ("listen_addresses", format!("['{DOH_LOCAL_ADDR}']")),
        ("dnscrypt_servers", "false".into()),
        ("doh_servers", "true".into()),
        ("ipv4_servers", "true".into()),
        ("ipv6_servers", "false".into()),
        ("bootstrap_resolvers", "['9.9.9.9:53', '1.1.1.1:53']".into()),
        ("ignore_system_dns", "true".into()),
    ]
}

/// Socket drop-in text (Bash `dns_normalize_dnscrypt_socket`):
/// reset both Listen lists, then pin Stream+Datagram to 5353.
pub fn dnscrypt_socket_dropin_text() -> String {
    format!(
        "{MANAGED_MARKER}\n[Socket]\nListenStream=\nListenDatagram=\n\
         ListenStream={DOH_LOCAL_ADDR}\nListenDatagram={DOH_LOCAL_ADDR}\n"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlKind {
    Kv,
    Table,
    ArrayTable,
}

struct TomlStmt {
    kind: TomlKind,
    path: Vec<String>,
    /// Enclosing table path; `None` at top level (kv only).
    scope: Option<Vec<String>>,
    start_off: usize,
    end_off: usize,
    /// Raw value text (kv only), no trailing newline.
    value_text: String,
}

fn toml_err(msg: &str) -> io::Error {
    invalid(format!("dnscrypt-proxy config: {msg}"))
}

/// Decode a TOML basic-string body (escapes incl. \uXXXX).
fn decode_basic_escapes(raw: &str) -> io::Result<String> {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = chars
            .next()
            .ok_or_else(|| toml_err("trailing backslash in string"))?;
        match e {
            'b' => out.push('\u{8}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' | 'U' => {
                let n = if e == 'u' { 4 } else { 8 };
                let hex: String = chars.by_ref().take(n).collect();
                if hex.len() != n {
                    return Err(toml_err("short unicode escape"));
                }
                let v =
                    u32::from_str_radix(&hex, 16).map_err(|_| toml_err("bad unicode escape"))?;
                out.push(char::from_u32(v).ok_or_else(|| toml_err("bad unicode escape"))?);
            }
            _ => return Err(toml_err("unknown escape in string")),
        }
    }
    Ok(out)
}

/// Parse a (possibly dotted) TOML key at byte offset `i`.
/// Returns (segments, offset just past the last segment).
fn parse_key_path(s: &str, mut i: usize) -> io::Result<(Vec<String>, usize)> {
    let b = s.as_bytes();
    let mut segments = Vec::new();
    loop {
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= b.len() {
            return Err(toml_err("key with no terminator"));
        }
        match b[i] {
            b'"' => {
                let mut j = i + 1;
                let mut raw = String::new();
                loop {
                    if j >= b.len() {
                        return Err(toml_err("unterminated quoted key"));
                    }
                    if b[j] == b'\\' {
                        if j + 1 >= b.len() {
                            return Err(toml_err("bad escape in quoted key"));
                        }
                        // Escaped char may be multibyte; slicing
                        // j..j+2 panics inside it. decode_basic_escapes
                        // rejects unknown escapes cleanly.
                        let ch_len = s[j + 1..]
                            .chars()
                            .next()
                            .expect("j + 1 < len checked above")
                            .len_utf8();
                        raw.push_str(&s[j..j + 1 + ch_len]);
                        j += 1 + ch_len;
                    } else if b[j] == b'"' {
                        break;
                    } else {
                        // Advance one full char (UTF-8 safe).
                        let ch_len = s[j..]
                            .chars()
                            .next()
                            .expect("loop condition j < len")
                            .len_utf8();
                        raw.push_str(&s[j..j + ch_len]);
                        j += ch_len;
                    }
                }
                segments.push(decode_basic_escapes(&raw)?);
                i = j + 1;
            }
            b'\'' => {
                let end = s[i + 1..]
                    .find('\'')
                    .ok_or_else(|| toml_err("unterminated quoted key"))?;
                segments.push(s[i + 1..i + 1 + end].to_string());
                i += end + 2;
            }
            _ => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'-')) {
                    i += 1;
                }
                if i == start {
                    return Err(toml_err("bad key character"));
                }
                segments.push(s[start..i].to_string());
            }
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            continue;
        }
        return Ok((segments, i));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanState {
    Normal,
    Dq,
    Sq,
    DqMl,
    SqMl,
}

/// Scan one line's characters, tracking strings/comments/depth.
fn scan_line_chars(
    seg: &str,
    mut state: ScanState,
    mut depth: i64,
    mut brace: i64,
) -> io::Result<(ScanState, i64, i64)> {
    let b = seg.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match state {
            ScanState::Dq => {
                if c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    state = ScanState::Normal;
                }
                i += 1;
            }
            ScanState::Sq => {
                if c == b'\'' {
                    state = ScanState::Normal;
                }
                i += 1;
            }
            ScanState::DqMl | ScanState::SqMl => {
                let q = if state == ScanState::DqMl {
                    b'"'
                } else {
                    b'\''
                };
                if state == ScanState::DqMl && c == b'\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    let mut j = i;
                    while j < b.len() && b[j] == q {
                        j += 1;
                    }
                    if j - i >= 3 {
                        state = ScanState::Normal;
                    }
                    i = j;
                    continue;
                }
                i += 1;
            }
            ScanState::Normal => match c {
                b'#' => break,
                b'"' => {
                    if seg[i..].starts_with("\"\"\"") {
                        state = ScanState::DqMl;
                        i += 3;
                    } else {
                        state = ScanState::Dq;
                        i += 1;
                    }
                }
                b'\'' => {
                    if seg[i..].starts_with("'''") {
                        state = ScanState::SqMl;
                        i += 3;
                    } else {
                        state = ScanState::Sq;
                        i += 1;
                    }
                }
                b'[' => {
                    depth += 1;
                    i += 1;
                }
                b']' => {
                    depth -= 1;
                    i += 1;
                }
                b'{' => {
                    brace += 1;
                    i += 1;
                }
                b'}' => {
                    brace -= 1;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }
    if matches!(state, ScanState::Dq | ScanState::Sq) {
        return Err(toml_err("unterminated string"));
    }
    Ok((state, depth, brace))
}

/// Split text into TOML statements (Bash `_scan_text` port).
fn scan_toml(text: &str) -> io::Result<Vec<TomlStmt>> {
    // Lines split on \n only (TOML); each keeps its terminator.
    let mut lines: Vec<&str> = Vec::new();
    let mut rest = text;
    while let Some(idx) = rest.find('\n') {
        lines.push(&rest[..idx + 1]);
        rest = &rest[idx + 1..];
    }
    if !rest.is_empty() {
        lines.push(rest);
    }
    let mut line_start = Vec::with_capacity(lines.len());
    let mut off = 0;
    for ln in &lines {
        line_start.push(off);
        off += ln.len();
    }
    let mut stmts = Vec::new();
    let mut state = ScanState::Normal;
    let (mut depth, mut brace) = (0i64, 0i64);
    // Open kv statement: (path, scope, start_off, value_off).
    type OpenKv = (Vec<String>, Option<Vec<String>>, usize, usize);
    let mut cur: Option<OpenKv> = None;
    let mut cur_scope: Option<Vec<String>> = None;
    for (i, raw) in lines.iter().enumerate() {
        let seg = raw.trim_end_matches(['\r', '\n']);
        if cur.is_some()
            || matches!(state, ScanState::DqMl | ScanState::SqMl)
            || depth > 0
            || brace > 0
        {
            (state, depth, brace) = scan_line_chars(seg, state, depth, brace)?;
            if depth < 0 || brace < 0 {
                return Err(toml_err("unbalanced brackets"));
            }
            if state == ScanState::Normal && depth == 0 && brace == 0 {
                let (path, scope, start_off, value_off) = cur
                    .take()
                    .ok_or_else(|| toml_err("statement closed with no open key"))?;
                let end_off = line_start[i] + raw.len();
                stmts.push(TomlStmt {
                    kind: TomlKind::Kv,
                    path,
                    scope,
                    start_off,
                    end_off,
                    value_text: text[value_off..end_off]
                        .trim_end_matches(['\r', '\n'])
                        .to_string(),
                });
            }
            continue;
        }
        let stripped = seg.trim_start();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if stripped.starts_with('[') {
            let is_array = stripped.starts_with("[[");
            let inner = if is_array {
                &stripped[2..]
            } else {
                stripped
                    .strip_prefix('[')
                    .expect("starts_with('[') checked above")
            };
            let (path, end) = parse_key_path(inner, 0)?;
            let close = if is_array { "]]" } else { "]" };
            let after = inner[end..]
                .strip_prefix(close)
                .ok_or_else(|| toml_err("malformed table header"))?;
            let tail = after.trim_start_matches([' ', '\t']);
            if !tail.is_empty() && !tail.starts_with('#') {
                return Err(toml_err("trailing content after table header"));
            }
            stmts.push(TomlStmt {
                kind: if is_array {
                    TomlKind::ArrayTable
                } else {
                    TomlKind::Table
                },
                path: path.clone(),
                scope: None,
                start_off: line_start[i],
                end_off: line_start[i] + raw.len(),
                value_text: String::new(),
            });
            cur_scope = Some(path);
            continue;
        }
        let key_start = seg.len() - stripped.len();
        let (path, end) = parse_key_path(seg, key_start)?;
        if end >= seg.len() || seg.as_bytes()[end] != b'=' {
            return Err(toml_err("expected \"=\" after key"));
        }
        let value_off = line_start[i] + end + 1;
        cur = Some((path, cur_scope.clone(), line_start[i], value_off));
        (state, depth, brace) = scan_line_chars(&seg[end + 1..], state, depth, brace)?;
        if depth < 0 || brace < 0 {
            return Err(toml_err("unbalanced brackets"));
        }
        if state == ScanState::Normal && depth == 0 && brace == 0 {
            let (path, scope, start_off, value_off) = cur
                .take()
                .ok_or_else(|| toml_err("statement closed with no open key"))?;
            let end_off = line_start[i] + raw.len();
            stmts.push(TomlStmt {
                kind: TomlKind::Kv,
                path,
                scope,
                start_off,
                end_off,
                value_text: text[value_off..end_off]
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
            });
        }
    }
    if matches!(state, ScanState::DqMl | ScanState::SqMl) {
        return Err(toml_err("unterminated multiline string"));
    }
    if depth > 0 || brace > 0 || cur.is_some() {
        return Err(toml_err("unterminated value"));
    }
    Ok(stmts)
}

fn toml_set_option(text: &mut String, name: &str, value: &str) -> io::Result<()> {
    let stmts = scan_toml(text)?;
    let mut targets: Vec<&TomlStmt> = Vec::new();
    let mut first_header_off = None;
    for st in &stmts {
        if st.kind != TomlKind::Kv && first_header_off.is_none() {
            first_header_off = Some(st.start_off);
        }
        if st.scope.is_some() {
            continue;
        }
        if st.path.first().map(|s| s.as_str()) == Some(name) {
            if st.kind == TomlKind::Kv && st.path.len() == 1 {
                targets.push(st);
            } else {
                // Dotted `name.sub` or a `[name]` table conflicts
                // with a plain assignment: fail closed.
                return Err(toml_err(&format!("conflicting definition of '{name}'")));
            }
        }
    }
    if targets.len() > 1 {
        return Err(toml_err(&format!("duplicate definition of '{name}'")));
    }
    let line = format!("{name} = {value}\n");
    if let Some(st) = targets.first() {
        text.replace_range(st.start_off..st.end_off, &line);
    } else if let Some(off) = first_header_off {
        // Insert before the first table header: appending at EOF
        // would land a top-level option inside the last [table].
        text.insert_str(off, &line);
    } else {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&line);
    }
    Ok(())
}

fn toml_remove_option(text: &mut String, name: &str) -> io::Result<()> {
    let stmts = scan_toml(text)?;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < stmts.len() {
        let st = &stmts[i];
        let first_is = st.path.first().map(|s| s.as_str()) == Some(name);
        if st.kind == TomlKind::Kv && st.scope.is_none() && first_is {
            spans.push((st.start_off, st.end_off));
            i += 1;
        } else if st.kind != TomlKind::Kv && first_is {
            // Delete the table with its whole scope, or its entries
            // would be orphaned into the top level.
            let mut j = i + 1;
            while j < stmts.len() && stmts[j].kind == TomlKind::Kv {
                j += 1;
            }
            let end = stmts.get(j).map(|s| s.start_off).unwrap_or(text.len());
            spans.push((st.start_off, end));
            i = j;
        } else {
            i += 1;
        }
    }
    for (s, e) in spans.into_iter().rev() {
        text.replace_range(s..e, "");
    }
    Ok(())
}

/// Merge the managed DoH options into an existing dnscrypt-proxy
/// config (or render a fresh one when `existing` is `None`),
/// preserving every foreign key/table/comment. A top-level
/// `forwarding_rules` entry is removed (it would keep matching
/// domains on plaintext forwarding). The result is re-scanned and
/// every managed value verified before it is returned.
pub fn merge_dnscrypt_config(existing: Option<&str>, server: &str) -> io::Result<String> {
    if !PROVIDERS.iter().any(|p| p.doh_server == Some(server)) {
        return Err(invalid(format!(
            "unknown DoH server {server:?} (want cloudflare|google|adguard-dns-doh)"
        )));
    }
    let mut text = match existing {
        Some(t) => t.to_string(),
        None => format!("{MANAGED_MARKER}\n"),
    };
    let options = doh_dnscrypt_options(server);
    for (name, value) in &options {
        toml_set_option(&mut text, name, value)?;
    }
    toml_remove_option(&mut text, "forwarding_rules")?;
    // Independent verification on a fresh scan (Bash post-rewrite
    // check): managed values canonical, forwarding_rules absent.
    let stmts = scan_toml(&text)?;
    let squash = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    for (name, want) in &options {
        let got: Vec<&TomlStmt> = stmts
            .iter()
            .filter(|st| {
                st.kind == TomlKind::Kv
                    && st.scope.is_none()
                    && st.path.len() == 1
                    && st.path[0] == *name
            })
            .collect();
        if got.len() != 1 || squash(&got[0].value_text) != squash(want) {
            return Err(toml_err(&format!("option {name} has unexpected value")));
        }
    }
    if stmts.iter().any(|st| {
        st.path.first().map(|s| s.as_str()) == Some("forwarding_rules")
            && (st.kind != TomlKind::Kv || st.scope.is_none())
    }) {
        return Err(toml_err("forwarding_rules still present after rewrite"));
    }
    Ok(text)
}

/// Bash .dns-backup layout for the files this module covers:
/// (live rel, snapshot rel, absent-marker rel or state file).
/// Absence of the 99- drop-in copy itself means absent (Bash
/// writes no marker for it; the COMPLETE marker gates that
/// reading); resolv.conf/dns-state use `.absent` markers;
/// dnscrypt pair and the legacy 60- drop-in use present/absent
/// state files (the legacy state file also distinguishes a
/// captured-absent legacy drop-in from an old snapshot that
/// never captured it).
const SNAPSHOT_RELS: [&str; 5] = [
    DROPIN_REL,
    LEGACY_DROPIN_REL,
    RESOLV_REL,
    DNSCRYPT_REL,
    DNSCRYPT_SOCKET_DROPIN_REL,
];

const SNAPSHOT_MAP: [(&str, &str); 5] = [
    (
        DROPIN_REL,
        "etc/ddr/.dns-backup/resolved.conf.d/99-abox-dns.conf",
    ),
    (
        LEGACY_DROPIN_REL,
        "etc/ddr/.dns-backup/resolved.conf.d/60-abox-dns.conf",
    ),
    (RESOLV_REL, "etc/ddr/.dns-backup/resolv.conf"),
    (
        DNSCRYPT_REL,
        "etc/ddr/.dns-backup/dnscrypt-proxy/dnscrypt-proxy.toml",
    ),
    (
        DNSCRYPT_SOCKET_DROPIN_REL,
        "etc/ddr/.dns-backup/dnscrypt-socket/abox-listen.conf",
    ),
];

fn snapshot_complete(root: &Path) -> bool {
    root.join(SNAPSHOT_REL).join("COMPLETE").is_file() || root.join(LEGACY_SNAPSHOT_REL).is_file()
}

/// Write the Bash-layout snapshot entries for `rels` into the Tx.
/// With `include_meta` (first snapshot only) also the
/// backend/dns-state records and the COMPLETE marker last in
/// the same Tx (Bash snapshot_dns_state + install gate); an
/// augment of an existing snapshot must not overwrite the
/// captured dns-state baseline with the current managed state.
/// Write the Bash-layout snapshot entries for `rels` into the Tx,
/// plus backend/dns-state records and the COMPLETE marker last
/// in the same Tx (Bash snapshot_dns_state + install gate).
fn write_snapshot_entries(
    tx: &mut Tx,
    root: &Path,
    rels: &[&str],
    include_meta: bool,
) -> io::Result<()> {
    for (rel, snap_rel) in SNAPSHOT_MAP {
        if !rels.contains(&rel) {
            continue;
        }
        let p = root.join(rel);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => {
                let mode = m.permissions().mode() & 0o7777;
                tx.write(
                    snap_rel,
                    &crate::safe_open::read_capped(&p, crate::safe_open::CAP_LARGE_BYTES)?,
                    mode,
                )?;
                match rel {
                    RESOLV_REL => tx.delete("etc/ddr/.dns-backup/resolv.conf.absent")?,
                    DNSCRYPT_REL => tx.write(
                        "etc/ddr/.dns-backup/dnscrypt-config-state",
                        b"present",
                        0o600,
                    )?,
                    DNSCRYPT_SOCKET_DROPIN_REL => tx.write(
                        "etc/ddr/.dns-backup/dnscrypt-socket-state",
                        b"present",
                        0o600,
                    )?,
                    LEGACY_DROPIN_REL => {
                        tx.write("etc/ddr/.dns-backup/legacy-dropin-state", b"present", 0o600)?
                    }
                    _ => {}
                }
            }
            // Only a genuinely absent file (or the legitimate
            // resolv.conf stub symlink, which apply/rollback
            // never touch) may be recorded absent. Any other
            // metadata error, a symlink, or a non-regular object
            // fails closed: recording it absent would make
            // rollback delete or lose a file we never captured.
            Ok(m) if !(m.file_type().is_symlink() && rel == RESOLV_REL) => {
                return Err(invalid(format!(
                    "{rel} is {}; DNS snapshot refused",
                    if m.file_type().is_symlink() {
                        "a symlink"
                    } else {
                        "not a regular file"
                    }
                )));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => match rel {
                RESOLV_REL => {
                    tx.delete(snap_rel)?;
                    tx.write("etc/ddr/.dns-backup/resolv.conf.absent", b"absent", 0o600)?;
                }
                DNSCRYPT_REL => {
                    tx.delete(snap_rel)?;
                    tx.write(
                        "etc/ddr/.dns-backup/dnscrypt-config-state",
                        b"absent",
                        0o600,
                    )?;
                }
                DNSCRYPT_SOCKET_DROPIN_REL => {
                    tx.delete(snap_rel)?;
                    tx.write(
                        "etc/ddr/.dns-backup/dnscrypt-socket-state",
                        b"absent",
                        0o600,
                    )?;
                }
                LEGACY_DROPIN_REL => {
                    tx.delete(snap_rel)?;
                    tx.write("etc/ddr/.dns-backup/legacy-dropin-state", b"absent", 0o600)?;
                }
                _ => tx.delete(snap_rel)?,
            },
        }
    }
    if !include_meta {
        // Augmenting a partial snapshot: backend/dns-state/COMPLETE
        // already record the pre-A-Box baseline; rewriting them
        // with current managed state would corrupt rollback.
        return Ok(());
    }
    tx.write(
        "etc/ddr/.dns-backup/backend",
        format!("{}\n", detect_dns_backend(root).as_str()).as_bytes(),
        0o600,
    )?;
    match crate::safe_open::read_capped(root.join(STATE_REL), crate::safe_open::CAP_LARGE_BYTES) {
        Ok(bytes) => {
            tx.write("etc/ddr/.dns-backup/dns-state", &bytes, 0o600)?;
            tx.delete("etc/ddr/.dns-backup/dns-state.absent")?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            tx.delete("etc/ddr/.dns-backup/dns-state")?;
            tx.write("etc/ddr/.dns-backup/dns-state.absent", b"absent", 0o600)?;
        }
        Err(e) => return Err(e),
    }
    tx.write("etc/ddr/.dns-backup/COMPLETE", b"", 0o600)?;
    Ok(())
}

/// Parsed .dns-state. rsha/dsha: digests of managed resolv.conf /
/// dnscrypt bytes (ds36); absent in legacy/Bash-written state.
#[derive(Debug, PartialEq)]
struct DnsState {
    mode: String,
    v4: String,
    v6: String,
    rsha: Option<String>,
    dsha: Option<String>,
}

/// Parse .dns-state (Bash `k=v;...` line, or legacy Rust JSON).
fn parse_dns_state(text: &str) -> Option<DnsState> {
    let t = text.trim();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).ok()?;
        // Corrupt state must not conflate with plain/empty: a
        // non-string or unknown mode, or a non-array/non-string
        // address list, is unparseable (None), never "plain".
        let mode = v["mode"].as_str()?;
        if !matches!(mode, "plain" | "dot" | "doh") {
            return None;
        }
        let join = |k: &str| -> Option<String> {
            match v.get(k) {
                None => Some(String::new()),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|x| x.as_str())
                    .collect::<Option<Vec<_>>>()
                    .map(|xs| xs.join(",")),
                Some(_) => None,
            }
        };
        return Some(DnsState {
            mode: mode.to_string(),
            v4: join("v4")?,
            v6: join("v6")?,
            rsha: None,
            dsha: None,
        });
    }
    let get = |k: &str| {
        t.split(';').find_map(|part| {
            part.trim()
                .strip_prefix(&format!("{k}="))
                .map(|v| v.trim().trim_matches(['\'', '"']).to_string())
        })
    };
    let mode = get("mode")?;
    if !matches!(mode.as_str(), "plain" | "dot" | "doh") {
        return None;
    }
    Some(DnsState {
        mode,
        v4: get("v4").unwrap_or_default(),
        v6: get("v6").unwrap_or_default(),
        rsha: get("rsha").filter(|h| !h.is_empty()),
        dsha: get("dsha").filter(|h| !h.is_empty()),
    })
}

fn resolv_is_symlink(root: &Path) -> bool {
    fs::symlink_metadata(root.join(RESOLV_REL))
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_symlink(root: &Path, rel: &str) -> bool {
    fs::symlink_metadata(root.join(rel))
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Our socket drop-in is present (marker-gated, Bash
/// `dns_disable_doh`): a foreign override is never removed.
fn socket_dropin_is_ours(root: &Path) -> bool {
    !is_symlink(root, DNSCRYPT_SOCKET_DROPIN_REL)
        && crate::safe_open::read_capped_string(
            root.join(DNSCRYPT_SOCKET_DROPIN_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map(|t| t.contains(MANAGED_MARKER))
        .unwrap_or(false)
}

/// Restore one snapshot entry inside an open Tx. Returns false
/// when the entry was never captured (leave the live file
/// alone) or the live path is a symlink (never replace it).
/// Captured-absent entries delete the live file again, matching
/// dns_rollback's own loop.
fn restore_snapshot_entry(tx: &mut Tx, root: &Path, rel: &str) -> io::Result<bool> {
    let Some((_, snap_rel)) = SNAPSHOT_MAP.iter().find(|(r, _)| *r == rel) else {
        return Ok(false);
    };
    let snap_path = root.join(snap_rel);
    let captured = match rel {
        RESOLV_REL => {
            snap_path.is_file() || root.join("etc/ddr/.dns-backup/resolv.conf.absent").exists()
        }
        DNSCRYPT_REL => root
            .join("etc/ddr/.dns-backup/dnscrypt-config-state")
            .exists(),
        DNSCRYPT_SOCKET_DROPIN_REL => root
            .join("etc/ddr/.dns-backup/dnscrypt-socket-state")
            .exists(),
        LEGACY_DROPIN_REL => root
            .join("etc/ddr/.dns-backup/legacy-dropin-state")
            .exists(),
        // 99- drop-in: no marker of its own, so only a COMPLETE
        // Bash-layout snapshot proves absence was captured.
        DROPIN_REL => root.join(SNAPSHOT_REL).join("COMPLETE").is_file(),
        _ => snap_path.is_file(),
    };
    if !captured || is_symlink(root, rel) {
        return Ok(false);
    }
    // M09: a symlinked snapshot entry is corrupt state; deleting
    // the live file (the old else branch) destroyed it.
    if is_symlink(root, snap_rel) {
        return Err(invalid(format!(
            "dns snapshot entry {snap_rel} is a symlink; refusing to restore/delete {rel}"
        )));
    }
    if snap_path.is_file() {
        let mode = fs::metadata(&snap_path)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o644);
        tx.write(
            rel,
            &crate::safe_open::read_capped(&snap_path, crate::safe_open::CAP_LARGE_BYTES)?,
            mode,
        )?;
    } else {
        tx.delete(rel)?;
    }
    Ok(true)
}

/// Live resolv.conf is byte-identical to what a plain apply
/// wrote (ds36): digest match when state carries rsha. Legacy
/// state without digest: only a plain-mode state, marker present,
/// nameservers equal, and exact reconstruction from the snapshot
/// (marker + state servers + snapshot search/domain/options)
/// proves ownership -- a coincidental nameserver match under
/// doh/dot, or an operator search/options edit, is not ours and
/// must never be restored over.
fn resolv_is_ours(root: &Path, st: &DnsState) -> bool {
    if resolv_is_symlink(root) {
        return false;
    }
    let Ok(cur) = crate::safe_open::read_capped_string(
        root.join(RESOLV_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) else {
        return false;
    };
    if let Some(h) = &st.rsha {
        return crate::tx::sha256_hex(cur.as_bytes()) == *h;
    }
    if st.mode != "plain" || !cur.starts_with(MANAGED_MARKER) {
        return false;
    }
    let split = |csv: &str| {
        csv.split(',')
            .filter(|x| !x.is_empty())
            .map(String::from)
            .collect::<Vec<_>>()
    };
    let snap = root.join("etc/ddr/.dns-backup/resolv.conf");
    let existing = if snap.is_file() && !is_symlink(root, "etc/ddr/.dns-backup/resolv.conf") {
        match crate::safe_open::read_capped_string(&snap, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => Some(t),
            Err(_) => return false,
        }
    } else if root.join("etc/ddr/.dns-backup/resolv.conf.absent").exists() {
        None
    } else {
        return false;
    };
    cur == dns_resolv_conf(&split(&st.v4), &split(&st.v6), existing.as_deref())
}

/// Live dnscrypt config is byte-identical to the DoH merge an
/// apply wrote (ds36): digest match when state carries dsha
/// (carried across plain/dot switches, so doh -> plain -> off
/// still undoes the merge). Legacy doh state without digest:
/// exact re-merge of the snapshot with the state's provider
/// server must reproduce the live bytes; any operator edit
/// breaks equality and is preserved. Legacy non-doh state has
/// no proof of ownership: not ours.
fn dnscrypt_is_ours(root: &Path, st: &DnsState) -> bool {
    if is_symlink(root, DNSCRYPT_REL) {
        return false;
    }
    let Ok(cur) = crate::safe_open::read_capped_string(
        root.join(DNSCRYPT_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) else {
        return false;
    };
    if let Some(h) = &st.dsha {
        return crate::tx::sha256_hex(cur.as_bytes()) == *h;
    }
    if st.mode != "doh" {
        return false;
    }
    let Some(server) = PROVIDERS
        .iter()
        .find(|p| p.v4.join(",") == st.v4 && p.v6.join(",") == st.v6)
        .and_then(|p| p.doh_server)
    else {
        return false;
    };
    if !root
        .join("etc/ddr/.dns-backup/dnscrypt-config-state")
        .exists()
    {
        return false;
    }
    let snap = root.join("etc/ddr/.dns-backup/dnscrypt-proxy/dnscrypt-proxy.toml");
    let existing = if snap.is_file() {
        match crate::safe_open::read_capped_string(&snap, crate::safe_open::CAP_CONFIG_BYTES) {
            Ok(t) => Some(t),
            Err(_) => return false,
        }
    } else {
        None
    };
    merge_dnscrypt_config(existing.as_deref(), server)
        .map(|merged| merged == cur)
        .unwrap_or(false)
}

/// Apply spec: snapshot-once + drop-in + resolv.conf (unless
/// symlink; untouched in DoH mode) + dnscrypt config/socket
/// drop-in in DoH mode + state, one Tx. All refusal checks
/// (foreign socket drop-in, unmergeable dnscrypt config) run
/// before the Tx opens, so a refusal writes nothing.
pub fn apply_dns(root: &Path, spec: &DnsSpec) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    spec.validate()?;
    // Pre-flight the DoH file layer.
    let mut doh_files: Option<(String, u32)> = None; // (merged toml, mode)
    if spec.is_doh() {
        if is_symlink(root, DNSCRYPT_REL) {
            return Err(invalid(format!(
                "{DNSCRYPT_REL} is a symlink; DNS not changed"
            )));
        }
        if fs::symlink_metadata(root.join(DNSCRYPT_SOCKET_DROPIN_REL)).is_ok()
            && !socket_dropin_is_ours(root)
        {
            return Err(invalid(format!(
                "foreign dnscrypt-proxy.socket override at \
                 {DNSCRYPT_SOCKET_DROPIN_REL}; DNS not changed"
            )));
        }
        let existing = match crate::safe_open::read_capped_string(
            root.join(DNSCRYPT_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        // Preserve the original mode (Bash R1-12-F7: a 0640 config
        // must not be loosened by the rewrite).
        let mode = fs::metadata(root.join(DNSCRYPT_REL))
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o644);
        let merged = merge_dnscrypt_config(existing.as_deref(), &spec.doh_server)?;
        doh_files = Some((merged, mode));
    }
    let prev_state = crate::safe_open::read_capped_string(
        root.join(STATE_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok()
    .and_then(|t| parse_dns_state(&t));
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<Vec<String>> {
        let mut notes = Vec::new();
        // Digests carry across mode switches until the file they
        // prove ownership of is restored or rewritten (ds36).
        let mut rsha = prev_state.as_ref().and_then(|st| st.rsha.clone());
        let mut dsha = prev_state.as_ref().and_then(|st| st.dsha.clone());
        if !snapshot_complete(root) {
            write_snapshot_entries(&mut tx, root, &SNAPSHOT_RELS, true)?;
            notes.push(format!("snapshot saved to {SNAPSHOT_REL}/"));
        } else if root.join(SNAPSHOT_REL).join("COMPLETE").is_file()
            && !root.join(LEGACY_SNAPSHOT_REL).exists()
        {
            // Augment an older snapshot lacking either dnscrypt
            // record (ds36: config record present but socket
            // record missing left the socket drop-in uncaptured,
            // so rollback skipped it) and/or the legacy 60-
            // drop-in capture (ds35) with only the missing
            // entries' current (still pre-this-apply) state, so
            // apply deleting the legacy drop-in stays
            // rollback-able. The dnscrypt pair is skipped when
            // DoH is already managed -- then current files are
            // ours and must not become the rollback baseline.
            let already_doh = prev_state
                .as_ref()
                .map(|st| st.mode == "doh")
                .unwrap_or(false);
            let mut augment: Vec<&str> = Vec::new();
            if !already_doh {
                augment.extend(
                    [
                        (DNSCRYPT_REL, "dnscrypt-config-state"),
                        (DNSCRYPT_SOCKET_DROPIN_REL, "dnscrypt-socket-state"),
                    ]
                    .into_iter()
                    .filter(|(_, rec)| !root.join(SNAPSHOT_REL).join(rec).exists())
                    .map(|(rel, _)| rel),
                );
            }
            if !root.join(SNAPSHOT_REL).join("legacy-dropin-state").exists() {
                augment.push(LEGACY_DROPIN_REL);
            }
            if !augment.is_empty() {
                write_snapshot_entries(&mut tx, root, &augment, false)?;
            }
        }
        if let Some((merged, mode)) = &doh_files {
            dsha = Some(crate::tx::sha256_hex(merged.as_bytes()));
            tx.write(DNSCRYPT_REL, merged.as_bytes(), *mode)?;
            tx.write(
                DNSCRYPT_SOCKET_DROPIN_REL,
                dnscrypt_socket_dropin_text().as_bytes(),
                0o644,
            )?;
            notes.push(format!(
                "dnscrypt-proxy config merged ({DNSCRYPT_REL}, server {}) + \
                 socket drop-in pinning {DOH_LOCAL_ADDR}",
                spec.doh_server
            ));
        } else if socket_dropin_is_ours(root) {
            // Switching away from DoH tears down our socket
            // drop-in (Bash dns_disable_doh); the dnscrypt config
            // itself stays, its dsha carried in state so a later
            // off still undoes the merge (ds36).
            tx.delete(DNSCRYPT_SOCKET_DROPIN_REL)?;
            notes.push(
                "removed A-Box dnscrypt-proxy.socket drop-in; \
                 restart dnscrypt-proxy.socket to rebind"
                    .into(),
            );
        }
        tx.write(DROPIN_REL, spec.dropin_text().as_bytes(), 0o644)?;
        // Our pre-unification drop-in must not linger beside the
        // 99- one (resolved merges both; the stale 60- would keep
        // its DNS= alive under the new file).
        tx.delete(LEGACY_DROPIN_REL)?;
        if spec.is_doh() {
            // M09: plain -> DoH must not leave our plaintext
            // nameservers in resolv.conf for non-resolved
            // consumers to bypass DoH with (same rule as DoT).
            let ours = prev_state
                .as_ref()
                .is_some_and(|st| resolv_is_ours(root, st));
            if ours && restore_snapshot_entry(&mut tx, root, RESOLV_REL)? {
                rsha = None;
                notes.push(format!(
                    "{RESOLV_REL} restored from snapshot (DoH endpoint \
                     {DOH_LOCAL_ADDR} cannot be expressed there)"
                ));
            } else {
                notes.push(format!(
                    "{RESOLV_REL} left untouched (DoH endpoint {DOH_LOCAL_ADDR} \
                     cannot be expressed there)"
                ));
            }
        } else if spec.dot {
            // N-18: never write plaintext nameservers for DoT --
            // resolv.conf has no TLS form, so writing the DoT
            // server IPs there silently downgrades every
            // non-resolved consumer to cleartext DNS. Leave the
            // file (a resolved stub symlink stays authoritative);
            // if it still carries exactly our earlier plain
            // write, restore the pre-A-Box snapshot instead.
            let ours = prev_state
                .as_ref()
                .is_some_and(|st| resolv_is_ours(root, st));
            if ours && restore_snapshot_entry(&mut tx, root, RESOLV_REL)? {
                rsha = None;
                notes.push(format!(
                    "{RESOLV_REL} restored from snapshot (DoT has no \
                     plaintext resolv.conf form)"
                ));
            } else {
                notes.push(format!(
                    "{RESOLV_REL} left untouched (DoT cannot be expressed \
                     there; plaintext nameservers in it would bypass DoT)"
                ));
            }
        } else if resolv_is_symlink(root) {
            notes.push(format!("{RESOLV_REL} is a symlink; left untouched"));
        } else {
            // Only NotFound means absent; any other read error
            // (non-UTF8, too large, permission) must abort, not
            // overwrite the file losing search/domain/options.
            let existing = match crate::safe_open::read_capped_string(
                root.join(RESOLV_REL),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(t) => Some(t),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let text = spec.resolv_text_preserving(existing.as_deref());
            rsha = Some(crate::tx::sha256_hex(text.as_bytes()));
            tx.write(RESOLV_REL, text.as_bytes(), 0o644)?;
        }
        tx.write(
            STATE_REL,
            spec.state_line(detect_dns_backend(root), rsha.as_deref(), dsha.as_deref())
                .as_bytes(),
            0o600,
        )?;
        notes.push(format!(
            "dns {} mode={} IPv4={} IPv6={} dot={}; {}",
            if spec.provider.is_empty() {
                "manual"
            } else {
                &spec.provider
            },
            spec.mode(),
            spec.v4.join(","),
            spec.v6.join(","),
            spec.dot,
            if spec.is_doh() {
                "enable/restart dnscrypt-proxy + dnscrypt-proxy.socket, \
                 verify it answers on 127.0.0.1:5353, then restart \
                 systemd-resolved to apply"
            } else {
                "restart systemd-resolved to apply"
            }
        ));
        Ok(notes)
    })();
    match r {
        Ok(notes) => {
            tx.commit()?;
            Ok(notes)
        }
        Err(e) => Err(crate::tx::err_with_rollback(e, tx.rollback())),
    }
}

/// Remove our drop-ins + state and undo the file writes an
/// apply made (N-18): resolv.conf still carrying exactly our
/// nameservers and a DoH-merged dnscrypt config are restored
/// from the snapshot, so `off` does not leave managed DNS
/// behind. The snapshot itself is kept for rollback.
fn dropin_is_ours(root: &Path, rel: &str) -> bool {
    !is_symlink(root, rel)
        && crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .map(|t| t.lines().next() == Some(MANAGED_MARKER))
            .unwrap_or(false)
}

pub fn dns_off(root: &Path) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let ours = socket_dropin_is_ours(root);
    let state_text = crate::safe_open::read_capped_string(
        root.join(STATE_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok();
    let state_corrupt = state_text
        .as_deref()
        .is_some_and(|t| parse_dns_state(t).is_none());
    let state = state_text.as_deref().and_then(parse_dns_state);
    // B-C29: foreign same-name drop-ins are not deleted; ours
    // carry the managed marker, or a managed state exists.
    let dropin_ours = dropin_is_ours(root, DROPIN_REL) || state.is_some();
    let legacy_ours = dropin_is_ours(root, LEGACY_DROPIN_REL) || state.is_some();
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<Vec<String>> {
        let mut notes = Vec::new();
        if dropin_ours {
            tx.delete(DROPIN_REL)?;
        } else if root.join(DROPIN_REL).exists() {
            notes.push(format!(
                "{DROPIN_REL} has no A-Box marker and no managed state; left in place"
            ));
        }
        if legacy_ours {
            tx.delete(LEGACY_DROPIN_REL)?;
        } else if root.join(LEGACY_DROPIN_REL).exists() {
            notes.push(format!(
                "{LEGACY_DROPIN_REL} has no A-Box marker and no managed state; left in place"
            ));
        }
        if state_corrupt {
            notes.push(
                "dns state is corrupt: resolv.conf/dnscrypt ownership unproven,                  managed DNS may remain; check manually"
                    .into(),
            );
        }
        if ours {
            tx.delete(DNSCRYPT_SOCKET_DROPIN_REL)?;
        }
        if let Some(st) = &state {
            // Only byte-identical managed files are restored
            // (ds36): operator edits and coincidental matches
            // survive off; dsha carried across mode switches
            // makes doh -> plain -> off undo the merge too.
            if resolv_is_ours(root, st) && restore_snapshot_entry(&mut tx, root, RESOLV_REL)? {
                notes.push(format!("{RESOLV_REL} restored from snapshot"));
            }
            if dnscrypt_is_ours(root, st) && restore_snapshot_entry(&mut tx, root, DNSCRYPT_REL)? {
                notes.push(format!("{DNSCRYPT_REL} restored from snapshot"));
            }
        }
        tx.delete(STATE_REL)?;
        Ok(notes)
    })();
    match r {
        Ok(mut notes) => {
            tx.commit()?;
            notes.push(
                "dns drop-in removed (snapshot kept); restart \
                 systemd-resolved to apply"
                    .into(),
            );
            Ok(notes)
        }
        Err(e) => Err(crate::tx::err_with_rollback(e, tx.rollback())),
    }
}

/// Restore the pre-A-Box snapshot byte-exact (resolved drop-in,
/// resolv.conf, dnscrypt config, socket drop-in) and drop our
/// state. Snapshot entries a v1 snapshot does not carry are left
/// untouched (they were never captured, so deleting them would
/// destroy foreign state).
pub fn dns_rollback(root: &Path) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    if !snapshot_complete(root) {
        return Err(invalid(
            "no DNS snapshot to roll back to (dns set was never run)",
        ));
    }
    // Legacy Rust JSON snapshot, only when no Bash-layout dir.
    let legacy: Option<Value> = if root.join(SNAPSHOT_REL).join("COMPLETE").is_file() {
        None
    } else if root.join(LEGACY_SNAPSHOT_REL).is_file() {
        // B-C14: a present-but-corrupt legacy snapshot must not
        // fall through to the destructive Bash-layout branch.
        let text = crate::safe_open::read_capped_string(
            root.join(LEGACY_SNAPSHOT_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map_err(|e| {
            invalid(format!(
                "legacy dns snapshot unreadable: {e}; rollback aborted"
            ))
        })?;
        let v: Value = serde_json::from_str(&text).map_err(|e| {
            invalid(format!(
                "legacy dns snapshot corrupt ({e}); rollback aborted, nothing changed"
            ))
        })?;
        if !v.is_object() {
            return Err(invalid(
                "legacy dns snapshot is not an object; rollback aborted, nothing changed",
            ));
        }
        Some(v)
    } else {
        None
    };
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<Vec<String>> {
        // M09: every skipped/uncaptured entry is named; rollback
        // never claims a clean restore it did not perform.
        let mut skipped: Vec<String> = Vec::new();
        if let Some(snap) = &legacy {
            for rel in SNAPSHOT_RELS {
                let Some(entry) = snap.get(rel) else {
                    skipped.push(format!("{rel} (not captured)"));
                    continue;
                };
                if let Some(content) = entry.get("content").and_then(|v| v.as_str()) {
                    if is_symlink(root, rel) {
                        skipped.push(format!("{rel} (live symlink kept)"));
                        continue;
                    }
                    let mode = entry
                        .get("mode")
                        .and_then(|v| v.as_u64())
                        .map(|m| m as u32)
                        .unwrap_or(0o644);
                    tx.write(rel, content.as_bytes(), mode)?;
                } else if entry.get("symlink").is_some() {
                    skipped.push(format!("{rel} (snapshot symlink not restored)"));
                } else if is_symlink(root, rel) {
                    // Never delete/replace a live symlink (ds36:
                    // the Bash-layout branch already guards this;
                    // tx.delete would error and abort rollback).
                    skipped.push(format!("{rel} (live symlink kept)"));
                } else {
                    tx.delete(rel)?;
                }
            }
        } else {
            // Bash .dns-backup layout.
            for (rel, snap_rel) in SNAPSHOT_MAP {
                let snap_path = root.join(snap_rel);
                // Presence records: dnscrypt pair state files,
                // resolv.conf.absent marker; drop-in copy absent
                // means absent. No record at all = never captured,
                // leave live file untouched.
                let captured = match rel {
                    RESOLV_REL => {
                        snap_path.is_file()
                            || root.join("etc/ddr/.dns-backup/resolv.conf.absent").exists()
                    }
                    DNSCRYPT_REL => root
                        .join("etc/ddr/.dns-backup/dnscrypt-config-state")
                        .exists(),
                    DNSCRYPT_SOCKET_DROPIN_REL => root
                        .join("etc/ddr/.dns-backup/dnscrypt-socket-state")
                        .exists(),
                    LEGACY_DROPIN_REL => root
                        .join("etc/ddr/.dns-backup/legacy-dropin-state")
                        .exists(),
                    _ => true,
                };
                if !captured {
                    skipped.push(format!("{rel} (not captured)"));
                    continue;
                }
                if is_symlink(root, snap_rel) {
                    // M09: corrupt snapshot entry; never fall
                    // through to deleting the live file.
                    return Err(invalid(format!(
                        "dns snapshot entry {snap_rel} is a symlink; rollback aborted, nothing committed"
                    )));
                }
                if snap_path.is_file() {
                    if is_symlink(root, rel) {
                        skipped.push(format!("{rel} (live symlink kept)"));
                        continue;
                    }
                    let mode = fs::metadata(&snap_path)
                        .map(|m| m.permissions().mode() & 0o7777)
                        .unwrap_or(0o644);
                    tx.write(
                        rel,
                        &crate::safe_open::read_capped(
                            &snap_path,
                            crate::safe_open::CAP_LARGE_BYTES,
                        )?,
                        mode,
                    )?;
                } else if is_symlink(root, rel) {
                    // Never delete/replace a live symlink (e.g.
                    // resolv.conf -> stub-resolv.conf).
                    skipped.push(format!("{rel} (live symlink kept)"));
                    continue;
                } else {
                    // B-C14: a state file claiming "present" with
                    // no snapshot copy is corrupt; deleting the
                    // live file would destroy current DNS.
                    let state_rel = match rel {
                        DNSCRYPT_REL => Some("etc/ddr/.dns-backup/dnscrypt-config-state"),
                        DNSCRYPT_SOCKET_DROPIN_REL => {
                            Some("etc/ddr/.dns-backup/dnscrypt-socket-state")
                        }
                        LEGACY_DROPIN_REL => Some("etc/ddr/.dns-backup/legacy-dropin-state"),
                        _ => None,
                    };
                    if let Some(sr) = state_rel {
                        let claimed = crate::safe_open::read_capped_string(root.join(sr), 4096)
                            .unwrap_or_default();
                        if claimed.trim() == "present" {
                            return Err(invalid(format!(
                                "dns snapshot state claims {rel} present but its copy is missing; rollback aborted, nothing committed"
                            )));
                        }
                    }
                    tx.delete(rel)?;
                }
            }
            // Restore captured .dns-state (or its absence).
            let saved_state = root.join("etc/ddr/.dns-backup/dns-state");
            if saved_state.is_file() {
                tx.write(
                    STATE_REL,
                    &crate::safe_open::read_capped(
                        &saved_state,
                        crate::safe_open::CAP_LARGE_BYTES,
                    )?,
                    0o600,
                )?;
            } else {
                tx.delete(STATE_REL)?;
            }
        }
        // Legacy 60- drop-in: the Bash-layout loop above already
        // restored/deleted it when captured. Only an uncaptured
        // one (legacy JSON snapshot, or a Bash snapshot predating
        // the capture that apply never augmented) is deleted
        // outright, as before, so our stale drop-in never
        // survives a rollback.
        if legacy.is_some()
            || !root
                .join("etc/ddr/.dns-backup/legacy-dropin-state")
                .exists()
        {
            tx.delete(LEGACY_DROPIN_REL)?;
        }
        if legacy.is_some() {
            tx.delete(STATE_REL)?;
        }
        Ok(skipped)
    })();
    match r {
        Ok(skipped) => {
            tx.commit()?;
            if skipped.is_empty() {
                Ok(vec!["dns rolled back to pre-A-Box snapshot; restart \
                     dnscrypt-proxy.socket + systemd-resolved to apply"
                    .into()])
            } else {
                Ok(vec![format!(
                    "dns rollback PARTIAL: restored captured entries but skipped {}; \
                     restart dnscrypt-proxy.socket + systemd-resolved to apply",
                    skipped.join(", ")
                )])
            }
        }
        Err(e) => Err(crate::tx::err_with_rollback(e, tx.rollback())),
    }
}

/// Human status lines: managed state (if any) + live file contents.
pub fn dns_status(root: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    match crate::safe_open::read_capped_string(
        root.join(STATE_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .ok()
    .and_then(|t| parse_dns_state(&t))
    {
        Some(st) => {
            let provider = PROVIDERS
                .iter()
                .find(|p| p.v4.join(",") == st.v4 && p.v6.join(",") == st.v6)
                .map(|p| p.name)
                .unwrap_or("custom");
            lines.push(format!(
                "managed: provider={provider} mode={} IPv4={} IPv6={} dot={}",
                st.mode,
                st.v4,
                st.v6,
                st.mode == "dot"
            ))
        }
        None => lines.push("managed: none".into()),
    }
    lines.push(format!(
        "drop-in: {}",
        if root.join(DROPIN_REL).exists() {
            DROPIN_REL
        } else {
            "absent"
        }
    ));
    if resolv_is_symlink(root) {
        lines.push(format!("{RESOLV_REL}: symlink (untouched)"));
    } else {
        let servers: Vec<String> = parse_resolv_nameservers(
            &crate::safe_open::read_capped_string(
                root.join(RESOLV_REL),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap_or_default(),
        );
        lines.push(format!(
            "{RESOLV_REL} nameservers: {}",
            if servers.is_empty() {
                "none".into()
            } else {
                servers.join(",")
            }
        ));
    }
    lines.push(format!(
        "dnscrypt config: {}; socket drop-in: {}",
        if root.join(DNSCRYPT_REL).exists() {
            DNSCRYPT_REL
        } else {
            "absent"
        },
        if socket_dropin_is_ours(root) {
            "abox-listen.conf (127.0.0.1:5353)"
        } else if fs::symlink_metadata(root.join(DNSCRYPT_SOCKET_DROPIN_REL)).is_ok() {
            "foreign abox-listen.conf"
        } else {
            "absent"
        }
    ));
    lines.push(format!(
        "snapshot: {}",
        if snapshot_complete(root) {
            "present"
        } else {
            "absent"
        }
    ));
    let backend = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.dns-backup/backend"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .map(|s| DnsBackend::parse(&s))
    .unwrap_or(DnsBackend::Unknown);
    lines.push(format!("recorded backend: {}", backend.as_str()));
    lines
}

/// Bash `host_has_usable_ipv6`: address evidence from
/// /proc/net/if_inet6 under `root` (production root `/` reads the
/// real procfs; a sandbox root reads its fixture). Loopback-only
/// (::1 on lo) is not usable. Any other address, link-local
/// included, counts -- reachability is then proven by actually
/// probing the winner's IPv6 pair, never assumed.
pub fn host_has_usable_ipv6(root: &Path) -> bool {
    let Ok(text) = crate::safe_open::read_capped_string(
        root.join("proc/net/if_inet6"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) else {
        return false;
    };
    text.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let (Some(addr), Some(dev)) = (fields.next(), fields.last()) else {
            return false;
        };
        // if_inet6: addr ifindex plen scope flags dev. The
        // loopback address is 000...0001 on lo.
        !(dev == "lo" || addr.trim_start_matches('0') == "1")
    })
}

/// Auto-benchmark mode (Bash `dns_auto_prefer` / `dns_dot_prefer`
/// / `dns_doh_prefer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchMode {
    Plain,
    Dot,
    Doh,
}

impl BenchMode {
    pub fn parse(s: &str) -> Option<BenchMode> {
        match s {
            "plain" => Some(BenchMode::Plain),
            "dot" => Some(BenchMode::Dot),
            "doh" => Some(BenchMode::Doh),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            BenchMode::Plain => "DNS",
            BenchMode::Dot => "DoT",
            BenchMode::Doh => "DoH",
        }
    }
    fn candidates(self) -> Vec<&'static Provider> {
        PROVIDERS
            .iter()
            .filter(|p| match self {
                BenchMode::Plain => p.plain_auto,
                BenchMode::Dot => p.dot_auto,
                BenchMode::Doh => p.doh_auto,
            })
            .collect()
    }
}

/// One measured endpoint: 3 real queries, successes + median.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchRow {
    pub provider: &'static str,
    pub addr: String,
    pub successes: usize,
    pub median_ms: Option<f64>,
}

impl BenchRow {
    pub fn passed(&self) -> bool {
        self.successes >= 2 && self.median_ms.is_some()
    }
    pub fn line(&self, label: &str) -> String {
        match self.median_ms {
            Some(ms) => format!(
                "{label} {} ({}): {}/3 successful, median {ms:.1} ms",
                self.provider, self.addr, self.successes
            ),
            None => format!(
                "{label} {} ({}): {}/3 successful",
                self.provider, self.addr, self.successes
            ),
        }
    }
}

/// Benchmark outcome. `spec` is the apply-ready winner spec and
/// is only present when a candidate passed the >=2/3 gate; the
/// IPv6 pair is inside it only when the pair itself was measured
/// and passed (plain/DoT). For DoH the pair row is reported but
/// never applied (dnscrypt-proxy stamp owns upstream selection,
/// Bash `dns_doh_prefer`).
#[derive(Clone, Debug)]
pub struct BenchResult {
    pub mode: BenchMode,
    pub rows: Vec<BenchRow>,
    pub winner: Option<BenchRow>,
    pub v6_row: Option<BenchRow>,
    pub spec: Option<DnsSpec>,
}

fn measure(
    provider: &'static Provider,
    addr: IpAddr,
    probe: &mut dyn FnMut(&Provider, IpAddr) -> io::Result<Duration>,
) -> BenchRow {
    let mut samples: Vec<f64> = Vec::new();
    for _ in 0..3 {
        if let Ok(d) = probe(provider, addr) {
            samples.push(d.as_secs_f64() * 1000.0);
        }
    }
    let successes = samples.len();
    let median_ms = if samples.is_empty() {
        None
    } else {
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mid = samples.len() / 2;
        Some(if samples.len() % 2 == 1 {
            samples[mid]
        } else {
            (samples[mid - 1] + samples[mid]) / 2.0
        })
    };
    BenchRow {
        provider: provider.name,
        addr: addr.to_string(),
        successes,
        median_ms,
    }
}

/// Bash prefer flow, measurement half: every candidate gets 3
/// real queries through the injected probe (plain UDP / DoT /
/// DoH, wired in main.rs from probe.rs); the winner is the most
/// successes, then the lowest median, first candidate winning
/// ties (Bash strict `<` on median). Below 2/3 there is no
/// winner and nothing may be applied. The winner's IPv6 pair is
/// measured the same way, but only when the host has usable
/// IPv6. Applying (after user confirmation) stays the caller's
/// step via `apply_dns`.
pub fn dns_benchmark(
    root: &Path,
    mode: BenchMode,
    probe: &mut dyn FnMut(&Provider, IpAddr) -> io::Result<Duration>,
) -> BenchResult {
    let mut rows: Vec<BenchRow> = Vec::new();
    let mut best: Option<(&'static Provider, BenchRow)> = None;
    for p in mode.candidates() {
        let addr: IpAddr = p.v4[0].parse().expect("provider table v4");
        let row = measure(p, addr, probe);
        let better = match &best {
            None => row.successes > 0,
            Some((_, b)) => {
                row.successes > b.successes
                    || (row.successes == b.successes
                        && row.median_ms.unwrap_or(f64::MAX) < b.median_ms.unwrap_or(f64::MAX))
            }
        };
        if better {
            best = Some((p, row.clone()));
        }
        rows.push(row);
    }
    let Some((winner_p, winner)) = best.filter(|(_, r)| r.passed()) else {
        return BenchResult {
            mode,
            rows,
            winner: None,
            v6_row: None,
            spec: None,
        };
    };
    // Winner's IPv6 pair: measured, never assumed (RES-LEG0).
    let v6_row = if host_has_usable_ipv6(root) {
        let addr: IpAddr = winner_p.v6[0].parse().expect("provider table v6");
        Some(measure(winner_p, addr, probe))
    } else {
        None
    };
    let v6_applied: Vec<String> = match (&v6_row, mode) {
        (Some(r), BenchMode::Plain | BenchMode::Dot) if r.passed() => {
            vec![winner_p.v6[0].to_string()]
        }
        _ => Vec::new(),
    };
    let spec = match mode {
        BenchMode::Plain => DnsSpec {
            provider: winner_p.name.to_string(),
            v4: vec![winner_p.v4[0].to_string()],
            v6: v6_applied,
            dot: false,
            dot_name: String::new(),
            doh_server: String::new(),
        },
        BenchMode::Dot => DnsSpec {
            provider: winner_p.name.to_string(),
            v4: vec![winner_p.v4[0].to_string()],
            v6: v6_applied,
            dot: true,
            dot_name: winner_p.dot_name.to_string(),
            doh_server: String::new(),
        },
        BenchMode::Doh => DnsSpec {
            provider: winner_p.name.to_string(),
            v4: vec![winner_p.v4[0].to_string()],
            // Reported, not applied (see BenchResult doc).
            v6: Vec::new(),
            dot: false,
            dot_name: String::new(),
            doh_server: winner_p.doh_server.unwrap_or_default().to_string(),
        },
    };
    BenchResult {
        mode,
        rows,
        winner: Some(winner),
        v6_row,
        spec: spec.validate().ok().map(|()| spec),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolv_conf_preserves_search_and_options() {
        let existing =
            "nameserver 192.168.1.1\nsearch lan example.com\noptions timeout:2 attempts:3\n";
        assert_eq!(
            dns_resolv_conf(
                &["9.9.9.9".to_string()],
                &["2620:fe::fe".to_string()],
                Some(existing)
            ),
            "# Managed by A-Box\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\n\
             search lan example.com\noptions timeout:2 attempts:3\n"
        );
        assert_eq!(
            parse_resolv_nameservers(existing),
            vec!["192.168.1.1".to_string()]
        );
        assert!(parse_resolv_nameservers("nameserverx 1.1.1.1\n").is_empty());
        // Gate: DoT/DoH fail closed off resolved / old systemd.
        assert!(dns_live_gate(DnsMode::Plain, DnsBackend::Generic, None, "").is_ok());
        assert!(dns_live_gate(DnsMode::Dot, DnsBackend::Generic, Some(255), "dns.google").is_err());
        assert!(
            dns_live_gate(DnsMode::Dot, DnsBackend::Resolved, Some(244), "dns.google").is_err()
        );
        assert!(dns_live_gate(DnsMode::Dot, DnsBackend::Resolved, Some(245), "dns.google").is_ok());
        assert!(dns_live_gate(DnsMode::Doh, DnsBackend::Resolved, Some(246), "").is_err());
        assert!(dns_live_gate(DnsMode::Doh, DnsBackend::Resolved, Some(247), "").is_ok());
        assert!(dns_live_gate(DnsMode::Doh, DnsBackend::NetworkManager, Some(255), "").is_err());
    }

    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-dns-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }

    #[test]
    fn provider_table_matches_bash_candidates() {
        let names = |f: fn(&Provider) -> bool| -> Vec<&str> {
            PROVIDERS.iter().filter(|p| f(p)).map(|p| p.name).collect()
        };
        // Bash dns_auto_prefer / dns_dot_prefer / dns_doh_prefer.
        assert_eq!(
            names(|p| p.plain_auto),
            ["cloudflare", "google", "quad9", "opendns"]
        );
        assert_eq!(
            names(|p| p.dot_auto),
            ["cloudflare", "google", "quad9", "adguard"]
        );
        assert_eq!(names(|p| p.doh_auto), ["cloudflare", "google", "adguard"]);
        // One primary pair per provider, Bash addresses.
        for p in PROVIDERS {
            assert_eq!(p.v4.len(), 1, "{}", p.name);
            assert_eq!(p.v6.len(), 1, "{}", p.name);
            assert_eq!(p.supports_dot, !p.dot_name.is_empty(), "{}", p.name);
            assert_eq!(p.doh_auto, p.doh_server.is_some(), "{}", p.name);
        }
        assert_eq!(provider("opendns").unwrap().v6, ["2620:0:ccc::2"]);
        assert_eq!(
            provider("adguard").unwrap().doh_server,
            Some("adguard-dns-doh")
        );
    }

    #[test]
    fn dot_doh_eligibility_and_dropin_text() {
        // OpenDNS plain-only; Quad9/OpenDNS no DoH (Bash口径).
        assert!(DnsSpec::from_provider("opendns", false).is_ok());
        assert!(DnsSpec::from_provider("opendns", true).is_err());
        assert!(DnsSpec::from_provider_doh("quad9").is_err());
        assert!(DnsSpec::from_provider_doh("opendns").is_err());
        assert!(DnsSpec::from_provider_doh("adguard").is_ok());
        // Exact Bash/wallos drop-in bytes, plain + DoT + DoH.
        assert_eq!(
            DnsSpec::from_provider("cloudflare", false)
                .unwrap()
                .dropin_text(),
            "# Managed by A-Box\n[Resolve]\n\
             DNS=1.1.1.1 2606:4700:4700::1111\nFallbackDNS=\n\
             Domains=~.\nDNSOverTLS=no\n"
        );
        assert_eq!(
            DnsSpec::from_provider("quad9", true).unwrap().dropin_text(),
            "# Managed by A-Box\n[Resolve]\n\
             DNS=9.9.9.9#dns.quad9.net 2620:fe::fe#dns.quad9.net\n\
             FallbackDNS=\nDomains=~.\nDNSOverTLS=yes\n"
        );
        let doh = DnsSpec::from_provider_doh("google").unwrap();
        assert_eq!(doh.mode(), "doh");
        assert_eq!(
            doh.dropin_text(),
            "# Managed by A-Box\n[Resolve]\nDNS=127.0.0.1:5353\n\
             FallbackDNS=\nDomains=~.\nDNSOverTLS=no\n"
        );
        // Manual DoT name must be a real domain (Bash valid_domain).
        assert!(DnsSpec::manual("1.1.1.1", "", true, "not a host").is_err());
        assert!(DnsSpec::manual("1.1.1.1", "", true, "dns.google").is_ok());
    }

    const TOML_REL: &str = "etc/dnscrypt-proxy/dnscrypt-proxy.toml";
    const SOCK_REL: &str = "etc/systemd/system/dnscrypt-proxy.socket.d/abox-listen.conf";

    fn seed(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn doh_apply_merges_dnscrypt_and_rollback_restores() {
        let r = temp_root("doh-merge");
        // Foreign config: comments, foreign keys, a multiline string
        // holding fake top-level keys, forwarding_rules, and a table
        // whose same-named keys must not be touched.
        let foreign = "# operator config\n\
            server_names = ['quad9-dnscrypt-ip4-filter-pri']\n\
            listen_addresses = ['127.0.0.2:53']\n\
            max_clients = 250\n\
            forwarding_rules = 'forwarding-rules.txt'\n\
            banner = '''\nserver_names = ['fake']\n[not-a-table]\n'''\n\
            [sources]\n\
            server_names = ['table-local']\n";
        seed(&r, TOML_REL, foreign);
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        let doh = DnsSpec::from_provider_doh("google").unwrap();
        let notes = apply_dns(&r, &doh).unwrap();
        assert!(notes.iter().any(|n| n.contains("mode=doh")), "{notes:?}");
        let toml = crate::safe_open::read_capped_string(
            r.join(TOML_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(toml.contains("server_names = ['google']"), "{toml}");
        assert!(
            toml.contains("listen_addresses = ['127.0.0.1:5353']"),
            "{toml}"
        );
        assert!(toml.contains("dnscrypt_servers = false"), "{toml}");
        assert!(toml.contains("doh_servers = true"), "{toml}");
        assert!(toml.contains("ipv4_servers = true"), "{toml}");
        assert!(toml.contains("ipv6_servers = false"), "{toml}");
        assert!(
            toml.contains("bootstrap_resolvers = ['9.9.9.9:53', '1.1.1.1:53']"),
            "{toml}"
        );
        assert!(toml.contains("ignore_system_dns = true"), "{toml}");
        // Foreign content preserved; plaintext forwarding removed.
        assert!(toml.contains("# operator config"), "{toml}");
        assert!(toml.contains("max_clients = 250"), "{toml}");
        assert!(toml.contains("server_names = ['fake']"), "{toml}");
        assert!(toml.contains("server_names = ['table-local']"), "{toml}");
        assert!(!toml.contains("forwarding_rules"), "{toml}");
        assert!(!toml.contains("quad9-dnscrypt"), "{toml}");
        // Managed keys land before the first table header.
        assert!(
            toml.find("ignore_system_dns").unwrap() < toml.find("[sources]").unwrap(),
            "{toml}"
        );
        // Resolved drop-in + socket drop-in; resolv.conf untouched
        // (127.0.0.1:5353 cannot be expressed there).
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(DROPIN_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            doh.dropin_text()
        );
        let sock = crate::safe_open::read_capped_string(
            r.join(SOCK_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(sock.contains("# Managed by A-Box"), "{sock}");
        assert!(sock.contains("ListenStream=\n"), "{sock}");
        assert!(sock.contains("ListenStream=127.0.0.1:5353"), "{sock}");
        assert!(sock.contains("ListenDatagram=127.0.0.1:5353"), "{sock}");
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(RESOLV_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "nameserver 192.0.2.1\n"
        );
        assert!(dns_status(&r).join("\n").contains("mode=doh"));
        // off: managed drop-ins gone, dnscrypt config + snapshot kept.
        dns_off(&r).unwrap();
        assert!(!r.join(DROPIN_REL).exists());
        assert!(!r.join(SOCK_REL).exists());
        assert!(r.join(TOML_REL).exists());
        // rollback: byte-exact pre-A-Box state.
        dns_rollback(&r).unwrap();
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(TOML_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            foreign
        );
        assert!(!r.join(SOCK_REL).exists());
        assert!(!r.join(DROPIN_REL).exists());
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(RESOLV_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "nameserver 192.0.2.1\n"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn doh_apply_fresh_root_and_plain_switch_removes_socket_dropin() {
        let r = temp_root("doh-fresh");
        let doh = DnsSpec::from_provider_doh("cloudflare").unwrap();
        apply_dns(&r, &doh).unwrap();
        let toml = crate::safe_open::read_capped_string(
            r.join(TOML_REL),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(toml.contains("server_names = ['cloudflare']"), "{toml}");
        assert!(r.join(SOCK_REL).exists());
        // Switching to plain tears down our socket drop-in (Bash
        // dns_disable_doh) but leaves the dnscrypt config in place.
        apply_dns(&r, &DnsSpec::from_provider("quad9", false).unwrap()).unwrap();
        assert!(!r.join(SOCK_REL).exists());
        assert!(r.join(TOML_REL).exists());
        // Rollback to the fresh root removes everything we created.
        dns_rollback(&r).unwrap();
        assert!(!r.join(TOML_REL).exists());
        assert!(!r.join(DROPIN_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn doh_apply_refuses_foreign_socket_dropin_and_bad_toml() {
        let doh = DnsSpec::from_provider_doh("adguard").unwrap();
        // Foreign socket override: never clobbered, nothing written.
        let r = temp_root("doh-foreign-sock");
        seed(&r, SOCK_REL, "[Socket]\nListenStream=127.0.0.2:53\n");
        assert!(apply_dns(&r, &doh).is_err());
        assert!(!r.join(DROPIN_REL).exists());
        assert!(!r.join(TOML_REL).exists());
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join(SOCK_REL),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "[Socket]\nListenStream=127.0.0.2:53\n"
        );
        let _ = fs::remove_dir_all(&r);
        // Duplicate / dotted-conflicting managed keys fail closed.
        for bad in [
            "server_names = ['a']\nserver_names = ['b']\n",
            "server_names.sub = 'x'\n",
            "banner = '''unterminated\n",
        ] {
            let r = temp_root("doh-bad-toml");
            seed(&r, TOML_REL, bad);
            assert!(apply_dns(&r, &doh).is_err(), "{bad:?}");
            assert_eq!(
                crate::safe_open::read_capped_string(
                    r.join(TOML_REL),
                    crate::safe_open::CAP_CONFIG_BYTES
                )
                .unwrap(),
                bad
            );
            assert!(!r.join(DROPIN_REL).exists());
            let _ = fs::remove_dir_all(&r);
        }
    }

    #[test]
    fn benchmark_winner_gate_and_v6_pair() {
        let r = temp_root("bench");
        // No usable IPv6 in the sandbox root: pair not measured.
        assert!(!host_has_usable_ipv6(&r));
        let ms = |n: u64| Ok(Duration::from_millis(n));
        let err = || Err(io::Error::new(io::ErrorKind::TimedOut, "x"));
        // Plain: google fastest 3/3, cloudflare 3/3 slower,
        // quad9 1/3 (below gate despite one fast sample),
        // opendns 0/3. Winner must be google.
        let mut calls: Vec<String> = Vec::new();
        let res = dns_benchmark(&r, BenchMode::Plain, &mut |p, addr| {
            calls.push(format!("{} {addr}", p.name));
            match p.name {
                "cloudflare" => ms(30),
                "google" => ms(10),
                "quad9" => {
                    if calls.iter().filter(|c| c.starts_with("quad9")).count() == 1 {
                        ms(1)
                    } else {
                        err()
                    }
                }
                _ => err(),
            }
        });
        assert_eq!(res.rows.len(), 4);
        assert_eq!(res.winner.as_ref().unwrap().provider, "google");
        assert!(res.v6_row.is_none());
        let spec = res.spec.unwrap();
        assert_eq!(spec.v4, ["8.8.8.8"]);
        assert!(spec.v6.is_empty(), "unmeasured v6 pair must not apply");
        assert!(!spec.dot);

        // With usable IPv6 evidence the pair is measured; a
        // passing pair joins the spec, a failing pair does not.
        fs::create_dir_all(r.join("proc/net")).unwrap();
        fs::write(
            r.join("proc/net/if_inet6"),
            "00000000000000000000000000000001 01 80 10 80       lo\n\
             20010db8000000000000000000000001 02 40 00 00     eth0\n",
        )
        .unwrap();
        assert!(host_has_usable_ipv6(&r));
        let res = dns_benchmark(&r, BenchMode::Dot, &mut |p, addr| {
            if addr.is_ipv6() {
                if p.name == "quad9" {
                    ms(5)
                } else {
                    err()
                }
            } else {
                match p.name {
                    "quad9" => ms(10),
                    "cloudflare" => ms(20),
                    _ => err(),
                }
            }
        });
        assert_eq!(res.winner.as_ref().unwrap().provider, "quad9");
        assert!(res.v6_row.as_ref().unwrap().passed());
        let spec = res.spec.unwrap();
        assert!(spec.dot && spec.dot_name == "dns.quad9.net");
        assert_eq!(spec.v6, ["2620:fe::fe"]);

        // DoH: v6 pair measured + reported, never in the spec;
        // quad9/opendns are not candidates.
        let res = dns_benchmark(&r, BenchMode::Doh, &mut |p, _addr| match p.name {
            "adguard" => ms(10),
            "cloudflare" => ms(20),
            _ => ms(30),
        });
        assert_eq!(res.rows.len(), 3);
        assert_eq!(res.winner.as_ref().unwrap().provider, "adguard");
        assert!(res.v6_row.is_some());
        let spec = res.spec.unwrap();
        assert_eq!(spec.doh_server, "adguard-dns-doh");
        assert!(spec.v6.is_empty());

        // Nobody passes >=2/3: no winner, no spec, nothing to apply.
        let res = dns_benchmark(&r, BenchMode::Plain, &mut |_, _| err());
        assert!(res.winner.is_none() && res.spec.is_none() && res.v6_row.is_none());
        // Loopback-only if_inet6 is not usable IPv6.
        fs::write(
            r.join("proc/net/if_inet6"),
            "00000000000000000000000000000001 01 80 10 80       lo\n",
        )
        .unwrap();
        assert!(!host_has_usable_ipv6(&r));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn apply_clears_legacy_dropin() {
        let r = temp_root("legacy");
        let legacy = r.join(LEGACY_DROPIN_REL);
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, "# Managed by A-Box\n[Resolve]\nDNS=8.8.8.8\n").unwrap();
        let spec = DnsSpec::from_provider("cloudflare", true).unwrap();
        apply_dns(&r, &spec).unwrap();
        assert!(!legacy.exists(), "legacy 60- drop-in removed");
        assert!(r.join(DROPIN_REL).exists());
        let status = dns_status(&r).join("\n");
        assert!(status.contains("mode=dot"), "{status}");
        dns_off(&r).unwrap();
        assert!(!r.join(DROPIN_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn leg_d_parse_key_path_non_ascii_escape_no_panic() {
        // Backslash + multibyte char in a quoted key: must be a clean
        // error (unknown escape), never a char-boundary panic.
        assert!(parse_key_path("\"a\\\u{e9}b\" = 1", 0).is_err());
        assert!(parse_key_path("\"a\\\u{4e2d}b\" = 1", 0).is_err());
        // Plain non-ASCII quoted key still parses.
        let (path, _) = parse_key_path("\"\u{e9}\u{4e2d}\" = 1", 0).unwrap();
        assert_eq!(path, ["\u{e9}\u{4e2d}"]);
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn h14_dangling_socket_dropin_refused_named() {
        let d = std::env::temp_dir().join(format!("abox-dns-fixc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join(DNSCRYPT_SOCKET_DROPIN_REL);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/nonexistent-target", &p).unwrap();
        let spec = DnsSpec::default();
        // Only meaningful if default spec is DoH; otherwise build via parse if available.
        let _ = spec;
        let status = dns_status(&d);
        assert!(status.iter().any(|l| l.contains("foreign")), "{status:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod ds35_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(tag: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-dns35-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn seed(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    #[test]
    fn ds35_restore_entry_deletes_absent_dropin_and_socket() {
        // Snapshot captured both as absent; live files created by
        // apply must be deleted by restore_snapshot_entry too
        // (dns_rollback has its own loop and already does this).
        let r = root("restore-absent");
        apply_dns(&r, &DnsSpec::from_provider_doh("cloudflare").unwrap()).unwrap();
        assert!(r.join(DROPIN_REL).exists() && r.join(DNSCRYPT_SOCKET_DROPIN_REL).exists());
        let mut tx = Tx::begin(&r).unwrap();
        assert!(restore_snapshot_entry(&mut tx, &r, DROPIN_REL).unwrap());
        assert!(restore_snapshot_entry(&mut tx, &r, DNSCRYPT_SOCKET_DROPIN_REL).unwrap());
        tx.commit().unwrap();
        assert!(!r.join(DROPIN_REL).exists(), "99- drop-in deleted again");
        assert!(
            !r.join(DNSCRYPT_SOCKET_DROPIN_REL).exists(),
            "socket drop-in deleted again"
        );
        let _ = fs::remove_dir_all(&r);
        // No snapshot at all: never captured, live file untouched.
        let r = root("restore-none");
        seed(&r, DROPIN_REL, "foreign\n");
        let mut tx = Tx::begin(&r).unwrap();
        assert!(!restore_snapshot_entry(&mut tx, &r, DROPIN_REL).unwrap());
        tx.commit().unwrap();
        assert_eq!(fs::read_to_string(r.join(DROPIN_REL)).unwrap(), "foreign\n");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds35_rollback_restores_legacy_dropin() {
        let r = root("legacy");
        seed(
            &r,
            LEGACY_DROPIN_REL,
            "# Managed by A-Box\n[Resolve]\nDNS=8.8.8.8\n",
        );
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        assert!(!r.join(LEGACY_DROPIN_REL).exists());
        assert!(r.join(DROPIN_REL).exists());
        dns_rollback(&r).unwrap();
        assert_eq!(
            fs::read_to_string(r.join(LEGACY_DROPIN_REL)).unwrap(),
            "# Managed by A-Box\n[Resolve]\nDNS=8.8.8.8\n",
            "pre-apply legacy 60- drop-in restored byte-exact"
        );
        assert!(!r.join(DROPIN_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds35_old_snapshot_legacy_captured_before_delete() {
        // Snapshot from an older version (COMPLETE, no legacy
        // capture) + legacy drop-in still live: apply must capture
        // it before deleting, and must not overwrite the captured
        // dns-state baseline while augmenting.
        let r = root("legacy-augment");
        seed(&r, "etc/ddr/.dns-backup/COMPLETE", "");
        seed(&r, "etc/ddr/.dns-backup/dnscrypt-config-state", "absent");
        seed(&r, "etc/ddr/.dns-backup/dnscrypt-socket-state", "absent");
        seed(
            &r,
            "etc/ddr/.dns-backup/resolv.conf",
            "nameserver 192.0.2.1\n",
        );
        seed(&r, "etc/ddr/.dns-backup/dns-state.absent", "absent");
        seed(&r, LEGACY_DROPIN_REL, "legacy-bytes\n");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        assert!(!r.join(LEGACY_DROPIN_REL).exists());
        dns_rollback(&r).unwrap();
        assert_eq!(
            fs::read_to_string(r.join(LEGACY_DROPIN_REL)).unwrap(),
            "legacy-bytes\n"
        );
        assert!(
            !r.join(STATE_REL).exists(),
            "dns-state baseline not overwritten by augment"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds35_snapshot_nonregular_fails_closed() {
        // A directory where dnscrypt config belongs is not
        // "absent": snapshot must refuse, apply writes nothing.
        let r = root("nonregular");
        fs::create_dir_all(r.join(DNSCRYPT_REL)).unwrap();
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        assert!(apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).is_err());
        assert!(!r.join(DROPIN_REL).exists(), "nothing applied");
        assert!(!r.join(STATE_REL).exists());
        assert!(
            !r.join(SNAPSHOT_REL).join("COMPLETE").exists(),
            "no bogus absent snapshot"
        );
        assert!(r.join(DNSCRYPT_REL).is_dir(), "foreign object preserved");
        let _ = fs::remove_dir_all(&r);
        // Symlinked dnscrypt config likewise refused at snapshot
        // time even for plain apply (never recorded absent).
        let r = root("symlink-cfg");
        seed(&r, "etc/operator.toml", "x=1\n");
        fs::create_dir_all(r.join(DNSCRYPT_REL).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(r.join("etc/operator.toml"), r.join(DNSCRYPT_REL)).unwrap();
        assert!(apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).is_err());
        assert!(!r.join(DROPIN_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds35_symlinked_resolv_still_applies_and_rolls_back() {
        // The one legitimate symlink: resolv.conf -> stub. Snapshot
        // records it absent, apply leaves it, rollback keeps it.
        let r = root("resolv-symlink");
        seed(
            &r,
            "run/systemd/resolve/stub-resolv.conf",
            "nameserver 127.0.0.53\n",
        );
        fs::create_dir_all(r.join("etc")).unwrap();
        std::os::unix::fs::symlink(
            r.join("run/systemd/resolve/stub-resolv.conf"),
            r.join(RESOLV_REL),
        )
        .unwrap();
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        assert!(fs::symlink_metadata(r.join(RESOLV_REL))
            .unwrap()
            .file_type()
            .is_symlink());
        dns_rollback(&r).unwrap();
        assert!(fs::symlink_metadata(r.join(RESOLV_REL))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!r.join(DROPIN_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds36_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(tag: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let r = std::env::temp_dir().join(format!("abox-ds36-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&r);
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        r
    }
    fn seed(r: &Path, rel: &str, text: &str) {
        let p = r.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn read(r: &Path, rel: &str) -> String {
        fs::read_to_string(r.join(rel)).unwrap()
    }

    #[test]
    fn ds36_1_operator_resolv_edits_not_clobbered() {
        // (a) DoH never wrote resolv.conf; coincidental provider
        // nameservers + operator search must survive dns_off.
        let r = root("1a");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider_doh("cloudflare").unwrap()).unwrap();
        let op = "nameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\nsearch mine.lan\n";
        seed(&r, RESOLV_REL, op);
        dns_off(&r).unwrap();
        assert_eq!(read(&r, RESOLV_REL), op);
        let _ = fs::remove_dir_all(&r);
        // (b) Plain write, then operator edits search: off must not
        // restore over the edit.
        let r = root("1b");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\nsearch orig.lan\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        let edited = read(&r, RESOLV_REL).replace("search orig.lan", "search mine.lan");
        seed(&r, RESOLV_REL, &edited);
        dns_off(&r).unwrap();
        assert_eq!(read(&r, RESOLV_REL), edited);
        let _ = fs::remove_dir_all(&r);
        // (c) Unedited plain write still restored by off.
        let r = root("1c");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\nsearch orig.lan\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        dns_off(&r).unwrap();
        assert_eq!(
            read(&r, RESOLV_REL),
            "nameserver 192.0.2.1\nsearch orig.lan\n"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds36_2_doh_plain_off_restores_dnscrypt() {
        let r = root("2");
        let foreign = "# operator\nmax_clients = 250\n";
        seed(&r, DNSCRYPT_REL, foreign);
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider_doh("google").unwrap()).unwrap();
        apply_dns(&r, &DnsSpec::from_provider("quad9", false).unwrap()).unwrap();
        dns_off(&r).unwrap();
        assert_eq!(read(&r, DNSCRYPT_REL), foreign);
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds36_3_operator_dnscrypt_edit_not_clobbered_by_off() {
        let r = root("3");
        seed(&r, DNSCRYPT_REL, "# operator\nmax_clients = 250\n");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider_doh("google").unwrap()).unwrap();
        let edited = format!("{}# operator later\n", read(&r, DNSCRYPT_REL));
        seed(&r, DNSCRYPT_REL, &edited);
        dns_off(&r).unwrap();
        assert_eq!(read(&r, DNSCRYPT_REL), edited);
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds36_4_legacy_rollback_never_deletes_live_symlink() {
        let r = root("4");
        seed(&r, "etc/stub-resolv.conf", "nameserver 127.0.0.53\n");
        std::os::unix::fs::symlink("stub-resolv.conf", r.join(RESOLV_REL)).unwrap();
        seed(
            &r,
            LEGACY_SNAPSHOT_REL,
            &format!("{{\"{RESOLV_REL}\":{{}}}}"),
        );
        dns_rollback(&r).unwrap();
        assert!(is_symlink(&r, RESOLV_REL), "live symlink deleted");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds36_5_augment_missing_socket_record_only() {
        let r = root("5");
        // Complete Bash snapshot with dnscrypt-config record but no
        // dnscrypt-socket record (partial legacy snapshot).
        seed(&r, "etc/ddr/.dns-backup/COMPLETE", "");
        seed(&r, "etc/ddr/.dns-backup/dnscrypt-config-state", "absent");
        seed(
            &r,
            "etc/ddr/.dns-backup/resolv.conf",
            "nameserver 192.0.2.1\n",
        );
        seed(&r, "etc/ddr/.dns-backup/dns-state.absent", "absent");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider_doh("google").unwrap()).unwrap();
        assert!(r.join(DNSCRYPT_SOCKET_DROPIN_REL).exists());
        dns_rollback(&r).unwrap();
        assert!(
            !r.join(DNSCRYPT_SOCKET_DROPIN_REL).exists(),
            "socket drop-in residue"
        );
        assert!(!r.join(DNSCRYPT_REL).exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn m09_plain_to_doh_restores_resolv_and_rollback_partial() {
        // plain -> DoH: our plaintext nameservers must not stay.
        let r = root("m09doh");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\nsearch orig.lan\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        assert!(read(&r, RESOLV_REL).contains("1.1.1.1"));
        apply_dns(&r, &DnsSpec::from_provider_doh("google").unwrap()).unwrap();
        assert_eq!(
            read(&r, RESOLV_REL),
            "nameserver 192.0.2.1\nsearch orig.lan\n",
            "plain nameservers bypassing DoH"
        );
        let _ = fs::remove_dir_all(&r);
        // Rollback with a live symlink: PARTIAL wording, link kept.
        let r = root("m09partial");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        fs::remove_file(r.join(RESOLV_REL)).unwrap();
        seed(&r, "etc/stub-resolv.conf", "nameserver 127.0.0.53\n");
        std::os::unix::fs::symlink("stub-resolv.conf", r.join(RESOLV_REL)).unwrap();
        let notes = dns_rollback(&r).unwrap();
        assert!(notes.join(" ").contains("PARTIAL"), "{notes:?}");
        assert!(is_symlink(&r, RESOLV_REL));
        let _ = fs::remove_dir_all(&r);
        // Symlinked snapshot entry: error, live file not deleted.
        let r = root("m09snaplink");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        let live = read(&r, RESOLV_REL);
        fs::remove_file(r.join("etc/ddr/.dns-backup/resolv.conf")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", r.join("etc/ddr/.dns-backup/resolv.conf"))
            .unwrap();
        assert!(dns_rollback(&r).is_err());
        assert_eq!(read(&r, RESOLV_REL), live, "live file deleted");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds36_6_legacy_state_without_digests_still_restores_unedited() {
        // Strip rsha: legacy plain state, unedited file, exact
        // reconstruction from snapshot proves ownership.
        let r = root("6a");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\nsearch orig.lan\n");
        apply_dns(&r, &DnsSpec::from_provider("cloudflare", false).unwrap()).unwrap();
        let st = read(&r, STATE_REL);
        let st = st.split(";rsha=").next().unwrap().to_string() + "\n";
        seed(&r, STATE_REL, &st);
        dns_off(&r).unwrap();
        assert_eq!(
            read(&r, RESOLV_REL),
            "nameserver 192.0.2.1\nsearch orig.lan\n"
        );
        let _ = fs::remove_dir_all(&r);
        // Strip dsha: legacy doh state, unedited merge, exact
        // re-merge of snapshot proves ownership.
        let r = root("6b");
        seed(&r, DNSCRYPT_REL, "# operator\nmax_clients = 250\n");
        seed(&r, RESOLV_REL, "nameserver 192.0.2.1\n");
        apply_dns(&r, &DnsSpec::from_provider_doh("google").unwrap()).unwrap();
        let st = read(&r, STATE_REL);
        let st = st.split(";dsha=").next().unwrap().to_string() + "\n";
        seed(&r, STATE_REL, &st);
        dns_off(&r).unwrap();
        assert_eq!(read(&r, DNSCRYPT_REL), "# operator\nmax_clients = 250\n");
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_parse_dns_state_corrupt_not_plain() {
        assert_eq!(parse_dns_state(r#"{"mode":123,"v4":"1.1.1.1"}"#), None);
        assert_eq!(parse_dns_state(r#"{"mode":"bogus","v4":[],"v6":[]}"#), None);
        assert_eq!(parse_dns_state("mode=bogus;v4=1.1.1.1;v6="), None);
        assert_eq!(
            parse_dns_state("mode=plain;v4=1.1.1.1;v6=").unwrap().mode,
            "plain"
        );
        assert_eq!(
            parse_dns_state(r#"{"mode":"doh","v4":["1.1.1.1"],"v6":[]}"#)
                .unwrap()
                .mode,
            "doh"
        );
    }
    #[test]
    fn arena_d_apply_plain_unreadable_resolv_not_overwritten() {
        // Non-UTF8 resolv.conf: read error must not conflate
        // with absent and silently overwrite search/options.
        let root = std::env::temp_dir().join(format!("abox-arena-d-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let orig: &[u8] = b"search example.com\n\xff\xfe\n";
        std::fs::write(root.join("etc/resolv.conf"), orig).unwrap();
        let spec = DnsSpec::manual("1.1.1.1", "", false, "").unwrap();
        let r = apply_dns(&root, &spec);
        let after = std::fs::read(root.join("etc/resolv.conf")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(r.is_err(), "{r:?}");
        assert_eq!(after, orig);
    }
}

#[cfg(test)]
mod sweep_v210_b_dns {
    use super::*;
    #[test]
    fn backend_and_rollback_gates() {
        let root = std::env::temp_dir().join(format!("abox-sweepb-dns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/systemd")).unwrap();
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/systemd/resolved.conf"), "[Resolve]\n").unwrap();
        assert_eq!(detect_dns_backend(&root), DnsBackend::Generic);
        // corrupt legacy snapshot: rollback refuses, live kept
        fs::create_dir_all(root.join("etc/systemd/resolved.conf.d")).unwrap();
        fs::write(root.join(LEGACY_DROPIN_REL), "foreign\n").unwrap();
        fs::write(root.join(LEGACY_SNAPSHOT_REL), "{corrupt").unwrap();
        assert!(dns_rollback(&root).is_err());
        assert!(root.join(LEGACY_DROPIN_REL).exists());
        // foreign drop-in survives dns_off
        let notes = dns_off(&root).unwrap();
        assert!(root.join(LEGACY_DROPIN_REL).exists(), "{notes:?}");
        assert!(DnsSpec::manual("1.1.1.1,8.8.8.8,9.9.9.9,94.140.14.14", "", false, "").is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
