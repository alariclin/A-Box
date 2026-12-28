//! Phase5 next increment: Trojan + SOCKS5 add-on inbounds.
//!
//! Equivalence model (from .env semantics): TROJAN_PORT /
//! SOCKS_PORT+SOCKS_USER+SOCKS_PASS+SOCKS_PROTO are add-on inbounds
//! merged into the running core config by tag, not a MODE of their
//! own (MODE=SOCKS is the legacy sole-inbound special case of
//! the same generator: readable from old .env state, read-only,
//! not creatable via manifest deploy -- N-62). Merge is idempotent: re-running replaces the
//! trojan-landing / socks-in inbound in place and preserves every
//! other inbound; a missing config gets a minimal valid skeleton.
//! Trojan is Trojan-Reality exactly as Bash
//! deploy_xray_trojan_landing / deploy_singbox_trojan_landing
//! (tag trojan-landing, fresh X25519 keypair + 8-hex short id,
//! no TLS certificate); the legacy Rust Trojan-TLS trojan-in
//! inbound is removed on apply/remove so it cannot linger.
//! Config + .env + subscription link land in one Tx. Passwords are
//! never echoed in notes (the link lives in subscribe/uri-list.txt 0600).

use crate::apply::env_lossless_edit_checked;
use crate::core::{pct_encode, subscription, CoreKind};
use crate::tx::{self, Tx};
use serde_json::{json, Value};
#[cfg(test)]
use std::fs;
use std::io;
use std::path::Path;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

pub(crate) fn valid_domain(v: &str) -> bool {
    crate::domain::valid_domain(v, crate::domain::ROUTING)
}

fn check_secret(name: &str, v: &str) -> io::Result<()> {
    if v.is_empty() || v.contains(['\n', '\r', '\0']) {
        return Err(invalid(format!("{name} missing or contains newline")));
    }
    Ok(())
}

/// Bash tag for the standalone Trojan-Reality inbound (both cores).
pub const TROJAN_TAG: &str = "trojan-landing";
/// Pre-alignment Rust Trojan-TLS tag; cleaned up on apply/remove.
const TROJAN_LEGACY_TAG: &str = "trojan-in";

pub(crate) fn valid_reality_key(v: &str) -> bool {
    // Mirror core::valid_reality_key: 43-char unpadded base64url,
    // or exactly one trailing '=' (ds32).
    // 43-char unpadded base64url (32 bytes), optionally with
    // the single canonical '=' pad. trim_end_matches('=')
    // accepted any number of pads, producing a key the core
    // cannot load (ds101).
    let core = v.strip_suffix('=').unwrap_or(v);
    core.len() == 43
        && core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Subscription-link host for `server`: a bare IPv6 literal is
/// bracketed, an IPv4/domain passes through. Anything else
/// (control/URI delimiters, host:port, bracketed forms) is
/// refused: interpolated raw it would break the URI authority
/// or inject extra subscription lines (ds101).
fn uri_host(server: &str) -> io::Result<String> {
    if let Ok(ip) = server.parse::<std::net::IpAddr>() {
        return Ok(match ip {
            std::net::IpAddr::V6(_) => format!("[{server}]"),
            std::net::IpAddr::V4(_) => server.to_string(),
        });
    }
    if crate::domain::valid_domain(server, crate::domain::STATE_SHAPE) {
        return Ok(server.to_string());
    }
    Err(invalid(format!(
        "server {server:?} is not a valid IP or domain host"
    )))
}

fn check_server(server: &str) -> io::Result<()> {
    if server.is_empty() {
        return Ok(());
    }
    uri_host(server).map(|_| ())
}

/// Current .env text for a lossless edit: only a genuinely
/// absent file reads as empty. Any other read error (invalid
/// UTF-8, permission, oversize) fails closed -- treating it
/// as empty would overwrite every recorded secret (ds101).
fn read_env_cur(root: &Path) -> io::Result<String> {
    match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("etc/ddr/.env unreadable ({e}); refusing to overwrite it"),
        )),
    }
}

pub(crate) fn valid_short_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 16
        && v.len().is_multiple_of(2)
        && v.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug)]
pub struct TrojanSpec {
    pub core: CoreKind, // Xray | SingBox
    pub port: u16,
    pub password: String,
    pub sni: String,
    /// Reality X25519 private key (base64url); Bash generates a
    /// fresh keypair per deploy (xray x25519 / sing-box generate
    /// reality-keypair), the caller does the same.
    pub reality_private_key: String,
    /// Matching public key, carried only for the subscription link.
    pub reality_public_key: String,
    /// Reality short id; Bash: `openssl rand -hex 4` (8 hex chars).
    pub short_id: String,
    pub listen: String,
    pub server: String, // for the subscription link; may be empty
}

impl TrojanSpec {
    pub fn validate(&self) -> io::Result<()> {
        if !matches!(self.core, CoreKind::Xray | CoreKind::SingBox) {
            return Err(invalid("trojan core must be xray|sing-box"));
        }
        if self.port == 0 {
            return Err(invalid("trojan port must be 1-65535"));
        }
        check_secret("trojan password", &self.password)?;
        if !valid_domain(&self.sni.to_ascii_lowercase()) {
            return Err(invalid(format!(
                "trojan sni {:?} is not a valid domain",
                self.sni
            )));
        }
        for (name, key) in [
            ("reality_private_key", &self.reality_private_key),
            ("reality_public_key", &self.reality_public_key),
        ] {
            if !valid_reality_key(key) {
                return Err(invalid(format!(
                    "trojan {name} missing/invalid: supply base64url X25519 key"
                )));
            }
        }
        if !valid_short_id(&self.short_id) {
            return Err(invalid(
                "trojan short_id must be even-length hex, <=16 chars",
            ));
        }
        if self.listen.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(format!(
                "listen {:?} is not an IP literal",
                self.listen
            )));
        }
        check_server(&self.server)
    }

    /// Inbound object byte-equivalent in shape to the Bash jq
    /// generators (07-core-deploy.sh deploy_*_trojan_landing).
    pub fn inbound(&self) -> io::Result<Value> {
        self.validate()?;
        let sni = self.sni.to_ascii_lowercase();
        Ok(match self.core {
            CoreKind::Xray => json!({
                "tag": TROJAN_TAG,
                "port": self.port,
                "listen": self.listen,
                "protocol": "trojan",
                "settings": {"clients": [{
                    "password": self.password,
                    "email": format!("{TROJAN_TAG}/main")
                }]},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "target": format!("{sni}:443"),
                        "serverNames": [sni],
                        "privateKey": self.reality_private_key,
                        "shortIds": [self.short_id],
                        "minClientVer": "1.8.2"
                    }
                },
                // Same sniffing as vless-in: without it domain
                // cn-block/whitelist rules never see trojan
                // traffic addressed by IP (v211 protocol audit).
                "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
            }),
            _ => json!({
                "type": "trojan",
                "tag": TROJAN_TAG,
                "listen": self.listen,
                "listen_port": self.port,
                "users": [{"password": self.password}],
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                    "reality": {
                        "enabled": true,
                        "handshake": {"server": sni, "server_port": 443},
                        "private_key": self.reality_private_key,
                        "short_id": [self.short_id]
                    }
                }
            }),
        })
    }

    pub fn link(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let host = uri_host(&self.server)?;
        // Bash: trojan://<pass>@<host>:<port>?security=reality
        // &sni=<sni>&fp=chrome&pbk=<pbk>&sid=<sid>&type=tcp#Trojan-Reality
        Ok(Some(format!(
            "trojan://{}@{host}:{}?security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp#Trojan-Reality",
            pct_encode(&self.password),
            self.port,
            pct_encode(&self.sni.to_ascii_lowercase()),
            pct_encode(&self.reality_public_key),
            pct_encode(&self.short_id)
        )))
    }
}

#[derive(Clone, Debug)]
pub struct SocksSpec {
    pub core: CoreKind, // Xray | SingBox
    pub port: u16,
    pub user: String,     // both empty = noauth
    pub password: String, // both empty = noauth
    pub proto: String,    // socks | mixed (mixed is sing-box only)
    pub listen: String,
    pub server: String,
}

impl SocksSpec {
    pub fn validate(&self) -> io::Result<()> {
        if !matches!(self.core, CoreKind::Xray | CoreKind::SingBox) {
            return Err(invalid("socks5 core must be xray|sing-box"));
        }
        if self.port == 0 {
            return Err(invalid("socks5 port must be 1-65535"));
        }
        if self.port == 10085 {
            return Err(invalid("socks5 port collides with xray api port 10085"));
        }
        if self.user.is_empty() != self.password.is_empty() {
            return Err(invalid(
                "SOCKS_USER/SOCKS_PASS must be both set or both empty",
            ));
        }
        if !self.user.is_empty() {
            check_secret("socks5 user", &self.user)?;
            check_secret("socks5 password", &self.password)?;
        }
        match self.proto.as_str() {
            "socks" => {}
            "mixed" if self.core == CoreKind::SingBox => {}
            "mixed" => return Err(invalid("mixed inbound is sing-box only (xray: socks)")),
            other => return Err(invalid(format!("SOCKS_PROTO '{other}' not in socks|mixed"))),
        }
        let listen_ip = self
            .listen
            .parse::<std::net::IpAddr>()
            .map_err(|_| invalid(format!("listen {:?} is not an IP literal", self.listen)))?;
        // N-20: an unauthenticated SOCKS5 on a public listen is
        // an open relay for the whole internet. Noauth is
        // loopback-only; public listen requires user+pass.
        if self.user.is_empty() && !listen_ip.is_loopback() {
            return Err(invalid(
                "socks5 without --user/--pass is loopback-only; \
                 set credentials for a public listen",
            ));
        }
        check_server(&self.server)
    }

    pub fn inbound(&self) -> io::Result<Value> {
        self.validate()?;
        let authed = !self.user.is_empty();
        Ok(match self.core {
            CoreKind::Xray => {
                let mut settings = json!({
                    "auth": if authed { "password" } else { "noauth" },
                    "udp": true
                });
                if authed {
                    settings["accounts"] = json!([{"user": self.user, "pass": self.password}]);
                }
                json!({
                    "tag": "socks-in",
                    "listen": self.listen,
                    "port": self.port,
                    "protocol": "socks",
                    "settings": settings,
                    "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}
                })
            }
            _ => {
                let mut v = json!({
                    "type": self.proto,
                    "tag": "socks-in",
                    "listen": self.listen,
                    "listen_port": self.port
                });
                if authed {
                    v["users"] = json!([{"username": self.user, "password": self.password}]);
                }
                v
            }
        })
    }

    pub fn link(&self) -> io::Result<Option<String>> {
        self.validate()?;
        if self.server.is_empty() {
            return Ok(None);
        }
        let host = uri_host(&self.server)?;
        let auth = if self.user.is_empty() {
            String::new()
        } else {
            format!("{}:{}@", pct_encode(&self.user), pct_encode(&self.password))
        };
        Ok(Some(format!(
            "socks5://{auth}{host}:{}#A-Box-SOCKS5",
            self.port
        )))
    }
}

fn skeleton(core: CoreKind) -> Value {
    match core {
        CoreKind::SingBox => json!({
            "log": {"disabled": true, "level": "panic", "timestamp": true},
            "inbounds": [],
            // S2: sing-box block outbound is deprecated/removed
            // upstream and unreferenced (reject action instead).
            "outbounds": [{"type": "direct", "tag": "direct"}],
            // v230 C1: private-space depth from birth (sniff +
            // resolve + stub exception + private reject), same
            // head as the generated main config. A bare skeleton
            // was an SSRF-open direct outbound.
            "route": {"final": "direct", "auto_detect_interface": true, "rules": [
                {"network": ["tcp"], "action": "sniff"},
                {"network": ["udp"], "port": [443], "action": "sniff", "sniffer": ["quic"]},
                {"action": "resolve"},
                crate::cnblock::sb_local_dns_rule(),
                {"ip_cidr": crate::cnblock::PRIVATE_CIDRS, "action": "reject"},
                {"protocol": "bittorrent", "action": "reject"}
            ]}
        }),
        _ => json!({
            "log": {"loglevel": "none"},
            "inbounds": [],
            // Legacy dialect: safe on every core; deploy /
            // winbounds injection converts to the installed
            // core's dialect (v227).
            "outbounds": [crate::cnblock::xray_direct_outbound(crate::cnblock::XrayDialect::Legacy),
                          crate::cnblock::xray_block_outbound(crate::cnblock::XrayDialect::Legacy)],
            // v230 C1: private reject + IPOnDemand from birth.
            "routing": {"domainStrategy": "IPOnDemand", "rules": [
                crate::cnblock::xray_local_dns_rule(),
                {"type": "field", "ip": crate::cnblock::XRAY_PRIVATE_CIDRS,
                 "outboundTag": "block"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"}
            ]}
        }),
    }
}

/// (lo, hi) port span of an inbound: xray port may be a range
/// string "20000-30000" (port-hopping style), which a plain
/// u64 read missed entirely in collision checks (N-20).
fn port_span(ib: &Value) -> Option<(u64, u64)> {
    if let Some(n) = ib
        .get("port")
        .and_then(|v| v.as_u64())
        .or_else(|| ib.get("listen_port").and_then(|v| v.as_u64()))
    {
        return Some((n, n));
    }
    let text = ib.get("port").and_then(|v| v.as_str())?;
    // v207: Xray accepts a hyphen-free string port ("443") too;
    // a malformed port string fails closed as the full range so
    // collision checks never silently skip it.
    let parse = |t: &str| {
        crate::domain::yaml_trim(t)
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=65535).contains(n))
    };
    match text.split_once('-') {
        None => match parse(text) {
            Some(n) => Some((n, n)),
            None => Some((1, 65535)),
        },
        Some((a, b)) => match (parse(a), parse(b)) {
            (Some(lo), Some(hi)) if lo <= hi => Some((lo, hi)),
            _ => Some((1, 65535)),
        },
    }
}

/// All spans of a (possibly comma-list) port spec: "443,8443"
/// is two singletons, not the full range (B-C16).
fn port_spans(ib: &Value) -> Vec<(u64, u64)> {
    if let Some(text) = ib.get("port").and_then(|v| v.as_str()) {
        if text.contains(',') {
            return text
                .split(',')
                .map(|part| {
                    let part = crate::domain::yaml_trim(part);
                    match part.split_once('-') {
                        Some((a, b)) => {
                            let (a, b) = (
                                crate::domain::yaml_trim(a).parse::<u64>(),
                                crate::domain::yaml_trim(b).parse::<u64>(),
                            );
                            match (a, b) {
                                (Ok(lo), Ok(hi)) if lo >= 1 && lo <= hi && hi <= 65535 => (lo, hi),
                                _ => (1, 65535),
                            }
                        }
                        None => match part.parse::<u64>() {
                            Ok(n) if (1..=65535).contains(&n) => (n, n),
                            _ => (1, 65535),
                        },
                    }
                })
                .collect();
        }
    }
    port_span(ib).into_iter().collect()
}

fn spans_any_overlap(a: &[(u64, u64)], b: &[(u64, u64)]) -> bool {
    a.iter().any(|x| b.iter().any(|y| spans_overlap(*x, *y)))
}

/// Listen-address overlap: wildcard (absent/empty/0.0.0.0/::)
/// overlaps everything; specific addresses overlap only when
/// equal (v4-mapped v6 normalized). Loopback vs public and
/// v4 vs v6 specifics can coexist (B-C16).
fn listen_overlap(a: &Value, b: &Value) -> bool {
    fn norm(ib: &Value) -> Option<String> {
        let raw = ib
            .get("listen")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_matches(|c: char| crate::domain::yaml_ws(c))
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        match raw.as_str() {
            "" | "0.0.0.0" | "::" | "*" => None,
            _ => Some(
                raw.strip_prefix("::ffff:")
                    .map(|v| v.to_string())
                    .unwrap_or(raw),
            ),
        }
    }
    match (norm(a), norm(b)) {
        (None, _) | (_, None) => true,
        (Some(x), Some(y)) => x == y,
    }
}

fn spans_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

/// (tcp, udp) bind transports of an inbound. Shadowsocks binds
/// both (xray network tcp,udp; sing-box likewise), hy2/tuic are
/// UDP-only, everything else here is TCP.
fn transports(ib: &Value) -> (bool, bool) {
    let kind = ib
        .get("type")
        .and_then(|v| v.as_str())
        .or_else(|| ib.get("protocol").and_then(|v| v.as_str()));
    match kind {
        Some("hysteria2" | "tuic" | "hysteria" | "wireguard") => (false, true),
        // socks/mixed bind UDP too (xray udp:true, sing-box
        // socks UDP associate); snell likewise. Treating them
        // as TCP-only missed UDP collisions (N-20).
        Some("shadowsocks" | "socks" | "mixed" | "snell") => (true, true),
        _ => {
            // Xray stream transport decides the bind first:
            // kcp/mkcp/quic/hysteria are UDP-only even though
            // the protocol (vless/trojan/...) looks TCP. An
            // unknown stream transport is conservatively both
            // (ds101).
            if let Some(stream) = ib
                .pointer("/streamSettings/network")
                .and_then(|v| v.as_str())
                .map(|v| v.to_ascii_lowercase())
                .filter(|v| !v.is_empty())
            {
                return match stream.as_str() {
                    "kcp" | "mkcp" | "quic" | "hysteria" => (false, true),
                    "tcp" | "raw" | "ws" | "websocket" | "grpc" | "httpupgrade" | "xhttp"
                    | "splithttp" | "http" => (true, false),
                    _ => (true, true),
                };
            }
            // Explicit network pin (xray settings.network /
            // sing-box network) narrows the bind.
            // sing-box network may be an array ["tcp","udp"].
            let net_val = ib
                .pointer("/settings/network")
                .or_else(|| ib.get("network"));
            if let Some(arr) = net_val.and_then(|v| v.as_array()) {
                let has = |n: &str| arr.iter().any(|v| v.as_str() == Some(n));
                return match (has("tcp"), has("udp")) {
                    (true, true) => (true, true),
                    (false, true) => (false, true),
                    (true, false) => (true, false),
                    // Unknown/empty array: conservative both.
                    (false, false) => (true, true),
                };
            }
            let net = net_val.and_then(|v| v.as_str()).unwrap_or("");
            match net {
                "udp" => (false, true),
                "tcp,udp" | "udp,tcp" => (true, true),
                "" | "tcp" => (true, false),
                _ => (true, true),
            }
        }
    }
}

fn transports_overlap(a: &Value, b: &Value) -> bool {
    let (at, au) = transports(a);
    let (bt, bu) = transports(b);
    (at && bt) || (au && bu)
}

/// Cross-core port collision gate (Sydney 2026-12-14 bug 2):
/// merge_inbound only sees the target core's config, so a
/// sing-box trojan could take the xray vless-in TCP port (and
/// vice versa) and both cores would fight at bind time. Check
/// every other core's live config: xray/sing-box inbounds,
/// shadowsocks server_port (TCP+UDP), native hysteria listen
/// (UDP, incl. port-hopping ranges). TCP and UDP-only inbounds
/// may still share a number. A present-but-unparseable other
/// config fails closed: its ports are unknown, not free.
pub fn check_cross_core_collision(
    root: &Path,
    target: CoreKind,
    inbound: &Value,
) -> io::Result<()> {
    let new_spans = port_spans(inbound);
    let Some(new_span) = new_spans.first().copied() else {
        return Ok(());
    };
    let new_port = new_span.0;
    let new_tag = inbound.get("tag").and_then(|v| v.as_str()).unwrap_or("");
    let new_udp = transports(inbound).1;
    let collide = |core_name: &str, other_tag: &str| {
        invalid(format!(
            "inbound {new_tag} port {new_port} collides with existing inbound {other_tag} ({core_name} config); remove it or pick another port"
        ))
    };
    for core in [CoreKind::Xray, CoreKind::SingBox] {
        if core == target {
            continue;
        }
        let rel = core.config_rel();
        // N-54: only NotFound (and an empty file) skip; any other
        // read error means the other core's ports are unknown.
        let text = match crate::safe_open::read_capped_string(
            root.join(rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) if !t.trim().is_empty() => t,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("{rel} unreadable ({e}); refusing to guess its ports are free"),
                ))
            }
        };
        let cfg = crate::jsonc::parse_jsonc(&text).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel} unparseable ({e}); refusing to guess its ports are free"),
            )
        })?;
        if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
            for ib in inbounds {
                if spans_any_overlap(&port_spans(ib), &new_spans)
                    && transports_overlap(ib, inbound)
                    && listen_overlap(ib, inbound)
                {
                    return Err(collide(
                        core.name(),
                        ib.get("tag").and_then(|v| v.as_str()).unwrap_or("?"),
                    ));
                }
            }
        }
    }
    if target != CoreKind::Shadowsocks {
        // ssserver binds TCP+UDP on server_port: any new inbound
        // on that number collides.
        match crate::safe_open::read_capped_string(
            root.join(CoreKind::Shadowsocks.config_rel()),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(text) if !text.trim().is_empty() => {
                // Present-but-unparseable: its port is unknown,
                // not free (fail closed like the JSON cores).
                let cfg = crate::jsonc::parse_jsonc(&text).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{} unparseable ({e}); refusing to guess its ports are free",
                            CoreKind::Shadowsocks.config_rel()
                        ),
                    )
                })?;
                if cfg
                    .get("server_port")
                    .and_then(|v| v.as_u64())
                    .is_some_and(|p| spans_overlap((p, p), new_span))
                {
                    return Err(collide("shadowsocks", "ss-in"));
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{} unreadable ({e}); refusing to guess its ports are free",
                        CoreKind::Shadowsocks.config_rel()
                    ),
                ))
            }
        }
    }
    if target != CoreKind::Hysteria && new_udp {
        // Native hysteria listen: ":443" or ":443,20000-30000"
        // (port hopping). Top-level line only; trafficStats
        // listen is loopback TCP and indented.
        let hy2_text = match crate::safe_open::read_capped_string(
            root.join(CoreKind::Hysteria.config_rel()),
            crate::safe_open::CAP_CONFIG_BYTES,
        ) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{} unreadable ({e}); refusing to guess its ports are free",
                        CoreKind::Hysteria.config_rel()
                    ),
                ))
            }
        };
        if let Some(text) = hy2_text {
            // R11-1: flow / whole-file-indented / explicit-key
            // listen shapes count too; scanning column-0 lines
            // only failed this collision gate open. Scalar
            // decode covers quoted/escaped/tag/anchor values
            // and trailing comments (N-54).
            for rest in crate::domain::yaml_top_values(&text, "listen") {
                let spec = crate::domain::yaml_scalar_value(&rest);
                if spec
                    .chars()
                    .any(|c| !c.is_ascii_graphic() && !crate::domain::yaml_ws(c))
                {
                    continue;
                }
                let Some((_, ports)) = spec.rsplit_once(':') else {
                    continue;
                };
                for part in ports.split(',') {
                    let part = crate::domain::yaml_trim(part);
                    let hit = match part.split_once('-') {
                        Some((a, b)) => {
                            let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) else {
                                continue;
                            };
                            spans_overlap((a, b), new_span)
                        }
                        None => part
                            .parse::<u64>()
                            .is_ok_and(|p| spans_overlap((p, p), new_span)),
                    };
                    if hit {
                        return Err(collide("hysteria", "hy2-in"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Replace-or-append `inbound` by tag inside a parsed core config.
/// Returns true when an existing inbound was replaced.
pub fn merge_inbound(cfg: &mut Value, inbound: Value) -> io::Result<bool> {
    let tag = inbound
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if tag.is_empty() {
        return Err(invalid("inbound has no tag"));
    }
    if !cfg.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "core config is not an object",
        ));
    }
    if cfg.get("inbounds").map(|v| !v.is_array()).unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "core config inbounds is not an array",
        ));
    }
    let inbounds = cfg
        .as_object_mut()
        .ok_or_else(|| invalid("core config is not an object"))?
        .entry("inbounds")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid("core config inbounds is not an array"))?;
    // Port collision against a different-tag inbound (incl.
    // the xray api inbound on its configured port): merging
    // would produce a config that cannot bind. UDP-only types
    // (hysteria2/tuic) may share a number with TCP inbounds.
    // B-C01: duplicate tag inbound would survive the merge
    // with its old credentials; refuse ambiguous config.
    if inbounds
        .iter()
        .filter(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag.as_str()))
        .count()
        > 1
    {
        return Err(invalid(format!(
            "config has duplicate inbound tag {tag}; refusing merge"
        )));
    }
    let new_spans = port_spans(&inbound);
    if let Some(new_span) = new_spans.first().copied() {
        for ib in inbounds.iter() {
            let other_tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if other_tag != tag
                && spans_any_overlap(&port_spans(ib), &new_spans)
                && transports_overlap(ib, &inbound)
                && listen_overlap(ib, &inbound)
            {
                return Err(invalid(format!(
                    "inbound {tag} port {} collides with existing inbound {other_tag}",
                    new_span.0
                )));
            }
        }
    }
    if let Some(slot) = inbounds
        .iter_mut()
        .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag.as_str()))
    {
        *slot = inbound;
        Ok(true)
    } else {
        inbounds.push(inbound);
        Ok(false)
    }
}

/// Remove an inbound by tag; returns whether one was present.
pub fn remove_inbound(cfg: &mut Value, tag: &str) -> bool {
    if let Some(arr) = cfg.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
        let before = arr.len();
        arr.retain(|i| i.get("tag").and_then(|v| v.as_str()) != Some(tag));
        return arr.len() != before;
    }
    false
}

fn load_or_skeleton(root: &Path, core: CoreKind) -> io::Result<Value> {
    let rel = core.config_rel();
    // N-20: only a genuinely absent (or empty) config gets a
    // skeleton. A present-but-unreadable config (invalid UTF-8,
    // permission, oversize) must fail closed -- the old `_ =>`
    // arm silently replaced it with a skeleton, destroying
    // every existing inbound.
    match crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES) {
        Ok(text) if !text.trim().is_empty() => crate::jsonc::parse_jsonc(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: {e}"))),
        Ok(_) => Ok(skeleton(core)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(skeleton(core)),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("{rel} unreadable ({e}); refusing to overwrite it with a skeleton"),
        )),
    }
}

/// Shared apply path: merge inbound + .env pairs + subscription
/// link in one Tx. `link_prefix` strips stale links of this proto.
#[allow(clippy::too_many_arguments)]
fn apply_addon_preserving(
    root: &Path,
    core: CoreKind,
    mut inbound: Value,
    env_pairs: &[(String, String)],
    link: Option<String>,
    link_fragment: &str,
    label: &str,
    also_remove: &[&str],
    preserve_tag: Option<&str>,
) -> io::Result<Vec<String>> {
    let rel = core.config_rel().to_string();
    // v230 C3: recover crashed journals before reading state.
    tx::recover(root)?;
    check_cross_core_collision(root, core, &inbound)?;
    let mut cfg = load_or_skeleton(root, core)?;
    // v207: extra clients are preserved from THIS snapshot (the
    // one being merged), not a stale earlier read in the caller.
    if let Some(tag) = preserve_tag {
        let slot_ptr = if inbound.pointer("/settings/clients").is_some() {
            "/settings/clients"
        } else if inbound.pointer("/settings/accounts").is_some() {
            "/settings/accounts"
        } else {
            "/users"
        };
        let extra: Vec<Value> = cfg
            .get("inbounds")
            .and_then(|v| v.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
            })
            .and_then(|old| old.pointer(slot_ptr).and_then(|v| v.as_array()))
            .filter(|u| u.len() > 1)
            .map(|u| u[1..].to_vec())
            .unwrap_or_default();
        if !extra.is_empty() {
            if let Some(Value::Array(new_users)) = inbound.pointer_mut(slot_ptr) {
                if !new_users.is_empty() {
                    new_users.extend(extra);
                }
            }
        }
    }
    // Legacy tags of the same add-on (e.g. pre-alignment
    // trojan-in) must not survive alongside the aligned
    // inbound, and are removed BEFORE the merge so a legacy
    // inbound on the target port does not trip the merge
    // collision gate (ds101). Their routing refs die too.
    for tag in also_remove {
        remove_inbound(&mut cfg, tag);
        strip_routing_refs(&mut cfg, tag);
    }
    let replaced = merge_inbound(&mut cfg, inbound)?;
    // v230 C1: converge routing with cn-block policy in the
    // same Tx (skeleton or existing config alike). Unknown
    // policy fails closed; cn-on derived artifacts are synced
    // post-commit below, before any caller restart.
    if crate::schema::cn_block_state(root) == "unknown" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cn-block policy exists but is unreadable/corrupt; refusing add-on deploy",
        ));
    }
    let policy = crate::schema::load_policy(root);
    let cn_on = crate::schema::policy_enabled(&policy);
    match core {
        CoreKind::SingBox => {
            crate::cnblock::inject_singbox(&mut cfg, cn_on, &policy, "/etc/ddr/cn-block")?
        }
        _ => crate::cnblock::inject_xray_dialect(
            &mut cfg,
            cn_on,
            &policy,
            crate::cnblock::xray_dialect_at(root),
        )?,
    }
    let cfg_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
    );

    let env_cur = read_env_cur(root)?;
    let env_text = env_lossless_edit_checked(&env_cur, env_pairs)?;

    // Replace only this add-on's main identity; multi-user and
    // other protocols' links survive verbatim.
    let scheme = if link_fragment == "Trojan-Reality" {
        "trojan"
    } else {
        "socks5"
    };
    let sub_text = subscription::merge(
        &subscription::read_existing(root),
        &[(scheme, link_fragment)],
        link.as_slice(),
    );

    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        tx.write_owned(
            &rel,
            cfg_text.as_bytes(),
            0o600,
            tx::owned_for_rel(root, &rel),
        )?;
        tx.write("etc/ddr/.env", env_text.as_bytes(), 0o600)?;
        for (rel2, data) in subscription::files(&sub_text) {
            tx.write(&rel2, &data, 0o600)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    let _ = tx::chown_service_config(root, &rel);
    if core == CoreKind::Xray {
        crate::tx::publish_xray_desired(root);
    }
    let mut notes = vec![format!(
        "{label} {} in {rel}; .env updated; subscription {}",
        if replaced { "updated" } else { "added" },
        if link.is_some() {
            "link refreshed"
        } else {
            "no link (--server unset)"
        }
    )];
    if cn_on {
        // Derived artifacts (abox-cn.json / ss ACL) + every
        // core converged before the caller restarts anything.
        // Failure = committed-but-not-synced, never success:
        // the caller must not restart into an unblocked config.
        match crate::cnblock::sync_configs_dialect(root, crate::cnblock::xray_dialect_at(root)) {
            Ok(sync_notes) => notes.extend(sync_notes),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("add-on committed but cn-block sync failed: {e}"),
                ));
            }
        }
    }
    Ok(notes)
}

pub fn apply_trojan(root: &Path, spec: &TrojanSpec) -> io::Result<Vec<String>> {
    let inbound = spec.inbound()?;
    let link = spec.link()?;
    // Bash uniqueness gate + multi-user preservation: an existing
    // trojan-landing must be a single genuine Trojan inbound (a
    // foreign/duplicated tag is refused, never silently replaced),
    // and clients[1:] / users[1:] survive the redeploy.
    let cfg = load_or_skeleton(root, spec.core)?;
    let same: Vec<&Value> = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|i| i.get("tag").and_then(|v| v.as_str()) == Some(TROJAN_TAG))
                .collect()
        })
        .unwrap_or_default();
    if same.len() > 1
        || same.first().is_some_and(|i| {
            let kind = match spec.core {
                CoreKind::Xray => i.get("protocol").and_then(|v| v.as_str()),
                _ => i.get("type").and_then(|v| v.as_str()),
            };
            kind != Some("trojan")
        })
    {
        return Err(invalid(format!(
            "tag '{TROJAN_TAG}' is already used by an independent inbound (not a Trojan inbound) or appears more than once; refusing to replace it"
        )));
    }
    let _ = &same;
    apply_addon_preserving(
        root,
        spec.core,
        inbound,
        &[("TROJAN_PORT".into(), spec.port.to_string())],
        link,
        "Trojan-Reality",
        &format!("trojan-reality {}:{}", spec.core.name(), spec.port),
        &[TROJAN_LEGACY_TAG],
        Some(TROJAN_TAG),
    )
}

pub fn apply_socks(root: &Path, spec: &SocksSpec) -> io::Result<Vec<String>> {
    let inbound = spec.inbound()?;
    let link = spec.link()?;
    // Same gate as apply_trojan (ds101): an existing socks-in
    // must be a single genuine socks/mixed inbound (a foreign
    // or duplicated tag is refused, never silently replaced
    // or left duplicated), and accounts[1:] / users[1:]
    // survive the redeploy.
    let cfg = load_or_skeleton(root, spec.core)?;
    let same: Vec<&Value> = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|i| i.get("tag").and_then(|v| v.as_str()) == Some("socks-in"))
                .collect()
        })
        .unwrap_or_default();
    if same.len() > 1
        || same.first().is_some_and(|i| {
            let kind = match spec.core {
                CoreKind::Xray => i.get("protocol").and_then(|v| v.as_str()),
                _ => i.get("type").and_then(|v| v.as_str()),
            };
            match spec.core {
                CoreKind::Xray => kind != Some("socks"),
                _ => !matches!(kind, Some("socks" | "mixed")),
            }
        })
    {
        return Err(invalid(
            "tag 'socks-in' is already used by an independent inbound (not a SOCKS inbound) or appears more than once; refusing to replace it",
        ));
    }
    if let Some(old) = same.first() {
        let old_users = match spec.core {
            CoreKind::Xray => old.pointer("/settings/accounts").and_then(|v| v.as_array()),
            _ => old.get("users").and_then(|v| v.as_array()),
        };
        if let Some(old_users) = old_users.filter(|u| u.len() > 1) {
            if spec.user.is_empty() {
                return Err(invalid(format!(
                    "socks-in still has {} extra account(s); a noauth redeploy would drop or silently keep them -- remove them first (users remove --core {} --tag socks-in)",
                    old_users.len() - 1,
                    spec.core.name()
                )));
            }
            // Preservation itself happens in apply_addon_preserving
            // from the merge snapshot (v207).
        }
    }
    apply_addon_preserving(
        root,
        spec.core,
        inbound,
        &[
            ("SOCKS_PORT".into(), spec.port.to_string()),
            ("SOCKS_USER".into(), spec.user.clone()),
            ("SOCKS_PASS".into(), spec.password.clone()),
            ("SOCKS_PROTO".into(), spec.proto.clone()),
        ],
        link,
        "A-Box-SOCKS5",
        &format!("socks5 {}:{}", spec.core.name(), spec.port),
        &[],
        Some("socks-in"),
    )
}

/// Remove trojan-landing (+ legacy trojan-in) / socks-in, clear
/// its .env port and drop its link.
pub fn remove_addon(root: &Path, core: CoreKind, kind: &str) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let (tags, mut env_pairs, prefix): (&[&str], Vec<(String, String)>, &str) = match kind {
        "trojan" => (
            &[TROJAN_TAG, TROJAN_LEGACY_TAG],
            vec![("TROJAN_PORT".into(), String::new())],
            "Trojan-Reality",
        ),
        "socks5" | "socks" => (
            &["socks-in"],
            vec![
                ("SOCKS_PORT".into(), String::new()),
                ("SOCKS_USER".into(), String::new()),
                ("SOCKS_PASS".into(), String::new()),
                ("SOCKS_PROTO".into(), String::new()),
            ],
            "A-Box-SOCKS5",
        ),
        other => return Err(invalid(format!("unknown addon {other} (trojan|socks5)"))),
    };
    if !matches!(core, CoreKind::Xray | CoreKind::SingBox) {
        return Err(invalid("core must be xray|sing-box"));
    }
    let rel = core.config_rel().to_string();
    // N-20: remove must be side-effect-free when there is
    // nothing to remove: no skeleton config, no .env, no
    // subscription files created on a never-deployed core, and
    // .env/link are only cleared once the tag is gone from
    // BOTH cores (the other core may still serve it).
    // v207: only NotFound proves absence. A directory/FIFO/
    // symlink/unreadable config must fail closed, not bypass the
    // load gate and clear .env/subscription state.
    let config_exists = match std::fs::symlink_metadata(root.join(&rel)) {
        Ok(m) if m.file_type().is_file() => true,
        Ok(_) => {
            return Err(invalid(format!(
                "{rel} exists but is not a regular file; refusing to treat it as absent"
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let mut cfg = if config_exists {
        load_or_skeleton(root, core)?
    } else {
        skeleton(core)
    };
    // Registry users on this core/tag would be orphaned by
    // the delete (ds101, same gate as remove_main_inbound).
    for tag in tags {
        let users = registry_user_count(root, core.name(), tag)?;
        if users > 0 {
            return Err(invalid(format!(
                "{}/{tag} still has {users} registry user(s); remove them first (users remove --core {} --tag {tag})",
                core.name(),
                core.name()
            )));
        }
    }
    let cfg_before = cfg.clone();
    let mut removed = false;
    for tag in tags {
        removed = remove_inbound(&mut cfg, tag) || removed;
        // Routing refs to a deleted tag must not linger and
        // resurrect on a later redeploy of the same tag.
        strip_routing_refs(&mut cfg, tag);
    }
    let cfg_changed = cfg != cfg_before;
    let other = if core == CoreKind::Xray {
        CoreKind::SingBox
    } else {
        CoreKind::Xray
    };
    let still_elsewhere = config_tags(root, other)?
        .iter()
        .any(|t| tags.contains(&t.as_str()));
    if !removed && !config_exists && !still_elsewhere {
        // Nothing deployed anywhere: still clear a stale .env
        // record / link if they exist, but create nothing.
        let env_exists = root.join("etc/ddr/.env").is_file();
        let sub_exists = !subscription::read_existing(root).trim().is_empty();
        if !env_exists && !sub_exists {
            return Ok(vec![format!("{kind} absent from {rel}; nothing to remove")]);
        }
    }
    let cfg_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
    );
    // .env is only rewritten when the tag is gone everywhere;
    // only then must it be readable.
    let env_cur = if still_elsewhere {
        String::new()
    } else {
        read_env_cur(root)?
    };
    // v207: legacy MODE=SOCKS must die with the socks deployment.
    if kind != "trojan"
        && env_cur.lines().any(|l| {
            l.trim()
                .strip_prefix("MODE=")
                .is_some_and(|v| v.trim().trim_matches('"').trim_matches('\'') == "SOCKS")
        })
    {
        env_pairs.push(("MODE".into(), String::new()));
    }
    let scheme = if prefix == "Trojan-Reality" {
        "trojan"
    } else {
        "socks5"
    };
    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        if cfg_changed {
            tx.write_owned(
                &rel,
                cfg_text.as_bytes(),
                0o600,
                tx::owned_for_rel(root, &rel),
            )?;
        }
        if !still_elsewhere {
            let env_text = env_lossless_edit_checked(&env_cur, &env_pairs)?;
            if root.join("etc/ddr/.env").is_file() || !env_text.trim().is_empty() {
                tx.write("etc/ddr/.env", env_text.as_bytes(), 0o600)?;
            }
            let sub_text =
                subscription::strip(&subscription::read_existing(root), &[(scheme, prefix)]);
            if !sub_text.trim().is_empty() || !subscription::read_existing(root).trim().is_empty() {
                for (rel2, data) in subscription::files(&sub_text) {
                    tx.write(&rel2, &data, 0o600)?;
                }
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    Ok(vec![format!(
        "{kind} {} from {rel}{}",
        if removed { "removed" } else { "absent" },
        if still_elsewhere {
            "; still present in the other core, .env/link kept"
        } else {
            "; .env cleared"
        }
    )])
}

/// Main-stack inbound tags a single delete may target. Add-on
/// tags keep their own remove legs (trojan/socks5/tuic/...);
/// `api` is the loopback management inbound, never a node.
pub const MAIN_INBOUND_TAGS: &[&str] = &["vless-in", "xhttp", "ss-in", "hy2-in"];

fn main_link_identity(tag: &str) -> Option<(&'static str, &'static str)> {
    match tag {
        "vless-in" => Some(("vless", "A-Box-VLESS")),
        "xhttp" => Some(("vless", "XHTTP")),
        "ss-in" => Some(("ss", "A-Box-SS2022")),
        "hy2-in" => Some(("hysteria2", "A-Box-Hy2")),
        _ => None,
    }
}

/// Tags present in one JSON core config. Only a missing (or
/// empty) config contributes none; an unreadable/unparseable
/// config is an error, never "no inbounds" -- callers decide
/// .env/link/MODE cleanup from this, so guessing would clear
/// state for a tag that may still be served (ds101).
fn config_tags(root: &Path, core: CoreKind) -> io::Result<Vec<String>> {
    let rel = core.config_rel();
    let text = match crate::safe_open::read_capped_string(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("{rel} unreadable ({e}); refusing to guess its inbounds are gone"),
            ))
        }
    };
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let cfg = crate::jsonc::parse_jsonc(&text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{rel} unparseable ({e}); refusing to guess its inbounds are gone"),
        )
    })?;
    if !cfg.is_object() || cfg.get("inbounds").map(|v| !v.is_array()).unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{rel} inbounds is not an array; refusing to guess its inbounds are gone"),
        ));
    }
    Ok(cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.get("tag").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default())
}

/// Native hysteria inbound present: a TOP-LEVEL `listen:` line
/// only (column zero, as generated and as the cross-core gate
/// reads it). An indented nested key such as
/// trafficStats.listen is not the main inbound (ds101).
/// Unreadable yaml is an error, not absence.
fn hy2_yaml_present(root: &Path) -> io::Result<bool> {
    match crate::safe_open::read_capped_string(
        root.join("etc/hysteria/config.yaml"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        // R11-1: any legal document shape (flow / indented /
        // explicit key), not column-0 lines only.
        Ok(y) => Ok(crate::domain::yaml_has_top_key(&y, "listen")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!("etc/hysteria/config.yaml unreadable ({e}); refusing to guess hy2-in is gone"),
        )),
    }
}

/// Drop `tag` from routing-rule inbound references (xray
/// `routing.rules[].inboundTag`, sing-box
/// `route.rules[].inbound` string-or-array). A rule left with
/// no inbound reference is dropped whole: keeping it would
/// silently widen it to match every inbound.
fn strip_routing_refs(cfg: &mut Value, tag: &str) -> usize {
    let mut dropped = 0;
    for (parent, key, field) in [
        ("routing", "rules", "inboundTag"),
        ("route", "rules", "inbound"),
    ] {
        let Some(rules) = cfg
            .get_mut(parent)
            .and_then(|v| v.get_mut(key))
            .and_then(|v| v.as_array_mut())
        else {
            continue;
        };
        fn strip_in(rules: &mut Vec<Value>, field: &str, tag: &str) -> usize {
            let before = rules.len();
            rules.retain_mut(|rule| {
                let Some(obj) = rule.as_object_mut() else {
                    return true;
                };
                // Logical sub-rules (sing-box type:logical).
                if let Some(Value::Array(sub)) = obj.get_mut("rules") {
                    strip_in(sub, field, tag);
                    if sub.is_empty() {
                        return false;
                    }
                }
                match obj.get_mut(field) {
                    Some(Value::Array(tags)) => {
                        tags.retain(|t| t.as_str() != Some(tag));
                        !tags.is_empty()
                    }
                    Some(Value::String(t)) => t != tag,
                    _ => true,
                }
            });
            before - rules.len()
        }
        dropped += strip_in(rules, field, tag);
    }
    dropped
}

/// Non-main registry users on (core, tag): deleting the inbound
/// under them would orphan their accounts, so the delete is
/// refused until they are removed (users remove). Reads the
/// registry file directly; identity is content-checked.
fn registry_user_count(root: &Path, core_name: &str, tag: &str) -> io::Result<usize> {
    let enc = |s: &str| s.replace('%', "%25").replace('/', "%2F");
    let rel = format!("etc/ddr/users.d/{}__{}.json", enc(core_name), enc(tag));
    let text = match crate::safe_open::read_capped_string(
        root.join(&rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let reg: Value = serde_json::from_str(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: {e}")))?;
    if reg.get("core").and_then(|v| v.as_str()) != Some(core_name)
        || reg.get("tag").and_then(|v| v.as_str()) != Some(tag)
    {
        return Err(invalid(format!(
            "registry {rel} identity mismatch; refusing inbound delete"
        )));
    }
    // B-C16: non-array users is corrupt, not zero users --
    // delete protection must fail closed.
    let users = reg.get("users").and_then(|v| v.as_array()).ok_or_else(|| {
        invalid(format!(
            "registry {rel} users is not an array; refusing inbound delete"
        ))
    })?;
    if users.iter().any(|u| !u.is_object()) {
        return Err(invalid(format!(
            "registry {rel} has non-object user row; refusing inbound delete"
        )));
    }
    Ok(users
        .iter()
        .filter(|u| u.get("name").and_then(|v| v.as_str()) != Some("main"))
        .count())
}

/// Delete ONE main-stack inbound (vless-in / xhttp / ss-in /
/// hy2-in) from one core, leaving every other inbound, core,
/// add-on and secret untouched. Config + .env + subscription
/// land in one Tx. Semantics:
/// - absent tag, duplicate tag, `api`, add-on tags and a
///   missing config are refused (never a fake success, never a
///   skeleton config created by a delete);
/// - routing rules referencing the tag are narrowed/dropped;
/// - the subscription link and .env port/SNI keys are cleared
///   only when the tag no longer exists in ANY core (the same
///   tag in the other core still serves the same link);
/// - MODE is rewritten to the representable remaining mode, or
///   cleared when the remainder has no MODE name (subscription
///   rebuild filters main links by live config tags, so a
///   cleared MODE cannot resurrect the deleted link);
/// - secrets (UUID/passwords/Reality keys) are kept for a
///   later redeploy, exactly like add-on removes keep theirs;
/// - standalone hysteria: the yaml IS the inbound, so the file
///   is deleted in the same Tx (certificates are kept).
///
/// Service restart is the caller's live step.
pub fn remove_main_inbound(root: &Path, core: CoreKind, tag: &str) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    if tag == "api" {
        return Err(invalid(
            "inbound 'api' is the loopback management inbound, not a node; refusing to delete it",
        ));
    }
    if !MAIN_INBOUND_TAGS.contains(&tag) {
        return Err(invalid(format!(
            "inbound {tag:?} is not a main-stack inbound ({}); add-ons have their own remove command",
            MAIN_INBOUND_TAGS.join("|")
        )));
    }
    if core == CoreKind::Shadowsocks {
        return Err(invalid(
            "standalone shadowsocks has a single inbound; use uninstall --family shadowsocks",
        ));
    }
    if core == CoreKind::Hysteria && tag != "hy2-in" {
        return Err(invalid("hysteria core only carries the hy2-in inbound"));
    }
    if core == CoreKind::Xray && tag == "hy2-in" {
        return Err(invalid("xray has no hy2-in inbound (sing-box|hysteria)"));
    }
    let registry_core = if core == CoreKind::Hysteria {
        "hy2"
    } else {
        core.name()
    };
    let users = registry_user_count(root, registry_core, tag)?;
    if users > 0 {
        return Err(invalid(format!(
            "{}/{tag} still has {users} registry user(s); remove them first (users remove --core {registry_core} --tag {tag})",
            core.name()
        )));
    }

    let rel = core.config_rel().to_string();
    // Remaining main tags across every core AFTER this delete,
    // computed from the pre-delete state minus the target.
    let mut remaining: Vec<String> = Vec::new();
    for c in [CoreKind::Xray, CoreKind::SingBox] {
        for t in config_tags(root, c)? {
            if MAIN_INBOUND_TAGS.contains(&t.as_str()) && !remaining.contains(&t) {
                remaining.push(t);
            }
        }
    }
    // hy2-in in a JSON core (sing-box) is distinct from the
    // native yaml inbound: deleting one must keep the tag
    // (and its .env keys/link/MODE) while the other serves.
    let json_hy2 = remaining.iter().any(|t| t == "hy2-in");
    let yaml_hy2 = hy2_yaml_present(root)?;
    if yaml_hy2 && !json_hy2 {
        remaining.push("hy2-in".into());
    }

    let mut notes: Vec<String> = Vec::new();
    let mut cfg_text: Option<String> = None;
    if core == CoreKind::Hysteria {
        if !yaml_hy2 {
            return Err(invalid(format!(
                "hysteria/hy2-in not found ({rel} missing or has no listen:)"
            )));
        }
        if json_hy2 {
            notes.push(
                "hy2-in still present in another core; its link and .env keys are kept".into(),
            );
        } else {
            remaining.retain(|t| t != "hy2-in");
        }
        notes.push(format!(
            "hysteria/hy2-in removed ({rel} deleted; certificates kept)"
        ));
    } else {
        let text = crate::safe_open::read_capped_string(
            root.join(&rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .map_err(|e| {
            invalid(format!(
                "{}/{tag} not found: config {rel} unreadable ({e}); nothing deleted",
                core.name()
            ))
        })?;
        let mut cfg = crate::jsonc::parse_jsonc(&text)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: {e}")))?;
        let count = cfg
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter(|i| i.get("tag").and_then(|v| v.as_str()) == Some(tag))
                    .count()
            })
            .unwrap_or(0);
        if count == 0 {
            return Err(invalid(format!(
                "{}/{tag} not found in {rel}; nothing deleted",
                core.name()
            )));
        }
        if count > 1 {
            return Err(invalid(format!(
                "{}/{tag} appears {count} times in {rel}; refusing ambiguous delete",
                core.name()
            )));
        }
        remove_inbound(&mut cfg, tag);
        let dropped = strip_routing_refs(&mut cfg, tag);
        if dropped > 0 {
            notes.push(format!(
                "dropped {dropped} routing rule(s) that referenced only {tag}"
            ));
        }
        // The tag may still live in the other core; only then
        // does it leave the remaining set.
        let other = if core == CoreKind::Xray {
            CoreKind::SingBox
        } else {
            CoreKind::Xray
        };
        let still_elsewhere =
            config_tags(root, other)?.iter().any(|t| t == tag) || (tag == "hy2-in" && yaml_hy2);
        if !still_elsewhere {
            remaining.retain(|t| t != tag);
        } else {
            notes.push(format!(
                "{tag} still present in another core; its link and .env keys are kept"
            ));
        }
        cfg_text = Some(format!(
            "{}\n",
            serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
        ));
        notes.push(format!("{}/{tag} removed from {rel}", core.name()));
    }

    let has = |t: &str| remaining.iter().any(|r| r == t);
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    let clear = |k: &str, env_pairs: &mut Vec<(String, String)>| {
        env_pairs.push((k.to_string(), String::new()));
    };
    // Only the deleted tag's own keys, and only once the tag is
    // gone from every core.
    if !has(tag) {
        match tag {
            "vless-in" => {
                clear("VLESS_PORT", &mut env_pairs);
                clear("VISION_SNI", &mut env_pairs);
                if !has("xhttp") {
                    clear("VLESS_SNI", &mut env_pairs);
                }
            }
            "xhttp" => {
                clear("XHTTP_PORT", &mut env_pairs);
                clear("XHTTP_SNI", &mut env_pairs);
                if !has("vless-in") {
                    clear("VLESS_SNI", &mut env_pairs);
                }
            }
            "ss-in" => clear("SS_PORT", &mut env_pairs),
            "hy2-in" => clear("HY2_BASE_PORT", &mut env_pairs),
            _ => {}
        }
    }
    // MODE: only rewritten when one is recorded; the remainder
    // either has a MODE name or MODE is cleared (see doc).
    let env_cur = read_env_cur(root)?;
    // Last MODE= wins (shell semantics), `export MODE=` counts.
    let cur_mode = env_cur
        .lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let l = l
                .strip_prefix("export ")
                .map(|r| r.trim_start())
                .unwrap_or(l);
            l.strip_prefix("MODE=")
        })
        .next_back()
        .unwrap_or("")
        .trim()
        .trim_matches(['"', '\''])
        .to_string();
    if !cur_mode.is_empty() {
        let mut set: Vec<&str> = remaining.iter().map(|s| s.as_str()).collect();
        set.sort_unstable();
        let new_mode = match set.as_slice() {
            ["hy2-in", "ss-in", "vless-in"] => "ALL",
            ["ss-in", "vless-in"] => "VLESS_SS",
            ["vless-in"] => "VISION",
            ["ss-in"] => "SS",
            ["hy2-in"] => "HY2",
            ["xhttp"] => "XHTTP",
            _ => "",
        };
        if new_mode != cur_mode {
            notes.push(format!(
                "MODE {cur_mode} -> {}",
                if new_mode.is_empty() {
                    "(cleared; remainder has no MODE name)"
                } else {
                    new_mode
                }
            ));
            env_pairs.push(("MODE".into(), new_mode.to_string()));
        }
    }
    let env_text = env_lossless_edit_checked(&env_cur, &env_pairs)?;

    let strip: Vec<(&str, &str)> = match main_link_identity(tag) {
        Some(id) if !has(tag) => vec![id],
        _ => Vec::new(),
    };
    let sub_existing = subscription::read_existing(root);
    let sub_text = subscription::strip(&sub_existing, &strip);

    let mut tx = Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        match &cfg_text {
            Some(text) => {
                tx.write_owned(&rel, text.as_bytes(), 0o600, tx::owned_for_rel(root, &rel))?
            }
            None => tx.delete(&rel)?,
        }
        // B-C16: a delete must not create .env/subscription
        // files that never existed.
        if !env_cur.is_empty() {
            tx.write("etc/ddr/.env", env_text.as_bytes(), 0o600)?;
        }
        if !sub_existing.is_empty() {
            for (rel2, data) in subscription::files(&sub_text) {
                tx.write(&rel2, &data, 0o600)?;
            }
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            return Err(crate::tx::err_with_rollback(e, tx.rollback()));
        }
    }
    let _ = tx::chown_service_config(root, &rel);
    if remaining.is_empty() {
        notes.push("no main inbound remains in any core (add-ons, if any, are untouched)".into());
    } else {
        notes.push(format!(
            "remaining main inbound(s): {}",
            remaining.join(", ")
        ));
    }
    Ok(notes)
}

#[cfg(test)]
mod trojan_reality_tests {
    use super::*;

    fn spec(core: CoreKind) -> TrojanSpec {
        TrojanSpec {
            core,
            port: 8443,
            password: "p@ss word".into(),
            sni: "Example.COM".into(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            short_id: "0123abcd".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }

    #[test]
    fn xray_inbound_is_trojan_reality_not_tls() {
        let x = spec(CoreKind::Xray).inbound().unwrap();
        assert_eq!(x["tag"], json!("trojan-landing"));
        assert_eq!(x["protocol"], json!("trojan"));
        assert_eq!(x["port"], json!(8443));
        assert_eq!(
            x["settings"]["clients"][0],
            json!({"password": "p@ss word", "email": "trojan-landing/main"})
        );
        let ss = &x["streamSettings"];
        assert_eq!(ss["network"], json!("tcp"));
        assert_eq!(ss["security"], json!("reality"));
        assert!(ss.get("tlsSettings").is_none(), "{ss}");
        assert_eq!(
            ss["realitySettings"],
            json!({
                "target": "example.com:443",
                "serverNames": ["example.com"],
                "privateKey": "A".repeat(43),
                "shortIds": ["0123abcd"],
                "minClientVer": "1.8.2"
            })
        );
    }

    #[test]
    fn singbox_inbound_is_trojan_reality_not_tls() {
        let sb = spec(CoreKind::SingBox).inbound().unwrap();
        assert_eq!(sb["type"], json!("trojan"));
        assert_eq!(sb["tag"], json!("trojan-landing"));
        assert_eq!(sb["listen_port"], json!(8443));
        assert_eq!(sb["users"][0]["password"], json!("p@ss word"));
        assert_eq!(sb["tls"]["enabled"], json!(true));
        assert_eq!(sb["tls"]["server_name"], json!("example.com"));
        assert!(sb["tls"].get("certificate_path").is_none());
        assert_eq!(
            sb["tls"]["reality"],
            json!({
                "enabled": true,
                "handshake": {"server": "example.com", "server_port": 443},
                "private_key": "A".repeat(43),
                "short_id": ["0123abcd"]
            })
        );
    }

    #[test]
    fn link_matches_bash_trojan_reality_shape() {
        for core in [CoreKind::Xray, CoreKind::SingBox] {
            assert_eq!(
                spec(core).link().unwrap().unwrap(),
                format!(
                    "trojan://p%40ss%20word@203.0.113.7:8443?security=reality\
                     &sni=example.com&fp=chrome&pbk={}&sid=0123abcd&type=tcp#Trojan-Reality",
                    "B".repeat(43)
                )
            );
        }
        let mut no_server = spec(CoreKind::Xray);
        no_server.server = String::new();
        assert_eq!(no_server.link().unwrap(), None);
    }

    #[test]
    fn validation_refuses_bad_reality_material() {
        let mut bad = spec(CoreKind::Xray);
        bad.reality_private_key = "short".into();
        assert!(bad.inbound().is_err());
        let mut bad = spec(CoreKind::Xray);
        bad.reality_public_key = String::new();
        assert!(bad.link().is_err());
        for sid in ["", "abc", "zzzzzzzz", "0123456789abcdef00"] {
            let mut bad = spec(CoreKind::SingBox);
            bad.short_id = sid.into();
            assert!(bad.inbound().is_err(), "sid {sid:?}");
        }
        let bad = spec(CoreKind::Hysteria);
        assert!(bad.inbound().is_err());
        let mut bad = spec(CoreKind::Xray);
        bad.sni = "not a domain".into();
        assert!(bad.inbound().is_err());
    }

    #[test]
    fn apply_preserves_extra_clients_drops_legacy_and_refuses_foreign_tag() {
        let root = std::env::temp_dir().join(format!("abox-trojan-reality-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cfg_rel = "usr/local/etc/xray/config.json";
        fs::create_dir_all(root.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(
            root.join(cfg_rel),
            json!({"inbounds": [
                {"tag": "vless-in", "protocol": "vless", "port": 443},
                {"tag": "trojan-in", "protocol": "trojan", "port": 9443,
                 "streamSettings": {"security": "tls"}},
                {"tag": "trojan-landing", "protocol": "trojan", "port": 8443,
                 "settings": {"clients": [
                     {"password": "old-main", "email": "trojan-landing/main"},
                     {"password": "alice-pw", "email": "trojan-landing/alice"}
                 ]}}
            ]})
            .to_string(),
        )
        .unwrap();
        apply_trojan(&root, &spec(CoreKind::Xray)).unwrap();
        let cfg: Value = serde_json::from_str(
            &crate::safe_open::read_capped_string(
                root.join(cfg_rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        let tags: Vec<&str> = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["tag"].as_str())
            .collect();
        assert_eq!(tags, vec!["vless-in", "trojan-landing"], "{cfg}");
        let clients = &cfg["inbounds"][1]["settings"]["clients"];
        assert_eq!(clients[0]["password"], json!("p@ss word"));
        assert_eq!(clients[1]["password"], json!("alice-pw"));
        let env = crate::safe_open::read_capped_string(
            root.join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(env.contains("TROJAN_PORT='8443'"), "{env}");
        let sub = crate::safe_open::read_capped_string(
            root.join("etc/ddr/subscribe/uri-list.txt"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert!(sub.contains("security=reality"), "{sub}");
        assert!(sub.contains("#Trojan-Reality"), "{sub}");
        // Foreign inbound squatting on trojan-landing: refuse, no write.
        fs::write(
            root.join(cfg_rel),
            json!({"inbounds": [
                {"tag": "trojan-landing", "protocol": "vless", "port": 443}
            ]})
            .to_string(),
        )
        .unwrap();
        assert!(apply_trojan(&root, &spec(CoreKind::Xray)).is_err());
        // Remove clears trojan-landing and legacy trojan-in alike.
        fs::write(
            root.join(cfg_rel),
            json!({"inbounds": [
                {"tag": "trojan-landing", "protocol": "trojan", "port": 8443},
                {"tag": "trojan-in", "protocol": "trojan", "port": 9443}
            ]})
            .to_string(),
        )
        .unwrap();
        remove_addon(&root, CoreKind::Xray, "trojan").unwrap();
        let cfg: Value = serde_json::from_str(
            &crate::safe_open::read_capped_string(
                root.join(cfg_rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 0);
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod cross_core_collision_tests {
    use super::*;

    fn root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("abox-xcore-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("usr/local/etc/xray")).unwrap();
        fs::create_dir_all(dir.join("etc/sing-box")).unwrap();
        fs::create_dir_all(dir.join("etc/hysteria")).unwrap();
        fs::create_dir_all(dir.join("etc/shadowsocks")).unwrap();
        dir
    }

    #[test]
    fn cross_core_tcp_udp_and_ss_collisions() {
        let dir = root("a");
        fs::write(
            dir.join("usr/local/etc/xray/config.json"),
            json!({"inbounds": [
                {"tag": "vless-in", "protocol": "vless", "port": 25301},
                {"tag": "ss-in", "protocol": "shadowsocks", "port": 25302}
            ]})
            .to_string(),
        )
        .unwrap();
        fs::write(dir.join("etc/hysteria/config.yaml"), "listen: :25303\n").unwrap();
        // sing-box trojan (TCP) on xray vless port: collide.
        let trojan = json!({"tag": "trojan-landing", "type": "trojan", "listen_port": 25301});
        assert!(check_cross_core_collision(&dir, CoreKind::SingBox, &trojan).is_err());
        // TCP on native hy2 UDP port: allowed.
        let trojan_udp_port =
            json!({"tag": "trojan-landing", "type": "trojan", "listen_port": 25303});
        assert!(check_cross_core_collision(&dir, CoreKind::SingBox, &trojan_udp_port).is_ok());
        // TUIC (UDP) on native hy2 port: collide.
        let tuic = json!({"tag": "tuic-in", "type": "tuic", "listen_port": 25303});
        assert!(check_cross_core_collision(&dir, CoreKind::SingBox, &tuic).is_err());
        // TUIC (UDP) on xray SS port (tcp+udp): collide.
        let tuic_ss = json!({"tag": "tuic-in", "type": "tuic", "listen_port": 25302});
        assert!(check_cross_core_collision(&dir, CoreKind::SingBox, &tuic_ss).is_err());
        // Free port: allowed. Same-core config is merge_inbound's job.
        let free = json!({"tag": "trojan-landing", "type": "trojan", "listen_port": 25999});
        assert!(check_cross_core_collision(&dir, CoreKind::SingBox, &free).is_ok());
        assert!(check_cross_core_collision(&dir, CoreKind::Xray, &trojan).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    use std::path::PathBuf;
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-proto-fixc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(r: &Path, rel: &str, data: &str) {
        let p = r.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    #[test]
    fn n54_cross_core_read_errors_and_spans() {
        // ss config is a directory: read error must fail closed.
        let r = scratch("ssdir");
        std::fs::create_dir_all(r.join("etc/shadowsocks/config.json")).unwrap();
        let ib = serde_json::json!({"type":"tuic","tag":"tuic-in","port":25303});
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &ib).is_err());
        let _ = std::fs::remove_dir_all(&r);
        // xray config is a directory.
        let r = scratch("xdir");
        std::fs::create_dir_all(r.join("usr/local/etc/xray/config.json")).unwrap();
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &ib).is_err());
        let _ = std::fs::remove_dir_all(&r);
        // hy2 config is a directory (new inbound is UDP).
        let r = scratch("hdir");
        std::fs::create_dir_all(r.join("etc/hysteria/config.yaml")).unwrap();
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &ib).is_err());
        let _ = std::fs::remove_dir_all(&r);
        // hy2 listen with trailing comment.
        let r = scratch("hy2comment");
        write(&r, "etc/hysteria/config.yaml", "listen: :25303 # hy2\n");
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &ib).is_err());
        let _ = std::fs::remove_dir_all(&r);
        // New inbound port span tail vs ss single port.
        let r = scratch("span-ss");
        write(&r, "etc/shadowsocks/config.json", "{\"server_port\":25315}");
        let span = serde_json::json!({"type":"hysteria2","tag":"hy2-in","port":"25310-25320"});
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &span).is_err());
        let _ = std::fs::remove_dir_all(&r);
        // New span tail vs hy2 hopping range.
        let r = scratch("span-hy2");
        write(
            &r,
            "etc/hysteria/config.yaml",
            "listen: :25300,25318-25330\n",
        );
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &span).is_err());
        // Non-overlapping span passes.
        write(&r, "etc/hysteria/config.yaml", "listen: :25400\n");
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &span).is_ok());
        let _ = std::fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod ds101_tests {
    #[test]
    fn v207_port_span_string_forms() {
        assert_eq!(port_span(&json!({"port": "443"})), Some((443, 443)));
        assert_eq!(
            port_span(&json!({"port": "20000-30000"})),
            Some((20000, 30000))
        );
        assert_eq!(port_span(&json!({"port": "bogus"})), Some((1, 65535)));
        assert_eq!(port_span(&json!({"port": "0"})), Some((1, 65535)));
    }
    use super::*;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-proto-ds101-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(r: &Path, rel: &str, data: &str) {
        let p = r.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn read(r: &Path, rel: &str) -> String {
        fs::read_to_string(r.join(rel)).unwrap()
    }
    fn trojan(core: CoreKind) -> TrojanSpec {
        TrojanSpec {
            core,
            port: 8443,
            password: "pw".into(),
            sni: "example.com".into(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            short_id: "0123abcd".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }
    fn socks(core: CoreKind) -> SocksSpec {
        SocksSpec {
            core,
            port: 1080,
            user: "main".into(),
            password: "pw".into(),
            proto: "socks".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }
    const XRAY: &str = "usr/local/etc/xray/config.json";
    const SING: &str = "etc/sing-box/config.json";
    const ENV: &str = "etc/ddr/.env";

    #[test]
    fn ds101_env_read_error_fails_closed() {
        // Non-UTF8 .env: apply must not treat it as empty and
        // overwrite every secret it holds.
        let r = scratch("env-apply");
        write(&r, XRAY, "{\"inbounds\":[]}");
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(r.join(ENV), b"SECRET=\xff\xfe\n").unwrap();
        assert!(apply_socks(&r, &socks(CoreKind::Xray)).is_err());
        assert_eq!(fs::read(r.join(ENV)).unwrap(), b"SECRET=\xff\xfe\n");
        assert_eq!(read(&r, XRAY), "{\"inbounds\":[]}");
        let _ = fs::remove_dir_all(&r);

        let r = scratch("env-remove-addon");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"socks\",\"port\":1080}]}",
        );
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(r.join(ENV), b"SECRET=\xff\xfe\n").unwrap();
        assert!(remove_addon(&r, CoreKind::Xray, "socks5").is_err());
        assert_eq!(fs::read(r.join(ENV)).unwrap(), b"SECRET=\xff\xfe\n");
        assert!(read(&r, XRAY).contains("socks-in"));
        let _ = fs::remove_dir_all(&r);

        let r = scratch("env-remove-main");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"ss-in\",\"protocol\":\"shadowsocks\",\"port\":8388}]}",
        );
        fs::create_dir_all(r.join("etc/ddr")).unwrap();
        fs::write(r.join(ENV), b"SECRET=\xff\xfe\n").unwrap();
        assert!(remove_main_inbound(&r, CoreKind::Xray, "ss-in").is_err());
        assert_eq!(fs::read(r.join(ENV)).unwrap(), b"SECRET=\xff\xfe\n");
        assert!(read(&r, XRAY).contains("ss-in"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_hy2_yaml_delete_keeps_singbox_hy2() {
        let r = scratch("hy2-keep");
        write(
            &r,
            SING,
            "{\"inbounds\":[{\"tag\":\"hy2-in\",\"type\":\"hysteria2\",\"listen_port\":443}]}",
        );
        write(&r, "etc/hysteria/config.yaml", "listen: :8443\n");
        write(&r, ENV, "MODE='HY2'\nHY2_BASE_PORT='443'\n");
        write(
            &r,
            "etc/ddr/subscribe/uri-list.txt",
            "hysteria2://pw@203.0.113.7:443#A-Box-Hy2\n",
        );
        remove_main_inbound(&r, CoreKind::Hysteria, "hy2-in").unwrap();
        assert!(!r.join("etc/hysteria/config.yaml").exists());
        let env = read(&r, ENV);
        assert!(env.contains("443"), "{env}");
        assert!(env.contains("HY2"), "{env}");
        let sub = read(&r, "etc/ddr/subscribe/uri-list.txt");
        assert!(sub.contains("A-Box-Hy2"), "{sub}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_unreadable_other_core_fails_closed() {
        // Other core unparseable: remove_addon must not conclude
        // the tag is gone everywhere and clear .env/link.
        let r = scratch("other-bad-addon");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"trojan-landing\",\"protocol\":\"trojan\",\"port\":8443}]}",
        );
        write(&r, SING, "{not json");
        write(&r, ENV, "TROJAN_PORT='8443'\n");
        assert!(remove_addon(&r, CoreKind::Xray, "trojan").is_err());
        assert!(read(&r, XRAY).contains("trojan-landing"));
        assert!(read(&r, ENV).contains("8443"));
        let _ = fs::remove_dir_all(&r);

        let r = scratch("other-bad-main");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"ss-in\",\"protocol\":\"shadowsocks\",\"port\":8388}]}",
        );
        write(&r, SING, "{not json");
        write(&r, ENV, "MODE='SS'\nSS_PORT='8388'\n");
        assert!(remove_main_inbound(&r, CoreKind::Xray, "ss-in").is_err());
        assert!(read(&r, XRAY).contains("ss-in"));
        let _ = fs::remove_dir_all(&r);

        // Structurally malformed other config: also unknown.
        let r = scratch("other-shape");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"trojan-landing\",\"protocol\":\"trojan\",\"port\":8443}]}",
        );
        write(&r, SING, "{\"inbounds\":{}}");
        assert!(remove_addon(&r, CoreKind::Xray, "trojan").is_err());
        assert!(read(&r, XRAY).contains("trojan-landing"));
        let _ = fs::remove_dir_all(&r);

        // Hy2 yaml unreadable (directory): presence unknown.
        let r = scratch("hy2-dir");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"ss-in\",\"protocol\":\"shadowsocks\",\"port\":8388}]}",
        );
        fs::create_dir_all(r.join("etc/hysteria/config.yaml")).unwrap();
        write(&r, ENV, "MODE='SS'\nSS_PORT='8388'\n");
        assert!(remove_main_inbound(&r, CoreKind::Xray, "ss-in").is_err());
        assert!(read(&r, XRAY).contains("ss-in"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_socks_foreign_duplicate_and_extra_accounts() {
        let r = scratch("socks-foreign");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"vless\",\"port\":443}]}",
        );
        assert!(apply_socks(&r, &socks(CoreKind::Xray)).is_err());
        assert!(read(&r, XRAY).contains("vless"));
        let _ = fs::remove_dir_all(&r);

        let r = scratch("socks-xray-mixed");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"socks-in\",\"protocol\":\"mixed\",\"port\":1080}]}",
        );
        assert!(apply_socks(&r, &socks(CoreKind::Xray)).is_err());
        let _ = fs::remove_dir_all(&r);

        let r = scratch("socks-dup");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[\
             {\"tag\":\"socks-in\",\"protocol\":\"socks\",\"port\":1080},\
             {\"tag\":\"socks-in\",\"protocol\":\"socks\",\"port\":1081}]}",
        );
        assert!(apply_socks(&r, &socks(CoreKind::Xray)).is_err());
        let _ = fs::remove_dir_all(&r);

        let r = scratch("socks-extra");
        write(
            &r,
            XRAY,
            &json!({"inbounds": [{"tag": "socks-in", "protocol": "socks", "port": 1080,
                "settings": {"auth": "password", "udp": true, "accounts": [
                    {"user": "main", "pass": "old"},
                    {"user": "alice", "pass": "alice-pw"}]}}]})
            .to_string(),
        );
        apply_socks(&r, &socks(CoreKind::Xray)).unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, XRAY)).unwrap();
        let accounts = &cfg["inbounds"][0]["settings"]["accounts"];
        assert_eq!(accounts.as_array().unwrap().len(), 2, "{cfg}");
        assert_eq!(accounts[1]["user"], json!("alice"));
        // Noauth redeploy must not silently drop/keep extras.
        let mut noauth = socks(CoreKind::Xray);
        noauth.user = String::new();
        noauth.password = String::new();
        noauth.listen = "127.0.0.1".into();
        assert!(apply_socks(&r, &noauth).is_err());
        let _ = fs::remove_dir_all(&r);

        // Sing-box mixed -> socks keeps extra users.
        let r = scratch("socks-mixed");
        write(
            &r,
            SING,
            &json!({"inbounds": [{"tag": "socks-in", "type": "mixed", "listen_port": 1080,
                "users": [{"username": "main", "password": "old"},
                          {"username": "alice", "password": "alice-pw"}]}]})
            .to_string(),
        );
        apply_socks(&r, &socks(CoreKind::SingBox)).unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, SING)).unwrap();
        assert_eq!(cfg["inbounds"][0]["users"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][0]["users"][1]["username"], json!("alice"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_remove_addon_registry_users_refused() {
        let r = scratch("reg-trojan");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"trojan-landing\",\"protocol\":\"trojan\",\"port\":8443}]}",
        );
        write(
            &r,
            "etc/ddr/users.d/xray__trojan-landing.json",
            "{\"core\":\"xray\",\"tag\":\"trojan-landing\",\"users\":\
             [{\"name\":\"main\"},{\"name\":\"alice\"}]}",
        );
        assert!(remove_addon(&r, CoreKind::Xray, "trojan").is_err());
        assert!(read(&r, XRAY).contains("trojan-landing"));
        let _ = fs::remove_dir_all(&r);

        let r = scratch("reg-socks");
        write(
            &r,
            SING,
            "{\"inbounds\":[{\"tag\":\"socks-in\",\"type\":\"socks\",\"listen_port\":1080}]}",
        );
        write(
            &r,
            "etc/ddr/users.d/sing-box__socks-in.json",
            "{\"core\":\"sing-box\",\"tag\":\"socks-in\",\"users\":\
             [{\"name\":\"main\"},{\"name\":\"alice\"}]}",
        );
        assert!(remove_addon(&r, CoreKind::SingBox, "socks5").is_err());
        assert!(read(&r, SING).contains("socks-in"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_legacy_trojan_same_port_migrates() {
        let r = scratch("legacy-port");
        write(
            &r,
            XRAY,
            "{\"inbounds\":[{\"tag\":\"trojan-in\",\"protocol\":\"trojan\",\"port\":8443}]}",
        );
        apply_trojan(&r, &trojan(CoreKind::Xray)).unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, XRAY)).unwrap();
        let tags: Vec<&str> = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["tag"].as_str())
            .collect();
        assert_eq!(tags, vec!["trojan-landing"]);
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_hy2_nested_listen_is_not_main() {
        let r = scratch("hy2-nested");
        write(
            &r,
            "etc/hysteria/config.yaml",
            "trafficStats:\n  listen: 127.0.0.1:29173\n  secret: \"x\"\n",
        );
        write(&r, ENV, "MODE='HY2'\nHY2_BASE_PORT='443'\n");
        assert!(remove_main_inbound(&r, CoreKind::Hysteria, "hy2-in").is_err());
        assert!(r.join("etc/hysteria/config.yaml").exists());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds101_streamsettings_udp_transports_collide() {
        let r = scratch("kcp-cross");
        write(
            &r,
            XRAY,
            &json!({"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 25301,
                "streamSettings": {"network": "kcp"}}]})
            .to_string(),
        );
        let tuic = json!({"tag": "tuic-in", "type": "tuic", "listen_port": 25301});
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &tuic).is_err());
        // TCP on a UDP-only kcp port is still allowed.
        let trojan_ib = json!({"tag": "trojan-landing", "type": "trojan", "listen_port": 25301});
        assert!(check_cross_core_collision(&r, CoreKind::SingBox, &trojan_ib).is_ok());
        let _ = fs::remove_dir_all(&r);

        // Same-core merge sees streamSettings quic as UDP.
        let mut cfg = json!({"inbounds": [{"tag": "vless-in", "protocol": "vless",
            "port": 25301, "streamSettings": {"network": "quic"}}]});
        assert!(merge_inbound(&mut cfg, tuic.clone()).is_err());
        // Unknown stream transport: conservative both.
        let mut cfg = json!({"inbounds": [{"tag": "vless-in", "protocol": "vless",
            "port": 25301, "streamSettings": {"network": "weirdnet"}}]});
        assert!(merge_inbound(&mut cfg, tuic).is_err());
    }

    #[test]
    fn ds101_reality_key_padding() {
        assert!(valid_reality_key(&"A".repeat(43)));
        assert!(valid_reality_key(&format!("{}=", "A".repeat(43))));
        assert!(!valid_reality_key(&format!("{}==", "A".repeat(43))));
        assert!(!valid_reality_key(&format!("{}===", "A".repeat(43))));
    }

    #[test]
    fn ds101_server_host_validated() {
        for bad in [
            "evil.example\nvless://x",
            "host.example:8443",
            "a/b.example",
            "a?b.example",
            "a#b.example",
            "a@b.example",
            "not a host",
            "[2001:db8::1]",
            "2001:db8::g",
        ] {
            let mut s = trojan(CoreKind::Xray);
            s.server = bad.into();
            assert!(s.link().is_err(), "trojan server {bad:?}");
            let mut s = socks(CoreKind::Xray);
            s.server = bad.into();
            assert!(s.link().is_err(), "socks server {bad:?}");
        }
        let mut s = trojan(CoreKind::Xray);
        s.server = "2001:db8::1".into();
        assert!(s.link().unwrap().unwrap().contains("@[2001:db8::1]:8443"));
        let mut s = socks(CoreKind::Xray);
        s.server = "Example.COM".into();
        assert!(s.link().unwrap().unwrap().contains("@Example.COM:1080"));
        let mut s = socks(CoreKind::Xray);
        s.server = "localhost".into();
        assert!(s.link().unwrap().unwrap().contains("@localhost:1080"));
    }

    #[test]
    fn ds101_routing_refs_stripped_on_addon_paths() {
        let r = scratch("route-remove");
        write(
            &r,
            XRAY,
            &json!({"inbounds": [
                {"tag": "trojan-landing", "protocol": "trojan", "port": 8443},
                {"tag": "vless-in", "protocol": "vless", "port": 443}],
                "routing": {"rules": [
                    {"inboundTag": ["trojan-landing", "vless-in"], "outboundTag": "direct"},
                    {"inboundTag": "trojan-landing", "outboundTag": "block"}]}})
            .to_string(),
        );
        remove_addon(&r, CoreKind::Xray, "trojan").unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, XRAY)).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{cfg}");
        assert_eq!(rules[0]["inboundTag"], json!(["vless-in"]));
        let _ = fs::remove_dir_all(&r);

        // Routing-only residue (inbound already gone) is cleaned
        // and the config actually rewritten.
        let r = scratch("route-only");
        write(
            &r,
            XRAY,
            &json!({"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443}],
                "routing": {"rules": [
                    {"inboundTag": "socks-in", "outboundTag": "block"}]}})
            .to_string(),
        );
        write(&r, ENV, "SOCKS_PORT='1080'\n");
        remove_addon(&r, CoreKind::Xray, "socks5").unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, XRAY)).unwrap();
        assert_eq!(
            cfg["routing"]["rules"].as_array().unwrap().len(),
            0,
            "{cfg}"
        );
        let _ = fs::remove_dir_all(&r);

        // Legacy trojan-in routing refs die with the migration.
        let r = scratch("route-legacy");
        write(
            &r,
            XRAY,
            &json!({"inbounds": [
                {"tag": "trojan-in", "protocol": "trojan", "port": 9443}],
                "routing": {"rules": [
                    {"inboundTag": "trojan-in", "outboundTag": "block"}]}})
            .to_string(),
        );
        apply_trojan(&r, &trojan(CoreKind::Xray)).unwrap();
        let cfg: Value = serde_json::from_str(&read(&r, XRAY)).unwrap();
        assert_eq!(
            cfg["routing"]["rules"].as_array().unwrap().len(),
            0,
            "{cfg}"
        );
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod sweep_v210_b_proto {
    use super::*;
    #[test]
    fn merge_duplicate_tag_refused() {
        let mut cfg = json!({"inbounds":[
            {"tag":"vless-in","port":443},{"tag":"vless-in","port":8443}]});
        assert!(merge_inbound(&mut cfg, json!({"tag":"vless-in","port":443})).is_err());
    }
    #[test]
    fn transports_network_array_and_comma_ports() {
        assert_eq!(
            transports(&json!({"type":"vless","network":["tcp","udp"]})),
            (true, true)
        );
        assert_eq!(
            transports(&json!({"type":"vless","network":["udp"]})),
            (false, true)
        );
        assert_eq!(
            port_spans(&json!({"port":"443,8443"})),
            vec![(443, 443), (8443, 8443)]
        );
        assert!(!spans_any_overlap(
            &port_spans(&json!({"port":"443,8443"})),
            &[(1000, 1000)]
        ));
    }
    #[test]
    fn listen_overlap_matrix() {
        let lo = json!({"listen":"127.0.0.1"});
        let pub_ = json!({"listen":"203.0.113.7"});
        let wild = json!({});
        let v6lo = json!({"listen":"::1"});
        assert!(!listen_overlap(&lo, &pub_));
        assert!(!listen_overlap(&lo, &v6lo));
        assert!(listen_overlap(&lo, &wild));
        assert!(listen_overlap(&lo, &json!({"listen":"::ffff:127.0.0.1"})));
    }
    #[test]
    fn strip_routing_refs_logical() {
        let mut cfg = json!({"route":{"rules":[
            {"type":"logical","mode":"and","rules":[{"inbound":["hy2-in"]}]},
            {"inbound":["vless-in"]}]}});
        assert_eq!(strip_routing_refs(&mut cfg, "hy2-in"), 1);
        assert_eq!(cfg["route"]["rules"].as_array().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod v230_tests {
    use super::*;
    use std::path::PathBuf;

    fn v230_root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-v230-proto-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }
    fn trojan(core: CoreKind) -> TrojanSpec {
        TrojanSpec {
            core,
            port: 8443,
            password: "pw".into(),
            sni: "example.com".into(),
            reality_private_key: "A".repeat(43),
            reality_public_key: "B".repeat(43),
            short_id: "0123abcd".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }
    fn socks(core: CoreKind) -> SocksSpec {
        SocksSpec {
            core,
            port: 1080,
            user: "main".into(),
            password: "pw".into(),
            proto: "socks".into(),
            listen: "::".into(),
            server: "203.0.113.7".into(),
        }
    }
    fn read_cfg(r: &Path, rel: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(r.join(rel)).unwrap()).unwrap()
    }
    fn fld(no: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![(no << 3) | 2, payload.len() as u8];
        v.extend_from_slice(payload);
        v
    }
    fn write_dat_pair(r: &Path) {
        let dir = r.join("usr/local/share/xray");
        fs::create_dir_all(&dir).unwrap();
        let mut dom = vec![0x08, 2];
        dom.extend(fld(2, b"example.cn"));
        let mut entry = fld(1, b"CN");
        entry.extend(fld(2, &dom));
        fs::write(dir.join("geosite.dat"), fld(1, &entry)).unwrap();
        let mut cidr = fld(1, &[1, 2, 3, 0]);
        cidr.extend([0x10, 24]);
        let mut gentry = fld(1, b"CN");
        gentry.extend(fld(2, &cidr));
        fs::write(dir.join("geoip.dat"), fld(1, &gentry)).unwrap();
    }

    #[test]
    fn v230_c1_trojan_skeleton_xray_private_cn_off_and_on() {
        // cn off (no policy file): private depth must be present.
        let r = v230_root("c1-off");
        apply_trojan(&r, &trojan(CoreKind::Xray)).unwrap();
        let cfg = read_cfg(&r, "usr/local/etc/xray/config.json");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|x| x["ip"] == json!(crate::cnblock::XRAY_PRIVATE_CIDRS)
                    && x["outboundTag"] == json!("block")),
            "skeleton xray has no private reject: {cfg}"
        );
        assert_eq!(cfg["routing"]["domainStrategy"], json!("IPOnDemand"));
        let _ = fs::remove_dir_all(&r);
        // cn on: geosite/geoip segment must be injected too.
        let r = v230_root("c1-on");
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true,\"whitelist_tier\":\"off\"}",
        )
        .unwrap();
        apply_trojan(&r, &trojan(CoreKind::Xray)).unwrap();
        let cfg = read_cfg(&r, "usr/local/etc/xray/config.json");
        let text = cfg.to_string();
        assert!(text.contains("geosite:cn"), "cn segment missing: {cfg}");
        assert!(text.contains("127.0.0.0/8"), "private missing: {cfg}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn v230_c1_socks_skeleton_singbox_private_and_cn() {
        let r = v230_root("c1-sb-off");
        apply_socks(&r, &socks(CoreKind::SingBox)).unwrap();
        let cfg = read_cfg(&r, "etc/sing-box/config.json");
        let rules = cfg["route"]["rules"].as_array().unwrap().clone();
        assert!(
            rules.contains(&json!({"network":["tcp"],"action":"sniff"})),
            "no tcp sniff: {cfg}"
        );
        assert!(
            rules.contains(&json!({"action":"resolve"})),
            "no resolve: {cfg}"
        );
        assert!(
            rules.iter().any(|x| x["action"] == json!("reject")
                && x["ip_cidr"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|c| c == "169.254.0.0/16"))),
            "no private reject: {cfg}"
        );
        let _ = fs::remove_dir_all(&r);
        // cn on with geo present: rule_set wired + derived file.
        let r = v230_root("c1-sb-on");
        write_dat_pair(&r);
        fs::write(
            r.join("etc/ddr/.cn-block-policy.json"),
            "{\"version\":1,\"cn_block\":true,\"whitelist_tier\":\"off\"}",
        )
        .unwrap();
        apply_socks(&r, &socks(CoreKind::SingBox)).unwrap();
        let cfg = read_cfg(&r, "etc/sing-box/config.json");
        assert!(
            cfg.to_string().contains("abox-cn"),
            "cn rule_set missing: {cfg}"
        );
        assert!(
            r.join("etc/ddr/cn-block/abox-cn.json").is_file(),
            "derived abox-cn.json missing"
        );
        let _ = fs::remove_dir_all(&r);
    }
}
