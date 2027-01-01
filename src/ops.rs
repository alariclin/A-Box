//! Phase5 leg5 ops equivalence: Clash YAML emit, QR matrix, swap/zram
//! plan, notify message construction, read-only security audit, and
//! cron guard schedule planning.
//!
//! Bash sources of truth:
//! - Clash YAML: src/13-clients.sh write_clash_yaml /
//!   emit_mihomo_vless_proxy_block / _clash_default_nameservers.
//! - QR: src/13-clients.sh generate_qr (qrencode -s 1 -m 2 -t UTF8);
//!   here a dependency-free byte-mode QR encoder (EC level M,
//!   versions 1..=40) replaces the external qrencode binary.
//! - Swap/zram: src/11-dns-backup.sh setup_swap_2g / setup_zram_swap.
//! - Notify/audit/periodic: src/16-optbatch.sh opt_notify_* /
//!   opt_security_audit / opt_cert_inventory / opt_periodic_checks.
//! - Cron blocks: src/06-env-geo.sh setup_health_monitor /
//!   setup_geo_cron, src/10-users-dns.sh USERGUARD block,
//!   src/11-dns-backup.sh _abox_cron_block_known_lines.
//!
//! Almost everything here is a pure function over caller-supplied
//! facts. The one exception is the email sender below
//! (`send_email_message`): Bash sends mail through the local MTA, so
//! the Rust equivalent must spawn it -- argv array, no shell, mail
//! on stdin, bounded by a timeout. No secret is ever formatted into
//! an error string, and notify messages redact secrets in Debug.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

// =====================================================================
// Shared escaping
// =====================================================================

/// JSON/YAML double-quoted scalar escaping, mirroring Bash json_escape
/// usage for Clash password/name fields: the result includes the
/// surrounding double quotes and is valid both as JSON and as a YAML
/// double-quoted scalar.
pub fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // DEL, C1 controls (NEL included), and the Unicode
            // line/paragraph separators are YAML line breaks:
            // emitting them raw lets a crafted name/password
            // break out of the scalar and inject mappings into
            // the subscription (N-20). U+FFFE/U+FFFF are outside
            // YAML's printable set (BMP cap #xFFFD) and parsers
            // reject them raw; the \u escape parses back fine
            // in both YAML and JSON (b16).
            c if (c as u32) < 0x20
                || (0x7f..0xa0).contains(&(c as u32))
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}') =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Plain YAML scalar when byte-identical to the Bash heredoc output
/// is safe (simple token), quoted otherwise.
pub fn yaml_plain_or_quote(s: &str) -> String {
    // Numeric/bool-like scalars must stay strings: plain `123`
    // or `yes` would re-parse as int/bool in YAML and break
    // proxy-group name matching (best-v196 leg1).
    // N-31: hex (0x1a), underscored (1_000), octal (0o17) forms
    // are numeric to YAML parsers too -- but digit-led names
    // like 2022-blake3-aes-128-gcm are plain strings.
    // b16: signed forms re-parse as numbers too (-0x1, -0b101,
    // -0o17, -1_000), so run the prefix/digit checks on the
    // sign-stripped form; the plain charset allows '-', so an
    // unquoted -0x1 in a proxy-group would re-parse as int -1
    // and break name matching.
    let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
    let hex_like = (unsigned.starts_with("0x") || unsigned.starts_with("0X"))
        && unsigned.len() > 2
        && unsigned[2..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'_');
    let oct_like = (unsigned.starts_with("0o") || unsigned.starts_with("0O"))
        && unsigned.len() > 2
        && unsigned[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'7' | b'_'));
    // ds95: binary (0b101) re-parses as int in YAML 1.1 parsers
    // (PyYAML verified); quote it like hex/octal.
    let bin_like = (unsigned.starts_with("0b") || unsigned.starts_with("0B"))
        && unsigned.len() > 2
        && unsigned[2..]
            .bytes()
            .all(|b| matches!(b, b'0' | b'1' | b'_'));
    let numeric_like = hex_like
        || oct_like
        || bin_like
        || (unsigned.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && unsigned.bytes().all(|b| {
                b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_' | b'+' | b'e' | b'E')
            }))
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok_and(|n| n.is_finite())
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "true"
                | "false"
                | "null"
                | "~"
                | "yes"
                | "no"
                | "on"
                | "off"
                | ".inf"
                | "-.inf"
                | "+.inf"
                | ".nan"
        );
    let plain = !s.is_empty()
        && s != "-"
        && !numeric_like
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
    if plain {
        s.to_string()
    } else {
        yaml_quote(s)
    }
}

/// JSON string escaping without surrounding quotes (webhook payloads).
pub fn json_escape(s: &str) -> String {
    let q = yaml_quote(s);
    q[1..q.len() - 1].to_string()
}

// =====================================================================
// 1. Clash / Mihomo YAML subscription generation
// =====================================================================

/// Bootstrap nameservers for the Clash YAML by VPS country
/// (Bash _clash_default_nameservers): CN gets mainland resolvers,
/// everything else (including unknown) gets global defaults. Chinese
/// defaults must never be hard-coded for a non-CN VPS.
pub fn clash_default_nameservers(country: Option<&str>) -> [&'static str; 2] {
    match country {
        Some(c) if c.eq_ignore_ascii_case("CN") => ["223.5.5.5", "119.29.29.29"],
        _ => ["1.1.1.1", "8.8.8.8"],
    }
}

/// One publishable Clash node. Callers must apply the Bash live gates
/// (inbound confirmed live, credential usable) before constructing a
/// node; this layer only refuses structurally unpublishable nodes
/// (empty/N/A host, port 0, empty credential), mirroring the per-leg
/// skip gates in write_clash_yaml.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashNode {
    Vision {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        sni: String,
        public_key: String,
        short_id: String,
        mlkem: bool,
    },
    Xhttp {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        sni: String,
        public_key: String,
        short_id: String,
        mlkem: bool,
        path: String,
        mode: String,
    },
    Hy2 {
        name: String,
        server: String,
        port: u16,
        /// Port-hopping range ("20000-30000"); None = plain node.
        ports: Option<String>,
        password: String,
        /// Explicit trust decision (v232): true = self-signed
        /// (render sni + skip-cert-verify + fingerprint, pin
        /// mandatory); false = ACME/publicly trusted (sni, no
        /// skip). Never inferred from sni presence alone.
        insecure: bool,
        sni: Option<String>,
        fingerprint: Option<String>,
        obfs_password: Option<String>,
    },
    Tuic {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        password: String,
        sni: String,
        congestion_control: String,
        /// Whole-certificate fingerprint of the self-signed
        /// cert; required (skip-cert-verify without it is
        /// MITM-open, same gate as self-signed Hy2).
        fingerprint: String,
    },
    Ss {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
    },
}

impl ClashNode {
    pub fn name(&self) -> &str {
        match self {
            ClashNode::Vision { name, .. }
            | ClashNode::Xhttp { name, .. }
            | ClashNode::Hy2 { name, .. }
            | ClashNode::Tuic { name, .. }
            | ClashNode::Ss { name, .. } => name,
        }
    }
    fn server_port(&self) -> (&str, u16) {
        match self {
            ClashNode::Vision { server, port, .. }
            | ClashNode::Xhttp { server, port, .. }
            | ClashNode::Hy2 { server, port, .. }
            | ClashNode::Tuic { server, port, .. }
            | ClashNode::Ss { server, port, .. } => (server, *port),
        }
    }
    fn validate(&self) -> Result<(), String> {
        let (server, port) = self.server_port();
        // Bash G10a-15: empty or 'N/A' host is not a usable address.
        if server.is_empty() || server == "N/A" {
            return Err(format!("node {}: unusable server host", self.name()));
        }
        if port == 0 {
            return Err(format!("node {}: invalid port 0", self.name()));
        }
        if self.name().is_empty() {
            return Err("node with empty name".to_string());
        }
        // ds95: render_clash_yaml always emits a PROXY group whose
        // members end with the built-in DIRECT; a node carrying
        // either name is ambiguous / self-referential there.
        if matches!(self.name(), "DIRECT" | "PROXY") {
            return Err(format!("node name {} is reserved", self.name()));
        }
        match self {
            ClashNode::Vision {
                uuid,
                sni,
                public_key,
                short_id,
                ..
            }
            | ClashNode::Xhttp {
                uuid,
                sni,
                public_key,
                short_id,
                ..
            } => {
                if uuid.is_empty() {
                    return Err(format!("node {}: empty uuid", self.name()));
                }
                // B-C17: a Reality node without SNI/public-key/
                // short-id renders but can never connect.
                if sni.trim().is_empty() || sni.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(format!("node {}: bad sni", self.name()));
                }
                let pk = public_key.trim_end_matches('=');
                if pk.len() != 43
                    || !pk
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    return Err(format!(
                        "node {}: public-key is not 43-char base64url",
                        self.name()
                    ));
                }
                if short_id.len() > 16
                    || short_id.len() % 2 != 0
                    || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(format!("node {}: bad short-id", self.name()));
                }
            }
            ClashNode::Hy2 {
                password,
                ports,
                sni,
                fingerprint,
                insecure,
                ..
            } => {
                if password.is_empty() {
                    return Err(format!("node {}: empty password", self.name()));
                }
                if let Some(p) = ports {
                    if !valid_hop_ports(p) {
                        return Err(format!("node {}: invalid hop ports", self.name()));
                    }
                }
                // ds95: no SNI renders skip-cert-verify: true, so
                // the fingerprint pin is the only certificate
                // anchor; without it the node is MITM-open.
                // An empty SNI is not a domain node either.
                // F3/v207: fingerprint format gate (garbage pin =
                // silently unverified node).
                if let Some(fp) = fingerprint {
                    if !fp.trim().is_empty() && crate::cert::normalize_pin(fp.trim()).is_none() {
                        return Err(format!(
                            "node {}: fingerprint is not a SHA256 colon-hex pin",
                            self.name()
                        ));
                    }
                }
                match sni {
                    Some(s) if s.trim().is_empty() => {
                        return Err(format!("node {}: empty sni", self.name()));
                    }
                    Some(_) => {}
                    None => {
                        return Err(format!("node {}: Hy2 node without sni", self.name()));
                    }
                }
                // v232: self-signed (insecure) must carry the
                // fingerprint pin; Mihomo checks the leaf
                // fingerprint, and skip+fp together is the
                // stable shape. ACME needs no pin.
                if *insecure && !matches!(fingerprint, Some(fp) if !fp.trim().is_empty()) {
                    return Err(format!(
                        "node {}: self-signed Hy2 node without fingerprint pin",
                        self.name()
                    ));
                }
            }
            ClashNode::Tuic {
                uuid,
                password,
                sni,
                congestion_control,
                fingerprint,
                ..
            } => {
                if !matches!(congestion_control.as_str(), "bbr" | "cubic" | "new_reno") {
                    return Err(format!(
                        "node {}: unknown congestion-control {congestion_control:?}",
                        self.name()
                    ));
                }
                if uuid.is_empty() || password.is_empty() {
                    return Err(format!("node {}: empty uuid/password", self.name()));
                }
                if sni.trim().is_empty() {
                    return Err(format!("node {}: empty sni", self.name()));
                }
                if fingerprint.trim().is_empty() {
                    return Err(format!(
                        "node {}: self-signed TUIC node without fingerprint pin",
                        self.name()
                    ));
                }
                if crate::cert::normalize_pin(fingerprint.trim()).is_none() {
                    return Err(format!(
                        "node {}: fingerprint is not a SHA256 colon-hex pin",
                        self.name()
                    ));
                }
            }
            ClashNode::Ss {
                cipher, password, ..
            } => {
                if password.is_empty() {
                    return Err(format!("node {}: empty password", self.name()));
                }
                const CIPHERS: &[&str] = &[
                    "aes-128-gcm",
                    "aes-256-gcm",
                    "chacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm",
                    "2022-blake3-aes-256-gcm",
                    "2022-blake3-chacha20-poly1305",
                    "aes-128-cfb",
                    "aes-256-cfb",
                    "chacha20-ietf",
                    "xchacha20-ietf-poly1305",
                    "rc4-md5",
                    "aes-128-ctr",
                    "aes-256-ctr",
                    "camellia-128-cfb",
                    "camellia-256-cfb",
                    "salsa20",
                    "chacha20",
                    "none",
                ];
                if !CIPHERS.contains(&cipher.as_str()) {
                    return Err(format!(
                        "node {}: unknown ss cipher {cipher:?}",
                        self.name()
                    ));
                }
            }
        }
        Ok(())
    }
    fn render(&self, out: &mut String) {
        match self {
            ClashNode::Vision {
                name,
                server,
                port,
                uuid,
                sni,
                public_key,
                short_id,
                mlkem,
            } => {
                out.push_str(&format!(
                    "  - name: {}\n    type: vless\n    server: {}\n    port: {port}\n    uuid: {}\n    udp: true\n    tls: true\n    servername: {}\n    client-fingerprint: chrome\n    encryption: \"\"\n    network: tcp\n    flow: xtls-rprx-vision\n    packet-encoding: xudp\n    reality-opts:\n      public-key: {}\n      short-id: {}\n      support-x25519mlkem768: {mlkem}\n    smux:\n      enabled: false\n",
                    yaml_quote(name), yaml_quote(server), yaml_quote(uuid),
                    yaml_quote(sni), yaml_quote(public_key), yaml_quote(short_id),
                ));
            }
            ClashNode::Xhttp {
                name,
                server,
                port,
                uuid,
                sni,
                public_key,
                short_id,
                mlkem,
                path,
                mode,
            } => {
                out.push_str(&format!(
                    "  - name: {}\n    type: vless\n    server: {}\n    port: {port}\n    uuid: {}\n    udp: true\n    tls: true\n    servername: {}\n    client-fingerprint: chrome\n    encryption: \"\"\n    network: xhttp\n    alpn:\n      - h2\n    reality-opts:\n      public-key: {}\n      short-id: {}\n      support-x25519mlkem768: {mlkem}\n    xhttp-opts:\n      path: {}\n      host: {}\n      mode: {}\n    smux:\n      enabled: false\n",
                    yaml_quote(name), yaml_quote(server), yaml_quote(uuid),
                    yaml_quote(sni), yaml_quote(public_key), yaml_quote(short_id),
                    yaml_plain_or_quote(path), yaml_quote(sni), yaml_plain_or_quote(mode),
                ));
            }
            ClashNode::Hy2 {
                name,
                server,
                port,
                ports,
                password,
                sni,
                fingerprint,
                insecure,
                obfs_password,
            } => {
                out.push_str(&format!(
                    "  - name: {}\n    type: hysteria2\n    server: {}\n    port: {port}\n",
                    yaml_quote(name),
                    yaml_quote(server),
                ));
                if let Some(p) = ports {
                    // M11: ports is a string in Mihomo; unquoted
                    // 443 parses as int and 0443 as octal 291.
                    out.push_str(&format!(
                        "    ports: {}\n    hop-interval: 30\n",
                        yaml_quote(p)
                    ));
                }
                out.push_str(&format!(
                    "    password: {}\n    alpn:\n      - h3\n",
                    yaml_quote(password)
                ));
                if let Some(sni) = sni {
                    out.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                }
                if *insecure {
                    out.push_str("    skip-cert-verify: true\n");
                }
                if let Some(fp) = fingerprint {
                    if !fp.trim().is_empty() {
                        out.push_str(&format!("    fingerprint: {}\n", yaml_quote(fp)));
                    }
                }
                if let Some(obfs) = obfs_password {
                    if !obfs.is_empty() {
                        out.push_str(&format!(
                            "    obfs: salamander\n    obfs-password: {}\n",
                            yaml_quote(obfs)
                        ));
                    }
                }
            }
            ClashNode::Tuic {
                name,
                server,
                port,
                uuid,
                password,
                sni,
                congestion_control,
                fingerprint,
            } => {
                // Mihomo TUIC: skip-cert-verify + fingerprint
                // pins the self-signed cert (verified together,
                // same shape as its Hy2 node).
                out.push_str(&format!(
                    "  - name: {}\n    type: tuic\n    server: {}\n    port: {port}\n    uuid: {}\n    password: {}\n    udp: true\n    sni: {}\n    alpn:\n      - h3\n    congestion-controller: {}\n    skip-cert-verify: true\n    fingerprint: {}\n",
                    yaml_quote(name),
                    yaml_quote(server),
                    yaml_quote(uuid),
                    yaml_quote(password),
                    yaml_quote(sni),
                    yaml_plain_or_quote(congestion_control),
                    yaml_quote(fingerprint),
                ));
            }
            ClashNode::Ss {
                name,
                server,
                port,
                cipher,
                password,
            } => {
                out.push_str(&format!(
                    "  - name: {}\n    type: ss\n    server: {}\n    port: {port}\n    cipher: {}\n    password: {}\n    udp: true\n    smux:\n      enabled: false\n",
                    yaml_quote(name), yaml_quote(server), yaml_plain_or_quote(cipher),
                    yaml_quote(password),
                ));
            }
        }
    }
}

/// Hy2 hop ports: "start-end" with 1 <= start <= end <= 65535, or a
/// single port. Mirrors the Bash valid_hy2_clash_ports gate shape.
pub fn valid_hop_ports(s: &str) -> bool {
    let mut it = s.splitn(2, '-');
    let a = it.next().unwrap_or("");
    let parse = |x: &str| -> Option<u32> {
        if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        x.parse().ok()
    };
    match (parse(a), it.next()) {
        (Some(lo), None) => (1..=65535).contains(&lo),
        (Some(lo), Some(b)) => match parse(b) {
            Some(hi) => lo >= 1 && lo <= hi && hi <= 65535,
            None => false,
        },
        _ => false,
    }
}

/// v232: links longer than this are not printed as terminal QR
/// (unscannable density); callers prompt copy/export instead.
/// Shared by `ops qr` and the menu QR display.
pub const QR_TERMINAL_MAX_BYTES: usize = 900;
pub fn qr_too_long_for_terminal(text: &str) -> bool {
    text.len() > QR_TERMINAL_MAX_BYTES
}

/// Hy2 port-hopping range from `.env` HY2_CLASH_PORTS or the
/// hysteria yaml top-level `listen:` (`:20000-30000`,
/// `0.0.0.0:20000-30000`, `[::]:20000-30000`). A range whose
/// start==end, a plain port, or an invalid value yields None
/// (no hopping). Env wins over yaml.
pub fn hy2_hop_ports(env_val: &str, yaml_text: &str) -> Option<String> {
    let norm = |v: &str| -> Option<String> {
        let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
        if !valid_hop_ports(v) {
            return None;
        }
        let (a, b) = v.split_once('-')?;
        if a == b {
            return None;
        }
        Some(v.to_string())
    };
    if let Some(p) = norm(env_val) {
        return Some(p);
    }
    for line in yaml_text.lines() {
        if line.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        if let Some(rest) = line.strip_prefix("listen:") {
            let v = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            // host:range -- range is after the last ':' that is
            // not inside brackets; a bare range has no host.
            let cand = match v.rsplit_once(':') {
                Some((_, tail)) => tail,
                None => v,
            };
            // listen may be ":443,20000-30000" (anchor + range)
            for part in cand.split(',') {
                if let Some(p) = norm(part) {
                    return Some(p);
                }
            }
            if let Some(p) = norm(v) {
                return Some(p);
            }
        }
    }
    None
}

/// Native Hy2 anchor port from the hysteria yaml top-level
/// `listen:` (`:8443`, `0.0.0.0:8443`, `[::]:8443`,
/// `:443,20000-30000`, `:20000-30000` -> range start). The
/// live yaml wins over a stale .env HY2_BASE_PORT.
pub fn hy2_yaml_listen_port(yaml_text: &str) -> Option<u16> {
    for line in yaml_text.lines() {
        if line.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        if let Some(rest) = line.strip_prefix("listen:") {
            let v = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            let tail = v.rsplit(':').next().unwrap_or(v);
            let first = tail.split(',').next().unwrap_or(tail).trim();
            let port = first.split('-').next().unwrap_or(first).trim();
            return port.parse::<u16>().ok().filter(|p| *p > 0);
        }
    }
    None
}

/// Native Hy2 server-perspective bandwidth caps from the yaml
/// `bandwidth:` block: (up, down) Mbps where up is
/// server->client and down is client->server (the reverse of
/// the client-perspective HY2_UP/HY2_DOWN). Values are
/// `500 mbps` / `500`; out-of-range (not 1..=100000) or
/// unparseable entries yield None for that direction.
pub fn hy2_yaml_bandwidth(yaml_text: &str) -> (Option<u32>, Option<u32>) {
    let parse = |v: &str| -> Option<u32> {
        let tok = v
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .split_whitespace()
            .next()?;
        tok.parse::<u32>()
            .ok()
            .filter(|n| (1..=100_000).contains(n))
    };
    let (mut up, mut down) = (None, None);
    let mut in_block = false;
    for line in yaml_text.lines() {
        if !line.starts_with(|c: char| c.is_whitespace()) {
            in_block = line.starts_with("bandwidth:");
            continue;
        }
        if !in_block {
            continue;
        }
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("up:") {
            up = parse(rest);
        } else if let Some(rest) = t.strip_prefix("down:") {
            down = parse(rest);
        }
    }
    (up, down)
}

/// Render a complete Clash/Mihomo subscription YAML.
///
/// Fail-closed like Bash write_clash_yaml: an empty node list is an
/// error (never emit a proxy-less config), duplicate names are an
/// error (proxy-groups would be ambiguous), and any structurally
/// invalid node fails the whole render so the caller keeps the last
/// good file instead of publishing a partial one. The proxy-group
/// lists exactly the emitted node names plus DIRECT.
pub fn render_clash_yaml(nodes: &[ClashNode], country: Option<&str>) -> Result<String, String> {
    if nodes.is_empty() {
        return Err("refusing to emit Clash YAML with no proxies".to_string());
    }
    let mut seen: Vec<&str> = Vec::with_capacity(nodes.len());
    for n in nodes {
        n.validate()?;
        if seen.contains(&n.name()) {
            return Err(format!("duplicate proxy name {}", n.name()));
        }
        seen.push(n.name());
    }
    let [ns1, ns2] = clash_default_nameservers(country);
    let mut out = String::new();
    out.push_str(&format!(
        "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: true\n\ndns:\n  enable: true\n  listen: 127.0.0.1:1053\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  default-nameserver:\n    - {ns1}\n    - {ns2}\n  fake-ip-filter:\n    - \"*.lan\"\n    - \"*.local\"\n    - \"*.internal\"\n    - \"*.example\"\n    - \"localhost\"\n    - \"time.apple.com\"\n    - \"captive.apple.com\"\n    - \"detectportal.firefox.com\"\n    - \"msftconnecttest.com\"\n    - \"www.msftconnecttest.com\"\n    - \"msftncsi.com\"\n    - \"www.msftncsi.com\"\n    - \"connectivitycheck.platform.hicloud.com\"\n    - \"connectivitycheck.gstatic.com\"\n    - \"ntp.tencent.com\"\n  nameserver:\n    - https://dns.google/dns-query\n    - https://cloudflare-dns.com/dns-query\n  fallback:\n    - tls://8.8.4.4\n    - tls://1.1.1.1\n\nproxies:\n"
    ));
    for n in nodes {
        n.render(&mut out);
    }
    out.push_str("\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n");
    for n in nodes {
        out.push_str(&format!("      - {}\n", yaml_plain_or_quote(n.name())));
    }
    out.push_str("      - DIRECT\n\nrules:\n  - MATCH,PROXY\n");
    Ok(out)
}

// =====================================================================
// 2. QR code matrix generation (byte mode, EC level M, versions 1..=40)
// =====================================================================
//
// Dependency-free replacement for `qrencode -t UTF8` (Bash
// generate_qr). Reed-Solomon over GF(256) with primitive polynomial
// x^8+x^4+x^3+x^2+1 (0x11D), standard function patterns, all 8 masks
// evaluated with the four ISO penalty rules, lowest penalty wins.
// Capacity at v40-M is 2331 bytes (ENC share URIs exceed v20-M).

/// EC codewords per block, level M, versions 1..=40.
const QR_ECC_PER_BLOCK_M: [usize; 40] = [
    10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
];
/// Number of EC blocks, level M, versions 1..=40.
const QR_NUM_BLOCKS_M: [usize; 40] = [
    1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25,
    26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
];
/// Alignment pattern center coordinates, versions 2..=20
/// (test vectors for qr_alignment_positions).
#[cfg(test)]
const QR_ALIGN_M: [&[i32]; 19] = [
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
    &[6, 28, 50],
    &[6, 30, 54],
    &[6, 32, 58],
    &[6, 34, 62],
    &[6, 26, 46, 66],
    &[6, 26, 48, 70],
    &[6, 26, 50, 74],
    &[6, 30, 54, 78],
    &[6, 30, 56, 82],
    &[6, 30, 58, 86],
    &[6, 34, 62, 90],
];

pub const QR_MAX_VERSION: u8 = 40;

/// Alignment pattern centers for a version (standard formula;
/// v32 step is the known special case 26). Verified against the
/// v2..=20 table in tests.
fn qr_alignment_positions(ver: usize) -> Vec<i32> {
    if ver == 1 {
        return Vec::new();
    }
    let num = ver / 7 + 2;
    let step = if ver == 32 {
        26
    } else {
        (ver * 4 + num * 2 + 1) / (num * 2 - 2) * 2
    } as i32;
    let mut pos = vec![6];
    let mut cur = (ver * 4 + 10) as i32;
    for _ in 0..num - 1 {
        pos.insert(1, cur);
        cur -= step;
    }
    pos
}

/// A finished QR symbol: `size` x `size` modules, row-major,
/// true = dark. No quiet zone; renderers add the margin
/// (renderers add the 4-module quiet zone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub mask: u8,
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }
    /// Terminal rendering with a 4-module quiet zone, two vertical
    /// modules per character cell (like qrencode -t UTF8).
    ///
    /// N-61 polarity: the default targets a dark terminal, the
    /// same direction as `qrencode -t UTF8` -- light modules and
    /// the quiet zone are filled blocks (foreground), dark modules
    /// are spaces (terminal background), so the symbol reads as
    /// dark-on-light on a dark background. `to_utf8_light` keeps
    /// the pre-v199 light-terminal polarity (dark modules filled,
    /// quiet zone blank) for light backgrounds / `--qr-light`.
    pub fn to_utf8(&self) -> String {
        self.render_utf8(false)
    }

    /// Light-terminal polarity: dark modules are filled blocks,
    /// light modules and the quiet zone are spaces.
    pub fn to_utf8_light(&self) -> String {
        self.render_utf8(true)
    }

    /// Render with an explicit column budget: 4-module ISO
    /// quiet zone when it fits, else 2; never wraps.
    pub fn to_utf8_width(&self, max_cols: usize, light_terminal: bool) -> String {
        let m = if self.size + 8 <= max_cols { 4 } else { 2 };
        self.render_utf8_margin(light_terminal, m)
    }

    fn render_utf8(&self, light_terminal: bool) -> String {
        // v232: ISO quiet zone is 4 modules (was 2), adaptive
        // to the terminal width when COLUMNS is known.
        let cols = std::env::var("COLUMNS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(usize::MAX);
        self.to_utf8_width(cols, light_terminal)
    }

    fn render_utf8_margin(&self, light_terminal: bool, m: usize) -> String {
        let n = self.size + 2 * m;
        let dark = |x: usize, y: usize| -> bool {
            x >= m && y >= m && x < m + self.size && y < m + self.size && self.get(x - m, y - m)
        };
        // A cell half is "filled" when it carries the foreground
        // colour: dark modules on a light terminal, light modules
        // (quiet zone included) on a dark terminal. The padding
        // row past the bottom edge (odd n) counts as quiet zone.
        let filled = |x: usize, y: usize| -> bool {
            if light_terminal {
                y < n && dark(x, y)
            } else {
                y >= n || !dark(x, y)
            }
        };
        let mut out = String::new();
        let mut y = 0;
        while y < n {
            for x in 0..n {
                let top = filled(x, y);
                let bot = filled(x, y + 1);
                out.push(match (top, bot) {
                    (true, true) => '\u{2588}',
                    (true, false) => '\u{2580}',
                    (false, true) => '\u{2584}',
                    (false, false) => ' ',
                });
            }
            out.push('\n');
            y += 2;
        }
        out
    }
}

fn qr_num_raw_data_modules(ver: usize) -> usize {
    let mut result = (16 * ver + 128) * ver + 64;
    if ver >= 2 {
        let num_align = ver / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if ver >= 7 {
            result -= 36;
        }
    }
    result
}

fn qr_data_capacity_codewords(ver: usize) -> usize {
    qr_num_raw_data_modules(ver) / 8 - QR_ECC_PER_BLOCK_M[ver - 1] * QR_NUM_BLOCKS_M[ver - 1]
}

/// Byte-mode payload capacity in bytes for a version (level M).
pub fn qr_byte_capacity(ver: u8) -> Option<usize> {
    if ver == 0 || ver > QR_MAX_VERSION {
        return None;
    }
    let cap_bits = qr_data_capacity_codewords(ver as usize) * 8;
    let len_bits = if ver <= 9 { 8 } else { 16 };
    Some((cap_bits - 4 - len_bits) / 8)
}

/// Smallest version (1..=40) that fits `len` payload bytes, if any.
pub fn qr_min_version(len: usize) -> Option<u8> {
    (1..=QR_MAX_VERSION).find(|&v| qr_byte_capacity(v).is_some_and(|c| len <= c))
}

// --- GF(256) Reed-Solomon ---

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut z: u8 = 0;
    for _ in 0..8 {
        z = (z << 1) ^ if z >> 7 != 0 { 0x1D } else { 0 };
        if y >> 7 != 0 {
            z ^= x;
        }
        y <<= 1;
    }
    let _ = &mut x;
    z
}

/// RS generator polynomial coefficients (highest degree first,
/// leading 1 omitted), degree = `deg`.
fn rs_divisor(deg: usize) -> Vec<u8> {
    let mut result = vec![0u8; deg - 1];
    result.push(1);
    let mut root: u8 = 1;
    for _ in 0..deg {
        for j in 0..result.len() {
            result[j] = gf_mul(result[j], root);
            if j + 1 < result.len() {
                result[j] ^= result[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    result
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; divisor.len()];
    for &b in data {
        let factor = b ^ result.remove(0);
        result.push(0);
        for (i, &coef) in divisor.iter().enumerate() {
            result[i] ^= gf_mul(coef, factor);
        }
    }
    result
}

/// Encode payload into interleaved data+EC codewords for `ver`.
fn qr_codewords(data: &[u8], ver: usize) -> Vec<u8> {
    let cap_cw = qr_data_capacity_codewords(ver);
    let mut bits: Vec<bool> = Vec::with_capacity(cap_cw * 8);
    let push = |val: u32, len: usize, bits: &mut Vec<bool>| {
        for i in (0..len).rev() {
            bits.push((val >> i) & 1 != 0);
        }
    };
    push(0b0100, 4, &mut bits); // byte mode
    push(data.len() as u32, if ver <= 9 { 8 } else { 16 }, &mut bits);
    for &b in data {
        push(b as u32, 8, &mut bits);
    }
    // Terminator + byte alignment + pad bytes 0xEC/0x11.
    let cap_bits = cap_cw * 8;
    let term = std::cmp::min(4, cap_bits - bits.len());
    bits.extend(std::iter::repeat_n(false, term));
    bits.resize(bits.len().next_multiple_of(8), false);
    let mut pad = 0xECu32;
    while bits.len() < cap_bits {
        push(pad, 8, &mut bits);
        pad ^= 0xEC ^ 0x11;
    }
    let mut dat = vec![0u8; cap_cw];
    for (i, chunk) in bits.chunks(8).enumerate() {
        dat[i] = chunk.iter().fold(0u8, |acc, &b| (acc << 1) | b as u8);
    }
    // Split into blocks, compute EC, interleave.
    let num_blocks = QR_NUM_BLOCKS_M[ver - 1];
    let ecc_len = QR_ECC_PER_BLOCK_M[ver - 1];
    let raw_cw = qr_num_raw_data_modules(ver) / 8;
    let num_short = num_blocks - raw_cw % num_blocks;
    let short_len = raw_cw / num_blocks;
    let divisor = rs_divisor(ecc_len);
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(num_blocks);
    let mut k = 0usize;
    for i in 0..num_blocks {
        let dat_len = short_len - ecc_len + usize::from(i >= num_short);
        let block_dat = &dat[k..k + dat_len];
        k += dat_len;
        let ecc = rs_remainder(block_dat, &divisor);
        let mut block = block_dat.to_vec();
        if i < num_short {
            block.push(0); // placeholder skipped during interleave
        }
        block.extend_from_slice(&ecc);
        blocks.push(block);
    }
    let mut result = Vec::with_capacity(raw_cw);
    for i in 0..blocks[0].len() {
        for (j, block) in blocks.iter().enumerate() {
            if i != short_len - ecc_len || j >= num_short {
                result.push(block[i]);
            }
        }
    }
    result
}

// --- Matrix construction ---

struct QrCanvas {
    size: usize,
    modules: Vec<bool>,
    is_function: Vec<bool>,
}

impl QrCanvas {
    fn new(ver: usize) -> Self {
        let size = ver * 4 + 17;
        QrCanvas {
            size,
            modules: vec![false; size * size],
            is_function: vec![false; size * size],
        }
    }
    fn set(&mut self, x: i32, y: i32, dark: bool) {
        if x >= 0 && x < self.size as i32 && y >= 0 && y < self.size as i32 {
            let i = y as usize * self.size + x as usize;
            self.modules[i] = dark;
            self.is_function[i] = true;
        }
    }
    fn draw_function_patterns(&mut self, ver: usize) {
        let size = self.size as i32;
        // Timing patterns.
        for i in 0..size {
            let dark = i % 2 == 0;
            self.set(6, i, dark);
            self.set(i, 6, dark);
        }
        // Finder patterns with separators.
        self.draw_finder(3, 3);
        self.draw_finder(size - 4, 3);
        self.draw_finder(3, size - 4);
        // Alignment patterns.
        if ver >= 2 {
            let pos = qr_alignment_positions(ver);
            let n = pos.len();
            for (i, &cy) in pos.iter().enumerate() {
                for (j, &cx) in pos.iter().enumerate() {
                    if !((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) {
                        self.draw_alignment(cx, cy);
                    }
                }
            }
        }
        // Reserve format bits (drawn for real after mask choice)
        // and draw version info for v >= 7.
        self.draw_format_bits(0);
        if ver >= 7 {
            let mut rem = ver as u32;
            for _ in 0..12 {
                rem = (rem << 1) ^ if rem >> 11 != 0 { 0x1F25 } else { 0 };
            }
            let bits = (ver as u32) << 12 | rem;
            for i in 0..18 {
                let dark = (bits >> i) & 1 != 0;
                self.set(size - 11 + i % 3, i / 3, dark);
                self.set(i / 3, size - 11 + i % 3, dark);
            }
        }
    }
    fn draw_finder(&mut self, cx: i32, cy: i32) {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let dist = dx.abs().max(dy.abs());
                self.set(cx + dx, cy + dy, dist != 2 && dist != 4);
            }
        }
    }
    fn draw_alignment(&mut self, cx: i32, cy: i32) {
        for dy in -2i32..=2 {
            for dx in -2i32..=2 {
                self.set(cx + dx, cy + dy, dx.abs().max(dy.abs()) != 1);
            }
        }
    }
    fn draw_format_bits(&mut self, mask: u8) {
        let size = self.size as i32;
        // EC level M format indicator = 0b00.
        let data: u32 = mask as u32;
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ if rem >> 9 != 0 { 0x537 } else { 0 };
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let get = |i: u32| (bits >> i) & 1 != 0;
        for i in 0..6 {
            self.set(8, i, get(i as u32));
        }
        self.set(8, 7, get(6));
        self.set(8, 8, get(7));
        self.set(7, 8, get(8));
        for i in 9..15 {
            self.set(14 - i, 8, get(i as u32));
        }
        for i in 0..8 {
            self.set(size - 1 - i, 8, get(i as u32));
        }
        for i in 8..15 {
            self.set(8, size - 15 + i, get(i as u32));
        }
        self.set(8, size - 8, true); // dark module
    }
    fn place_data(&mut self, codewords: &[u8]) {
        let size = self.size as i32;
        let total_bits = codewords.len() * 8;
        let mut i = 0usize; // bit index
        let mut right = size - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vert in 0..size {
                for j in 0..2 {
                    let x = right - j;
                    let upward = ((right + 1) & 2) == 0;
                    let y = if upward { size - 1 - vert } else { vert };
                    let idx = y as usize * self.size + x as usize;
                    if !self.is_function[idx] {
                        let mut dark = false;
                        if i < total_bits {
                            dark = (codewords[i >> 3] >> (7 - (i & 7))) & 1 != 0;
                            i += 1;
                        }
                        self.modules[idx] = dark;
                    }
                }
            }
            right -= 2;
        }
    }
    fn apply_mask(&mut self, mask: u8) {
        for y in 0..self.size {
            for x in 0..self.size {
                let idx = y * self.size + x;
                if self.is_function[idx] {
                    continue;
                }
                let (x, y) = (x as i32, y as i32);
                let invert = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => (x * y) % 2 + (x * y) % 3 == 0,
                    6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                    _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
                };
                if invert {
                    self.modules[idx] = !self.modules[idx];
                }
            }
        }
    }
    fn penalty(&self) -> i32 {
        let size = self.size;
        let m = &self.modules;
        let mut result = 0i32;
        // Adjacent modules in row/column with same color, runs >= 5.
        for y in 0..size {
            let mut run_color = m[y * size];
            let mut run = 1i32;
            for x in 1..size {
                if m[y * size + x] == run_color {
                    run += 1;
                } else {
                    if run >= 5 {
                        result += run - 2;
                    }
                    run_color = m[y * size + x];
                    run = 1;
                }
            }
            if run >= 5 {
                result += run - 2;
            }
        }
        for x in 0..size {
            let mut run_color = m[x];
            let mut run = 1i32;
            for y in 1..size {
                if m[y * size + x] == run_color {
                    run += 1;
                } else {
                    if run >= 5 {
                        result += run - 2;
                    }
                    run_color = m[y * size + x];
                    run = 1;
                }
            }
            if run >= 5 {
                result += run - 2;
            }
        }
        // 2x2 blocks of same color.
        for y in 0..size - 1 {
            for x in 0..size - 1 {
                let c = m[y * size + x];
                if c == m[y * size + x + 1]
                    && c == m[(y + 1) * size + x]
                    && c == m[(y + 1) * size + x + 1]
                {
                    result += 3;
                }
            }
        }
        // Finder-like patterns in rows/columns.
        let pat1: [bool; 11] = [
            true, false, true, true, true, false, true, false, false, false, false,
        ];
        let pat2: [bool; 11] = [
            false, false, false, false, true, false, true, true, true, false, true,
        ];
        for y in 0..size {
            for x in 0..=size - 11 {
                let row = &m[y * size + x..y * size + x + 11];
                if row == pat1 || row == pat2 {
                    result += 40;
                }
            }
        }
        for x in 0..size {
            for y in 0..=size - 11 {
                let col: Vec<bool> = (0..11).map(|k| m[(y + k) * size + x]).collect();
                if col == pat1 || col == pat2 {
                    result += 40;
                }
            }
        }
        // Balance of dark modules.
        let dark = m.iter().filter(|&&b| b).count() as i32;
        let total = (size * size) as i32;
        let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
        result + k * 10
    }
}

/// Encode text (UTF-8 bytes, byte mode) into a QR matrix at the
/// smallest fitting version. Errors when the payload exceeds
/// v40-M capacity (2331 bytes) instead of truncating.
pub fn qr_encode(text: &str) -> Result<QrMatrix, String> {
    qr_encode_bytes(text.as_bytes())
}

pub fn qr_encode_bytes(data: &[u8]) -> Result<QrMatrix, String> {
    let ver = qr_min_version(data.len())
        .ok_or_else(|| format!("payload {} bytes exceeds QR v40-M capacity", data.len()))?
        as usize;
    let codewords = qr_codewords(data, ver);
    let mut best: Option<(i32, u8, Vec<bool>)> = None;
    for mask in 0..8u8 {
        let mut canvas = QrCanvas::new(ver);
        canvas.draw_function_patterns(ver);
        canvas.place_data(&codewords);
        canvas.apply_mask(mask);
        canvas.draw_format_bits(mask);
        let score = canvas.penalty();
        if best.as_ref().is_none_or(|(s, _, _)| score < *s) {
            best = Some((score, mask, canvas.modules));
        }
    }
    let (_, mask, modules) = best.ok_or("qr: no mask candidate evaluated")?;
    Ok(QrMatrix {
        version: ver as u8,
        mask,
        size: ver * 4 + 17,
        modules,
    })
}

// =====================================================================
// 3. Swap / zram plan determination
// =====================================================================

pub const SWAPFILE_PATH: &str = "/swapfile";
pub const SWAP_SIZE_MIB: u64 = 2048;
/// Bash setup_swap_2g refuses creation below this root free space.
pub const SWAP_MIN_FREE_KIB: u64 = 2_300_000;
pub const SWAP_FSTAB_BLOCK: &str =
    "# A-Box swap BEGIN\n/swapfile none swap sw 0 0\n# A-Box swap END\n";
pub const ZRAM_PRIORITY: i32 = 100;
pub const ZRAM_ALGOS: [&str; 4] = ["zstd", "lz4", "lzo-rle", "lzo"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapfileState {
    Absent,
    Symlink,
    NotRegular,
    Present {
        uid: u32,
        gid: u32,
        mode: u32,
        size: u64,
        signature_ok: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveState {
    Active,
    Inactive,
    /// Query failed: Bash refuses destructive swap operations.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapFacts {
    /// /etc/fstab is root-owned regular file, not group/other-writable.
    pub fstab_safe: bool,
    pub swapfile: SwapfileState,
    pub root_free_kib: Option<u64>,
    pub root_fs_type: String,
    pub active: ActiveState,
    /// fstab already carries the marked A-Box swap block.
    pub fstab_has_abox_block: bool,
    /// fstab carries any /swapfile swap entry.
    pub fstab_has_swapfile_entry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapPlan {
    /// Create 2 GiB file (NOCOW first on btrfs), mkswap, swapon,
    /// append the marked fstab block, write ownership marker.
    Create {
        nocow: bool,
    },
    /// Existing valid file: swapon it; persist only when it is ours
    /// (marked fstab block) - an unmarked foreign file is activated
    /// but never adopted into fstab/marker (Bash behaviour).
    ActivateExisting {
        persist: bool,
    },
    AlreadyActive {
        persist: bool,
    },
    Refuse(&'static str),
}

/// mkswap signature: "SWAPSPACE2" in the last 10 bytes of the
/// first page (4K/8K/16K/64K pages). Read-only probe.
pub fn swapfile_signature_ok(path: &std::path::Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    for page in [4096u64, 8192, 16384, 65536] {
        let mut buf = [0u8; 10];
        if f.seek(SeekFrom::Start(page - 10)).is_ok()
            && f.read_exact(&mut buf).is_ok()
            && &buf == b"SWAPSPACE2"
        {
            return true;
        }
    }
    false
}

/// Mirror of Bash setup_swap_2g decision order. Pure: the caller
/// executes the plan with its own transactional file handling.
pub fn plan_swap(f: &SwapFacts) -> SwapPlan {
    if !f.fstab_safe {
        return SwapPlan::Refuse("fstab_not_safe");
    }
    let created = match f.swapfile {
        SwapfileState::Symlink => return SwapPlan::Refuse("swapfile_symlink"),
        SwapfileState::NotRegular => return SwapPlan::Refuse("swapfile_not_regular"),
        SwapfileState::Present {
            uid,
            gid,
            mode,
            size,
            signature_ok,
        } => {
            if uid != 0 || gid != 0 {
                return SwapPlan::Refuse("swapfile_not_root_owned");
            }
            if mode & 0o7777 != 0o600 {
                return SwapPlan::Refuse("swapfile_perm_not_0600");
            }
            // B-C17: a 0-byte / unformatted file cannot swapon.
            if size < 1024 * 1024 {
                return SwapPlan::Refuse("swapfile_too_small");
            }
            if !signature_ok && f.active == ActiveState::Inactive {
                return SwapPlan::Refuse("swapfile_no_mkswap_signature");
            }
            false
        }
        SwapfileState::Absent => {
            match f.root_free_kib {
                Some(free) if free >= SWAP_MIN_FREE_KIB => {}
                _ => return SwapPlan::Refuse("root_free_low"),
            }
            true
        }
    };
    let persist = created || f.fstab_has_abox_block;
    match f.active {
        ActiveState::Active => SwapPlan::AlreadyActive { persist },
        ActiveState::Inactive => {
            if created {
                SwapPlan::Create {
                    nocow: f.root_fs_type == "btrfs",
                }
            } else {
                SwapPlan::ActivateExisting { persist }
            }
        }
        ActiveState::Unknown => SwapPlan::Refuse("swap_active_unknown"),
    }
}

/// zram size: half of RAM clamped to [256, 2048] MiB
/// (Bash: mem_kb/1024/2, floor 256, cap 2048).
pub fn zram_size_mb(mem_kb: u64) -> u64 {
    (mem_kb / 1024 / 2).clamp(256, 2048)
}

/// Pick the best supported compression algorithm in Bash preference
/// order zstd > lz4 > lzo-rle > lzo; blind fallback is lz4 when the
/// supported list is unreadable (empty). ds95: a non-empty list with
/// no known candidate is known-unsupported, not unreadable -- return
/// None instead of an lz4 the kernel already said it lacks (and
/// parse_zram_conf would reject any non-ZRAM_ALGOS name anyway).
pub fn zram_pick_algo(supported: &[&str]) -> Option<&'static str> {
    for cand in ZRAM_ALGOS {
        if supported.contains(&cand) {
            return Some(cand);
        }
    }
    if supported.is_empty() {
        Some("lz4")
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZramFacts {
    /// Devices currently active as swap, e.g. ["/dev/zram0"].
    pub active_zram_devs: Vec<String>,
    /// Recorded device from /etc/ddr/zram.state, if any.
    pub recorded_dev: Option<String>,
    pub recorded_boot: Option<String>,
    pub current_boot: Option<String>,
    pub kernel_support: bool,
    pub mem_kb: u64,
    pub supported_algos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZramPlan {
    /// Allocate a fresh device at priority 100 + install persistence.
    Create {
        size_mb: u64,
        algo: &'static str,
    },
    /// Our recorded device for this boot is already active: only
    /// repair persistence (unit/helper/config), never disturb it.
    RepairPersistence,
    /// A foreign (distro-managed or stale-record) zram device is
    /// active; installing a second manager would allocate another
    /// device at next boot. Refuse, naming the device.
    RefuseForeignActive {
        dev: String,
    },
    RefuseNoKernelSupport,
    /// Supported-algorithm list is readable but contains none of
    /// ZRAM_ALGOS (ds95); creating would write a config the kernel
    /// (and parse_zram_conf) rejects.
    RefuseNoSupportedAlgo,
}

pub fn plan_zram(f: &ZramFacts) -> ZramPlan {
    if !f.active_zram_devs.is_empty() {
        // ds95: ours only when EVERY active device is the recorded
        // one; a foreign device alongside ours is still a second
        // manager and must be refused (named, not masked by ours).
        let recorded = match (&f.recorded_dev, &f.recorded_boot, &f.current_boot) {
            (Some(dev), Some(rb), Some(cb)) if !dev.is_empty() && !rb.is_empty() && rb == cb => {
                Some(dev)
            }
            _ => None,
        };
        if let Some(dev) = recorded {
            match f.active_zram_devs.iter().find(|d| *d != dev) {
                None => return ZramPlan::RepairPersistence,
                Some(foreign) => {
                    return ZramPlan::RefuseForeignActive {
                        dev: foreign.clone(),
                    }
                }
            }
        }
        return ZramPlan::RefuseForeignActive {
            dev: f.active_zram_devs[0].clone(),
        };
    }
    if !f.kernel_support {
        return ZramPlan::RefuseNoKernelSupport;
    }
    let supported: Vec<&str> = f.supported_algos.iter().map(|s| s.as_str()).collect();
    match zram_pick_algo(&supported) {
        Some(algo) => ZramPlan::Create {
            size_mb: zram_size_mb(f.mem_kb),
            algo,
        },
        None => ZramPlan::RefuseNoSupportedAlgo,
    }
}

/// Render /etc/ddr/zram.conf (0600) exactly as Bash writes it.
pub fn render_zram_conf(size_mb: u64, algo: &str) -> String {
    let algo = if ZRAM_ALGOS.contains(&algo) {
        algo
    } else {
        "zstd"
    };
    format!("SIZE_MB={}\nALGO={algo}\n", size_mb.clamp(16, 65536))
}

/// Render /etc/systemd/zram-generator.conf in zram-generator's
/// own INI format (N-24: the menu wrote the ddr SIZE_MB/ALGO
/// format there, which zram-generator silently ignores).
pub fn render_zram_generator_conf(size_mb: u64, algo: &str) -> String {
    let algo = if ZRAM_ALGOS.contains(&algo) {
        algo
    } else {
        "zstd"
    };
    format!(
        "# Managed by A-Box\n[zram0]\nzram-size = {}\ncompression-algorithm = {algo}\nswap-priority = {}\n",
        size_mb.clamp(16, 65536),
        ZRAM_PRIORITY
    )
}

/// Strict zram.conf parse mirroring the Bash helper: every non-empty
/// line must be SIZE_MB=<digits> or ALGO=<known>; last value wins;
/// defaults 512/zstd when a key is absent. Any other line is an
/// error (the helper refuses to run on a tampered config).
pub fn parse_zram_conf(text: &str) -> Result<(u64, String), String> {
    let mut size_mb: u64 = 512;
    let mut algo = "zstd".to_string();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(v) = line.strip_prefix("SIZE_MB=") {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("bad zram.conf line: {line}"));
            }
            size_mb = v
                .parse()
                .map_err(|_| format!("bad zram.conf line: {line}"))?;
            if !(16..=65536).contains(&size_mb) {
                return Err(format!("bad zram.conf line: {line}"));
            }
        } else if let Some(v) = line.strip_prefix("ALGO=") {
            if !ZRAM_ALGOS.contains(&v) {
                return Err(format!("bad zram.conf line: {line}"));
            }
            algo = v.to_string();
        } else {
            return Err(format!("bad zram.conf line: {line}"));
        }
    }
    Ok((size_mb, algo))
}

/// Swap optimisation verdict for the toolbox: is more swap worth
/// adding on this box, and which kind first? zram (priority 100)
/// is preferred over a disk swapfile when RAM is small and no swap
/// exists; a box that already has >= RAM-sized swap needs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapAdvice {
    Sufficient,
    AddZram { size_mb: u64 },
    AddSwapfile,
}

pub fn swap_advice(mem_kb: u64, swap_total_kb: u64, zram_active: bool) -> SwapAdvice {
    if mem_kb == 0 {
        return SwapAdvice::Sufficient;
    }
    if swap_total_kb >= mem_kb {
        return SwapAdvice::Sufficient;
    }
    if !zram_active && mem_kb <= 4 * 1024 * 1024 {
        return SwapAdvice::AddZram {
            size_mb: zram_size_mb(mem_kb),
        };
    }
    if swap_total_kb < 512 * 1024 {
        return SwapAdvice::AddSwapfile;
    }
    SwapAdvice::Sufficient
}

// =====================================================================
// 4. Notification message construction + dedupe
// =====================================================================

#[derive(Clone, Default, PartialEq, Eq)]
pub struct NotifyConfig {
    pub telegram_token: String,
    pub telegram_chat_id: String,
    pub ntfy_url: String,
    pub webhook_url: String,
    pub email: String,
}

/// M08: hand-written Debug; derived Debug printed the telegram
/// token and secret ntfy/webhook URLs verbatim.
impl std::fmt::Debug for NotifyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let red = |v: &str| if v.is_empty() { "" } else { "<redacted>" };
        f.debug_struct("NotifyConfig")
            .field("telegram_token", &red(&self.telegram_token))
            .field("telegram_chat_id", &self.telegram_chat_id)
            .field("ntfy_url", &red(&self.ntfy_url))
            .field("webhook_url", &red(&self.webhook_url))
            .field("email", &self.email)
            .finish()
    }
}

impl NotifyConfig {
    /// Bash opt_notify_configured: any channel field non-empty.
    pub fn configured(&self) -> bool {
        !self.telegram_token.is_empty()
            || !self.ntfy_url.is_empty()
            || !self.webhook_url.is_empty()
            || !self.email.is_empty()
    }
}

/// Telegram bot token shape ^[0-9]+:[A-Za-z0-9_-]+$ (Bash gate).
pub fn valid_telegram_token(t: &str) -> bool {
    let mut it = t.splitn(2, ':');
    let (id, secret) = match (it.next(), it.next()) {
        (Some(a), Some(b)) => (a, b),
        _ => return false,
    };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit())
        && !secret.is_empty()
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Secret-bearing URL gate (Bash/Neon3): https only, and no quote,
/// backslash, or control character, so the value can ride a curl
/// --config stdin line without breaking out of the quoted string.
pub fn valid_secret_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    if u.chars()
        .any(|c| c == '"' || c == '\\' || c.is_control() || c.is_whitespace())
    {
        return false;
    }
    // Host required: https://?x and https://#x are not URLs
    // with a destination (B-C17).
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(end) = hostport.find(']') {
        &hostport[..=end]
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'))
}

/// curl --config stdin line carrying a secret URL off argv
/// (ps shows argv to every local user). Self-validating (N-01):
/// anything that is not a clean https URL is refused here, so no
/// caller can splice a newline-bearing value into the config and
/// inject extra curl directives (output=/url=...).
pub fn curl_config_url_line(url: &str) -> Result<String, String> {
    if !valid_secret_url(url) {
        return Err("refusing to put an unvalidated URL into curl --config".into());
    }
    Ok(format!("url = \"{url}\"\n"))
}

/// Quote one value for a curl --config directive (H-20): the
/// payload (chat_id/text/title/body/JSON) rides the config stdin
/// so ps never shows it, which reopens the N-01 injection surface
/// unless every byte that could end the quoted string or start a
/// new directive is escaped. curl's config parser honours
/// `\\`, `\"`, `\n`, `\r`, `\t` inside double quotes
/// (verified against curl 8.5 with a local receiver: a body
/// containing a newline + `output = "..."` arrived as inert
/// payload bytes, no file written). Any other control character
/// is refused outright -- no notify payload legitimately needs
/// one, and refusing beats guessing an escape curl may not have.
pub fn curl_config_quote(value: &str) -> Result<String, String> {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                return Err(format!(
                    "refusing control character U+{:04X} in curl --config payload",
                    c as u32
                ));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// One `key = "value"` curl --config line, value escaped by
/// [`curl_config_quote`].
pub fn curl_config_line(key: &str, value: &str) -> Result<String, String> {
    Ok(format!("{key} = {}\n", curl_config_quote(value)?))
}

/// Telegram chat_id shape: numeric id (groups are negative) or an
/// @channel username. Anything else -- above all CR/LF, which used
/// to inject curl config directives via the ops notify path
/// (N-01) -- is refused.
pub fn valid_telegram_chat_id(id: &str) -> bool {
    if let Some(name) = id.strip_prefix('@') {
        return (5..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = id.strip_prefix('-').unwrap_or(id);
    !digits.is_empty()
        && digits.len() <= 20
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits != "0"
}

pub fn telegram_api_url(token: &str) -> String {
    format!("https://api.telegram.org/bot{token}/sendMessage")
}

/// One ready-to-send notification. Secrets live in the fields the
/// sender needs; Debug is hand-written to redact them.
#[derive(Clone, PartialEq, Eq)]
pub enum NotifyMessage {
    Telegram {
        token: String,
        chat_id: String,
        text: String,
    },
    Ntfy {
        url: String,
        title_header: String,
        body: String,
    },
    Webhook {
        url: String,
        json_payload: String,
    },
    Email {
        to: String,
        subject: String,
        body: String,
    },
}

impl fmt::Debug for NotifyMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotifyMessage::Telegram { chat_id, text, .. } => f
                .debug_struct("Telegram")
                .field("token", &"<redacted>")
                .field("chat_id", chat_id)
                .field("text", text)
                .finish(),
            NotifyMessage::Ntfy {
                title_header, body, ..
            } => f
                .debug_struct("Ntfy")
                .field("url", &"<redacted>")
                .field("title_header", title_header)
                .field("body", body)
                .finish(),
            NotifyMessage::Webhook { json_payload, .. } => f
                .debug_struct("Webhook")
                .field("url", &"<redacted>")
                .field("json_payload", json_payload)
                .finish(),
            NotifyMessage::Email { to, subject, body } => f
                .debug_struct("Email")
                .field("to", to)
                .field("subject", subject)
                .field("body", body)
                .finish(),
        }
    }
}

impl NotifyMessage {
    pub fn channel(&self) -> &'static str {
        match self {
            NotifyMessage::Telegram { .. } => "telegram",
            NotifyMessage::Ntfy { .. } => "ntfy",
            NotifyMessage::Webhook { .. } => "webhook",
            NotifyMessage::Email { .. } => "email",
        }
    }
}

/// Strip CR/LF and other controls from a value destined for an HTTP
/// header (ntfy Title) or mail Subject: header injection guard.
pub fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Telegram sendMessage text cap is 4096 chars; truncate on a char
/// boundary with an ellipsis marker instead of failing the send.
/// Telegram's 4096 limit counts UTF-16 code units, not chars:
/// emoji-heavy text truncated by chars still overflowed (B-C17).
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.encode_utf16().count() <= max {
        return s.to_string();
    }
    let keep = max.saturating_sub(1);
    let mut out = String::new();
    let mut units = 0usize;
    for c in s.chars() {
        let w = c.len_utf16();
        if units + w > keep {
            break;
        }
        units += w;
        out.push(c);
    }
    out.push('\u{2026}');
    out
}

/// Build every sendable message for (host, title, body), applying
/// the Bash per-channel validation gates. Channels whose config is
/// present but invalid are skipped (reported via `skipped`), never
/// sent half-valid. Text shape matches Bash: "[A-Box <host>] <title>
/// \n<body>"; webhook payload {source,host,title,body}.
pub fn build_notify_messages(
    cfg: &NotifyConfig,
    host: &str,
    title: &str,
    body: &str,
) -> (Vec<NotifyMessage>, Vec<&'static str>) {
    let host = if host.is_empty() { "vps" } else { host };
    let text = truncate_chars(&format!("[A-Box {host}] {title}\n{body}"), 4096);
    let mut msgs = Vec::new();
    let mut skipped = Vec::new();
    if !cfg.telegram_token.is_empty() || !cfg.telegram_chat_id.is_empty() {
        if valid_telegram_token(&cfg.telegram_token)
            && valid_telegram_chat_id(&cfg.telegram_chat_id)
        {
            msgs.push(NotifyMessage::Telegram {
                token: cfg.telegram_token.clone(),
                chat_id: cfg.telegram_chat_id.clone(),
                text: text.clone(),
            });
        } else {
            skipped.push("telegram");
        }
    }
    if !cfg.ntfy_url.is_empty() {
        if valid_secret_url(&cfg.ntfy_url) {
            msgs.push(NotifyMessage::Ntfy {
                url: cfg.ntfy_url.clone(),
                title_header: sanitize_header_value(&format!("A-Box {title}")),
                body: body.to_string(),
            });
        } else {
            skipped.push("ntfy");
        }
    }
    if !cfg.webhook_url.is_empty() {
        if valid_secret_url(&cfg.webhook_url) {
            msgs.push(NotifyMessage::Webhook {
                url: cfg.webhook_url.clone(),
                json_payload: format!(
                    "{{\"source\":\"a-box\",\"host\":\"{}\",\"title\":\"{}\",\"body\":\"{}\"}}",
                    json_escape(host),
                    json_escape(title),
                    json_escape(body)
                ),
            });
        } else {
            skipped.push("webhook");
        }
    }
    if !cfg.email.is_empty() {
        if cfg.email.contains('@') && !cfg.email.chars().any(|c| c.is_control() || c == ' ') {
            msgs.push(NotifyMessage::Email {
                to: cfg.email.clone(),
                subject: sanitize_header_value(&format!("[A-Box] {title}")),
                body: body.to_string(),
            });
        } else {
            skipped.push("email");
        }
    }
    (msgs, skipped)
}

/// The one curl invocation shape for a built notification
/// (N-01/H-20): argv carries ONLY fixed flags
/// (`curl -fsS --max-time N --max-filesize 1048576 --config -`);
/// the secret URL/token, chat_id, title, text, body and JSON all
/// ride the --config stdin, escaped by [`curl_config_quote`] so
/// newlines/quotes/backslashes in a payload can never break out
/// into extra curl directives (url=/output=/...). ps therefore
/// shows no payload and no secret. `live::validate_argv` refuses
/// the old argv-payload shape next to `--config`. Returns
/// (argv, config_stdin). Email has no curl form and is an Err.
pub fn notify_curl_plan(
    msg: &NotifyMessage,
    timeout_secs: u32,
) -> Result<(Vec<String>, String), String> {
    if !(1..=120).contains(&timeout_secs) {
        return Err(format!("notify timeout {timeout_secs} out of range"));
    }
    let argv: Vec<String> = vec![
        "curl".into(),
        "-fsS".into(),
        "--max-time".into(),
        timeout_secs.to_string(),
        "--max-filesize".into(),
        "1048576".into(),
        "--config".into(),
        "-".into(),
    ];
    let stdin = match msg {
        NotifyMessage::Telegram {
            token,
            chat_id,
            text,
        } => {
            if !valid_telegram_token(token) {
                return Err("invalid telegram token".into());
            }
            if !valid_telegram_chat_id(chat_id) {
                return Err("invalid telegram chat_id".into());
            }
            let mut cfg = curl_config_url_line(&telegram_api_url(token))?;
            cfg.push_str(&curl_config_line("request", "POST")?);
            cfg.push_str(&curl_config_line(
                "data-urlencode",
                &format!("chat_id={chat_id}"),
            )?);
            cfg.push_str(&curl_config_line(
                "data-urlencode",
                &format!("text={text}"),
            )?);
            cfg
        }
        NotifyMessage::Ntfy {
            url,
            title_header,
            body,
        } => {
            let mut cfg = curl_config_url_line(url)?;
            let title = sanitize_header_value(title_header);
            cfg.push_str(&curl_config_line("header", &format!("Title: {title}"))?);
            // data-raw, never data-binary: a body starting with
            // @ would otherwise make curl upload that local file
            // (N-22). In config form the @ stays literal too.
            cfg.push_str(&curl_config_line("data-raw", body)?);
            cfg
        }
        NotifyMessage::Webhook { url, json_payload } => {
            let mut cfg = curl_config_url_line(url)?;
            cfg.push_str(&curl_config_line("request", "POST")?);
            cfg.push_str(&curl_config_line(
                "header",
                "Content-Type: application/json",
            )?);
            cfg.push_str(&curl_config_line("data-raw", json_payload)?);
            cfg
        }
        NotifyMessage::Email { .. } => {
            return Err("email notify has no curl form (local MTA)".into());
        }
    };
    Ok((argv, stdin))
}

/// Dedupe key for opt_notify_once: readable "kind-subject" with
/// control/whitespace folded to '-', so it is a safe JSON object key
/// (Bash uses e.g. "cert-/etc/hysteria/server.crt", "reboot-required").
pub fn notify_dedupe_key(kind: &str, subject: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_control() || c.is_whitespace() {
                    '-'
                } else {
                    c
                }
            })
            .collect()
    };
    if subject.is_empty() {
        clean(kind)
    } else {
        format!("{}-{}", clean(kind), clean(subject))
    }
}

/// opt_notify_once decision: send when never sent or TTL elapsed.
/// Clock going backwards (now < last) counts as not elapsed.
pub fn dedupe_should_send(last_sent: Option<i64>, now: i64, ttl_secs: i64) -> bool {
    match last_sent {
        None => true,
        Some(last) => now - last >= ttl_secs,
    }
}

// =====================================================================
// 4b. Email sending via the local MTA (Bash opt_notify_send email leg)
// =====================================================================
//
// Bash: `printf 'To: %s\nSubject: [A-Box] %s\n\n%s\n' | sendmail -t`,
// silently skipped when sendmail is absent. Rust keeps the message
// shape, widens detection to msmtp/mailx (many minimal images ship
// only one of the three), and -- unlike Bash -- reports a missing
// MTA as an explicit error instead of pretending the mail went out.
// The recipient/subject/body never ride a shell: argv array only,
// message bytes on stdin.

/// Local mail transfer agents we know how to drive, in probe order.
/// sendmail first for Bash parity (on many systems it is a symlink
/// to postfix/msmtp anyway), then msmtp, then mailx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaKind {
    Sendmail,
    Msmtp,
    Mailx,
}

impl MtaKind {
    pub fn program_name(self) -> &'static str {
        match self {
            MtaKind::Sendmail => "sendmail",
            MtaKind::Msmtp => "msmtp",
            MtaKind::Mailx => "mailx",
        }
    }
}

/// One detected MTA binary. `program` is an absolute path found by
/// probing, never a bare name re-resolved through a caller PATH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mta {
    pub kind: MtaKind,
    pub program: std::path::PathBuf,
}

fn is_executable_file(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Probe `dirs` for sendmail/msmtp/mailx, in that priority order.
/// Returns every hit (one per kind, first directory wins) so the
/// sender can fall through on a spawn failure.
pub fn detect_mtas_in(dirs: &[std::path::PathBuf]) -> Vec<Mta> {
    let mut out = Vec::new();
    for kind in [MtaKind::Sendmail, MtaKind::Msmtp, MtaKind::Mailx] {
        for d in dirs {
            let cand = d.join(kind.program_name());
            if is_executable_file(&cand) {
                out.push(Mta {
                    kind,
                    program: cand,
                });
                break;
            }
        }
    }
    out
}

/// Probe the real system: PATH plus the sbin dirs sendmail lives in
/// even when PATH is a stripped service PATH.
pub fn detect_mtas() -> Vec<Mta> {
    // Trusted dirs only: caller PATH must not plant a fake MTA
    // that receives mail payloads (possibly with tokens) as root.
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    for d in [
        "/usr/sbin",
        "/usr/lib",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ] {
        let d = std::path::PathBuf::from(d);
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    detect_mtas_in(&dirs)
}

/// Recipient gate for the send path, stricter than the build gate:
/// one bare addr-spec, no header/list syntax, no leading '-' (argv
/// injection into mailx), no whitespace or controls (header
/// injection into sendmail -t).
pub fn valid_email_recipient(to: &str) -> bool {
    // N-31: whitelist, not blacklist -- a leading | or / (pipe /
    // file delivery in sendmail aliases) and any shell/header
    // metacharacter must never reach an MTA argv/header.
    let Some((local, domain)) = to.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 253
        || to.matches('@').count() != 1
        || local.starts_with(['-', '.', '|', '/'])
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        return false;
    }
    domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// RFC822-ish message for sendmail -t / msmtp -t, Bash shape:
/// "To: <to>\nSubject: <subject>\n\n<body>\n". Subject is
/// header-sanitized here as defense in depth (build already did).
pub fn render_email_message(to: &str, subject: &str, body: &str) -> String {
    let mut out = format!(
        "To: {to}\nSubject: {}\n\n{body}",
        sanitize_header_value(subject)
    );
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// argv (after argv[0]) + stdin payload per MTA kind.
/// sendmail/msmtp read recipients from the To: header (-t);
/// sendmail also gets -i so a lone "." body line cannot truncate
/// the mail. mailx takes subject/recipient as argv and the bare
/// body on stdin.
fn mta_invocation(kind: MtaKind, to: &str, subject: &str, body: &str) -> (Vec<String>, String) {
    match kind {
        MtaKind::Sendmail => (
            vec!["-t".into(), "-i".into()],
            render_email_message(to, subject, body),
        ),
        // L7: msmtp -i too, else a lone "." body line truncates.
        MtaKind::Msmtp => (
            vec!["-t".into(), "-i".into()],
            render_email_message(to, subject, body),
        ),
        MtaKind::Mailx => {
            let mut payload = body.to_string();
            if !payload.ends_with('\n') {
                payload.push('\n');
            }
            (
                vec!["-s".into(), sanitize_header_value(subject), to.to_string()],
                payload,
            )
        }
    }
}

/// Run one MTA to completion with `payload` on stdin. Ok(false) is
/// a spawn failure (caller may try the next MTA); a process that
/// started and then failed/timed out is Err -- the mail may already
/// be queued, so silently re-sending via another MTA could double
/// it.
fn run_mta(
    mta: &Mta,
    args: &[String],
    payload: &str,
    timeout: std::time::Duration,
) -> std::io::Result<bool> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    // ETXTBSY can strike when a sibling thread forked while the
    // program file was open for writing; retry briefly.
    let mut child = {
        let mut attempt = 0;
        loop {
            let mut cmd = crate::safe_open::hardened_command(&mta.program);
            {
                // b17: own process group so a timeout/collect
                // expiry can killpg the whole tree; killing only
                // the direct child left pipe-holding descendants
                // (and our writer/reader threads) behind.
                // setsid escapees still leak -- accepted residual.
                use std::os::unix::process::CommandExt;
                cmd.process_group(0);
            }
            match cmd
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(26) && attempt < 20 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return Ok(false),
            }
        }
    };
    // Feed stdin and drain stderr on threads: a full pipe on either
    // side must not deadlock the wait loop. Results come back over
    // channels so collecting them can be bounded by the same
    // deadline: a grandchild holding a pipe open must not make
    // the reap block past the declared timeout.
    let mut stdin = child.stdin.take().expect("stdin piped");
    let payload = payload.to_string();
    let (writer_tx, writer_rx) = std::sync::mpsc::channel::<std::io::Result<()>>();
    std::thread::spawn(move || {
        let r = stdin
            .write_all(payload.as_bytes())
            .and_then(|()| stdin.flush());
        drop(stdin);
        let _ = writer_tx.send(r);
    });
    let mut stderr = child.stderr.take().expect("stderr piped");
    let (reader_tx, reader_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        // b17: drain to EOF retaining only the first 4096
        // bytes. take(4096) closed the read end mid-stream, so
        // a verbose MTA got EPIPE/SIGPIPE on its next diagnostic
        // write and a queued mail could be reported failed
        // (retry = duplicate delivery).
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() < 4096 {
                        let keep = (4096 - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..keep]);
                    }
                }
            }
        }
        let _ = reader_tx.send(buf);
    });
    let child_pid = child.id() as libc::pid_t;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(s) => break s,
            None if std::time::Instant::now() >= deadline => {
                // Kill the whole group, not just the direct
                // child: descendants holding the pipes would
                // otherwise keep the writer/reader threads (and
                // fds) alive indefinitely. The mail is already
                // reported unconfirmed, so killing a queued
                // delivery child does not worsen the semantics.
                unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                // Do not collect writer/reader here: a setsid
                // escapee may still hold the pipes open, and
                // waiting would block past the timeout. The
                // detached threads exit when the pipes close.
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "email: {} did not finish within {}s; message not confirmed sent",
                        mta.kind.program_name(),
                        timeout.as_secs_f64()
                    ),
                ));
            }
            None => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    };
    // Collect both threads, bounded: the child has exited, so the
    // pipes should close at once unless a grandchild inherited
    // them. Waiting past the deadline (plus a short grace for a
    // child that exited right at it) would silently break the
    // declared timeout, so expiry is a TimedOut, not a hang.
    let collect_until =
        deadline.max(std::time::Instant::now() + std::time::Duration::from_millis(250));
    let collect =
        |until: std::time::Instant| until.saturating_duration_since(std::time::Instant::now());
    let writer_result = writer_rx.recv_timeout(collect(collect_until));
    let reader_result = reader_rx.recv_timeout(collect(collect_until));
    if matches!(
        writer_result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ) || matches!(
        reader_result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ) {
        // Same group kill as the timeout path: the child is
        // reaped, but pipe-holding descendants are still in its
        // group (pgid cannot be reused while they live).
        unsafe { libc::killpg(child_pid, libc::SIGKILL) };
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "email: {} exited but its pipes stayed open past {}s; message not confirmed sent",
                mta.kind.program_name(),
                timeout.as_secs_f64()
            ),
        ));
    }
    let err_bytes = reader_result.unwrap_or_default();
    if status.success() {
        // Exit 0 is not proof of delivery if the payload never
        // fully reached the MTA (e.g. it closed stdin early and
        // the writer got EPIPE): report unconfirmed, never Ok.
        match writer_result {
            Ok(Ok(())) => return Ok(true),
            Ok(Err(e)) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "email: {} exited 0 but the message was not fully written ({e}); message not confirmed sent",
                        mta.kind.program_name()
                    ),
                ));
            }
            Err(_) => {
                return Err(std::io::Error::other(format!(
                    "email: {} exited 0 but the writer thread died; message not confirmed sent",
                    mta.kind.program_name()
                )));
            }
        }
    }
    // Stderr is the MTA's own words, capped and control-stripped; it
    // never contains our payload (we do not echo to/subject/body).
    let detail: String = String::from_utf8_lossy(&err_bytes)
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(200)
        .collect();
    Err(std::io::Error::other(format!(
        "email: {} exited with {}{}",
        mta.kind.program_name(),
        status,
        if detail.trim().is_empty() {
            String::new()
        } else {
            format!(": {}", detail.trim())
        }
    )))
}

/// Send one email through the first usable MTA in `mtas`.
/// Empty `mtas` (no MTA on the box) is an explicit NotFound error,
/// never a silent success. Spawn failures fall through to the next
/// candidate; a started-but-failed MTA is final (see run_mta).
pub fn send_email_with(
    mtas: &[Mta],
    to: &str,
    subject: &str,
    body: &str,
    timeout: std::time::Duration,
) -> std::io::Result<MtaKind> {
    if !valid_email_recipient(to) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "email: invalid recipient address; message not sent",
        ));
    }
    if mtas.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "email: no local MTA found (looked for sendmail, msmtp, mailx); message not sent",
        ));
    }
    for mta in mtas {
        let (args, payload) = mta_invocation(mta.kind, to, subject, body);
        if run_mta(mta, &args, &payload, timeout)? {
            return Ok(mta.kind);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "email: every detected MTA failed to start; message not sent",
    ))
}

/// Default per-send timeout, matching the 10s curl cap Bash puts on
/// the other notify channels.
pub const EMAIL_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Send a built NotifyMessage::Email through the system MTA.
/// Non-email variants are a caller bug and error out.
pub fn send_email_message(msg: &NotifyMessage) -> std::io::Result<MtaKind> {
    match msg {
        NotifyMessage::Email { to, subject, body } => {
            send_email_with(&detect_mtas(), to, subject, body, EMAIL_SEND_TIMEOUT)
        }
        other => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("email: not an email message (channel {})", other.channel()),
        )),
    }
}

// =====================================================================
// 5. Read-only security audit checklist + findings
// =====================================================================

/// Core version floors (Bash core_version_floor, 16-optbatch).
pub fn core_version_floor(core: &str) -> Option<&'static str> {
    match core {
        "xray" => Some("26.10.31"),
        // Raised 1.12.0 -> 1.13.0 (2026-12-19 exhaustive audit):
        // 1.12.0 was two major lines stale as a security marker.
        // The 1.13 line carries auto_redirect MPTCP refusal and
        // (later 1.13.x) AnyTLS client-metadata clearing; the
        // generated config is verified against current 1.14.x by
        // the three-machine matrix and auto-stable installs the
        // latest stable, so this floor only marks stale stock in
        // `ops audit`, it never blocks a fresh install.
        "sing-box" | "singbox" => Some("1.13.0"),
        "hysteria" | "hy2" => Some("2.9.2"),
        "shadowsocks" | "ssserver" | "ss" => Some("1.23.0"),
        // Wallos 5.13.1 (2026-12-04) was a security batch (SSRF
        // logo fetching, ownership checks, session invalidation,
        // iCal CRLF, OIDC XSS); stock below it must be marked.
        "wallos" => Some("5.13.1"),
        // cloudflared floor tracks the vetted fallback pin.
        "cloudflared" => Some(crate::bootstrap_guard::CF_PIN_VERSION),
        _ => None,
    }
}

fn strip_version_prefix(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s)
}

fn compare_core_parts(pa: &[u64], pb: &[u64]) -> i32 {
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (
            pa.get(i).copied().unwrap_or(0),
            pb.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return if x < y { -1 } else { 1 };
        }
    }
    0
}

/// Floor compare for core version floors ONLY
/// (`core_version_floor_rc`): -1/0/1, None when unparseable.
/// A leading 'v'/'V' and any suffix after the numeric dotted
/// prefix are ignored, so "1.12.0-beta" meets the 1.12.0 floor:
/// a prerelease of the floor version already carries the floor's
/// fixes for gate purposes, matching how core --version strings
/// arrive. Do NOT use for general ordering -- that is
/// `compare_versions`, where a prerelease sorts below its release.
pub fn compare_versions_floor(a: &str, b: &str) -> Option<i32> {
    fn parse(s: &str) -> Option<Vec<u64>> {
        let s = strip_version_prefix(s);
        let mut parts = Vec::new();
        for seg in s.split('.') {
            let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            parts.push(digits.parse().ok()?);
            if digits.len() != seg.len() {
                break; // suffix reached, stop
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts)
        }
    }
    Some(compare_core_parts(&parse(a)?, &parse(b)?))
}

/// General version compare with semver prerelease ordering
/// (N-67): -1/0/1, None when unparseable. A leading 'v'/'V' is
/// accepted; build metadata after '+' is ignored for precedence,
/// per semver. A prerelease sorts below the same release
/// (1.2.3-beta1 < 1.2.3), prerelease identifiers compare
/// dot-wise (numeric numerically and below alphanumeric, shorter
/// below longer on a shared prefix). The numeric core may have
/// any number of dotted parts (missing parts are 0). This is the
/// ordering for "which version is newer"; the floor gate uses
/// `compare_versions_floor` instead, whose suffix-ignoring
/// semantics are deliberately different.
#[cfg(test)] // general-ordering API; floor gate uses the floor form (audit19)
pub fn compare_versions(a: &str, b: &str) -> Option<i32> {
    fn parse(s: &str) -> Option<(Vec<u64>, Option<Vec<String>>)> {
        let s = strip_version_prefix(s);
        let s = s.split('+').next().unwrap_or(s);
        let (core, pre) = match s.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (s, None),
        };
        if core.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for seg in core.split('.') {
            if seg.is_empty() || !seg.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            parts.push(seg.parse().ok()?);
        }
        let pre = match pre {
            None => None,
            Some(pre) => {
                let ids: Vec<String> = pre.split('.').map(str::to_string).collect();
                if ids.iter().any(|id| {
                    id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }) {
                    return None;
                }
                Some(ids)
            }
        };
        Some((parts, pre))
    }
    fn cmp_id(a: &str, b: &str) -> i32 {
        let num = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
        match (num(a), num(b)) {
            (true, true) => {
                // Numeric compare without overflow: strip leading
                // zeros, then longer wins, then lexicographic.
                let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
                match a.len().cmp(&b.len()).then_with(|| a.cmp(b)) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Greater => 1,
                    std::cmp::Ordering::Equal => 0,
                }
            }
            (true, false) => -1, // numeric < alphanumeric (semver)
            (false, true) => 1,
            (false, false) => match a.cmp(b) {
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Greater => 1,
                std::cmp::Ordering::Equal => 0,
            },
        }
    }
    let (pa, prea) = parse(a)?;
    let (pb, preb) = parse(b)?;
    let core = compare_core_parts(&pa, &pb);
    if core != 0 {
        return Some(core);
    }
    Some(match (&prea, &preb) {
        (None, None) => 0,
        (None, Some(_)) => 1,  // release > prerelease
        (Some(_), None) => -1, // prerelease < release
        (Some(x), Some(y)) => {
            for i in 0..x.len().max(y.len()) {
                match (x.get(i), y.get(i)) {
                    (None, Some(_)) => return Some(-1),
                    (Some(_), None) => return Some(1),
                    (Some(u), Some(v)) => {
                        let c = cmp_id(u, v);
                        if c != 0 {
                            return Some(c);
                        }
                    }
                    (None, None) => unreachable!(),
                }
            }
            0
        }
    })
}

/// rc semantics of Bash core_version_floor_ok: 0 at/above floor,
/// 1 below floor, 2 unparseable/unknown core.
pub fn core_version_floor_rc(core: &str, version: &str) -> i32 {
    let floor = match core_version_floor(core) {
        Some(f) => f,
        None => return 2,
    };
    match compare_versions_floor(version, floor) {
        Some(c) if c >= 0 => 0,
        Some(_) => 1,
        None => 2,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub severity: Severity,
    pub code: &'static str,
    pub detail: String,
}

/// One row of the static audit checklist. Every check is read-only
/// and never reads key material (Bash opt_security_audit contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCheck {
    pub id: &'static str,
    pub description: &'static str,
    pub read_only: bool,
}

pub fn audit_checklist() -> &'static [AuditCheck] {
    &[
        AuditCheck {
            id: "sshd",
            description:
                "sshd effective port/passwordauth/permitrootlogin/maxauthtries/pubkeyauth (sshd -T)",
            read_only: true,
        },
        AuditCheck {
            id: "fail2ban",
            description: "fail2ban jail list, or absent",
            read_only: true,
        },
        AuditCheck {
            id: "ports",
            description: "listening TCP/UDP ports summary (ss -tulnH, capped 40)",
            read_only: true,
        },
        AuditCheck {
            id: "disk",
            description: "root filesystem used% and free space",
            read_only: true,
        },
        AuditCheck {
            id: "reboot",
            description: "pending reboot marker /var/run/reboot-required",
            read_only: true,
        },
        AuditCheck {
            id: "core-floors",
            description: "xray/sing-box/hysteria/shadowsocks versions vs security floors",
            read_only: true,
        },
        AuditCheck {
            id: "certs",
            description: "certificate inventory: SAN + days to expiry, alert < 14d",
            read_only: true,
        },
    ]
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFacts {
    /// Effective sshd values; None = sshd absent/unreadable.
    pub sshd: Option<BTreeMap<String, String>>,
    /// fail2ban jail names; None = fail2ban absent.
    pub fail2ban_jails: Option<Vec<String>>,
    /// Listening ports; None = unreadable (unknown, not zero).
    pub listening_ports: Option<Vec<u16>>,
    pub disk_used_pct: Option<u32>,
    pub reboot_required: bool,
    /// (core, version) for installed cores.
    pub cores: Vec<(String, String)>,
    /// (path, days_left); days_left None = expiry unparseable.
    pub certs: Vec<(String, Option<i64>)>,
}

/// Evaluate audit facts into findings. Unknown facts produce Info
/// "unknown" findings, never a silent pass.
pub fn audit_evaluate(f: &AuditFacts) -> Vec<AuditFinding> {
    let mut out: Vec<AuditFinding> = Vec::new();
    let mut push = |severity, code, detail: String| {
        out.push(AuditFinding {
            severity,
            code,
            detail,
        });
    };
    match &f.sshd {
        None => push(
            Severity::Info,
            "sshd-unknown",
            "sshd effective config unreadable".into(),
        ),
        Some(m) => {
            if m.get("passwordauthentication").map(|s| s.as_str()) == Some("yes") {
                push(
                    Severity::Warn,
                    "sshd-password-auth",
                    "PasswordAuthentication yes".into(),
                );
            }
            if m.get("permitrootlogin").map(|s| s.as_str()) == Some("yes") {
                push(
                    Severity::Warn,
                    "sshd-root-login",
                    "PermitRootLogin yes".into(),
                );
            }
            if let Some(v) = m.get("maxauthtries") {
                if v.parse::<u32>().is_ok_and(|n| n > 4) {
                    push(
                        Severity::Warn,
                        "sshd-maxauthtries",
                        format!("MaxAuthTries {v} > 4"),
                    );
                }
            }
            // H-21: keyboard-interactive / challenge-response and
            // empty-password logins are password-equivalent.
            if m.get("kbdinteractiveauthentication").map(|s| s.as_str()) == Some("yes")
                || m.get("challengeresponseauthentication").map(|s| s.as_str()) == Some("yes")
            {
                push(
                    Severity::Warn,
                    "sshd-kbd-interactive",
                    "KbdInteractiveAuthentication yes".into(),
                );
            }
            if m.get("permitemptypasswords").map(|s| s.as_str()) == Some("yes") {
                push(
                    Severity::Warn,
                    "sshd-empty-passwords",
                    "PermitEmptyPasswords yes".into(),
                );
            }
            if m.get("pubkeyauthentication").map(|s| s.as_str()) == Some("no") {
                push(
                    Severity::Warn,
                    "sshd-no-pubkey",
                    "PubkeyAuthentication no".into(),
                );
            }
        }
    }
    match &f.fail2ban_jails {
        None => push(
            Severity::Warn,
            "fail2ban-absent",
            "fail2ban not installed".into(),
        ),
        Some(j) if j.is_empty() => push(
            Severity::Warn,
            "fail2ban-no-jails",
            "fail2ban running with no jails".into(),
        ),
        Some(_) => {}
    }
    match &f.listening_ports {
        None => push(
            Severity::Info,
            "ports-unknown",
            "listening ports unreadable".into(),
        ),
        Some(ports) if ports.len() > 40 => push(
            Severity::Info,
            "ports-many",
            format!("{} listening ports (summary capped at 40)", ports.len()),
        ),
        Some(_) => {}
    }
    match f.disk_used_pct {
        Some(p) if p >= 95 => push(
            Severity::Critical,
            "disk-full",
            format!("root filesystem {p}% used"),
        ),
        Some(p) if p >= 85 => push(
            Severity::Warn,
            "disk-high",
            format!("root filesystem {p}% used"),
        ),
        Some(_) => {}
        None => push(
            Severity::Info,
            "disk-unknown",
            "disk usage unreadable".into(),
        ),
    }
    if f.reboot_required {
        push(
            Severity::Warn,
            "reboot-pending",
            "reboot required (kernel/glibc update)".into(),
        );
    }
    if f.cores.is_empty() {
        // E2: an empty core list is unknown, never a silent pass
        // of the core-floors check.
        push(
            Severity::Info,
            "core-versions-unknown",
            "no installed core binaries found; version floors unchecked".into(),
        );
    }
    for (core, ver) in &f.cores {
        match core_version_floor_rc(core, ver) {
            1 => push(
                Severity::Critical,
                "core-below-floor",
                format!(
                    "{core} {ver} below floor {}",
                    core_version_floor(core).unwrap_or("?")
                ),
            ),
            2 => push(
                Severity::Info,
                "core-version-unknown",
                format!("{core} version {ver:?} unparseable"),
            ),
            _ => {}
        }
    }
    for (path, days) in &f.certs {
        match days {
            Some(d) if *d < 0 => push(
                Severity::Critical,
                "cert-expired",
                format!("{path} expired {}d ago", -d),
            ),
            Some(d) if *d < 14 => push(
                Severity::Warn,
                "cert-expiring",
                format!("{path} expires in {d}d"),
            ),
            Some(_) => {}
            None => push(
                Severity::Info,
                "cert-expiry-unknown",
                format!("{path} expiry unparseable"),
            ),
        }
    }
    out
}

/// (critical, warn, info) counts for a findings list.
pub fn audit_summary(findings: &[AuditFinding]) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    for f in findings {
        match f.severity {
            Severity::Critical => counts.0 += 1,
            Severity::Warn => counts.1 += 1,
            Severity::Info => counts.2 += 1,
        }
    }
    counts
}

/// Cert paths the inventory scans (Bash opt_cert_inventory roots;
/// glob roots are expanded by the caller).
pub const CERT_INVENTORY_ROOTS: [&str; 6] = [
    "/etc/hysteria/server.crt",
    "/etc/sing-box/hy2.crt",
    "/etc/sing-box/tuic.crt",
    "/etc/sing-box/tuic-*.crt",
    "/etc/hysteria/acme/*.crt",
    "/etc/ddr/wallos-caddy/data/caddy/certificates/*/*/*.crt",
];

// =====================================================================
// 6. Cron guard plan (geo update / patrol / backup schedule table)
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronBlock {
    Probe,
    Geo,
    Traffic,
    UserGuard,
}

/// Runner token for a cron command line. The canonical dir maps
/// to /usr/local/bin/abox-rs. A relocated dir is data, not shell
/// syntax: `%` is escaped for cron itself (an unescaped `%` turns
/// the rest of the line into stdin), and a path carrying spaces
/// or shell metacharacters rides as one POSIX single-quoted
/// token. A dir that cannot be represented on one crontab line
/// at all (empty, relative, or carrying control characters such
/// as CR/LF, which would inject extra job lines) falls back to
/// the canonical runner instead of emitting an unsafe line.
fn cron_runner_token(abox_dir: &str) -> String {
    if abox_dir == "/etc/ddr"
        || !abox_dir.starts_with('/')
        || abox_dir.chars().any(|c| c.is_control())
    {
        return "/usr/local/bin/abox-rs".to_string();
    }
    let path = format!("{abox_dir}/abox-rs");
    let cron_escaped = path.replace('%', "\\%");
    let shell_safe = path.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
    });
    if shell_safe {
        cron_escaped
    } else {
        format!("'{}'", cron_escaped.replace('\'', "'\\''"))
    }
}

impl CronBlock {
    pub fn name(&self) -> &'static str {
        match self {
            CronBlock::Probe => "PROBE",
            CronBlock::Geo => "GEO",
            CronBlock::Traffic => "TRAFFIC",
            CronBlock::UserGuard => "USERGUARD",
        }
    }
    pub fn all() -> [CronBlock; 4] {
        [
            CronBlock::Probe,
            CronBlock::Geo,
            CronBlock::Traffic,
            CronBlock::UserGuard,
        ]
    }
    /// Current install schedule line: the Rust binary's own guard
    /// runner (never the legacy Bash scripts). The canonical
    /// runtime dir maps to /usr/local/bin/abox-rs; a relocated
    /// dir expects the binary inside it. The two env gates ride
    /// the line so cron runs pass the same prod/live gates as an
    /// operator invocation -- the gates are not weakened.
    pub fn schedule_line(&self, abox_dir: &str) -> String {
        let runner = cron_runner_token(abox_dir);
        let env = "ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1";
        match self {
            CronBlock::Probe => {
                format!("* * * * * {env} {runner} guard probe --root / --live >/dev/null 2>&1")
            }
            CronBlock::Geo => {
                format!("17 3 * * * {env} {runner} guard geo --root / --live >/dev/null 2>&1")
            }
            CronBlock::Traffic => {
                format!("* * * * * {env} {runner} guard traffic --root / --live >/dev/null 2>&1")
            }
            CronBlock::UserGuard => {
                format!("*/5 * * * * {env} {runner} guard tick --root / --live >/dev/null 2>&1")
            }
        }
    }
    /// All recognised schedule lines at the canonical dir: the
    /// current Rust-runner line first, then legacy Bash lines
    /// (including flock/weekly variants) so migration can strip
    /// bare legacy entries. Bash _abox_cron_block_known_lines.
    pub fn known_lines(&self) -> &'static [&'static str] {
        match self {
            CronBlock::Probe => &[
                "* * * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard probe --root / --live >/dev/null 2>&1",
                "* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1",
                "* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1",
            ],
            CronBlock::Geo => &[
                "17 3 * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard geo --root / --live >/dev/null 2>&1",
                "17 3 * * * /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1",
                "17 3 * * * /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1",
                "0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1",
                "0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1",
            ],
            CronBlock::Traffic => &[
                "* * * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard traffic --root / --live >/dev/null 2>&1",
                "* * * * * /bin/bash /etc/ddr/traffic_monitor.sh >/dev/null 2>&1",
            ],
            CronBlock::UserGuard => &[
                "*/5 * * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard tick --root / --live >/dev/null 2>&1",
                "*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1",
            ],
        }
    }
    pub fn begin_marker(&self) -> String {
        format!("# A-Box {} BEGIN", self.name())
    }
    pub fn end_marker(&self) -> String {
        format!("# A-Box {} END", self.name())
    }
    /// Full marked block text as installed into the crontab.
    pub fn block_text(&self, abox_dir: &str) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.begin_marker(),
            self.schedule_line(abox_dir),
            self.end_marker()
        )
    }
    /// Marked block text in /etc/cron.d format: identical to
    /// block_text except the job line carries the mandatory user
    /// column (`root`) between the 5 schedule fields and command.
    pub fn cron_d_block_text(&self, abox_dir: &str) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.begin_marker(),
            cron_d_line(&self.schedule_line(abox_dir)),
            self.end_marker()
        )
    }
}

/// Insert the cron.d user column (`root`) after the 5 schedule
/// fields of a user-crontab job line. Schedule fields may contain
/// `/` (steps like `*/5`), `-` ranges and `,` lists; counting
/// whitespace-separated fields handles all of them (a naive
/// "field contains no /" check silently drops the user column
/// for `*/5` lines, producing an invalid cron.d entry).
/// Comment/blank/short lines pass through unchanged.
pub fn cron_d_line(line: &str) -> String {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return line.to_string();
    }
    let bytes = line.as_bytes();
    let mut fields = 0usize;
    let mut i = 0usize;
    while i < bytes.len() && fields < 5 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        fields += 1;
    }
    if fields < 5 {
        return line.to_string();
    }
    let rest = line[i..].trim_start();
    if rest.is_empty() {
        return line.to_string();
    }
    format!("{} root {}", &line[..i], rest)
}

/// Render the install set as one /etc/cron.d file body (root user
/// column on every job line, markers untouched).
pub fn render_cron_d_text(blocks: &[CronBlock], abox_dir: &str) -> String {
    blocks
        .iter()
        .map(|b| b.cron_d_block_text(abox_dir))
        .collect()
}

/// Fold a relocated runtime dir back to /etc/ddr at a directory
/// boundary only (Bash _abox_cron_normalize_line): a bare prefix
/// fold would corrupt paths when abox_dir prefixes /etc/ddr.
/// Both boundaries are checked: a match must not be preceded by
/// a path-component character (so `/backup/opt/abox/...` is not
/// the relocated dir `/opt/abox`), and already-canonical paths
/// (`/usr/local/bin/abox-rs`, `/etc/ddr/...`) are copied through
/// untouched even when abox_dir prefixes them (`/usr`, `/etc`),
/// so a canonical line is never folded a second time. The
/// system paths inside known legacy lines (`/bin/bash`,
/// `/usr/bin/flock`, `/dev/null`) get the same terminal
/// protection (b18): with abox_dir=/usr, /bin or /dev they were
/// folded to /etc/ddr/... and bare-line recognition (hence
/// merge dedup) broke, duplicating root cron jobs.
pub fn cron_normalize_line(line: &str, abox_dir: &str) -> String {
    if abox_dir.is_empty()
        || abox_dir == "/etc/ddr"
        || abox_dir == "/"
        || abox_dir.chars().any(|c| c.is_control())
    {
        return line.to_string();
    }
    fn path_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~' | '+' | '%')
    }
    // Every spelling of the relocated runner schedule_line may
    // have installed (current quoted/escaped token, plus the
    // pre-fix plain and cron-escaped forms), longest first.
    let mut runner_forms = vec![
        cron_runner_token(abox_dir),
        format!("{abox_dir}/abox-rs").replace('%', "\\%"),
        format!("{abox_dir}/abox-rs"),
    ];
    runner_forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    runner_forms.dedup();
    // Legacy script paths hang directly off the dir, plain or
    // cron-escaped.
    let mut dir_forms = vec![abox_dir.replace('%', "\\%"), abox_dir.to_string()];
    dir_forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    dir_forms.dedup();

    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    let mut prev: Option<char> = None;
    while !rest.is_empty() {
        let left_boundary = prev.is_none_or(|c| !path_char(c));
        if left_boundary {
            // Canonical paths are terminal: never re-fold them.
            for canon in [
                "/usr/local/bin/abox-rs",
                "/etc/ddr",
                "/usr/bin/flock",
                "/bin/bash",
                "/dev/null",
            ] {
                if let Some(tail) = rest.strip_prefix(canon) {
                    if tail.is_empty() || !tail.starts_with(|c: char| path_char(c) && c != '/') {
                        out.push_str(canon);
                        prev = canon.chars().last();
                        rest = tail;
                        break;
                    }
                }
            }
            if rest.is_empty() {
                break;
            }
            if prev == Some('r') && out.ends_with("/etc/ddr") && rest.starts_with('/') {
                // Just copied the canonical dir; fall through to
                // copy the remainder verbatim char by char (the
                // '/' left context blocks any inner fold).
            } else if out.ends_with("/usr/local/bin/abox-rs") && prev == Some('s') {
                // Just copied the canonical runner; same.
            } else {
                let mut folded = false;
                for form in &runner_forms {
                    if form == "/usr/local/bin/abox-rs" {
                        continue;
                    }
                    if let Some(tail) = rest.strip_prefix(form.as_str()) {
                        let right_boundary =
                            tail.is_empty() || !tail.starts_with(|c: char| path_char(c));
                        if right_boundary {
                            out.push_str("/usr/local/bin/abox-rs");
                            prev = Some('s');
                            rest = tail;
                            folded = true;
                            break;
                        }
                    }
                }
                if folded {
                    continue;
                }
                for form in &dir_forms {
                    if let Some(tail) = rest.strip_prefix(form.as_str()) {
                        if tail.is_empty() || tail.starts_with('/') {
                            out.push_str("/etc/ddr");
                            prev = Some('r');
                            rest = tail;
                            folded = true;
                            break;
                        }
                    }
                }
                if folded {
                    continue;
                }
            }
        }
        let mut chars = rest.chars();
        let c = chars.next().expect("while !rest.is_empty()");
        out.push(c);
        prev = Some(c);
        rest = chars.as_str();
    }
    out
}

/// Owner of a bare (unmarked) cron line, or None for external lines.
/// External lines never match: only exact known schedules do.
pub fn cron_bare_line_owner(line: &str, abox_dir: &str) -> Option<CronBlock> {
    let norm = cron_normalize_line(line.trim(), abox_dir);
    CronBlock::all()
        .into_iter()
        .find(|b| b.known_lines().contains(&norm.as_str()))
}

/// Interpret `crontab -l` (Bash read_crontab_to_file): success =
/// content; a "no crontab" diagnostic = empty; any other failure
/// is an error -- treating it as empty would wipe the user's
/// crontab on the merge that follows.
pub fn crontab_read_result(ok: bool, stdout: &str, stderr: &str) -> io::Result<String> {
    if ok {
        return Ok(stdout.to_string());
    }
    let e = stderr.to_ascii_lowercase();
    if e.contains("no crontab") || e.contains("can't open") && e.contains("no such file") {
        return Ok(String::new());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "cannot read existing crontab; refusing to overwrite user tasks: {}",
            stderr.trim()
        ),
    ))
}

/// Merge the desired blocks into a user crontab (Bash
/// _merge_abox_cron_from_expectations + strip_abox_cron_blocks):
/// foreign lines verbatim, every marked A-Box block and recognised
/// bare legacy line stripped, exactly the install set appended in
/// canonical order. Malformed markers (nested/mismatched/unclosed
/// BEGIN, END without BEGIN, duplicate block) abort instead of
/// silently swallowing the rest of the file.
pub fn merge_crontab(current: &str, install: &[CronBlock], abox_dir: &str) -> io::Result<String> {
    let mut kept: Vec<&str> = Vec::new();
    let mut open: Option<CronBlock> = None;
    let mut seen: Vec<CronBlock> = Vec::new();
    for line in current.lines() {
        let t = line.trim();
        if let Some(b) = CronBlock::all().into_iter().find(|b| t == b.begin_marker()) {
            if open.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "crontab: nested A-Box {} BEGIN; aborting to protect scheduled tasks",
                        b.name()
                    ),
                ));
            }
            if seen.contains(&b) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("crontab: duplicate A-Box {} block; aborting", b.name()),
                ));
            }
            seen.push(b);
            open = Some(b);
            continue;
        }
        if let Some(b) = CronBlock::all().into_iter().find(|b| t == b.end_marker()) {
            if open != Some(b) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "crontab: A-Box {} END without matching BEGIN; aborting",
                        b.name()
                    ),
                ));
            }
            open = None;
            continue;
        }
        if open.is_some() {
            continue;
        }
        if cron_bare_line_owner(t, abox_dir).is_some() {
            continue;
        }
        kept.push(line);
    }
    if let Some(b) = open {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "crontab: unclosed A-Box {} block; aborting to protect scheduled tasks",
                b.name()
            ),
        ));
    }
    let mut merged = kept.join("\n");
    if !merged.is_empty() {
        merged.push('\n');
    }
    for b in CronBlock::all() {
        if install.contains(&b) {
            merged.push_str(&b.block_text(abox_dir));
        }
    }
    Ok(merged)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronFacts {
    pub owns_xray: bool,
    pub cn_block_enabled: bool,
    pub traffic_monitor_enabled: bool,
    pub multi_user_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronAction {
    Install(CronBlock),
    Remove(CronBlock),
}

/// Desired cron block set. GEO stays while Xray is owned OR the CN
/// blacklist is on (geo data feeds both); otherwise it is removed
/// (Bash setup_geo_cron). PROBE is unconditional. TRAFFIC/USERGUARD
/// follow their feature flags.
pub fn plan_cron_blocks(f: &CronFacts) -> Vec<CronAction> {
    let mut out = vec![CronAction::Install(CronBlock::Probe)];
    if f.owns_xray || f.cn_block_enabled {
        out.push(CronAction::Install(CronBlock::Geo));
    } else {
        out.push(CronAction::Remove(CronBlock::Geo));
    }
    if f.traffic_monitor_enabled {
        out.push(CronAction::Install(CronBlock::Traffic));
    } else {
        out.push(CronAction::Remove(CronBlock::Traffic));
    }
    if f.multi_user_enabled {
        out.push(CronAction::Install(CronBlock::UserGuard));
    } else {
        out.push(CronAction::Remove(CronBlock::UserGuard));
    }
    out
}

/// One row of the guard schedule table: what runs, how often, and
/// how repeats are suppressed. Period 0 = event-driven (no cron).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardTask {
    pub id: &'static str,
    pub period_secs: i64,
    pub dedupe_ttl_secs: i64,
    pub description: &'static str,
}

/// Schedule table for everything hung off the cron guard ticks
/// (Bash opt_periodic_checks + setup_geo_cron + auto_backup_silent).
/// Backup is event-driven in Bash (post-deploy snapshot), not a
/// cron job; it is listed with period 0 so the table is complete
/// without inventing a schedule Bash does not have.
pub fn guard_schedule() -> &'static [GuardTask] {
    &[
        GuardTask {
            id: "probe",
            period_secs: 60,
            dedupe_ttl_secs: 0,
            description: "socket probe / health monitor (PROBE cron, every minute)",
        },
        GuardTask {
            id: "user-guard",
            period_secs: 300,
            dedupe_ttl_secs: 0,
            description: "quota fold + periodic checks tick (USERGUARD cron, every 5 min)",
        },
        GuardTask {
            id: "trial-check",
            period_secs: 60,
            dedupe_ttl_secs: 0,
            description:
                "SSH trial auto-rollback check (etc/cron.d/abox-ssh-trial every minute while a trial is pending; PROBE tick is the second net)",
        },
        GuardTask {
            id: "reality-patrol",
            period_secs: 3600,
            dedupe_ttl_secs: 0,
            description:
                "Reality SNI patrol: hourly gate, switch after 3 consecutive failures, 6h cooldown",
        },
        GuardTask {
            id: "geo-update",
            period_secs: 86400,
            dedupe_ttl_secs: 0,
            description: "geoip/geosite update (GEO cron daily 03:17, flock-guarded)",
        },
        GuardTask {
            id: "cert-expiry",
            period_secs: 300,
            dedupe_ttl_secs: 86400,
            description: "certificate expiry <14d notify, daily dedupe",
        },
        GuardTask {
            id: "reboot-notify",
            period_secs: 300,
            dedupe_ttl_secs: 86400,
            description: "reboot-required notify, daily dedupe",
        },
        GuardTask {
            id: "hy2-quota-warn",
            period_secs: 300,
            dedupe_ttl_secs: 86400,
            description: "Hy2 quota warnings, daily dedupe inside reconcile",
        },
        GuardTask {
            id: "backup-snapshot",
            period_secs: 0,
            dedupe_ttl_secs: 0,
            description:
                "auto backup snapshot after deploy/disable/remove (event-driven, no cron in Bash)",
        },
    ]
}

/// Is a periodic guard task due? Event-driven tasks (period 0) are
/// never time-due. First run (last = None) is always due.
pub fn guard_task_due(task: &GuardTask, last_run: Option<i64>, now: i64) -> bool {
    if task.period_secs <= 0 {
        return false;
    }
    match last_run {
        None => true,
        Some(last) => now - last >= task.period_secs,
    }
}

/// Reality patrol switch decision constants (Bash opt_reality_patrol).
pub const PATROL_FAIL_THRESHOLD: u32 = 3;
pub const PATROL_COOLDOWN_SECS: i64 = 6 * 3600;

pub fn patrol_should_switch(
    consecutive_failures: u32,
    last_switch: Option<i64>,
    now: i64,
    replacement_verified: bool,
) -> bool {
    if consecutive_failures < PATROL_FAIL_THRESHOLD || !replacement_verified {
        return false;
    }
    match last_switch {
        None => true,
        Some(t) => now - t >= PATROL_COOLDOWN_SECS,
    }
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn vision() -> ClashNode {
        ClashNode::Vision {
            name: "Vision".into(),
            server: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            sni: "www.example.com".into(),
            public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            short_id: "0123456789abcdef".into(),
            mlkem: true,
        }
    }

    #[test]
    fn tuic_clash_node_pinned() {
        let node = ClashNode::Tuic {
            name: "TUIC".into(),
            server: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            password: "secret".into(),
            sni: "example.com".into(),
            congestion_control: "bbr".into(),
            fingerprint: "AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA".into(),
        };
        let yaml = render_clash_yaml(&[node], None).unwrap();
        assert!(yaml.contains("type: tuic"), "{yaml}");
        assert!(yaml.contains("skip-cert-verify: true"), "{yaml}");
        assert!(yaml.contains("fingerprint: \"AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\""), "{yaml}");
        // No fingerprint = refuse, never MITM-open export.
        let bare = ClashNode::Tuic {
            name: "TUIC".into(),
            server: "203.0.113.7".into(),
            port: 443,
            uuid: "11111111-2222-4333-8444-555555555555".into(),
            password: "secret".into(),
            sni: "example.com".into(),
            congestion_control: "bbr".into(),
            fingerprint: String::new(),
        };
        assert!(render_clash_yaml(&[bare], None).is_err());
    }

    #[test]
    fn n22_ntfy_body_at_file_not_uploaded() {
        let msg = NotifyMessage::Ntfy {
            url: "https://ntfy.example.com/topic".into(),
            title_header: "A-Box t".into(),
            body: "@/etc/passwd".into(),
        };
        let (argv, config) = notify_curl_plan(&msg, 10).unwrap();
        // H-20: payload in config stdin, argv clean.
        assert!(!argv.iter().any(|a| a.contains("passwd")), "{argv:?}");
        assert!(config.contains("data-raw"), "{config}");
        assert!(!config.contains("data-binary"), "{config}");
    }

    #[test]
    fn n24_zram_generator_conf_ini_format() {
        let conf = render_zram_generator_conf(1024, "zstd");
        assert!(conf.contains("[zram0]"), "{conf}");
        assert!(conf.contains("zram-size = 1024"), "{conf}");
        assert!(conf.contains("compression-algorithm = zstd"), "{conf}");
        assert!(!conf.contains("SIZE_MB"), "{conf}");
    }

    #[test]
    fn n20_clash_yaml_line_separators_escaped() {
        let mut node = vision();
        if let ClashNode::Vision { name, .. } = &mut node {
            *name = "evil\u{2028}injected: true".into();
        }
        let y = render_clash_yaml(&[node], Some("US")).unwrap();
        assert!(!y.contains('\u{2028}'), "{y}");
        assert!(y.contains("\\u2028"), "{y}");
    }

    #[test]
    fn clash_yaml_shape_and_group() {
        let nodes = vec![
            vision(),
            ClashNode::Ss {
                name: "SS".into(),
                server: "203.0.113.7".into(),
                port: 8443,
                cipher: "2022-blake3-aes-128-gcm".into(),
                password: "p\"a\\ss".into(),
            },
            ClashNode::Hy2 {
                name: "Hy2".into(),
                server: "203.0.113.7".into(),
                port: 443,
                ports: Some("20000-30000".into()),
                password: "secret".into(),
                sni: Some("localhost".into()),
                fingerprint: Some("AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA".into()),
                insecure: true,
                obfs_password: Some("obfs".into()),
            },
        ];
        let y = render_clash_yaml(&nodes, Some("US")).unwrap();
        assert!(y.starts_with("mixed-port: 7890\nallow-lan: false\n"));
        assert!(y.contains("    - 1.1.1.1\n    - 8.8.8.8\n"));
        assert!(y.contains("flow: xtls-rprx-vision"));
        assert!(y.contains("support-x25519mlkem768: true"));
        assert!(y.contains("cipher: 2022-blake3-aes-128-gcm"));
        assert!(y.contains("password: \"p\\\"a\\\\ss\"")); // escaped
        assert!(
            y.contains("ports: \"20000-30000\"\n    hop-interval: 30"),
            "{y}"
        );
        assert!(y.contains("skip-cert-verify: true\n    fingerprint: \"AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA\""));
        assert!(y.contains("obfs: salamander"));
        // group lists exactly emitted nodes + DIRECT, rules last
        assert!(y.contains("      - Vision\n      - SS\n      - Hy2\n      - DIRECT\n"));
        assert!(y.ends_with("rules:\n  - MATCH,PROXY\n"));
    }

    #[test]
    fn clash_yaml_cn_nameservers_and_fail_closed() {
        let y = render_clash_yaml(&[vision()], Some("CN")).unwrap();
        assert!(y.contains("    - 223.5.5.5\n    - 119.29.29.29\n"));
        assert!(render_clash_yaml(&[], None).is_err());
        let mut bad = vision();
        if let ClashNode::Vision { server, .. } = &mut bad {
            *server = "N/A".into();
        }
        assert!(render_clash_yaml(&[bad], None).is_err());
        assert!(render_clash_yaml(&[vision(), vision()], None).is_err()); // dup name
        assert!(valid_hop_ports("20000-30000"));
        assert!(!valid_hop_ports("30000-20000"));
        assert!(!valid_hop_ports("0-100"));
        assert!(!valid_hop_ports("70000"));
        assert!(!valid_hop_ports("abc"));
    }

    #[test]
    fn qr_capacities_and_version_choice() {
        // Known byte-mode capacities, EC level M.
        assert_eq!(qr_byte_capacity(1), Some(14));
        assert_eq!(qr_byte_capacity(5), Some(84));
        assert_eq!(qr_byte_capacity(10), Some(213));
        assert_eq!(qr_byte_capacity(20), Some(666));
        assert_eq!(qr_byte_capacity(0), None);
        // N-31: v21..=40 (ENC URIs); v40-M known capacity 2331.
        assert_eq!(qr_byte_capacity(21), Some(711));
        assert_eq!(qr_byte_capacity(40), Some(2331));
        assert_eq!(qr_byte_capacity(41), None);
        assert_eq!(qr_min_version(14), Some(1));
        assert_eq!(qr_min_version(15), Some(2));
        assert_eq!(qr_min_version(667), Some(21));
        assert_eq!(qr_min_version(2331), Some(40));
        assert_eq!(qr_min_version(2332), None);
        assert!(qr_encode(&"x".repeat(2332)).is_err());
        let big = qr_encode(&"x".repeat(1750)).unwrap();
        assert!(big.version > 20 && big.version <= 40);
        assert_eq!(big.size, big.version as usize * 4 + 17);
        // Alignment formula reproduces the v2..=20 table.
        for (i, want) in QR_ALIGN_M.iter().enumerate() {
            assert_eq!(&qr_alignment_positions(i + 2), want, "v{}", i + 2);
        }
        assert_eq!(qr_alignment_positions(32), vec![6, 34, 60, 86, 112, 138]);
        assert_eq!(
            qr_alignment_positions(40),
            vec![6, 30, 58, 86, 114, 142, 170]
        );
    }

    #[test]
    fn qr_structure_is_decodable_shape() {
        let qr = qr_encode(
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.7:443?security=reality#Vision",
        )
        .unwrap();
        assert_eq!(qr.size, qr.version as usize * 4 + 17);
        assert_eq!(qr.modules.len(), qr.size * qr.size);
        // Finder patterns: dark border + center, light ring.
        for (cx, cy) in [(3usize, 3usize), (qr.size - 4, 3), (3, qr.size - 4)] {
            assert!(qr.get(cx, cy));
            assert!(qr.get(cx - 3, cy - 3));
            assert!(!qr.get(cx - 2, cy));
            assert!(qr.get(cx - 1, cy));
        }
        // Timing patterns alternate.
        for i in 8..qr.size - 8 {
            assert_eq!(qr.get(i, 6), i % 2 == 0);
            assert_eq!(qr.get(6, i), i % 2 == 0);
        }
        // Dark module always set.
        assert!(qr.get(8, qr.size - 8));
        // Format bits: unmask and verify BCH divisibility + mask id.
        let mut bits: u32 = 0;
        for i in 0..6 {
            bits |= (qr.get(8, i) as u32) << i;
        }
        bits |= (qr.get(8, 7) as u32) << 6;
        bits |= (qr.get(8, 8) as u32) << 7;
        bits |= (qr.get(7, 8) as u32) << 8;
        for i in 9..15 {
            bits |= (qr.get(14 - i, 8) as u32) << i;
        }
        let unmasked = bits ^ 0x5412;
        assert_eq!((unmasked >> 10) & 0b111, qr.mask as u32);
        assert_eq!(unmasked >> 13, 0); // EC level M indicator 00
        let mut rem = unmasked;
        for i in (10..15).rev() {
            if (rem >> i) & 1 != 0 {
                rem ^= 0x537 << (i - 10);
            }
        }
        assert_eq!(rem, 0, "format BCH remainder must be zero");
        // UTF8 render has quiet zone and sane dimensions.
        let art = qr.to_utf8();
        assert!(art.lines().count() >= (qr.size + 8) / 2);
    }

    #[test]
    fn qr_rs_remainder_known_vector() {
        // RS over GF(256)/0x11D: remainder of data+ecc is zero.
        let data: Vec<u8> = (0..20u8).collect();
        let div = rs_divisor(10);
        let ecc = rs_remainder(&data, &div);
        let mut full = data.clone();
        full.extend_from_slice(&ecc);
        assert_eq!(rs_remainder(&full, &div), vec![0u8; 10]);
        // Deterministic encoding.
        assert_eq!(qr_encode("hello").unwrap(), qr_encode("hello").unwrap());
        assert_eq!(qr_encode("hello").unwrap().version, 1);
    }

    fn swap_facts() -> SwapFacts {
        SwapFacts {
            fstab_safe: true,
            swapfile: SwapfileState::Absent,
            root_free_kib: Some(10_000_000),
            root_fs_type: "ext4".into(),
            active: ActiveState::Inactive,
            fstab_has_abox_block: false,
            fstab_has_swapfile_entry: false,
        }
    }

    #[test]
    fn swap_plan_decisions() {
        assert_eq!(plan_swap(&swap_facts()), SwapPlan::Create { nocow: false });
        let mut f = swap_facts();
        f.root_fs_type = "btrfs".into();
        assert_eq!(plan_swap(&f), SwapPlan::Create { nocow: true });
        f = swap_facts();
        f.root_free_kib = Some(2_299_999);
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("root_free_low"));
        f = swap_facts();
        f.fstab_safe = false;
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("fstab_not_safe"));
        f = swap_facts();
        f.swapfile = SwapfileState::Symlink;
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("swapfile_symlink"));
        f.swapfile = SwapfileState::Present {
            uid: 0,
            gid: 0,
            mode: 0o644,
            size: 2 << 30,
            signature_ok: true,
        };
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("swapfile_perm_not_0600"));
        f.swapfile = SwapfileState::Present {
            uid: 1000,
            gid: 0,
            mode: 0o600,
            size: 2 << 30,
            signature_ok: true,
        };
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("swapfile_not_root_owned"));
        // Foreign existing file: activate but do not persist/adopt.
        f.swapfile = SwapfileState::Present {
            uid: 0,
            gid: 0,
            mode: 0o600,
            size: 2 << 30,
            signature_ok: true,
        };
        assert_eq!(plan_swap(&f), SwapPlan::ActivateExisting { persist: false });
        f.fstab_has_abox_block = true;
        assert_eq!(plan_swap(&f), SwapPlan::ActivateExisting { persist: true });
        f.active = ActiveState::Active;
        assert_eq!(plan_swap(&f), SwapPlan::AlreadyActive { persist: true });
        f.active = ActiveState::Unknown;
        assert_eq!(plan_swap(&f), SwapPlan::Refuse("swap_active_unknown"));
    }

    #[test]
    fn zram_plan_and_conf() {
        assert_eq!(zram_size_mb(512 * 1024), 256);
        assert_eq!(zram_size_mb(2 * 1024 * 1024), 1024);
        assert_eq!(zram_size_mb(64 * 1024 * 1024), 2048);
        assert_eq!(zram_pick_algo(&["lz4", "zstd"]), Some("zstd"));
        assert_eq!(zram_pick_algo(&["lzo"]), Some("lzo"));
        assert_eq!(zram_pick_algo(&[]), Some("lz4"));
        assert_eq!(zram_pick_algo(&["deflate"]), None);
        let base = ZramFacts {
            active_zram_devs: vec![],
            recorded_dev: None,
            recorded_boot: None,
            current_boot: Some("boot-1".into()),
            kernel_support: true,
            mem_kb: 2 * 1024 * 1024,
            supported_algos: vec!["lz4".into(), "zstd".into()],
        };
        assert_eq!(
            plan_zram(&base),
            ZramPlan::Create {
                size_mb: 1024,
                algo: "zstd"
            }
        );
        let mut f = base.clone();
        f.kernel_support = false;
        assert_eq!(plan_zram(&f), ZramPlan::RefuseNoKernelSupport);
        // Foreign active device refused; ours (same boot) repaired.
        f = base.clone();
        f.active_zram_devs = vec!["/dev/zram0".into()];
        assert!(matches!(
            plan_zram(&f),
            ZramPlan::RefuseForeignActive { .. }
        ));
        f.recorded_dev = Some("/dev/zram0".into());
        f.recorded_boot = Some("boot-1".into());
        assert_eq!(plan_zram(&f), ZramPlan::RepairPersistence);
        f.recorded_boot = Some("boot-0".into()); // stale record
        assert!(matches!(
            plan_zram(&f),
            ZramPlan::RefuseForeignActive { .. }
        ));
        // conf round-trip + strictness
        assert_eq!(render_zram_conf(1024, "zstd"), "SIZE_MB=1024\nALGO=zstd\n");
        assert_eq!(
            parse_zram_conf("SIZE_MB=1024\nALGO=lz4\n").unwrap(),
            (1024, "lz4".into())
        );
        assert_eq!(parse_zram_conf("").unwrap(), (512, "zstd".into()));
        assert!(parse_zram_conf("SIZE_MB=1;rm\n").is_err());
        assert!(parse_zram_conf("ALGO=zip\n").is_err());
        assert!(parse_zram_conf("EVIL=1\n").is_err());
        assert_eq!(
            swap_advice(1024 * 1024, 0, false),
            SwapAdvice::AddZram { size_mb: 512 }
        );
        assert_eq!(
            swap_advice(1024 * 1024, 2 * 1024 * 1024, false),
            SwapAdvice::Sufficient
        );
    }

    #[test]
    fn m08_m11_notify_debug_redacted_and_ports_quoted() {
        let cfg = NotifyConfig {
            telegram_token: "123:secret-token".into(),
            telegram_chat_id: "42".into(),
            ntfy_url: "https://ntfy.example.com/secret-topic".into(),
            webhook_url: "https://hooks.example.com/secret".into(),
            email: "a@example.com".into(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-token"), "{dbg}");
        assert!(!dbg.contains("secret-topic"), "{dbg}");
        assert!(!dbg.contains("hooks.example.com/secret"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        // Single / leading-zero hop ports stay strings.
        for ports in ["443", "0443"] {
            let node = ClashNode::Hy2 {
                name: "Hy2".into(),
                server: "203.0.113.7".into(),
                port: 443,
                ports: Some(ports.into()),
                password: "pw".into(),
                sni: Some("example.com".into()),
                fingerprint: None,
                insecure: false,
                obfs_password: None,
            };
            let y = render_clash_yaml(&[node], None).unwrap();
            assert!(y.contains(&format!("ports: \"{ports}\"")), "{y}");
        }
    }

    #[test]
    fn notify_build_validate_dedupe() {
        let cfg = NotifyConfig {
            telegram_token: "123456:ABC-DEF_123".into(),
            telegram_chat_id: "42".into(),
            ntfy_url: "https://ntfy.example.com/topic".into(),
            webhook_url: "https://hooks.example.com/x".into(),
            email: "ops@example.com".into(),
        };
        assert!(cfg.configured());
        let (msgs, skipped) = build_notify_messages(&cfg, "vps1", "Cert expiring", "line1\nline2");
        assert_eq!(msgs.len(), 4);
        assert!(skipped.is_empty());
        match &msgs[0] {
            NotifyMessage::Telegram { text, .. } => {
                assert!(text.starts_with("[A-Box vps1] Cert expiring\n"))
            }
            _ => panic!("telegram first"),
        }
        match &msgs[2] {
            NotifyMessage::Webhook { json_payload, .. } => assert_eq!(
                json_payload,
                "{\"source\":\"a-box\",\"host\":\"vps1\",\"title\":\"Cert expiring\",\"body\":\"line1\\nline2\"}"
            ),
            _ => panic!("webhook third"),
        }
        // Secrets never in Debug.
        let dbg = format!("{:?}", msgs);
        assert!(!dbg.contains("ABC-DEF_123"));
        assert!(!dbg.contains("ntfy.example.com"));
        // Invalid channels skipped, not sent.
        let bad = NotifyConfig {
            telegram_token: "not-a-token".into(),
            telegram_chat_id: "42".into(),
            ntfy_url: "http://insecure.example.com/t".into(),
            webhook_url: "https://x.example.com/\";evil".into(),
            email: "no-at-sign".into(),
        };
        let (msgs, skipped) = build_notify_messages(&bad, "h", "t", "b");
        assert!(msgs.is_empty());
        assert_eq!(skipped.len(), 4);
        assert!(valid_telegram_token("1:a"));
        assert!(!valid_telegram_token("a:b"));
        assert!(!valid_secret_url("https://x/y z\n"));
        // Header injection stripped.
        assert_eq!(sanitize_header_value("a\r\nBcc: x"), "aBcc: x");
        // Dedupe.
        assert!(dedupe_should_send(None, 100, 86400));
        assert!(!dedupe_should_send(Some(100), 100 + 86399, 86400));
        assert!(dedupe_should_send(Some(100), 100 + 86400, 86400));
        assert!(!dedupe_should_send(Some(100), 50, 86400)); // clock back
        assert_eq!(
            notify_dedupe_key("cert", "/etc/hysteria/server.crt"),
            "cert-/etc/hysteria/server.crt"
        );
        assert_eq!(notify_dedupe_key("reboot-required", ""), "reboot-required");
    }

    #[test]
    fn audit_findings_and_floors() {
        assert_eq!(core_version_floor_rc("xray", "26.10.31"), 0);
        assert_eq!(core_version_floor_rc("xray", "v26.9.9"), 1);
        assert_eq!(core_version_floor_rc("sing-box", "1.13.0-beta"), 0);
        assert_eq!(core_version_floor_rc("sing-box", "1.12.9"), 1);
        assert_eq!(core_version_floor_rc("wallos", "5.13.0"), 1);
        assert_eq!(core_version_floor_rc("wallos", "5.13.1"), 0);
        assert_eq!(core_version_floor_rc("nope", "1.0"), 2);
        assert_eq!(core_version_floor_rc("hy2", "garbage"), 2);
        assert!(audit_checklist().iter().all(|c| c.read_only));
        let mut sshd = BTreeMap::new();
        sshd.insert("passwordauthentication".to_string(), "yes".to_string());
        sshd.insert(
            "permitrootlogin".to_string(),
            "prohibit-password".to_string(),
        );
        sshd.insert("maxauthtries".to_string(), "6".to_string());
        let facts = AuditFacts {
            sshd: Some(sshd),
            fail2ban_jails: None,
            listening_ports: Some(vec![22, 443]),
            disk_used_pct: Some(96),
            reboot_required: true,
            cores: vec![
                ("xray".into(), "26.1.1".into()),
                ("sing-box".into(), "1.13.0".into()),
            ],
            certs: vec![
                ("/etc/hysteria/server.crt".into(), Some(3)),
                ("/etc/sing-box/hy2.crt".into(), Some(-1)),
                ("/etc/sing-box/tuic.crt".into(), Some(90)),
            ],
        };
        let findings = audit_evaluate(&facts);
        let codes: Vec<&str> = findings.iter().map(|f| f.code).collect();
        for want in [
            "sshd-password-auth",
            "sshd-maxauthtries",
            "fail2ban-absent",
            "disk-full",
            "reboot-pending",
            "core-below-floor",
            "cert-expiring",
            "cert-expired",
        ] {
            assert!(codes.contains(&want), "missing {want}: {codes:?}");
        }
        assert_eq!(audit_summary(&findings), (3, 5, 0));
        // Clean facts -> no findings; unknown -> info, not pass.
        let clean = AuditFacts {
            sshd: Some(BTreeMap::new()),
            fail2ban_jails: Some(vec!["sshd".into()]),
            listening_ports: Some(vec![22, 443]),
            disk_used_pct: Some(40),
            cores: vec![("xray".into(), "26.11.9".into())],
            ..Default::default()
        };
        assert!(audit_evaluate(&clean).is_empty());
        let unknown = audit_evaluate(&AuditFacts::default());
        assert!(unknown
            .iter()
            .all(|f| f.severity == Severity::Info || f.code == "fail2ban-absent"));
        // E2: empty cores / unreadable ports are unknown Info
        // findings, never a silent pass.
        let codes: Vec<&str> = unknown.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"core-versions-unknown"), "{codes:?}");
        assert!(codes.contains(&"ports-unknown"), "{codes:?}");
    }

    #[test]
    fn cron_plan_and_recognition() {
        assert_eq!(
            CronBlock::Geo.schedule_line("/etc/ddr"),
            "17 3 * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard geo --root / --live >/dev/null 2>&1"
        );
        // Rust runner lines and legacy Bash lines both recognised.
        assert_eq!(
            cron_bare_line_owner(&CronBlock::UserGuard.schedule_line("/etc/ddr"), "/etc/ddr"),
            Some(CronBlock::UserGuard)
        );
        assert_eq!(
            cron_bare_line_owner(&CronBlock::Probe.schedule_line("/opt/abox"), "/opt/abox"),
            Some(CronBlock::Probe)
        );
        assert_eq!(
            cron_bare_line_owner(
                "0 3 * * 1 /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1",
                "/etc/ddr"
            ),
            Some(CronBlock::Geo)
        );
        assert_eq!(
            cron_bare_line_owner("*/5 * * * * /bin/bash /opt/abox/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1", "/opt/abox"),
            Some(CronBlock::UserGuard)
        );
        // External lines never match; prefix-fold corruption avoided.
        assert_eq!(
            cron_bare_line_owner("0 3 * * 1 /bin/bash /etc/ddr/evil.sh", "/etc/ddr"),
            None
        );
        assert_eq!(
            cron_normalize_line("/etc/ddr/geo_update.sh", "/etc/dd"),
            "/etc/ddr/geo_update.sh"
        );
        let plan = plan_cron_blocks(&CronFacts {
            owns_xray: false,
            cn_block_enabled: true,
            traffic_monitor_enabled: false,
            multi_user_enabled: true,
        });
        assert!(plan.contains(&CronAction::Install(CronBlock::Geo))); // CN block keeps GEO
        assert!(plan.contains(&CronAction::Remove(CronBlock::Traffic)));
        let plan = plan_cron_blocks(&CronFacts {
            owns_xray: false,
            cn_block_enabled: false,
            traffic_monitor_enabled: false,
            multi_user_enabled: false,
        });
        assert!(plan.contains(&CronAction::Remove(CronBlock::Geo)));
        assert!(plan.contains(&CronAction::Install(CronBlock::Probe)));
        // Schedule table: geo daily, patrol hourly, backup event-driven.
        let sched = guard_schedule();
        let geo = sched.iter().find(|t| t.id == "geo-update").unwrap();
        assert_eq!(geo.period_secs, 86400);
        // Trial rollback runs on its own per-minute cron.d timer
        // (etc/cron.d/abox-ssh-trial), not the 5-min guard tick.
        let trial = sched.iter().find(|t| t.id == "trial-check").unwrap();
        assert_eq!(trial.period_secs, 60);
        assert!(
            trial.description.contains("etc/cron.d/abox-ssh-trial"),
            "{}",
            trial.description
        );
        let backup = sched.iter().find(|t| t.id == "backup-snapshot").unwrap();
        assert_eq!(backup.period_secs, 0);
        assert!(!guard_task_due(backup, None, 1_000_000));
        assert!(guard_task_due(geo, None, 0));
        assert!(!guard_task_due(geo, Some(100), 100 + 86399));
        assert!(guard_task_due(geo, Some(100), 100 + 86400));
        assert!(!patrol_should_switch(2, None, 0, true));
        assert!(patrol_should_switch(3, None, 0, true));
        assert!(!patrol_should_switch(3, Some(0), 3600, true)); // cooldown
        assert!(!patrol_should_switch(3, None, 0, false)); // unverified replacement
    }

    #[test]
    fn cron_d_render_inserts_root_column() {
        // */5 step fields contain '/': the user column must still
        // be inserted (regression: naive no-slash field check).
        let text = render_cron_d_text(&CronBlock::all(), "/etc/ddr");
        for line in text.lines() {
            if line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(fields[5], "root", "{line}");
        }
        assert!(text.contains("*/5 * * * * root ABOX_RS_ALLOW_LIVE=1"));
        assert!(text.contains("* * * * * root ABOX_RS_ALLOW_LIVE=1"));
        assert!(text.contains("17 3 * * * root ABOX_RS_ALLOW_LIVE=1"));
        assert!(text.contains("# A-Box USERGUARD BEGIN\n"));
        // Comments/blanks/short lines pass through; ranges/lists ok.
        assert_eq!(cron_d_line("# comment"), "# comment");
        assert_eq!(cron_d_line(""), "");
        assert_eq!(
            cron_d_line("0,30 1-5 * * 1-5 /bin/true"),
            "0,30 1-5 * * 1-5 root /bin/true"
        );
    }

    // ---- email MTA sending (leg B) ----
    fn fake_mta(dir: &std::path::Path, name: &str, script: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }
    fn mta_tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("abox-mta-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn email_detect_order_and_no_mta_is_explicit_error() {
        let d = mta_tmp("detect");
        assert!(detect_mtas_in(std::slice::from_ref(&d)).is_empty());
        let e = send_email_with(
            &[],
            "ops@example.com",
            "[A-Box] t",
            "b",
            std::time::Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(e.to_string().contains("no local MTA"), "{e}");
        assert!(e.to_string().contains("not sent"), "{e}");
        fake_mta(&d, "mailx", "#!/bin/sh\nexit 0\n");
        fake_mta(&d, "msmtp", "#!/bin/sh\nexit 0\n");
        fake_mta(&d, "sendmail", "#!/bin/sh\nexit 0\n");
        let kinds: Vec<MtaKind> = detect_mtas_in(std::slice::from_ref(&d))
            .iter()
            .map(|m| m.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![MtaKind::Sendmail, MtaKind::Msmtp, MtaKind::Mailx]
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn email_sendmail_and_msmtp_get_headers_via_stdin_no_shell() {
        for (name, kind) in [("sendmail", MtaKind::Sendmail), ("msmtp", MtaKind::Msmtp)] {
            let d = mta_tmp(name);
            let cap = d.join("cap");
            let prog = fake_mta(
                &d,
                name,
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.argv'\ncat > '{0}.stdin'\n",
                    cap.display()
                ),
            );
            let mta = Mta {
                kind,
                program: prog,
            };
            let got = send_email_with(
                &[mta],
                "ops@example.com",
                "[A-Box] Cert; rm -rf /",
                "line1\n.\nline2",
                std::time::Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(got, kind);
            let argv = crate::safe_open::read_capped_string(
                d.join("cap.argv"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap();
            assert!(argv.lines().any(|l| l == "-t"), "{name} argv={argv:?}");
            let stdin = crate::safe_open::read_capped_string(
                d.join("cap.stdin"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap();
            assert_eq!(
                stdin,
                "To: ops@example.com\nSubject: [A-Box] Cert; rm -rf /\n\nline1\n.\nline2\n"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn email_mailx_subject_and_recipient_are_argv_body_is_stdin() {
        let d = mta_tmp("mailx");
        let cap = d.join("cap");
        let prog = fake_mta(
            &d,
            "mailx",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}.argv'\ncat > '{0}.stdin'\n",
                cap.display()
            ),
        );
        let mta = Mta {
            kind: MtaKind::Mailx,
            program: prog,
        };
        send_email_with(
            &[mta],
            "ops@example.com",
            "[A-Box] hi there",
            "body",
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let argv = crate::safe_open::read_capped_string(
            d.join("cap.argv"),
            crate::safe_open::CAP_CONFIG_BYTES,
        )
        .unwrap();
        assert_eq!(argv, "-s\n[A-Box] hi there\nops@example.com\n");
        assert_eq!(
            crate::safe_open::read_capped_string(
                d.join("cap.stdin"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap(),
            "body\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn email_nonzero_exit_and_timeout_are_errors_not_success() {
        let d = mta_tmp("fail");
        let prog = fake_mta(
            &d,
            "sendmail",
            "#!/bin/sh\ncat >/dev/null\necho boom >&2\nexit 3\n",
        );
        let e = send_email_with(
            &[Mta {
                kind: MtaKind::Sendmail,
                program: prog,
            }],
            "ops@example.com",
            "s",
            "b",
            std::time::Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.to_string().contains("sendmail"), "{e}");
        assert!(
            !e.to_string().contains("ops@example.com"),
            "no addr echo: {e}"
        );
        let prog = fake_mta(&d, "msmtp", "#!/bin/sh\nsleep 5\n");
        let t0 = std::time::Instant::now();
        let e = send_email_with(
            &[Mta {
                kind: MtaKind::Msmtp,
                program: prog,
            }],
            "ops@example.com",
            "s",
            "b",
            std::time::Duration::from_millis(200),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < std::time::Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn email_header_injection_rejected_and_spawn_failure_falls_back() {
        let d = mta_tmp("inject");
        let prog = fake_mta(&d, "sendmail", "#!/bin/sh\ncat >/dev/null\n");
        let m = [Mta {
            kind: MtaKind::Sendmail,
            program: prog,
        }];
        for bad in ["a@b\nBcc: x@y", "-oQ/tmp/@x", "no-at", "a b@c", "a@b,c@d"] {
            assert!(
                send_email_with(&m, bad, "s", "b", std::time::Duration::from_secs(5)).is_err(),
                "{bad:?} must reject"
            );
        }
        // Subject CR/LF stripped, never a second header.
        assert_eq!(
            render_email_message("ops@example.com", "hi\r\nBcc: x@y", "b"),
            "To: ops@example.com\nSubject: hiBcc: x@y\n\nb\n"
        );
        // Broken interpreter (spawn ENOENT) falls through to next MTA;
        // a nonzero exit does not (mail may already be queued).
        let broken = fake_mta(&d, "sendmail2", "#!/nonexistent/interp\nexit 0\n");
        let good = fake_mta(&d, "msmtp", "#!/bin/sh\ncat >/dev/null\n");
        let got = send_email_with(
            &[
                Mta {
                    kind: MtaKind::Sendmail,
                    program: broken,
                },
                Mta {
                    kind: MtaKind::Msmtp,
                    program: good,
                },
            ],
            "ops@example.com",
            "s",
            "b",
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(got, MtaKind::Msmtp);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ds96_cron_runner_shell_quoted_and_cron_escaped() {
        // Space + shell metachars in a relocated dir must ride as one
        // single-quoted runner token, never as extra cron shell syntax.
        let line = CronBlock::Probe.schedule_line("/opt/my abox;touch${IFS}/tmp/pwn");
        assert!(
            line.contains("'/opt/my abox;touch${IFS}/tmp/pwn/abox-rs' guard probe"),
            "{line}"
        );
        // Single quote in the dir is escaped the POSIX way.
        let line = CronBlock::Probe.schedule_line("/opt/o'clock");
        assert!(
            line.contains("'/opt/o'\\''clock/abox-rs' guard probe"),
            "{line}"
        );
        // '%' is cron-special (rest becomes stdin): escaped even quoted.
        let line = CronBlock::Probe.schedule_line("/opt/100% abox");
        assert!(
            line.contains("'/opt/100\\% abox/abox-rs' guard probe"),
            "{line}"
        );
        let line = CronBlock::Probe.schedule_line("/opt/100%abox");
        assert!(
            line.contains("/opt/100\\%abox/abox-rs guard probe"),
            "{line}"
        );
        // CR/LF cannot be represented in a crontab line at all: fall
        // back to the canonical runner instead of injecting a job line.
        let line = CronBlock::Probe.schedule_line("/opt/abox\n* * * * * evil #");
        assert!(!line.contains('\n') && !line.contains("evil"), "{line}");
        assert!(
            line.contains("/usr/local/bin/abox-rs guard probe"),
            "{line}"
        );
        // Quoted/escaped relocated lines are still recognised as ours.
        for dir in [
            "/opt/my abox",
            "/opt/100%abox",
            "/opt/100% abox",
            "/opt/o'clock",
        ] {
            assert_eq!(
                cron_bare_line_owner(&CronBlock::Probe.schedule_line(dir), dir),
                Some(CronBlock::Probe),
                "dir={dir:?}"
            );
        }
    }

    #[test]
    fn ds96_cron_normalize_left_boundary_and_no_canonical_refold() {
        // Mid-path occurrence is not the relocated dir.
        assert_eq!(
            cron_normalize_line("/backup/opt/abox/user-guard-runner.sh", "/opt/abox"),
            "/backup/opt/abox/user-guard-runner.sh"
        );
        assert_eq!(
            cron_normalize_line("/backup/opt/abox/abox-rs", "/opt/abox"),
            "/backup/opt/abox/abox-rs"
        );
        // Canonical lines stay canonical even when abox_dir prefixes
        // them, so bare-line recognition (and merge dedup) still works.
        let canon = CronBlock::UserGuard.schedule_line("/etc/ddr");
        for dir in ["/usr", "/usr/local", "/usr/local/bin"] {
            assert_eq!(
                cron_bare_line_owner(&canon, dir),
                Some(CronBlock::UserGuard),
                "dir={dir}"
            );
        }
        let legacy =
            "*/5 * * * * /bin/bash /etc/ddr/user-guard-runner.sh --user-guard-tick >/dev/null 2>&1";
        assert_eq!(
            cron_bare_line_owner(legacy, "/etc"),
            Some(CronBlock::UserGuard)
        );
        // Merge with a prefix dir strips the bare canonical line
        // instead of keeping it and appending a duplicate.
        let merged = merge_crontab(&format!("{canon}\n"), &[CronBlock::UserGuard], "/usr").unwrap();
        assert_eq!(merged.matches("guard tick").count(), 1, "{merged}");
        // b18: system paths in legacy lines are terminal too --
        // abox_dir=/usr must not fold /usr/bin/flock, /bin must
        // not fold /bin/bash, /dev must not fold /dev/null.
        let flock = "* * * * * /usr/bin/flock -n /run/A-Box-probe-cron.lock /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1";
        assert_eq!(cron_bare_line_owner(flock, "/usr"), Some(CronBlock::Probe));
        assert_eq!(cron_bare_line_owner(flock, "/dev"), Some(CronBlock::Probe));
        let bash = "* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1";
        assert_eq!(cron_bare_line_owner(bash, "/bin"), Some(CronBlock::Probe));
        let merged = merge_crontab(&format!("{flock}\n"), &[CronBlock::Probe], "/usr").unwrap();
        assert_eq!(merged.matches("guard probe").count(), 1, "{merged}");
        assert!(!merged.contains("socket_probe.sh"), "{merged}");
    }

    #[test]
    fn ds96_email_writer_error_is_not_silent_success() {
        // MTA exits 0 without reading stdin; payload exceeds the pipe
        // buffer so the writer must get EPIPE. That is not a sent mail.
        let d = mta_tmp("ds96-writer");
        let prog = fake_mta(&d, "sendmail", "#!/bin/sh\nexec </dev/null\nexit 0\n");
        let body = "x".repeat(200_000);
        let e = send_email_with(
            &[Mta {
                kind: MtaKind::Sendmail,
                program: prog,
            }],
            "ops@example.com",
            "s",
            &body,
            std::time::Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.to_string().contains("not confirmed"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ds96_email_join_bounded_by_deadline_despite_grandchild() {
        // Direct child exits 0 at once, but a grandchild inherits the
        // stderr pipe and holds it open: reaping must not block past the
        // declared timeout.
        let d = mta_tmp("ds96-join");
        let prog = fake_mta(
            &d,
            "sendmail",
            "#!/bin/sh\nsleep 3 &\ncat >/dev/null\nexit 0\n",
        );
        let t0 = std::time::Instant::now();
        let e = send_email_with(
            &[Mta {
                kind: MtaKind::Sendmail,
                program: prog,
            }],
            "ops@example.com",
            "s",
            "b",
            std::time::Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            t0.elapsed()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn b17_email_verbose_stderr_drained_not_sigpipe() {
        // >64KiB of stderr diagnostics must not close the pipe
        // under the MTA: it exits 0 and the mail counts as sent.
        let d = mta_tmp("b17-stderr");
        let prog = fake_mta(
            &d,
            "sendmail",
            "#!/bin/sh\ncat >/dev/null\ni=0\nwhile [ $i -lt 5000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n' >&2; i=$((i+1)); done\nexit 0\n",
        );
        let got = send_email_with(
            &[Mta {
                kind: MtaKind::Sendmail,
                program: prog,
            }],
            "ops@example.com",
            "s",
            "b",
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(got, MtaKind::Sendmail);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn b17_email_timeout_and_collect_kill_whole_group() {
        // Both expiry paths killpg: a pipe-holding grandchild
        // must not survive the timeout (direct child hung) or
        // the collect grace (direct child already exited).
        for (tag, script) in [
            (
                "b17-kill-timeout",
                "#!/bin/sh\nsleep 30 &\necho $! > PIDFILE\nwait\n",
            ),
            (
                "b17-kill-collect",
                "#!/bin/sh\nsleep 30 &\necho $! > PIDFILE\ncat >/dev/null\nexit 0\n",
            ),
        ] {
            let d = mta_tmp(tag);
            let pidfile = d.join("pid");
            let prog = fake_mta(
                &d,
                "sendmail",
                &script.replace("PIDFILE", &pidfile.to_string_lossy()),
            );
            let e = send_email_with(
                &[Mta {
                    kind: MtaKind::Sendmail,
                    program: prog,
                }],
                "ops@example.com",
                "s",
                "b",
                std::time::Duration::from_millis(400),
            )
            .unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{tag}: {e}");
            let pid: i32 = std::fs::read_to_string(&pidfile)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let mut dead = false;
            for _ in 0..200 {
                if unsafe { libc::kill(pid, 0) } != 0 {
                    dead = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(dead, "{tag}: grandchild {pid} survived group kill");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn v211_geo_single_cron_dedupes_legacy_variants() {
        // Daily + weekly legacy geo lines + marked block all
        // collapse to exactly one geo cron (v211).
        let cur = "17 3 * * * /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1\n0 3 * * 1 /usr/bin/flock -n /run/A-Box-geo-cron.lock /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1\n# A-Box GEO BEGIN\n17 3 * * * ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1 /usr/local/bin/abox-rs guard geo --root / --live >/dev/null 2>&1\n# A-Box GEO END\n";
        let merged = merge_crontab(cur, &[CronBlock::Geo], "/etc/ddr").unwrap();
        assert_eq!(merged.matches("guard geo").count(), 1, "{merged}");
        assert!(!merged.contains("geo_update.sh"), "{merged}");
        assert_eq!(
            merge_crontab(&merged, &[CronBlock::Geo], "/etc/ddr").unwrap(),
            merged
        );
    }

    #[test]
    fn cron_merge_keeps_foreign_strips_legacy_and_refuses_malformed() {
        let cur = "0 1 * * * /usr/bin/backup\n# A-Box PROBE BEGIN\n* * * * * /bin/bash /etc/ddr/socket_probe.sh >/dev/null 2>&1\n# A-Box PROBE END\n17 3 * * * /bin/bash /etc/ddr/geo_update.sh >/dev/null 2>&1\n";
        let merged =
            merge_crontab(cur, &[CronBlock::Probe, CronBlock::UserGuard], "/etc/ddr").unwrap();
        assert!(merged.contains("/usr/bin/backup"), "{merged}");
        assert!(!merged.contains("socket_probe.sh"), "{merged}");
        assert!(
            !merged.contains("geo_update.sh"),
            "bare legacy GEO kept: {merged}"
        );
        assert!(
            merged.contains("guard probe") && merged.contains("guard tick"),
            "{merged}"
        );
        assert!(
            !merged.contains("guard geo"),
            "removed block reinstalled: {merged}"
        );
        // Malformed markers abort, never swallow foreign lines.
        assert!(merge_crontab(
            "# A-Box PROBE BEGIN\n0 1 * * * x\n",
            &[CronBlock::Probe],
            "/etc/ddr"
        )
        .is_err());
        assert!(merge_crontab("# A-Box PROBE END\n", &[CronBlock::Probe], "/etc/ddr").is_err());
        assert!(merge_crontab(
            "# A-Box PROBE BEGIN\n# A-Box GEO BEGIN\n# A-Box GEO END\n# A-Box PROBE END\n",
            &[CronBlock::Probe],
            "/etc/ddr"
        )
        .is_err());
        // Read failure != empty crontab.
        assert_eq!(
            crontab_read_result(false, "", "no crontab for root").unwrap(),
            ""
        );
        assert!(crontab_read_result(false, "", "permission denied").is_err());
        assert_eq!(crontab_read_result(true, "x\n", "").unwrap(), "x\n");
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n67_h21_h22_version_sshd_secret_url() {
        assert_eq!(compare_versions("V1.2.3", "1.2.3"), Some(0));
        assert!(!valid_secret_url("https://exa mple.com"));
        assert!(!valid_secret_url("https://example.com/a b"));
        assert!(valid_secret_url("https://example.com/hook"));
        let mut m = std::collections::BTreeMap::new();
        m.insert(
            "kbdinteractiveauthentication".to_string(),
            "yes".to_string(),
        );
        m.insert(
            "challengeresponseauthentication".to_string(),
            "yes".to_string(),
        );
        m.insert("permitemptypasswords".to_string(), "yes".to_string());
        let f = AuditFacts {
            sshd: Some(m),
            ..Default::default()
        };
        let codes: Vec<&str> = audit_evaluate(&f).iter().map(|x| x.code).collect();
        assert!(codes.contains(&"sshd-kbd-interactive"), "{codes:?}");
        assert!(codes.contains(&"sshd-empty-passwords"), "{codes:?}");
    }
}

#[cfg(test)]
mod v199_batch1_tests {
    use super::*;

    // N-61: default polarity is dark-terminal (quiet zone and
    // light modules filled, dark modules blank); to_utf8_light
    // keeps the old polarity; the two are exact inverses.
    #[test]
    fn n61_qr_polarity_dark_default_light_inverse() {
        let qr = qr_encode("https://example.com").unwrap();
        let dark = qr.to_utf8();
        let light = qr.to_utf8_light();
        let dl: Vec<&str> = dark.lines().collect();
        let ll: Vec<&str> = light.lines().collect();
        assert_eq!(dl.len(), ll.len());
        // Quiet zone rows (4 modules = first two lines) uniform.
        assert!(dl[0].chars().all(|c| c == '\u{2588}'), "{:?}", dl[0]);
        assert!(ll[0].chars().all(|c| c == ' '), "{:?}", ll[0]);
        assert!(ll[1].chars().all(|c| c == ' '), "{:?}", ll[1]);
        // Finder pattern corner: module (0,0) is dark, so in the
        // dark-terminal render its cell half is blank while the
        // light render fills it. Cell x=4 (after quiet zone),
        // line 2 covers module rows 0..1 (y=4..5 with margin).
        assert_eq!(ll[2].chars().nth(4), Some('\u{2588}'));
        assert_eq!(dl[2].chars().nth(4), Some(' '));
        for (d, l) in dl.iter().zip(&ll) {
            assert_eq!(d.chars().count(), l.chars().count());
            for (dc, lc) in d.chars().zip(l.chars()) {
                let want = match lc {
                    ' ' => '\u{2588}',
                    '\u{2588}' => ' ',
                    '\u{2580}' => '\u{2584}',
                    '\u{2584}' => '\u{2580}',
                    other => panic!("unexpected QR cell {other:?}"),
                };
                assert_eq!(dc, want);
            }
        }
    }

    // N-67: floor semantics keep the prerelease-of-floor pass,
    // general compare follows semver prerelease ordering.
    #[test]
    fn n67_version_floor_vs_semver_prerelease() {
        // Floor: suffix ignored (existing sing-box gate).
        assert_eq!(compare_versions_floor("1.13.0-beta", "1.13.0"), Some(0));
        assert_eq!(core_version_floor_rc("sing-box", "1.13.0-beta"), 0);
        assert_eq!(core_version_floor_rc("sing-box", "1.12.9"), 1);
        assert_eq!(core_version_floor_rc("wallos", "5.13.0"), 1);
        assert_eq!(core_version_floor_rc("wallos", "5.13.1"), 0);
        assert_eq!(compare_versions_floor("V1.2.3", "1.2.3"), Some(0));
        assert_eq!(compare_versions_floor("1.12.9", "1.13.0"), Some(-1));
        // Semver: prerelease below release, ordered identifiers.
        assert_eq!(compare_versions("1.2.3-beta1", "1.2.3"), Some(-1));
        assert_eq!(compare_versions("1.2.3", "1.2.3-beta1"), Some(1));
        assert_eq!(compare_versions("1.2.3-beta1", "1.2.3-beta2"), Some(-1));
        assert_eq!(compare_versions("1.2.3-beta.2", "1.2.3-beta.11"), Some(-1));
        assert_eq!(compare_versions("1.2.3-alpha", "1.2.3-alpha.1"), Some(-1));
        assert_eq!(
            compare_versions("1.2.3-alpha.1", "1.2.3-alpha.beta"),
            Some(-1)
        );
        assert_eq!(compare_versions("1.2.3-rc.1", "1.2.3"), Some(-1));
        assert_eq!(compare_versions("V1.2.3", "1.2.3"), Some(0));
        assert_eq!(compare_versions("v1.2.3+build5", "1.2.3"), Some(0));
        assert_eq!(compare_versions("1.2", "1.2.0"), Some(0));
        assert_eq!(compare_versions("2.0.0-alpha", "1.9.9"), Some(1));
        assert_eq!(compare_versions("1.2.x", "1.2.3"), None);
        assert_eq!(compare_versions("1.2.3-", "1.2.3"), None);
        assert_eq!(compare_versions("", "1.2.3"), None);
    }

    // ds95 (shard-95 DeepSeek): Hy2 skip-cert-verify needs a pin.
    fn ds95_hy2(sni: Option<String>, fingerprint: Option<String>) -> ClashNode {
        // v232: insecure is explicit; a fingerprint-less node
        // with a real domain sni is ACME, everything else here
        // is the self-signed shape.
        let insecure = !(fingerprint.is_none()
            && sni
                .as_deref()
                .is_some_and(|d| d.contains('.') && d != "localhost"));
        ClashNode::Hy2 {
            name: "Hy2".into(),
            server: "203.0.113.7".into(),
            port: 443,
            ports: None,
            password: "pw".into(),
            sni,
            fingerprint,
            insecure,
            obfs_password: None,
        }
    }

    #[test]
    fn ds95_hy2_no_sni_requires_fingerprint() {
        assert!(render_clash_yaml(&[ds95_hy2(None, None)], None).is_err());
        assert!(render_clash_yaml(&[ds95_hy2(None, Some(String::new()))], None).is_err());
        assert!(render_clash_yaml(&[ds95_hy2(None, Some("  ".into()))], None).is_err());
        assert!(render_clash_yaml(&[ds95_hy2(Some(String::new()), None)], None).is_err());
        // v232: sni is always rendered; self-signed carries
        // sni + skip-cert-verify + fingerprint together.
        assert!(render_clash_yaml(&[ds95_hy2(Some("localhost".into()), Some("AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA".into()))], None).is_ok());
        assert!(render_clash_yaml(&[ds95_hy2(Some("hy2.example.com".into()), None)], None).is_ok());
    }

    #[test]
    fn ds95_reserved_node_names_rejected() {
        for reserved in ["DIRECT", "PROXY"] {
            let mut node = ds95_hy2(Some("hy2.example.com".into()), None);
            if let ClashNode::Hy2 { name, .. } = &mut node {
                *name = reserved.into();
            }
            assert!(render_clash_yaml(&[node], None).is_err(), "{reserved}");
        }
        let mut node = ds95_hy2(Some("hy2.example.com".into()), None);
        if let ClashNode::Hy2 { name, .. } = &mut node {
            *name = "direct".into();
        }
        assert!(render_clash_yaml(&[node], None).is_ok());
    }

    #[test]
    fn ds95_yaml_binary_like_names_quoted() {
        for s in ["0b101", "0B101", "0b1_01", "0B1_01"] {
            assert_eq!(yaml_plain_or_quote(s), format!("\"{s}\""), "{s}");
        }
        assert_eq!(yaml_plain_or_quote("0b102"), "0b102");
        assert_eq!(yaml_plain_or_quote("0b"), "0b");
    }

    #[test]
    fn b16_yaml_signed_numeric_names_quoted_and_nonchars_escaped() {
        // Signed numeric forms re-parse as ints; quote them so
        // proxy-group membership still matches the definition.
        for s in ["-0x1", "-0X1A", "-0b101", "-0o17", "-1_000", "-42", "+.inf"] {
            assert_eq!(yaml_plain_or_quote(s), format!("\"{s}\""), "{s}");
        }
        // Sign-led non-numbers and digit-led names stay plain.
        assert_eq!(yaml_plain_or_quote("-abc"), "-abc");
        assert_eq!(
            yaml_plain_or_quote("2022-blake3-aes-128-gcm"),
            "2022-blake3-aes-128-gcm"
        );
        // U+FFFE/U+FFFF are not YAML-printable raw; escaped form
        // round-trips in YAML and JSON.
        let q = yaml_quote("a\u{fffe}b\u{ffff}c");
        assert_eq!(q, "\"a\\ufffeb\\uffffc\"");
        assert!(!q.contains('\u{fffe}') && !q.contains('\u{ffff}'));
        assert_eq!(json_escape("\u{fffe}"), "\\ufffe");
    }

    #[test]
    fn ds95_zram_foreign_alongside_ours_refused() {
        let f = ZramFacts {
            active_zram_devs: vec!["/dev/zram0".into(), "/dev/zram1".into()],
            recorded_dev: Some("/dev/zram0".into()),
            recorded_boot: Some("boot-1".into()),
            current_boot: Some("boot-1".into()),
            kernel_support: true,
            mem_kb: 2 * 1024 * 1024,
            supported_algos: vec!["zstd".into()],
        };
        assert_eq!(
            plan_zram(&f),
            ZramPlan::RefuseForeignActive {
                dev: "/dev/zram1".into()
            }
        );
        let mut only_ours = f.clone();
        only_ours.active_zram_devs = vec!["/dev/zram0".into(), "/dev/zram0".into()];
        assert_eq!(plan_zram(&only_ours), ZramPlan::RepairPersistence);
    }

    #[test]
    fn ds95_zram_no_supported_candidate_refused() {
        let f = ZramFacts {
            active_zram_devs: vec![],
            recorded_dev: None,
            recorded_boot: None,
            current_boot: Some("boot-1".into()),
            kernel_support: true,
            mem_kb: 2 * 1024 * 1024,
            supported_algos: vec!["deflate".into(), "842".into()],
        };
        assert!(
            !matches!(plan_zram(&f), ZramPlan::Create { .. }),
            "{:?}",
            plan_zram(&f)
        );
        let mut unreadable = f.clone();
        unreadable.supported_algos = vec![];
        assert_eq!(
            plan_zram(&unreadable),
            ZramPlan::Create {
                size_mb: 1024,
                algo: "lz4"
            }
        );
    }
}

#[cfg(test)]
mod sweep_v210_b_ops {
    use super::*;
    #[test]
    fn gates() {
        assert!(!valid_secret_url("https://?x"));
        assert!(!valid_secret_url("https://#x"));
        assert!(valid_secret_url("https://ntfy.example/topic"));
        assert!(parse_zram_conf("SIZE_MB=0\n").is_err());
        assert!(parse_zram_conf("SIZE_MB=999999999\n").is_err());
        assert!(parse_zram_conf("ALGO=bogus\n").is_err());
        assert_eq!(render_zram_conf(0, "bogus"), "SIZE_MB=16\nALGO=zstd\n");
        let emoji = "\u{1f600}".repeat(3000);
        let t = truncate_chars(&emoji, 4096);
        assert!(t.encode_utf16().count() <= 4096);
        let bad = ClashNode::Vision {
            name: "n".into(),
            server: "203.0.113.7".into(),
            port: 443,
            uuid: "u".into(),
            sni: "".into(),
            public_key: "".into(),
            short_id: "".into(),
            mlkem: false,
        };
        assert!(render_clash_yaml(&[bad], None).is_err());
        let bad_ss = ClashNode::Ss {
            name: "n".into(),
            server: "203.0.113.7".into(),
            port: 443,
            cipher: "bogus".into(),
            password: "p".into(),
        };
        assert!(render_clash_yaml(&[bad_ss], None).is_err());
    }
}

#[cfg(test)]
mod v232_red {
    use super::*;
    #[test]
    fn v232_qr_quiet_zone_four() {
        let qr = qr_encode("https://example.com").unwrap();
        let art = qr.to_utf8_light();
        let lines: Vec<&str> = art.lines().collect();
        // 4-module quiet zone = 2 blank lines top, width size+8
        assert!(lines[0].chars().all(|c| c == ' '), "{:?}", lines[0]);
        assert!(lines[1].chars().all(|c| c == ' '), "{:?}", lines[1]);
        assert_eq!(lines[0].chars().count(), qr.size + 8);
        assert!(qr_too_long_for_terminal(&"x".repeat(901)));
        assert!(!qr_too_long_for_terminal(&"x".repeat(900)));
    }
    #[test]
    fn v232_clash_hy2_self_signed_sni_skip_fp() {
        let fp = vec!["AA"; 32].join(":");
        let node = ClashNode::Hy2 {
            name: "H".into(),
            server: "203.0.113.7".into(),
            port: 443,
            ports: Some("20000-30000".into()),
            password: "pw".into(),
            sni: Some("localhost".into()),
            fingerprint: Some(fp.clone()),
            insecure: true,
            obfs_password: None,
        };
        let y = render_clash_yaml(&[node], None).unwrap();
        assert!(y.contains("sni: \"localhost\""), "{y}");
        assert!(y.contains("skip-cert-verify: true"), "{y}");
        assert!(y.contains(&format!("fingerprint: \"{fp}\"")), "{y}");
        assert!(y.contains("ports: \"20000-30000\""), "{y}");
        // self-signed without fp refused even with sni
        let bad = ClashNode::Hy2 {
            name: "H".into(),
            server: "203.0.113.7".into(),
            port: 443,
            ports: None,
            password: "pw".into(),
            sni: Some("localhost".into()),
            fingerprint: None,
            insecure: true,
            obfs_password: None,
        };
        assert!(render_clash_yaml(&[bad], None).is_err());
        // ACME: sni, no skip
        let acme = ClashNode::Hy2 {
            name: "H".into(),
            server: "hy2.example.com".into(),
            port: 443,
            ports: None,
            password: "pw".into(),
            sni: Some("hy2.example.com".into()),
            fingerprint: None,
            insecure: false,
            obfs_password: None,
        };
        let y = render_clash_yaml(&[acme], None).unwrap();
        assert!(!y.contains("skip-cert-verify"), "{y}");
    }
}
