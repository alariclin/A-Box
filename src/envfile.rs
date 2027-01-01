//! `.env` state parsing replicating `load_abox_env` +
//! `validate_abox_env_semantics` (03-validate), but with precise,
//! per-problem error strings instead of a bare rc=1. Read-only.

use std::collections::BTreeMap;

/// Exact allowlist from the embedded python parser in load_abox_env.
pub const ALLOWED_KEYS: &[&str] = &[
    "CORE",
    "MODE",
    "UUID",
    "VLESS_SNI",
    "VISION_SNI",
    "XHTTP_SNI",
    "VLESS_PORT",
    "XHTTP_PORT",
    "HY2_BASE_PORT",
    "HY2_DOMAIN",
    "HY2_UP",
    "HY2_DOWN",
    "HY2_MASQ_URL",
    "SS_PORT",
    "PUBLIC_KEY",
    "SHORT_ID",
    "HY2_PASS",
    "HY2_OBFS",
    "SS_PASS",
    "LINK_IP",
    "HY2_CERT_SHA256_FP",
    "HY2_CERT_PUBKEY_SHA256_B64",
    "HY2_HOP",
    "HY2_HOP_IMPL",
    "HY2_MONITOR_PORT",
    "HY2_ACME_TYPE",
    "HY2_ACME_DNS_PROVIDER",
    "HY2_ACME_DNS_CF_API_TOKEN",
    "HY2_URI_PORTS",
    "HY2_CLASH_PORTS",
    "HY2_SB_PORTS",
    "HY2_RANGE_START",
    "HY2_RANGE_END",
    "INGRESS_IF",
    "ENABLE_KEEPALIVE",
    "TRAFFIC_LIMIT_GB",
    "TRAFFIC_LIMIT_MODE",
    "SS_WHITELIST_IP",
    "SOCKS_PORT",
    "SOCKS_USER",
    "SOCKS_PASS",
    "SOCKS_PROTO",
    "TROJAN_PORT",
    "VLESS_ENC",
    "VLESS_ENC_PORT",
    "VLESS_ENC_XHTTP_PORT",
    "XHTTP_CDN_PORT",
    "XHTTP_CDN_DOMAIN",
    "SS_IMPL",
    "HY2_IMPL",
];

/// Keys whose values must never be printed by status/inspect.
pub fn is_secret_key(k: &str) -> bool {
    matches!(
        k,
        "UUID"
            | "HY2_PASS"
            | "HY2_OBFS"
            | "SS_PASS"
            | "SOCKS_PASS"
            | "HY2_ACME_DNS_CF_API_TOKEN"
            | "SHORT_ID"
    )
}

/// POSIX shlex split of a single value, mirroring python `shlex.split`.
/// Returns exactly the tokens; caller enforces count == 1 (or empty).
pub fn shlex_split(s: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_cur = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if has_cur {
                    tokens.push(std::mem::take(&mut cur));
                    has_cur = false;
                }
            }
            '#' if !has_cur => {
                // python shlex with comments=False (default in the Bash
                // parser) treats # as a literal; keep it literal.
                cur.push(c);
                has_cur = true;
            }
            '\'' => {
                has_cur = true;
                loop {
                    match chars.next() {
                        None => return Err("unterminated single quote".into()),
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                    }
                }
            }
            '"' => {
                has_cur = true;
                loop {
                    match chars.next() {
                        None => return Err("unterminated double quote".into()),
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            None => return Err("trailing backslash".into()),
                            Some(n @ ('"' | '\\')) => cur.push(n),
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n);
                            }
                        },
                        Some(ch) => cur.push(ch),
                    }
                }
            }
            '\\' => {
                has_cur = true;
                match chars.next() {
                    None => return Err("trailing backslash".into()),
                    // python shlex escapes the newline itself
                    // (kept); not a shell line continuation.
                    Some(ch) => cur.push(ch),
                }
            }
            c => {
                has_cur = true;
                cur.push(c);
            }
        }
    }
    if has_cur {
        tokens.push(cur);
    }
    Ok(tokens)
}

#[derive(Debug, Default)]
pub struct EnvFile {
    pub values: BTreeMap<String, String>,
    /// Problems found, precise and ordered. Empty = valid.
    pub problems: Vec<String>,
}

impl EnvFile {
    pub fn get(&self, k: &str) -> &str {
        self.values.get(k).map(|s| s.as_str()).unwrap_or("")
    }
}

pub fn parse_env(text: &str) -> EnvFile {
    let mut out = EnvFile::default();
    if text.len() > 65536 {
        out.problems.push("state file too large (>65536)".into());
        return out;
    }
    // Bash reads the file as text; a UTF-8 BOM must not poison the
    // first key, whitespace-only lines are blank, and leading
    // whitespace before a key/comment is insignificant (python
    // parser strips the line first).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (idx, raw) in text.lines().enumerate() {
        let n = idx + 1;
        if raw.len() > 8192 {
            out.problems.push(format!("line {n}: state line too long"));
            continue;
        }
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let line = line.trim_start_matches([' ', '\t']);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else {
            out.problems
                .push(format!("line {n}: invalid state line (no '=')"));
            continue;
        };
        let (key, raw_value) = (&line[..eq], &line[eq + 1..]);
        if !ALLOWED_KEYS.contains(&key) {
            out.problems
                .push(format!("line {n}: unknown state key '{key}'"));
            continue;
        }
        if out.values.contains_key(key) {
            out.problems
                .push(format!("line {n}: duplicate state key '{key}'"));
            continue;
        }
        let value = if raw_value.trim().is_empty() {
            String::new()
        } else {
            match shlex_split(raw_value) {
                Ok(parts) if parts.len() == 1 => parts[0].clone(),
                Ok(_) => {
                    out.problems
                        .push(format!("line {n}: invalid state value for {key}"));
                    continue;
                }
                Err(e) => {
                    out.problems
                        .push(format!("line {n}: invalid state value for {key}: {e}"));
                    continue;
                }
            }
        };
        if value.len() > 4096 {
            out.problems
                .push(format!("line {n}: state value too long for {key}"));
            continue;
        }
        if value.contains(['\0', '\n', '\r']) {
            out.problems
                .push(format!("line {n}: invalid control character in {key}"));
            continue;
        }
        out.values.insert(key.to_string(), value);
    }
    out.problems.extend(validate_semantics(&out.values));
    out
}

fn valid_port(v: &str) -> bool {
    // valid_canonical_port: decimal, no leading zeros (except "0" itself
    // which then fails range), 1..=65535.
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if v.len() > 1 && v.starts_with('0') {
        return false;
    }
    v.parse::<u32>()
        .map(|p| (1..=65535).contains(&p))
        .unwrap_or(false)
}

fn valid_domain(v: &str) -> bool {
    crate::domain::valid_domain(v, crate::domain::STATE_SHAPE)
}

fn is_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn validate_semantics(m: &BTreeMap<String, String>) -> Vec<String> {
    let g = |k: &str| m.get(k).map(|s| s.as_str()).unwrap_or("");
    let mut p: Vec<String> = Vec::new();
    let (core, mode) = (g("CORE"), g("MODE"));
    if !core.is_empty() || !mode.is_empty() {
        if !matches!(core, "xray" | "singbox" | "hysteria" | "shadowsocks") {
            p.push(format!(
                "CORE='{core}' not in xray|singbox|hysteria|shadowsocks"
            ));
        }
        if !matches!(
            mode,
            "VISION" | "XHTTP" | "SS" | "ALL" | "VLESS_SS" | "HY2" | "SOCKS"
        ) {
            p.push(format!("MODE='{mode}' invalid"));
        }
        // N-62: (xray|singbox, SOCKS) is a legacy sole-inbound
        // shape kept readable so old .env state still loads and
        // reports; it is read-only legacy -- deploy/manifest do
        // not create it (manifest deploy rejects mode SOCKS).
        // New SOCKS5 service is the socks5 add-on inbound
        // (SOCKS_PORT/... below), which is unaffected.
        let ok_pair = matches!(
            (core, mode),
            ("xray", "VISION")
                | ("xray", "XHTTP")
                | ("xray", "SS")
                | ("xray", "ALL")
                | ("xray", "VLESS_SS")
                | ("xray", "SOCKS")
                | ("singbox", "VISION")
                | ("singbox", "SS")
                | ("singbox", "VLESS_SS")
                | ("singbox", "HY2")
                | ("singbox", "ALL")
                | ("singbox", "SOCKS")
                | ("hysteria", "HY2")
                | ("shadowsocks", "SS")
        );
        if !ok_pair {
            p.push(format!(
                "CORE/MODE pair {core}/{mode} is not a legal topology"
            ));
        }
    }
    for k in [
        "VLESS_PORT",
        "XHTTP_PORT",
        "HY2_BASE_PORT",
        "SS_PORT",
        "HY2_MONITOR_PORT",
        "HY2_RANGE_START",
        "HY2_RANGE_END",
        "SOCKS_PORT",
        "TROJAN_PORT",
        "VLESS_ENC_PORT",
        "VLESS_ENC_XHTTP_PORT",
        "XHTTP_CDN_PORT",
    ] {
        let v = g(k);
        if !v.is_empty() && !valid_port(v) {
            p.push(format!("{k}='{v}' is not a canonical port 1-65535"));
        }
    }
    // Hy2 bandwidth caps: canonical integer 1..=100000 Mbps.
    // An invalid/over-limit value must surface here; silently
    // falling back to defaults downstream would overwrite the
    // operator's value on the next deploy.
    for k in ["HY2_UP", "HY2_DOWN"] {
        let v = g(k);
        let ok = !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && !(v.len() > 1 && v.starts_with('0'))
            && v.parse::<u32>()
                .map(|n| (1..=100_000).contains(&n))
                .unwrap_or(false);
        if !v.is_empty() && !ok {
            p.push(format!("{k}='{v}' is not an integer 1-100000 (Mbps)"));
        }
    }
    let (rs, re) = (g("HY2_RANGE_START"), g("HY2_RANGE_END"));
    if !rs.is_empty() || !re.is_empty() {
        if !(valid_port(rs) && valid_port(re)) {
            p.push("HY2_RANGE_START/END must both be valid ports".into());
        } else if matches!(
            (rs.parse::<u32>(), re.parse::<u32>()),
            (Ok(start), Ok(end)) if start > end
        ) {
            p.push("HY2_RANGE_START > HY2_RANGE_END".into());
        }
    }
    for k in [
        "VLESS_SNI",
        "VISION_SNI",
        "XHTTP_SNI",
        "HY2_DOMAIN",
        "XHTTP_CDN_DOMAIN",
    ] {
        let v = g(k);
        if !v.is_empty() && !valid_domain(v) {
            p.push(format!("{k}='{v}' is not a valid domain"));
        }
    }
    let uuid = g("UUID");
    if !uuid.is_empty() && !is_uuid(uuid) {
        p.push("UUID is not a canonical UUID".into());
    }
    let sid = g("SHORT_ID");
    if !sid.is_empty()
        && !(sid.len() >= 2
            && sid.len() <= 16
            && sid.len() % 2 == 0
            && sid.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        p.push("SHORT_ID must be even-length hex, 2-16 chars".into());
    }
    let fp = g("HY2_CERT_SHA256_FP");
    if !fp.is_empty() && !(fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit())) {
        p.push("HY2_CERT_SHA256_FP must be 64 hex chars".into());
    }
    for (k, allowed) in [
        ("HY2_HOP", &["true", "false"][..]),
        ("HY2_HOP_IMPL", &["none", "manual", "official"][..]),
        ("HY2_ACME_TYPE", &["http", "dns"][..]),
        ("ENABLE_KEEPALIVE", &["true", "false"][..]),
        ("VLESS_ENC", &["0", "1"][..]),
        ("SS_IMPL", &["native", "builtin"][..]),
        ("HY2_IMPL", &["native", "builtin"][..]),
        ("TRAFFIC_LIMIT_MODE", &["total", "rx", "tx"][..]),
    ] {
        let v = g(k);
        if !v.is_empty() && !allowed.contains(&v) {
            p.push(format!("{k}='{v}' not in {}", allowed.join("|")));
        }
    }
    if core == "shadowsocks" && g("SS_IMPL") == "builtin" {
        p.push("CORE=shadowsocks with SS_IMPL=builtin is illegal".into());
    }
    if core == "hysteria" && g("HY2_IMPL") == "builtin" {
        p.push("CORE=hysteria with HY2_IMPL=builtin is illegal".into());
    }
    let pk = g("PUBLIC_KEY");
    if !pk.is_empty() {
        let body = pk.strip_suffix('=').unwrap_or(pk);
        if !(body.len() == 43
            && body
                .bytes()
                // Base64url alphabet only, mirroring
                // core/proto valid_reality_key: standard-base64
                // '+'/'/' keys pass no downstream strict decode.
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        {
            p.push("PUBLIC_KEY must be 43-char base64url (+optional '=')".into());
        }
    }
    if !g("SOCKS_PORT").is_empty() {
        let (u, pw) = (g("SOCKS_USER"), g("SOCKS_PASS"));
        if u.is_empty() != pw.is_empty() {
            p.push("SOCKS_USER/SOCKS_PASS must be both set or both empty".into());
        }
        let proto = g("SOCKS_PROTO");
        if !proto.is_empty() && !matches!(proto, "socks" | "mixed") {
            p.push(format!("SOCKS_PROTO='{proto}' not in socks|mixed"));
        }
        // Every inbound that can listen alongside the SOCKS5
        // add-on: main-mode legs (incl. XHTTP), the Trojan add-on,
        // the VLESS-enc legs (only while VLESS_ENC is on, mirroring
        // autorecover) and the XHTTP-CDN inbound. HY2_MONITOR_PORT
        // is excluded: no listener is generated for it.
        for other in [
            "VLESS_PORT",
            "XHTTP_PORT",
            "SS_PORT",
            "HY2_BASE_PORT",
            "TROJAN_PORT",
            "VLESS_ENC_PORT",
            "VLESS_ENC_XHTTP_PORT",
            "XHTTP_CDN_PORT",
        ] {
            if matches!(other, "VLESS_ENC_PORT" | "VLESS_ENC_XHTTP_PORT") && g("VLESS_ENC") == "0" {
                continue;
            }
            if !g(other).is_empty() && g("SOCKS_PORT") == g(other) {
                p.push(format!("SOCKS_PORT collides with {other}"));
            }
        }
        if g("HY2_HOP") == "true" {
            if let (Ok(socks), Ok(start), Ok(end)) = (
                g("SOCKS_PORT").parse::<u32>(),
                g("HY2_RANGE_START").parse::<u32>(),
                g("HY2_RANGE_END").parse::<u32>(),
            ) {
                if (start..=end).contains(&socks) {
                    p.push(format!(
                        "SOCKS_PORT collides with HY2 hop range {start}-{end}"
                    ));
                }
            }
        }
        if g("SOCKS_PORT") == "10085" {
            p.push("SOCKS_PORT collides with xray api port 10085".into());
        }
    }
    // B-C38: full collision matrix, not just SOCKS vs others.
    // hy2 is UDP-only (may share with TCP-only legs); ss/socks
    // bind both. VLESS_ENC legs count only while enabled.
    {
        let keys: &[(&str, bool, bool)] = &[
            ("VLESS_PORT", true, false),
            ("XHTTP_PORT", true, false),
            ("SS_PORT", true, true),
            ("HY2_BASE_PORT", false, true),
            ("TROJAN_PORT", true, false),
            ("SOCKS_PORT", true, true),
            ("VLESS_ENC_PORT", true, false),
            ("VLESS_ENC_XHTTP_PORT", true, false),
            ("XHTTP_CDN_PORT", true, false),
        ];
        for (i, (a, at, au)) in keys.iter().enumerate() {
            if g(a).is_empty()
                || (matches!(*a, "VLESS_ENC_PORT" | "VLESS_ENC_XHTTP_PORT")
                    && g("VLESS_ENC") == "0")
            {
                continue;
            }
            if *a != "SOCKS_PORT" && g(a) == "10085" {
                p.push(format!("{a} collides with xray api port 10085"));
            }
            for (b, bt, bu) in &keys[i + 1..] {
                if *a == "SOCKS_PORT" || *b == "SOCKS_PORT" {
                    continue; // covered above with its own wording
                }
                if g(b).is_empty()
                    || (matches!(*b, "VLESS_ENC_PORT" | "VLESS_ENC_XHTTP_PORT")
                        && g("VLESS_ENC") == "0")
                {
                    continue;
                }
                if g(a) == g(b) && ((*at && *bt) || (*au && *bu)) {
                    p.push(format!("{a} collides with {b}"));
                }
            }
        }
    }
    if mode == "SOCKS" && g("SOCKS_PORT").is_empty() {
        p.push(
            "MODE=SOCKS but SOCKS_PORT is empty (legacy sole-inbound shape, read-only: manifest deploy does not support it; the socks5 add-on is unaffected)"
                .into(),
        );
    }
    p
}

#[cfg(test)]
mod ds39_tests {
    use super::parse_env;

    fn problems(env: &str) -> Vec<String> {
        parse_env(env).problems
    }

    #[test]
    fn socks_collides_with_xhttp_and_other_coenabled_inbounds() {
        // DeepSeek shard-39: XHTTP mode + SOCKS5 add-on on the same
        // port passed validation (two inbounds, one listen port).
        let p = problems("CORE=xray\nMODE=XHTTP\nXHTTP_PORT=2053\nSOCKS_PORT=2053\n");
        assert!(
            p.iter()
                .any(|s| s.contains("SOCKS_PORT collides with XHTTP_PORT")),
            "{p:?}"
        );
        for other in [
            "TROJAN_PORT",
            "VLESS_ENC_PORT",
            "VLESS_ENC_XHTTP_PORT",
            "XHTTP_CDN_PORT",
        ] {
            let p = problems(&format!(
                "CORE=xray\nMODE=ALL\nVLESS_PORT=443\n{other}=1080\nSOCKS_PORT=1080\n"
            ));
            assert!(
                p.iter()
                    .any(|s| s.contains(&format!("SOCKS_PORT collides with {other}"))),
                "{other}: {p:?}"
            );
        }
    }

    #[test]
    fn socks_distinct_and_disabled_enc_legs_do_not_collide() {
        let p =
            problems("CORE=xray\nMODE=XHTTP\nXHTTP_PORT=2053\nTROJAN_PORT=8443\nSOCKS_PORT=1080\n");
        assert!(!p.iter().any(|s| s.contains("collides")), "{p:?}");
        // VLESS_ENC=0: stale enc-leg ports are not listening.
        let p = problems(
            "CORE=xray\nMODE=VISION\nVLESS_PORT=443\nVLESS_ENC=0\nVLESS_ENC_PORT=1080\nSOCKS_PORT=1080\n",
        );
        assert!(!p.iter().any(|s| s.contains("collides")), "{p:?}");
    }

    #[test]
    fn socks_inside_active_hy2_hop_range_collides() {
        let p = problems(
            "CORE=singbox\nMODE=ALL\nHY2_HOP=true\nHY2_RANGE_START=20000\nHY2_RANGE_END=25000\nSOCKS_PORT=21000\n",
        );
        assert!(p.iter().any(|s| s.contains("HY2 hop range")), "{p:?}");
        let p = problems(
            "CORE=singbox\nMODE=ALL\nHY2_HOP=false\nHY2_RANGE_START=20000\nHY2_RANGE_END=25000\nSOCKS_PORT=21000\n",
        );
        assert!(!p.iter().any(|s| s.contains("collides")), "{p:?}");
    }

    #[test]
    fn public_key_rejects_standard_base64_alphabet() {
        // DeepSeek shard-39: '+'/'/' passed the env check but are
        // not base64url; core/proto valid_reality_key reject them.
        for bad in ['+', '/'] {
            let pk = format!("{}{bad}", "A".repeat(42));
            let p = problems(&format!("PUBLIC_KEY={pk}\n"));
            assert!(p.iter().any(|s| s.contains("PUBLIC_KEY")), "{bad}: {p:?}");
        }
        for good in ['-', '_'] {
            let pk = format!("{}{good}", "A".repeat(42));
            assert!(problems(&format!("PUBLIC_KEY={pk}\n")).is_empty());
            assert!(problems(&format!("PUBLIC_KEY={pk}=\n")).is_empty());
        }
        let pk = format!("{}-==", "A".repeat(42));
        assert!(problems(&format!("PUBLIC_KEY={pk}\n"))
            .iter()
            .any(|s| s.contains("PUBLIC_KEY")));
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_shlex_python_parity() {
        // python shlex.split (posix): inside double quotes a
        // backslash only escapes " and \; \$ and \` keep it.
        assert_eq!(shlex_split(r#""a\$b""#).unwrap(), vec![r"a\$b"]);
        assert_eq!(shlex_split(r#""a\`b""#).unwrap(), vec![r"a\`b"]);
        assert_eq!(shlex_split(r#""a\"b""#).unwrap(), vec![r#"a"b"#]);
        assert_eq!(shlex_split(r#""a\\b""#).unwrap(), vec![r"a\b"]);
        // Outside quotes python shlex: backslash escapes the
        // newline itself (kept), it is not a line continuation.
        assert_eq!(shlex_split("a\\\nb").unwrap(), vec!["a\nb"]);
    }
}

#[cfg(test)]
mod sweep_v210_b_envfile {
    use super::parse_env;
    #[test]
    fn full_collision_matrix() {
        let p = parse_env("CORE=xray\nMODE=ALL\nVLESS_PORT=443\nXHTTP_PORT=443\n").problems;
        assert!(
            p.iter()
                .any(|s| s.contains("VLESS_PORT collides with XHTTP_PORT")),
            "{p:?}"
        );
        // hy2 UDP shares with vless TCP: no collision
        let p = parse_env("CORE=singbox\nMODE=ALL\nVLESS_PORT=443\nHY2_BASE_PORT=443\n").problems;
        assert!(!p.iter().any(|s| s.contains("collides with HY2")), "{p:?}");
        // ss binds both: collides with hy2 UDP
        let p = parse_env("CORE=singbox\nMODE=ALL\nSS_PORT=443\nHY2_BASE_PORT=443\n").problems;
        assert!(
            p.iter()
                .any(|s| s.contains("SS_PORT collides with HY2_BASE_PORT")),
            "{p:?}"
        );
    }

    #[test]
    fn hy2_bandwidth_env_values_validated() {
        for bad in [
            "HY2_UP=abc\n",
            "HY2_UP=0\n",
            "HY2_DOWN=100001\n",
            "HY2_DOWN=-5\n",
        ] {
            let p = parse_env(bad).problems;
            assert!(
                p.iter().any(|s| s.contains("HY2_")),
                "{bad:?} silently accepted: {p:?}"
            );
        }
        let p = parse_env("HY2_UP=100\nHY2_DOWN=100000\n").problems;
        assert!(!p.iter().any(|s| s.contains("HY2_")), "{p:?}");
    }
}
