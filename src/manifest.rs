//! Fusion manifest validation + plan, replicating `fusion_manifest_validate`
//! and `fusion_cli_plan` (15-fusion) field for field. Unknown keys are
//! tolerated (as in Bash) but reported. Secrets in the manifest are
//! rejected at any depth, exactly like the jq program.

use serde_json::Value;

pub const TOP_KNOWN: &[&str] = &["version", "deploy", "policy", "upgrade", "secrets_file"];
pub const DEPLOY_KNOWN: &[&str] = &[
    "core",
    "mode",
    "ports",
    "sni",
    "hy2_domain",
    "cn_block",
    "listen",
    "whitelist_enabled",
    // consumed by apply's deploy leg (LINK_IP / HY2_ACME_*):
    // L4: these were missing, so a legal manifest was reported
    // as carrying unknown keys. `acme_token` is deliberately
    // NOT here: it is a secret and the secret-key gate below
    // rejects it at any depth (secrets belong in secrets_file).
    "server",
    "acme_type",
    "acme_provider",
    // consumed by apply's answers builder, not validated by jq:
    "hy2_acme_dns",
    "hy2_hop",
    "hy2_down",
    "hy2_up",
    "hy2_masq",
    // S7: `ss_whitelist` was listed here but nothing consumes
    // it (the live knob is .env SS_WHITELIST_IP), so a manifest
    // carrying it was accepted and silently did nothing. It is
    // now reported as unknown instead of pretending to work.
    "keepalive",
    "replace_choice",
    "impl",
];
pub const POLICY_KNOWN: &[&str] = &[
    "cn_block",
    "whitelist_enabled",
    "suggested_enabled",
    "block_hktwmo",
    "block_ads",
    "ip_merge_apnic",
    "whitelist_tier",
    "optional_packs",
    "preset",
    "split_preset",
    "rules",
];
pub const UPGRADE_KNOWN: &[&str] = &["cores", "rollback", "pin"];

fn is_null_or_bool(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null) | Some(Value::Bool(_)))
}

fn secret_key_found(v: &Value, path: &str, out: &mut Vec<String>) {
    // H-19: segment-wise keyword match (split on non-alphanumeric
    // and camelCase humps are not split, so "privatekey" is a
    // listed whole segment; "author"/"passage" never match).
    fn is_secret_key(k: &str) -> bool {
        // Normalize separators so hyphen/dot/space variants
        // ("private-key", "api.key", "api key") match the
        // underscore forms below.
        // CamelCase humps split too (hy2Pass -> hy2_pass,
        // ssPass -> ss_pass); author/passage stay whole segments.
        let mut lk = String::new();
        let mut prev_lower = false;
        for c in k.chars() {
            if c.is_ascii_uppercase() && prev_lower {
                lk.push('_');
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            lk.push(if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            });
        }
        if lk.contains("password")
            || lk.contains("secret")
            || lk.contains("token")
            || lk.contains("private_key")
            || lk.contains("privatekey")
            || lk.contains("credential")
            || lk.contains("decryption")
            || lk.contains("apikey")
            || lk.contains("api_key")
            || lk.contains("uuid")
            // L4: envfile::is_secret_key lists HY2_OBFS and
            // SHORT_ID as secrets; the manifest gate missed both
            // (`hy2_obfs` / `short_id` in a manifest passed).
            || lk.contains("short_id")
        {
            return true;
        }
        lk.split(|c: char| !c.is_ascii_alphanumeric()).any(|seg| {
            matches!(
                seg,
                "psk"
                    | "auth"
                    | "pass"
                    | "passwd"
                    | "pwd"
                    | "cookie"
                    | "bearer"
                    | "session"
                    | "obfs"
            )
        })
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k != "secrets_file" && is_secret_key(k) {
                    out.push(format!("{path}.{k}"));
                }
                secret_key_found(val, &format!("{path}.{k}"), out);
            }
        }
        Value::Array(items) => {
            for (i, val) in items.iter().enumerate() {
                secret_key_found(val, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

pub fn valid_domain(v: &str) -> bool {
    crate::domain::valid_domain(v, crate::domain::ROUTING)
}

fn valid_cidr(v: &str) -> bool {
    let Some((ip, pfx)) = v.rsplit_once('/') else {
        return false;
    };
    if pfx.is_empty() || pfx.len() > 3 || !pfx.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let p: u32 = pfx.parse().unwrap_or(999);
    // N-31: real address parse (::::/64 was accepted by the
    // charset check; ::ffff:1.2.3.4/128 was rejected).
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => p <= 32,
        Ok(std::net::IpAddr::V6(_)) => p <= 128,
        Err(_) => false,
    }
}

/// routing_validate_match_csv
pub fn valid_match_csv(csv: &str) -> bool {
    if csv.replace(',', "").is_empty() {
        return false;
    }
    let toks: Vec<&str> = csv.split(',').collect();
    for tok in &toks {
        if tok.is_empty() {
            return false;
        }
        let ok = if *tok == "all" {
            toks.len() == 1
        } else if let Some(rest) = tok.strip_prefix("geosite:").or(tok.strip_prefix("geoip:")) {
            // singbox_geo derive rejects geoip@attr; manifest
            // must not accept what derive refuses (B-C09).
            if tok.starts_with("geoip:") && rest.contains('@') {
                return false;
            }
            let (name, attr) = match rest.split_once('@') {
                Some((n, a)) => (n, Some(a)),
                None => (rest, None),
            };
            !name.is_empty()
                && name
                    .bytes()
                    .next()
                    .map(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    .unwrap_or(false)
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
                && attr
                    .map(|a| {
                        !a.is_empty()
                            && a.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || b == b'_'
                                    || b == b'-'
                            })
                    })
                    .unwrap_or(true)
        } else if let Some(rest) = tok.strip_prefix("full:") {
            valid_domain(rest)
        } else if let Some(rest) = tok.strip_prefix("keyword:") {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        } else if tok.contains('/') {
            valid_cidr(tok)
        } else {
            valid_domain(tok)
        };
        if !ok {
            return false;
        }
    }
    true
}

fn pin_version_ok(v: &str) -> bool {
    let s = v.strip_prefix("app/").unwrap_or(v);
    let s = s.strip_prefix('v').unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate a parsed manifest. Returns precise problems (empty = valid)
/// plus unknown-key report (tolerated, as in Bash).
pub fn validate(m: &Value) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut unknown = Vec::new();
    let Some(obj) = m.as_object() else {
        return (vec!["manifest is not a JSON object".into()], unknown);
    };
    unknown.extend(
        crate::jsonc::unknown_keys(m, TOP_KNOWN)
            .into_iter()
            .map(|k| format!("$.{k}")),
    );
    if obj.get("version") != Some(&Value::from(1)) {
        problems.push("version must be 1".into());
    }
    for section in ["deploy", "policy", "upgrade"] {
        if let Some(v) = obj.get(section) {
            if !v.is_object() && !v.is_null() {
                problems.push(format!("{section} must be an object"));
            }
        }
    }
    let mut secrets = Vec::new();
    secret_key_found(m, "$", &mut secrets);
    for s in secrets {
        problems.push(format!("secret-like key forbidden in manifest: {s}"));
    }
    let deploy = obj.get("deploy").cloned().unwrap_or(Value::Null);
    let policy = obj.get("policy").cloned().unwrap_or(Value::Null);
    let upgrade = obj.get("upgrade").cloned().unwrap_or(Value::Null);
    unknown.extend(
        crate::jsonc::unknown_keys(&deploy, DEPLOY_KNOWN)
            .into_iter()
            .map(|k| format!("$.deploy.{k}")),
    );
    unknown.extend(
        crate::jsonc::unknown_keys(&policy, POLICY_KNOWN)
            .into_iter()
            .map(|k| format!("$.policy.{k}")),
    );
    unknown.extend(
        crate::jsonc::unknown_keys(&upgrade, UPGRADE_KNOWN)
            .into_iter()
            .map(|k| format!("$.upgrade.{k}")),
    );

    // deploy
    let core = deploy
        .get("core")
        .and_then(|v| v.as_str())
        .unwrap_or("xray");
    // Absent/null take the default; a non-string non-null value
    // must not silently degrade to it (apply would write the raw
    // value into .env and only fail later).
    match deploy.get("core") {
        None | Some(Value::Null) => {}
        Some(Value::String(_)) => {
            if !matches!(core, "xray" | "singbox" | "hysteria" | "shadowsocks") {
                problems.push(format!(
                    "deploy.core '{core}' not in xray|singbox|hysteria|shadowsocks"
                ));
            }
        }
        Some(_) => problems.push("deploy.core must be a string".into()),
    }
    let mode = deploy.get("mode").and_then(|v| v.as_str()).unwrap_or("ALL");
    if matches!(deploy.get("mode"), Some(v) if !v.is_null() && !v.is_string()) {
        problems.push("deploy.mode must be a string".into());
    }
    // N-62: SOCKS is a legacy envfile-only sole-inbound shape
    // (MODE=SOCKS in an old .env). Deploy has no SOCKS
    // sole-inbound and manifest deploy does not support it;
    // that is a deliberate non-feature, not a missing mode.
    // The socks5 add-on inbound (menu / `socks5` command) is a
    // separate feature and is unaffected.
    if mode == "SOCKS" {
        problems.push(
            "deploy.mode 'SOCKS' is a legacy envfile-only sole-inbound shape; manifest deploy does not support it (the socks5 add-on is unaffected)"
                .into(),
        );
    } else if deploy.get("mode").map(|v| !v.is_null()).unwrap_or(false)
        && !matches!(mode, "ALL" | "VISION" | "VLESS_SS" | "SS" | "HY2" | "XHTTP")
    {
        problems.push(format!("deploy.mode '{mode}' invalid"));
    }
    if mode == "XHTTP" && core != "xray" {
        problems.push("deploy.mode XHTTP requires deploy.core xray".into());
    }
    // N-62: core/mode pairing aligned with envfile for the cores
    // deploy supports. Absent/null core/mode resolve to the
    // xray/ALL defaults that plan/apply actually deploy, so the
    // resolved pair is always checked (mode HY2 alone would
    // otherwise deploy the illegal xray/HY2). Individually
    // invalid values (incl. SOCKS, reported once above) are not
    // also flagged as a bad pair.
    if matches!(core, "xray" | "singbox" | "hysteria" | "shadowsocks")
        && matches!(mode, "ALL" | "VISION" | "VLESS_SS" | "SS" | "HY2" | "XHTTP")
    {
        let ok_pair = matches!(
            (core, mode),
            ("xray", "VISION" | "XHTTP" | "SS" | "ALL" | "VLESS_SS")
                | ("singbox", "VISION" | "SS" | "VLESS_SS" | "HY2" | "ALL")
                | ("hysteria", "HY2")
                | ("shadowsocks", "SS")
        );
        if !ok_pair {
            problems.push(format!(
                "deploy core/mode pair {core}/{mode} is not a legal topology"
            ));
        }
    }
    if !is_null_or_bool(deploy.get("cn_block")) {
        problems.push("deploy.cn_block must be null|true|false".into());
    }
    if !is_null_or_bool(deploy.get("whitelist_enabled")) {
        problems.push("deploy.whitelist_enabled must be null|true|false".into());
    }
    if let Some(ports) = deploy.get("ports") {
        match ports.as_object() {
            // v207: explicit null = unset, like other optionals.
            None if ports.is_null() => {}
            None => problems.push("deploy.ports must be an object".into()),
            Some(map) => {
                // B-C09: unknown port keys were silently ignored
                // by apply; same-number collisions exploded at
                // deploy. hy2 is UDP-only, so it may share with
                // TCP-only keys; ss/socks bind both.
                const PORT_KEYS: &[&str] =
                    &["vless", "xhttp", "hy2", "ss", "socks", "trojan", "api"];
                let transports = |k: &str| match k {
                    "hy2" => (false, true),
                    "ss" | "socks" => (true, true),
                    _ => (true, false),
                };
                let mut seen: Vec<(&str, u64)> = Vec::new();
                for (k, v) in map {
                    if !PORT_KEYS.contains(&k.as_str()) {
                        problems.push(format!("deploy.ports.{k} unknown port key"));
                        continue;
                    }
                    // N-32: integer only (443.0 is not a port).
                    let ok = v
                        .as_u64()
                        .map(|n| (1..=65535).contains(&n))
                        .unwrap_or(false);
                    if !ok {
                        problems.push(format!("deploy.ports.{k} must be integer 1-65535"));
                        continue;
                    }
                    let n = v.as_u64().unwrap();
                    for (k2, n2) in &seen {
                        let (at, au) = transports(k);
                        let (bt, bu) = transports(k2);
                        if *n2 == n && ((at && bt) || (au && bu)) {
                            problems.push(format!(
                                "deploy.ports.{k} and deploy.ports.{k2} both use port {n}"
                            ));
                        }
                    }
                    seen.push((k.as_str(), n));
                }
            }
        }
    }
    for k in ["sni", "hy2_domain", "listen"] {
        if let Some(v) = deploy.get(k) {
            if !v.is_string() && !v.is_null() {
                problems.push(format!("deploy.{k} must be a string"));
            }
        }
    }

    // policy
    for k in [
        "cn_block",
        "whitelist_enabled",
        "suggested_enabled",
        "block_hktwmo",
        "block_ads",
        "ip_merge_apnic",
    ] {
        if !is_null_or_bool(policy.get(k)) {
            problems.push(format!("policy.{k} must be null|true|false"));
        }
    }
    if let Some(t) = policy.get("whitelist_tier") {
        if !t.is_null() && !matches!(t.as_str(), Some("essential") | Some("full") | Some("off")) {
            problems.push("policy.whitelist_tier must be null|essential|full|off".into());
        }
    }
    if let Some(packs) = policy.get("optional_packs") {
        match packs.as_array() {
            None if !packs.is_null() => {
                problems.push("policy.optional_packs must be an array".into())
            }
            Some(items) => {
                for it in items {
                    if !matches!(
                        it.as_str(),
                        Some("kaspersky")
                            | Some("lenovo")
                            | Some("hoyoverse")
                            | Some("geetest")
                            | Some("cnai")
                    ) {
                        problems.push(format!("policy.optional_packs entry {it} unknown"));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(preset) = policy.get("preset") {
        if !preset.is_null() && !preset.is_object() {
            problems.push("policy.preset must be an object".into());
        }
    }
    if let Some(warp) = policy.pointer("/preset/warp") {
        if !warp.is_null()
            && !matches!(
                warp.as_str(),
                Some("streaming") | Some("cn-direct") | Some("global")
            )
        {
            problems.push("policy.preset.warp must be null|streaming|cn-direct|global".into());
        }
    }
    if let Some(sp) = policy.get("split_preset") {
        if !sp.is_null() {
            let name_ok = matches!(
                sp.get("name").and_then(|v| v.as_str()),
                Some("ai") | Some("streaming") | Some("social")
            );
            let out_ok = sp
                .get("outbound")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if !sp.is_object() || !name_ok || !out_ok {
                problems.push(
                    "policy.split_preset needs name ai|streaming|social and non-empty outbound"
                        .into(),
                );
            }
        }
    }
    if let Some(rules) = policy.get("rules") {
        match rules.as_array() {
            None if !rules.is_null() => problems.push("policy.rules must be an array".into()),
            Some(items) => {
                for (i, r) in items.iter().enumerate() {
                    if !r.is_object() {
                        problems.push(format!("policy.rules[{i}] must be an object"));
                        continue;
                    }
                    let m = r.get("match").and_then(|v| v.as_str()).unwrap_or("");
                    if m.is_empty() {
                        problems.push(format!("policy.rules[{i}].match must be non-empty string"));
                    } else if !valid_match_csv(m) {
                        problems.push(format!(
                            "policy.rules[{i}].match '{m}' fails routing match validation"
                        ));
                    }
                    let action = r.get("action").and_then(|v| v.as_str()).unwrap_or("");
                    if action.is_empty()
                        || !action
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    {
                        problems.push(format!("policy.rules[{i}].action '{action}' invalid"));
                    }
                    let owner = r.get("owner").and_then(|v| v.as_str()).unwrap_or("custom");
                    if r.get("owner").map(|v| !v.is_string()).unwrap_or(false)
                        || owner.is_empty()
                        || !owner
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
                    {
                        problems.push(format!("policy.rules[{i}].owner '{owner}' invalid"));
                    }
                }
            }
            _ => {}
        }
    }

    // upgrade
    const CORES: &[&str] = &[
        "xray",
        "singbox",
        "sing-box",
        "hysteria",
        "shadowsocks",
        "ssserver",
    ];
    if let Some(cores) = upgrade.get("cores") {
        match cores.as_array() {
            None if !cores.is_null() => problems.push("upgrade.cores must be an array".into()),
            Some(items) => {
                for it in items {
                    if !it.as_str().map(|s| CORES.contains(&s)).unwrap_or(false) {
                        problems.push(format!("upgrade.cores entry {it} unknown"));
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(rb) = upgrade.get("rollback") {
        if !rb.is_null() && !rb.as_str().map(|s| CORES.contains(&s)).unwrap_or(false) {
            problems.push("upgrade.rollback unknown core".into());
        }
    }
    if let Some(pin) = upgrade.get("pin") {
        match pin.as_object() {
            None if !pin.is_null() => problems.push("upgrade.pin must be an object".into()),
            Some(map) => {
                for (k, v) in map {
                    if !matches!(
                        k.as_str(),
                        "xray" | "sing-box" | "singbox" | "hysteria" | "shadowsocks"
                    ) {
                        problems.push(format!("upgrade.pin key '{k}' unknown"));
                    }
                    if !v.as_str().map(pin_version_ok).unwrap_or(false) {
                        problems.push(format!("upgrade.pin.{k} version format invalid"));
                    }
                }
            }
            _ => {}
        }
    }
    unknown.sort();
    (problems, unknown)
}

fn tri(v: Option<&Value>) -> String {
    match v {
        Some(Value::Bool(b)) => b.to_string(),
        _ => "keep".to_string(),
    }
}

/// Current-state facts the plan diff needs, supplied by state.rs.
pub struct PlanCurrent {
    pub cn_block: bool,
    pub core: String, // "" = none
    pub mode: String,
    /// core name -> (current version or "-", pin or "-")
    pub core_versions: Vec<(String, String, String)>,
}

/// Returns (exit_code, detail) byte-identical to fusion_cli_plan.
pub fn plan(cmd: &str, m: &Value, cur: &PlanCurrent) -> (i32, String) {
    match cmd {
        "policy" => {
            let want = tri(m.pointer("/policy/cn_block"));
            let preset = m
                .pointer("/policy/preset/warp")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let rules = m
                .pointer("/policy/rules")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            let wl = tri(m.pointer("/policy/whitelist_enabled"));
            let detail = format!(
                "cn_block: {} -> {}; whitelist_enabled={}; warp_preset={}; rules_to_ensure={}",
                cur.cn_block, want, wl, preset, rules
            );
            // v207: "keep" resolves to the current value; cn-direct
            // conflicts with an already-on cn_block too.
            let effective_cn = want == "true" || (want == "keep" && cur.cn_block);
            if preset == "cn-direct" && effective_cn {
                return (3, format!("{detail}; conflict: cn-direct vs cn_block"));
            }
            (0, detail)
        }
        "deploy" => {
            let core = m
                .pointer("/deploy/core")
                .and_then(|v| v.as_str())
                .unwrap_or("xray");
            let mode = m
                .pointer("/deploy/mode")
                .and_then(|v| v.as_str())
                .unwrap_or("ALL");
            let cn = tri(m.pointer("/deploy/cn_block"));
            let cur_core = if cur.core.is_empty() {
                "none"
            } else {
                &cur.core
            };
            let cur_mode = if cur.mode.is_empty() {
                "none"
            } else {
                &cur.mode
            };
            (
                0,
                format!("deploy {core}/{mode} (current {cur_core}/{cur_mode}); cn_block={cn}"),
            )
        }
        "upgrade" => {
            let cores: Vec<String> = m
                .pointer("/upgrade/cores")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let mut detail = format!(
                "upgrade cores: {}",
                if cores.is_empty() {
                    "none".to_string()
                } else {
                    cores.join(",")
                }
            );
            for c in &cores {
                let (ver, pin) = cur
                    .core_versions
                    .iter()
                    .find(|(n, _, _)| n == c)
                    .map(|(_, v, p)| (v.clone(), p.clone()))
                    .unwrap_or(("-".into(), "-".into()));
                detail.push_str(&format!("; {c} current={ver} pin={pin}"));
            }
            (0, detail)
        }
        _ => (2, "manifest invalid".into()),
    }
}

#[cfg(test)]
mod v207_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn v207_cn_direct_conflicts_with_kept_cn_block() {
        let cur = PlanCurrent {
            cn_block: true,
            core: String::new(),
            mode: String::new(),
            core_versions: Vec::new(),
        };
        let m = json!({"policy": {"preset": {"warp": "cn-direct"}}});
        assert_eq!(plan("policy", &m, &cur).0, 3);
        let cur_off = PlanCurrent {
            cn_block: false,
            ..PlanCurrent {
                cn_block: false,
                core: String::new(),
                mode: String::new(),
                core_versions: Vec::new(),
            }
        };
        assert_eq!(plan("policy", &m, &cur_off).0, 0);
    }
    #[test]
    fn neon_c_l4_secret_keys_and_deploy_known() {
        // L4: hy2_obfs / short_id are secrets (envfile list) and
        // must be rejected in a manifest at any depth.
        for key in ["hy2_obfs", "short_id", "obfs", "acme_token"] {
            let m = json!({"version": 1, "deploy": {key: "x"}});
            let (problems, _) = validate(&m);
            assert!(
                problems.iter().any(|p| p.contains("secret-like")),
                "{key} not rejected: {problems:?}"
            );
        }
        // L4: keys apply actually consumes are known, not unknown.
        let m = json!({"version": 1, "deploy": {
            "server": "203.0.113.7", "acme_type": "dns",
            "acme_provider": "cf", "ports": {"vless": 443}}});
        let (_, unknown) = validate(&m);
        assert!(unknown.is_empty(), "unknown: {unknown:?}");
        // S7: ss_whitelist is consumed by nothing; it must be
        // reported unknown rather than silently accepted.
        let m = json!({"version": 1, "deploy": {"ss_whitelist": "203.0.113.7"}});
        let (_, unknown) = validate(&m);
        assert!(
            unknown.iter().any(|u| u.contains("ss_whitelist")),
            "unknown: {unknown:?}"
        );
    }
    #[test]
    fn v207_ports_null_is_unset() {
        let (problems, _) = validate(&json!({"deploy": {"ports": null}}));
        assert!(
            !problems.iter().any(|p| p.contains("deploy.ports")),
            "{problems:?}"
        );
        let (problems, _) = validate(&json!({"deploy": {"ports": 443}}));
        assert!(
            problems.iter().any(|p| p.contains("deploy.ports")),
            "{problems:?}"
        );
    }
}

#[cfg(test)]
mod sweep_v210_b_manifest {
    use super::*;
    use serde_json::json;
    #[test]
    fn ports_preset_secret_gates() {
        let (p, _) = validate(
            &json!({"version":1,"deploy":{"ports":{"vless":443,"xhttp":443,"bogus":123}}}),
        );
        assert!(p.iter().any(|x| x.contains("bogus")), "{p:?}");
        assert!(p.iter().any(|x| x.contains("both use port 443")), "{p:?}");
        // hy2 UDP may share with vless TCP
        let (p, _) = validate(&json!({"version":1,"deploy":{"ports":{"vless":443,"hy2":443}}}));
        assert!(!p.iter().any(|x| x.contains("both use")), "{p:?}");
        let (p, _) = validate(&json!({"version":1,"policy":{"preset":"x"}}));
        assert!(
            p.iter().any(|x| x.contains("preset must be an object")),
            "{p:?}"
        );
        for k in ["hy2Pass", "ssPass", "passwd", "pwd"] {
            let (p, _) = validate(&json!({"version":1,"deploy":{k:"x"}}));
            assert!(p.iter().any(|x| x.contains("secret-like")), "{k}: {p:?}");
        }
        let (p, _) = validate(&json!({"version":1,"deploy":{"author":"a","passage":"b"}}));
        assert!(!p.iter().any(|x| x.contains("secret-like")), "{p:?}");
        assert!(!valid_match_csv("geoip:cn@attr"));
        assert!(valid_match_csv("geosite:cn@attr"));
    }
}
