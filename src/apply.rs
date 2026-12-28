//! Phase3B apply domains, in risk order:
//! 1 config generation, 2 backup/restore, 3 service units,
//! 4 firewall, 5 OTA. All writes go through tx::Tx under --root.
//! Live system actions (systemctl/iptables) run only via Executor;
//! the default executor records commands (sandbox), the real one is
//! gated behind prod apply approval in main.

use crate::tx::{self, Tx};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::Path;

/// Phase4 live layer (Executor + firewall backends + systemctl/OpenRC).
/// Mounted here so main.rs needs no change; see live.rs header for the
/// optional promotion to a top-level `mod live;`.
#[path = "live.rs"]
pub mod live;
#[allow(unused_imports)] // re-export for main + standalone test harnesses
pub use live::{Executor, RealExecutor, RecordExecutor};

/// OTA signature verification: apply_ota enforces require-sig
/// itself (main's staged warning can no longer admit an unsigned
/// package). Single crate-root instance (leg3 dedup, 2026-12-13):
/// the former #[path] duplicate compiled ed25519.rs twice and hid
/// dead code behind a blanket allowance. Test harnesses that mount
/// apply.rs declare the crate-root modules too.
pub(crate) use crate::ed25519;

/// cn-block config sync for policy apply; policy apply must
/// converge the live core configs, not just persist the policy
/// file. Single crate-root instance, as above.
pub(crate) use crate::cnblock;

/// Read a state JSON object that the caller is about to merge
/// and write back. Only a missing file starts from {} (fresh
/// install); a present-but-unreadable, oversized, unparseable or
/// non-object file is an error, never an empty base -- rebuilding
/// from {} would silently drop custom rules, outbounds, presets
/// and unknown fields on the write-back. The leaf is read
/// O_NOFOLLOW: managed state is never a symlink.
fn read_json(root: &Path, rel: &str) -> io::Result<Value> {
    let text = match crate::safe_open::read_capped_string_nofollow(
        root.join(rel),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(json!({})),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("refusing to overwrite unreadable state {rel}: {e}"),
            ))
        }
    };
    let v = crate::jsonc::parse_jsonc(&text).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing to overwrite corrupt state {rel}: {e}"),
        )
    })?;
    if !v.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing to overwrite non-object state {rel}"),
        ));
    }
    Ok(v)
}

/// Convert one manifest match CSV token to the routing-state
/// match entry {type,value}; plain domains are domain_suffix.
/// N30: the `full:` type name is "domain" everywhere (sing-box's
/// exact-domain key, and argo_cdn::MatchToken::type_name); the
/// former argo-side "domain_full" spelling is normalized to it on
/// read in routing_rule_norm so old state files converge.
fn routing_match_entry(tok: &str) -> Value {
    if tok == "all" {
        return json!({"type": "all", "value": "all"});
    }
    for (prefix, ty) in [
        ("full:", "domain"),
        ("keyword:", "domain_keyword"),
        ("geosite:", "geosite"),
        ("geoip:", "geoip"),
    ] {
        if let Some(rest) = tok.strip_prefix(prefix) {
            return json!({"type": ty, "value": rest});
        }
    }
    if tok.contains('/') {
        return json!({"type": "ip_cidr", "value": tok});
    }
    json!({"type": "domain_suffix", "value": tok})
}

/// Normalize a rule (manifest CSV shape or routing-state shape)
/// to the one routing-state rule shape: {id, match:[{type,value}],
/// domains, action, owner, order}, unknown rule fields preserved.
/// `domains` carries the plain/full domain values.
fn routing_rule_norm(r: &Value, id: String, owner: &str, order: usize) -> io::Result<Value> {
    // B-C02/S11: a non-object rule or wrong-typed match/domains
    // used to norm to {match:[],action:direct} -- foreign content
    // silently rewritten, possibly direct-all downstream.
    if !r.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "routing rule is not an object; refusing to normalize it away",
        ));
    }
    match r.get("match") {
        None | Some(Value::String(_)) | Some(Value::Array(_)) => {}
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "routing rule match is neither string nor array; refusing",
            ))
        }
    }
    if let Some(d) = r.get("domains") {
        if !d.is_array() || !d.as_array().unwrap().iter().all(|v| v.is_string()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "routing rule domains is not a string array; refusing",
            ));
        }
    }
    let (matches, domains): (Vec<Value>, Vec<String>) = match r.get("match") {
        Some(Value::String(csv)) => {
            let mut ms = Vec::new();
            let mut ds = Vec::new();
            for tok in csv.split(',').filter(|t| !t.is_empty()) {
                let e = routing_match_entry(tok);
                if matches!(e["type"].as_str(), Some("domain_suffix" | "domain")) {
                    ds.push(e["value"].as_str().unwrap_or_default().to_string());
                }
                ms.push(e);
            }
            (ms, ds)
        }
        Some(Value::Array(a)) => {
            // N30: normalize the legacy argo-side "domain_full"
            // spelling to the unified "domain" on read, and count
            // it as a domain value like the CSV path does.
            let norm: Vec<Value> = a
                .iter()
                .map(|e| {
                    if e.get("type").and_then(|v| v.as_str()) == Some("domain_full") {
                        let mut e = e.clone();
                        if let Some(o) = e.as_object_mut() {
                            o.insert("type".into(), json!("domain"));
                        }
                        e
                    } else {
                        e.clone()
                    }
                })
                .collect();
            let ds = norm
                .iter()
                .filter(|e| {
                    matches!(
                        e.get("type").and_then(|v| v.as_str()),
                        Some("domain_suffix" | "domain")
                    )
                })
                .filter_map(|e| e.get("value").and_then(|v| v.as_str()).map(String::from))
                .collect();
            (norm, ds)
        }
        _ => (Vec::new(), Vec::new()),
    };
    let domains = r
        .get("domains")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .filter(|d| !d.is_empty())
        .unwrap_or(domains);
    let mut out = r.as_object().cloned().unwrap_or_default();
    out.insert(
        "id".into(),
        json!(r
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&id)),
    );
    out.insert("match".into(), Value::Array(matches));
    out.insert("domains".into(), json!(domains));
    out.entry("action").or_insert_with(|| json!("direct"));
    out.insert("owner".into(), json!(owner));
    out.insert("order".into(), json!(order));
    Ok(Value::Object(out))
}

/// Build the unified routing-state value. There is ONE shape:
/// the Bash/schema.rs v1 document {version:1, outbounds, rules,
/// rule_seq, presets}. This writer previously invented a
/// version:2 document and dropped `outbounds` (and every unknown
/// field) on each policy apply, flip-flopping with the schema.rs
/// writers that force version:1 and preserve outbounds. Now:
/// start from the current document verbatim (unknown fields and
/// outbounds preserved), force version:1, normalize rules,
/// replace manifest-owned rules wholesale (idempotent).
fn routing_state_unified(cur: &Value, manifest_rules: &[Value]) -> io::Result<Value> {
    if !cur.is_object() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "routing state is not an object; refusing to overwrite",
        ));
    }
    for (k, arr) in [("rules", true), ("outbounds", true), ("presets", false)] {
        if let Some(v) = cur.get(k) {
            if (arr && !v.is_array()) || (!arr && !v.is_object()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("routing state {k} has wrong type; refusing to overwrite"),
                ));
            }
        }
    }
    // N-55: convergent + collision-free ids. Existing manifest
    // rule ids are reused in order (re-applying the same manifest
    // is byte-identical); fresh ids are allocated above rule_seq
    // skipping every id already in use, so a custom r1 with
    // rule_seq=0 never collides with a manifest rule. Ids stay
    // r<digits> (schema.rs routing_state_with_rules seq floor).
    let mut seq = cur.get("rule_seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut reusable_manifest_ids: Vec<String> = Vec::new();
    if let Some(existing) = cur.get("rules").and_then(|v| v.as_array()) {
        for r in existing {
            if let Some(id) = r.get("id").and_then(|v| v.as_str()) {
                if !id.is_empty() {
                    used.insert(id.to_string());
                    if r.get("owner").and_then(|v| v.as_str()) == Some("manifest") {
                        reusable_manifest_ids.push(id.to_string());
                    }
                }
            }
        }
    }
    // Checked allocation: saturating_add at u64::MAX spun
    // forever when r<MAX> was taken (or a second fresh id was
    // needed). Each iteration either raises seq or, at MAX,
    // allocates r<MAX> once if free and otherwise errors.
    let alloc =
        |seq: &mut u64, used: &mut std::collections::HashSet<String>| -> io::Result<String> {
            loop {
                match seq.checked_add(1) {
                    Some(next) => *seq = next,
                    None => {
                        let id = format!("r{seq}");
                        if used.insert(id.clone()) {
                            return Ok(id);
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "routing rule_seq exhausted (u64::MAX); refusing to allocate rule id",
                        ));
                    }
                }
                let id = format!("r{seq}");
                if used.insert(id.clone()) {
                    return Ok(id);
                }
            }
        };
    let mut rules: Vec<Value> = Vec::new();
    if let Some(existing) = cur.get("rules").and_then(|v| v.as_array()) {
        for r in existing {
            let owner = r.get("owner").and_then(|v| v.as_str()).unwrap_or("custom");
            if owner == "manifest" {
                continue;
            }
            let order = rules.len();
            // Keep a unique existing id; allocate for missing/dup.
            let keep = r
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|id| !id.is_empty())
                .map(|id| id.to_string());
            let dup = keep.as_ref().is_some_and(|id| {
                rules
                    .iter()
                    .any(|x: &Value| x.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
            });
            let fallback = if keep.is_none() || dup {
                alloc(&mut seq, &mut used)?
            } else {
                keep.clone().unwrap()
            };
            let mut r2 = r.clone();
            if keep.is_none() || dup {
                if let Some(o) = r2.as_object_mut() {
                    o.remove("id");
                }
            }
            rules.push(routing_rule_norm(&r2, fallback, owner, order)?);
        }
    }
    for (i, r) in manifest_rules.iter().enumerate() {
        let order = rules.len();
        let id = match reusable_manifest_ids.get(i) {
            Some(id)
                if !rules
                    .iter()
                    .any(|x: &Value| x.get("id").and_then(|v| v.as_str()) == Some(id.as_str())) =>
            {
                id.clone()
            }
            _ => alloc(&mut seq, &mut used)?,
        };
        let mut r2 = r.clone();
        if let Some(o) = r2.as_object_mut() {
            o.remove("id");
        }
        rules.push(routing_rule_norm(&r2, id, "manifest", order)?);
    }
    // rule_seq floor: max r<digits> in use, never decreases.
    for r in &rules {
        if let Some(n) = r
            .get("id")
            .and_then(|v| v.as_str())
            .and_then(|id| id.strip_prefix('r'))
            .and_then(|n| n.parse::<u64>().ok())
        {
            seq = seq.max(n);
        }
    }
    let mut presets = cur
        .get("presets")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"warp": "", "split": {}}));
    if presets.get("warp").is_none() {
        presets["warp"] = json!("");
    }
    if presets.get("split").is_none() {
        presets["split"] = json!({});
    }
    let mut out = cur.as_object().cloned().unwrap_or_default();
    out.insert("version".into(), json!(1));
    if !out.get("outbounds").map(|x| x.is_array()).unwrap_or(false) {
        out.insert("outbounds".into(), json!([]));
    }
    out.insert("rules".into(), Value::Array(rules));
    out.insert("presets".into(), presets);
    out.insert("rule_seq".into(), json!(seq));
    Ok(Value::Object(out))
}

/// Domain 1 file set, without writing: policy -> .cn-block-policy
/// (unknown fields preserved), deploy -> .env lossless line edit,
/// policy.rules -> unified routing-state (v1). Returns (files, policy value
/// after merge when a policy was written). do_apply folds these
/// into the same Tx as the core configs (atomic deploy).
pub type StateFiles = Vec<(String, Vec<u8>, u32)>;

pub fn config_state_files(
    root: &Path,
    cmd: &str,
    m: &Value,
) -> io::Result<(StateFiles, Option<Value>)> {
    let mut files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut policy_out: Option<Value> = None;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some(pol) = m.get("policy") {
        if !pol.is_object() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest policy is not an object; refusing",
            ));
        }
        let rel = crate::schema::POLICY_REL;
        let cur = crate::schema::merged_policy(read_json(root, rel)?, pol, now);
        files.push((
            rel.to_string(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&cur).map_err(io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ));
        policy_out = Some(cur);
        if pol.get("rules").is_some_and(|v| !v.is_array()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest policy.rules is not an array; refusing",
            ));
        }
        if let Some(rules) = pol.get("rules").and_then(|v| v.as_array()) {
            let rel2 = "etc/ddr/.routing-state";
            let st = routing_state_unified(&read_json(root, rel2)?, rules)?;
            files.push((
                rel2.to_string(),
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&st).map_err(io::Error::other)?
                )
                .into_bytes(),
                0o600,
            ));
        }
    }
    if cmd == "deploy" {
        if let Some(dep) = m.get("deploy").filter(|v| v.is_object()) {
            let rel = "etc/ddr/.env";
            // Arena-A: only a missing .env reads as empty; an
            // unreadable one must not be edited as empty and
            // written back over the existing variables.
            let cur = match crate::safe_open::read_capped_string(
                root.join(rel),
                crate::safe_open::CAP_CONFIG_BYTES,
            ) {
                Ok(t) => t,
                Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(e),
            };
            let mut pairs: Vec<(String, String)> = Vec::new();
            let mut push = |k: &str, v: Option<&Value>| {
                if let Some(v) = v {
                    if v.is_null() {
                        return;
                    }
                    let s = match v {
                        Value::String(s) => s.clone(),
                        Value::Bool(b) => {
                            if *b {
                                "1".into()
                            } else {
                                "0".into()
                            }
                        }
                        other => other.to_string(),
                    };
                    pairs.push((k.into(), s));
                }
            };
            push("CORE", dep.get("core"));
            push("MODE", dep.get("mode"));
            push("VLESS_SNI", dep.get("sni"));
            // Bash write_env persists XHTTP_SNI alongside XHTTP_PORT.
            if dep.get("mode").and_then(|v| v.as_str()) == Some("XHTTP") {
                push("XHTTP_SNI", dep.get("sni"));
            }
            push("HY2_DOMAIN", dep.get("hy2_domain"));
            // Public host for subscription rebuilds (Bash LINK_IP).
            if let Some(srv) = dep.get("server").and_then(|v| v.as_str()) {
                if !srv.is_empty() && srv != "server.example.invalid" {
                    push("LINK_IP", dep.get("server"));
                }
            }
            // ACME settings persist Bash-style; http clears the
            // provider/token pair, dns keeps them (0600 .env).
            let acme_type = dep.get("acme_type").and_then(|v| v.as_str()).unwrap_or("");
            if !acme_type.is_empty() {
                push("HY2_ACME_TYPE", Some(&Value::String(acme_type.to_string())));
                if acme_type == "dns" {
                    push("HY2_ACME_DNS_PROVIDER", dep.get("acme_provider"));
                    push("HY2_ACME_DNS_CF_API_TOKEN", dep.get("acme_token"));
                } else {
                    push("HY2_ACME_DNS_PROVIDER", Some(&Value::String(String::new())));
                    push(
                        "HY2_ACME_DNS_CF_API_TOKEN",
                        Some(&Value::String(String::new())),
                    );
                }
            }
            if let Some(ports) = dep.get("ports").and_then(|v| v.as_object()) {
                for (k, v) in ports {
                    let key = match k.as_str() {
                        "vless" => "VLESS_PORT",
                        "xhttp" => "XHTTP_PORT",
                        "hy2" => "HY2_BASE_PORT",
                        "ss" => "SS_PORT",
                        "socks" => "SOCKS_PORT",
                        "trojan" => "TROJAN_PORT",
                        _ => continue,
                    };
                    push(key, Some(v));
                }
            }
            // Arena-A: an empty/unrecognized deploy is refused,
            // not written back as a (possibly new empty) .env
            // reported as success.
            if pairs.is_empty() && !dep.get("cn_block").is_some_and(|v| v.is_boolean()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "deploy manifest carries no recognized settings (no files changed)",
                ));
            }
            if !pairs.is_empty() {
                let out = env_lossless_edit_checked(&cur, &pairs)?;
                files.push((rel.to_string(), out.into_bytes(), 0o600));
            }
            if let Some(cb) = dep.get("cn_block").filter(|v| v.is_boolean()) {
                let rel2 = crate::schema::POLICY_REL;
                // Merge on top of the policy file set above when both
                // policy and deploy.cn_block are present.
                let base = match policy_out.clone() {
                    Some(v) => v,
                    None => read_json(root, rel2)?,
                };
                let curp = crate::schema::merged_policy(base, &json!({"cn_block": cb}), now);
                files.retain(|(r, _, _)| r != rel2);
                files.push((
                    rel2.to_string(),
                    format!(
                        "{}\n",
                        serde_json::to_string_pretty(&curp).map_err(io::Error::other)?
                    )
                    .into_bytes(),
                    0o600,
                ));
                policy_out = Some(curp);
            }
        }
    }
    Ok((files, policy_out))
}

/// Domain 1: config generation (state files in one Tx).
///
/// No fake success: `upgrade` is refused explicitly (core
/// download/install/restart orchestration needs the live-gated
/// executor path in main, `core --name ... --live`; silently
/// applying 0 files and reporting ok was the defect), `policy`
/// without a policy object is refused, and a real policy apply
/// converges the live core configs via cnblock::sync_configs
/// after the state Tx commits -- persisting the policy file
/// alone never changed the running rules.
pub fn apply_config(root: &Path, cmd: &str, m: &Value) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    match cmd {
        "upgrade" => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "upgrade apply is not orchestrated here (no files changed): \
                 use the live-gated core upgrade path (`core --name <core> \
                 --version <v> --live` with ABOX_RS_ALLOW_LIVE=1, or --archive)",
            ));
        }
        "policy" => {
            if !m.get("policy").map(|v| v.is_object()).unwrap_or(false) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "policy apply requires a policy object in the manifest (no files changed)",
                ));
            }
        }
        "deploy" => {}
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown apply cmd {other:?} (no files changed)"),
            ));
        }
    }
    let (files, _policy) = config_state_files(root, cmd, m)?;
    if files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{cmd} apply produced no state files (refusing fake success)"),
        ));
    }
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        for (rel, data, mode) in &files {
            tx.write(rel, data, *mode)?;
            changed.push(rel.clone());
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            if cmd == "policy" {
                // Real orchestration: push the new policy into the
                // live xray/sing-box/hysteria/ss configs. A sync
                // failure is reported as committed-but-not-synced,
                // never as rolled back and never as success.
                match cnblock::sync_configs_dialect(root, cnblock::xray_dialect_at(root)) {
                    Ok(notes) => changed.extend(notes),
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("policy state committed but cn-block config sync failed: {e}"),
                        ));
                    }
                }
            }
            Ok(changed)
        }
        Err(e) => Err(err_with_rollback(e, tx.rollback())),
    }
}

/// Replace KEY= lines in place, preserving comments/order/unknown keys;
/// append missing keys. Values single-quoted with '\'' escaping.
///
/// N27 hardening: a pair whose key is not a plain env name or whose
/// value contains CR/LF/NUL is refused (skipped, never written) --
/// a newline inside the single-quoted value would otherwise break
/// out into extra KEY= lines (env injection when the file is
/// sourced/parsed line-wise). Duplicate KEY= lines for an edited
/// key are cleared: only the first occurrence is replaced and the
/// rest are removed, so a stale later duplicate cannot win on
/// source (last-assignment-wins) over the new value.
/// Checked variant: an invalid key/value is an Err, not a silent
/// skip that lets apply report success with the value unwritten.
pub fn env_lossless_edit_checked(cur: &str, pairs: &[(String, String)]) -> io::Result<String> {
    for (k, v) in pairs {
        let key_ok = !k.is_empty()
            && k.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !key_ok || v.contains(['\n', '\r', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing env pair with bad key/value: {k:?}"),
            ));
        }
    }
    Ok(env_lossless_edit(cur, pairs))
}

pub fn env_lossless_edit(cur: &str, pairs: &[(String, String)]) -> String {
    // Arena-A: preserve each line's own ending (CRLF stays CRLF)
    // and the file's trailing-newline style; an edit with no
    // applicable pair returns the input byte-for-byte.
    let mut lines: Vec<(String, String)> = Vec::new(); // (content, ending)
    let mut rest = cur;
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(i) => {
                let (line, tail) = rest.split_at(i + 1);
                let (content, ending) = match line.strip_suffix("\r\n") {
                    Some(c) => (c, "\r\n"),
                    None => (line.strip_suffix('\n').unwrap_or(line), "\n"),
                };
                lines.push((content.to_string(), ending.to_string()));
                rest = tail;
            }
            None => {
                lines.push((rest.to_string(), String::new()));
                rest = "";
            }
        }
    }
    let default_ending = if lines.iter().any(|(_, e)| e == "\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut changed = false;
    for (k, v) in pairs {
        let key_ok = !k.is_empty()
            && k.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !key_ok || v.contains(['\n', '\r', '\0']) {
            continue;
        }
        changed = true;
        let quoted = format!("'{}'", v.replace('\'', "'\\''"));
        let new_line = format!("{k}={quoted}");
        let prefix = format!("{k}=");
        let mut found = false;
        lines.retain_mut(|(line, _ending)| {
            let t = line.trim_start();
            if !t.starts_with('#') && t.starts_with(&prefix) {
                if found {
                    return false; // stale duplicate: clear it
                }
                *line = new_line.clone();
                found = true;
            }
            true
        });
        if !found {
            // Appending to a file with no trailing newline: give
            // the previous last line an ending, keep the new last
            // line unterminated like the original style. A fresh
            // empty file gets a terminated line.
            let ending = match lines.last_mut() {
                Some((_, e)) if e.is_empty() => {
                    *e = default_ending.to_string();
                    String::new()
                }
                _ => default_ending.to_string(),
            };
            lines.push((new_line, ending));
        }
    }
    if !changed {
        return cur.to_string();
    }
    lines
        .iter()
        .map(|(c, e)| format!("{c}{e}"))
        .collect::<String>()
}

/// Backup bundle file set (v4). v3 bundles (state files only)
/// still restore; v4 adds core configs, subscription, secrets and
/// DNS state so a restore actually brings the node back. Secrets
/// ride along: the bundle is 0600 throughout and must be handled
/// like a credential.
const BACKUP_FILES: &[&str] = &[
    // Bash backup carries the whole /etc/ddr state tree minus its
    // preserved/excluded names; this fixed list is the Rust bundle
    // equivalent and must use Bash state names only.
    "etc/ddr/.env",
    "etc/ddr/.lang",
    "etc/ddr/.desired_state",
    "etc/ddr/.cn-block-policy.json",
    "etc/ddr/.routing-state",
    "etc/ddr/.routing-state.applied-xray",
    "etc/ddr/.routing-state.applied-singbox",
    "etc/ddr/.managed-core-files.tsv",
    "etc/ddr/.firewall-native.rules",
    "etc/ddr/.dns-state",
    "etc/ddr/.notify.json",
    "etc/ddr/.argo-state",
    "etc/ddr/.argo-token",
    "etc/ddr/.abox-cf-protocol",
    "etc/ddr/.vless-enc-pair",
    "etc/ddr/.extra-uuids",
    "etc/ddr/.shortcut",
    "etc/ddr/subscribe/uri-list.txt",
    "etc/ddr/subscribe/subscription.base64",
    "etc/ddr/xhttp-cdn/state.env",
    "etc/ddr/xhttp-cdn/cert.pem",
    "etc/ddr/xhttp-cdn/key.pem",
    "etc/ddr/A-Box-clash.yaml",
    "usr/local/etc/xray/config.json",
    "etc/sing-box/config.json",
    "etc/hysteria/config.yaml",
    // Hy2 self-signed pair the config points at: restoring the
    // config without crt/key leaves hysteria unable to start
    // (and the subscription pin pointing at a vanished cert).
    "etc/hysteria/server.crt",
    "etc/hysteria/server.key",
    "etc/shadowsocks/config.json",
    // WARP registration state: account + profile carry the
    // WireGuard private key; without them a restore loses the
    // registered WARP identity and must re-register.
    "etc/ddr/warp/wgcf-account.toml",
    "etc/ddr/warp/wgcf-profile.conf",
    "etc/ddr/.abox-wgcf-version",
    "etc/ddr/.abox-wgcf-owned",
];

// ---- Backup authentication (Bash 11-dns-backup.sh parity) ----
// Bash: tarball + .sha256 + .hmac sidecars ("<hex>  <basename>"),
// HMAC-SHA256 key = 64 hex chars at /etc/ddr/.backup-hmac.key
// (0600, root-owned), recovery key separated at
// /root/A-Box-backup-keys/<archive>.key (adjacent .key only when
// the separated one is entirely absent; present-but-broken fails
// closed), an existing trust key is never replaced automatically,
// and importing a recovery key needs the fingerprint allowlist
// (ABOX_BACKUP_KEY_SHA256_ALLOWLIST) or explicit confirmation.
// Rust bundle adaptation: the HMAC covers manifest.json (which
// hashes every file), sidecars are manifest.json.sha256/.hmac
// inside the bundle, the key lives at <root>/etc/ddr/.backup-hmac.key
// and the separated recovery key at
// <root>/root/A-Box-backup-keys/<bundle-basename>.key.
// v3 bundles are the legacy format: sha256-only, no key
// authentication (Bash legacy archives go through the converter;
// Rust v3 is its own established legacy). ds120: v3 restores only
// under explicit operator opt-in (allow_legacy_v3 /
// --allow-legacy-v3, or the legacy-conversion path) -- otherwise
// relabelling a tampered v4 bundle as v3 and rehashing would
// bypass HMAC authentication entirely. v4 without an HMAC
// sidecar is refused: a stripped sidecar must not downgrade
// authentication.

pub const BACKUP_KEY_REL: &str = "etc/ddr/.backup-hmac.key";
pub const RECOVERY_KEYS_REL: &str = "root/A-Box-backup-keys";
/// N-40 follow-up: default backups live under /root (0700 home,
/// outside the etc/ddr state tree a full uninstall removes), so
/// uninstall retention is structural, not a migration rescue.
/// In a sandbox root this maps to <root>/root/A-Box-backups --
/// never the host's real /root.
pub const BACKUP_HOME_REL: &str = "root/A-Box-backups";
/// Pre-migration default home. Read-only compatibility: bundles
/// here still list/verify/restore (and autorecover still scans
/// them, uninstall still migrates them out), but no new default
/// backup is written here. An explicit operator dest may still
/// point anywhere, including here.
pub const LEGACY_BACKUP_HOME_REL: &str = "etc/ddr/backups";

/// Default bundle dest for a fresh backup: <home>/<prefix>-<epoch>,
/// suffixed -2, -3... on collision so a same-second rerun never
/// overwrites the previous bundle's manifest.
pub fn unique_backup_dest(root: &Path, prefix: &str, epoch: i64) -> std::path::PathBuf {
    let home = root.join(BACKUP_HOME_REL);
    let mut dest = home.join(format!("{prefix}-{epoch}"));
    let mut n = 2;
    while fs::symlink_metadata(&dest).is_ok() {
        dest = home.join(format!("{prefix}-{epoch}-{n}"));
        n += 1;
    }
    dest
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    // Byte-based: slicing &s[i..i+2] panics on a non-ASCII input
    // whose byte length is even but whose char boundaries do not
    // fall on even offsets (e.g. "aéb"). Non-hex bytes are None.
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Read a regular file, refusing symlinks (and non-regular
/// files): backup sources and bundle members must never be read
/// through a planted link to somewhere outside the tree.
fn read_regular_no_symlink(path: &Path) -> io::Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || !m.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to read non-regular/symlink file: {}",
                path.display()
            ),
        ));
    }
    // Same-handle nofollow read: metadata-then-follow-read let a
    // swap to a symlink redirect the read after the check.
    crate::safe_open::read_capped_nofollow(path, crate::safe_open::CAP_LARGE_BYTES)
}

/// N27: refuse any symlink component of `path` at or below `base`
/// (base itself excluded: a sandbox root may legitimately sit
/// under a symlinked /tmp). Checking only the final component is
/// not enough -- a planted `etc/ddr` -> elsewhere directory link
/// makes every "regular file" under it read/write outside the
/// tree while passing the final-component check.
fn refuse_symlink_under(base: &Path, path: &Path) -> io::Result<()> {
    // Scoped means scoped: a path outside base, or escaping it
    // lexically via .., is refused, not waved through unchecked
    // (the old Ok(()) let read_regular_under read through
    // intermediate symlinks anywhere on disk).
    let rel = path.strip_prefix(base).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing path outside backup tree {}: {}",
                base.display(),
                path.display()
            ),
        )
    })?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        use std::path::Component;
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => continue,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing non-normal component in backup path: {}",
                        path.display()
                    ),
                ));
            }
        }
        cur.push(comp.as_os_str());
        if let Ok(m) = fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing symlink component in backup path: {}",
                        cur.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// read_regular_no_symlink scoped to a tree root: intermediate
/// directory symlinks under `base` refuse too (N27).
fn read_regular_under(base: &Path, path: &Path) -> io::Result<Vec<u8>> {
    refuse_symlink_under(base, path)?;
    read_regular_no_symlink(path)
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 (RFC 2104) over the crate SHA-256.
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut k = if key.len() > 64 {
        hex_decode(&tx::sha256_hex(key)).expect("sha256_hex emits valid even-length hex")
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = ipad;
    inner.extend_from_slice(data);
    let inner_hash =
        hex_decode(&tx::sha256_hex(&inner)).expect("sha256_hex emits valid even-length hex");
    let mut outer = opad;
    outer.extend_from_slice(&inner_hash);
    tx::sha256_hex(&outer)
}

/// Arena-A: adjacent recovery key path; a trailing slash on the
/// bundle dir must not move the key inside the bundle
/// (`bundle/.key` vs `bundle.key`).
fn adjacent_key_path(src: &Path) -> std::path::PathBuf {
    let raw = src.as_os_str().to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    let base = if trimmed.is_empty() {
        raw.as_ref()
    } else {
        trimmed
    };
    std::path::PathBuf::from(format!("{base}.key"))
}

/// Arena-A: bundle basename as UTF-8, refusing non-UTF8 names
/// instead of lossy-converting them into a different path.
fn bundle_name_str(src: &Path) -> io::Result<String> {
    match src.file_name() {
        Some(n) => n.to_str().map(String::from).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "backup bundle name is not valid UTF-8; refusing lossy path conversion",
            )
        }),
        None => Ok(String::new()),
    }
}

/// Arena-A: a failed write plus a failed rollback is reported as
/// both, never as the write error alone (the tree may be left
/// half-applied and the operator must know).
fn err_with_rollback(e: io::Error, rb: io::Result<()>) -> io::Error {
    match rb {
        Ok(()) => e,
        Err(rb) => io::Error::new(
            e.kind(),
            format!("{e}; rollback also failed: {rb} (tree may be partially applied)"),
        ),
    }
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Writer half of the sidecar safety gate: a bundle written
/// under a setgid directory inherits that gid, and the verifier
/// would then refuse our own backup (deep-audit leg1). When
/// running as root, pin manifest/sidecars/recovery-key to 0:0
/// so create -> verify -> restore round-trips anywhere.
fn chown_root_sidecar(path: &Path) -> io::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        crate::safe_open::chown_nofollow(path, 0, 0, Some(0o600))?;
    }
    Ok(())
}

/// Read a sidecar/key file through one O_NOFOLLOW handle with
/// the safety checks (regular, no group/other bits, root-owned
/// when euid=0, size cap) applied to that same inode: the old
/// metadata-check-then-follow-read shape let a swap redirect
/// the read to a symlink target after the check passed.
fn read_sidecar_checked(path: &Path, max: u64) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("backup sidecar unsafe or missing: {}: {e}", path.display()),
            )
        })?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.mode() & 0o077 != 0
        || (unsafe { libc::geteuid() } == 0 && (m.uid() != 0 || m.gid() != 0))
        || m.len() > max
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backup sidecar unsafe: {}", path.display()),
        ));
    }
    let mut buf = Vec::new();
    (&mut f).take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backup sidecar too large: {}", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_backup_key(path: &Path) -> io::Result<([u8; 32], String)> {
    let text = read_sidecar_checked(path, crate::safe_open::CAP_CONFIG_BYTES)?;
    // Strict whole-file grammar: exactly the 64 hex chars plus an
    // optional trailing newline. Trailing garbage after a valid
    // first line is refused, never silently ignored.
    let key = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text)
        .to_ascii_lowercase();
    let bytes = hex_decode(&key)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "backup key format invalid"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok((arr, key))
}

/// Bash backup_key_fingerprint: sha256 of the lowercase hex text.
pub fn backup_key_fingerprint(key_hex_lower: &str) -> String {
    tx::sha256_hex(key_hex_lower.as_bytes())
}

fn write_key_create_new(path: &Path, key_hex: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // Parent creation only: for the trust key the parent is the
    // state dir, already ensured 0711 by ensure_backup_auth_key;
    // for an exported recovery key the parent is the operator's
    // chosen path, whose mode/ancestors are theirs to choose.
    // The key file itself is create-new 0600 either way, so a
    // planted symlink at the leaf is never followed.
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(format!("{key_hex}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    chown_root_sidecar(path)
}

/// Bash ensure_backup_auth_key: validate the existing key, or
/// generate 32 random bytes (0600, create-new so a racing or
/// pre-planted key is never clobbered).
pub fn ensure_backup_auth_key(root: &Path) -> io::Result<([u8; 32], String)> {
    let path = root.join(BACKUP_KEY_REL);
    refuse_symlink_under(root, &path)?;
    // H-15: the key's parent is the state dir (0711 traverse-only,
    // ancestor symlinks refused), not a umask-shaped create_dir_all.
    crate::safe_open::ensure_state_dir(root)?;
    if path.exists() || fs::symlink_metadata(&path).is_ok() {
        return read_backup_key(&path);
    }
    use std::io::Read;
    let mut raw = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let key_hex = hex_encode(&raw);
    match write_key_create_new(&path, &key_hex) {
        Ok(()) => Ok((raw, key_hex)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read_backup_key(&path),
        Err(e) => Err(e),
    }
}

/// Bash export_backup_recovery_key: dest must not exist; returns
/// the key fingerprint for the operator to record separately.
pub fn backup_export_recovery_key(root: &Path, dest: &Path) -> io::Result<String> {
    if dest.exists() || fs::symlink_metadata(dest).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "recovery key destination exists",
        ));
    }
    let (_key, key_hex) = ensure_backup_auth_key(root)?;
    write_key_create_new(dest, &key_hex)?;
    Ok(backup_key_fingerprint(&key_hex))
}

fn read_sidecar_hex(path: &Path) -> io::Result<String> {
    let text = read_sidecar_checked(path, 4096)?;
    // Strict whole-file grammar (Bash "<hex>  <basename>"): one
    // line, 64 hex chars, optionally one separator ("  ", " " or
    // " *") plus a single whitespace-free basename token, optional
    // trailing newline. Anything after that -- extra tokens, a
    // second line, leading whitespace -- is trailing garbage and
    // refused; taking the first token and ignoring the rest would
    // let appended junk ride on a valid sidecar.
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "backup sidecar format invalid");
    if line.len() < 64
        || line.contains(['\n', '\r', '\t'])
        || !line.as_bytes()[..64].iter().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let (hex, rest) = line.split_at(64);
    let name = if rest.is_empty() {
        ""
    } else if let Some(n) = rest.strip_prefix("  ").or_else(|| rest.strip_prefix(" *")) {
        n
    } else if let Some(n) = rest.strip_prefix(' ') {
        n
    } else {
        return Err(invalid());
    };
    if name.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(invalid());
    }
    let hex = hex.to_ascii_lowercase();
    if hex_decode(&hex).is_none() {
        return Err(invalid());
    }
    Ok(hex)
}

fn verify_hmac_with_key(manifest_bytes: &[u8], sidecar: &Path, key: &[u8; 32]) -> io::Result<()> {
    let expected = read_sidecar_hex(sidecar)?;
    let actual = hmac_sha256_hex(key, manifest_bytes);
    if ct_eq(&actual, &expected) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup HMAC verification failed (tampered or wrong key)",
        ))
    }
}

#[derive(Debug, Default, Clone)]
pub struct BackupAuthOpts {
    /// Operator typed the import confirmation (Bash
    /// IMPORT-RECOVERY-KEY) for a recovery-key import.
    pub confirm_import: bool,
    /// Comma/space separated fingerprint allowlist; None reads
    /// ABOX_BACKUP_KEY_SHA256_ALLOWLIST like Bash.
    pub allowlist: Option<String>,
    /// Explicit operator opt-in to restore an unauthenticated
    /// legacy v3 bundle (sha256-only). Default false (ds120).
    pub allow_legacy_v3: bool,
}

fn fingerprint_allowed(fingerprint: &str, opts: &BackupAuthOpts) -> bool {
    let list = opts
        .allowlist
        .clone()
        .or_else(|| std::env::var("ABOX_BACKUP_KEY_SHA256_ALLOWLIST").ok())
        .unwrap_or_default();
    list.split(|c: char| c == ',' || c.is_whitespace())
        .any(|e| e.eq_ignore_ascii_case(fingerprint))
}

/// Authenticate a v4 bundle against root's trust key, importing a
/// recovery key only under Bash rules. Returns an auth label.
fn backup_authenticate(
    root: &Path,
    src: &Path,
    manifest_bytes: &[u8],
    opts: &BackupAuthOpts,
) -> io::Result<&'static str> {
    refuse_symlink_under(src, &src.join("manifest.json.hmac"))?;
    refuse_symlink_under(src, &src.join("manifest.json.sha256"))?;
    let sidecar = src.join("manifest.json.hmac");
    if fs::symlink_metadata(&sidecar).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup HMAC sidecar missing (v4 bundles must be authenticated; \
             re-create the backup; legacy v3 needs --allow-legacy-v3)",
        ));
    }
    // Checksum sidecar, when present, must also match (Bash runs
    // checksum and HMAC gates both).
    let sha_sidecar = src.join("manifest.json.sha256");
    if fs::symlink_metadata(&sha_sidecar).is_ok() {
        let expected = read_sidecar_hex(&sha_sidecar)?;
        if !ct_eq(&tx::sha256_hex(manifest_bytes), &expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup checksum verification failed",
            ));
        }
    }
    let key_path = root.join(BACKUP_KEY_REL);
    refuse_symlink_under(root, &key_path)?;
    if key_path.exists() || fs::symlink_metadata(&key_path).is_ok() {
        // Existing trust key: verify or refuse; never auto-import
        // a foreign key over it (Bash prepare_* rule).
        let (key, _hex) = read_backup_key(&key_path)?;
        verify_hmac_with_key(manifest_bytes, &sidecar, &key)?;
        return Ok("hmac");
    }
    // No trust key: separated recovery key first; adjacent .key
    // only when the separated one is entirely absent.
    let bundle_name = bundle_name_str(src)?;
    let separated = root
        .join(RECOVERY_KEYS_REL)
        .join(format!("{bundle_name}.key"));
    refuse_symlink_under(root, &separated)?;
    let recovery = if separated.exists() || fs::symlink_metadata(&separated).is_ok() {
        separated
    } else {
        adjacent_key_path(src)
    };
    // H-15: adjacent recovery key ancestor symlink refusal
    // (leaf O_NOFOLLOW alone did not cover a symlinked parent).
    if let Some(parent) = recovery.parent() {
        if parent != root {
            // Check the parent component itself plus the leaf.
            if fs::symlink_metadata(parent)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing symlink component in backup path: {}",
                        parent.display()
                    ),
                ));
            }
            refuse_symlink_under(parent, &recovery)?;
        }
    }
    let (key, key_hex) = read_backup_key(&recovery).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "backup HMAC key unavailable (no trust key, recovery key {}: {e})",
                recovery.display()
            ),
        )
    })?;
    verify_hmac_with_key(manifest_bytes, &sidecar, &key)?;
    let fingerprint = backup_key_fingerprint(&key_hex);
    if !opts.confirm_import && !fingerprint_allowed(&fingerprint, opts) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "recovery key import requires confirmation; key fingerprint (SHA256): {fingerprint}"
            ),
        ));
    }
    write_key_create_new(&key_path, &key_hex)?;
    let (installed, _hex) = read_backup_key(&key_path)?;
    verify_hmac_with_key(manifest_bytes, &sidecar, &installed)?;
    Ok("hmac-recovery-imported")
}

/// Autorecover candidate source: extract ONE file from a
/// backup only after full authentication with the EXISTING
/// trust key (never imports a recovery key unattended).
/// Bundle dirs: stage + v4 HMAC. Legacy Bash tarballs:
/// sha256+HMAC sidecars verified, then a single member is
/// extracted bounded. Ok(None) = authenticated backup simply
/// does not contain `rel`.
pub fn backup_verified_file(root: &Path, src: &Path, rel: &str) -> io::Result<Option<Vec<u8>>> {
    let key_path = root.join(BACKUP_KEY_REL);
    // Ancestor symlink refusal for the trust key in BOTH
    // branches: the legacy tarball path read the key with only
    // the leaf O_NOFOLLOW, so a planted etc/ddr link redirected
    // the HMAC trust key outside root.
    refuse_symlink_under(root, &key_path)?;
    if fs::symlink_metadata(&key_path).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no backup trust key installed; backup cannot be authenticated unattended",
        ));
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup source is a symlink",
        ));
    }
    if meta.is_dir() {
        let staged = stage_backup(src)?;
        if staged.version < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy bundle without HMAC authentication; not trusted unattended",
            ));
        }
        backup_authenticate(
            root,
            src,
            &staged.manifest_bytes,
            &BackupAuthOpts {
                allowlist: Some(String::new()),
                ..Default::default()
            },
        )?;
        return Ok(staged
            .files
            .into_iter()
            .find(|(r, _)| r == rel)
            .map(|(_, data)| data));
    }
    // Legacy Bash tarball A-Box-backup-*.tar.gz + sidecars.
    // O_NOFOLLOW same-handle read: the symlink_metadata check
    // above and a follow-read left a swap window (read_capped
    // already refuses FIFO/device on the handle via
    // O_NONBLOCK + is_file).
    let bytes = crate::safe_open::read_capped_nofollow(src, 256 * 1024 * 1024)?;
    let sha_sidecar = {
        let mut p = src.as_os_str().to_owned();
        p.push(".sha256");
        std::path::PathBuf::from(p)
    };
    let hmac_sidecar = {
        let mut p = src.as_os_str().to_owned();
        p.push(".hmac");
        std::path::PathBuf::from(p)
    };
    let expected_sha = read_sidecar_hex(&sha_sidecar)?;
    if !ct_eq(&tx::sha256_hex(&bytes), &expected_sha.to_ascii_lowercase()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "legacy backup checksum verification failed",
        ));
    }
    let (key, _hex) = read_backup_key(&key_path)?;
    verify_hmac_with_key(&bytes, &hmac_sidecar, &key)?;
    let member = format!("root/{rel}");
    // Feed the verified bytes on stdin (N-25): a path argument
    // with a colon is GNU tar's remote-shell syntax, and re-reading
    // the file after the sha/HMAC check is a TOCTOU swap window.
    // "-" needs no --force-local (BusyBox tar rejects that GNU
    // option; live OpenRC verification 2026-12-16).
    let (code, out, err) = crate::safe_open::run_bounded(
        "tar",
        &["-xzOf", "-", "--", &member],
        Some(&bytes),
        std::time::Duration::from_secs(60),
        1024 * 1024 + 1,
        64 * 1024,
    )?;
    if code != 0 {
        let err_text = String::from_utf8_lossy(&err);
        if err_text.contains("Not found") || err_text.contains("not found") {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("legacy backup extract failed rc={code}: {err_text}"),
        ));
    }
    if out.len() > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "legacy backup member exceeds 1MiB",
        ));
    }
    Ok(Some(out))
}

struct StagedBackup {
    version: u64,
    files: Vec<(String, Vec<u8>)>,
    manifest_bytes: Vec<u8>,
}

/// Parse manifest + whitelist + per-file sha256/size, no writes.
fn stage_backup(src: &Path) -> io::Result<StagedBackup> {
    if fs::symlink_metadata(src)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backup source is a symlink: {}", src.display()),
        ));
    }
    let manifest_bytes = read_regular_under(src, &src.join("manifest.json"))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let version = manifest["version"].as_u64().unwrap_or(0);
    if !matches!(version, 3 | 4) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "backup version"));
    }
    // Arena-A: a missing/wrong-type/empty files list is a corrupt
    // manifest, not an empty backup that restores as success.
    let files = manifest["files"].as_array().cloned().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "backup manifest files is missing or not an array",
        )
    })?;
    if files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup manifest lists no files",
        ));
    }
    if files.len() > 10_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup manifest has too many files",
        ));
    }
    let mut staged: Vec<(String, Vec<u8>)> = Vec::new();
    let mut staged_total: u64 = 0;
    for f in &files {
        if !f.is_object()
            || f["path"].as_str().is_none_or(|p| p.is_empty())
            || f["sha256"]
                .as_str()
                .is_none_or(|h| h.len() != 64 || hex_decode(h).is_none())
            || f.get("size").is_some_and(|v| v.as_u64().is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup manifest entry is malformed (path/sha256/size)",
            ));
        }
        let rel = f["path"].as_str().unwrap_or("");
        let user_file = rel
            .strip_prefix("etc/ddr/users.d/")
            // Arena-A: `a..b.json` is a plain filename (no slash,
            // no parent component); create accepted it, restore
            // must too. Traversal needs a slash or exact `..`.
            .is_some_and(|n| n.ends_with(".json") && !n.contains('/') && n != "..");
        // Legacy Rust bundles carried invented names; accept them
        // on restore only (load_secrets migrates .secrets.json,
        // the rest are inert), never write them in new bundles.
        let legacy_file = matches!(
            rel,
            "etc/ddr/.secrets.json"
                | "etc/ddr/subscription.txt"
                | "etc/ddr/dns-state.json"
                | "etc/ddr/dns-snapshot.json"
        );
        if !BACKUP_FILES.contains(&rel) && !user_file && !legacy_file {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("path not whitelisted: {rel}"),
            ));
        }
        if staged.iter().any(|(r, _)| r == rel) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate path in manifest: {rel}"),
            ));
        }
        let data = read_regular_under(src, &src.join(rel))?;
        if f["size"].as_u64().is_some_and(|s| s != data.len() as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("size mismatch: {rel}"),
            ));
        }
        if !ct_eq(
            &tx::sha256_hex(&data),
            &f["sha256"].as_str().unwrap_or("").to_ascii_lowercase(),
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("sha256 mismatch: {rel}"),
            ));
        }
        staged_total = staged_total.saturating_add(data.len() as u64);
        if staged_total > 512 << 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup bundle exceeds 512MiB staged cap",
            ));
        }
        staged.push((rel.to_string(), data));
    }
    Ok(StagedBackup {
        version,
        files: staged,
        manifest_bytes,
    })
}

/// ds15: an existing backup dest may be replaced only when every
/// entry in it is bundle-shaped (manifest/sidecars, BACKUP_FILES,
/// users.d registries, legacy bundle names, or their ancestor
/// dirs). Anything else -- operator files, symlinks, non-regular
/// objects -- refuses the rebuild instead of being deleted by the
/// staging swap or mixed into a half-new bundle.
fn bundle_dest_replaceable(dest: &Path) -> io::Result<()> {
    fn allowed_file(rel: &str) -> bool {
        matches!(
            rel,
            "manifest.json"
                | "manifest.json.sha256"
                | "manifest.json.hmac"
                | "etc/ddr/.secrets.json"
                | "etc/ddr/subscription.txt" // legacy bundle member (ds15)
                | "etc/ddr/dns-state.json" // legacy bundle member (ds15)
                | "etc/ddr/dns-snapshot.json"
        ) || BACKUP_FILES.contains(&rel)
            || rel
                .strip_prefix("etc/ddr/users.d/")
                .is_some_and(|n| n.ends_with(".json") && !n.contains('/'))
    }
    fn allowed_dir(rel: &str) -> bool {
        BACKUP_FILES
            .iter()
            .any(|f| f.strip_prefix(rel).is_some_and(|r| r.starts_with('/')))
            || "etc/ddr/users.d"
                .strip_prefix(rel)
                .is_some_and(|r| r.starts_with('/'))
            || rel == "etc/ddr/users.d"
    }
    let mut stack: Vec<String> = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let dir = if rel.is_empty() {
            dest.to_path_buf()
        } else {
            dest.join(&rel)
        };
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let m = fs::symlink_metadata(e.path())?;
            if m.file_type().is_symlink() || (!m.is_dir() && !m.is_file()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "backup destination contains a symlink/non-regular entry ({child}); refusing to replace it"
                    ),
                ));
            }
            if m.is_dir() {
                if !allowed_dir(&child) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "backup destination contains non-bundle directory ({child}); refusing to replace it"
                        ),
                    ));
                }
                stack.push(child);
            } else if !allowed_file(&child) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "backup destination contains non-bundle file ({child}); refusing to replace it (choose a fresh --dest)"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// ds15: create a fresh sibling staging/old dir next to `dest`
/// (same filesystem, so the final rename is atomic). O_EXCL via
/// create_dir; a planted name is never removed or reused.
fn unique_sibling_dir(parent: &Path, name: &str, tag: &str) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    for n in 0..64u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let cand = parent.join(format!(
            ".{name}.{tag}-{}-{nanos:x}-{n}",
            std::process::id()
        ));
        match fs::create_dir(&cand) {
            Ok(()) => {
                fs::set_permissions(&cand, fs::Permissions::from_mode(0o700))?;
                return Ok(cand);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create unique backup staging directory",
    ))
}

/// Domain 2a: backup bundle = dir with files + manifest.json,
/// authenticated by manifest.json.sha256 + manifest.json.hmac
/// sidecars; the recovery key is written separated under
/// <root>/root/A-Box-backup-keys/, never inside the bundle.
pub fn backup_create(root: &Path, dest: &Path) -> io::Result<Vec<String>> {
    if fs::symlink_metadata(dest)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backup destination is a symlink: {}", dest.display()),
        ));
    }
    // N27: stage every source first. A present symlink/non-regular
    // source -- final component or any directory component under
    // root -- refuses the whole backup before a single bundle
    // file is written (never read through it, never silently omit
    // a credential file, never leave a partial bundle).
    let mut staged: Vec<(String, Vec<u8>)> = Vec::new();
    for rel in BACKUP_FILES {
        match read_regular_under(root, &root.join(rel)) {
            Ok(d) => staged.push((rel.to_string(), d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    // users.d/*.json (the directory itself scoped-checked too)
    let users_dir = root.join("etc/ddr/users.d");
    refuse_symlink_under(root, &users_dir)?;
    // A present-but-unreadable users.d must fail the backup, not
    // silently omit every user registry from the bundle.
    match fs::read_dir(&users_dir) {
        Ok(rd) => {
            for e in rd {
                let e = e?;
                let name = match e.file_name().into_string() {
                    Ok(n) => n,
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "non-UTF8 name in users.d; refusing partial backup",
                        ))
                    }
                };
                if name.ends_with(".json") && !name.contains('/') {
                    let rel = format!("etc/ddr/users.d/{name}");
                    match read_regular_under(root, &root.join(&rel)) {
                        Ok(d) => staged.push((rel, d)),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // ds15: build the whole bundle in a staging sibling and swap
    // it into place only once complete. Writing file-by-file into
    // an existing dest left "old manifest + part-new files" (the
    // previous valid bundle destroyed) on any mid-write failure
    // or interruption. The swap is rename(dest->old),
    // rename(staging->dest), remove(old); a crash between the
    // renames leaves the old bundle intact under its .old- name,
    // never a mixed bundle at dest.
    // Arena-A: create enforces the same caps restore does, so a
    // bundle is never written that restore would self-reject.
    // B-C07: restore refuses an empty bundle; create must too,
    // instead of reporting a successful unusable backup.
    if staged.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "nothing to back up (no backup files present); refusing to create an empty bundle restore would reject",
        ));
    }
    let (key, key_hex) = ensure_backup_auth_key(root)?;
    if staged.len() > 10_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup would exceed the 10000-file restore cap; refusing to create",
        ));
    }
    let staged_total: u64 = staged.iter().map(|(_, d)| d.len() as u64).sum();
    if staged_total > 512 << 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup would exceed the 512MiB restore cap; refusing to create",
        ));
    }
    // Preflight the destination tree: a pre-planted symlink at any
    // component under dest (etc/, etc/ddr/, manifest, sidecars)
    // refuses before writing, not midway through the bundle.
    // H-15: a dest inside the root first ensures its managed
    // ancestors (root/A-Box-backups 0700, etc/ddr 0711, ancestor
    // symlinks refused -- a symlinked backup home must not
    // redirect the bundle outside). The bundle dir itself is
    // 0700 when we create it (it holds credential files); a
    // pre-existing operator dest keeps its mode.
    if let Ok(rel) = dest.strip_prefix(root) {
        if let Some(rel) = rel.to_str() {
            if !rel.is_empty() {
                crate::safe_open::ensure_managed_ancestors(root, &format!("{rel}/manifest.json"))?;
            }
        }
    }
    let (parent, name) = match (dest.parent(), dest.file_name()) {
        (Some(p), Some(n)) => (
            if p.as_os_str().is_empty() {
                std::path::PathBuf::from(".")
            } else {
                p.to_path_buf()
            },
            n.to_string_lossy().into_owned(),
        ),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("backup destination has no parent/name: {}", dest.display()),
            ))
        }
    };
    let dest_exists = match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            bundle_dest_replaceable(dest)?;
            true
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "backup destination exists and is not a directory: {}",
                    dest.display()
                ),
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let staging = unique_sibling_dir(&parent, &name, "tmp")?;
    let build = (|| -> io::Result<Vec<Value>> {
        for (rel, _) in &staged {
            refuse_symlink_under(&staging, &staging.join(rel))?;
        }
        let mut entries = Vec::new();
        for (rel, data) in &staged {
            let dst = staging.join(rel);
            // H-15: bundle-internal dirs are 0700 at every level.
            let parts: Vec<&str> = rel.split('/').collect();
            for i in 1..parts.len() {
                crate::safe_open::ensure_private_dir(&staging, &parts[..i].join("/"))?;
            }
            refuse_symlink_under(&staging, &dst)?;
            tx::atomic_write(&dst, data, 0o600)?;
            entries.push(json!({"path": rel, "sha256": tx::sha256_hex(data), "size": data.len()}));
        }
        let manifest = json!({"version": 4, "files": entries});
        let manifest_bytes = format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).map_err(io::Error::other)?
        )
        .into_bytes();
        tx::atomic_write(&staging.join("manifest.json"), &manifest_bytes, 0o600)?;
        tx::atomic_write(
            &staging.join("manifest.json.sha256"),
            format!("{}  manifest.json\n", tx::sha256_hex(&manifest_bytes)).as_bytes(),
            0o600,
        )?;
        tx::atomic_write(
            &staging.join("manifest.json.hmac"),
            format!(
                "{}  manifest.json\n",
                hmac_sha256_hex(&key, &manifest_bytes)
            )
            .as_bytes(),
            0o600,
        )?;
        for fname in [
            "manifest.json",
            "manifest.json.sha256",
            "manifest.json.hmac",
        ] {
            chown_root_sidecar(&staging.join(fname))?;
        }
        Ok(entries)
    })();
    let entries = match build {
        Ok(e) => e,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    // B-C13: recovery key lands BEFORE the swap; a key-write
    // failure must not report failure after the bundle already
    // replaced the old one. The key value is the same root key
    // on re-create, so writing it early is harmless if the swap
    // then fails.
    // Separated recovery key (Bash external-backup rule). Same
    // value on re-create; atomic_write keeps it 0600. The keys
    // directory under root is symlink-checked like every other
    // backup path (N27).
    if let Ok(name) = bundle_name_str(dest) {
        if !name.is_empty() && !name.contains('/') {
            let dir = root.join(RECOVERY_KEYS_REL);
            refuse_symlink_under(root, &dir)?;
            // H-15: recovery-keys dir (and root/ above it) is
            // 0700 exact, ancestor symlinks refused.
            crate::safe_open::ensure_managed_ancestors(
                root,
                &format!("{RECOVERY_KEYS_REL}/{name}.key"),
            )?;
            let key_path = dir.join(format!("{name}.key"));
            refuse_symlink_under(root, &key_path)?;
            tx::atomic_write(
                &key_path,
                format!(
                    "{key_hex}
"
                )
                .as_bytes(),
                0o600,
            )?;
            chown_root_sidecar(&key_path)?;
        }
    }
    if dest_exists {
        // Park the old bundle, swap the new one in, then drop the
        // old. On swap failure the old bundle goes back.
        // B-C13 TOCTOU: re-verify dest right before parking it.
        bundle_dest_replaceable(dest)?;
        let old = unique_sibling_dir(&parent, &name, "old")?;
        // unique_sibling_dir created it; rename needs it gone.
        fs::remove_dir(&old)?;
        if let Err(e) = fs::rename(dest, &old) {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        if let Err(e) = fs::rename(&staging, dest) {
            // S2-2: a failed restore leaves dest missing; the
            // error must name where the old bundle is parked.
            if let Err(restore_e) = fs::rename(&old, dest) {
                let _ = fs::remove_dir_all(&staging);
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "bundle swap into {} failed ({e}); restoring the old bundle ALSO failed ({restore_e}); old bundle preserved at {}",
                        dest.display(),
                        old.display()
                    ),
                ));
            }
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        // An operator file that landed in dest during the build
        // must not be deleted with the old bundle: preserve and
        // report instead.
        match bundle_dest_replaceable(&old) {
            Ok(()) => {
                let _ = fs::remove_dir_all(&old);
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "new bundle installed at {}, but the replaced directory {} contains non-bundle files and was preserved",
                        dest.display(),
                        old.display()
                    ),
                ));
            }
        }
    } else if let Err(e) = fs::rename(&staging, dest) {
        let _ = fs::remove_dir_all(&staging);
        return Err(e);
    }
    if let Ok(d) = fs::File::open(&parent) {
        let _ = d.sync_all();
    }
    Ok(entries
        .iter()
        .filter_map(|e| e["path"].as_str().map(String::from))
        .collect())
}

/// Domain 2b: restore with explicit auth options. Authentication
/// (v4 HMAC / legacy v3 sha-only under explicit opt-in) and
/// full staging happen before
/// any write; all files land in one tx (all-or-nothing).
pub fn backup_restore_with_auth(
    root: &Path,
    src: &Path,
    opts: &BackupAuthOpts,
) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let staged = stage_backup(src)?;
    if staged.version == 4 {
        backup_authenticate(root, src, &staged.manifest_bytes, opts)?;
    } else if !opts.allow_legacy_v3 {
        // ds120: sha256-only v3 has no key authentication; a
        // tampered v4 bundle relabelled v3 + rehashed must not
        // restore silently. Operator opt-in or convert first.
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy v3 backup is not authenticated (sha256 only); \
             pass --allow-legacy-v3 to restore it anyway, or convert \
             it to manifest v4 first (--convert-legacy-backup)",
        ));
    }
    // ds15: ownership is decided BEFORE the tx and applied by
    // write_owned (fchown on the tmp fd, pre-rename), so a chown
    // failure aborts inside the tx and rolls back. The former
    // post-commit chown loop returned Err with content already
    // committed and only some files handed to their service
    // account (the rest root:root 0600, unreadable by the core).
    // The active core comes from the staged .env when the bundle
    // carries one, else the live .env.
    // L2: strict CORE resolution, same contract as
    // restored_core below. A staged .env that is not UTF-8, or
    // a live .env that exists but cannot be read, must abort
    // BEFORE the tx -- silently defaulting to core="" hands the
    // hy2 cert pair to the native-Hysteria account and locks
    // sing-box out of its own 0600 key. Only a genuinely absent
    // .env (no staged copy, live NotFound) means unknown core.
    let core = match staged.files.iter().find(|(rel, _)| rel == "etc/ddr/.env") {
        Some((_, d)) => restored_core(String::from_utf8(d.clone()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("staged etc/ddr/.env is not valid UTF-8: {e}"),
            )
        }))?,
        None => restored_core(crate::safe_open::read_capped_string(
            root.join("etc/ddr/.env"),
            crate::safe_open::CAP_CONFIG_BYTES,
        ))?,
    };
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        for (rel, data) in &staged.files {
            tx.write_owned(rel, data, 0o600, restored_owner(root, rel, &core))?;
            changed.push(rel.clone());
        }
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            Ok(changed)
        }
        Err(e) => Err(err_with_rollback(e, tx.rollback())),
    }
}

#[cfg(test)] // default-opts form kept for tests only (ds120:
             // production callers pass explicit BackupAuthOpts)
pub fn backup_restore(root: &Path, src: &Path) -> io::Result<Vec<String>> {
    backup_restore_with_auth(root, src, &BackupAuthOpts::default())
}

/// Service account a restored file must be readable by. Core
/// configs go through tx::service_user_for_rel; the hy2 cert pair
/// maps to whoever serves Hy2 (N-25): sing-box's hy2 inbound reads
/// /etc/hysteria/server.{crt,key} as abox-singbox, the native
/// hysteria core as abox-hysteria. Hardcoding hysteria locked
/// sing-box out of its own 0600 key after a restore.
pub fn restore_owner_user_for_core(rel: &str, core: &str) -> Option<&'static str> {
    match rel {
        "etc/hysteria/server.crt" | "etc/hysteria/server.key" => {
            if core == "singbox" {
                Some("abox-singbox")
            } else {
                Some("abox-hysteria")
            }
        }
        _ => tx::service_user_for_rel(rel),
    }
}

#[cfg(test)] // core-agnostic form kept for tests only (audit19)
pub fn restore_owner_user(rel: &str) -> Option<&'static str> {
    restore_owner_user_for_core(rel, "")
}

/// ds15: (uid,gid) a restored file must land with, production
/// root only; None = preserve-existing semantics of write_owned
/// (sandbox roots / missing accounts / unmapped files).
fn restored_owner(root: &Path, rel: &str, core: &str) -> Option<(u32, u32)> {
    if root != Path::new("/") {
        return None;
    }
    tx::service_account(restore_owner_user_for_core(rel, core)?)
}

/// Production-only (root == "/") chown of one restored file to
/// its service account, mirroring tx::chown_service_config but
/// covering the cert pair too. Sandbox roots / missing accounts
/// are a no-op; a failed chown as root is an error (the service
/// would be locked out of its own 0600 config/key).
/// Arena-A: CORE from the restored .env. Missing .env reads as
/// unknown (native default); an unreadable .env is an error, not
/// silently the native-Hysteria owner (which would lock sing-box
/// out of its own cert pair).
fn restored_core(env: io::Result<String>) -> io::Result<String> {
    match env {
        Ok(t) => Ok(t
            .lines()
            .filter_map(|l| l.trim().strip_prefix("CORE="))
            .next_back()
            .map(|v| v.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
            .unwrap_or_default()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

// ds15: restore now chowns pre-commit via write_owned; kept
// for standalone test harnesses mounting apply.rs.
#[allow(dead_code)]
pub fn chown_restored_file(root: &Path, rel: &str) -> io::Result<bool> {
    if root != Path::new("/") {
        return Ok(false);
    }
    // The restored .env names the active core (restore commits it
    // before this chown pass).
    let core = restored_core(crate::safe_open::read_capped_string(
        root.join("etc/ddr/.env"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ))?;
    let Some(user) = restore_owner_user_for_core(rel, &core) else {
        return Ok(false);
    };
    let Some((uid, gid)) = tx::service_account(user) else {
        return Ok(false);
    };
    crate::safe_open::chown_nofollow(&root.join(rel), uid, gid, None)?;
    Ok(true)
}

/// Verify against a root's trust key (CLI list): v4 authenticates
/// against the installed trust key when present; with no trust
/// key the auth state is reported explicitly
/// (hmac-present-unverified / hmac-recovery-uninstalled) so a
/// listing never silently claims authentication. v3 reports
/// legacy sha-only.
pub fn backup_verify_with_root(root: &Path, src: &Path) -> io::Result<Vec<String>> {
    backup_verify_inner(root, src, false)
}

/// ds15: strict verify (CLI `backup verify`): a v4 bundle that
/// cannot authenticate against the INSTALLED trust key is an
/// error, never an Ok with an unverified note -- the exit code
/// is the verdict scripts consume. A recovery key that merely
/// self-consistently verifies the bundle proves nothing about
/// trust until it is imported (restore --import-recovery-key).
pub fn backup_verify_strict(root: &Path, src: &Path) -> io::Result<Vec<String>> {
    backup_verify_inner(root, src, true)
}

fn backup_verify_inner(root: &Path, src: &Path, strict: bool) -> io::Result<Vec<String>> {
    let staged = stage_backup(src)?;
    let auth = if staged.version == 4 {
        // Verify must not import a recovery key as a side effect:
        // confirm_import stays false, but a fingerprint-allowlisted
        // key would import in backup_authenticate. Gate that by
        // checking the trust key directly when present, and only
        // reporting (not importing) otherwise.
        let key_path = root.join(BACKUP_KEY_REL);
        if key_path.exists() || fs::symlink_metadata(&key_path).is_ok() {
            backup_authenticate(
                root,
                src,
                &staged.manifest_bytes,
                &BackupAuthOpts::default(),
            )?
        } else {
            // No trust key: verify HMAC against the recovery key
            // without installing it.
            let sidecar = src.join("manifest.json.hmac");
            if fs::symlink_metadata(&sidecar).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "backup HMAC sidecar missing (v4 bundles must be authenticated)",
                ));
            }
            let bundle_name = bundle_name_str(src)?;
            let separated = root
                .join(RECOVERY_KEYS_REL)
                .join(format!("{bundle_name}.key"));
            let separated_present = separated.exists() || fs::symlink_metadata(&separated).is_ok();
            let recovery = if separated_present {
                // Same ancestor refusal backup_authenticate
                // applies before trusting a recovery key.
                refuse_symlink_under(root, &separated)?;
                separated
            } else {
                let adjacent = adjacent_key_path(src);
                if let Some(parent) = adjacent.parent() {
                    if parent != root
                        && fs::symlink_metadata(parent)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "refusing symlink component in backup path: {}",
                                parent.display()
                            ),
                        ));
                    }
                    if parent != root {
                        refuse_symlink_under(parent, &adjacent)?;
                    }
                }
                adjacent
            };
            let sha_sidecar = src.join("manifest.json.sha256");
            if fs::symlink_metadata(&sha_sidecar).is_ok() {
                let expected = read_sidecar_hex(&sha_sidecar)?;
                if !ct_eq(&tx::sha256_hex(&staged.manifest_bytes), &expected) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "backup checksum verification failed",
                    ));
                }
            }
            if !recovery.exists() && fs::symlink_metadata(&recovery).is_err() {
                // Listing a foreign bundle with no key anywhere:
                // structure/sha verified, auth explicitly not.
                // Restore still refuses in this state, and strict
                // verify refuses too (ds15).
                if strict {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "backup not authenticated: no trust key installed and no recovery key present (hmac-present-unverified)",
                    ));
                }
                "hmac-present-unverified"
            } else {
                let (key, _hex) = read_backup_key(&recovery)?;
                verify_hmac_with_key(&staged.manifest_bytes, &sidecar, &key)?;
                if strict {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "backup not authenticated against an installed trust key: recovery key verifies the bundle but is not installed/trusted (restore --import-recovery-key to trust it)",
                    ));
                }
                "hmac-recovery-uninstalled"
            }
        }
    } else {
        "legacy-sha256-only"
    };
    let mut lines = vec![format!(
        "backup version={} files={} auth={auth}",
        staged.version,
        staged.files.len()
    )];
    for (rel, data) in &staged.files {
        lines.push(format!(
            "{rel} {} {}",
            data.len(),
            &tx::sha256_hex(data)[..12]
        ));
    }
    Ok(lines)
}

/// List default backups in both homes (N-40): the current
/// root/A-Box-backups and the legacy etc/ddr/backups (read-only
/// compatibility -- legacy bundles still verify/restore from
/// there). A symlinked home is reported, never followed. Bundle
/// dirs carry their verify verdict; wallos dirs and legacy
/// tarballs are named by shape.
pub fn backup_list(root: &Path) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    for (rel, legacy) in [(BACKUP_HOME_REL, false), (LEGACY_BACKUP_HOME_REL, true)] {
        let home = root.join(rel);
        let tag = if legacy { "legacy" } else { "default" };
        match fs::symlink_metadata(&home) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                lines.push(format!("backup home /{rel} ({tag}): absent"));
                continue;
            }
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                lines.push(format!(
                    "backup home /{rel} ({tag}): symlinked/non-directory, not followed"
                ));
                continue;
            }
            Ok(_) => {}
            Err(e) => return Err(e),
        }
        if refuse_symlink_under(root, &home).is_err() {
            lines.push(format!(
                "backup home /{rel} ({tag}): unsafe ancestor, not followed"
            ));
            continue;
        }
        let mut names: Vec<String> = Vec::new();
        for e in fs::read_dir(&home)? {
            names.push(e?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        lines.push(format!(
            "backup home /{rel} ({tag}): {} entr{}",
            names.len(),
            if names.len() == 1 { "y" } else { "ies" }
        ));
        for name in names {
            let path = home.join(&name);
            let meta = fs::symlink_metadata(&path);
            let shape = match &meta {
                Ok(m) if m.file_type().is_symlink() => "symlink (skipped)".to_string(),
                Ok(m) if m.is_dir() && path.join("manifest.json").is_file() => {
                    match backup_verify_with_root(root, &path) {
                        Ok(v) => format!("bundle {}", v.first().cloned().unwrap_or_default()),
                        Err(e) => format!("bundle verify FAILED: {e}"),
                    }
                }
                Ok(m) if m.is_dir() && path.join("backup-manifest.txt").is_file() => {
                    "wallos backup".to_string()
                }
                Ok(m) if m.is_file() && name.ends_with(".tar.gz") => "legacy tarball".to_string(),
                Ok(m) if m.is_dir() => "directory".to_string(),
                Ok(_) => "file".to_string(),
                Err(e) => format!("unreadable: {e}"),
            };
            lines.push(format!(
                "backup {name} home={tag} path={} {shape}",
                path.display()
            ));
        }
    }
    Ok(lines)
}

/// ACME storage dir: create 0700 and, in production, chown to
/// the reading core's abox-* account. A root-owned 0700 dir
/// locks the service (running as abox-hysteria/abox-singbox) out
/// of its own CertMagic storage. Sandbox roots keep the dir/mode
/// and skip the chown, like tx::chown_service_config.
/// Service account that must own an ACME storage dir. The dir is
/// 0700 and the core runs as its abox-* user: a root-owned 0700
/// dir locks CertMagic/sing-box out of its own issued keys.
pub fn acme_storage_owner(rel: &str) -> Option<&'static str> {
    match rel.trim_matches('/') {
        "etc/hysteria/acme" => Some("abox-hysteria"),
        "etc/sing-box/acme" => Some("abox-singbox"),
        _ => None,
    }
}

pub fn ensure_acme_dir_owned(root: &Path, rel: &str) -> io::Result<String> {
    let user = acme_storage_owner(rel).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not an ACME storage dir: {rel}"),
        )
    })?;
    // H-15: 0700 exact with ancestor symlink refusal (a symlinked
    // etc/hysteria must not redirect issued keys outside).
    let dir = crate::safe_open::ensure_dir_mode(
        root,
        rel.trim_matches('/'),
        &crate::safe_open::EnsureDir::exact(0o700),
    )?;
    if root == Path::new("/") {
        if let Some((uid, gid)) = tx::service_account(user) {
            crate::safe_open::chown_nofollow(&dir, uid, gid, Some(0o700))?;
            return Ok(format!("{rel} 0700 {user}"));
        }
        return Ok(format!("{rel} 0700 (no {user} account; chown skipped)"));
    }
    Ok(format!(
        "{rel} 0700 (sandbox; chown to {user} in production)"
    ))
}

/// ACME live steps with backend/init detection, replacing the
/// hardcoded `ufw allow 80/tcp` + `systemctl ...` in main:
/// HTTP-01 opens 80/tcp through the detected firewall backend
/// (live::allow_ports_live; native nftables/undetected refuses
/// explicitly), the renew timer is enabled only under systemd
/// (OpenRC gets an explicit skipped note), and hysteria restarts
/// via systemctl or rc-service per detected init. Callers gate
/// this behind --live + ABOX_RS_ALLOW_LIVE=1 as before; a
/// RecordExecutor records the exact argv set.
pub fn acme_live_steps(
    root: &Path,
    exec: &mut dyn Executor,
    http01: bool,
    enable_timer: bool,
    restart_hysteria: bool,
) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    if http01 {
        let det = live::detect_backend(exec);
        let backend = det.backend.ok_or_else(|| {
            io::Error::other(format!(
                "HTTP-01 needs 80/tcp but no firewall backend detected: {}",
                det.notes.join("; ")
            ))
        })?;
        notes.extend(live::allow_ports_live(
            root,
            backend,
            &[("80".to_string(), "tcp".to_string())],
            exec,
        )?);
        notes.push(format!("80/tcp allowed via {}", backend.name()));
    }
    let init = crate::schema::Init::detect(root);
    if enable_timer {
        match init {
            crate::schema::Init::Systemd => {
                let rep = live::systemctl(root, exec, "daemon-reload", None)?;
                notes.push(format!("daemon-reload={:?}", rep.outcome));
                if root
                    .join("etc/systemd/system/abox-acme-renew.timer")
                    .is_file()
                {
                    exec.run(&["systemctl", "enable", "--now", "abox-acme-renew.timer"])?;
                    notes.push("abox-acme-renew.timer enabled".into());
                } else {
                    notes.push(
                        "acme renew timer skipped: unit not installed \
                         (etc/systemd/system/abox-acme-renew.timer absent)"
                            .into(),
                    );
                }
            }
            // ds15: mirror the systemd branch -- only claim
            // installed when the periodic script actually exists.
            crate::schema::Init::OpenRc => {
                if root.join("etc/periodic/daily/abox-acme-renew").is_file() {
                    notes.push(
                        "acme renew periodic installed at etc/periodic/daily/abox-acme-renew \
                         (OpenRC daily cron; needs a running cron daemon)"
                            .into(),
                    );
                } else {
                    notes.push(
                        "acme renew periodic skipped: script not installed \
                         (etc/periodic/daily/abox-acme-renew absent)"
                            .into(),
                    );
                }
            }
        }
    }
    if restart_hysteria {
        let rep = match init {
            crate::schema::Init::Systemd => {
                live::systemctl(root, exec, "restart", Some("hysteria"))?
            }
            crate::schema::Init::OpenRc => live::openrc(root, exec, "restart", "hysteria")?,
        };
        notes.push(format!("hysteria restart={:?}", rep.outcome));
    }
    Ok(notes)
}

/// Domain 3: service units. Phase5A: Bash-shaped units for the
/// detected init family only (service.rs), ownership recorded.
pub fn apply_service_units_init(
    root: &Path,
    cores: &[&str],
    init: crate::schema::Init,
    exec: &mut dyn Executor,
) -> io::Result<Vec<String>> {
    let mut changed = crate::service::apply_units(root, cores, init)?;
    if init == crate::schema::Init::Systemd {
        let rep = live::systemctl(root, exec, "daemon-reload", None)?;
        if let live::SvcOutcome::Skipped(reason) = rep.outcome {
            changed.push(format!("(live skipped: {reason})"));
        }
    }
    Ok(changed)
}

/// Domain 5: OTA. Local package + metadata
/// {protocol,version,build,build_epoch,arch,seq,expires,sha256,size,signature}
/// (scripts/ota-meta.py mints exactly this shape; seq=build_epoch).
///
/// Target is the Rust binary itself (usr/local/bin/abox-rs, the
/// path cron/shortcut/timer all exec) -- NOT etc/ddr/A-Box.sh,
/// the legacy Bash script: writing the package there updated
/// nothing that runs. Signature is mandatory by default here in
/// apply (Ed25519 over the canonical meta, compiled-in trust
/// root), as are seq>0 and expires>0; an unsigned, tampered,
/// unsequenced or never-expiring package is refused before any
/// write, regardless of caller flags. Anti-rollback: seq must
/// exceed the recorded high-water; previous generations are
/// retained with their version so rollback restores
/// .ota-version too; atomic swap via Tx.
pub const OTA_TARGET_REL: &str = "usr/local/bin/abox-rs";

/// Debian /usr/local is 2775 root:staff by default: any staff
/// member can rename-replace a 0755 root-owned binary in a
/// group-writable directory (dir write, not file write, governs
/// replacement). Refusing would break every stock Debian
/// install and chmod-ing the dir would fight the distro
/// convention/other software, so: verify the installed file is
/// 0755 (+root-owned when we are root) and warn loudly when the
/// directory is group/world-writable.
pub fn ota_target_dir_warning(root: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let dir = root.join("usr/local/bin");
    let mode = fs::metadata(&dir).ok()?.mode() & 0o7777;
    if mode & 0o022 != 0 {
        Some(format!(
            "WARNING: usr/local/bin is mode {mode:04o} (group/world-writable, e.g. Debian staff 2775):              a group member can replace abox-rs despite its 0755 root ownership;              consider chmod 0755 /usr/local/bin if staff is not trusted"
        ))
    } else {
        None
    }
}

/// DS2-01: OTA target owner. tx.write preserves the old
/// binary's owner, so a non-root-owned abox-rs stayed
/// non-root-owned (replaceable by that user) and the
/// post-commit verify then failed with the journal already
/// gone. As root, install explicitly root-owned; sandbox
/// non-root runs keep preserve semantics.
fn ota_owner() -> Option<(u32, u32)> {
    // SAFETY: geteuid has no preconditions.
    (unsafe { libc::geteuid() } == 0).then_some((0, 0))
}

fn ota_verify_installed(root: &Path, changed: &mut Vec<String>) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let p = root.join(OTA_TARGET_REL);
    // DS2-02: fs::metadata followed a swapped-in symlink (to
    // any root-owned 0755 file) and accepted a directory.
    // The installed target must be a regular non-symlink
    // file, exactly 0755 including special bits.
    let m = fs::symlink_metadata(&p)?;
    if !m.file_type().is_file() || m.file_type().is_symlink() {
        return Err(ota_invalid(format!(
            "installed {OTA_TARGET_REL} is not a regular file (symlink/dir refused)"
        )));
    }
    if m.mode() & 0o7777 != 0o755 {
        return Err(ota_invalid(format!(
            "installed {OTA_TARGET_REL} mode {:04o} != 0755",
            m.mode() & 0o7777
        )));
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 && m.uid() != 0 {
        return Err(ota_invalid(format!(
            "installed {OTA_TARGET_REL} owner uid {} != root",
            m.uid()
        )));
    }
    if let Some(w) = ota_target_dir_warning(root) {
        changed.push(w);
    }
    Ok(())
}

fn parse_version_tuple(v: &str) -> Option<Vec<u64>> {
    let v = v.strip_prefix('v').unwrap_or(v);
    if v.is_empty() {
        return None;
    }
    v.split('.')
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse::<u64>().ok()
            }
        })
        .collect()
}

/// N27 downgrade gate comparison: numeric tuples compared with
/// zero-padding, so 1.2 == 1.2.0 (Vec's lexicographic order calls
/// the shorter prefix smaller and would refuse a same-version
/// reinstall as a "downgrade", or admit 1.2.0 -> 1.2 as equal
/// only by accident of direction).
fn version_cmp(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in 0..a.len().max(b.len()) {
        let ord = a.get(i).unwrap_or(&0).cmp(b.get(i).unwrap_or(&0));
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

/// Numeric-tuple version ordering for the OTA downloader's
/// update-available decision. None = either side unparseable
/// (caller must fail closed, never guess "newer").
pub fn ota_version_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    Some(version_cmp(
        &parse_version_tuple(a)?,
        &parse_version_tuple(b)?,
    ))
}

fn ota_invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// N27 downgrade gate: fail closed. A new version that does not
/// parse as a numeric tuple (e.g. "1.0-beta", "2026.12a") or a
/// recorded current version that does not parse means "not a
/// downgrade" cannot be proven -- refuse instead of admitting on
/// seq alone (the former `if let (Some, Some)` silently skipped).
fn ota_downgrade_gate(version: &str, cur_version: &str) -> io::Result<()> {
    let new_tuple = parse_version_tuple(version).ok_or_else(|| {
        ota_invalid(format!(
            "ota version {version:?} is not a numeric version (downgrade gate cannot verify; refused)"
        ))
    })?;
    if !cur_version.is_empty() {
        let cur_tuple = parse_version_tuple(cur_version).ok_or_else(|| {
            ota_invalid(format!(
                "recorded current version {cur_version:?} is not numeric (downgrade gate cannot verify; refused)"
            ))
        })?;
        if version_cmp(&new_tuple, &cur_tuple) == std::cmp::Ordering::Less {
            return Err(ota_invalid(format!(
                "ota version {version} < current {cur_version} (downgrade refused)"
            )));
        }
    }
    Ok(())
}

/// N27 history anti-overwrite: pick the generation slot for the
/// binary being retained. The slot is named by cur_seq, which
/// repeats when .ota-seq was lost/reset (cur_seq=0) or a
/// generation was planted -- writing blindly would destroy the
/// previously retained generation. A slot already holding the
/// identical binary+version is reused as-is; a different
/// generation moves to the next free slot below the new seq;
/// no free slot refuses rather than overwrite history.
fn ota_history_slot(
    root: &Path,
    cur_seq: i64,
    seq: i64,
    cur: &[u8],
    cur_version: &str,
) -> io::Result<i64> {
    let hist = root.join("etc/ddr/core-history/abox");
    // Arena-A: an identical generation already retained (rollback
    // then re-update of the same version) is reused, not
    // duplicated into a second slot.
    if let Ok(rd) = fs::read_dir(&hist) {
        let mut gens: Vec<i64> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<i64>().ok())
            .collect();
        gens.sort();
        for g in gens {
            if g == cur_seq {
                continue;
            }
            let same = crate::safe_open::read_capped(
                hist.join(g.to_string()).join("binary"),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .map(|b| b == cur)
            .unwrap_or(false);
            if !same {
                continue;
            }
            let gv = crate::safe_open::read_capped_string(
                hist.join(g.to_string()).join("version"),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .map(|t| t.trim().to_string())
            .unwrap_or_default();
            if gv.is_empty() || cur_version.is_empty() || gv == cur_version {
                return Ok(g);
            }
        }
    }
    let mut slot = cur_seq;
    loop {
        // N-55: only NotFound is an empty slot; any other read
        // error must not be mistaken for one and overwrite history.
        let existing = match crate::safe_open::read_capped(
            hist.join(slot.to_string()).join("binary"),
            crate::safe_open::CAP_LARGE_BYTES,
        ) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "ota history slot {slot} binary unreadable ({e}); refusing to overwrite retained history"
                    ),
                ))
            }
        };
        let existing_v = match crate::safe_open::read_capped_string(
            hist.join(slot.to_string()).join("version"),
            crate::safe_open::CAP_LARGE_BYTES,
        ) {
            Ok(t) => t.trim().to_string(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "ota history slot {slot} version unreadable ({e}); refusing to overwrite retained history"
                    ),
                ))
            }
        };
        let version_ok =
            existing_v.is_empty() || cur_version.is_empty() || existing_v == cur_version;
        match existing {
            // Arena-A: version without binary is a retained
            // generation record, not an empty slot to overwrite.
            None if existing_v.is_empty() || existing_v == cur_version => return Ok(slot),
            None if slot + 1 < seq => slot += 1,
            None => {
                return Err(ota_invalid(format!(
                    "ota history slot {slot} records version {existing_v:?} without a binary and no free slot below seq {seq}; refusing to overwrite retained history"
                )));
            }
            Some(bytes) if bytes == cur && version_ok => return Ok(slot),
            Some(_) if slot + 1 < seq => slot += 1,
            Some(_) => {
                return Err(ota_invalid(format!(
                    "ota history slot {slot} already retains a different generation and no free slot below seq {seq}; refusing to overwrite retained history"
                )));
            }
        }
    }
}

/// Verified OTA meta facts (see verify_ota_meta). `cur_seq` /
/// `cur_version` are the recorded high-water state the meta was
/// checked against (cur_version is the recorded .ota-version,
/// possibly empty on a never-updated install).
#[derive(Clone, Debug)]
pub struct OtaMetaInfo {
    pub version: String,
    pub build: String,
    pub seq: i64,
    pub expires: i64,
    pub arch: String,
    pub sha256: String,
    pub size: Option<u64>,
    pub cur_seq: i64,
    pub cur_version: String,
}

/// Recorded OTA high-water state: (.ota-seq, .ota-version).
/// N-41 fail-closed: only a MISSING file reads as 0/empty (a
/// never-updated install). A present-but-corrupt/unreadable
/// .ota-seq or .ota-version is an error, never a silent reset
/// to 0 -- resetting the seq high-water mark re-admits signed
/// packages below the historical seq. The operator fixes or
/// removes the file deliberately; OTA refuses until then.
pub fn ota_current(root: &Path) -> io::Result<(i64, String)> {
    let cur_seq: i64 = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.ota-seq"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => t
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or_else(|| {
                ota_invalid(format!(
                ".ota-seq is corrupt ({:?}); refusing OTA until it is fixed or removed manually",
                t.trim()
            ))
            })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => {
            return Err(ota_invalid(format!(
                ".ota-seq unreadable ({e}); refusing OTA until it is fixed or removed manually"
            )))
        }
    };
    let cur_version = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.ota-version"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => {
            let v = t.trim().to_string();
            if v.is_empty() {
                return Err(ota_invalid(
                    ".ota-version is empty/corrupt; refusing OTA until it is fixed or removed manually",
                ));
            }
            v
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(ota_invalid(format!(
                ".ota-version unreadable ({e}); refusing OTA until it is fixed or removed manually"
            )))
        }
    };
    Ok((cur_seq, cur_version))
}

/// ds15: rollback blocklist, fail-closed. Only a MISSING
/// .ota-blocked reads as empty; a present-but-unreadable/corrupt
/// one (permission, oversize, invalid UTF-8) is an error, never
/// a silent empty list -- treating it as empty re-admits a
/// rolled-back bad package (verify_ota_meta), lets rollback
/// restore it, and the rollback rewrite would erase the record.
/// Same policy as .ota-seq/.ota-version (ota_current).
pub fn ota_blocked_hashes(root: &Path) -> io::Result<Vec<String>> {
    match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.ota-blocked"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => Ok(t
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(ota_invalid(format!(
            ".ota-blocked unreadable ({e}); refusing until it is fixed or removed manually"
        ))),
    }
}

/// ds15: current OTA target bytes for history retention /
/// blocklisting. Only NotFound (never installed) reads as None;
/// any other read error refuses -- silently skipping retention
/// destroys the only rollback generation, and silently skipping
/// the blocklist hash re-admits the bad binary.
fn ota_current_binary(root: &Path) -> io::Result<Option<Vec<u8>>> {
    match crate::safe_open::read_capped(
        root.join(OTA_TARGET_REL),
        crate::safe_open::CAP_LARGE_BYTES,
    ) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ota_invalid(format!(
            "current OTA target {OTA_TARGET_REL} unreadable ({e}); refusing rather than overwrite it without retaining/blocklisting it"
        ))),
    }
}

/// Full meta verification shared by `ota check` / `ota update`
/// (downloader, before any package bytes are fetched) and
/// apply_ota (which additionally checks the package sha256 and
/// seq > cur_seq): mandatory Ed25519 signature under the
/// compiled-in trust root, seq>0, unexpired, arch == this
/// binary's arch, sha256 shape, rollback blocklist, and the
/// downgrade gate against BOTH the recorded version and this
/// binary's compiled version (a lost .ota-version must not let
/// a signed older release install over a newer binary).
pub fn verify_ota_meta(root: &Path, meta: &Value, now_epoch: i64) -> io::Result<OtaMetaInfo> {
    // Parse the compiled-in trust root only when a signature is
    // present, preserving the error ordering below (an unsigned
    // meta reports "no signature", never a table error).
    let keys = match meta.get("signature") {
        Some(Value::String(sig)) if !sig.trim().is_empty() => {
            ed25519::parse_pubkey_table(ed25519::ABOX_SIGNING_PUBKEYS)
                .ok_or_else(|| ota_invalid("signing pubkey table invalid"))?
        }
        _ => Vec::new(),
    };
    verify_ota_meta_with_keys(root, meta, now_epoch, &keys)
}

/// verify_ota_meta against an explicit trust root. Production
/// callers use verify_ota_meta (compiled-in keys only); this
/// split exists so tests can sign with a test key and exercise
/// the post-signature gates (seq/expires/blocklist) that an
/// unsigned meta never reaches.
pub fn verify_ota_meta_with_keys(
    root: &Path,
    meta: &Value,
    now_epoch: i64,
    keys: &[ed25519::SigningKey],
) -> io::Result<OtaMetaInfo> {
    // Mandatory signature, verified here so no caller flag
    // (--require-sig or its absence) can admit an unsigned or
    // tampered package. The meta signature binds version, seq,
    // expires and sha256 together.
    match meta.get("signature") {
        Some(Value::String(sig)) if !sig.trim().is_empty() => {
            if !ed25519::verify_ota_meta(keys, meta) {
                return Err(ota_invalid(
                    "ota ed25519 signature verification failed (tampered or untrusted)",
                ));
            }
        }
        Some(_) => return Err(ota_invalid("ota signature field malformed (not a string)")),
        None => {
            return Err(ota_invalid(
                "ota meta has no signature (signature is mandatory; unsigned OTA refused)",
            ));
        }
    }
    verify_ota_meta_fields(root, meta, now_epoch)
}

/// Post-signature field gates of verify_ota_meta (seq>0,
/// unexpired, arch, sha256 shape, blocked hash, downgrade).
/// Split out so the gates are unit-testable: the compiled-in
/// trust root means no test can sign a meta, so through
/// verify_ota_meta alone these branches were unreachable in
/// tests (ds117: expiry/replay/sha had zero regression cover).
fn verify_ota_meta_fields(root: &Path, meta: &Value, now_epoch: i64) -> io::Result<OtaMetaInfo> {
    // v230 C10: offline apply enforces the same meta contract
    // as the downloader/install.sh (protocol + build_epoch +
    // size), not just the signature-covered subset.
    if meta.get("protocol").and_then(|v| v.as_str()) != Some("abox-ota-meta-v1") {
        return Err(ota_invalid(
            "ota meta protocol is not abox-ota-meta-v1; refusing",
        ));
    }
    if meta["build_epoch"].as_i64().filter(|n| *n > 0).is_none() {
        return Err(ota_invalid(
            "ota requires build_epoch>0 (missing/malformed build_epoch refused)",
        ));
    }
    let seq = meta["seq"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| ota_invalid("ota requires seq>0 (missing/zero seq refused)"))?;
    let expires = meta["expires"].as_i64().filter(|n| *n > 0).ok_or_else(|| {
        ota_invalid("ota requires expires>0 (missing/zero/never-expires refused)")
    })?;
    if now_epoch > expires {
        return Err(ota_invalid("ota metadata expired"));
    }
    let version = meta["version"]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| ota_invalid("ota requires a non-empty version"))?
        .to_string();
    // Arch binding (leg A dual-arch pipeline): the signed meta must
    // name the architecture it was built for, and it must be this
    // binary's arch. Without this a validly signed aarch64 package
    // would install over an x86_64 host (and vice versa) -- the
    // signature proves origin, not suitability. Fail closed on a
    // missing/foreign arch; checked after the signature so unsigned
    // metas keep hitting the signature gate first.
    let arch = meta["arch"].as_str().unwrap_or("").to_string();
    if arch != std::env::consts::ARCH {
        return Err(ota_invalid(format!(
            "ota arch {arch:?} != this binary's arch {:?} (wrong-architecture package refused)",
            std::env::consts::ARCH
        )));
    }
    let want_sha = meta["sha256"].as_str().unwrap_or("").to_string();
    if want_sha.len() != 64 || hex_decode(&want_sha).is_none() {
        return Err(ota_invalid("ota sha256 malformed (want 64 hex)"));
    }
    // v230 C10: size is required and capped at the same 64MiB
    // ceiling as the downloader (ota_download::OTA_PKG_MAX_BYTES).
    let size = Some(
        meta.get("size")
            .and_then(|v| v.as_u64())
            .filter(|n| *n > 0 && *n <= 64 * 1024 * 1024)
            .ok_or_else(|| ota_invalid("ota size malformed (want positive integer <= 64MiB)"))?,
    );
    // A generation the operator rolled back from is blocklisted by
    // content hash: re-applying the same bad binary is refused even
    // if repackaged with a higher seq (rollback_to_legacy writes it).
    let blocked = ota_blocked_hashes(root)?;
    if blocked.iter().any(|l| l.eq_ignore_ascii_case(&want_sha)) {
        return Err(ota_invalid(
            "ota package was rolled back from before (blocked sha256)",
        ));
    }
    let (cur_seq, cur_version) = ota_current(root)?;
    ota_downgrade_gate(&version, &cur_version)?;
    ota_downgrade_gate(&version, env!("CARGO_PKG_VERSION"))?;
    Ok(OtaMetaInfo {
        version,
        build: meta["build"].as_str().unwrap_or("").to_string(),
        seq,
        expires,
        arch,
        sha256: want_sha,
        size,
        cur_seq,
        cur_version,
    })
}

/// Package-bytes gates: sha256 must match the signed meta and
/// seq must clear the recorded high-water mark (replay refused).
/// Split out for unit tests (see verify_ota_meta_fields).
fn ota_pkg_gate(info: &OtaMetaInfo, data: &[u8]) -> io::Result<()> {
    if !ct_eq(&tx::sha256_hex(data), &info.sha256.to_ascii_lowercase()) {
        return Err(ota_invalid("ota sha256 mismatch"));
    }
    // v230 C10: signed size must equal the actual package size.
    if info.size.is_some_and(|n| n != data.len() as u64) {
        return Err(ota_invalid(format!(
            "ota size mismatch: meta {} != package {}",
            info.size.unwrap_or(0),
            data.len()
        )));
    }
    if info.seq <= info.cur_seq {
        return Err(ota_invalid(format!(
            "ota seq {} <= current {} (rollback refused)",
            info.seq, info.cur_seq
        )));
    }
    Ok(())
}

pub fn apply_ota(root: &Path, pkg: &Path, meta: &Value, now_epoch: i64) -> io::Result<Vec<String>> {
    let keys = ed25519::parse_pubkey_table(ed25519::ABOX_SIGNING_PUBKEYS)
        .ok_or_else(|| ota_invalid("signing pubkey table invalid"))?;
    apply_ota_with_keys(root, pkg, meta, now_epoch, &keys)
}

/// apply_ota against an explicit trust root (tests only; see
/// verify_ota_meta_with_keys).
pub fn apply_ota_with_keys(
    root: &Path,
    pkg: &Path,
    meta: &Value,
    now_epoch: i64,
    keys: &[ed25519::SigningKey],
) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let info = verify_ota_meta_with_keys(root, meta, now_epoch, keys)?;
    let (seq, version, cur_seq, cur_version) = (
        info.seq,
        info.version.as_str(),
        info.cur_seq,
        info.cur_version.as_str(),
    );
    let data = read_regular_no_symlink(pkg)?;
    ota_pkg_gate(&info, &data)?;
    let mut tx = Tx::begin(root)?;
    let mut changed = Vec::new();
    let r = (|| -> io::Result<()> {
        // Retain current binary + its version as a generation
        // before swap, so rollback can restore .ota-version too.
        if let Some(cur) = ota_current_binary(root)? {
            let hist = root.join("etc/ddr/core-history/abox");
            let slot = ota_history_slot(root, cur_seq, seq, &cur, cur_version)?;
            let rel = format!("etc/ddr/core-history/abox/{slot}/binary");
            let already = crate::safe_open::read_capped(
                hist.join(slot.to_string()).join("binary"),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .map(|b| b == cur)
            .unwrap_or(false);
            if !already {
                tx.write(&rel, &cur, 0o755)?;
                changed.push(rel);
            }
            if !cur_version.is_empty() {
                let vrel = format!("etc/ddr/core-history/abox/{slot}/version");
                let existing_v = crate::safe_open::read_capped_string(
                    hist.join(slot.to_string()).join("version"),
                    crate::safe_open::CAP_LARGE_BYTES,
                )
                .map(|t| t.trim().to_string())
                .unwrap_or_default();
                if existing_v.is_empty() {
                    tx.write(&vrel, format!("{cur_version}\n").as_bytes(), 0o600)?;
                    changed.push(vrel);
                } else if existing_v != cur_version {
                    return Err(ota_invalid(format!(
                        "ota history slot {slot} records version {existing_v:?}, not current {cur_version:?}; refusing to overwrite retained history"
                    )));
                }
            }
        }
        tx.write_owned(OTA_TARGET_REL, &data, 0o755, ota_owner())?;
        changed.push(OTA_TARGET_REL.into());
        tx.write("etc/ddr/.ota-seq", format!("{seq}\n").as_bytes(), 0o600)?;
        tx.write(
            "etc/ddr/.ota-version",
            format!("{version}\n").as_bytes(),
            0o600,
        )?;
        // A fresh OTA resets the rollback cursor: the next rollback
        // starts from the newest retained generation again.
        tx.delete("etc/ddr/.ota-rollback-gen")?;
        // DS2-01: verify BEFORE commit, while rollback can
        // still restore the old binary/seq/version.
        ota_verify_installed(root, &mut changed)?;
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            Ok(changed)
        }
        Err(e) => Err(err_with_rollback(e, tx.rollback())),
    }
}

/// One-click return to the previous retained generation.
/// Repeated calls walk BACK through retained generations (cursor
/// in .ota-rollback-gen), never re-restoring the same generation
/// twice. .ota-seq is NOT lowered (that would let the bad OTA
/// seq re-apply), the binary being rolled back FROM is
/// sha256-blocklisted in .ota-blocked, and .ota-version is
/// restored to the generation's recorded version (deleted when
/// the generation predates version recording -- never left
/// claiming the bad version).
pub fn rollback_to_legacy(root: &Path) -> io::Result<Vec<String>> {
    // v230 C3: recover crashed journals before reading state.
    crate::tx::recover(root)?;
    let hist = root.join("etc/ddr/core-history/abox");
    // Arena-A: only a missing history dir reads as no
    // generations; other read errors fail closed.
    let mut gens: Vec<i64> = match fs::read_dir(&hist) {
        Ok(rd) => {
            let mut v = Vec::new();
            for e in rd {
                let e = e?;
                if let Ok(g) = e.file_name().to_string_lossy().parse::<i64>() {
                    if hist.join(g.to_string()).join("binary").is_file() {
                        v.push(g);
                    }
                }
            }
            v
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    gens.sort();
    // N-41: corrupt high-water state refuses rollback too --
    // guessing cur_seq=0 could restore the live/bad generation.
    let (cur_seq, _cur_version) = ota_current(root)?;
    let cursor: Option<i64> = match crate::safe_open::read_capped_string(
        root.join("etc/ddr/.ota-rollback-gen"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        Ok(t) => Some(t.trim().parse::<i64>().map_err(|_| {
            ota_invalid(format!(
                ".ota-rollback-gen is corrupt ({:?}); refusing rollback until it is fixed or removed manually",
                t.trim()
            ))
        })?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(ota_invalid(format!(
                ".ota-rollback-gen unreadable ({e}); refusing rollback"
            )))
        }
    };
    // ds15: blocklist is read fail-closed BEFORE selection, and
    // a retained generation whose content hash is blocklisted
    // (rolled back from before) is never re-selected -- after a
    // fresh OTA resets the cursor, the newest retained gen can
    // be exactly that known-bad binary.
    let blocked_hashes = ota_blocked_hashes(root)?;
    // Candidates: strictly older than the cursor (continuous
    // rollback), and older than the live seq when one is recorded
    // (a generation == cur_seq is the live/bad binary itself).
    // With no seq recorded, gen 0 is the retained pre-OTA binary
    // and stays eligible.
    let mut chosen: Option<(i64, Vec<u8>)> = None;
    for &g in gens.iter().rev() {
        if !(cursor.is_none_or(|c| g < c) && (cur_seq == 0 || g < cur_seq)) {
            continue;
        }
        let data = read_regular_no_symlink(&hist.join(g.to_string()).join("binary"))?;
        if blocked_hashes
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&tx::sha256_hex(&data)))
        {
            continue;
        }
        chosen = Some((g, data));
        break;
    }
    let Some((gen, data)) = chosen else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no earlier retained generation (blocklisted generations are never restored)",
        ));
    };
    // ds15: both reads fail closed (see ota_current_binary /
    // ota_blocked_hashes): an unreadable current binary must not
    // escape blocklisting, and an unreadable blocklist must not
    // be overwritten with only the new hash.
    let current = ota_current_binary(root)?;
    let mut blocked_list = blocked_hashes;
    // Arena-A: missing version = legacy generation (None);
    // unreadable or empty version is corrupt and refuses, never
    // conflated into deleting .ota-version.
    let gen_version = match crate::safe_open::read_capped_string(
        hist.join(gen.to_string()).join("version"),
        crate::safe_open::CAP_LARGE_BYTES,
    ) {
        Ok(t) => {
            let v = t.trim().to_string();
            if v.is_empty() {
                return Err(ota_invalid(format!(
                    "ota history generation {gen} version file is empty/corrupt; refusing rollback"
                )));
            }
            Some(v)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(ota_invalid(format!(
                "ota history generation {gen} version unreadable ({e}); refusing rollback"
            )))
        }
    };
    if let Some(cur) = &current {
        let sha = tx::sha256_hex(cur);
        if !blocked_list.iter().any(|l| l == &sha) {
            blocked_list.push(sha);
        }
    }
    let blocked = if blocked_list.is_empty() {
        String::new()
    } else {
        format!("{}\n", blocked_list.join("\n"))
    };
    let mut tx = Tx::begin(root)?;
    let mut changed = vec![OTA_TARGET_REL.into()];
    let r = (|| -> io::Result<()> {
        tx.write_owned(OTA_TARGET_REL, &data, 0o755, ota_owner())?;
        // Keep the high-water seq: lowering it re-admits the bad OTA.
        if cur_seq > 0 {
            tx.write("etc/ddr/.ota-seq", format!("{cur_seq}\n").as_bytes(), 0o600)?;
        }
        match &gen_version {
            Some(v) => tx.write("etc/ddr/.ota-version", format!("{v}\n").as_bytes(), 0o600)?,
            None => tx.delete("etc/ddr/.ota-version")?,
        }
        tx.write(
            "etc/ddr/.ota-rollback-gen",
            format!("{gen}\n").as_bytes(),
            0o600,
        )?;
        if !blocked.is_empty() {
            tx.write("etc/ddr/.ota-blocked", blocked.as_bytes(), 0o600)?;
        }
        ota_verify_installed(root, &mut changed)?;
        Ok(())
    })();
    match r {
        Ok(()) => {
            tx.commit()?;
            Ok(changed)
        }
        Err(e) => Err(err_with_rollback(e, tx.rollback())),
    }
}

#[cfg(test)]
mod leg_b_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    /// Arena-A: test temp roots clean themselves up on drop
    /// (previously every leg_b test leaked its temp dir).
    struct TempRoot(PathBuf);
    impl std::ops::Deref for TempRoot {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }
    impl AsRef<Path> for TempRoot {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn root(tag: &str) -> TempRoot {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-legb-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        TempRoot(d)
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    #[test]
    fn ds2_02_ota_verify_refuses_symlink_and_dir() {
        let root = std::env::temp_dir().join(format!("abox-ds202-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();
        let target = root.join(OTA_TARGET_REL);
        // Symlink to a root-owned-style 0755 file: refused.
        let real = root.join("real-bin");
        std::fs::write(&real, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink(&real, &target).unwrap();
        }
        let mut changed = Vec::new();
        assert!(ota_verify_installed(&root, &mut changed).is_err());
        std::fs::remove_file(&target).unwrap();
        std::fs::create_dir(&target).unwrap();
        assert!(ota_verify_installed(&root, &mut changed).is_err());
        std::fs::remove_dir(&target).unwrap();
        std::fs::write(&target, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(ota_verify_installed(&root, &mut changed).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn n41_ota_current_corrupt_seq_fails_closed() {
        let r = root("ota-seq");
        // Missing files: never-updated install reads 0/empty.
        assert_eq!(ota_current(&r).unwrap(), (0, String::new()));
        write(&r, "etc/ddr/.ota-seq", b"6\n");
        write(&r, "etc/ddr/.ota-version", b"0.1.197\n");
        assert_eq!(ota_current(&r).unwrap(), (6, "0.1.197".to_string()));
        // Corrupt seq must not silently reset the high-water mark.
        write(&r, "etc/ddr/.ota-seq", b"corrupt\n");
        let err = ota_current(&r).unwrap_err().to_string();
        assert!(err.contains(".ota-seq is corrupt"), "{err}");
        write(&r, "etc/ddr/.ota-seq", b"-3\n");
        assert!(ota_current(&r).is_err());
        write(&r, "etc/ddr/.ota-seq", b"\n");
        assert!(ota_current(&r).is_err());
        // Corrupt/empty version likewise.
        write(&r, "etc/ddr/.ota-seq", b"6\n");
        write(&r, "etc/ddr/.ota-version", b"\n");
        assert!(ota_current(&r).is_err());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn hex_decode_non_ascii_no_panic() {
        assert_eq!(hex_decode("aéb"), None);
        assert_eq!(hex_decode("éé"), None);
        assert_eq!(hex_decode("zz"), None);
        assert_eq!(hex_decode("0aFF"), Some(vec![0x0a, 0xff]));
        assert_eq!(hex_decode("abc"), None);
    }

    #[test]
    fn routing_state_unified_v1_preserves_outbounds() {
        let r = root("routing");
        write(
            &r,
            "etc/ddr/.routing-state",
            br#"{"version":2,"outbounds":[{"tag":"warp-out"}],"future":7,"rules":[{"id":"old","match":"keep.example.com","action":"direct","owner":"custom"}]}"#,
        );
        let m = json!({"version":1,"policy":{"cn_block":false,
            "rules":[{"match":"example.com","action":"proxy"}]}});
        apply_config(&r, "policy", &m).unwrap();
        let st: Value = serde_json::from_str(
            &crate::safe_open::read_capped_string(
                r.join("etc/ddr/.routing-state"),
                crate::safe_open::CAP_CONFIG_BYTES,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(st["version"], json!(1), "{st}");
        assert_eq!(st["outbounds"][0]["tag"], json!("warp-out"), "{st}");
        assert_eq!(st["future"], json!(7), "{st}");
        assert_eq!(st["rules"].as_array().unwrap().len(), 2, "{st}");
    }

    #[test]
    fn upgrade_and_empty_policy_refused_not_fake_success() {
        let r = root("fake");
        let up = json!({"version":1,"upgrade":{"cores":["xray"]}});
        assert!(apply_config(&r, "upgrade", &up).is_err());
        assert!(apply_config(&r, "policy", &json!({"version":1})).is_err());
        assert!(apply_config(&r, "bogus", &json!({"version":1})).is_err());
    }

    #[test]
    fn backup_includes_cert_pair_and_warp_and_refuses_symlink() {
        let r = root("backup");
        write(&r, "etc/ddr/.env", b"CORE='xray'\n");
        write(&r, "etc/hysteria/server.crt", b"CRT");
        write(&r, "etc/hysteria/server.key", b"KEY");
        write(&r, "etc/ddr/warp/wgcf-account.toml", b"acct");
        write(&r, "etc/ddr/warp/wgcf-profile.conf", b"PrivateKey=x");
        let dest = r.join("bundle");
        let entries = backup_create(&r, &dest).unwrap();
        for rel in [
            "etc/hysteria/server.crt",
            "etc/hysteria/server.key",
            "etc/ddr/warp/wgcf-account.toml",
            "etc/ddr/warp/wgcf-profile.conf",
        ] {
            assert!(entries.iter().any(|e| e == rel), "{entries:?}");
        }
        // Restore into a fresh root brings them back.
        let r2 = root("restore");
        // Share the trust key so HMAC verifies.
        write(
            &r2,
            BACKUP_KEY_REL,
            &crate::safe_open::read_capped(
                r.join(BACKUP_KEY_REL),
                crate::safe_open::CAP_LARGE_BYTES,
            )
            .unwrap(),
        );
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(r2.join(BACKUP_KEY_REL), fs::Permissions::from_mode(0o600))
                .unwrap();
            // Setgid TMPDIR: the hand-copied key inherits the
            // directory gid and the root verifier (uid=gid=0)
            // refuses it. Pin ownership exactly like the
            // production writer does (chown_root_sidecar is a
            // no-op for non-root test runs).
            chown_root_sidecar(&r2.join(BACKUP_KEY_REL)).unwrap();
        }
        backup_restore(&r2, &dest).unwrap();
        assert_eq!(
            crate::safe_open::read_capped(
                r2.join("etc/hysteria/server.key"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            b"KEY"
        );
        assert_eq!(
            crate::safe_open::read_capped(
                r2.join("etc/ddr/warp/wgcf-profile.conf"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            b"PrivateKey=x"
        );
        assert_eq!(
            restore_owner_user("etc/hysteria/server.key"),
            Some("abox-hysteria")
        );
        // Symlink source refuses the whole backup.
        std::os::unix::fs::symlink("/etc/hostname", r.join("etc/ddr/.lang")).unwrap();
        assert!(backup_create(&r, &r.join("bundle2")).is_err());
        // Symlink bundle member refuses restore staging, even
        // when the target content matches the manifest exactly
        // (ds16: pointing at /etc/hostname let the size/sha256
        // mismatch mask a symlink-following regression -- the
        // verify errored either way).
        let outside = r.join("outside-server.crt");
        fs::write(&outside, b"CRT").unwrap();
        let member = dest.join("etc/hysteria/server.crt");
        fs::remove_file(&member).unwrap();
        std::os::unix::fs::symlink(&outside, &member).unwrap();
        let e = backup_verify_with_root(&r2, &dest).unwrap_err();
        assert!(e.to_string().contains("refusing symlink"), "{e}");
    }

    #[test]
    fn ota_unsigned_tampered_unsequenced_refused() {
        let r = root("ota");
        write(&r, OTA_TARGET_REL, b"old-binary");
        let pkg = r.join("pkg.bin");
        fs::write(&pkg, b"new-binary").unwrap();
        let sha = tx::sha256_hex(b"new-binary");
        // No signature.
        let meta = json!({"version":"2.0.0","seq":5,"expires":9999999999i64,"sha256":sha});
        let e = apply_ota(&r, &pkg, &meta, 1000).unwrap_err();
        assert!(e.to_string().contains("no signature"), "{e}");
        // Tampered/garbage signature.
        let meta = json!({"version":"2.0.0","seq":5,"expires":9999999999i64,"sha256":sha,
            "signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="});
        let e = apply_ota(&r, &pkg, &meta, 1000).unwrap_err();
        assert!(
            e.to_string().contains("signature verification failed"),
            "{e}"
        );
        // seq/expires gates, reached with a validly signed meta
        // under a test-only key (ds16: the former unsigned
        // seq=0/expires=0 meta failed at "no signature" above
        // and never exercised these gates; disabling them left
        // this test green).
        let seed = [7u8; 32];
        let keys = vec![ed25519::SigningKey {
            name: "test".into(),
            pubkey: ed25519::public_key(&seed),
        }];
        let signed = |seq: i64, expires: i64| {
            let mut m = json!({"protocol":"abox-ota-meta-v1","version":"2.0.0",
                "build_epoch":5,"seq":seq,"expires":expires,
                "arch":std::env::consts::ARCH,"sha256":sha,"size":10});
            let sig = ed25519::sign(&seed, &ed25519::ota_meta_signing_bytes(&m).unwrap());
            m["signature"] = json!(ed25519::base64_encode(&sig));
            m
        };
        // Positive control: the same construction passes, so the
        // refusals below are the gates, not a bad signature.
        verify_ota_meta_with_keys(&r, &signed(5, 9999999999), 1000, &keys).unwrap();
        for (seq, expires, want) in [
            (0, 9999999999i64, "seq>0"),
            (5, 0, "expires>0"),
            (5, 999, "expired"),
        ] {
            let e = verify_ota_meta_with_keys(&r, &signed(seq, expires), 1000, &keys).unwrap_err();
            assert!(e.to_string().contains(want), "{e}");
        }
        // Target untouched, legacy script never written.
        assert_eq!(
            crate::safe_open::read_capped(
                r.join(OTA_TARGET_REL),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            b"old-binary"
        );
        assert!(!r.join("etc/ddr/A-Box.sh").exists());
    }

    #[test]
    fn ds117_ota_field_and_pkg_gates_reachable() {
        // Post-signature gates exercised directly: through the
        // compiled-in trust root no test meta can be signed, so
        // expiry/seq/sha branches were previously unreachable.
        let r = root("ota-fields");
        let sha = tx::sha256_hex(b"new-binary");
        let base = |seq: i64, expires: i64, sha: &str| {
            json!({"protocol":"abox-ota-meta-v1","version":"999.0.0",
                   "build_epoch":5,"seq":seq,"expires":expires,
                   "arch":std::env::consts::ARCH,"sha256":sha,"size":10})
        };
        // Valid fields pass.
        let info = verify_ota_meta_fields(&r, &base(5, 9999999999, &sha), 1000).unwrap();
        assert_eq!(info.seq, 5);
        // Expired.
        let e = verify_ota_meta_fields(&r, &base(5, 1, &sha), 1000).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
        // seq<=0 / expires<=0.
        let e = verify_ota_meta_fields(&r, &base(0, 9999999999, &sha), 1000).unwrap_err();
        assert!(e.to_string().contains("seq>0"), "{e}");
        let e = verify_ota_meta_fields(&r, &base(5, 0, &sha), 1000).unwrap_err();
        assert!(e.to_string().contains("expires>0"), "{e}");
        // Malformed sha / wrong arch.
        let e = verify_ota_meta_fields(&r, &base(5, 9999999999, "zz"), 1000).unwrap_err();
        assert!(e.to_string().contains("sha256 malformed"), "{e}");
        let mut m = base(5, 9999999999, &sha);
        m["arch"] = json!("no-such-arch");
        let e = verify_ota_meta_fields(&r, &m, 1000).unwrap_err();
        assert!(e.to_string().contains("arch"), "{e}");
        // Pkg gate: sha mismatch, then replayed seq, then pass.
        let e = ota_pkg_gate(&info, b"tampered").unwrap_err();
        assert!(e.to_string().contains("sha256 mismatch"), "{e}");
        let mut replay = info.clone();
        replay.cur_seq = 5;
        let e = ota_pkg_gate(&replay, b"new-binary").unwrap_err();
        assert!(e.to_string().contains("rollback refused"), "{e}");
        ota_pkg_gate(&info, b"new-binary").unwrap();
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn rollback_restores_ota_version() {
        let r = root("rollback");
        write(&r, OTA_TARGET_REL, b"bad-binary");
        write(&r, "etc/ddr/.ota-seq", b"6\n");
        write(&r, "etc/ddr/.ota-version", b"2.0.0\n");
        write(&r, "etc/ddr/core-history/abox/5/binary", b"good-binary");
        write(&r, "etc/ddr/core-history/abox/5/version", b"1.0.0\n");
        rollback_to_legacy(&r).unwrap();
        assert_eq!(
            crate::safe_open::read_capped(
                r.join(OTA_TARGET_REL),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            b"good-binary"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join("etc/ddr/.ota-version"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap()
            .trim(),
            "1.0.0"
        );
        assert_eq!(
            crate::safe_open::read_capped_string(
                r.join("etc/ddr/.ota-seq"),
                crate::safe_open::CAP_CONFIG_BYTES
            )
            .unwrap()
            .trim(),
            "6"
        );
    }

    #[test]
    fn n27_env_lossless_refuses_newline_and_clears_duplicates() {
        // Duplicate stale key: last-assignment-wins on source must
        // not resurrect the old value over the new one.
        let cur = "CORE='xray'\nUUID='old1'\n# UUID='comment'\nUUID='old2'\nOTHER='keep'\n";
        let out = env_lossless_edit(cur, &[("UUID".into(), "new".into())]);
        assert_eq!(out.matches("UUID=").count(), 2, "{out}"); // new + comment
        assert!(out.contains("UUID='new'"), "{out}");
        assert!(!out.contains("old1") && !out.contains("old2"), "{out}");
        assert!(out.contains("OTHER='keep'"), "{out}");
        // Newline/CR in value: refused, no injected extra key.
        let out = env_lossless_edit(cur, &[("UUID".into(), "x'\nEVIL='pwned".into())]);
        assert!(!out.contains("EVIL"), "{out}");
        assert!(out.contains("UUID='old1'"), "{out}");
        let out = env_lossless_edit("", &[("A".into(), "1\rB=2".into())]);
        assert_eq!(out, "");
        // Bad key names refused; normal append still works.
        let out = env_lossless_edit(
            "",
            &[
                ("BAD-KEY".into(), "v".into()),
                ("9X".into(), "v".into()),
                ("GOOD_KEY".into(), "v".into()),
            ],
        );
        assert_eq!(out, "GOOD_KEY='v'\n");
    }

    #[test]
    fn n27_backup_refuses_directory_symlink_components() {
        // Source tree: etc/ddr is a directory symlink to elsewhere.
        let r = root("n27src");
        let outside = root("n27outside");
        write(&outside, ".env", b"CORE='xray'\n");
        fs::remove_dir_all(r.join("etc/ddr")).unwrap();
        std::os::unix::fs::symlink(&outside, r.join("etc/ddr")).unwrap();
        let dest = r.join("bundle");
        assert!(backup_create(&r, &dest).is_err());
        assert!(!dest.join("manifest.json").exists());
        // Destination tree: pre-planted dest/etc symlink.
        let r2 = root("n27dst");
        write(&r2, "etc/ddr/.env", b"CORE='xray'\n");
        let dest2 = r2.join("bundle");
        fs::create_dir_all(&dest2).unwrap();
        let elsewhere = root("n27elsewhere");
        std::os::unix::fs::symlink(&elsewhere, dest2.join("etc")).unwrap();
        assert!(backup_create(&r2, &dest2).is_err());
        assert!(!elsewhere.join("ddr/.env").exists());
        // Bundle source: src/etc directory symlink on restore.
        let r3 = root("n27ok");
        write(&r3, "etc/ddr/.env", b"CORE='xray'\n");
        let bundle = r3.join("bundle");
        backup_create(&r3, &bundle).unwrap();
        let real_etc = bundle.join("etc-real");
        fs::rename(bundle.join("etc"), &real_etc).unwrap();
        std::os::unix::fs::symlink(&real_etc, bundle.join("etc")).unwrap();
        assert!(backup_verify_with_root(&r3, &bundle).is_err());
        // Arena-A: restore the real etc/ first, so the bundle-dir
        // symlink assertion below is discriminating (previously the
        // inner etc symlink alone made it fail).
        fs::remove_file(bundle.join("etc")).unwrap();
        fs::rename(&real_etc, bundle.join("etc")).unwrap();
        assert!(backup_verify_with_root(&r3, &bundle).is_ok());
        // Symlinked bundle dir itself refuses too.
        let link = r3.join("bundle-link");
        std::os::unix::fs::symlink(&bundle, &link).unwrap();
        assert!(backup_verify_with_root(&r3, &link).is_err());
    }

    #[test]
    fn n27_ota_downgrade_gate_and_history_slots() {
        // Zero-padded equality, real downgrade, unparseable sides.
        assert!(ota_downgrade_gate("1.2.0", "1.2").is_ok());
        assert!(ota_downgrade_gate("1.2", "1.2.0").is_ok());
        assert!(ota_downgrade_gate("v2.0.1", "2.0.0").is_ok());
        assert!(ota_downgrade_gate("1.9.9", "2.0.0").is_err());
        assert!(ota_downgrade_gate("1.0-beta", "0.9").is_err());
        assert!(ota_downgrade_gate("9.9", "current").is_err());
        assert!(ota_downgrade_gate("1.0", "").is_ok());
        // History slots: free, identical reuse, move-aside, refuse.
        let r = root("n27hist");
        assert_eq!(ota_history_slot(&r, 0, 5, b"bin-a", "1.0").unwrap(), 0);
        write(&r, "etc/ddr/core-history/abox/0/binary", b"bin-a");
        write(&r, "etc/ddr/core-history/abox/0/version", b"1.0\n");
        assert_eq!(ota_history_slot(&r, 0, 5, b"bin-a", "1.0").unwrap(), 0);
        // Different generation in slot 0 (seq reset): move to 1,
        // never overwrite slot 0.
        assert_eq!(ota_history_slot(&r, 0, 5, b"bin-b", "2.0").unwrap(), 1);
        write(&r, "etc/ddr/core-history/abox/1/binary", b"bin-c");
        assert_eq!(ota_history_slot(&r, 0, 5, b"bin-b", "2.0").unwrap(), 2);
        // No free slot below the new seq: refuse.
        assert!(ota_history_slot(&r, 0, 2, b"bin-b", "2.0").is_err());
        assert_eq!(
            crate::safe_open::read_capped(
                r.join("etc/ddr/core-history/abox/0/binary"),
                crate::safe_open::CAP_LARGE_BYTES
            )
            .unwrap(),
            b"bin-a"
        );
    }

    #[test]
    fn n30_full_type_name_unified_and_legacy_normalized() {
        // CSV path writes the unified name.
        let e = routing_match_entry("full:exact.example.org");
        assert_eq!(e["type"], json!("domain"));
        // Legacy argo-written state ("domain_full") normalizes to
        // "domain" and its value lands in domains like the CSV path.
        let r = json!({"id":"r1","owner":"custom","action":"direct",
            "match":[{"type":"domain_full","value":"exact.example.org"},
                     {"type":"domain_suffix","value":"example.com"}]});
        let norm = routing_rule_norm(&r, "r9".into(), "custom", 0).unwrap();
        assert_eq!(norm["match"][0]["type"], json!("domain"), "{norm}");
        let domains: Vec<&str> = norm["domains"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(domains.contains(&"exact.example.org"), "{norm}");
        assert!(domains.contains(&"example.com"), "{norm}");
    }
}

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n55_routing_seq_converges_no_dup_r1() {
        let manifest = vec![serde_json::json!({"match":["domain:example.com"],"action":"direct"})];
        let cur = serde_json::json!({"version":1,"rule_seq":0,"rules":[{"id":"r1","owner":"custom","match":["domain:example.org"],"action":"direct"}]});
        let once = routing_state_unified(&cur, &manifest).unwrap();
        let ids: Vec<&str> = once["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "duplicate ids {ids:?}");
        let twice = routing_state_unified(&once, &manifest).unwrap();
        assert_eq!(once, twice, "routing_state_unified must converge");
        let thrice = routing_state_unified(&twice, &manifest).unwrap();
        assert_eq!(twice, thrice);
    }
    #[test]
    fn n55_ota_history_slot_read_error_fails_closed() {
        let d = std::env::temp_dir().join(format!("abox-apply-fixc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("etc/ddr/core-history/abox/3/binary")).unwrap();
        let r = ota_history_slot(&d, 3, 10, b"cur", "0.1.197");
        assert!(
            r.is_err(),
            "directory binary must not read as empty slot: {r:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod ds14_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn root(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds14-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }

    #[test]
    fn ds14_corrupt_state_refused_not_overwritten() {
        let r = root("corrupt-routing");
        write(
            &r,
            "etc/ddr/.routing-state",
            b"{not json, custom rules here",
        );
        let m = json!({"version":1,"policy":{"cn_block":false,
            "rules":[{"match":"example.com","action":"proxy"}]}});
        assert!(
            config_state_files(&r, "policy", &m).is_err(),
            "corrupt routing-state must refuse"
        );
        assert_eq!(
            fs::read(r.join("etc/ddr/.routing-state")).unwrap(),
            b"{not json, custom rules here"
        );
        let r2 = root("corrupt-policy");
        write(&r2, crate::schema::POLICY_REL, b"[1,2");
        assert!(config_state_files(&r2, "policy", &m).is_err());
        let r3 = root("nonobject");
        write(&r3, "etc/ddr/.routing-state", b"[1,2,3]");
        assert!(config_state_files(&r3, "policy", &m).is_err());
        let r4 = root("fresh");
        assert!(config_state_files(&r4, "policy", &m).is_ok());
        for d in [r, r2, r3, r4] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn ds14_empty_rule_id_gets_fallback() {
        let cur = json!({"version":1,"rule_seq":0,"rules":[
            {"id":"","owner":"custom","match":"a.example.com","action":"direct"},
            {"id":"","owner":"custom","match":"b.example.com","action":"direct"}]});
        let out = routing_state_unified(&cur, &[]).unwrap();
        let ids: Vec<&str> = out["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert_eq!(ids.len(), 2, "{out}");
        assert!(
            ids.iter().all(|id| !id.is_empty()),
            "empty id kept: {ids:?}"
        );
        assert_ne!(ids[0], ids[1], "duplicate ids {ids:?}");
    }

    #[test]
    fn ds14_rule_seq_max_no_hang() {
        let cur = json!({"version":1,"rule_seq":u64::MAX,"rules":[
            {"id":"r18446744073709551615","owner":"custom","match":"a.example.com","action":"direct"}]});
        let manifest = vec![json!({"match":"b.example.com","action":"direct"})];
        assert!(routing_state_unified(&cur, &manifest).is_err());
        // r<MAX> still free at rule_seq=MAX: allocates once.
        let cur2 = json!({"version":1,"rule_seq":u64::MAX,"rules":[]});
        let out = routing_state_unified(&cur2, &manifest).unwrap();
        assert_eq!(out["rules"][0]["id"], json!("r18446744073709551615"));
        // No fresh id needed (reusable manifest id): no error.
        let cur3 = json!({"version":1,"rule_seq":u64::MAX,"rules":[
            {"id":"r18446744073709551615","owner":"manifest","match":"b.example.com","action":"direct"}]});
        assert!(routing_state_unified(&cur3, &manifest).is_ok());
    }

    #[test]
    fn ds14_read_regular_under_scoped_to_base() {
        let base = root("scope-base");
        let outside = root("scope-outside");
        write(&outside, "real/file.txt", b"secret");
        symlink(outside.join("real"), outside.join("link")).unwrap();
        assert!(
            read_regular_under(&base, &outside.join("link/file.txt")).is_err(),
            "outside-base path must refuse"
        );
        let escape = base
            .join("../")
            .join(outside.file_name().unwrap().to_str().unwrap().to_string() + "/link/file.txt");
        assert!(
            read_regular_under(&base, &escape).is_err(),
            ".. escape must refuse: {}",
            escape.display()
        );
        write(&base, "etc/ddr/file.txt", b"ok");
        assert_eq!(
            read_regular_under(&base, &base.join("etc/ddr/file.txt")).unwrap(),
            b"ok"
        );
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }

    fn legacy_tarball(dir: &Path, key: &[u8; 32]) -> PathBuf {
        let stage = dir.join("stage");
        write(&stage, "root/etc/ddr/.env", b"CORE='xray'\n");
        let tarball = dir.join("A-Box-backup-test.tar.gz");
        let st = std::process::Command::new("tar")
            .args(["-czf"])
            .arg(&tarball)
            .arg("-C")
            .arg(&stage)
            .arg("root")
            .status()
            .unwrap();
        assert!(st.success(), "tar create failed");
        let bytes = fs::read(&tarball).unwrap();
        for (suffix, hex) in [
            (".sha256", tx::sha256_hex(&bytes)),
            (".hmac", hmac_sha256_hex(key, &bytes)),
        ] {
            let mut p = tarball.as_os_str().to_owned();
            p.push(suffix);
            let p = PathBuf::from(p);
            fs::write(&p, format!("{hex}  A-Box-backup-test.tar.gz\n")).unwrap();
            // Sidecar gate requires no group/other bits.
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
        tarball
    }

    #[test]
    fn ds14_legacy_key_ancestor_symlink_refused() {
        let key = [0xabu8; 32];
        let key_hex = "ab".repeat(32);
        let outside = root("legacy-outside");
        let key_file = outside.join(".backup-hmac.key");
        fs::write(&key_file, format!("{key_hex}\n")).unwrap();
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        let r = root("legacy-root");
        fs::remove_dir_all(r.join("etc/ddr")).unwrap();
        symlink(&outside, r.join("etc/ddr")).unwrap();
        let tarball = legacy_tarball(&outside, &key);
        let got = backup_verified_file(&r, &tarball, "etc/ddr/.env");
        assert!(
            got.is_err(),
            "ancestor-symlinked trust key must refuse, got {got:?}"
        );
        let _ = fs::remove_dir_all(&r);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn ds14_legacy_fifo_and_symlink_src_refused() {
        let key = [0xabu8; 32];
        let r = root("fifo-root");
        write(
            &r,
            BACKUP_KEY_REL,
            format!("{}\n", "ab".repeat(32)).as_bytes(),
        );
        fs::set_permissions(r.join(BACKUP_KEY_REL), fs::Permissions::from_mode(0o600)).unwrap();
        let fifo = r.join("fifo.tar.gz");
        let st = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(st.success());
        assert!(backup_verified_file(&r, &fifo, "etc/ddr/.env").is_err());
        let real = legacy_tarball(&r, &key);
        let link = r.join("link.tar.gz");
        symlink(&real, &link).unwrap();
        assert!(backup_verified_file(&r, &link, "etc/ddr/.env").is_err());
        assert_eq!(
            backup_verified_file(&r, &real, "etc/ddr/.env")
                .unwrap()
                .unwrap(),
            b"CORE='xray'\n"
        );
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod arena_a_tests {
    use super::*;
    use std::path::PathBuf;
    fn troot(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "abox-arena-a-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }
    fn wr(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    #[test]
    fn arena_a_env_read_failure_and_empty_deploy_refused() {
        let r = troot("envfail");
        // .env is a directory: read fails non-NotFound, must not edit empty.
        fs::create_dir_all(r.join("etc/ddr/.env")).unwrap();
        let m = json!({"deploy":{"core":"xray"}});
        assert!(
            apply_config(&r, "deploy", &m).is_err(),
            "env read failure swallowed"
        );
        let r2 = troot("emptydep");
        assert!(apply_config(&r2, "deploy", &json!({"deploy":{}})).is_err());
        assert!(
            !r2.join("etc/ddr/.env").exists(),
            "empty deploy created .env"
        );
        assert!(apply_config(&r2, "deploy", &json!({"deploy":{"unknown":1}})).is_err());
        let _ = fs::remove_dir_all(&r);
        let _ = fs::remove_dir_all(&r2);
    }
    #[test]
    fn arena_a_env_crlf_and_no_trailing_newline_lossless() {
        let cur = "A='1'\r\nB='2'\r\n";
        let out = env_lossless_edit(cur, &[("A".into(), "9".into())]);
        assert_eq!(out, "A='9'\r\nB='2'\r\n");
        let cur2 = "A='1'\nB='2'";
        assert_eq!(
            env_lossless_edit(cur2, &[("A".into(), "9".into())]),
            "A='9'\nB='2'"
        );
        assert_eq!(env_lossless_edit(cur2, &[]), cur2);
        // Append keeps no-trailing-newline style.
        assert_eq!(
            env_lossless_edit(cur2, &[("C".into(), "3".into())]),
            "A='1'\nB='2'\nC='3'"
        );
    }
    #[test]
    fn arena_a_adjacent_key_trailing_slash_and_nonutf8() {
        assert_eq!(
            adjacent_key_path(Path::new("/tmp/bundle/")),
            PathBuf::from("/tmp/bundle.key")
        );
        assert_eq!(
            adjacent_key_path(Path::new("/tmp/bundle")),
            PathBuf::from("/tmp/bundle.key")
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let p = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/bund\xffle"));
            assert!(
                bundle_name_str(&p).is_err(),
                "non-UTF8 bundle name lossy-accepted"
            );
        }
    }
    #[test]
    fn arena_a_manifest_files_type_and_user_dotdot() {
        let r = troot("manifest");
        let src = r.join("bundle");
        fs::create_dir_all(&src).unwrap();
        for bad in [
            json!({"version":4}),
            json!({"version":4,"files":{}}),
            json!({"version":4,"files":[]}),
            json!({"version":4,"files":[{"path":123,"sha256":"x"}]}),
            json!({"version":4,"files":[{"path":"etc/ddr/.env"}]}),
        ] {
            fs::write(src.join("manifest.json"), bad.to_string()).unwrap();
            assert!(
                stage_backup(&src).is_err(),
                "corrupt manifest accepted: {bad}"
            );
        }
        // a..b.json user file: create accepts, restore must too.
        wr(&r, "etc/ddr/users.d/a..b.json", b"{}");
        wr(&r, "etc/ddr/.env", b"CORE='xray'\n");
        let dest = r.join("bundle2");
        backup_create(&r, &dest).unwrap();
        let staged = stage_backup(&dest).unwrap();
        assert!(staged
            .files
            .iter()
            .any(|(p, _)| p == "etc/ddr/users.d/a..b.json"));
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_a_create_limits_match_restore() {
        let r = troot("limits");
        wr(&r, "etc/ddr/.env", b"CORE='xray'\n");
        for i in 0..10_001 {
            wr(&r, &format!("etc/ddr/users.d/u{i}.json"), b"{}");
        }
        assert!(
            backup_create(&r, &r.join("bundle")).is_err(),
            "create over restore file cap"
        );
        assert!(!r.join("bundle/manifest.json").exists());
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_a_history_slot_version_only_not_empty_and_dedup() {
        let r = troot("hist");
        wr(&r, "etc/ddr/core-history/abox/0/version", b"1.0\n");
        // Slot 0 has version but no binary: not free for a different gen.
        assert_eq!(ota_history_slot(&r, 0, 5, b"bin-b", "2.0").unwrap(), 1);
        // Identical generation already retained at slot 3: reuse, no dup.
        wr(&r, "etc/ddr/core-history/abox/3/binary", b"bin-b");
        wr(&r, "etc/ddr/core-history/abox/3/version", b"2.0\n");
        assert_eq!(ota_history_slot(&r, 6, 9, b"bin-b", "2.0").unwrap(), 3);
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_a_rollback_history_read_errors_fail_closed() {
        let r = troot("rbhist");
        wr(&r, "etc/ddr/.ota-seq", b"6\n");
        wr(&r, "etc/ddr/.ota-version", b"2.0.0\n");
        wr(&r, OTA_TARGET_REL, b"bad");
        // history path is a file, not a dir: read_dir error != empty.
        wr(&r, "etc/ddr/core-history/abox", b"not a dir");
        let e = rollback_to_legacy(&r).unwrap_err().to_string();
        assert!(
            !e.contains("no earlier"),
            "history read error as empty: {e}"
        );
        // Empty version file is corrupt, not legacy-missing.
        fs::remove_file(r.join("etc/ddr/core-history/abox")).unwrap();
        wr(&r, "etc/ddr/core-history/abox/5/binary", b"good");
        wr(&r, "etc/ddr/core-history/abox/5/version", b"\n");
        assert!(
            rollback_to_legacy(&r).is_err(),
            "empty gen version conflated with missing"
        );
        // Version path is a directory: unreadable != missing.
        fs::remove_file(r.join("etc/ddr/core-history/abox/5/version")).unwrap();
        fs::create_dir_all(r.join("etc/ddr/core-history/abox/5/version")).unwrap();
        assert!(rollback_to_legacy(&r).is_err());
        let _ = fs::remove_dir_all(&r);
    }
    #[test]
    fn arena_a_restored_core_env_unreadable_fails() {
        assert_eq!(
            restored_core(Ok("CORE='singbox'\n".into())).unwrap(),
            "singbox"
        );
        assert_eq!(
            restored_core(Err(io::Error::from(io::ErrorKind::NotFound))).unwrap(),
            ""
        );
        assert!(restored_core(Err(io::Error::from(io::ErrorKind::PermissionDenied))).is_err());
    }
    #[test]
    fn arena_a_rollback_error_not_discarded() {
        let e = io::Error::other("write failed");
        let combined = err_with_rollback(e, Err(io::Error::other("rollback failed")));
        assert!(
            combined.to_string().contains("rollback failed"),
            "{combined}"
        );
        assert!(combined.to_string().contains("write failed"), "{combined}");
    }
}

#[cfg(test)]
mod ds15_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    fn root(tag: &str) -> PathBuf {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "abox-ds15-{tag}-{}-{n}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(d.join("etc/ddr")).unwrap();
        d
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn read(root: &Path, rel: &str) -> Vec<u8> {
        crate::safe_open::read_capped(root.join(rel), crate::safe_open::CAP_LARGE_BYTES).unwrap()
    }

    #[test]
    fn ds15_rollback_skips_blocked_generation() {
        let r = root("rb-blocked");
        write(&r, OTA_TARGET_REL, b"cur-binary");
        write(&r, "etc/ddr/.ota-seq", b"10\n");
        write(&r, "etc/ddr/core-history/abox/3/binary", b"good-binary");
        write(&r, "etc/ddr/core-history/abox/5/binary", b"bad-binary");
        write(
            &r,
            "etc/ddr/.ota-blocked",
            format!("{}\n", tx::sha256_hex(b"bad-binary")).as_bytes(),
        );
        rollback_to_legacy(&r).unwrap();
        assert_eq!(read(&r, OTA_TARGET_REL), b"good-binary");
        assert_eq!(read(&r, "etc/ddr/.ota-rollback-gen"), b"3\n");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_rollback_corrupt_blocked_fails_closed() {
        let r = root("rb-corrupt");
        write(&r, OTA_TARGET_REL, b"cur-binary");
        write(&r, "etc/ddr/.ota-seq", b"10\n");
        write(&r, "etc/ddr/core-history/abox/3/binary", b"good-binary");
        // Invalid UTF-8: read_capped_string errors; must not be
        // treated as an empty blocklist and overwritten.
        write(&r, "etc/ddr/.ota-blocked", b"\xff\xfe\n");
        assert!(rollback_to_legacy(&r).is_err());
        assert_eq!(read(&r, OTA_TARGET_REL), b"cur-binary");
        assert_eq!(read(&r, "etc/ddr/.ota-blocked"), b"\xff\xfe\n");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_backup_rebuild_refuses_unrelated_dest_files() {
        let r = root("bk-unrelated");
        write(&r, "etc/ddr/.env", b"CORE='xray'\n");
        let dest = r.join("bundle");
        backup_create(&r, &dest).unwrap();
        let manifest_before = read(&dest, "manifest.json");
        write(&dest, "operator-notes.txt", b"keep me");
        write(&r, "etc/ddr/.env", b"CORE='singbox'\n");
        assert!(backup_create(&r, &dest).is_err());
        assert_eq!(read(&dest, "manifest.json"), manifest_before);
        assert_eq!(read(&dest, "operator-notes.txt"), b"keep me");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_backup_rebuild_over_bundle_swaps_cleanly() {
        let r = root("bk-swap");
        write(&r, "etc/ddr/.env", b"CORE='xray'\n");
        let dest = r.join("bundle");
        backup_create(&r, &dest).unwrap();
        write(&r, "etc/ddr/.env", b"CORE='singbox'\n");
        backup_create(&r, &dest).unwrap();
        assert_eq!(read(&dest, "etc/ddr/.env"), b"CORE='singbox'\n");
        assert!(backup_verify_with_root(&r, &dest).is_ok());
        // No staging/old siblings left behind.
        let names: Vec<String> = fs::read_dir(&r)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names
                .iter()
                .any(|n| n.contains(".tmp-") || n.contains(".old-")),
            "{names:?}"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_acme_openrc_missing_periodic_not_installed() {
        let r = root("acme-openrc");
        fs::create_dir_all(r.join("etc/init.d")).unwrap();
        let mut exec = RecordExecutor::new();
        let notes = acme_live_steps(&r, &mut exec, false, true, false).unwrap();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("skipped") || n.contains("absent")),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("periodic installed")),
            "{notes:?}"
        );
        // Present file reports installed.
        write(&r, "etc/periodic/daily/abox-acme-renew", b"#!/bin/sh\n");
        let notes = acme_live_steps(&r, &mut exec, false, true, false).unwrap();
        assert!(
            notes.iter().any(|n| n.contains("periodic installed")),
            "{notes:?}"
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_blocked_and_current_binary_fail_closed() {
        let r = root("failclosed");
        // Missing blocklist = empty; corrupt = error, never empty.
        assert!(ota_blocked_hashes(&r).unwrap().is_empty());
        write(&r, "etc/ddr/.ota-blocked", b"\xff\xfe\n");
        assert!(ota_blocked_hashes(&r).is_err());
        fs::remove_file(r.join("etc/ddr/.ota-blocked")).unwrap();
        fs::create_dir_all(r.join("etc/ddr/.ota-blocked")).unwrap();
        assert!(ota_blocked_hashes(&r).is_err());
        // Missing current binary = None; unreadable (directory
        // at the target path) = error, never a silent skip.
        assert!(ota_current_binary(&r).unwrap().is_none());
        fs::create_dir_all(r.join(OTA_TARGET_REL)).unwrap();
        assert!(ota_current_binary(&r).is_err());
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ds15_verify_strict_refuses_untrusted_v4() {
        let r = root("verify-src");
        write(&r, "etc/ddr/.env", b"CORE='xray'\n");
        let dest = r.join("bundle");
        backup_create(&r, &dest).unwrap();
        // Fresh root: no trust key, no separated recovery key
        // (it lives under r), no adjacent .key.
        let r2 = root("verify-foreign");
        let listed = backup_verify_with_root(&r2, &dest).unwrap();
        assert!(
            listed[0].contains("auth=hmac-present-unverified"),
            "{listed:?}"
        );
        assert!(backup_verify_strict(&r2, &dest).is_err());
        // Adjacent recovery key self-consistently verifies, but
        // strict still refuses until the key is installed/trusted.
        let key = read(&r, &format!("{RECOVERY_KEYS_REL}/bundle.key"));
        let adjacent = {
            let mut p = dest.as_os_str().to_owned();
            p.push(".key");
            std::path::PathBuf::from(p)
        };
        fs::write(&adjacent, &key).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&adjacent, fs::Permissions::from_mode(0o600)).unwrap();
            chown_root_sidecar(&adjacent).unwrap();
        }
        let listed = backup_verify_with_root(&r2, &dest).unwrap();
        assert!(
            listed[0].contains("auth=hmac-recovery-uninstalled"),
            "{listed:?}"
        );
        assert!(backup_verify_strict(&r2, &dest).is_err());
        // The creating root (trust key installed) passes strict.
        assert!(backup_verify_strict(&r, &dest).is_ok());
        let _ = fs::remove_dir_all(&r);
        let _ = fs::remove_dir_all(&r2);
    }

    #[test]
    fn ds15_restored_owner_sandbox_is_none() {
        // Production chown itself needs root=="/" + abox-* accounts
        // (unavailable in unit tests); the sandbox contract is
        // preserve-existing (None), and the mapping stays the
        // core-aware one chown_restored_file used.
        let r = root("owner");
        assert!(restored_owner(&r, "etc/hysteria/server.key", "singbox").is_none());
        assert_eq!(
            restore_owner_user_for_core("etc/hysteria/server.key", "singbox"),
            Some("abox-singbox")
        );
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod neon_v209_ota_dir_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn debian_2775_dir_warns_755_does_not() {
        let d = std::env::temp_dir().join(format!("abox-v209-ota-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("usr/local/bin")).unwrap();
        fs::set_permissions(d.join("usr/local/bin"), fs::Permissions::from_mode(0o2775)).unwrap();
        let w = ota_target_dir_warning(&d).expect("2775 must warn");
        assert!(
            w.contains("2775") || w.contains("group/world-writable"),
            "{w}"
        );
        fs::set_permissions(d.join("usr/local/bin"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ota_target_dir_warning(&d).is_none());
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod sweep_v210_b_apply {
    use super::*;
    #[test]
    fn routing_bad_shapes_refused() {
        assert!(routing_state_unified(&json!({"rules":"foreign"}), &[]).is_err());
        assert!(routing_state_unified(&json!({"rules":["foreign"]}), &[]).is_err());
        assert!(routing_state_unified(&json!({}), &[json!("foreign")]).is_err());
        assert!(
            routing_state_unified(&json!({"rules":[{"match":42,"action":"direct"}]}), &[]).is_err()
        );
        assert!(routing_state_unified(&json!({"presets":"foreign"}), &[]).is_err());
        assert!(routing_state_unified(&json!({"outbounds":"foreign"}), &[]).is_err());
    }
    #[test]
    fn backup_create_empty_root_refused() {
        let root = std::env::temp_dir().join(format!("abox-sweepb-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let dest = root.join("bundle");
        assert!(backup_create(&root, &dest).is_err());
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod v230_tests {
    use super::*;

    #[test]
    fn v230_c10_ota_meta_protocol_epoch_size_gates() {
        let r = std::env::temp_dir().join(format!(
            "abox-v230-ota-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&r).unwrap();
        let sha = tx::sha256_hex(b"new-binary");
        let good = json!({"protocol":"abox-ota-meta-v1","version":"999.0.0",
            "build":"2099-01-01-rust-v999","build_epoch":20990101999i64,
            "seq":20990101999i64,"expires":9999999999i64,
            "arch":std::env::consts::ARCH,"sha256":sha,"size":10});
        let info = verify_ota_meta_fields(&r, &good, 1000).unwrap();
        ota_pkg_gate(&info, b"new-binary").unwrap();
        // Wrong/missing protocol refused (offline path parity).
        for bad in [json!({"protocol":"other-v9"}), json!({})] {
            let mut m = good.clone();
            if bad.get("protocol").is_some() {
                m["protocol"] = bad["protocol"].clone();
            } else {
                m.as_object_mut().unwrap().remove("protocol");
            }
            let e = verify_ota_meta_fields(&r, &m, 1000).unwrap_err();
            assert!(e.to_string().contains("protocol"), "{e}");
        }
        // Missing/non-positive build_epoch refused.
        for v in [json!(0), json!(-1), json!("20990101999")] {
            let mut m = good.clone();
            m["build_epoch"] = v;
            assert!(verify_ota_meta_fields(&r, &m, 1000).is_err());
        }
        let mut m = good.clone();
        m.as_object_mut().unwrap().remove("build_epoch");
        assert!(verify_ota_meta_fields(&r, &m, 1000).is_err());
        // Size: required, <=64MiB, and must equal package length.
        let mut m = good.clone();
        m.as_object_mut().unwrap().remove("size");
        assert!(verify_ota_meta_fields(&r, &m, 1000).is_err());
        let mut m = good.clone();
        m["size"] = json!(64 * 1024 * 1024 + 1);
        assert!(verify_ota_meta_fields(&r, &m, 1000).is_err());
        let mut m = good.clone();
        m["size"] = json!(11);
        let info = verify_ota_meta_fields(&r, &m, 1000).unwrap();
        let e = ota_pkg_gate(&info, b"new-binary").unwrap_err();
        assert!(e.to_string().contains("size"), "{e}");
        let _ = std::fs::remove_dir_all(&r);
    }
}
