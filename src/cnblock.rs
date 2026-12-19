//! Phase5B mainland-blacklist engine (Bash 15-fusion semantics).
//!
//! Policy truth = etc/ddr/.cn-block-policy.json (schema.rs). Every
//! core artifact derives from the same Loyalsoldier geoip/geosite
//! .dat pair:
//! - Xray: private CIDRs -> (head rules) -> exact whitelist (full:)
//!   -> geosite:cn -> geoip:cn [-> HK/TW/MO], domainStrategy IPOnDemand
//! - sing-box: private -> whitelist -> local rule-set abox-cn
//!   [-> abox-hktwmo], derived JSON rule-sets in etc/ddr/cn-block/
//! - Hysteria2: acl inline direct(whitelist)/reject(geosite:cn)/
//!   reject(geoip:cn) pointing at the same .dat files
//! - shadowsocks-rust: ss-cn.acl exported from the .dat pair
//!   (CIDRs + domain rules; one tier weaker, no whitelist exemption)
//!
//! Inject/strip are idempotent: disabling restores the pre-inject
//! rule list exactly (segment shapes match Bash cn_seg/is_wl_rule).

use crate::cn_whitelist::{CN_PACKS, WHITELIST_ESSENTIAL, WHITELIST_SUGGESTED};
use crate::schema;
use crate::tx;
use serde_json::{json, Value};
use std::collections::BTreeSet;
#[cfg(test)]
use std::fs;
use std::io;
use std::path::Path;

pub const PRIVATE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];
/// sing-box private segment excludes loopback (handled by head rule).
const SB_PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
];

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// Effective exact-match whitelist under policy (Bash
/// cn_effective_whitelist): off = none, essential = 60,
/// full = essential+suggested+enabled optional packs.
pub fn effective_whitelist(policy: &Value) -> Vec<String> {
    match schema::whitelist_tier(policy) {
        "off" => Vec::new(),
        "essential" => WHITELIST_ESSENTIAL.iter().map(|s| s.to_string()).collect(),
        _ => {
            let mut out: Vec<String> = WHITELIST_ESSENTIAL
                .iter()
                .chain(WHITELIST_SUGGESTED.iter())
                .map(|s| s.to_string())
                .collect();
            let enabled: Vec<&str> = policy
                .get("optional_packs")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            for (name, domains) in CN_PACKS {
                if enabled.contains(name) {
                    out.extend(domains.iter().map(|s| s.to_string()));
                }
            }
            out
        }
    }
}

/// Every domain any whitelist variant may contain (strip universe).
fn whitelist_universe() -> BTreeSet<&'static str> {
    let mut s: BTreeSet<&'static str> = WHITELIST_ESSENTIAL
        .iter()
        .chain(WHITELIST_SUGGESTED.iter())
        .collect();
    for (_, domains) in CN_PACKS {
        s.extend(domains.iter());
    }
    s
}

// --------------------------------------------------------------- Xray

fn xray_segment() -> Vec<Value> {
    vec![
        json!({"type":"field","ip":PRIVATE_CIDRS,"outboundTag":"block"}),
        json!({"type":"field","domain":["geosite:cn"],"outboundTag":"block"}),
        json!({"type":"field","ip":["geoip:cn"],"outboundTag":"block"}),
        json!({"type":"field","domain":["domain:hk","domain:tw","domain:mo"],"outboundTag":"block"}),
        json!({"type":"field","ip":["geoip:hk","geoip:tw","geoip:mo"],"outboundTag":"block"}),
    ]
}

fn is_xray_wl_rule(r: &Value, universe: &BTreeSet<&str>) -> bool {
    if r.get("type").and_then(|v| v.as_str()) != Some("field")
        || r.get("outboundTag").and_then(|v| v.as_str()) != Some("direct")
    {
        return false;
    }
    let Some(obj) = r.as_object() else {
        return false;
    };
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    if keys != ["domain", "outboundTag", "type"] {
        return false;
    }
    let Some(domains) = r.get("domain").and_then(|v| v.as_array()) else {
        return false;
    };
    !domains.is_empty()
        && domains.iter().all(|d| {
            d.as_str()
                .and_then(|s| s.strip_prefix("full:"))
                .map(|d| universe.contains(d))
                .unwrap_or(false)
        })
}

fn is_xray_head(r: &Value) -> bool {
    *r == json!({"type":"field","ip":["127.0.0.0/8","::1/128"],"outboundTag":"block"})
        || (r.get("inboundTag").is_some() && r.get("outboundTag") == r.pointer("/inboundTag/0"))
}
fn is_xray_bittorrent_head(r: &Value) -> bool {
    *r == json!({"type":"field","protocol":["bittorrent"],"outboundTag":"block"})
        || *r == json!({"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"})
}

/// Inject (on=true) or strip (on=false) the CN segment in an Xray
/// config value. Pure function; caller persists.
pub fn inject_xray(cfg: &mut Value, on: bool, policy: &Value) -> io::Result<()> {
    if !cfg.is_object() {
        return Err(invalid("xray config must be an object"));
    }
    let seg = xray_segment();
    let universe = whitelist_universe();
    if cfg.get("routing").map(|r| !r.is_object()).unwrap_or(true) {
        cfg["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[]});
    }
    let rules = cfg
        .pointer("/routing/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let rest: Vec<Value> = rules
        .into_iter()
        .filter(|r| !seg.contains(r) && !is_xray_wl_rule(r, &universe))
        .collect();
    if !on {
        cfg["routing"]["rules"] = json!(rest);
        return Ok(());
    }
    let wl = effective_whitelist(policy);
    let hktwmo = schema::policy_bool(policy, "block_hktwmo", false);
    let priv_at = rest
        .iter()
        .position(|r| !is_xray_head(r))
        .unwrap_or(rest.len());
    let head_len = rest[priv_at..]
        .iter()
        .position(|r| !is_xray_bittorrent_head(r))
        .unwrap_or(rest.len() - priv_at);
    let mut out: Vec<Value> = rest[..priv_at].to_vec();
    out.push(seg[0].clone());
    out.extend(rest[priv_at..priv_at + head_len].iter().cloned());
    if !wl.is_empty() {
        out.push(json!({"type":"field",
            "domain": wl.iter().map(|d| format!("full:{d}")).collect::<Vec<_>>(),
            "outboundTag":"direct"}));
    }
    out.push(seg[1].clone());
    out.push(seg[2].clone());
    if hktwmo {
        out.push(seg[3].clone());
        out.push(seg[4].clone());
    }
    out.extend(rest[priv_at + head_len..].iter().cloned());
    cfg["routing"]["rules"] = json!(out);
    cfg["routing"]["domainStrategy"] = json!("IPOnDemand");
    ensure_outbound(
        cfg,
        "direct",
        json!({"protocol":"freedom","tag":"direct"}),
        true,
    );
    ensure_outbound(
        cfg,
        "block",
        json!({"protocol":"blackhole","tag":"block"}),
        false,
    );
    Ok(())
}

fn ensure_outbound(cfg: &mut Value, tag: &str, entry: Value, front: bool) {
    let mut outs = cfg
        .get("outbounds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if outs
        .iter()
        .any(|o| o.get("tag").and_then(|v| v.as_str()) == Some(tag))
    {
        return;
    }
    if front {
        outs.insert(0, entry);
    } else {
        outs.push(entry);
    }
    cfg["outbounds"] = json!(outs);
}

// ----------------------------------------------------------- sing-box

fn sb_segment() -> Vec<Value> {
    vec![
        json!({"ip_cidr":SB_PRIVATE_CIDRS,"action":"reject"}),
        json!({"rule_set":["abox-cn"],"action":"reject"}),
        json!({"rule_set":["abox-hktwmo"],"action":"reject"}),
    ]
}

fn is_sb_wl_rule(r: &Value, universe: &BTreeSet<&str>) -> bool {
    if r.get("outbound").and_then(|v| v.as_str()) != Some("direct") {
        return false;
    }
    let Some(obj) = r.as_object() else {
        return false;
    };
    let mut keys: Vec<&str> = obj.keys().map(|s| s.as_str()).collect();
    keys.sort();
    if keys != ["domain", "outbound"] {
        return false;
    }
    let Some(domains) = r.get("domain").and_then(|v| v.as_array()) else {
        return false;
    };
    !domains.is_empty()
        && domains
            .iter()
            .all(|d| d.as_str().map(|s| universe.contains(s)).unwrap_or(false))
}

pub fn inject_singbox(
    cfg: &mut Value,
    on: bool,
    policy: &Value,
    cn_dir_logical: &str,
) -> io::Result<()> {
    if !cfg.is_object() {
        return Err(invalid("sing-box config must be an object"));
    }
    let seg = sb_segment();
    let universe = whitelist_universe();
    if cfg.get("route").map(|r| !r.is_object()).unwrap_or(true) {
        cfg["route"] = json!({});
    }
    let rules = cfg
        .pointer("/route/rules")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let rest: Vec<Value> = rules
        .into_iter()
        .filter(|r| !seg.contains(r) && !is_sb_wl_rule(r, &universe))
        .collect();
    let rs_rest: Vec<Value> = cfg
        .pointer("/route/rule_set")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter(|r| {
                    !matches!(
                        r.get("tag").and_then(|v| v.as_str()),
                        Some("abox-cn" | "abox-hktwmo")
                    )
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if !on {
        cfg["route"]["rules"] = json!(rest);
        if rs_rest.is_empty() {
            if let Some(route) = cfg["route"].as_object_mut() {
                route.remove("rule_set");
            }
        } else {
            cfg["route"]["rule_set"] = json!(rs_rest);
        }
        return Ok(());
    }
    let wl = effective_whitelist(policy);
    let hktwmo = schema::policy_bool(policy, "block_hktwmo", false);
    let is_head = |r: &Value| {
        *r == json!({"network":["tcp"],"action":"sniff"})
            || *r == json!({"action":"resolve"})
            || *r == json!({"ip_cidr":["127.0.0.0/8","::1/128"],"action":"reject"})
    };
    let priv_at = rest.iter().position(|r| !is_head(r)).unwrap_or(rest.len());
    let head_len = rest[priv_at..]
        .iter()
        .position(|r| *r != json!({"protocol":"bittorrent","action":"reject"}))
        .unwrap_or(rest.len() - priv_at);
    let mut out: Vec<Value> = rest[..priv_at].to_vec();
    out.push(seg[0].clone());
    out.extend(rest[priv_at..priv_at + head_len].iter().cloned());
    if !wl.is_empty() {
        out.push(json!({"domain": wl, "outbound": "direct"}));
    }
    out.push(seg[1].clone());
    if hktwmo {
        out.push(seg[2].clone());
    }
    out.extend(rest[priv_at + head_len..].iter().cloned());
    cfg["route"]["rules"] = json!(out);
    let mut rs = rs_rest;
    rs.push(json!({"type":"local","tag":"abox-cn","format":"source",
                   "path": format!("{cn_dir_logical}/abox-cn.json")}));
    if hktwmo {
        rs.push(json!({"type":"local","tag":"abox-hktwmo","format":"source",
                       "path": format!("{cn_dir_logical}/abox-hktwmo.json")}));
    }
    cfg["route"]["rule_set"] = json!(rs);
    ensure_outbound(cfg, "direct", json!({"type":"direct","tag":"direct"}), true);
    Ok(())
}

// ------------------------------------------------------------ Hysteria

const HY2_ACL_BEGIN: &str = "# A-Box cn-block begin (managed)\n";
const HY2_ACL_END: &str = "# A-Box cn-block end\n";

/// Hysteria2 acl block (yaml fragment) under policy.
pub fn hy2_acl_yaml(policy: &Value) -> String {
    let mut out = String::from(HY2_ACL_BEGIN);
    // Geo databases are pinned to the shared Loyalsoldier pair
    // (N-04): without explicit paths Hysteria auto-downloads its
    // own databases into the working directory (systemd cwd=/,
    // unwritable for abox-hysteria -> ACL load failure, or a
    // divergent dataset when writable).
    out.push_str(
        "acl:\n  geoip: /usr/local/share/xray/geoip.dat\n  \
         geosite: /usr/local/share/xray/geosite.dat\n  inline:\n",
    );
    // Private/loopback/link-local reject FIRST (N-04): a Hy2
    // client must never reach loopback, LAN, or cloud metadata
    // (169.254.169.254) through the proxy, whitelist or not.
    for cidr in PRIVATE_CIDRS {
        out.push_str(&format!("    - reject({cidr})\n"));
    }
    for d in effective_whitelist(policy) {
        out.push_str(&format!("    - direct(full:{d})\n"));
    }
    out.push_str("    - reject(geosite:cn)\n    - reject(geoip:cn)\n");
    if schema::policy_bool(policy, "block_hktwmo", false) {
        out.push_str("    - reject(suffix:hk)\n    - reject(suffix:tw)\n    - reject(suffix:mo)\n");
        out.push_str("    - reject(geoip:hk)\n    - reject(geoip:tw)\n    - reject(geoip:mo)\n");
    }
    out.push_str("    - direct(all)\n");
    out.push_str(HY2_ACL_END);
    out
}

/// Inject/strip the managed acl block in a hysteria config.yaml text.
/// A pre-existing unmanaged `acl:` section is never touched: inject
/// refuses (caller must resolve), strip only removes our block.
pub fn inject_hy2_yaml(text: &str, on: bool, policy: &Value) -> io::Result<String> {
    let stripped = strip_hy2_block(text);
    if !on {
        return Ok(stripped);
    }
    if stripped.lines().any(|l| l.starts_with("acl:")) {
        return Err(invalid(
            "hysteria config has unmanaged acl: section; refusing to inject cn-block",
        ));
    }
    let mut out = stripped;
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&hy2_acl_yaml(policy));
    Ok(out)
}

/// Is this top-level `acl:` block one of ours (any marker vintage)?
/// Bash wrote `acl: file: /etc/hysteria/abox-cn.acl`; older Rust
/// wrote an unmarked inline block; a truncated managed block may
/// have lost its end marker. All must strip cleanly or sync would
/// duplicate the `acl:` key / refuse forever. A genuinely unmanaged
/// acl (entries outside the cn-block shape) is left alone so the
/// caller can refuse.
fn acl_block_is_managed(block: &str) -> bool {
    if block.contains("/etc/hysteria/abox-cn.acl") {
        return true;
    }
    let universe = whitelist_universe();
    let mut saw_cn_reject = false;
    let mut saw_entry = false;
    for line in block.lines() {
        let t = line.trim();
        let Some(entry) = t.strip_prefix("- ") else {
            continue;
        };
        saw_entry = true;
        let entry = entry.trim();
        if entry == "direct(all)"
            || PRIVATE_CIDRS
                .iter()
                .any(|c| entry == format!("reject({c})"))
        {
            continue;
        }
        if matches!(
            entry,
            "reject(geosite:cn)"
                | "reject(geoip:cn)"
                | "reject(geoip:hk)"
                | "reject(geoip:tw)"
                | "reject(geoip:mo)"
                | "reject(suffix:hk)"
                | "reject(suffix:tw)"
                | "reject(suffix:mo)"
        ) {
            if entry.contains(":cn)") {
                saw_cn_reject = true;
            }
            continue;
        }
        if let Some(d) = entry
            .strip_prefix("direct(full:")
            .and_then(|x| x.strip_suffix(')'))
        {
            if universe.contains(d) {
                continue;
            }
        }
        return false;
    }
    saw_entry && saw_cn_reject
}

/// Remove every managed acl block (marked, truncated-marked,
/// Bash file-form, or unmarked cn-shaped inline), preserving the
/// rest of the config byte-for-byte.
fn strip_hy2_block(text: &str) -> String {
    let mut out = text.to_string();
    // Complete marked blocks first.
    while let Some(start) = out.find(HY2_ACL_BEGIN) {
        match out[start..].find(HY2_ACL_END) {
            Some(end_rel) => {
                let end = start + end_rel + HY2_ACL_END.len();
                out = format!("{}{}", &out[..start], &out[end..]);
            }
            None => {
                // Truncated marker: drop the marker line; the acl
                // block below is judged by shape next.
                let line_end = out[start..]
                    .find('\n')
                    .map(|i| start + i + 1)
                    .unwrap_or(out.len());
                out = format!("{}{}", &out[..start], &out[line_end..]);
            }
        }
    }
    // Unmarked managed acl: blocks (Bash file-form / old inline).
    loop {
        let lines: Vec<&str> = out.split_inclusive('\n').collect();
        let mut removed = false;
        let mut i = 0;
        while i < lines.len() {
            if lines[i].starts_with("acl:") {
                let mut j = i + 1;
                while j < lines.len()
                    && (lines[j].starts_with([' ', '\t']) || lines[j].trim().is_empty())
                {
                    j += 1;
                }
                let block: String = lines[i..j].concat();
                if acl_block_is_managed(&block) {
                    out = lines[..i].concat() + &lines[j..].concat();
                    removed = true;
                    break;
                }
            }
            i += 1;
        }
        if !removed {
            return out;
        }
    }
}

// ------------------------------------------------- .dat derivation

/// Parsed Loyalsoldier sets for one country code.
#[derive(Debug, Default)]
pub struct GeoSets {
    pub suffix: BTreeSet<String>,
    pub full: BTreeSet<String>,
    pub keyword: BTreeSet<String>,
    pub regex: BTreeSet<String>,
    pub cidrs: BTreeSet<String>,
    /// Entries dropped by audit19 D5 value validation.
    pub dropped: usize,
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        // 10th byte (shift 63) may only contribute bit 63; a larger
        // payload would overflow u64 and wrap to a small value.
        if shift == 63 && (b & 0x7f) > 1 {
            return None;
        }
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Iterate protobuf fields: (field_no, wire_type, payload slice).
/// N-29: strict -- a truncated/corrupt .dat is an error, never a
/// silently smaller blocklist.
fn fields(data: &[u8]) -> io::Result<Vec<(u64, u64, &[u8])>> {
    fn bad() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "geo .dat: truncated/corrupt protobuf",
        )
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos).ok_or_else(bad)?;
        let (no, wire) = (tag >> 3, tag & 7);
        if no == 0 {
            return Err(bad());
        }
        match wire {
            0 => {
                let start = pos;
                read_varint(data, &mut pos).ok_or_else(bad)?;
                out.push((no, wire, &data[start..pos]));
            }
            2 => {
                let len = read_varint(data, &mut pos).ok_or_else(bad)?;
                let len = usize::try_from(len).map_err(|_| bad())?;
                let end = pos.checked_add(len).ok_or_else(bad)?;
                if end > data.len() {
                    return Err(bad());
                }
                out.push((no, wire, &data[pos..end]));
                pos = end;
            }
            5 => {
                let end = pos.checked_add(4).ok_or_else(bad)?;
                if end > data.len() {
                    return Err(bad());
                }
                out.push((no, wire, &data[pos..end]));
                pos = end;
            }
            1 => {
                let end = pos.checked_add(8).ok_or_else(bad)?;
                if end > data.len() {
                    return Err(bad());
                }
                out.push((no, wire, &data[pos..end]));
                pos = end;
            }
            _ => return Err(bad()),
        }
    }
    Ok(out)
}

fn varint_value(payload: &[u8]) -> u64 {
    let mut pos = 0;
    read_varint(payload, &mut pos).unwrap_or(0)
}

/// Parse geosite.dat (GeoSiteList) for `code` (e.g. "CN").
/// Domain types: 0 keyword, 1 regex, 2 suffix(domain), 3 full.
pub fn parse_geosite(data: &[u8], code: &str) -> io::Result<GeoSets> {
    let mut sets = GeoSets::default();
    for (no, wire, entry) in fields(data)? {
        if no != 1 || wire != 2 {
            continue;
        }
        let mut entry_code = String::new();
        let mut domains: Vec<(u64, String)> = Vec::new();
        for (fno, fwire, payload) in fields(entry)? {
            match (fno, fwire) {
                (1, 2) => entry_code = String::from_utf8_lossy(payload).into_owned(),
                (2, 2) => {
                    let (mut ty, mut val) = (0u64, String::new());
                    for (dno, dwire, dp) in fields(payload)? {
                        match (dno, dwire) {
                            (1, 0) => ty = varint_value(dp),
                            (2, 2) => val = String::from_utf8_lossy(dp).into_owned(),
                            _ => {}
                        }
                    }
                    if !val.is_empty() {
                        domains.push((ty, val.to_ascii_lowercase()));
                    }
                }
                _ => {}
            }
        }
        if entry_code.eq_ignore_ascii_case(code) {
            for (ty, val) in domains {
                // audit19 D5: values land line-wise in the SS ACL
                // / full.txt; an unvalidated newline injected
                // arbitrary ACL lines. Suffix/full must be domain
                // shaped (single label allowed: hk/tw/mo),
                // keyword/regex must at least be control-free.
                // Dropped entries are counted, never silent.
                let ok = match ty {
                    0 | 1 => !val.chars().any(|c| c.is_control()),
                    2 | 3 => crate::domain::valid_domain(&val, crate::domain::STATE_SHAPE),
                    _ => false,
                };
                if !ok {
                    if ty <= 3 {
                        sets.dropped += 1;
                    }
                    continue;
                }
                match ty {
                    0 => sets.keyword.insert(val),
                    1 => sets.regex.insert(val),
                    2 => sets.suffix.insert(val),
                    3 => sets.full.insert(val),
                    _ => false,
                };
            }
        }
    }
    Ok(sets)
}

/// Parse geoip.dat (GeoIPList) for `code`: CIDR strings.
pub fn parse_geoip(data: &[u8], code: &str) -> io::Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for (no, wire, entry) in fields(data)? {
        if no != 1 || wire != 2 {
            continue;
        }
        let mut entry_code = String::new();
        let mut cidrs: Vec<(Vec<u8>, u64)> = Vec::new();
        for (fno, fwire, payload) in fields(entry)? {
            match (fno, fwire) {
                (1, 2) => entry_code = String::from_utf8_lossy(payload).into_owned(),
                (2, 2) => {
                    let (mut ip, mut prefix) = (Vec::new(), 0u64);
                    for (cno, cwire, cp) in fields(payload)? {
                        match (cno, cwire) {
                            (1, 2) => ip = cp.to_vec(),
                            (2, 0) => prefix = varint_value(cp),
                            _ => {}
                        }
                    }
                    if !ip.is_empty() {
                        cidrs.push((ip, prefix));
                    }
                }
                _ => {}
            }
        }
        if entry_code.eq_ignore_ascii_case(code) {
            for (ip, prefix) in cidrs {
                // Prefix must fit the address family; a wrapped or
                // hostile prefix is not a CIDR.
                if prefix > (ip.len() as u64) * 8 {
                    continue;
                }
                let addr = if ip.len() == 4 {
                    std::net::IpAddr::from([ip[0], ip[1], ip[2], ip[3]]).to_string()
                } else if ip.len() == 16 {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&ip);
                    std::net::IpAddr::from(b).to_string()
                } else {
                    continue;
                };
                out.insert(format!("{addr}/{prefix}"));
            }
        }
    }
    Ok(out)
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if ".+*?()|[]{}^$#&-~\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// shadowsocks-rust ACL text (Bash write_ss_acl shape).
pub fn ss_acl_text(
    sets: &GeoSets,
    extra_cidrs: &BTreeSet<String>,
    extra_suffixes: &[&str],
) -> String {
    let mut out = String::from(
        "# Managed by A-Box: mainland block, derived from Loyalsoldier geoip/geosite.dat\n\
         [accept_all]\n[outbound_block_list]\n",
    );
    for c in PRIVATE_CIDRS {
        out.push_str(c);
        out.push('\n');
    }
    for c in &sets.cidrs {
        out.push_str(c);
        out.push('\n');
    }
    for c in extra_cidrs {
        out.push_str(c);
        out.push('\n');
    }
    for d in &sets.suffix {
        out.push_str(&format!("||{d}\n"));
    }
    for d in &sets.full {
        out.push_str(&format!("|{d}\n"));
    }
    for d in &sets.keyword {
        out.push_str(&format!(".*{}.*\n", regex_escape(d)));
    }
    for r in &sets.regex {
        out.push_str(r);
        out.push('\n');
    }
    for d in extra_suffixes {
        out.push_str(&format!("||{d}\n"));
    }
    out
}

/// APNIC delegated-stats CN allocations as CIDRs
/// (`apnic|CN|ipv4|1.0.1.0|256|date|allocated`,
/// `apnic|CN|ipv6|2001:200::|32|date|allocated`). IPv4 value is
/// an address count, decomposed into exact CIDRs; IPv6 value
/// is the prefix length. Malformed lines are skipped, never
/// guessed.
pub fn parse_apnic_delegated(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.trim().split('|').collect();
        if f.len() < 7 || f[1] != "CN" {
            continue;
        }
        match f[2] {
            "ipv4" => {
                let Ok(start) = f[3].parse::<std::net::Ipv4Addr>() else {
                    continue;
                };
                let Ok(count) = f[4].parse::<u64>() else {
                    continue;
                };
                // audit19 D4: start+count past 2^32 wrapped into
                // bogus low CIDRs, and an astronomical count made
                // the decomposition loop hang / exhaust memory.
                // Malformed lines are skipped, never guessed.
                if count == 0 || u32::from(start) as u64 + count > (1u64 << 32) {
                    continue;
                }
                let mut addr = u32::from(start) as u64;
                let mut remaining = count;
                while remaining > 0 {
                    // Largest aligned block at addr fitting remaining.
                    let align = if addr == 0 {
                        1u64 << 32
                    } else {
                        addr & addr.wrapping_neg()
                    };
                    let mut size = align.min(1u64 << 32);
                    while size > remaining {
                        size >>= 1;
                    }
                    let prefix = 32 - size.trailing_zeros();
                    out.insert(format!(
                        "{}/{prefix}",
                        std::net::Ipv4Addr::from(addr as u32)
                    ));
                    addr += size;
                    remaining -= size;
                }
            }
            "ipv6" => {
                let Ok(addr) = f[3].parse::<std::net::Ipv6Addr>() else {
                    continue;
                };
                let Ok(prefix) = f[4].parse::<u32>() else {
                    continue;
                };
                if prefix <= 128 {
                    // Mask host bits: a non-network address is
                    // not the CIDR it claims to be.
                    let masked = if prefix == 0 {
                        0
                    } else {
                        u128::from(addr) & (u128::MAX << (128 - prefix))
                    };
                    out.insert(format!("{}/{prefix}", std::net::Ipv6Addr::from(masked)));
                }
            }
            _ => {}
        }
    }
    out
}

/// The derived artifact file set (rel, bytes), without writing:
/// etc/ddr/cn-block/{abox-cn.json,abox-hktwmo.json,ss-cn.acl,
/// ss-cn-hktwmo.acl,full.txt}. Callers that need atomicity fold
/// these into their own Tx (do_apply); derive_artifacts writes them.
pub type DerivedFiles = Vec<(String, Vec<u8>)>;

pub fn derived_files(root: &Path, geo_dir_rel: &str) -> io::Result<(DerivedFiles, String)> {
    let geosite = crate::safe_open::read_capped(
        root.join(geo_dir_rel).join("geosite.dat"),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("geosite.dat unreadable: {e}")))?;
    let geoip = crate::safe_open::read_capped(
        root.join(geo_dir_rel).join("geoip.dat"),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("geoip.dat unreadable: {e}")))?;
    let mut cn = parse_geosite(&geosite, "CN")?;
    cn.cidrs = parse_geoip(&geoip, "CN")?;
    // N-24: ip_merge_apnic actually merges. When the policy
    // switch is on and an APNIC delegated-stats file sits in
    // the geo dir, its CN allocations union into the derived
    // CIDR set; absent file is reported, not silently claimed.
    let policy = schema::load_policy(root);
    let ip_merge = schema::policy_bool(&policy, "ip_merge_apnic", true);
    let mut apnic_note = "apnic=off".to_string();
    if ip_merge {
        let apnic_path = root.join(geo_dir_rel).join("delegated-apnic-latest");
        match crate::safe_open::read_capped_string(&apnic_path, crate::safe_open::CAP_LARGE_BYTES) {
            Ok(text) => {
                let extra = parse_apnic_delegated(&text);
                let before = cn.cidrs.len();
                cn.cidrs.extend(extra);
                apnic_note = format!("apnic_cidr=+{}", cn.cidrs.len() - before);
            }
            Err(_) => apnic_note = "apnic=absent".to_string(),
        }
    }
    // N-29: either side empty = broken pair, refuse (was &&).
    if cn.suffix.is_empty() || cn.cidrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "geosite/geoip CN sets empty; refusing to derive empty blocklist",
        ));
    }
    let mut hktwmo_cidrs = BTreeSet::new();
    for code in ["HK", "TW", "MO"] {
        hktwmo_cidrs.extend(parse_geoip(&geoip, code)?);
    }
    let mut rule = json!({
        "domain_suffix": cn.suffix.iter().collect::<Vec<_>>(),
        "domain": cn.full.iter().collect::<Vec<_>>(),
        "ip_cidr": cn.cidrs.iter().collect::<Vec<_>>(),
    });
    if !cn.keyword.is_empty() {
        rule["domain_keyword"] = json!(cn.keyword.iter().collect::<Vec<_>>());
    }
    if !cn.regex.is_empty() {
        rule["domain_regex"] = json!(cn.regex.iter().collect::<Vec<_>>());
    }
    let dir = "etc/ddr/cn-block";
    let files: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{dir}/abox-cn.json"),
            format!("{}\n", json!({"version":1,"rules":[rule]})).into_bytes(),
        ),
        (
            format!("{dir}/abox-hktwmo.json"),
            format!(
                "{}\n",
                json!({"version":1,"rules":[{"domain_suffix":["hk","tw","mo"],
                    "ip_cidr": hktwmo_cidrs.iter().collect::<Vec<_>>()} ]})
            )
            .into_bytes(),
        ),
        (
            format!("{dir}/ss-cn.acl"),
            ss_acl_text(&cn, &BTreeSet::new(), &[]).into_bytes(),
        ),
        (
            format!("{dir}/ss-cn-hktwmo.acl"),
            ss_acl_text(&cn, &hktwmo_cidrs, &["hk", "tw", "mo"]).into_bytes(),
        ),
        (
            format!("{dir}/full.txt"),
            format!(
                "{}\n",
                cn.full.iter().cloned().collect::<Vec<_>>().join("\n")
            )
            .into_bytes(),
        ),
    ];
    let summary = format!(
        "derived suffix={} full={} keyword={} regex={} cidr={} hktwmo_cidr={} dropped={} {apnic_note}",
        cn.suffix.len(),
        cn.full.len(),
        cn.keyword.len(),
        cn.regex.len(),
        cn.cidrs.len(),
        hktwmo_cidrs.len(),
        cn.dropped
    );
    Ok((files, summary))
}

/// Derive + write cn-block artifacts and record cn-block family
/// ownership, so uninstall/verify can prove the artifacts are ours.
pub fn derive_artifacts(root: &Path, geo_dir_rel: &str) -> io::Result<Vec<String>> {
    let (files, summary) = derived_files(root, geo_dir_rel)?;
    // H-15: etc/ddr 0711 traverse-only + cn-block 0755 exact, so
    // abox-* cores can always read the rule files (a 077 umask
    // must not lock them out) and nobody lists etc/ddr.
    crate::safe_open::ensure_state_dir(root)?;
    crate::safe_open::ensure_dir_mode(
        root,
        "etc/ddr/cn-block",
        &crate::safe_open::EnsureDir {
            mode: 0o755,
            chmod_existing: true,
            chown_root: true,
        },
    )?;
    let mut changed = Vec::new();
    for (rel, data) in &files {
        tx::atomic_write(&root.join(rel), data, 0o644)?;
        changed.push(format!("{rel} ({} bytes)", data.len()));
    }
    changed.push(summary);
    match schema::record_family(root, "cn-block", schema::Init::detect(root)) {
        Ok(notes) => changed.extend(notes),
        Err(e) => changed.push(format!("ownership cn-block: {e}")),
    }
    Ok(changed)
}

/// SS ACL file for the current policy (hktwmo variant when on).
pub fn ss_acl_rel(policy: &Value) -> &'static str {
    if schema::policy_bool(policy, "block_hktwmo", false) {
        "etc/ddr/cn-block/ss-cn-hktwmo.acl"
    } else {
        "etc/ddr/cn-block/ss-cn.acl"
    }
}

/// Wire/unwire `--acl <file>` in an existing shadowsocks unit
/// (systemd ExecStart sh -c line or OpenRC command_args). Returns
/// true when the file changed. No unit yet: apply_units wires it
/// from policy at write time (service.rs).
/// Compute SS unit --acl wiring without writing: (rel, new text,
/// mode, note) per changed unit. sync_configs folds these into its
/// single Tx (N-04 atomicity).
fn ss_unit_wiring(root: &Path, acl_arg: Option<&str>) -> Vec<(String, Vec<u8>, u32, String)> {
    let mut out = Vec::new();
    for rel in [
        "etc/systemd/system/shadowsocks.service",
        "etc/init.d/shadowsocks",
    ] {
        let path = root.join(rel);
        let Ok(text) =
            crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
        else {
            continue;
        };
        // Strip any existing --acl <path> token pair.
        let mut stripped = String::new();
        let mut rest = text.as_str();
        while let Some(i) = rest.find("--acl ") {
            stripped.push_str(&rest[..i]);
            let after = &rest[i + 6..];
            let end = after
                .find(|c: char| c.is_whitespace() || c == '\'' || c == '"')
                .unwrap_or(after.len());
            rest = after[end..].trim_start_matches(' ');
            if !stripped.ends_with(' ') && !rest.starts_with(['\'', '"', '\n']) {
                stripped.push(' ');
            }
        }
        stripped.push_str(rest);
        let new_text = match acl_arg {
            Some(acl) => {
                // Insert after the ssserver config argument.
                let needle = "-c /etc/shadowsocks/config.json";
                match stripped.find(needle) {
                    Some(i) => {
                        let at = i + needle.len();
                        format!("{} --acl {}{}", &stripped[..at], acl, &stripped[at..])
                    }
                    None => stripped.clone(),
                }
            }
            None => stripped,
        };
        if new_text != text {
            // OpenRC init scripts must stay executable (0755);
            // systemd units are plain config (0644). Writing both
            // 0644 silently breaks `rc-service shadowsocks start`.
            let mode = if rel.starts_with("etc/init.d/") {
                0o755
            } else {
                0o644
            };
            out.push((
                rel.to_string(),
                new_text.into_bytes(),
                mode,
                format!("{rel}: ss --acl {}", acl_arg.unwrap_or("removed")),
            ));
        }
    }
    out
}

/// Back-compat wrapper (unit tests): compute + write immediately.
#[cfg(test)]
fn wire_ss_unit(root: &Path, acl_arg: Option<&str>) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    for (rel, data, mode, note) in ss_unit_wiring(root, acl_arg) {
        tx::atomic_write(&root.join(&rel), &data, mode)?;
        notes.push(note);
    }
    Ok(notes)
}

/// Geo pair gate for the Hy2 ACL (N-04): both databases must exist
/// as non-empty regular files readable by abox-hysteria. Missing
/// or unreadable geo data fails closed BEFORE any config write --
/// injecting an ACL that points at absent databases would leave
/// Hysteria unable to load (or auto-downloading its own pair).
pub fn check_hy2_geo_readable(root: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for name in ["geoip.dat", "geosite.dat"] {
        let rel = format!("usr/local/share/xray/{name}");
        let path = root.join(&rel);
        let m = std::fs::symlink_metadata(&path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cn-block on: {rel} missing ({e}); Hy2 ACL needs the geo pair -- \
                     run geo-update first"
                ),
            )
        })?;
        if m.file_type().is_symlink() || !m.is_file() || m.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cn-block on: {rel} is a symlink/non-regular/empty file; refusing"),
            ));
        }
        let mode = m.permissions().mode();
        // Sandbox root: ownership is the fixture's, any read bit
        // proves the file is meant to be read; production checks
        // abox-hysteria specifically.
        let readable = mode & 0o004 != 0
            || (root != Path::new("/") && mode & 0o444 != 0)
            || (root == Path::new("/")
                && tx::service_account("abox-hysteria").is_some_and(|(uid, gid)| {
                    (m.uid() == uid && mode & 0o400 != 0) || (m.gid() == gid && mode & 0o040 != 0)
                }));
        if !readable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cn-block on: {rel} (mode {:o}) is not readable by abox-hysteria; refusing",
                    mode & 0o777
                ),
            ));
        }
    }
    Ok(())
}

/// Sync all present core configs to policy (Bash cn_block_sync_live,
/// file half; restart is caller's executor step). Core configs may
/// be JSONC (Bash writes comments) — parse via jsonc, never strict
/// JSON. Shadowsocks syncs its ACL artifact + unit --acl wiring.
///
/// Two-phase (N-04): every core's new content is computed and
/// validated first (including the Hy2 geo gate and derived
/// artifacts), then all writes land in ONE Tx. A failure on any
/// core leaves every config byte-identical -- never xray synced
/// and hy2 not.
pub fn sync_configs(root: &Path) -> io::Result<Vec<String>> {
    let policy = schema::load_policy(root);
    let on = schema::policy_enabled(&policy);
    let mut notes = Vec::new();
    // (rel, bytes, mode)
    let mut writes: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut derived_needed = false;

    let xray_rel = "usr/local/etc/xray/config.json";
    let sb_rel = "etc/sing-box/config.json";
    let hy_rel = "etc/hysteria/config.yaml";
    let ss_rel = "etc/shadowsocks/config.json";

    if on && root.join(hy_rel).is_file() {
        check_hy2_geo_readable(root)?;
    }
    if on
        && ((root.join(sb_rel).is_file()
            && (!root.join("etc/ddr/cn-block/abox-cn.json").is_file()
                // N-29: block_hktwmo references abox-hktwmo.json;
                // its absence must also trigger derivation.
                || (schema::policy_bool(&policy, "block_hktwmo", false)
                    && !root.join("etc/ddr/cn-block/abox-hktwmo.json").is_file())))
            || (root.join(ss_rel).is_file() && !root.join(ss_acl_rel(&policy)).is_file()))
    {
        derived_needed = true;
    }
    if derived_needed {
        let (files, summary) = derived_files(root, "usr/local/share/xray")?;
        for (rel, data) in files {
            notes.push(format!("{rel} ({} bytes)", data.len()));
            writes.push((rel, data, 0o644));
        }
        notes.push(summary);
    }

    if root.join(xray_rel).is_file() {
        let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
            root.join(xray_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        inject_xray(&mut cfg, on, &policy)?;
        writes.push((
            xray_rel.to_string(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ));
        notes.push(format!(
            "{xray_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    if root.join(sb_rel).is_file() {
        let mut cfg: Value = crate::jsonc::parse_jsonc(&crate::safe_open::read_capped_string(
            root.join(sb_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        inject_singbox(&mut cfg, on, &policy, "/etc/ddr/cn-block")?;
        writes.push((
            sb_rel.to_string(),
            format!(
                "{}\n",
                serde_json::to_string_pretty(&cfg).map_err(io::Error::other)?
            )
            .into_bytes(),
            0o600,
        ));
        notes.push(format!(
            "{sb_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    if root.join(hy_rel).is_file() {
        let text = crate::safe_open::read_capped_string(
            root.join(hy_rel),
            crate::safe_open::CAP_CONFIG_BYTES,
        )?;
        let out = inject_hy2_yaml(&text, on, &policy)?;
        if out != text {
            writes.push((hy_rel.to_string(), out.into_bytes(), 0o600));
        }
        notes.push(format!(
            "{hy_rel}: cn-block {}",
            if on { "on" } else { "off" }
        ));
    }
    // shadowsocks-rust: ACL file + --acl unit wiring (the config
    // JSON cannot express it). On without a derivable ACL is an
    // error, never a silent "on" with no blocking.
    if root.join(ss_rel).is_file() {
        if on {
            let acl_rel = ss_acl_rel(&policy);
            let acl_present =
                root.join(acl_rel).is_file() || writes.iter().any(|(rel, _, _)| rel == acl_rel);
            if !acl_present {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("ss cn-block ACL {acl_rel} missing and underivable"),
                ));
            }
            let acl_arg = format!("/{acl_rel}");
            for (rel, data, mode, note) in ss_unit_wiring(root, Some(&acl_arg)) {
                writes.push((rel, data, mode));
                notes.push(note);
            }
            notes.push(format!("{ss_rel}: cn-block on (acl {acl_arg})"));
        } else {
            for (rel, data, mode, note) in ss_unit_wiring(root, None) {
                writes.push((rel, data, mode));
                notes.push(note);
            }
            notes.push(format!("{ss_rel}: cn-block off"));
        }
    }
    if notes.is_empty() {
        notes.push("no core configs present to sync".into());
    }
    // Single Tx for the whole sync.
    let mut tx = tx::Tx::begin(root)?;
    let r = (|| -> io::Result<()> {
        for (rel, data, mode) in &writes {
            tx.write(rel, data, *mode)?;
        }
        Ok(())
    })();
    match r {
        Ok(()) => tx.commit()?,
        Err(e) => {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    for rel in [xray_rel, sb_rel, hy_rel] {
        if writes.iter().any(|(r, _, _)| r == rel) {
            tx::chown_service_config(root, rel)?;
        }
    }
    if derived_needed {
        match schema::record_family(root, "cn-block", schema::Init::detect(root)) {
            Ok(n) => notes.extend(n),
            Err(e) => notes.push(format!("ownership cn-block: {e}")),
        }
    }
    // Configs/units just edited: refresh recorded ownership hashes.
    notes.extend(schema::refresh_recorded_families(
        root,
        &["xray", "sing-box", "hysteria", "shadowsocks", "cn-block"],
    ));
    if root.join(xray_rel).is_file() {
        crate::tx::publish_xray_desired(root);
    }
    Ok(notes)
}

#[cfg(test)]
mod leg_d_tests {
    use super::*;

    #[test]
    fn n24_apnic_delegated_parse() {
        let text = "2.3|apnic|20260101|10|20260101|20260101|+1000\n\
                    apnic|CN|ipv4|1.0.1.0|256|20110414|allocated\n\
                    apnic|CN|ipv4|1.0.2.0|768|20110414|allocated\n\
                    apnic|CN|ipv6|2001:200::|32|20110414|allocated\n\
                    apnic|JP|ipv4|1.0.3.0|256|20110414|allocated\n\
                    garbage line\n";
        let cidrs = parse_apnic_delegated(text);
        assert!(cidrs.contains("1.0.1.0/24"), "{cidrs:?}");
        assert!(cidrs.contains("1.0.2.0/23"), "{cidrs:?}");
        assert!(cidrs.contains("1.0.4.0/24"), "{cidrs:?}");
        assert!(cidrs.contains("2001:200::/32"), "{cidrs:?}");
        assert_eq!(cidrs.len(), 4, "{cidrs:?}");
    }
    use std::os::unix::fs::PermissionsExt;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-cnblock-legd-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }

    #[test]
    fn leg_d_wire_ss_unit_openrc_keeps_exec() {
        let root = temp_root("wire");
        let openrc = root.join("etc/init.d/shadowsocks");
        let systemd = root.join("etc/systemd/system/shadowsocks.service");
        fs::create_dir_all(openrc.parent().unwrap()).unwrap();
        fs::create_dir_all(systemd.parent().unwrap()).unwrap();
        let body =
            "command_args=\"-c /etc/shadowsocks/config.json --acl /etc/ddr/cn-block/ss-cn.acl\"\n";
        fs::write(&openrc, body).unwrap();
        fs::write(&systemd, body).unwrap();
        fs::set_permissions(&openrc, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&systemd, fs::Permissions::from_mode(0o644)).unwrap();
        wire_ss_unit(&root, None).unwrap();
        assert_eq!(
            fs::metadata(&openrc).unwrap().permissions().mode() & 0o777,
            0o755,
            "OpenRC init script must stay executable"
        );
        assert_eq!(
            fs::metadata(&systemd).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            !crate::safe_open::read_capped_string(&openrc, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap()
                .contains("--acl")
        );
        // Re-wire on: still 0755.
        wire_ss_unit(&root, Some("/etc/ddr/cn-block/ss-cn.acl")).unwrap();
        assert_eq!(
            fs::metadata(&openrc).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(
            crate::safe_open::read_capped_string(&openrc, crate::safe_open::CAP_CONFIG_BYTES)
                .unwrap()
                .contains("--acl")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn leg_d_fields_integer_wrap_rejected() {
        // u64::MAX length: pos+len must not wrap/panic.
        let mut data = vec![0x0a];
        data.extend([0xff; 9]);
        data.push(0x01); // varint u64::MAX
        data.extend(b"abc");
        // N-29: corrupt input is an error, not an empty set.
        assert!(fields(&data).is_err());
        assert!(parse_geosite(&data, "CN").is_err());
        // Overflowing varint (10th byte 0x02: bits beyond u64) must
        // not wrap to a small length 3 and parse.
        let mut data = vec![0x0a, 0x83];
        data.extend([0x80; 8]);
        data.push(0x02);
        data.extend(b"abc");
        assert!(fields(&data).is_err(), "overflow varint wrapped");
        // Legit u64::MAX varint still decodes.
        let mut pos = 0;
        let enc = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(read_varint(&enc, &mut pos), Some(u64::MAX));
    }

    #[test]
    fn leg_d_geoip_prefix_out_of_range_rejected() {
        // entry{ code="CN", cidr{ ip=1.2.3.4, prefix=u64::MAX } }
        let mut cidr = vec![0x0a, 4, 1, 2, 3, 4, 0x10];
        cidr.extend([0xff; 9]);
        cidr.push(0x01);
        let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, cidr.len() as u8];
        entry.extend(&cidr);
        let mut data = vec![0x0a, entry.len() as u8];
        data.extend(&entry);
        assert!(parse_geoip(&data, "CN").unwrap().is_empty());
        // prefix 33 for IPv4 also invalid; 32 valid.
        let mk = |prefix: u8| {
            let cidr = [0x0a, 4, 1, 2, 3, 4, 0x10, prefix];
            let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, cidr.len() as u8];
            entry.extend(cidr);
            let mut data = vec![0x0a, entry.len() as u8];
            data.extend(entry);
            data
        };
        assert!(parse_geoip(&mk(33), "CN").unwrap().is_empty());
        assert!(parse_geoip(&mk(32), "CN").unwrap().contains("1.2.3.4/32"));
    }
}

#[cfg(test)]
mod leg_d_fuzz_tests {
    use super::*;

    #[test]
    fn leg_d_fields_fuzz_no_panic() {
        // Deterministic xorshift fuzz: random protobuf-ish bytes
        // must never panic/wrap in fields/parse_geosite/parse_geoip.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let len = (next() % 128) as usize;
            let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = fields(&data);
            let _ = parse_geosite(&data, "CN");
            let _ = parse_geoip(&data, "CN");
        }
        // All-0xFF / all-continuation varint walls.
        for data in [vec![0xff; 64], vec![0x0a; 64], vec![0x80; 64]] {
            let _ = fields(&data);
            let _ = parse_geoip(&data, "CN");
        }
    }
}

// audit19 regression fixtures (were RED on v202, must stay green)
#[cfg(test)]
mod audit19_cnblock {
    use super::*;
    #[test]
    fn audit19_apnic_ipv4_count_no_wrap() {
        let out = parse_apnic_delegated("apnic|CN|ipv4|255.255.255.0|512|20260101|allocated\n");
        assert!(
            !out.iter().any(|c| c.starts_with("0.0.0.0/")),
            "wrapped past 2^32: {out:?}"
        );
    }
    #[test]
    fn audit19_geosite_suffix_newline_no_acl_injection() {
        fn field(no: u8, payload: &[u8]) -> Vec<u8> {
            let mut v = vec![(no << 3) | 2, payload.len() as u8];
            v.extend_from_slice(payload);
            v
        }
        let mut dom = vec![0x08, 2u8]; // type=2 suffix
        dom.extend(field(2, b"example.com\n[accept_all]"));
        let mut entry = field(1, b"CN");
        entry.extend(field(2, &dom));
        let data = field(1, &entry);
        let sets = parse_geosite(&data, "CN").unwrap();
        let acl = ss_acl_text(&sets, &std::collections::BTreeSet::new(), &[]);
        assert!(
            !acl.contains("\n[accept_all]\n[accept_all]")
                && !sets.suffix.iter().any(|s| s.contains('\n')),
            "newline suffix kept: {:?}",
            sets.suffix
        );
    }
}
