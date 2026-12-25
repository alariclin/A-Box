//! sing-box WARP endpoint + geo rule-set definitions.
//!
//! Two startup-crash defects fixed here (sing-box 1.14.10,
//! verified 2026-12-22):
//! 1. WireGuard is no longer an outbound type: the old
//!    `outbounds[{type:wireguard,address,private_key,peers}]`
//!    shape fails decode (`outbounds[N].address: unknown field`).
//!    WARP now lives in the top-level `endpoints[]` array with
//!    the same object shape; the tag namespace is shared with
//!    outbounds (`duplicate outbound/endpoint tag` on collision),
//!    so a legacy `warp-out` outbound must be recognised and
//!    removed/migrated, never left beside the endpoint.
//! 2. Routing rules referencing `geosite-<name>` / `geoip-<name>`
//!    rule-sets were spliced in with no `route.rule_set`
//!    definition: `sing-box check` passes, `run` dies with
//!    `rule-set not found: geosite-netflix`. Definitions are
//!    derived locally from the Loyalsoldier .dat pair (same
//!    mechanism as cnblock's abox-cn: local source rule-set JSON
//!    under etc/ddr/cn-block/, which the cn-block family already
//!    owns for uninstall/verify), never remote .srs downloads.
//!
//! Stock configs carrying either defect are migrated by the
//! callers that already rewrite the sing-box config (warp
//! preset/rule, routing_sync, deploy): legacy outbound ->
//! endpoint, undefined geo references -> derived definitions,
//! and references that cannot be derived (dat missing /
//! category absent) -> the referencing rule is dropped whole
//! with a note, because pruning one AND-condition out of a
//! rule would silently broaden its match. Rules being newly
//! applied are strict instead: an underivable category refuses
//! the operation before anything is written.

use crate::cnblock;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::path::Path;

pub const WARP_TAG: &str = "warp-out";
/// Derived rule-set files live beside abox-cn.json.
pub const RULE_SET_DIR_REL: &str = "etc/ddr/cn-block";
/// Logical (production) path prefix written into definitions,
/// matching cnblock::inject_singbox's cn_dir_logical.
pub const RULE_SET_DIR_LOGICAL: &str = "/etc/ddr/cn-block";
const GEO_DIR_REL: &str = "usr/local/share/xray";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn tag_of(v: &Value) -> Option<&str> {
    v.get("tag").and_then(|t| t.as_str())
}

fn array_mut<'a>(cfg: &'a mut Value, key: &str) -> io::Result<Option<&'a mut Vec<Value>>> {
    let obj = cfg
        .as_object_mut()
        .ok_or_else(|| invalid("sing-box config is not a JSON object"))?;
    match obj.get_mut(key) {
        None => Ok(None),
        Some(v) => v
            .as_array_mut()
            .map(Some)
            .ok_or_else(|| invalid(format!("sing-box config {key} is not an array"))),
    }
}

/// True when WARP is present in either namespace: the endpoint
/// (current) or a legacy outbound (pre-migration stock config).
/// Xray configs only ever carry the outbound form.
pub fn has_warp(cfg: &Value) -> bool {
    ["outbounds", "endpoints"].iter().any(|key| {
        cfg.get(key)
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|o| tag_of(o) == Some(WARP_TAG)))
    })
}

/// Remove every `warp-out` from outbounds + endpoints (WARP
/// removal). Returns how many entries were removed.
pub fn remove_warp(cfg: &mut Value) -> io::Result<usize> {
    let mut removed = 0;
    for key in ["outbounds", "endpoints"] {
        if let Some(arr) = array_mut(cfg, key)? {
            let before = arr.len();
            arr.retain(|o| tag_of(o) != Some(WARP_TAG));
            removed += before - arr.len();
        }
    }
    Ok(removed)
}

/// Splice a freshly rendered WARP endpoint in, clearing any
/// legacy `warp-out` outbound and any previous endpoint first
/// (shared tag namespace: leaving either is a duplicate-tag
/// decode failure on 1.14).
pub fn splice_warp_endpoint(cfg: &mut Value, endpoint: Value) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    if let Some(arr) = array_mut(cfg, "outbounds")? {
        let before = arr.len();
        arr.retain(|o| tag_of(o) != Some(WARP_TAG));
        if arr.len() != before {
            notes.push(
                "legacy warp-out outbound removed (sing-box 1.14: WireGuard is an endpoint)".into(),
            );
        }
    }
    let obj = cfg
        .as_object_mut()
        .ok_or_else(|| invalid("sing-box config is not a JSON object"))?;
    let arr = obj
        .entry("endpoints")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| invalid("sing-box config endpoints is not an array"))?;
    arr.retain(|o| tag_of(o) != Some(WARP_TAG));
    arr.push(endpoint);
    Ok(notes)
}

/// Migrate a stock config in place: a legacy WireGuard
/// `warp-out` outbound moves to `endpoints[]` unchanged (the
/// object shape is identical); if an endpoint already exists
/// the outbound is the duplicate and is removed. A non-
/// WireGuard `warp-out` outbound (hand-written socks etc.) is
/// a valid outbound and is left alone when no endpoint exists.
pub fn migrate_legacy_warp(cfg: &mut Value) -> io::Result<Vec<String>> {
    let mut notes = Vec::new();
    let has_endpoint = cfg
        .get("endpoints")
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.iter().any(|o| tag_of(o) == Some(WARP_TAG)));
    // Validate endpoints shape even when nothing migrates.
    let _ = array_mut(cfg, "endpoints")?;
    let mut legacy: Option<Value> = None;
    if let Some(arr) = array_mut(cfg, "outbounds")? {
        if has_endpoint {
            let before = arr.len();
            arr.retain(|o| tag_of(o) != Some(WARP_TAG));
            if arr.len() != before {
                notes.push(
                    "duplicate warp-out outbound removed (warp-out endpoint already present)"
                        .into(),
                );
            }
        } else if let Some(pos) = arr.iter().position(|o| {
            tag_of(o) == Some(WARP_TAG)
                && o.get("type").and_then(|t| t.as_str()) == Some("wireguard")
        }) {
            legacy = Some(arr.remove(pos));
        }
    }
    if let Some(ep) = legacy {
        let obj = cfg
            .as_object_mut()
            .ok_or_else(|| invalid("sing-box config is not a JSON object"))?;
        obj.entry("endpoints")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| invalid("sing-box config endpoints is not an array"))?
            .push(ep);
        notes.push(
            "legacy warp-out WireGuard outbound migrated to endpoints[] (sing-box 1.14)".into(),
        );
    }
    Ok(notes)
}

// ---------------------------------------------------------- rule-sets

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoKind {
    Geosite,
    Geoip,
}

/// `geosite-<name>` / `geoip-<name>` tag -> (kind, name), where
/// name keeps any `@attribute` suffix. Name grammar mirrors
/// argo_cdn::valid_geo_name (the match-csv side that minted
/// these tags); anything else is a foreign rule-set tag.
pub fn parse_geo_tag(tag: &str) -> Option<(GeoKind, String)> {
    let (kind, name) = match tag.strip_prefix("geosite-") {
        Some(n) => (GeoKind::Geosite, n),
        None => (GeoKind::Geoip, tag.strip_prefix("geoip-")?),
    };
    let (head, attr) = match name.split_once('@') {
        Some((h, a)) => (h, Some(a)),
        None => (name, None),
    };
    let head_ok = !head.is_empty()
        && head
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && head
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    let attr_ok = attr.is_none_or(|a| {
        !a.is_empty()
            && a.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    });
    (head_ok && attr_ok).then(|| (kind, name.to_string()))
}

pub fn rule_set_rel(tag: &str) -> String {
    format!("{RULE_SET_DIR_REL}/{tag}.json")
}

fn rule_set_logical_path(tag: &str) -> String {
    format!("{RULE_SET_DIR_LOGICAL}/{tag}.json")
}

fn collect_refs_from_rule(rule: &Value, out: &mut BTreeSet<String>) {
    match rule.get("rule_set") {
        Some(Value::String(s)) => {
            out.insert(s.clone());
        }
        Some(Value::Array(a)) => {
            for v in a {
                if let Some(s) = v.as_str() {
                    out.insert(s.to_string());
                }
            }
        }
        _ => {}
    }
    if let Some(subs) = rule.get("rules").and_then(|v| v.as_array()) {
        for sub in subs {
            collect_refs_from_rule(sub, out);
        }
    }
}

/// Every rule-set tag referenced by a rule list (logical rules
/// nest; `rule_set` may be a string or an array).
pub fn rule_set_refs_from_rules(rules: &[Value]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for r in rules {
        collect_refs_from_rule(r, &mut out);
    }
    out
}

/// Every rule-set tag referenced anywhere definitions apply:
/// route.rules and dns.rules (both resolve against
/// route.rule_set in sing-box).
pub fn rule_set_refs(cfg: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for section in ["route", "dns"] {
        if let Some(rules) = cfg
            .get(section)
            .and_then(|s| s.get("rules"))
            .and_then(|v| v.as_array())
        {
            out.extend(rule_set_refs_from_rules(rules));
        }
    }
    out
}

fn rule_references_any(rule: &Value, tags: &BTreeSet<String>) -> bool {
    let mut refs = BTreeSet::new();
    collect_refs_from_rule(rule, &mut refs);
    refs.iter().any(|t| tags.contains(t))
}

// ------------------------------------------------------- derivation

fn geosite_rule_json(sets: &cnblock::GeoSets) -> Value {
    let mut rule = json!({});
    if !sets.suffix.is_empty() {
        rule["domain_suffix"] = json!(sets.suffix.iter().collect::<Vec<_>>());
    }
    if !sets.full.is_empty() {
        rule["domain"] = json!(sets.full.iter().collect::<Vec<_>>());
    }
    if !sets.keyword.is_empty() {
        rule["domain_keyword"] = json!(sets.keyword.iter().collect::<Vec<_>>());
    }
    if !sets.regex.is_empty() {
        rule["domain_regex"] = json!(sets.regex.iter().collect::<Vec<_>>());
    }
    rule
}

fn sets_empty(sets: &cnblock::GeoSets) -> bool {
    sets.suffix.is_empty()
        && sets.full.is_empty()
        && sets.keyword.is_empty()
        && sets.regex.is_empty()
}

/// Minimal protobuf field walker for the geosite attribute
/// case. cnblock::parse_geosite (the plain-category path, and
/// the single source for value validation there) ignores the
/// Domain.attribute field, so `geosite:google@cn` needs this
/// filtered variant; validation below mirrors cnblock's.
fn pb_fields(data: &[u8]) -> io::Result<Vec<(u64, u64, &[u8])>> {
    fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let b = *data.get(*pos)?;
            *pos += 1;
            if shift >= 64 {
                return None;
            }
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
        }
    }
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "geosite.dat: malformed protobuf",
        )
    };
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = varint(data, &mut pos).ok_or_else(bad)?;
        let (no, wire) = (tag >> 3, tag & 7);
        if no == 0 {
            return Err(bad());
        }
        let payload = match wire {
            0 => {
                let start = pos;
                varint(data, &mut pos).ok_or_else(bad)?;
                &data[start..pos]
            }
            2 => {
                let len =
                    usize::try_from(varint(data, &mut pos).ok_or_else(bad)?).map_err(|_| bad())?;
                let end = pos.checked_add(len).ok_or_else(bad)?;
                if end > data.len() {
                    return Err(bad());
                }
                let p = &data[pos..end];
                pos = end;
                p
            }
            5 | 1 => {
                let n = if wire == 5 { 4 } else { 8 };
                let end = pos.checked_add(n).ok_or_else(bad)?;
                if end > data.len() {
                    return Err(bad());
                }
                let p = &data[pos..end];
                pos = end;
                p
            }
            _ => return Err(bad()),
        };
        out.push((no, wire, payload));
    }
    Ok(out)
}

fn pb_varint(payload: &[u8]) -> u64 {
    let mut pos = 0;
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while let Some(b) = payload.get(pos) {
        pos += 1;
        if shift < 64 {
            result |= u64::from(b & 0x7f) << shift;
            shift += 7;
        }
        if b & 0x80 == 0 {
            break;
        }
    }
    result
}

/// Geosite category filtered to domains carrying
/// `attribute == true` (xray `geosite:<code>@<attr>` semantics;
/// Loyalsoldier ships e.g. google@cn, geolocation-cn@ads).
fn parse_geosite_attr(data: &[u8], code: &str, attr: &str) -> io::Result<cnblock::GeoSets> {
    let mut sets = cnblock::GeoSets::default();
    for (no, wire, entry) in pb_fields(data)? {
        if no != 1 || wire != 2 {
            continue;
        }
        let mut entry_code = String::new();
        let mut domains: Vec<(u64, String, bool)> = Vec::new();
        for (fno, fwire, payload) in pb_fields(entry)? {
            match (fno, fwire) {
                (1, 2) => entry_code = String::from_utf8_lossy(payload).into_owned(),
                (2, 2) => {
                    let (mut ty, mut val, mut marked) = (0u64, String::new(), false);
                    for (dno, dwire, dp) in pb_fields(payload)? {
                        match (dno, dwire) {
                            (1, 0) => ty = pb_varint(dp),
                            (2, 2) => val = String::from_utf8_lossy(dp).into_owned(),
                            (3, 2) => {
                                // Attribute { key=1, bool_value=2,
                                // int_value=3 }: marked when the
                                // key matches and the value is
                                // truthy (bool true / int != 0).
                                let (mut key, mut truthy) = (String::new(), false);
                                for (ano, awire, ap) in pb_fields(dp)? {
                                    match (ano, awire) {
                                        (1, 2) => key = String::from_utf8_lossy(ap).into_owned(),
                                        (2, 0) | (3, 0) => truthy = pb_varint(ap) != 0,
                                        _ => {}
                                    }
                                }
                                if key.eq_ignore_ascii_case(attr) && truthy {
                                    marked = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    if !val.is_empty() {
                        let val = if ty == 1 {
                            val
                        } else {
                            val.to_ascii_lowercase()
                        };
                        domains.push((ty, val, marked));
                    }
                }
                _ => {}
            }
        }
        if !entry_code.eq_ignore_ascii_case(code) {
            continue;
        }
        for (ty, val, marked) in domains {
            if !marked {
                continue;
            }
            // Same value validation as cnblock::parse_geosite.
            let ok = match ty {
                1 => {
                    let t = val.trim();
                    !val.chars().any(|c| c.is_control())
                        && !t.starts_with('#')
                        && !(t.len() >= 2 && t.starts_with('[') && t.ends_with(']'))
                }
                0 => !val.chars().any(|c| c.is_control()),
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
    Ok(sets)
}

/// Derive one local source rule-set file body from .dat bytes.
/// An absent/empty category is an error, never an empty
/// rule-set: a typo'd category must refuse loudly instead of
/// silently matching nothing (or, with an empty rule object,
/// everything).
pub fn derive_rule_set_bytes(
    tag: &str,
    geosite_dat: &[u8],
    geoip_dat: &[u8],
) -> io::Result<Vec<u8>> {
    let (kind, name) = parse_geo_tag(tag)
        .ok_or_else(|| invalid(format!("not a geosite/geoip rule-set tag: {tag}")))?;
    let rule = match kind {
        GeoKind::Geosite => {
            let sets = match name.split_once('@') {
                Some((code, attr)) => parse_geosite_attr(geosite_dat, code, attr)?,
                None => cnblock::parse_geosite(geosite_dat, &name)?,
            };
            if sets_empty(&sets) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "geosite category {name} not found or empty in geosite.dat; \
                         refusing to derive an empty rule-set for {tag}"
                    ),
                ));
            }
            geosite_rule_json(&sets)
        }
        GeoKind::Geoip => {
            if name.contains('@') {
                return Err(invalid(format!(
                    "geoip category {name} carries an attribute; geoip.dat has no attributes"
                )));
            }
            let cidrs = cnblock::parse_geoip(geoip_dat, &name)?;
            if cidrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "geoip category {name} not found or empty in geoip.dat; \
                         refusing to derive an empty rule-set for {tag}"
                    ),
                ));
            }
            json!({"ip_cidr": cidrs.iter().collect::<Vec<_>>()})
        }
    };
    Ok(format!("{}\n", json!({"version": 1, "rules": [rule]})).into_bytes())
}

fn read_dat(root: &Path, kind: GeoKind) -> io::Result<Vec<u8>> {
    let name = match kind {
        GeoKind::Geosite => "geosite.dat",
        GeoKind::Geoip => "geoip.dat",
    };
    crate::safe_open::read_capped(
        root.join(GEO_DIR_REL).join(name),
        crate::safe_open::CAP_LARGE_BYTES,
    )
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "{GEO_DIR_REL}/{name} unreadable ({e}); install geo data first \
                 (abox-rs guard geo --live)"
            ),
        )
    })
}

fn derive_from_root(root: &Path, tag: &str) -> io::Result<Vec<u8>> {
    let (kind, _) = parse_geo_tag(tag)
        .ok_or_else(|| invalid(format!("not a geosite/geoip rule-set tag: {tag}")))?;
    // Only the needed half of the pair is read; the other
    // argument is unused for this kind.
    let dat = read_dat(root, kind)?;
    match kind {
        GeoKind::Geosite => derive_rule_set_bytes(tag, &dat, &[]),
        GeoKind::Geoip => derive_rule_set_bytes(tag, &[], &dat),
    }
}

// ------------------------------------------------------------ ensure

pub struct EnsureOutcome {
    /// (rel, bytes, mode) derived rule-set files for the
    /// caller's transaction, same shape as main's write_set.
    pub files: Vec<(String, Vec<u8>, u32)>,
    pub notes: Vec<String>,
}

fn is_our_definition(def: &Value, tag: &str) -> bool {
    def.get("type").and_then(|v| v.as_str()) == Some("local")
        && def.get("format").and_then(|v| v.as_str()) == Some("source")
        && def.get("path").and_then(|v| v.as_str()) == Some(rule_set_logical_path(tag).as_str())
}

fn derived_is_fresh(root: &Path, tag: &str) -> bool {
    let Some((kind, _)) = parse_geo_tag(tag) else {
        return false;
    };
    let dat_name = match kind {
        GeoKind::Geosite => "geosite.dat",
        GeoKind::Geoip => "geoip.dat",
    };
    // B-C08: mtime alone kept a truncated/corrupt/symlinked
    // derived file forever. Fresh = regular file (not symlink),
    // parseable source-format JSON with a rules array, and
    // mtime not older than the .dat.
    let derived_path = root.join(rule_set_rel(tag));
    match std::fs::symlink_metadata(&derived_path) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() && m.len() > 0 => {}
        _ => return false,
    }
    let Ok(bytes) = crate::safe_open::read_capped_nofollow(
        &derived_path,
        crate::safe_open::CAP_LARGE_BYTES,
    ) else {
        return false;
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    if !v.is_object() || !v.get("rules").map(|r| r.is_array()).unwrap_or(false) {
        return false;
    }
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    match (
        mtime(&derived_path),
        mtime(&root.join(GEO_DIR_REL).join(dat_name)),
    ) {
        (Some(derived), Some(dat)) => derived >= dat,
        _ => false,
    }
}

fn our_definition(tag: &str) -> Value {
    json!({"type": "local", "tag": tag, "format": "source",
           "path": rule_set_logical_path(tag)})
}

/// Make every geosite/geoip rule-set referenced by the config
/// defined and backed by a derived local file, migrating stock
/// configs that reference undefined tags (the 1.14 startup
/// crash). Foreign definitions for the same tag are respected
/// untouched; foreign undefined tags are noted, not invented.
///
/// `must_tags` are references from rules being newly applied:
/// if one cannot be derived the whole operation refuses
/// (nothing written yet by the caller). Pre-existing references
/// that cannot be derived are cleaned up instead: every rule
/// referencing the tag is dropped whole (pruning one
/// AND-condition would broaden the match), with a note. A
/// previously derived file whose .dat has since vanished keeps
/// serving (stale note) rather than breaking a working config.
/// Our own definitions left unreferenced are removed. A
/// derived file at least as new as its .dat is not re-derived
/// (geo update re-derives on dat refresh).
pub fn ensure_geo_rule_sets(
    root: &Path,
    cfg: &mut Value,
    must_tags: &BTreeSet<String>,
) -> io::Result<EnsureOutcome> {
    if !cfg.is_object() {
        return Err(invalid("sing-box config is not a JSON object"));
    }
    let mut notes = Vec::new();
    let mut files: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let refs = rule_set_refs(cfg);
    let mut defs: Vec<Value> = match cfg.pointer("/route/rule_set") {
        None => Vec::new(),
        Some(v) => v
            .as_array()
            .cloned()
            .ok_or_else(|| invalid("sing-box config route.rule_set is not an array"))?,
    };
    // B-C08: duplicate rule-set tags make sing-box refuse to
    // start; find-first silently kept the duplicate.
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for d in &defs {
            if let Some(t) = tag_of(d) {
                if !seen.insert(t) {
                    return Err(invalid(format!(
                        "sing-box config has duplicate rule-set tag {t}; refusing"
                    )));
                }
            }
        }
    }
    if cfg.get("route").map(|r| !r.is_object()).unwrap_or(false) {
        return Err(invalid("sing-box config route is not an object"));
    }
    let mut prune: BTreeSet<String> = BTreeSet::new();
    for tag in &refs {
        if parse_geo_tag(tag).is_none() {
            if !defs.iter().any(|d| tag_of(d) == Some(tag.as_str())) {
                notes.push(format!(
                    "rule-set {tag} is referenced but not defined and is not a \
                     geosite/geoip tag; left as-is (sing-box will refuse to start \
                     until it is defined)"
                ));
            }
            continue;
        }
        let existing = defs
            .iter()
            .find(|d| tag_of(d) == Some(tag.as_str()))
            .cloned();
        if let Some(def) = &existing {
            if !is_our_definition(def, tag) {
                continue; // foreign definition: respected
            }
        }
        // Freshness skip: re-deriving walks the whole .dat per
        // tag (seconds with the real Loyalsoldier pair), and
        // the geo-update path already re-derives on dat
        // refresh. Only derive when the file is missing or
        // older than its .dat (manual dat swap).
        if derived_is_fresh(root, tag) {
            if existing.is_none() {
                defs.push(our_definition(tag));
                notes.push(format!(
                    "rule-set {tag} defined (existing local source {})",
                    rule_set_rel(tag)
                ));
            }
            continue;
        }
        match derive_from_root(root, tag) {
            Ok(bytes) => {
                files.push((rule_set_rel(tag), bytes, 0o644));
                if existing.is_none() {
                    defs.push(our_definition(tag));
                    notes.push(format!(
                        "rule-set {tag} defined from Loyalsoldier dat (local source {})",
                        rule_set_rel(tag)
                    ));
                }
            }
            Err(e) => {
                if root.join(rule_set_rel(tag)).is_file() {
                    if existing.is_none() {
                        defs.push(our_definition(tag));
                    }
                    notes.push(format!(
                        "rule-set {tag}: re-derive failed ({e}); keeping existing {}",
                        rule_set_rel(tag)
                    ));
                } else if must_tags.contains(tag) {
                    return Err(e);
                } else {
                    prune.insert(tag.clone());
                    notes.push(format!(
                        "rule-set {tag} cannot be derived ({e}); dropping rules \
                         that reference it (stock undefined reference cleanup)"
                    ));
                }
            }
        }
    }
    if !prune.is_empty() {
        for section in ["route", "dns"] {
            let Some(rules) = cfg
                .get_mut(section)
                .and_then(|s| s.get_mut("rules"))
                .and_then(|v| v.as_array_mut())
            else {
                continue;
            };
            let before = rules.len();
            rules.retain(|r| !rule_references_any(r, &prune));
            if rules.len() != before {
                notes.push(format!(
                    "dropped {} {section} rule(s) referencing underivable rule-set(s) {}",
                    before - rules.len(),
                    prune.iter().cloned().collect::<Vec<_>>().join(",")
                ));
            }
        }
    }
    // Our definitions that nothing references any more (rule
    // removed, preset switched, prune above) are stale: drop
    // the definition, keep the derived file for a future
    // re-reference / geo-update refresh.
    let live_refs = rule_set_refs(cfg);
    let before = defs.len();
    defs.retain(|d| {
        let Some(tag) = tag_of(d) else { return true };
        !(parse_geo_tag(tag).is_some() && is_our_definition(d, tag) && !live_refs.contains(tag))
    });
    if defs.len() != before {
        notes.push(format!(
            "removed {} stale geosite/geoip rule-set definition(s)",
            before - defs.len()
        ));
    }
    if !defs.is_empty() || cfg.pointer("/route/rule_set").is_some() {
        let obj = cfg
            .as_object_mut()
            .ok_or_else(|| invalid("sing-box config is not a JSON object"))?;
        let route = obj
            .entry("route")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| invalid("sing-box config route is not an object"))?;
        if defs.is_empty() {
            route.remove("rule_set");
        } else {
            route.insert("rule_set".into(), json!(defs));
        }
    }
    Ok(EnsureOutcome { files, notes })
}

/// Geo rule-set tags that a geo-data refresh should re-derive:
/// derived files already on disk plus geo references in the
/// live sing-box config (heals a deleted derived file).
pub fn geo_tags_to_refresh(root: &Path) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    let dir = root.join(RULE_SET_DIR_REL);
    if std::fs::symlink_metadata(&dir)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
    {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if let Some(stem) = name.strip_suffix(".json") {
                    if parse_geo_tag(stem).is_some() {
                        tags.insert(stem.to_string());
                    }
                }
            }
        }
    }
    if let Ok(text) = crate::safe_open::read_capped_string(
        root.join("etc/sing-box/config.json"),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) {
        if let Ok(cfg) = serde_json::from_str::<Value>(&text) {
            for tag in rule_set_refs(&cfg) {
                if parse_geo_tag(&tag).is_some() {
                    tags.insert(tag);
                }
            }
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_root(tag: &str) -> PathBuf {
        let r = std::env::temp_dir().join(format!(
            "abox-singbox-geo-{tag}-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&r).unwrap();
        r
    }

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    // Synthetic Loyalsoldier .dat pair (protobuf wire shape).
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }
    fn field_bytes(no: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = varint((no << 3) | 2);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }
    fn field_varint(no: u64, v: u64) -> Vec<u8> {
        let mut out = varint(no << 3);
        out.extend(varint(v));
        out
    }
    /// (type, value, attribute) domain entry; types per cnblock:
    /// 0 keyword, 1 regex, 2 suffix, 3 full.
    fn domain(ty: u64, value: &str, attr: Option<(&str, bool)>) -> Vec<u8> {
        let mut d = field_varint(1, ty);
        d.extend(field_bytes(2, value.as_bytes()));
        if let Some((key, on)) = attr {
            let mut a = field_bytes(1, key.as_bytes());
            a.extend(field_varint(2, u64::from(on)));
            d.extend(field_bytes(3, &a));
        }
        d
    }
    fn geosite_dat() -> Vec<u8> {
        let mut out = Vec::new();
        for (code, domains) in [
            (
                "NETFLIX",
                vec![
                    domain(2, "netflix.com", None),
                    domain(3, "api.netflix.com", None),
                    domain(0, "netflix", None),
                ],
            ),
            (
                "GOOGLE",
                vec![
                    domain(2, "google.com", None),
                    domain(2, "google.cn", Some(("cn", true))),
                    domain(3, "www.google.com", Some(("cn", false))),
                ],
            ),
            ("CN", vec![domain(2, "example.cn", None)]),
        ] {
            let mut entry = field_bytes(1, code.as_bytes());
            for d in domains {
                entry.extend(field_bytes(2, &d));
            }
            out.extend(field_bytes(1, &entry));
        }
        out
    }
    fn geoip_dat() -> Vec<u8> {
        let mut out = Vec::new();
        for (code, cidrs) in [
            ("US", vec![(vec![1, 2, 3, 0], 24u64)]),
            ("CN", vec![(vec![5, 6, 0, 0], 16u64)]),
        ] {
            let mut entry = field_bytes(1, code.as_bytes());
            for (ip, prefix) in cidrs {
                let mut c = field_bytes(1, &ip);
                c.extend(field_varint(2, prefix));
                entry.extend(field_bytes(2, &c));
            }
            out.extend(field_bytes(1, &entry));
        }
        out
    }
    fn root_with_dat(tag: &str) -> PathBuf {
        let r = temp_root(tag);
        write(&r, "usr/local/share/xray/geosite.dat", &geosite_dat());
        write(&r, "usr/local/share/xray/geoip.dat", &geoip_dat());
        r
    }
    fn warp_endpoint() -> Value {
        json!({"type":"wireguard","tag":"warp-out","address":["172.16.0.2/32"],
               "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","mtu":1280,
               "peers":[{"address":"162.159.192.1","port":2408,
                         "public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                         "persistent_keepalive_interval":25,
                         "allowed_ips":["0.0.0.0/0","::/0"]}]})
    }

    #[test]
    fn splice_clears_legacy_outbound_and_old_endpoint() {
        let mut cfg = json!({
            "outbounds":[{"type":"direct","tag":"direct"},
                         {"type":"wireguard","tag":"warp-out","address":["172.16.0.2/32"]}],
            "endpoints":[{"type":"wireguard","tag":"warp-out"},
                         {"type":"wireguard","tag":"other"}],
            "route":{"rules":[{"rule_set":["geosite-netflix"],"outbound":"warp-out"}]}
        });
        let notes = splice_warp_endpoint(&mut cfg, warp_endpoint()).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        let outs = cfg["outbounds"].as_array().unwrap();
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0]["tag"], json!("direct"));
        let eps = cfg["endpoints"].as_array().unwrap();
        assert_eq!(eps.len(), 2);
        assert_eq!(
            eps.iter().filter(|e| e["tag"] == json!("warp-out")).count(),
            1,
            "duplicate warp-out tag survives: {cfg}"
        );
        assert!(has_warp(&cfg));
    }

    #[test]
    fn migrate_legacy_outbound_to_endpoint() {
        // Stock pre-1.14 config: wireguard outbound only.
        let mut cfg = json!({"outbounds":[{"type":"direct","tag":"direct"},
                                           warp_endpoint()]});
        assert!(has_warp(&cfg), "legacy outbound must read as WARP present");
        let notes = migrate_legacy_warp(&mut cfg).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["endpoints"][0], warp_endpoint());
        // Idempotent.
        assert!(migrate_legacy_warp(&mut cfg).unwrap().is_empty());
        // Endpoint + legacy outbound (duplicate tag): outbound goes.
        let mut dup = json!({"outbounds":[warp_endpoint()],
                             "endpoints":[warp_endpoint()]});
        migrate_legacy_warp(&mut dup).unwrap();
        assert!(dup["outbounds"].as_array().unwrap().is_empty(), "{dup}");
        assert_eq!(dup["endpoints"].as_array().unwrap().len(), 1);
        // Hand-written non-wireguard warp-out: valid outbound, kept.
        let mut socks = json!({"outbounds":[{"type":"socks","tag":"warp-out",
                                              "server":"127.0.0.1","server_port":1080}]});
        assert!(migrate_legacy_warp(&mut socks).unwrap().is_empty());
        assert_eq!(socks["outbounds"].as_array().unwrap().len(), 1);
        assert!(socks.get("endpoints").is_none());
        // Removal clears both namespaces.
        let mut both = json!({"outbounds":[warp_endpoint()],
                              "endpoints":[warp_endpoint()]});
        assert_eq!(remove_warp(&mut both).unwrap(), 2);
        assert!(!has_warp(&both));
        assert!(!has_warp(
            &json!({"outbounds":[{"type":"direct","tag":"direct"}]})
        ));
    }

    #[test]
    fn derive_geosite_geoip_and_attribute() {
        let site = geosite_dat();
        let ip = geoip_dat();
        let v: Value =
            serde_json::from_slice(&derive_rule_set_bytes("geosite-netflix", &site, &ip).unwrap())
                .unwrap();
        assert_eq!(v["version"], json!(1));
        assert_eq!(v["rules"][0]["domain_suffix"], json!(["netflix.com"]));
        assert_eq!(v["rules"][0]["domain"], json!(["api.netflix.com"]));
        assert_eq!(v["rules"][0]["domain_keyword"], json!(["netflix"]));
        // Attribute filter: only cn=true domains, not the whole
        // category and not cn=false.
        let v: Value = serde_json::from_slice(
            &derive_rule_set_bytes("geosite-google@cn", &site, &ip).unwrap(),
        )
        .unwrap();
        assert_eq!(v["rules"][0]["domain_suffix"], json!(["google.cn"]), "{v}");
        assert!(v["rules"][0].get("domain").is_none(), "{v}");
        let v: Value =
            serde_json::from_slice(&derive_rule_set_bytes("geoip-us", &site, &ip).unwrap())
                .unwrap();
        assert_eq!(v["rules"][0]["ip_cidr"], json!(["1.2.3.0/24"]));
        // Absent category / attribute / geoip attribute: loud error.
        assert!(derive_rule_set_bytes("geosite-netflx", &site, &ip).is_err());
        assert!(derive_rule_set_bytes("geosite-google@ads", &site, &ip).is_err());
        assert!(derive_rule_set_bytes("geoip-us@cn", &site, &ip).is_err());
        assert!(derive_rule_set_bytes("abox-cn", &site, &ip).is_err());
        assert_eq!(
            parse_geo_tag("geosite-category-ads-all").unwrap().1,
            "category-ads-all"
        );
        assert!(parse_geo_tag("geosite-../etc").is_none());
        assert!(parse_geo_tag("geosite-").is_none());
        assert!(parse_geo_tag("my-geoip-us").is_none());
    }

    #[test]
    fn ensure_defines_undefined_geo_refs_and_refreshes() {
        let r = root_with_dat("ensure");
        // Stock crash shape: refs with no definitions, nested
        // logical + dns rule included.
        let mut cfg = json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "endpoints":[warp_endpoint()],
            "dns":{"rules":[{"rule_set":"geosite-netflix","server":"local"}]},
            "route":{"final":"direct","rules":[
                {"rule_set":["geosite-netflix","geoip-us"],"outbound":"warp-out"},
                {"type":"logical","mode":"and","outbound":"warp-out","rules":[
                    {"rule_set":["geosite-google@cn"]}]},
                {"domain_suffix":["keep.example"],"outbound":"direct"}
            ]}
        });
        let out = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        let defs = cfg["route"]["rule_set"].as_array().unwrap();
        let tags: BTreeSet<&str> = defs.iter().filter_map(|d| d["tag"].as_str()).collect();
        assert_eq!(
            tags,
            BTreeSet::from(["geosite-netflix", "geoip-us", "geosite-google@cn"]),
            "{cfg}"
        );
        for d in defs {
            assert_eq!(d["type"], json!("local"));
            assert_eq!(d["format"], json!("source"));
            assert_eq!(
                d["path"],
                json!(format!(
                    "/etc/ddr/cn-block/{}.json",
                    d["tag"].as_str().unwrap()
                ))
            );
        }
        assert_eq!(out.files.len(), 3);
        assert!(out
            .files
            .iter()
            .all(|(rel, _, mode)| rel.starts_with("etc/ddr/cn-block/") && *mode == 0o644));
        // Second pass with derived files on disk and no newer
        // dat: definitions kept, derivation skipped (freshness),
        // no duplicate definitions.
        for (rel, bytes, _) in &out.files {
            write(&r, rel, bytes);
        }
        let out2 = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 3);
        assert!(
            out2.files.is_empty(),
            "fresh files re-derived: {:?}",
            out2.files
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ensure_respects_foreign_def_and_notes_foreign_undefined() {
        let r = root_with_dat("foreign");
        let mut cfg = json!({"route":{"rules":[
            {"rule_set":["geosite-netflix"],"outbound":"direct"},
            {"rule_set":["my-list"],"outbound":"direct"}],
            "rule_set":[{"type":"remote","tag":"geosite-netflix","format":"binary",
                         "url":"https://example.invalid/geosite-netflix.srs"}]}});
        let out = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        assert!(
            out.files.is_empty(),
            "foreign definition re-derived: {:?}",
            out.files
        );
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert!(
            out.notes.iter().any(|n| n.contains("my-list")),
            "{:?}",
            out.notes
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ensure_strict_must_tags_refuse_lenient_stock_rules_drop_whole() {
        // No dat at all.
        let r = temp_root("nodat");
        let mut cfg = json!({"route":{"rules":[
            {"rule_set":["geosite-netflix"],"outbound":"warp-out"},
            {"type":"logical","mode":"and","outbound":"warp-out","rules":[
                {"rule_set":["geoip-us"]},{"ip_cidr":["10.0.0.0/8"]}]},
            {"domain_suffix":["keep.example"],"outbound":"direct"}]}});
        // Newly applied rule: refuse, config untouched.
        let must = BTreeSet::from(["geosite-netflix".to_string()]);
        let before = cfg.clone();
        assert!(ensure_geo_rule_sets(&r, &mut cfg, &must).is_err());
        assert_eq!(cfg, before);
        // Stock references: drop referencing rules whole (the
        // logical rule goes too, not just its geoip subrule,
        // which would broaden it to all of 10.0.0.0/8).
        let out = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1, "{cfg}");
        assert_eq!(rules[0]["domain_suffix"], json!(["keep.example"]));
        assert!(cfg["route"].get("rule_set").is_none(), "{cfg}");
        assert!(
            out.notes.iter().any(|n| n.contains("dropped 2")),
            "{:?}",
            out.notes
        );
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn ensure_stale_file_serves_and_stale_definition_removed() {
        let r = temp_root("stale");
        // Derived file exists, dat gone: definition added
        // pointing at the stale file instead of dropping rules.
        write(
            &r,
            "etc/ddr/cn-block/geosite-netflix.json",
            br#"{"version":1,"rules":[{"domain_suffix":["netflix.com"]}]}"#,
        );
        let mut cfg = json!({"route":{"rules":[
            {"rule_set":["geosite-netflix"],"outbound":"warp-out"}]}});
        let out = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        assert_eq!(cfg["route"]["rule_set"].as_array().unwrap().len(), 1);
        assert!(out.files.is_empty());
        assert!(
            out.notes.iter().any(|n| n.contains("keeping existing")),
            "{:?}",
            out.notes
        );
        // Rule removed later: our definition is cleaned up,
        // abox-cn (cnblock's) is not ours to touch here.
        let mut cfg2 = json!({"route":{"rules":[],
            "rule_set":[our_definition("geosite-netflix"),
                        {"type":"local","tag":"abox-cn","format":"source",
                         "path":"/etc/ddr/cn-block/abox-cn.json"}]}});
        ensure_geo_rule_sets(&r, &mut cfg2, &BTreeSet::new()).unwrap();
        let defs = cfg2["route"]["rule_set"].as_array().unwrap();
        assert_eq!(defs.len(), 1, "{cfg2}");
        assert_eq!(defs[0]["tag"], json!("abox-cn"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn geo_tags_to_refresh_scans_disk_and_config() {
        let r = root_with_dat("refresh");
        write(&r, "etc/ddr/cn-block/geosite-netflix.json", b"{}");
        write(&r, "etc/ddr/cn-block/abox-cn.json", b"{}");
        write(
            &r,
            "etc/sing-box/config.json",
            br#"{"route":{"rules":[{"rule_set":["geoip-us","my-list"],"outbound":"direct"}]}}"#,
        );
        assert_eq!(
            geo_tags_to_refresh(&r),
            BTreeSet::from(["geosite-netflix".to_string(), "geoip-us".to_string()])
        );
        let _ = fs::remove_dir_all(&r);
    }

    /// Red fixture against a real sing-box binary (1.14.x):
    /// the stock shapes crash, the migrated shape checks and
    /// stays up. Run manually:
    /// SINGBOX_BIN=/path/to/sing-box cargo test singbox_114 -- --ignored
    #[test]
    #[ignore]
    fn singbox_114_check_and_run_no_crash() {
        let bin = std::env::var("SINGBOX_BIN").expect("SINGBOX_BIN set");
        let r = root_with_dat("sb114");
        // Stock crash config: legacy wireguard outbound +
        // undefined rule-set references.
        let mut cfg = json!({
            "log":{"level":"warn"},
            "inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":42099}],
            "outbounds":[{"type":"direct","tag":"direct"}, warp_endpoint()],
            "route":{"final":"direct","rules":[
                {"rule_set":["geosite-netflix","geoip-us"],"outbound":"warp-out"}]}
        });
        write(
            &r,
            "stock.json",
            serde_json::to_string(&cfg).unwrap().as_bytes(),
        );
        let stock_check = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(r.join("stock.json"))
            .output()
            .unwrap();
        assert!(
            !stock_check.status.success(),
            "stock legacy config unexpectedly checks clean on this sing-box: {}",
            String::from_utf8_lossy(&stock_check.stderr)
        );
        // Migrate + ensure, write derived files, point the
        // logical paths at the sandbox root.
        migrate_legacy_warp(&mut cfg).unwrap();
        let out = ensure_geo_rule_sets(&r, &mut cfg, &BTreeSet::new()).unwrap();
        for (rel, bytes, _) in &out.files {
            write(&r, rel, bytes);
        }
        let text = serde_json::to_string_pretty(&cfg).unwrap().replace(
            "/etc/ddr/cn-block/",
            &format!("{}/etc/ddr/cn-block/", r.display()),
        );
        write(&r, "fixed.json", text.as_bytes());
        let check = std::process::Command::new(&bin)
            .args(["check", "-c"])
            .arg(r.join("fixed.json"))
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let mut child = std::process::Command::new(&bin)
            .args(["run", "-c"])
            .arg(r.join("fixed.json"))
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(2));
        let alive = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        assert!(
            alive,
            "sing-box run exited early: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = fs::remove_dir_all(&r);
    }
}

#[cfg(test)]
mod sweep_v210_b_geo {
    use super::*;
    #[test]
    fn duplicate_rule_set_tag_refused() {
        let root = std::env::temp_dir().join(format!("abox-sweepb-geo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut cfg = json!({"route":{"rules":[],"rule_set":[
            {"type":"local","tag":"geosite-cn","format":"source","path":"/x"},
            {"type":"local","tag":"geosite-cn","format":"source","path":"/y"}]}});
        assert!(ensure_geo_rule_sets(&root, &mut cfg, &BTreeSet::new()).is_err());
        // corrupt derived file is never "fresh"
        let dir = root.join(RULE_SET_DIR_REL);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("geosite-cn.json"), b"{truncated").unwrap();
        let geo = root.join(GEO_DIR_REL);
        std::fs::create_dir_all(&geo).unwrap();
        std::fs::write(geo.join("geosite.dat"), b"x").unwrap();
        assert!(!derived_is_fresh(&root, "geosite-cn"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
