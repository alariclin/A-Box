//! Xray config autorecover: full port of Bash
//! `--xray-config-autorecover` (06-env-geo.sh), driven once a
//! minute by the probe. Exit contract: 0 = restored from a
//! trusted candidate and service verified up (5 = recovered but
//! cn-block sync failed with policy on, partial); 1 = config fault
//! with no recovery (service stopped + latched, manual restore,
//! see .xray-cfg-autorecover.status); 2 = not applicable /
//! inconclusive (no managed xray, config valid, test
//! inconclusive, desired state not RUNNING, cleanup pending).
//! Only xray's own offline test rc 23 confirms a config fault;
//! every other failure is inconclusive and never authorizes
//! overwriting the live config.

use crate::apply::Executor;
use crate::schema::Init;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CFG_REL: &str = "usr/local/etc/xray/config.json";
const BIN_REL: &str = "usr/local/bin/xray";
const MARKER_REL: &str = "etc/ddr/.xray-cfg-autorecover";
const STATUS_REL: &str = "etc/ddr/.xray-cfg-autorecover.status";
const DESIRED_REL: &str = "etc/ddr/.xray-desired-config.json";
const PUBLISH_PENDING_REL: &str = "etc/ddr/.xray-desired-publish-pending";
const MAX_CFG_BYTES: usize = 1024 * 1024;

pub struct Outcome {
    pub rc: i32,
    pub lines: Vec<String>,
}

fn out(rc: i32, lines: Vec<String>) -> Outcome {
    Outcome { rc, lines }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Bash _xrc_env_port_value semantics: last assignment wins,
/// `export` prefix and quotes/trailing comment stripped.
fn parse_env_last(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let mut val = line[eq + 1..].trim();
        // Trailing comment first (space/tab before '#'), but a
        // '#' inside quotes is data. Then strip outer quotes:
        // `V="443" # c` must yield 443, not `"443"`.
        {
            let bytes = val.as_bytes();
            let mut quote: Option<u8> = None;
            let mut cut = None;
            for i in 0..bytes.len() {
                match quote {
                    Some(q) if bytes[i] == q => quote = None,
                    Some(_) => {}
                    None if bytes[i] == b'"' || bytes[i] == b'\'' => quote = Some(bytes[i]),
                    None if bytes[i] == b'#'
                        && i > 0
                        && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') =>
                    {
                        cut = Some(i);
                        break;
                    }
                    None => {}
                }
            }
            if let Some(i) = cut {
                val = val[..i].trim_end();
            }
        }
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        map.insert(key.to_string(), val.to_string());
    }
    map
}

fn env_map(root: &Path) -> Result<Option<BTreeMap<String, String>>, ()> {
    let path = root.join("etc/ddr/.env");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(()),
        Ok(_) => crate::safe_open::read_capped_string(&path, crate::safe_open::CAP_CONFIG_BYTES)
            .map(|t| Some(parse_env_last(&t)))
            .map_err(|_| ()),
    }
}

fn parse_port_val(v: &str) -> Option<u16> {
    if v.is_empty() || v.len() > 5 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<u32>()
        .ok()
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16)
}

/// Inbound ports of a parsed config, api inbound excluded.
/// Numeric, "lo-hi" range and comma-list port forms count.
fn cfg_ports(cfg: &Value) -> Vec<u16> {
    let mut ports = Vec::new();
    let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) else {
        return ports;
    };
    for ib in inbounds {
        if ib.get("tag").and_then(|t| t.as_str()) == Some("api") {
            continue;
        }
        match ib.get("port") {
            Some(Value::Number(n)) => {
                if let Some(p) = n.as_u64().and_then(|p| u16::try_from(p).ok()) {
                    if p >= 1 {
                        ports.push(p);
                    }
                }
            }
            Some(Value::String(s)) => {
                for part in s.split(',') {
                    let part = part.trim();
                    if let Some((lo, hi)) = part.split_once('-') {
                        if let (Some(lo), Some(hi)) = (parse_port_val(lo), parse_port_val(hi)) {
                            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                            // Cap expansion: a full-range hopping
                            // spec must not allocate 65535 entries
                            // per inbound (B-C26).
                            if hi - lo <= 4096 {
                                ports.extend(lo..=hi);
                            } else {
                                ports.push(lo);
                                ports.push(hi);
                            }
                        }
                    } else if let Some(p) = parse_port_val(part) {
                        ports.push(p);
                    }
                }
            }
            _ => {}
        }
    }
    ports
}

/// Tri-state proto/port presence in a core config:
/// Some(true)=proven present, Some(false)=proven absent,
/// None=unverifiable (missing/unparseable config).
/// Port value match: number, numeric string, comma list and
/// "lo-hi" range forms (same forms cfg_ports accepts).
fn port_value_matches(v: Option<&Value>, port: u16) -> bool {
    match v {
        Some(Value::Number(n)) => n.as_u64() == Some(port as u64),
        Some(Value::String(s)) => s.split(',').any(|part| {
            let part = part.trim();
            if let Some((lo, hi)) = part.split_once('-') {
                match (parse_port_val(lo.trim()), parse_port_val(hi.trim())) {
                    (Some(lo), Some(hi)) => lo.min(hi) <= port && port <= lo.max(hi),
                    _ => false,
                }
            } else {
                parse_port_val(part) == Some(port)
            }
        }),
        _ => false,
    }
}

fn cfg_has_proto_port(root: &Path, core: &str, proto: &str, port: u16) -> Option<bool> {
    let rel = if core == "sing-box" {
        "etc/sing-box/config.json"
    } else {
        CFG_REL
    };
    let text =
        crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
            .ok()?;
    let cfg = crate::jsonc::parse_jsonc(&text).ok()?;
    let inbounds = cfg.get("inbounds")?.as_array()?;
    Some(inbounds.iter().any(|ib| {
        let p = ib
            .get("protocol")
            .and_then(|v| v.as_str())
            .or_else(|| ib.get("type").and_then(|v| v.as_str()))
            .unwrap_or("");
        let proto_ok = p == proto || (proto == "socks" && p == "mixed");
        let port_ok = port_value_matches(ib.get("port"), port)
            || port_value_matches(ib.get("listen_port"), port);
        proto_ok && port_ok
    }))
}

fn live_enc_leg(root: &Path, tag: &str, port: u16) -> bool {
    let Ok(text) = crate::safe_open::read_capped_string(
        root.join(CFG_REL),
        crate::safe_open::CAP_CONFIG_BYTES,
    ) else {
        return false;
    };
    let Ok(cfg) = crate::jsonc::parse_jsonc(&text) else {
        return false;
    };
    cfg.get("inbounds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|ib| {
                ib.get("tag").and_then(|t| t.as_str()) == Some(tag)
                    && port_value_matches(ib.get("port"), port)
            })
        })
        .unwrap_or(false)
}

/// Bash _xrc_expected_ports. Returns (ports, unparseable,
/// env_unknown). M13: a missing .env is unknown expectations,
/// never vacuous full cover; symlink/unreadable likewise.
fn expected_ports(root: &Path) -> (Vec<u16>, bool, bool) {
    let (inbounds, unparseable, unknown) = expected_inbounds(root);
    let mut ports: Vec<u16> = inbounds.iter().map(|(p, _)| *p).collect();
    ports.sort_unstable();
    ports.dedup();
    (ports, unparseable, unknown)
}

/// Expected (port, protocol) pairs from .env.
fn expected_inbounds(root: &Path) -> (Vec<(u16, &'static str)>, bool, bool) {
    let env = match env_map(root) {
        Ok(Some(e)) => e,
        Ok(None) => return (Vec::new(), false, true),
        Err(()) => return (Vec::new(), false, true),
    };
    let get = |k: &str| env.get(k).map(|s| s.as_str()).unwrap_or("");
    let core = get("CORE");
    // B-C26: unknown CORE is unverifiable, not "xray".
    if !matches!(core, "" | "xray" | "singbox" | "hysteria" | "shadowsocks") {
        return (Vec::new(), false, true);
    }
    let xray_core = !matches!(core, "singbox" | "hysteria" | "shadowsocks");
    let mut ports: Vec<(u16, &'static str)> = Vec::new();
    let mut unparseable = false;
    let emit = |raw: &str,
                proto: &'static str,
                ports: &mut Vec<(u16, &'static str)>,
                unparseable: &mut bool| {
        if raw.is_empty() {
            return;
        }
        match parse_port_val(raw) {
            Some(p) => ports.push((p, proto)),
            None => *unparseable = true,
        }
    };
    if xray_core {
        for (var, proto) in [
            ("VLESS_PORT", "vless"),
            ("XHTTP_PORT", "vless"),
            ("SS_PORT", "shadowsocks"),
        ] {
            if var == "SS_PORT" && get("SS_IMPL") == "native" {
                continue;
            }
            emit(get(var), proto, &mut ports, &mut unparseable);
        }
    }
    for (var, proto) in [("SOCKS_PORT", "socks"), ("TROJAN_PORT", "trojan")] {
        let raw = get(var);
        if raw.is_empty() {
            continue;
        }
        let Some(p) = parse_port_val(raw) else {
            unparseable = true;
            continue;
        };
        // Exclude only when sing-box provably serves it AND xray
        // provably does not.
        if cfg_has_proto_port(root, "sing-box", proto, p) == Some(true)
            && cfg_has_proto_port(root, "xray", proto, p) == Some(false)
        {
            continue;
        }
        ports.push((p, proto));
    }
    emit(get("XHTTP_CDN_PORT"), "vless", &mut ports, &mut unparseable);
    if get("VLESS_ENC") != "0" && xray_core {
        for (leg, ordinary, tag) in [
            ("VLESS_ENC_PORT", "VLESS_PORT", "vision-enc"),
            ("VLESS_ENC_XHTTP_PORT", "XHTTP_PORT", "xhttp-enc"),
        ] {
            let raw = get(leg);
            if raw.is_empty() {
                continue;
            }
            let live = parse_port_val(raw)
                .map(|p| live_enc_leg(root, tag, p))
                .unwrap_or(false);
            if get(ordinary).is_empty() && !live {
                continue;
            }
            emit(raw, "vless", &mut ports, &mut unparseable);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    (ports, unparseable, false)
}

/// Bash coverage tri-state: 0 full cover, 1 verified missing
/// expected inbound, 2 unverifiable. M13: any unparseable
/// expected port or unknown .env is unverifiable (never full
/// cover), and the port must be served by the expected
/// protocol -- the same port with the wrong protocol is not
/// cover.
fn coverage(root: &Path, cfg: &Value) -> i32 {
    let (expected, unparseable, env_unknown) = expected_inbounds(root);
    if env_unknown || unparseable {
        return 2;
    }
    if expected.is_empty() {
        // B-C26: no expected ports but a config carrying data
        // inbounds is unverifiable, not vacuous full cover.
        let has_data = cfg
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .any(|ib| ib.get("tag").and_then(|t| t.as_str()) != Some("api"))
            })
            .unwrap_or(false);
        return if has_data { 2 } else { 0 };
    }
    let inbounds = cfg
        .get("inbounds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let covered = expected.iter().all(|(port, proto)| {
        inbounds.iter().any(|ib| {
            ib.get("tag").and_then(|t| t.as_str()) != Some("api")
                && ib.get("protocol").and_then(|p| p.as_str()) == Some(proto)
                && port_value_matches(ib.get("port"), *port)
        })
    });
    if covered {
        0
    } else {
        1
    }
}

/// Inbound identity set (tag|protocol|client ids) for the
/// desired-config equality gate.
fn identity(cfg: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) {
        for ib in inbounds {
            let tag = ib.get("tag").and_then(|v| v.as_str()).unwrap_or("");
            if tag == "api" {
                continue;
            }
            let proto = ib.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
            let mut clients: Vec<String> = Vec::new();
            if let Some(arr) = ib.pointer("/settings/clients").and_then(|v| v.as_array()) {
                for c in arr {
                    let id = c
                        .get("id")
                        .and_then(|v| v.as_str())
                        .or_else(|| c.get("password").and_then(|v| v.as_str()))
                        .or_else(|| c.get("email").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    clients.push(id.to_string());
                }
            }
            clients.sort();
            ids.push(format!("{tag}|{proto}|{}", clients.join(",")));
        }
    }
    ids.sort();
    ids
}

/// Desired state: pair file authoritative, legacy fallback,
/// default RUNNING. Corrupt state is an error, never a guess.
fn desired_state(root: &Path) -> Result<String, String> {
    let pair = root.join("etc/ddr/.traffic-pair-state");
    // Only NotFound means absent; any other metadata error is
    // unknown state, never a RUNNING guess.
    let pair_exists = match fs::symlink_metadata(&pair) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("desired pair state metadata: {e}")),
    };
    if pair_exists {
        let text = crate::safe_open::read_capped_string(&pair, 4096)
            .map_err(|e| format!("desired pair state unreadable: {e}"))?;
        let mut lines = text.lines();
        let line = lines.next().unwrap_or("");
        if lines.any(|l| !l.trim().is_empty()) {
            return Err("desired pair state corrupt (extra lines)".into());
        }
        let Some((desired, period)) = line.trim().split_once('|') else {
            return Err("desired pair state corrupt (no separator)".into());
        };
        if !matches!(
            desired,
            "RUNNING" | "TRAFFIC_BLOCKED" | "MANUAL_STOPPED" | "MAINTENANCE"
        ) {
            return Err(format!("desired pair state corrupt ({desired:?})"));
        }
        let period_ok = period.is_empty()
            || (period.len() == 7
                && period.as_bytes()[4] == b'-'
                && period.bytes().enumerate().all(|(i, b)| {
                    if i == 4 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                }));
        if !period_ok {
            return Err("desired pair state corrupt (period)".into());
        }
        return Ok(desired.to_string());
    }
    let legacy = root.join("etc/ddr/.desired_state");
    let legacy_exists = match fs::symlink_metadata(&legacy) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("desired state metadata: {e}")),
    };
    if legacy_exists {
        let text = crate::safe_open::read_capped_string(&legacy, 4096)
            .map_err(|e| format!("desired state unreadable: {e}"))?;
        let v = text.trim();
        if matches!(
            v,
            "RUNNING" | "TRAFFIC_BLOCKED" | "MANUAL_STOPPED" | "MAINTENANCE"
        ) {
            return Ok(v.to_string());
        }
        return Err(format!("desired state corrupt ({v:?})"));
    }
    Ok("RUNNING".into())
}

fn cleanup_pending(root: &Path) -> bool {
    // Fail-closed: only NotFound proves absence. Any other
    // error means cleanup state is unconfirmable -> defer.
    match fs::symlink_metadata(root.join(PUBLISH_PENDING_REL)) {
        Ok(_) => return true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    let dir = root.join("etc/ddr/users.d");
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for entry in rd {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => return true,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".cleanup-pending") {
            match crate::safe_open::read_capped_string(entry.path(), 65536) {
                Ok(text) => {
                    let is_xray = serde_json::from_str::<Value>(&text)
                        .ok()
                        .and_then(|v| v.get("core").and_then(|c| c.as_str()).map(|c| c == "xray"))
                        .unwrap_or_else(|| {
                            text.contains("\"core\":\"xray\"")
                                || text.contains("\"core\": \"xray\"")
                        });
                    if is_xray {
                        return true;
                    }
                }
                // Unreadable cleanup marker: core unconfirmable.
                Err(_) => return true,
            }
        }
    }
    false
}

#[derive(Clone)]
struct MarkerRec {
    status: String,
    sha: String,
    epoch: i64,
    detail: String,
}

fn marker_records(root: &Path) -> io::Result<Vec<MarkerRec>> {
    let path = root.join(MARKER_REL);
    let text = match crate::safe_open::read_capped_string(&path, 1024 * 1024) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut recs = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 4 {
            continue;
        }
        if !matches!(f[0], "restored" | "failed" | "attempt") {
            continue;
        }
        if f[1].len() != 64 || !f[1].bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(epoch) = f[2].parse::<i64>() else {
            continue;
        };
        if epoch < 0 {
            continue;
        }
        recs.push(MarkerRec {
            status: f[0].into(),
            sha: f[1].to_ascii_lowercase(),
            epoch,
            detail: f[3].into(),
        });
    }
    Ok(recs)
}

/// Cooldown / rate gate. Returns Some(reason) when recovery is
/// currently forbidden. Future-dated records never gate.
fn marker_gate(recs: &[MarkerRec], now: i64) -> Option<String> {
    let restored_24h = recs
        .iter()
        .filter(|r| r.status == "restored" && r.epoch <= now && now.saturating_sub(r.epoch) < 86400)
        .count();
    if restored_24h >= 3 {
        return Some(format!("rate limit: {restored_24h} restores in 24h"));
    }
    let last = recs.iter().rev().find(|r| r.epoch <= now)?;
    let age = now.saturating_sub(last.epoch);
    match last.status.as_str() {
        "restored" if age < 86400 => Some(format!("cooldown: restored {age}s ago")),
        "failed" | "attempt" if age < 3600 => {
            Some(format!("cooldown: {} {}s ago", last.status, age))
        }
        _ => None,
    }
}

/// Valid config but a recent restart/restore-perm failure for
/// this exact sha with no later restore: latch stopped.
fn marker_latch(recs: &[MarkerRec], sha: &str, now: i64) -> bool {
    let mut latched = false;
    for r in recs {
        if r.sha != sha || r.epoch > now {
            continue;
        }
        if r.status == "failed"
            && matches!(r.detail.as_str(), "restart-failed" | "restore-perm-failed")
            && now.saturating_sub(r.epoch) < 3600
        {
            latched = true;
        } else if r.status == "restored" {
            latched = false;
        }
    }
    latched
}

fn marker_append(root: &Path, status: &str, sha: &str, detail: &str) -> io::Result<()> {
    let path = root.join(MARKER_REL);
    let old = match crate::safe_open::read_capped(&path, 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut text = String::from_utf8(old)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "marker not UTF-8"))?;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("{status} {sha} {} {detail}\n", now_epoch()));
    // B-C26: prune to the last 500 records; an ever-growing
    // marker eventually exceeds the 1MiB read cap and latches
    // recovery off forever.
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > 500 {
        text = lines[lines.len() - 500..].join("\n");
        text.push('\n');
    }
    crate::safe_open::ensure_state_dir(root)?;
    crate::tx::atomic_write(&path, text.as_bytes(), 0o600)
}

fn write_status(root: &Path, lines: &[String]) {
    let path = root.join(STATUS_REL);
    let _ = crate::safe_open::ensure_state_dir(root);
    let mut text = lines.join("\n");
    text.push('\n');
    let _ = crate::tx::atomic_write(&path, text.as_bytes(), 0o600);
}

struct Svc {
    init: Init,
    live: bool,
}

impl Svc {
    /// Some(true)=active, Some(false)=inactive/failed,
    /// None=unknown (query failed). Unknown is never "stopped".
    fn state(&self, exec: &mut dyn Executor) -> Option<bool> {
        if !self.live {
            return None;
        }
        match self.init {
            Init::Systemd => {
                let (_, stdout) = exec
                    .run_rc(
                        &[
                            "systemctl",
                            "show",
                            "-p",
                            "ActiveState",
                            "--value",
                            "xray.service",
                        ],
                        b"",
                    )
                    .ok()?;
                match stdout.trim() {
                    "active" => Some(true),
                    "inactive" | "failed" => Some(false),
                    _ => None,
                }
            }
            Init::OpenRc => {
                let (code, _) = exec.run_rc(&["rc-service", "xray", "status"], b"").ok()?;
                match code {
                    0 => Some(true),
                    3 | 16 | 32 => Some(false),
                    _ => None,
                }
            }
        }
    }

    /// Stop and verify inactive. Sandbox (record executor):
    /// command recorded, inactive assumed and reported as such
    /// by the caller. Live: poll up to ~10s.
    fn stop_verified(&self, exec: &mut dyn Executor) -> bool {
        let argv: &[&str] = match self.init {
            Init::Systemd => &["systemctl", "stop", "xray.service"],
            Init::OpenRc => &["rc-service", "xray", "stop"],
        };
        let _ = exec.run(argv);
        if !self.live {
            return true;
        }
        for _ in 0..20 {
            if self.state(exec) == Some(false) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        self.state(exec) == Some(false)
    }

    /// One controlled restart; live verifies active after 2s.
    fn restart_verified(&self, exec: &mut dyn Executor) -> bool {
        let argv: &[&str] = match self.init {
            Init::Systemd => &["systemctl", "restart", "xray.service"],
            Init::OpenRc => &["rc-service", "xray", "restart"],
        };
        if exec.run(argv).is_err() {
            return false;
        }
        if !self.live {
            return true;
        }
        std::thread::sleep(Duration::from_secs(2));
        self.state(exec) == Some(true)
    }
}

/// Offline `xray run -test`. rc 0 valid, 23 confirmed config
/// fault, anything else inconclusive (124 timeout, 127 spawn).
fn xray_test(root: &Path, cfg_path: &Path) -> i32 {
    let bin = root.join(BIN_REL);
    let asset = root.join("usr/local/share/xray");
    let bin_s = bin.to_string_lossy().into_owned();
    let cfg_s = cfg_path.to_string_lossy().into_owned();
    let asset_s = asset.to_string_lossy().into_owned();
    match crate::safe_open::run_bounded_env(
        &bin_s,
        &["run", "-test", "-config", &cfg_s],
        None,
        Duration::from_secs(30),
        256 * 1024,
        256 * 1024,
        &[("XRAY_LOCATION_ASSET", &asset_s)],
    ) {
        Ok((code, _, _)) => code,
        Err(e) if e.kind() == io::ErrorKind::NotFound => 127,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => 124,
        Err(_) => 126,
    }
}

fn test_candidate_bytes(root: &Path, bytes: &[u8]) -> i32 {
    let Ok(dir) = crate::safe_open::ensure_state_dir(root) else {
        return 126;
    };
    let mut rnd = [0u8; 8];
    use std::io::Read as _;
    let _ = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rnd));
    let tmp = dir.join(format!(
        ".autorecover-test-{}-{:016x}.json",
        std::process::id(),
        u64::from_le_bytes(rnd)
    ));
    if crate::tx::atomic_write(&tmp, bytes, 0o600).is_err() {
        return 126;
    }
    let rc = xray_test(root, &tmp);
    let _ = fs::remove_file(&tmp);
    rc
}

struct Candidate {
    bytes: Vec<u8>,
    source: String,
    coverage: i32,
}

/// True when a candidate config carries a client identity that
/// the users registry has revoked/disabled/blocked (B-C26:
/// backup fallback must not resurrect revoked users).
fn candidate_has_revoked(root: &Path, cfg: &Value) -> bool {
    let Ok(regs) = crate::users::list_registries(root) else {
        return true; // corrupt registry: fail closed
    };
    let mut banned: Vec<String> = Vec::new();
    for reg in &regs {
        if reg.get("core").and_then(|v| v.as_str()) != Some("xray") {
            continue;
        }
        if let Some(rows) = reg.get("revoked").and_then(|v| v.as_array()) {
            for u in rows {
                for f in ["uuid", "secret", "email"] {
                    if let Some(v) = u.get(f).and_then(|x| x.as_str()) {
                        if !v.is_empty() {
                            banned.push(v.to_string());
                        }
                    }
                }
            }
        }
        if let Some(rows) = reg.get("users").and_then(|v| v.as_array()) {
            for u in rows {
                let off = u.get("disabled").and_then(|v| v.as_bool()) == Some(true)
                    || u.get("blocked")
                        .and_then(|v| v.as_str())
                        .is_some_and(|b| !b.is_empty());
                if off {
                    for f in ["uuid", "secret", "email"] {
                        if let Some(v) = u.get(f).and_then(|x| x.as_str()) {
                            if !v.is_empty() {
                                banned.push(v.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    if banned.is_empty() {
        return false;
    }
    let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    inbounds.iter().any(|ib| {
        ib.pointer("/settings/clients")
            .and_then(|v| v.as_array())
            .map(|clients| {
                clients.iter().any(|c| {
                    ["id", "password", "email"].iter().any(|f| {
                        c.get(f)
                            .and_then(|v| v.as_str())
                            .is_some_and(|v| banned.iter().any(|b| b == v))
                    })
                })
            })
            .unwrap_or(false)
    })
}

/// Desired-config candidate: strict file shape, offline test,
/// exact expected-port equality, identity match with live.
fn desired_candidate(root: &Path, live_cfg: Option<&Value>) -> Option<Candidate> {
    let path = root.join(DESIRED_REL);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    if meta.len() == 0 || meta.len() > MAX_CFG_BYTES as u64 {
        return None;
    }
    if root == Path::new("/") && (meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o077 != 0) {
        return None;
    }
    let bytes = crate::safe_open::read_capped(&path, MAX_CFG_BYTES as u64).ok()?;
    if test_candidate_bytes(root, &bytes) != 0 {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let cfg = crate::jsonc::parse_jsonc(text).ok()?;
    let (expected, unparseable, env_unknown) = expected_ports(root);
    if env_unknown || unparseable {
        return None;
    }
    let mut have = cfg_ports(&cfg);
    have.sort_unstable();
    have.dedup();
    if have != expected {
        return None;
    }
    if let Some(live) = live_cfg {
        // Coverage/ports already match exactly above. Identity
        // must not demand equality (N-26): a live config that lost
        // an inbound is exactly the case autorecover exists for.
        // Every live inbound must be present identically in the
        // desired config (live identity subset of desired); a
        // live inbound the desired config does not know (foreign
        // clients/tags) still refuses.
        let desired_ids = identity(&cfg);
        if !identity(live).iter().all(|id| desired_ids.contains(id)) {
            return None;
        }
        // B-C26: for tags present in live, desired must not add
        // clients live does not have (revoked/foreign credential
        // resurrection). Extra tags are the lost-inbound case.
        let live_tags: Vec<&str> = live
            .get("inbounds")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|ib| ib.get("tag").and_then(|t| t.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        for id in &desired_ids {
            let tag = id.split('|').next().unwrap_or("");
            if live_tags.contains(&tag) && !identity(live).contains(id) {
                return None;
            }
        }
        if candidate_has_revoked(root, &cfg) {
            return None;
        }
    }
    Some(Candidate {
        bytes,
        source: "desired-config".into(),
        coverage: 0,
    })
}

/// Backup candidates newest-first (bundle dirs with
/// manifest.json, legacy A-Box-backup-*.tar.gz), at most 5
/// examined. Enumeration error (not NotFound) is an Err so the
/// caller takes the failed+stop path, never silent skip.
fn backup_candidates(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<(SystemTime, PathBuf)> = Vec::new();
    for dir in [
        root.join("etc/ddr/backups"),
        root.join("root/A-Box-backups"),
    ] {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in rd {
            let entry = entry?;
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_bundle = meta.is_dir() && path.join("manifest.json").is_file();
            let is_legacy =
                meta.is_file() && name.starts_with("A-Box-backup-") && name.ends_with(".tar.gz");
            if is_bundle || is_legacy {
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                found.push((mtime, path));
            }
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    Ok(found.into_iter().map(|(_, p)| p).collect())
}

/// Publish the live config as the desired config after a
/// rewrite (delegates to tx::publish_xray_desired).
pub fn publish_desired_best_effort(root: &Path) -> bool {
    crate::tx::publish_xray_desired(root)
}

fn divergence_lines(root: &Path, installed: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    match coverage(root, installed) {
        1 => {
            let (expected, _, _) = expected_ports(root);
            let have = cfg_ports(installed);
            let missing: Vec<String> = expected
                .iter()
                .filter(|p| !have.contains(p))
                .map(|p| p.to_string())
                .collect();
            lines.push(format!(
                "DIVERGENCE: restored config misses expected ports {}",
                missing.join(",")
            ));
        }
        2 => lines.push("DIVERGENCE UNVERIFIABLE: expected ports unknown".into()),
        _ => {}
    }
    // Standalone link survivor: a trojan/socks link still
    // published while the restored config has no such inbound.
    let protos: Vec<String> = installed
        .get("inbounds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|ib| {
                    ib.get("protocol")
                        .and_then(|p| p.as_str())
                        .or_else(|| ib.get("type").and_then(|p| p.as_str()))
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let dir = root.join("etc/ddr/standalone-links.d");
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            for proto in ["trojan", "socks"] {
                let served = protos
                    .iter()
                    .any(|p| p == proto || (proto == "socks" && p == "mixed"));
                if name.contains(proto) && !served {
                    lines.push(format!(
                        "DIVERGENCE: standalone {proto} link {name} survives but restored config has no {proto} inbound"
                    ));
                }
            }
        }
    }
    lines
}

fn latched_stop(
    root: &Path,
    svc: &Svc,
    exec: &mut dyn Executor,
    reason: &str,
    mut lines: Vec<String>,
) -> Outcome {
    if svc.stop_verified(exec) {
        lines.push(format!(
            "xray stopped and latched: {reason}; manual restore required (see {STATUS_REL})"
        ));
        write_status(root, &lines);
        out(1, lines)
    } else {
        lines.push(format!(
            "xray stop could not be verified ({reason}); not claiming latched"
        ));
        write_status(root, &lines);
        out(2, lines)
    }
}

/// Full autorecover tick. `live` = dual gate passed (real
/// executor); sandbox roots run the same logic with a record
/// executor and say so. Production root without live refuses:
/// it cannot honestly stop/restart anything.
pub fn run(root: &Path, exec: &mut dyn Executor, live: bool) -> Outcome {
    let mut lines: Vec<String> = Vec::new();
    if root == Path::new("/") && !live {
        return out(
            2,
            vec![
                "autorecover on production root needs --live + ABOX_RS_ALLOW_LIVE=1 + prod-apply approval; refusing to claim recovery".into(),
            ],
        );
    }
    if !live {
        lines.push("sandbox root: service actions recorded, not executed on host".into());
    }
    let managed = ["etc/systemd/system/xray.service", "etc/init.d/xray"]
        .iter()
        .any(|rel| {
            crate::safe_open::read_capped_string(root.join(rel), crate::safe_open::CAP_CONFIG_BYTES)
                .map(|t| {
                    t.lines()
                        .any(|l| l.trim_end_matches('\r') == "# Managed by A-Box")
                })
                .unwrap_or(false)
        });
    let cfg_path = root.join(CFG_REL);
    let cfg_meta = fs::symlink_metadata(&cfg_path).ok();
    let bin_meta = fs::symlink_metadata(root.join(BIN_REL)).ok();
    let bin_ok = bin_meta
        .as_ref()
        .map(|m| m.is_file() && m.mode() & 0o111 != 0)
        .unwrap_or(false);
    let cfg_ok = cfg_meta
        .as_ref()
        .map(|m| m.is_file() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if !managed || !cfg_ok || !bin_ok {
        lines.push("not applicable: no A-Box managed xray unit/config/binary".into());
        return out(2, lines);
    }
    match desired_state(root) {
        Ok(s) if s == "RUNNING" => {}
        Ok(s) => {
            lines.push(format!("desired state {s} (not RUNNING); not applicable"));
            return out(2, lines);
        }
        Err(e) => {
            lines.push(format!("desired state error: {e}; inconclusive"));
            return out(2, lines);
        }
    }
    if cleanup_pending(root) {
        lines.push("cleanup/publish todo pending; autorecover deferred".into());
        return out(2, lines);
    }
    // B-C26/S09: run-level non-blocking lock (caller also holds
    // the tx lock; this guards direct/cron overlap).
    let _run_lock = {
        use std::os::unix::io::AsRawFd;
        let _ = crate::safe_open::ensure_state_dir(root);
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("etc/ddr/.autorecover.lock"))
        {
            Ok(f) => {
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                    lines.push("another autorecover run holds the lock; deferred".into());
                    return out(2, lines);
                }
                Some(f)
            }
            Err(e) => {
                lines.push(format!("autorecover lock unavailable: {e}; inconclusive"));
                return out(2, lines);
            }
        }
    };
    let bad_bytes = match crate::safe_open::read_capped(&cfg_path, 16 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) => {
            lines.push(format!("live config unreadable: {e}; inconclusive"));
            return out(2, lines);
        }
    };
    let bad_sha = crate::tx::sha256_hex(&bad_bytes);
    let live_cfg = std::str::from_utf8(&bad_bytes)
        .ok()
        .and_then(|t| crate::jsonc::parse_jsonc(t).ok());
    let svc = Svc {
        init: Init::detect(root),
        live,
    };
    let test_rc = xray_test(root, &cfg_path);
    let reason = match test_rc {
        0 => {
            // N-56: an unreadable marker must not bypass the latch
            // (same fail-closed口径 as the recovery path below).
            let recs = match marker_records(root) {
                Ok(r) => r,
                Err(e) => {
                    lines.push(format!("marker unreadable: {e}"));
                    return latched_stop(root, &svc, exec, "marker unreadable", lines);
                }
            };
            if marker_latch(&recs, &bad_sha, now_epoch()) {
                return latched_stop(
                    root,
                    &svc,
                    exec,
                    "recent restart/restore-perm failure for current config sha",
                    lines,
                );
            }
            match live_cfg.as_ref().map(|c| coverage(root, c)) {
                Some(1) => "valid config does not cover expected data inbounds".to_string(),
                _ => {
                    lines.push("xray config valid; nothing to recover".into());
                    return out(2, lines);
                }
            }
        }
        23 => "xray offline test rc=23 (confirmed config fault)".to_string(),
        other => {
            lines.push(format!(
                "xray offline test rc={other} inconclusive; config left untouched"
            ));
            return out(2, lines);
        }
    };
    lines.push(format!("autorecover triggered: {reason}"));
    let recs = match marker_records(root) {
        Ok(r) => r,
        Err(e) => {
            lines.push(format!("marker unreadable: {e}"));
            return latched_stop(root, &svc, exec, "marker unreadable", lines);
        }
    };
    if let Some(gate) = marker_gate(&recs, now_epoch()) {
        return latched_stop(root, &svc, exec, &gate, lines);
    }
    // Attempt record before any side effect.
    if let Err(e) = marker_append(root, "attempt", &bad_sha, "autorecover") {
        lines.push(format!("attempt marker write failed: {e}"));
        return latched_stop(root, &svc, exec, "attempt marker unwritable", lines);
    }
    // Candidate selection: desired first, then backups.
    let mut chosen: Option<Candidate> = desired_candidate(root, live_cfg.as_ref());
    let mut fallback: Option<Candidate> = None;
    if chosen.is_none() {
        match backup_candidates(root) {
            Ok(list) => {
                // N-67: pre-filter bundle dirs to those whose
                // manifest lists the xray config, so five newest
                // non-xray/corrupt bundles cannot hide a usable
                // sixth. Legacy tarballs cannot be peeked cheaply
                // and always pass the filter. Cap examined at 25.
                let filtered: Vec<&PathBuf> = list
                    .iter()
                    .filter(|src| {
                        let manifest = src.join("manifest.json");
                        if !manifest.is_file() {
                            return true;
                        }
                        crate::safe_open::read_capped_string(
                            &manifest,
                            crate::safe_open::CAP_CONFIG_BYTES,
                        )
                        .map(|t| t.contains(CFG_REL))
                        .unwrap_or(true)
                    })
                    .collect();
                for src in filtered.iter().take(25) {
                    let bytes = match crate::apply::backup_verified_file(root, src, CFG_REL) {
                        Ok(Some(b)) => b,
                        Ok(None) => continue,
                        Err(e) => {
                            lines.push(format!("backup {} not trusted/usable: {e}", src.display()));
                            continue;
                        }
                    };
                    if bytes.is_empty() || bytes.len() > MAX_CFG_BYTES {
                        continue;
                    }
                    if test_candidate_bytes(root, &bytes) != 0 {
                        continue;
                    }
                    let Some(cfg) = std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(|t| crate::jsonc::parse_jsonc(t).ok())
                    else {
                        continue;
                    };
                    if candidate_has_revoked(root, &cfg) {
                        lines.push(format!(
                            "backup {} carries revoked/disabled user credential(s); skipped",
                            src.display()
                        ));
                        continue;
                    }
                    let cand = Candidate {
                        bytes,
                        source: format!("backup {}", src.display()),
                        coverage: coverage(root, &cfg),
                    };
                    match cand.coverage {
                        0 => {
                            chosen = Some(cand);
                            break;
                        }
                        // M13: incomplete (1) and unverifiable (2)
                        // candidates are fallback only; using one
                        // is PARTIAL, never clean success.
                        _ if fallback.is_none() => {
                            fallback = Some(cand);
                        }
                        _ => {}
                    }
                }
            }
            Err(e) => {
                lines.push(format!("backup enumeration failed: {e}"));
                let _ = marker_append(root, "failed", &bad_sha, "backup-enum-failed");
                return latched_stop(root, &svc, exec, "backup enumeration failed", lines);
            }
        }
    }
    let divergent_fallback = chosen.is_none() && fallback.is_some();
    let Some(cand) = chosen.or(fallback) else {
        let _ = marker_append(root, "failed", &bad_sha, "no-candidate");
        return latched_stop(
            root,
            &svc,
            exec,
            "no trusted recovery candidate (desired/backup)",
            lines,
        );
    };
    if divergent_fallback {
        lines.push(
            "DIVERGENCE: using coverage-incomplete backup fallback (no full-cover candidate)"
                .into(),
        );
    }
    // Pre-install re-verification.
    let cur_sha = crate::safe_open::read_capped(&cfg_path, 16 * 1024 * 1024)
        .map(|b| crate::tx::sha256_hex(&b))
        .unwrap_or_default();
    if cur_sha != bad_sha {
        lines.push("live config changed during recovery; aborting".into());
        return out(2, lines);
    }
    match desired_state(root) {
        Ok(s) if s == "RUNNING" => {}
        _ => {
            lines.push("desired state changed during recovery; aborting".into());
            return out(2, lines);
        }
    }
    // Preserve broken config, install candidate atomically.
    let broken_rel = format!("etc/ddr/xray-config.broken-{}.json", &bad_sha[..12]);
    if let Err(e) = crate::tx::atomic_write(&root.join(&broken_rel), &bad_bytes, 0o600) {
        lines.push(format!("preserving broken config failed: {e}"));
        let _ = marker_append(root, "failed", &bad_sha, "preserve-failed");
        return latched_stop(root, &svc, exec, "preserve broken config failed", lines);
    }
    lines.push(format!("broken config preserved at {broken_rel}"));
    if let Err(e) = crate::tx::atomic_write(&cfg_path, &cand.bytes, 0o640) {
        lines.push(format!("installing recovered config failed: {e}"));
        let _ = marker_append(root, "failed", &bad_sha, "install-failed");
        return latched_stop(root, &svc, exec, "install recovered config failed", lines);
    }
    let installed_sha = crate::tx::sha256_hex(&cand.bytes);
    if let Err(e) = crate::tx::chown_service_config(root, CFG_REL) {
        lines.push(format!("runtime ownership fix failed: {e}"));
        let _ = marker_append(root, "failed", &installed_sha, "restore-perm-failed");
        return latched_stop(root, &svc, exec, "restore-perm-failed", lines);
    }
    if !svc.restart_verified(exec) {
        let _ = marker_append(root, "failed", &installed_sha, "restart-failed");
        return latched_stop(
            root,
            &svc,
            exec,
            "restart after restore failed (not trying older backups)",
            lines,
        );
    }
    lines.push(format!(
        "recovered xray config from {}; service restarted",
        cand.source
    ));
    // CN-block segment sync; restart once more if it changed
    // the config. Sync failure never undoes a running service,
    // but with cn-block ON it is a partial failure (rc5, N-04),
    // never ordinary success: the restored config may not carry
    // the mainland block.
    // M13: unknown policy state counts as on for the partial
    // verdict; corrupt policy must not fail open to rc0.
    let cn_on = crate::schema::cn_block_state(root) != "false";
    let mut sync_failed = false;
    match crate::cnblock::sync_configs_dialect(root, crate::cnblock::xray_dialect_at(root)) {
        Ok(notes) => {
            for n in notes {
                lines.push(format!("cn-block sync: {n}"));
            }
            // N-56: a failed read-back is a sync failure, never
            // an empty SHA written to the marker.
            let after = match crate::safe_open::read_capped(&cfg_path, 16 * 1024 * 1024) {
                Ok(b) => crate::tx::sha256_hex(&b),
                Err(e) => {
                    sync_failed = true;
                    lines.push(format!(
                        "cn-block sync read-back failed (service left up): {e}"
                    ));
                    installed_sha.clone()
                }
            };
            if after != installed_sha {
                if svc.restart_verified(exec) {
                    lines.push("cn-block sync changed config; restarted again".into());
                } else {
                    // N-56: roll back to the restart-verified
                    // candidate bytes and restart again; cn-block
                    // then does not take effect, which is PARTIAL
                    // (rc5) when cn-block is on, never silent.
                    let _ = marker_append(root, "failed", &after, "restart-failed");
                    match crate::tx::atomic_write(&cfg_path, &cand.bytes, 0o640)
                        .and_then(|()| crate::tx::chown_service_config(root, CFG_REL).map(|_| ()))
                    {
                        Ok(()) if svc.restart_verified(exec) => {
                            sync_failed = true;
                            lines.push(
                                "restart after cn-block sync failed; rolled back to verified candidate and restarted (cn-block not in effect)"
                                    .into(),
                            );
                        }
                        Ok(()) => {
                            return latched_stop(
                                root,
                                &svc,
                                exec,
                                "restart after cn-block sync failed and rollback restart also failed",
                                lines,
                            );
                        }
                        Err(e) => {
                            lines.push(format!("cn-block rollback write failed: {e}"));
                            return latched_stop(
                                root,
                                &svc,
                                exec,
                                "restart after cn-block sync failed; rollback failed",
                                lines,
                            );
                        }
                    }
                }
            }
        }
        Err(e) => {
            sync_failed = true;
            lines.push(format!("cn-block sync failed (service left up): {e}"));
        }
    }
    // N-56: never write sha256("") as the restored marker; on
    // read failure record the installed candidate SHA (the last
    // verified bytes) and say so.
    let (final_bytes, final_sha) = match crate::safe_open::read_capped(&cfg_path, 16 * 1024 * 1024)
    {
        Ok(b) => {
            let sha = crate::tx::sha256_hex(&b);
            (b, sha)
        }
        Err(e) => {
            lines.push(format!(
                "final config read-back failed ({e}); marker records installed candidate sha"
            ));
            (cand.bytes.clone(), installed_sha.clone())
        }
    };
    let marker_failed = match marker_append(root, "restored", &final_sha, "autorecover") {
        Ok(()) => false,
        Err(e) => {
            lines.push(format!(
                "restored marker write failed ({e}); cooldown/rate-limit record lost"
            ));
            true
        }
    };
    if let Some(cfg) = std::str::from_utf8(&final_bytes)
        .ok()
        .and_then(|t| crate::jsonc::parse_jsonc(t).ok())
    {
        lines.extend(divergence_lines(root, &cfg));
    } else {
        lines.push("DIVERGENCE UNVERIFIABLE: installed config unparseable".into());
    }
    let _ = publish_desired_best_effort(root);
    // PARTIAL verdict lands in the status file too: compose
    // before write_status, not after.
    let mut partial = false;
    if divergent_fallback {
        partial = true;
        lines.push(
            "PARTIAL(rc5): recovered from a coverage-incomplete/unverifiable backup fallback"
                .into(),
        );
    }
    if sync_failed && cn_on {
        partial = true;
        lines.push(
            "PARTIAL(rc5): xray recovered but cn-block sync failed; mainland block may not be enforced"
                .into(),
        );
    }
    if marker_failed {
        partial = true;
        lines.push(
            "PARTIAL(rc5): xray recovered but restored marker write failed; rate-limit record lost"
                .into(),
        );
    }
    write_status(root, &lines);
    if partial {
        return out(5, lines);
    }
    out(0, lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    struct FakeExec {
        calls: Vec<Vec<String>>,
        fail_restart: bool,
    }
    impl Executor for FakeExec {
        fn run(&mut self, argv: &[&str]) -> io::Result<()> {
            self.calls
                .push(argv.iter().map(|s| s.to_string()).collect());
            if self.fail_restart && argv.contains(&"restart") {
                return Err(io::Error::other("restart boom"));
            }
            Ok(())
        }
        fn log(&self) -> Vec<String> {
            self.calls.iter().map(|c| c.join(" ")).collect()
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("abox-autorecover-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in [
            "etc/systemd/system",
            "etc/ddr",
            "usr/local/bin",
            "usr/local/etc/xray",
            "usr/local/share/xray",
        ] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        fs::write(
            d.join("etc/systemd/system/xray.service"),
            "# Managed by A-Box\n[Service]\n",
        )
        .unwrap();
        // Fake xray: rc23 when config contains BAD, else valid.
        let bin = d.join(BIN_REL);
        fs::write(
            &bin,
            "#!/bin/sh\nif grep -q BAD \"$4\"; then exit 23; fi\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(d.join("etc/ddr/.env"), "CORE=xray\nVLESS_PORT=443\n").unwrap();
        fs::write(d.join("etc/ddr/.traffic-pair-state"), "RUNNING|\n").unwrap();
        d
    }

    fn good_cfg() -> String {
        "{\"inbounds\":[{\"tag\":\"api\",\"protocol\":\"dokodemo-door\",\"port\":10085},{\"tag\":\"vless\",\"protocol\":\"vless\",\"port\":443,\"settings\":{\"clients\":[{\"id\":\"u1\"}]}}]}".into()
    }

    #[test]
    fn valid_config_rc2_and_desired_not_running_rc2() {
        let root = scratch("valid");
        fs::write(root.join(CFG_REL), good_cfg()).unwrap();
        let mut exec = FakeExec::default();
        assert_eq!(run(&root, &mut exec, false).rc, 2);
        fs::write(
            root.join("etc/ddr/.traffic-pair-state"),
            "MANUAL_STOPPED|\n",
        )
        .unwrap();
        fs::write(root.join(CFG_REL), "BAD").unwrap();
        assert_eq!(run(&root, &mut exec, false).rc, 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn m13_coverage_unparseable_env_missing_wrong_proto() {
        let root = scratch("m13cov");
        let cfg: Value = serde_json::from_str(&good_cfg()).unwrap();
        assert_eq!(coverage(&root, &cfg), 0);
        // Wrong protocol on the expected port is not cover.
        let wrong: Value = serde_json::from_str(
            &good_cfg().replace("\"protocol\":\"vless\"", "\"protocol\":\"trojan\""),
        )
        .unwrap();
        assert_eq!(coverage(&root, &wrong), 1);
        // Unparseable expected port: unverifiable, not full cover.
        fs::write(
            root.join("etc/ddr/.env"),
            "CORE=xray\nVLESS_PORT=443\nXHTTP_PORT=abc\n",
        )
        .unwrap();
        assert_eq!(coverage(&root, &cfg), 2);
        // Missing .env: unknown, not vacuous full cover.
        fs::remove_file(root.join("etc/ddr/.env")).unwrap();
        assert_eq!(coverage(&root, &cfg), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rc23_restores_from_desired() {
        let root = scratch("desired");
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        fs::write(root.join(DESIRED_REL), good_cfg()).unwrap();
        let mut exec = FakeExec::default();
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 0, "{:?}", o.lines);
        // cn-block sync may re-render; assert semantics.
        let installed: Value =
            serde_json::from_str(&fs::read_to_string(root.join(CFG_REL)).unwrap()).unwrap();
        assert_eq!(cfg_ports(&installed), vec![443]);
        assert!(exec
            .calls
            .iter()
            .any(|c| c.contains(&"restart".to_string())));
        let marker = fs::read_to_string(root.join(MARKER_REL)).unwrap();
        assert!(marker.contains("restored"), "{marker}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_candidate_stops_rc1_and_cleanup_pending_rc2() {
        let root = scratch("nocand");
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        fs::write(root.join(PUBLISH_PENDING_REL), "pending\n").unwrap();
        let mut exec = FakeExec::default();
        assert_eq!(run(&root, &mut exec, false).rc, 2);
        fs::remove_file(root.join(PUBLISH_PENDING_REL)).unwrap();
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 1, "{:?}", o.lines);
        assert!(exec.calls.iter().any(|c| c.contains(&"stop".to_string())));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn desired_port_mismatch_rejected_and_cooldown_gate() {
        let root = scratch("mismatch");
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        // Desired serves 8443, expected 443: exact-set gate.
        fs::write(
            root.join(DESIRED_REL),
            good_cfg().replace("\"port\":443", "\"port\":8443"),
        )
        .unwrap();
        let mut exec = FakeExec::default();
        assert_eq!(run(&root, &mut exec, false).rc, 1);
        // Second tick inside attempt cooldown: gate stops, no
        // new attempt record.
        let before = fs::read_to_string(root.join(MARKER_REL)).unwrap();
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 1, "{:?}", o.lines);
        assert!(
            o.lines.iter().any(|l| l.contains("cooldown")),
            "{:?}",
            o.lines
        );
        assert_eq!(fs::read_to_string(root.join(MARKER_REL)).unwrap(), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_failure_latches_rc1() {
        let root = scratch("restartfail");
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        fs::write(root.join(DESIRED_REL), good_cfg()).unwrap();
        let mut exec = FakeExec {
            fail_restart: true,
            ..Default::default()
        };
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 1, "{:?}", o.lines);
        assert!(exec.calls.iter().any(|c| c.contains(&"stop".to_string())));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn backup_bundle_restore_and_publish_desired() {
        let root = scratch("backup");
        fs::write(root.join(CFG_REL), good_cfg()).unwrap();
        assert!(publish_desired_best_effort(&root));
        assert_eq!(
            fs::read_to_string(root.join(DESIRED_REL)).unwrap(),
            good_cfg()
        );
        let dest = root.join("etc/ddr/backups/b1");
        crate::apply::backup_create(&root, &dest).unwrap();
        // Break live config and remove desired: backup leg.
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        fs::remove_file(root.join(DESIRED_REL)).unwrap();
        let mut exec = FakeExec::default();
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 0, "{:?}", o.lines);
        let installed: Value =
            serde_json::from_str(&fs::read_to_string(root.join(CFG_REL)).unwrap()).unwrap();
        assert_eq!(cfg_ports(&installed), vec![443]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ds19_fail_closed_and_parsing() {
        // 1: metadata ENOTDIR != NotFound -> Err, not RUNNING guess
        let root = scratch("ds19a");
        fs::remove_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/ddr"), "x").unwrap();
        assert!(desired_state(&root).is_err());
        // 2: users.d unreadable-as-dir -> pending (defer)
        assert!(cleanup_pending(&root));
        let _ = fs::remove_dir_all(&root);
        let root = scratch("ds19b");
        fs::create_dir_all(root.join("etc/ddr/users.d/x.cleanup-pending")).unwrap();
        assert!(cleanup_pending(&root), "unreadable cleanup file must defer");
        // 5: garbage after blank second line
        fs::write(
            root.join("etc/ddr/.traffic-pair-state"),
            "RUNNING|\n\nGARBAGE\n",
        )
        .unwrap();
        assert!(desired_state(&root).is_err());
        let _ = fs::remove_dir_all(&root);
        // 3: quoted value + comment, tab comment
        let m = parse_env_last(
            "VLESS_PORT=\"443\" # comment\nXHTTP_PORT=8443\t# c\nSS_PORT='8388' # c\n",
        );
        assert_eq!(m["VLESS_PORT"], "443");
        assert_eq!(m["XHTTP_PORT"], "8443");
        assert_eq!(m["SS_PORT"], "8388");
        // 4: string/range ports
        let root = scratch("ds19c");
        fs::create_dir_all(root.join("etc/sing-box")).unwrap();
        fs::write(
            root.join("etc/sing-box/config.json"),
            "{\"inbounds\":[{\"type\":\"mixed\",\"listen_port\":\"1080\"}]}",
        )
        .unwrap();
        assert_eq!(
            cfg_has_proto_port(&root, "sing-box", "socks", 1080),
            Some(true)
        );
        fs::write(root.join(CFG_REL),
            "{\"inbounds\":[{\"tag\":\"vision-enc\",\"protocol\":\"vless\",\"port\":\"8440-8450\"}]}").unwrap();
        assert!(live_enc_leg(&root, "vision-enc", 8443));
        // 8: mixed inbound satisfies standalone socks link
        fs::create_dir_all(root.join("etc/ddr/standalone-links.d")).unwrap();
        fs::write(root.join("etc/ddr/standalone-links.d/socks-link.txt"), "x").unwrap();
        let cfg: Value = serde_json::from_str(
            "{\"inbounds\":[{\"tag\":\"m\",\"protocol\":\"mixed\",\"port\":1080}]}",
        )
        .unwrap();
        assert!(
            !divergence_lines(&root, &cfg)
                .iter()
                .any(|l| l.contains("standalone socks")),
            "{:?}",
            divergence_lines(&root, &cfg)
        );
        let _ = fs::remove_dir_all(&root);
        // 9: extreme epoch must not overflow/panic
        let rec = MarkerRec {
            status: "restored".into(),
            sha: "a".repeat(64),
            epoch: i64::MIN,
            detail: "autorecover".into(),
        };
        assert!(marker_gate(std::slice::from_ref(&rec), 1_700_000_000).is_none());
        let mut f = rec;
        f.status = "failed".into();
        f.detail = "restart-failed".into();
        assert!(!marker_latch(&[f], &"a".repeat(64), 1_700_000_000));
    }

    #[test]
    fn ds19_restored_marker_failure_is_partial_in_status() {
        // 6+7: restored-marker write fails after restart -> rc5,
        // PARTIAL line present in status file too.
        let root = scratch("ds19marker");
        fs::write(root.join(CFG_REL), "BAD{").unwrap();
        fs::write(root.join(DESIRED_REL), good_cfg()).unwrap();
        struct Sabotage {
            root: PathBuf,
            done: bool,
        }
        impl Executor for Sabotage {
            fn run(&mut self, argv: &[&str]) -> io::Result<()> {
                if !self.done && argv.contains(&"restart") {
                    self.done = true;
                    let m = self.root.join(MARKER_REL);
                    let _ = fs::remove_file(&m);
                    let _ = fs::create_dir_all(&m);
                }
                Ok(())
            }
            fn log(&self) -> Vec<String> {
                Vec::new()
            }
        }
        let mut exec = Sabotage {
            root: root.clone(),
            done: false,
        };
        let o = run(&root, &mut exec, false);
        assert_eq!(o.rc, 5, "{:?}", o.lines);
        assert!(
            o.lines.iter().any(|l| l.contains("PARTIAL")),
            "{:?}",
            o.lines
        );
        let status = fs::read_to_string(root.join(STATUS_REL)).unwrap();
        assert!(status.contains("PARTIAL"), "{status}");
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod sweep_v210_b_autorecover {
    use super::*;
    #[test]
    fn coverage_empty_expected_not_vacuous() {
        let root = std::env::temp_dir().join(format!("abox-sweepb-ar-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/ddr")).unwrap();
        fs::write(root.join("etc/ddr/.env"), "CORE=bogus\n").unwrap();
        let cfg =
            serde_json::json!({"inbounds":[{"tag":"vless-in","protocol":"vless","port":443}]});
        assert_eq!(coverage(&root, &cfg), 2);
        fs::write(root.join("etc/ddr/.env"), "CORE=xray\n").unwrap();
        assert_eq!(coverage(&root, &cfg), 2);
        assert_eq!(coverage(&root, &serde_json::json!({"inbounds":[]})), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
