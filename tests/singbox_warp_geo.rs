//! sing-box 1.14 WARP hard defects (2026-12-22): WireGuard
//! outbound removed (endpoints[] now) and geosite/geoip
//! rule-set references spliced with no definitions (check
//! passes, run dies "rule-set not found"). Both verified
//! against sing-box 1.14.10; the binary-level red fixture is
//! singbox_geo::tests::singbox_114_check_and_run_no_crash
//! (ignored, SINGBOX_BIN-gated). These tests drive the real
//! abox-rs binary over a sandbox root with a synthetic
//! Loyalsoldier .dat pair.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-sbwarp-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &[u8]) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn sb_cfg(r: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap()).unwrap()
}

// Synthetic Loyalsoldier .dat pair (protobuf wire shape):
// geosite NETFLIX/DISNEY/YOUTUBE/PRIMEVIDEO/HBO/GOOGLE(@cn)/CN,
// geoip US/CN -- every streaming-preset category present.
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
        ("NETFLIX", vec![domain(2, "netflix.com", None)]),
        ("DISNEY", vec![domain(2, "disneyplus.com", None)]),
        ("YOUTUBE", vec![domain(2, "youtube.com", None)]),
        ("PRIMEVIDEO", vec![domain(2, "primevideo.com", None)]),
        ("HBO", vec![domain(2, "hbomax.com", None)]),
        (
            "GOOGLE",
            vec![
                domain(2, "google.com", None),
                domain(2, "google.cn", Some(("cn", true))),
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
    for (code, ip, prefix) in [
        ("US", vec![1, 2, 3, 0], 24u64),
        ("CN", vec![5, 6, 0, 0], 16),
    ] {
        let mut entry = field_bytes(1, code.as_bytes());
        let mut c = field_bytes(1, &ip);
        c.extend(field_varint(2, prefix));
        entry.extend(field_bytes(2, &c));
        out.extend(field_bytes(1, &entry));
    }
    out
}
fn install_dat(r: &Path) {
    write(r, "usr/local/share/xray/geosite.dat", &geosite_dat());
    write(r, "usr/local/share/xray/geoip.dat", &geoip_dat());
}

const SB_CFG: &str = r#"{"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":42080}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","rules":[]}}"#;
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn wgcf_profile(r: &Path) -> String {
    let p = r.join("wgcf.conf");
    fs::write(
        &p,
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {KEY}\nEndpoint = engage.cloudflareclient.com:2408\n"
        ),
    )
    .unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn streaming_preset_splices_endpoint_and_defines_rule_sets() {
    let r = root("streaming");
    write(&r, "etc/sing-box/config.json", SB_CFG.as_bytes());
    install_dat(&r);
    let prof = wgcf_profile(&r);
    let o = run(
        &r,
        &["warp", "preset", "streaming", "--profile", &prof, "--json"],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = sb_cfg(&r);
    // Endpoint, not outbound; no duplicate warp-out tag.
    let eps = cfg["endpoints"].as_array().expect("endpoints[] present");
    assert_eq!(eps.len(), 1, "{cfg}");
    assert_eq!(eps[0]["type"], "wireguard");
    assert_eq!(eps[0]["tag"], "warp-out");
    assert!(
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "warp-out"),
        "legacy warp-out outbound present: {cfg}"
    );
    // Every referenced rule-set is defined + derived on disk.
    let defs = cfg["route"]["rule_set"].as_array().expect("rule_set defs");
    let mut tags: Vec<&str> = defs.iter().filter_map(|d| d["tag"].as_str()).collect();
    tags.sort();
    assert_eq!(
        tags,
        [
            "geosite-disney",
            "geosite-hbo",
            "geosite-netflix",
            "geosite-primevideo",
            "geosite-youtube"
        ],
        "{cfg}"
    );
    for d in defs {
        assert_eq!(d["type"], "local");
        assert_eq!(d["format"], "source");
        let rel = format!("etc/ddr/cn-block/{}.json", d["tag"].as_str().unwrap());
        assert!(r.join(&rel).is_file(), "derived file missing: {rel}");
    }
    let netflix: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("etc/ddr/cn-block/geosite-netflix.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(netflix["rules"][0]["domain_suffix"][0], "netflix.com");
    // Re-apply without --profile: endpoint counts as present.
    let o = run(&r, &["warp", "preset", "streaming", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    // Remove: endpoint, rules and our definitions all go.
    let o = run(&r, &["warp", "remove", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let cfg = sb_cfg(&r);
    assert!(
        cfg.get("endpoints")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().all(|e| e["tag"] != "warp-out"))
            .unwrap_or(true),
        "warp-out endpoint survived remove: {cfg}"
    );
    assert!(
        !cfg.to_string().contains("geosite-netflix"),
        "rule/def survived remove: {cfg}"
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn stock_legacy_config_migrates_without_profile() {
    let r = root("legacy");
    // Pre-fix stock shape: wireguard outbound + undefined refs.
    write(
        &r,
        "etc/sing-box/config.json",
        format!(
            r#"{{"inbounds":[],"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"wireguard","tag":"warp-out","address":["172.16.0.2/32"],"private_key":"{KEY}","mtu":1280,"peers":[{{"address":"engage.cloudflareclient.com","port":2408,"public_key":"{KEY}","persistent_keepalive_interval":25,"allowed_ips":["0.0.0.0/0","::/0"]}}]}}],"route":{{"final":"direct","rules":[{{"rule_set":["geosite-netflix"],"outbound":"warp-out"}}]}}}}"#
        )
        .as_bytes(),
    );
    install_dat(&r);
    let o = run(&r, &["warp", "preset", "streaming", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("migrated to endpoints"), "{}", out(&o));
    let cfg = sb_cfg(&r);
    assert_eq!(cfg["endpoints"][0]["tag"], "warp-out", "{cfg}");
    assert!(
        cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "warp-out"),
        "{cfg}"
    );
    assert!(
        cfg["route"]["rule_set"]
            .as_array()
            .is_some_and(|a| a.iter().any(|d| d["tag"] == "geosite-netflix")),
        "geosite-netflix still undefined: {cfg}"
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn streaming_without_dat_refuses_and_writes_nothing() {
    let r = root("nodat");
    write(&r, "etc/sing-box/config.json", SB_CFG.as_bytes());
    let prof = wgcf_profile(&r);
    let before = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    let o = run(
        &r,
        &["warp", "preset", "streaming", "--profile", &prof, "--json"],
    );
    assert!(!o.status.success(), "must refuse without dat: {}", out(&o));
    assert!(out(&o).contains("geosite.dat"), "{}", out(&o));
    assert_eq!(
        fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap(),
        before,
        "config rewritten despite refusal"
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn custom_geo_rule_attribute_and_geoip_defined() {
    let r = root("custom");
    write(&r, "etc/sing-box/config.json", SB_CFG.as_bytes());
    install_dat(&r);
    let o = run(
        &r,
        &[
            "warp",
            "rule",
            "--match",
            "geosite:google@cn,geoip:us",
            "--outbound",
            "direct",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = sb_cfg(&r);
    let defs = cfg["route"]["rule_set"].as_array().expect("defs");
    let tags: Vec<&str> = defs.iter().filter_map(|d| d["tag"].as_str()).collect();
    assert!(tags.contains(&"geosite-google@cn"), "{cfg}");
    assert!(tags.contains(&"geoip-us"), "{cfg}");
    let google: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("etc/ddr/cn-block/geosite-google@cn.json")).unwrap(),
    )
    .unwrap();
    // Attribute-filtered: google.cn only, not google.com.
    assert_eq!(
        google["rules"][0]["domain_suffix"],
        serde_json::json!(["google.cn"])
    );
    let us: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(r.join("etc/ddr/cn-block/geoip-us.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(us["rules"][0]["ip_cidr"], serde_json::json!(["1.2.3.0/24"]));
    let _ = fs::remove_dir_all(&r);
}
