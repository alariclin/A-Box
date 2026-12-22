//! best-v196 leg1 regressions: each test pins a defect that was
//! reproduced against the v196 binary before the fix.
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn root(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let r = std::env::temp_dir().join(format!(
        "abox-best-v196-leg1-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn run(root: &PathBuf, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("ABOX_RS_ALLOW_NONROOT_STATE", "1")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn deploy_singbox(r: &PathBuf) {
    let (rc, out) = run(
        r,
        &[
            "deploy-stack",
            "--core",
            "sing-box",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.7",
            "--sni",
            "www.microsoft.com",
            "--vless-port",
            "40443",
        ],
    );
    assert_eq!(rc, 0, "{out}");
}

#[test]
fn singbox_redeploy_keeps_reality_keypair() {
    let r = root("sbkey");
    deploy_singbox(&r);
    let cfg1 = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    let sub1 = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    deploy_singbox(&r);
    let cfg2 = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    let sub2 = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert_eq!(cfg1, cfg2, "sing-box redeploy must not rotate Reality keys");
    assert_eq!(sub1, sub2);
    let _ = fs::remove_dir_all(r);
}

#[test]
fn xray_redeploy_ignores_foreign_inbound_reality_key() {
    let r = root("xrkey");
    let args = [
        "deploy-stack",
        "--core",
        "xray",
        "--mode",
        "VISION",
        "--server",
        "203.0.113.7",
        "--sni",
        "www.microsoft.com",
        "--vless-port",
        "40443",
    ];
    assert_eq!(run(&r, &args).0, 0);
    let cfg_path = r.join("usr/local/etc/xray/config.json");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let main_key = cfg["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
        .as_str()
        .unwrap()
        .to_string();
    cfg["inbounds"].as_array_mut().unwrap().insert(
        0,
        serde_json::json!({
            "tag": "trojan-reality-in", "port": 40444, "protocol": "trojan",
            "settings": {"clients": [{"password": "x"}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                "realitySettings": {"dest": "www.microsoft.com:443",
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "shortIds": ["beef"]}}
        }),
    );
    fs::write(&cfg_path, cfg.to_string()).unwrap();
    assert_eq!(run(&r, &args).0, 0);
    let cfg2: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let main = cfg2["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|ib| ib["tag"] == "vless-in")
        .expect("main inbound");
    assert_eq!(
        main["streamSettings"]["realitySettings"]["privateKey"]
            .as_str()
            .unwrap(),
        main_key,
        "foreign inbound key must not replace the main key"
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn diag_ports_are_range_checked_and_api_excluded() {
    let r = root("diag");
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[
            {"tag":"vless-in","port":70000,"protocol":"vless"},
            {"tag":"ss-in","port":"40443","protocol":"shadowsocks"},
            {"tag":"api","port":10085,"protocol":"dokodemo-door"}]}"#,
    )
    .unwrap();
    let (rc, out) = run(&r, &["health", "diag", "--json"]);
    assert_eq!(rc, 1, "{out}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    let ports: Vec<u64> = v["data"]["diag"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["port"].as_u64())
        .collect();
    assert!(ports.contains(&40443), "{ports:?}");
    assert!(!ports.contains(&4464), "70000 must not truncate: {ports:?}");
    assert!(!ports.contains(&10085), "api port excluded: {ports:?}");
    assert!(
        v["data"]["diag"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "config_port_vless_in" && f["status"] == "fail"),
        "{out}"
    );
    let _ = fs::remove_dir_all(r);
}

#[test]
fn managed_units_require_exact_marker_line() {
    let r = root("managed");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    fs::write(
        r.join("etc/systemd/system/foreign.service"),
        "[Unit]\nDescription=foreign\n# see docs: \"# Managed by A-Box\" is their marker\n[Service]\nExecStart=/bin/true\n",
    )
    .unwrap();
    let (rc, out) = run(&r, &["--stop", "--json"]);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("no A-Box managed units"), "{out}");
    let _ = fs::remove_dir_all(r);
}

#[test]
fn vless_enc_status_parses_decryption_not_tag() {
    let r = root("venc");
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"vision-enc","protocol":"vless","settings":{"clients":[],"decryption":"none"}}]}"#,
    )
    .unwrap();
    let (_, out) = run(&r, &["--vless-enc", "status"]);
    assert!(out.contains("disabled"), "{out}");
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"custom","protocol":"vless","settings":{"clients":[],"decryption":"mlkem768x25519plus.native.600s.abc"}}]}"#,
    )
    .unwrap();
    let (_, out) = run(&r, &["--vless-enc", "status"]);
    assert!(out.contains("enabled"), "{out}");
    let _ = fs::remove_dir_all(r);
}

#[test]
fn flag_like_password_value_is_not_extracted_as_global() {
    let r = root("pw");
    let (rc, out) = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "41080",
            "--user",
            "alice",
            "--pass",
            "--live",
            "--server",
            "203.0.113.7",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("SOCKS_PASS='--live'"), "{env}");
    let _ = fs::remove_dir_all(r);
}

#[test]
fn cn_block_hktwmo_and_packs_are_validated() {
    let r = root("cn");
    let (rc, out) = run(&r, &["cn-block", "on", "--hktwmo", "maybe"]);
    assert_ne!(rc, 0, "{out}");
    let (rc, out) = run(&r, &["cn-block", "status"]);
    assert_eq!(rc, 0);
    assert!(out.contains("cn_block=false"), "{out}");
    let (rc, out) = run(&r, &["cn-block", "on", "--packs", "bogus"]);
    assert_ne!(rc, 0, "{out}");
    let _ = fs::remove_dir_all(r);
}

#[test]
fn indirect_value_flags_are_not_extracted_as_globals() {
    // leg4 sweep: --tls/--service/--config-ok (flag closure),
    // --top (num), --telegram-*/--webhook-url/--type (pick) were
    // missing from VALUE_FLAGS, so a flag-shaped value was still
    // extracted as a global. Observable via --tls: the --json in
    // value position must not switch output to the JSON envelope.
    let r = root("vf");
    // Every indirect value flag named above: --json in value
    // position must not switch output to the JSON envelope
    // (previously only --tls was actually exercised).
    for flag in [
        "--tls",
        "--service",
        "--config-ok",
        "--top",
        "--telegram-token",
        "--telegram-chat-id",
        "--webhook-url",
        "--type",
    ] {
        let (_, out) = run(&r, &["health", "gate", "--core", "xray", flag, "--json"]);
        assert!(
            !out.trim_start().starts_with('{'),
            "--json in {flag} value position is a value, not a flag: {out}"
        );
    }
    let _ = fs::remove_dir_all(r);
}

#[test]
fn corrupt_cn_policy_reports_unknown_not_false() {
    let r = root("cnunknown");
    fs::write(r.join("etc/ddr/.cn-block-policy.json"), "{not json").unwrap();
    let (rc, out) = run(&r, &["cn-block", "status"]);
    assert_ne!(rc, 0, "corrupt policy must fail-visible: {out}");
    assert!(out.contains("cn_block=unknown"), "{out}");
    let (rc, out) = run(&r, &["--cn-block-refresh"]);
    assert_ne!(rc, 0, "refresh must not silently no-op: {out}");
    let (_rc, out) = run(&r, &["status", "--json"]);
    assert!(out.contains("\"cn_block\":\"unknown\""), "{out}");
    // Absent policy stays plain false / rc 0.
    fs::remove_file(r.join("etc/ddr/.cn-block-policy.json")).unwrap();
    let (rc, out) = run(&r, &["cn-block", "status"]);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("cn_block=false"), "{out}");
    let _ = fs::remove_dir_all(r);
}
