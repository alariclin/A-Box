//! DeepSeek shard-80 regressions (main.rs part 6).
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-ds80-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}
fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}
fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    for k in [
        "ABOX_RS_ALLOW_LIVE",
        "ABOX_RS_ALLOW_PROD_APPLY",
        "ABOX_RS_ALLOW_SANDBOX_LIVE",
    ] {
        c.env_remove(k);
    }
    c.output().unwrap()
}
fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn gate(r: &Path, core: &str) -> Output {
    run(
        r,
        &[
            "health",
            "gate",
            "--core",
            core,
            "--service",
            "1",
            "--ports",
            "1",
            "--skip-tls",
            "--json",
        ],
    )
}

// Item 2: warp remove deletes only the two wgcf files, reports
// leftovers instead of claiming full deletion, keeps foreign files.
#[test]
fn ds80_warp_remove_keeps_foreign_and_reports_leftover() {
    let r = root("warp-rm");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}"#,
    );
    write(&r, "etc/ddr/warp/wgcf-account.toml", "secret");
    write(&r, "etc/ddr/warp/wgcf-profile.conf", "secret");
    write(&r, "etc/ddr/warp/keep-me.txt", "foreign");
    fs::create_dir_all(r.join("etc/ddr/warp/subdir")).unwrap();
    let o = run(&r, &["warp", "remove", "--json"]);
    let s = out(&o);
    assert!(!r.join("etc/ddr/warp/wgcf-account.toml").exists(), "{s}");
    assert!(!r.join("etc/ddr/warp/wgcf-profile.conf").exists(), "{s}");
    assert!(
        r.join("etc/ddr/warp/keep-me.txt").exists(),
        "foreign file deleted: {s}"
    );
    assert!(
        s.contains("keep-me.txt") || s.contains("leftover") || s.contains("not removed"),
        "leftover not reported: {s}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 3: offline gate config leg must not fake-green corrupt
// YAML or empty JSON.
#[test]
fn ds80_gate_config_leg_rejects_corrupt_yaml_and_empty_json() {
    let r = root("gate-hy2");
    write(&r, "etc/hysteria/config.yaml", "::: not a config\n");
    let o = gate(&r, "hy2");
    assert!(!o.status.success(), "corrupt yaml green: {}", out(&o));

    let r = root("gate-empty-xray");
    write(&r, "usr/local/etc/xray/config.json", "");
    let o = gate(&r, "xray");
    assert!(!o.status.success(), "empty json green: {}", out(&o));

    let r = root("gate-empty-ss");
    write(&r, "etc/shadowsocks/config.json", "");
    let o = gate(&r, "shadowsocks");
    assert!(!o.status.success(), "empty ss json green: {}", out(&o));

    // Valid configs still green offline with observed legs.
    let r = root("gate-ok");
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    let o = gate(&r, "hy2");
    assert!(o.status.success(), "valid hy2 red: {}", out(&o));
    let r = root("gate-ss-ok");
    write(
        &r,
        "etc/shadowsocks/config.json",
        r#"{"server_port":8443,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
    );
    let o = gate(&r, "shadowsocks");
    assert!(o.status.success(), "valid ss red: {}", out(&o));
}

// Items 4+5: diag hy2 listen must be top-level with a port;
// native SS bad/missing server_port is a config Fail, string
// numeric port is accepted (same as xray/sing-box leg).
#[test]
fn ds80_diag_hy2_nested_listen_and_ss_bad_port_fail() {
    for (tag, yaml) in [
        ("nested", "trafficStats:\n  listen: 127.0.0.1:9999\n"),
        ("empty", "listen:\n"),
        ("comment", "# listen: :443\n"),
    ] {
        let r = root(tag);
        write(&r, "etc/hysteria/config.yaml", yaml);
        let o = run(&r, &["health", "diag", "--json"]);
        let s = out(&o);
        assert!(
            s.contains("present but no listen")
                || s.contains("\"status\":\"fail\"")
                || s.contains("Fail"),
            "{tag} diag fake pass: {s}"
        );
        assert!(!s.contains("present with listen"), "{tag}: {s}");
        let _ = fs::remove_dir_all(&r);
    }
    let r = root("hy2-ok");
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    let s = out(&run(&r, &["health", "diag", "--json"]));
    assert!(s.contains("present with listen"), "{s}");

    for (tag, cfg) in [
        ("ss-missing", r#"{"method":"aes-128-gcm","password":"x"}"#),
        ("ss-range", r#"{"server_port":70000}"#),
        ("ss-zero", r#"{"server_port":0}"#),
        ("ss-float", r#"{"server_port":8388.5}"#),
    ] {
        let r = root(tag);
        write(&r, "etc/shadowsocks/config.json", cfg);
        let s = out(&run(&r, &["health", "diag", "--json"]));
        assert!(
            s.contains("server_port"),
            "{tag} bad server_port silently skipped: {s}"
        );
        let _ = fs::remove_dir_all(&r);
    }
    // String numeric: accepted as port, no failure item.
    let r = root("ss-str");
    write(
        &r,
        "etc/shadowsocks/config.json",
        r#"{"server_port":"8388"}"#,
    );
    let s = out(&run(&r, &["health", "diag", "--json"]));
    assert!(s.contains("8388"), "string port missing: {s}");
    assert!(!s.contains("server_port"), "string port failed: {s}");
    // Undeployed SS: no server_port failure.
    let r = root("ss-absent");
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    let s = out(&run(&r, &["health", "diag", "--json"]));
    assert!(!s.contains("server_port"), "absent ss failed: {s}");
}

// Item 1 (falsified): warp preset with only xray deployed must
// succeed and not create a sing-box ghost config (wcfg defaults
// a missing file instead of erroring).
#[test]
fn ds80_warp_preset_xray_only_no_ghost() {
    let r = root("warp-xray-only");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}"#,
    );
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let prof = r.join("wgcf.conf");
    fs::write(
        &prof,
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = engage.cloudflareclient.com:2408\n"
        ),
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "warp",
            "preset",
            "global",
            "--profile",
            &prof.to_string_lossy(),
            "--json",
        ],
    );
    assert!(o.status.success(), "xray-only preset failed: {}", out(&o));
    assert!(
        !r.join("etc/sing-box/config.json").exists(),
        "sing-box ghost created"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 6: identical (port, proto, listen) triples separated by a
// different listen must still dedup to one PortCheck each.
#[test]
fn ds80_diag_ports_dedup_includes_listen() {
    let r = root("dedup");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[
          {"tag":"a","port":443,"protocol":"vless","listen":"203.0.113.1"},
          {"tag":"b","port":443,"protocol":"vless","listen":"203.0.113.2"},
          {"tag":"c","port":443,"protocol":"vless","listen":"203.0.113.1"}
        ],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
    );
    let s = out(&run(&r, &["health", "diag", "--json"]));
    let n = s.matches("\"port\":443").count();
    assert_eq!(n, 2, "expected 2 deduped 443 checks, got {n}: {s}");
    let _ = fs::remove_dir_all(&r);
}
