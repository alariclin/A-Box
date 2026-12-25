//! Loop2 leg A residues: Reality verify wiring, deploy firewall
//! openings, mode-switch prune, probe Argo/deep-health, patrol
//! subscription/.env sync, user-guard hot-remove, cron merge.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}
fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("abox-loop2a-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
    d
}
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}
fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

#[test]
fn deploy_switch_prunes_old_core_and_names_firewall_openings() {
    let r = root("switch");
    let o = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.7",
            "--json",
            // ds122: live-skipped notes follow --lang; pin en so
            // the English diagnostic substrings below stay exact.
            "--lang",
            "en",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("firewall allowPort"), "{}", out(&o));
    assert!(out(&o).contains("443/tcp"), "{}", out(&o));
    assert!(out(&o).contains("reality e2e verification"), "{}", out(&o));
    assert!(r.join("etc/systemd/system/xray.service").exists());
    // xray ALL also deploys the hysteria family; pin its presence
    // first so the post-switch absence checks below are not vacuous.
    assert!(
        r.join("etc/systemd/system/hysteria.service").exists(),
        "xray ALL must deploy the hysteria unit"
    );
    assert!(
        r.join("etc/hysteria/config.yaml").exists(),
        "xray ALL must deploy the hysteria config"
    );
    // Switch core+mode: old xray/hysteria families must be pruned.
    let o = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "sing-box",
            "--mode",
            "SS",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("prune xray"), "{}", out(&o));
    assert!(
        !r.join("etc/systemd/system/xray.service").exists(),
        "old xray unit kept"
    );
    assert!(
        !r.join("usr/local/etc/xray/config.json").exists(),
        "old xray config kept"
    );
    assert!(out(&o).contains("prune hysteria"), "{}", out(&o));
    assert!(
        !r.join("etc/systemd/system/hysteria.service").exists(),
        "old hysteria unit kept"
    );
    assert!(
        !r.join("etc/hysteria/config.yaml").exists(),
        "old hysteria config kept"
    );
    // The hy2 cert pair under etc/hysteria is preserved through the
    // prune by design (the new stack may reference it), so only the
    // unit/config absence above is asserted, not the whole dir.
    assert!(r.join("etc/sing-box/config.json").exists());
}

#[test]
fn patrol_switch_syncs_config_link_env_and_subscription() {
    let r = root("patrol");
    write(
        &r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"main"}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"old.example.com:8443","serverNames":["old.example.com"],"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":["abcd"]}}}]}"#,
    );
    write(
        &r.join("etc/ddr/.env"),
        "CORE='xray'\nMODE='VISION'\nVLESS_PORT='443'\nVLESS_SNI='old.example.com'\nLINK_IP='203.0.113.9'\nUUID='11111111-1111-4111-8111-111111111111'\nPUBLIC_KEY='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\nSHORT_ID='abcd'\n",
    );
    write(
        &r.join("etc/ddr/standalone-links.d/vision.link"),
        "vless://11111111-1111-4111-8111-111111111111@203.0.113.9:443?security=reality&sni=old.example.com&fp=chrome#Vision\n",
    );
    write(&r.join("etc/ddr/.sni-last-successful"), "new.example.com\n");
    write(
        &r.join("etc/ddr/optbatch/sni-patrol.json"),
        r#"{"last_check":0,"fails":{"xray/vision":2},"last_switch":0}"#,
    );
    let o = run(
        &r,
        &[
            "guard",
            "patrol",
            "--force",
            "--tier",
            "old.example.com=D,new.example.com=A",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(
        cfg.contains("new.example.com:8443"),
        "dest port preserved: {cfg}"
    );
    assert!(!cfg.contains("old.example.com"), "{cfg}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("VLESS_SNI='new.example.com'"), "{env}");
    assert!(env.contains("VISION_SNI=new.example.com"), "{env}");
    let link = fs::read_to_string(r.join("etc/ddr/standalone-links.d/vision.link")).unwrap();
    assert!(link.contains("sni=new.example.com"), "{link}");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap_or_default();
    assert!(
        sub.contains("new.example.com"),
        "subscription not refreshed: {sub} / {}",
        out(&o)
    );
}

#[test]
fn user_guard_hot_removes_newly_blocked_from_disk() {
    let r = root("hot");
    write(
        &r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"main"},{"id":"22222222-2222-4222-8222-222222222222","email":"guest"}]}}]}"#,
    );
    write(
        &r.join("etc/ddr/users.d/xray__vision.json"),
        r#"{"core":"xray","tag":"vision","protocol":"vless","users":[{"name":"main","email":"main","uuid":"11111111-1111-4111-8111-111111111111","blocked":"","period":"2026-12"},{"name":"guest","email":"guest","uuid":"22222222-2222-4222-8222-222222222222","blocked":"","expire_at":1000,"period":"2026-12"}]}"#,
    );
    let o = run(
        &r,
        &[
            "guard", "tick", "--period", "2026-12", "--hhmm", "12:00", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("hot-removed guest"), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(!cfg.contains("\"guest\""), "guest still on disk: {cfg}");
    assert!(cfg.contains("\"main\""), "{cfg}");
}

#[test]
fn probe_reports_deep_sockets_and_argo_drift_offline() {
    let r = root("probe");
    write(
        &r.join("etc/systemd/system/sing-box.service"),
        "# Managed by A-Box\n[Unit]\n",
    );
    write(
        &r.join("etc/sing-box/config.json"),
        r#"{"inbounds":[{"type":"vless","tag":"vision","listen_port":443,"tls":{"enabled":true}}]}"#,
    );
    write(
        &r.join("etc/ddr/.argo-state"),
        "mode=temp\nuuid=11111111-1111-4111-8111-111111111111\nvmess_port=10001\nvless_port=10002\nvmess_domain=old-lake-1111.trycloudflare.com\nvless_domain=old-lake-2222.trycloudflare.com\n",
    );
    // N-51: banner must be fresh vs the state mtime (allocated
    // after the recorded domains); backdate state, timestamp log.
    let state = fs::File::options()
        .write(true)
        .open(r.join("etc/ddr/.argo-state"))
        .unwrap();
    state
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000))
        .unwrap();
    drop(state);
    write(
        &r.join("etc/ddr/argo-vmess.log"),
        "2026-12-14T00:00:00Z INF https://new-lake-3333.trycloudflare.com registered\n",
    );
    let o = run(&r, &["guard", "probe", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("expected sockets 443/tcp"), "{}", out(&o));
    assert!(out(&o).contains("argo vmess_domain drift"), "{}", out(&o));
    assert!(out(&o).contains("refresh skipped offline"), "{}", out(&o));
    let state = fs::read_to_string(r.join("etc/ddr/.argo-state")).unwrap();
    assert!(
        state.contains("old-lake-1111"),
        "unverified drift published: {state}"
    );
}
