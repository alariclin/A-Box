//! Equivalence leg (2026-12-13): per-feature sandbox comparison
//! against the Bash original found these divergences; each test
//! pins the fixed behavior.
//! 1. uninstall: systemctl "disable" was rejected by the live
//!    whitelist, so disable never ran yet uninstall reported ok.
//! 2. cn-block on (sing-box/ss, no geo .dat): policy flipped to
//!    cn_block=true before the derive/sync failure, leaving
//!    policy and configs disagreeing. Bash derives first.
//! 3. deploy-stack: port collisions (vless=ss tcp, hy2=ss udp,
//!    xray api 10085) accepted; --vless-port 99999 silently
//!    defaulted to 443.
//! 4. users links: no LINK_IP fallback from .env (Bash derives
//!    the link host from .env; subscription rebuild already did).
//! 5. wallos/argo/xhttp-cdn status when not configured returned
//!    rc4; Bash status reports the state with rc0.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-equiv-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(&r).unwrap();
    r
}

fn run(r: &PathBuf, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .arg("--root")
        .arg(r)
        .args(args)
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn deployed(name: &str, core: &str) -> PathBuf {
    let r = root(name);
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            core,
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
            "--json",
        ],
    );
    assert_eq!(rc, 0, "deploy {core}: {out}");
    r
}

#[test]
fn uninstall_disable_not_rejected_by_whitelist() {
    let r = deployed("uninst", "xray");
    let (rc, out) = run(&r, &["uninstall", "--family", "xray", "--json"]);
    assert_eq!(rc, 0, "{out}");
    assert!(
        !out.contains("bad systemctl action"),
        "disable must reach the executor, not the whitelist error: {out}"
    );
    assert!(out.contains("xray:disable="), "{out}");
}

#[test]
fn cn_block_on_singbox_without_dat_keeps_policy() {
    let r = deployed("cnsb", "sing-box");
    let (rc, out) = run(&r, &["cn-block", "on", "--json"]);
    assert_ne!(rc, 0, "derive without .dat must fail: {out}");
    let (rc, out) = run(&r, &["cn-block", "status", "--json"]);
    assert_eq!(rc, 0, "{out}");
    assert!(
        out.contains("cn_block=false"),
        "policy must stay off after failed enable: {out}"
    );
}

#[test]
fn deploy_port_collisions_and_bad_port_rejected() {
    for (name, extra) in [
        ("tcp", vec!["--vless-port", "8443", "--ss-port", "8443"]),
        ("udp", vec!["--hy2-port", "8443", "--ss-port", "8443"]),
        ("api", vec!["--vless-port", "10085"]),
        ("range", vec!["--vless-port", "99999"]),
        ("alpha", vec!["--ss-port", "abc"]),
    ] {
        let r = root(name);
        let mut args = vec![
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
            "--json",
        ];
        args.extend(extra);
        let (rc, out) = run(&r, &args);
        assert_ne!(rc, 0, "{name} must be rejected: {out}");
    }
    // TCP+UDP sharing 443 (ALL default) stays legal.
    let r = deployed("tcpudp", "xray");
    assert!(r.join("usr/local/etc/xray/config.json").exists());
}

#[test]
fn users_links_fall_back_to_link_ip() {
    let r = deployed("links", "xray");
    let (rc, out) = run(
        &r,
        &[
            "users", "add", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let (rc, out) = run(
        &r,
        &[
            "users", "links", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert_eq!(rc, 0, "links without --server use LINK_IP: {out}");
    assert!(
        out.contains("vless://") && out.contains("@203.0.113.10:"),
        "{out}"
    );
}

#[test]
fn status_of_unconfigured_feature_is_rc0() {
    let r = root("status");
    for cmd in ["wallos", "argo", "xhttp-cdn"] {
        let (rc, out) = run(&r, &[cmd, "status", "--json"]);
        assert_eq!(rc, 0, "{cmd} status not-configured: {out}");
        assert!(out.contains("not "), "{cmd}: {out}");
    }
}
