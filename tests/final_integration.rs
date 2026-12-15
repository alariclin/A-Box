//! Final integration fixtures (2026-12-13): leg4 Wallos sandbox
//! volume leak, xray api port configurability, autorecover leg.
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_abox-rs")
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "abox-final-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(root: &PathBuf, args: &[&str]) -> (i32, String) {
    let mut child = Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"").unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn wallos_sandbox_volumes_stay_in_root() {
    let root = scratch("wallos");
    let (rc, out) = run(
        &root,
        &[
            "wallos",
            "install",
            "--port",
            "8282",
            "--image",
            "bellamy/wallos:1.0.0",
            "--version",
            "1.0.0",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let compose = std::fs::read_to_string(root.join("opt/wallos/docker-compose.yml")).unwrap();
    let expect = format!("{}/opt/wallos/db:", root.display());
    assert!(
        compose.contains(&expect),
        "compose volume must be sandbox-scoped: {compose}"
    );
    assert!(
        !compose.contains("\n      - /opt/wallos/db:"),
        "host /opt/wallos leak: {compose}"
    );
    let (rc, out) = run(&root, &["wallos", "status"]);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("dir="), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn deploy_stack_api_port_configurable_and_collision_refused() {
    let root = scratch("apiport");
    let (rc, out) = run(
        &root,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.10",
            "--api-port",
            "10086",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let cfg = std::fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(
        cfg.contains("\"port\": 10086"),
        "api inbound on 10086: {cfg}"
    );
    // Desired config published by deploy.
    assert!(root.join("etc/ddr/.xray-desired-config.json").is_file());
    // Redeploy without --api-port preserves 10086.
    let (rc, out) = run(
        &root,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let cfg = std::fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("\"port\": 10086"), "api port preserved: {cfg}");
    // Data port colliding with api port refuses.
    let root2 = scratch("apicollide");
    let (rc, out) = run(
        &root2,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.10",
            "--vless-port",
            "10086",
            "--api-port",
            "10086",
        ],
    );
    assert_ne!(rc, 0, "collision must refuse: {out}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&root2);
}

#[test]
fn autorecover_cli_restores_desired_on_rc23() {
    let root = scratch("autorecover");
    for sub in [
        "etc/systemd/system",
        "etc/ddr",
        "usr/local/bin",
        "usr/local/etc/xray",
        "usr/local/share/xray",
    ] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    std::fs::write(
        root.join("etc/systemd/system/xray.service"),
        "# Managed by A-Box\n",
    )
    .unwrap();
    let fake = root.join("usr/local/bin/xray");
    std::fs::write(
        &fake,
        "#!/bin/sh\nif grep -q BAD \"$4\"; then exit 23; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(root.join("etc/ddr/.env"), "CORE=xray\nVLESS_PORT=443\n").unwrap();
    std::fs::write(root.join("etc/ddr/.traffic-pair-state"), "RUNNING|\n").unwrap();
    std::fs::write(root.join("usr/local/etc/xray/config.json"), "BAD{").unwrap();
    std::fs::write(
        root.join("etc/ddr/.xray-desired-config.json"),
        "{\"inbounds\":[{\"tag\":\"api\",\"protocol\":\"dokodemo-door\",\"port\":10085},{\"tag\":\"vless\",\"protocol\":\"vless\",\"port\":443}]}",
    )
    .unwrap();
    let (rc, out) = run(&root, &["--xray-config-autorecover"]);
    assert_eq!(rc, 0, "{out}");
    let cfg = std::fs::read_to_string(root.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("\"vless\""), "{cfg}");
    // Second tick: config valid -> rc2, and restored cooldown
    // does not turn a valid config into a latch.
    let (rc, out) = run(&root, &["--xray-config-autorecover"]);
    assert_eq!(rc, 2, "{out}");
    let _ = std::fs::remove_dir_all(&root);
}
