//! Leg2: Argo/WARP self-bootstrap + cron guard bodies.
//! Drives the real binary against temp --root sandboxes.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}

fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("abox-leg2-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr/users.d")).unwrap();
    d
}

fn run(root: &Path, args: &[&str]) -> Output {
    run_env(root, args, &[])
}

fn run_env(root: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(bin());
    c.arg("--root").arg(root).args(args);
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn sha256_hex(bytes: &[u8]) -> String {
    // Fixture digests via the system tool (test-only).
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        "abox-leg2-sha-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::write(&p, bytes).unwrap();
    let o = Command::new("sha256sum").arg(&p).output().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn cron_apply_points_at_rust_runner_not_bash() {
    let r = root("cron");
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(r.join("usr/local/etc/xray/config.json"), "{}").unwrap();
    let o = run(&r, &["ops", "cron", "apply", "--traffic", "on", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let text = fs::read_to_string(r.join("etc/cron.d/abox")).unwrap();
    assert!(
        text.contains("/usr/local/bin/abox-rs guard probe --root / --live"),
        "{text}"
    );
    assert!(
        text.contains("/usr/local/bin/abox-rs guard tick --root / --live"),
        "{text}"
    );
    assert!(
        text.contains("ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1"),
        "{text}"
    );
    assert!(!text.contains(".sh"), "legacy Bash leaked: {text}");
}

#[test]
fn cloudflared_from_file_digest_gated_and_register_refuses_unvetted() {
    let r = root("cf");
    let fixture = r.join("cf.bin");
    fs::write(&fixture, b"fake-cloudflared").unwrap();
    let sha = sha256_hex(b"fake-cloudflared");
    // Wrong digest refused.
    let o = run(
        &r,
        &[
            "argo",
            "upa",
            "--from-file",
            fixture.to_str().unwrap(),
            "--version",
            "2026.12.2",
            "--sha256",
            &"0".repeat(64),
            "--arch",
            "amd64",
            "--json",
        ],
    );
    assert!(!o.status.success());
    assert!(out(&o).contains("sha256 mismatch"), "{}", out(&o));
    // Correct operator-anchored digest installs + records target.
    let o = run(
        &r,
        &[
            "argo",
            "upa",
            "--from-file",
            fixture.to_str().unwrap(),
            "--version",
            "2026.12.2",
            "--sha256",
            &sha,
            "--arch",
            "amd64",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        fs::read(r.join("usr/local/bin/cloudflared")).unwrap(),
        b"fake-cloudflared"
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.abox-cloudflared-version")).unwrap(),
        "2026.12.2\n"
    );
    // Register refuses bytes matching no vetted digest.
    let o = run(&r, &["argo", "register", "--arch", "amd64", "--json"]);
    assert!(!o.status.success());
    assert!(out(&o).contains("no trusted digest"), "{}", out(&o));
    // Offline upa without bytes fails closed, never fakes success.
    let r2 = root("cf-off");
    let o = run(&r2, &["argo", "upa", "--json"]);
    assert!(!o.status.success());
    assert!(out(&o).contains("requires --live"), "{}", out(&o));
}

#[test]
fn warp_deploy_with_owned_wgcf_and_persisted_profile() {
    let r = root("warp");
    fs::create_dir_all(r.join("etc/ddr/warp")).unwrap();
    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::create_dir_all(r.join("etc/sing-box")).unwrap();
    let wgcf = b"\x7fELF-fake-wgcf";
    fs::write(r.join("usr/local/bin/wgcf"), wgcf).unwrap();
    let sha = sha256_hex(wgcf);
    fs::write(
        r.join("etc/ddr/.abox-wgcf-owned"),
        format!("2.2.22 {sha}\n"),
    )
    .unwrap();
    fs::write(r.join("etc/ddr/.abox-wgcf-version"), "2.2.22\n").unwrap();
    fs::write(r.join("etc/ddr/warp/wgcf-account.toml"), "account=1\n").unwrap();
    // 32-byte base64 keys (deterministic fixture).
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    fs::write(
        r.join("etc/ddr/warp/wgcf-profile.conf"),
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 172.16.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = engage.cloudflareclient.com:2408\n"
        ),
    )
    .unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}"#,
    )
    .unwrap();
    fs::write(
        r.join("etc/sing-box/config.json"),
        r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
    )
    .unwrap();
    let rel = r.join("release.json");
    fs::write(
        &rel,
        format!(
            r#"{{"tag_name":"v2.2.22","draft":false,"prerelease":false,"assets":[{{"name":"wgcf_2.2.22_linux_amd64","digest":"sha256:{sha}"}}]}}"#
        ),
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "warp",
            "deploy",
            "--release-json",
            rel.to_str().unwrap(),
            "--arch",
            "amd64",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("warp-out from wgcf profile"),
        "{}",
        out(&o)
    );
    let x = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(x.contains("warp-out"), "{x}");
    // Dual-core fixture: sing-box gets warp-out as an endpoint
    // (1.14 removed the WireGuard outbound type), not outbound.
    let sb: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap())
            .unwrap();
    assert_eq!(sb["endpoints"][0]["tag"], "warp-out", "{sb}");
    assert!(
        sb["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["tag"] != "warp-out"),
        "{sb}"
    );
    // Private key never echoed on either stream.
    assert!(!out(&o).contains(key));
    assert!(!String::from_utf8_lossy(&o.stderr).contains(key));
}

#[test]
fn warp_foreign_wgcf_refused() {
    let r = root("warp-foreign");
    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    fs::write(r.join("usr/local/bin/wgcf"), b"\x7fELF-foreign").unwrap();
    let sha = sha256_hex(b"\x7fELF-other");
    let rel = r.join("release.json");
    fs::write(
        &rel,
        format!(
            r#"{{"tag_name":"v2.2.22","draft":false,"prerelease":false,"assets":[{{"name":"wgcf_2.2.22_linux_amd64","digest":"sha256:{sha}"}}]}}"#
        ),
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "warp",
            "register",
            "--yes",
            "--release-json",
            rel.to_str().unwrap(),
            "--arch",
            "amd64",
            "--json",
        ],
    );
    assert!(!o.status.success(), "{}", out(&o));
    // Foreign bytes untouched.
    assert_eq!(
        fs::read(r.join("usr/local/bin/wgcf")).unwrap(),
        b"\x7fELF-foreign"
    );
}

#[test]
fn ssh_trial_rolls_back_unconfirmed_and_confirm_keeps() {
    let r = root("trial");
    fs::create_dir_all(r.join("root/.ssh")).unwrap();
    fs::write(r.join("root/.ssh/authorized_keys"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f fixture\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        for (rel, mode) in [
            ("root", 0o755),
            ("root/.ssh", 0o700),
            ("root/.ssh/authorized_keys", 0o600),
        ] {
            fs::set_permissions(r.join(rel), fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    let o = run(&r, &["guard", "ssh-key-only-trial", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let drop = r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf");
    assert!(fs::read_to_string(&drop)
        .unwrap()
        .contains("PasswordAuthentication no"));
    // Expired unconfirmed -> absence restored (N-22: no empty file).
    let o = run_env(
        &r,
        &["guard", "trial-check", "--json"],
        &[("ABOX_RS_NOW_EPOCH", "9999999999")],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(!drop.exists());
    // Confirm path keeps the change.
    let o = run(&r, &["guard", "ssh-key-only-trial", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let o = run(&r, &["guard", "trial-confirm", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(fs::read_to_string(&drop)
        .unwrap()
        .contains("PasswordAuthentication no"));
    assert!(!r.join("etc/ddr/optbatch/trial.json").exists());
}

#[test]
fn reality_patrol_switches_after_three_failures() {
    let r = root("patrol");
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"bad.example.com:443","serverNames":["bad.example.com"]}}}],"outbounds":[]}"#,
    )
    .unwrap();
    fs::write(r.join("etc/ddr/.sni-last-successful"), "good.example.com\n").unwrap();
    for i in 1..=3 {
        let o = run(
            &r,
            &[
                "guard",
                "patrol",
                "--force",
                "--tier",
                "bad.example.com=D,good.example.com=A",
                "--json",
            ],
        );
        assert!(o.status.success(), "{}", out(&o));
        assert!(out(&o).contains(&format!("fails={i}")), "{}", out(&o));
    }
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("good.example.com"), "{cfg}");
    assert!(!cfg.contains("bad.example.com"), "{cfg}");
    // Hourly gate without --force.
    let o = run(&r, &["guard", "patrol", "--json"]);
    assert!(out(&o).contains("hourly gate"), "{}", out(&o));
}

#[test]
fn autoupdate_debian_and_alpine() {
    let r = root("au-deb");
    fs::write(r.join("etc/os-release"), "ID=debian\n").unwrap();
    let o = run(&r, &["guard", "autoupdate", "on", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let apt = fs::read_to_string(r.join("etc/apt/apt.conf.d/20auto-upgrades")).unwrap();
    assert!(apt.contains("Unattended-Upgrade \"1\""), "{apt}");
    let noreboot = fs::read_to_string(r.join("etc/apt/apt.conf.d/52a-box-no-reboot")).unwrap();
    assert!(
        noreboot.contains("Automatic-Reboot \"false\""),
        "{noreboot}"
    );
    let o = run(&r, &["guard", "autoupdate", "off", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(!r.join("etc/apt/apt.conf.d/20auto-upgrades").exists());
    assert!(
        !r.join("etc/apt/apt.conf.d/52a-box-no-reboot").exists(),
        "off must remove the no-reboot drop-in too"
    );

    let r = root("au-alp");
    fs::write(r.join("etc/os-release"), "ID=alpine\n").unwrap();
    let o = run(&r, &["guard", "autoupdate", "on", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let periodic = fs::read_to_string(r.join("etc/periodic/daily/abox-apk-upgrade")).unwrap();
    assert!(periodic.contains("apk upgrade"), "{periodic}");
    let o = run(&r, &["guard", "autoupdate", "status", "--json"]);
    assert!(out(&o).contains("enabled=on"), "{}", out(&o));
}

#[test]
fn hy2_quota_and_user_guard_tick() {
    let r = root("guard");
    fs::write(
        r.join("etc/ddr/users.d/hy2__hy2-in.json"),
        r#"{"core":"hy2","tag":"hy2-in","protocol":"hysteria2","users":[{"name":"alice","login":"alice","quota_gb":1}]}"#,
    )
    .unwrap();
    let hy2 = r.join("hy2.json");
    fs::write(&hy2, r#"{"alice":{"rx":966367641,"tx":0}}"#).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "hy2-quota",
            "--hy2-fixture",
            hy2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("alice used 0.90 GiB"), "{}", out(&o));

    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[]}}],"outbounds":[]}"#,
    )
    .unwrap();
    fs::write(
        r.join("etc/ddr/users.d/xray__vless-in.json"),
        r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"bob","email":"bob@x","uuid":"11111111-1111-1111-1111-111111111111","quota_gb":1,"period":"2026-12","used_up":0,"used_down":0,"last_up":0,"last_down":0,"blocked":"","disabled":false,"expire_at":0,"window":""}]}"#,
    )
    .unwrap();
    let stats = r.join("stats.json");
    fs::write(&stats, r#"{"bob@x":{"up":1073741824,"down":0}}"#).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "tick",
            "--period",
            "2026-12",
            "--hhmm",
            "12:00",
            "--stats-fixture",
            stats.to_str().unwrap(),
            "--hy2-fixture",
            hy2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let reg = fs::read_to_string(r.join("etc/ddr/users.d/xray__vless-in.json")).unwrap();
    assert!(reg.contains("\"blocked\": \"quota\""), "{reg}");
    // Quota cleared (quota_gb 0 = unlimited), no window: the
    // quota block must actually lift, not just be overwritten
    // by a later window block.
    let reg2 = reg.replace("\"quota_gb\": 1", "\"quota_gb\": 0");
    fs::write(r.join("etc/ddr/users.d/xray__vless-in.json"), &reg2).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "tick",
            "--period",
            "2026-12",
            "--hhmm",
            "12:00",
            "--stats-fixture",
            stats.to_str().unwrap(),
            "--hy2-fixture",
            hy2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let reg = fs::read_to_string(r.join("etc/ddr/users.d/xray__vless-in.json")).unwrap();
    assert!(
        reg.contains("\"blocked\": \"\""),
        "quota block lifted: {reg}"
    );
    // Window block: outside 09:00-10:00 at 12:00.
    let reg2 = reg.replace("\"window\": \"\"", "\"window\": \"09:00-10:00\"");
    fs::write(r.join("etc/ddr/users.d/xray__vless-in.json"), reg2).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "tick",
            "--period",
            "2026-12",
            "--hhmm",
            "12:00",
            "--stats-fixture",
            stats.to_str().unwrap(),
            "--hy2-fixture",
            hy2.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let reg = fs::read_to_string(r.join("etc/ddr/users.d/xray__vless-in.json")).unwrap();
    assert!(reg.contains("\"blocked\": \"window\""), "{reg}");
}

#[test]
fn guard_tick_malformed_registry_fails_but_periodic_runs() {
    let r = root("guard-bad");
    fs::write(r.join("etc/ddr/users.d/xray__vless-in.json"), "not json").unwrap();
    let o = run(&r, &["guard", "tick", "--json"]);
    assert!(!o.status.success());
    assert!(out(&o).contains("malformed registry"), "{}", out(&o));
    assert!(
        out(&o).contains("trial:"),
        "periodic still ran: {}",
        out(&o)
    );
}
