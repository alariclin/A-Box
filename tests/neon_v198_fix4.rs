//! v198 fix batch 4 (Neon v197 N-25..N-32 + H-01..H-12) CLI
//! regressions. Written before the fixes; unit-level reds live
//! beside the code they cover.
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix4-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn read(r: &Path, rel: &str) -> String {
    fs::read_to_string(r.join(rel)).unwrap_or_default()
}

fn run_env(r: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn run(r: &Path, args: &[&str]) -> Output {
    run_env(r, args, &[])
}

fn run_menu(r: &Path, input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(["menu", "--lang", "zh", "--root"])
        .arg(r)
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

// N-27: --vmess-log/--vless-log take a value; a flag-shaped value
// must not be extracted as a global (--json here).
#[test]
fn n27_vmess_log_value_not_extracted_as_global() {
    let r = root("n27log");
    let o = run(&r, &["argo", "temp", "--vmess-log", "--json"]);
    assert!(
        !out(&o).trim_start().starts_with('{'),
        "value --json was extracted as global: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-27: globals after `--` are positional data, never stripped.
#[test]
fn n27_globals_after_double_dash_not_stripped() {
    let r = root("n27dd");
    let o = run(&r, &["health", "traffic", "--", "--json"]);
    assert!(
        !out(&o).trim_start().starts_with('{'),
        "--json after -- was extracted: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-27: firewall SSH allow follows the discovered sshd port
// (root etc/ssh/sshd_config) and --ssh-port overrides it; the
// hardcoded 22 must not be the only SSH accept.
#[test]
fn n27_firewall_ssh_port_discovered_and_overridable() {
    let r = root("n27ssh");
    write(&r, "etc/ssh/sshd_config", "Port 2222\nPort 2200\n");
    let o = run(
        &r,
        &[
            "firewall",
            "--ports",
            "443",
            "--allow",
            "203.0.113.7",
            "--backend",
            "nftables",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let nft = read(&r, "etc/ddr/fw/abox.nft");
    assert!(nft.contains("dport 2222 accept"), "{nft}");
    assert!(nft.contains("dport 2200 accept"), "{nft}");
    let o = run(
        &r,
        &[
            "firewall",
            "--ports",
            "443",
            "--allow",
            "203.0.113.7",
            "--backend",
            "nftables",
            "--ssh-port",
            "2022",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let nft = read(&r, "etc/ddr/fw/abox.nft");
    assert!(nft.contains("dport 2022 accept"), "{nft}");
    // DS-126: the override must replace the whole discovered set:
    // neither configured port nor the hardcoded fallback 22 may
    // survive, and exactly one SSH accept rule may remain.
    assert!(!nft.contains("dport 2222 accept"), "{nft}");
    assert!(!nft.contains("dport 2200 accept"), "{nft}");
    assert!(!nft.contains("dport 22 accept"), "{nft}");
    assert_eq!(nft.matches("abox-ssh").count(), 1, "{nft}");
    let _ = fs::remove_dir_all(&r);
}

// N-27: sandbox root + --live must not run host actions; without
// the explicit sandbox-live approval the download gate stays shut
// and says why.
#[test]
fn n27_sandbox_live_requires_explicit_approval() {
    let r = root("n27live");
    let o = run_env(
        &r,
        &["core", "--name", "xray", "--version", "26.11.9", "--live"],
        &[("ABOX_RS_ALLOW_LIVE", "1")],
    );
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("ABOX_RS_ALLOW_SANDBOX_LIVE"),
        "sandbox live refusal must name the approval env: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-27: domain_cmd failures are not all "rolled back" rc4:
// invalid input is rc2 with no rollback claim.
#[test]
fn n27_domain_cmd_invalid_input_rc2_no_rollback_claim() {
    let r = root("n27rc");
    let o = run(&r, &["backup", "--json"]);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(!out(&o).contains("rolled back"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// N-28: page_notify merges per-field: filling only the token
// keeps the old chat_id (and vice versa).
#[test]
fn n28_notify_merge_keeps_other_field() {
    let r = root("n28notify");
    write(
        &r,
        "etc/ddr/.notify.json",
        "{\"telegram\":{\"bot_token\":\"old-token\",\"chat_id\":\"4242\"},\"ntfy_url\":\"https://ntfy.example/x\"}\n",
    );
    // main 11 toolbox -> 14 users -> (no registries: export=1,
    // hy2-quota=2, notify=3) -> token only, chat blank, ntfy blank.
    let s = run_menu(&r, "11\n14\n3\nnew-token\n\n\n0\n0\n0\n");
    let cfg = read(&r, "etc/ddr/.notify.json");
    // DS-126: substring checks pass even if old-token is kept or
    // the file is invalid JSON. Parse and check field paths.
    let v: serde_json::Value = serde_json::from_str(&cfg)
        .unwrap_or_else(|e| panic!("notify cfg not JSON ({e}): {cfg}\n{s}"));
    assert_eq!(v["telegram"]["bot_token"], "new-token", "{cfg}\n{s}");
    assert_eq!(v["telegram"]["chat_id"], "4242", "chat_id wiped: {cfg}");
    assert_eq!(v["ntfy_url"], "https://ntfy.example/x", "ntfy wiped: {cfg}");
    assert!(!cfg.contains("old-token"), "old token kept: {cfg}");
    let _ = fs::remove_dir_all(&r);
}

// N-31: QR must fit a VLESS-ENC sized URI via v40. DS-126: the
// old 1791-byte payload actually encodes at v35 (161-wide art),
// so success alone proved neither v40 nor non-truncation. Use a
// payload at the exact v40-M byte capacity (2331) and assert the
// rendered geometry: v40 size 177 + 2-module quiet zone each side
// = 181 cells wide, ceil(181/2) = 91 half-block rows. Any
// truncation below the v40 threshold shrinks the symbol.
#[test]
fn n31_qr_fits_enc_sized_uri() {
    let r = root("n31qr");
    let text = format!(
        "vless://{}@203.0.113.7:443?encryption=mlkem",
        "A".repeat(2290)
    );
    assert_eq!(text.len(), 2331);
    let o = run(&r, &["ops", "qr", "--text", &text]);
    assert!(o.status.success(), "{}", out(&o));
    let art = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = art.lines().collect();
    assert_eq!(lines.len(), 91, "QR rows != v40 geometry: {}", lines.len());
    assert!(
        lines.iter().all(|l| l.chars().count() == 181),
        "QR width != v40 geometry: {:?}",
        lines.iter().map(|l| l.chars().count()).collect::<Vec<_>>()
    );
    let _ = fs::remove_dir_all(&r);
}

// N-32: cn-block status corrupt-policy message has no 34-space run.
#[test]
fn n32_cn_block_status_no_space_run() {
    let r = root("n32cn");
    write(&r, "etc/ddr/.cn-block-policy.json", "{broken");
    let o = run(&r, &["cn-block", "status"]);
    assert!(!o.status.success(), "{}", out(&o));
    // DS-126: forbid exactly the 34-space regression run, not any
    // 6-space run (legal shorter runs must not fail this test),
    // and prove the corrupt-policy path was actually exercised.
    assert!(
        out(&o).contains(".cn-block-policy.json"),
        "corrupt-policy path not exercised: {}",
        out(&o)
    );
    assert!(
        !out(&o).contains(&" ".repeat(34)),
        "34-space run: {:?}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-32: legacy aliases reject extra arguments instead of
// silently ignoring them.
#[test]
fn n32_legacy_alias_extra_args_rejected() {
    let r = root("n32alias");
    let o = run(&r, &["--user-guard-tick", "extra"]);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    let o = run(&r, &["upa", "extra"]);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// N-30: uninstall full removes acme-renew timer/service, argo
// units and the cloudflared binary it installed.
#[test]
fn n30_uninstall_full_removes_acme_argo_cloudflared() {
    let r = root("n30un");
    for rel in [
        "etc/systemd/system/abox-acme-renew.timer",
        "etc/systemd/system/abox-acme-renew.service",
        "etc/systemd/system/argo.service",
        "etc/systemd/system/argo-vmess.service",
        "etc/systemd/system/argo-vless.service",
        "etc/init.d/argo",
        "usr/local/bin/cloudflared",
    ] {
        write(&r, rel, "# Managed by A-Box\nx\n");
    }
    // DS-126: rc4 is the rollback-failure code (see
    // n27_domain_cmd_invalid_input_rc2_no_rollback_claim); a full
    // uninstall of this fixture must succeed outright.
    let o = run(&r, &["uninstall", "--family", "full"]);
    assert!(o.status.success(), "{}", out(&o));
    for rel in [
        "etc/systemd/system/abox-acme-renew.timer",
        "etc/systemd/system/abox-acme-renew.service",
        "etc/systemd/system/argo.service",
        "etc/systemd/system/argo-vmess.service",
        "etc/systemd/system/argo-vless.service",
        "etc/init.d/argo",
        "usr/local/bin/cloudflared",
    ] {
        assert!(!r.join(rel).exists(), "{rel} left behind: {}", out(&o));
    }
    let _ = fs::remove_dir_all(&r);
    // DS-126: a foreign cloudflared (no A-Box ownership marker, no
    // A-Box argo unit) in a second root must be kept untouched;
    // the old comment claimed this without any fixture for it.
    let r2 = root("n30foreign");
    write(&r2, "usr/local/bin/cloudflared", "foreign-binary\n");
    let o = run(&r2, &["uninstall", "--family", "full"]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r2, "usr/local/bin/cloudflared"),
        "foreign-binary\n",
        "foreign cloudflared removed or altered: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r2);
}

// N-28: users links --name filters to that user; empty --server
// falls back instead of emitting hostless links.
#[test]
fn n28_users_links_name_filter() {
    let r = root("n28links");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        "{\"inbounds\":[{\"tag\":\"vless-in\",\"protocol\":\"vless\",\"port\":443,\"settings\":{\"clients\":[{\"id\":\"11111111-1111-4111-8111-111111111111\",\"email\":\"vless-in/main\"},{\"id\":\"22222222-2222-4222-8222-222222222222\",\"email\":\"vless-in/alice\"}]},\"streamSettings\":{\"security\":\"reality\",\"realitySettings\":{\"serverNames\":[\"www.microsoft.com\"],\"privateKey\":\"x\",\"shortIds\":[\"abcd\"]}}}]}",
    );
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        "{\"core\":\"xray\",\"tag\":\"vless-in\",\"protocol\":\"vless\",\"users\":[{\"name\":\"main\",\"uuid\":\"11111111-1111-4111-8111-111111111111\",\"secret\":\"11111111-1111-4111-8111-111111111111\"},{\"name\":\"alice\",\"uuid\":\"22222222-2222-4222-8222-222222222222\",\"secret\":\"22222222-2222-4222-8222-222222222222\"}]}",
    );
    write(&r, "etc/ddr/.env", "LINK_IP='203.0.113.9'\n");
    let o = run(
        &r,
        &[
            "users", "links", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--server",
            "",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("22222222"), "{}", out(&o));
    assert!(
        !out(&o).contains("11111111"),
        "main link leaked: {}",
        out(&o)
    );
    assert!(
        out(&o).contains("203.0.113.9"),
        "empty server not fallback: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}
