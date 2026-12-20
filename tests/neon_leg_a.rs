//! Neon final NO-GO, leg A: cross-command negative tests.
//! N1 users remove revokes live credentials; N2 firewall files
//! survive tx recover; N3 hysteria unit name + traffic/probe
//! desired-state; N5 SSH trial timer + valid-key gate; Q4 tx
//! atomic-write hardening.
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);
const VALID_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f fixture\n";

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-neon-a-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    fs::write(
        r.join("etc/ddr/.env"),
        "UUID='11111111-2222-4333-8444-555555555555'\nLINK_IP='203.0.113.7'\nSS_PASS='AAAAAAAAAAAAAAAAAAAAAA=='\nHY2_PASS='main-pass'\nPUBLIC_KEY='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\nSHORT_ID='abcd'\n",
    )
    .unwrap();
    fs::write(
        r.join("etc/ddr/.secrets.json"),
        format!(
            "{{\"reality_private_key\":\"{}\",\"reality_public_key\":\"{}\"}}",
            "a".repeat(43),
            "b".repeat(43)
        ),
    )
    .unwrap();
    r
}

fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn run(r: &Path, args: &[&str]) -> Output {
    run_env(r, args, &[])
}

fn run_env(r: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args).arg("--json");
    for (k, v) in envs {
        c.env(k, v);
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

fn ok(r: &Path, args: &[&str]) -> String {
    let o = run(r, args);
    assert!(o.status.success(), "{args:?}: {}", out(&o));
    out(&o)
}

// ---------- N1 ----------

#[test]
fn n1_remove_revokes_xray_singbox_hy2_live_credentials() {
    // xray vless
    let r = root("n1xray");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"main-uuid","email":"main"}]}}]}"#,
    );
    ok(
        &r,
        &[
            "users",
            "add",
            "--core",
            "xray",
            "--tag",
            "vless-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    ok(
        &r,
        &[
            "users",
            "add",
            "--core",
            "xray",
            "--tag",
            "vless-in",
            "--name",
            "bob",
            "--server",
            "203.0.113.7",
        ],
    );
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("vless-in/alice"), "{cfg}");
    ok(
        &r,
        &[
            "users",
            "remove",
            "--core",
            "xray",
            "--tag",
            "vless-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    // Even a later explicit sync must not resurrect alice.
    ok(
        &r,
        &["users", "sync", "--core", "xray", "--tag", "vless-in"],
    );
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(
        !cfg.contains("alice"),
        "removed xray user still live: {cfg}"
    );
    assert!(cfg.contains("vless-in/bob"), "{cfg}");
    assert!(cfg.contains("main-uuid"), "main credential lost: {cfg}");

    // sing-box vless
    let r = root("n1sb");
    write(
        &r,
        "etc/sing-box/config.json",
        r#"{"inbounds":[{"type":"vless","tag":"sb-in","users":[{"name":"main","uuid":"main-uuid"}]}]}"#,
    );
    ok(
        &r,
        &[
            "users",
            "add",
            "--core",
            "sing-box",
            "--tag",
            "sb-in",
            "--name",
            "alice",
            "--protocol",
            "vless",
            "--server",
            "203.0.113.7",
        ],
    );
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(cfg.contains("alice"), "{cfg}");
    ok(
        &r,
        &[
            "users",
            "remove",
            "--core",
            "sing-box",
            "--tag",
            "sb-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    ok(
        &r,
        &["users", "sync", "--core", "sing-box", "--tag", "sb-in"],
    );
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(
        !cfg.contains("alice"),
        "removed sing-box user still live: {cfg}"
    );
    assert!(cfg.contains("main-uuid"), "{cfg}");

    // hy2 userpass
    let r = root("n1hy2");
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    ok(
        &r,
        &[
            "users",
            "add",
            "--core",
            "hy2",
            "--tag",
            "hy2-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    let cfg = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert!(cfg.contains("alice"), "{cfg}");
    ok(
        &r,
        &[
            "users",
            "remove",
            "--core",
            "hy2",
            "--tag",
            "hy2-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    let cfg = fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap();
    assert!(!cfg.contains("alice"), "removed hy2 user still live: {cfg}");
}

// ---------- N2 ----------

#[test]
fn n2_fw_files_survive_any_tx_and_recover_only_tx_journals() {
    let r = root("n2");
    ok(
        &r,
        &[
            "firewall",
            "--backend",
            "nftables",
            "--ports",
            "443",
            "--allow",
            "203.0.113.7/32",
        ],
    );
    let fw = r.join("etc/ddr/fw/abox.nft");
    assert!(fw.exists(), "fw file not at etc/ddr/fw/abox.nft");
    assert!(
        !r.join("etc/ddr/.tx/fw/abox.nft").exists(),
        "fw file still under .tx"
    );
    // Any later Tx (begin runs recover) must not delete fw files,
    // including a legacy .tx/fw leftover and a foreign .tx dir.
    write(&r, "etc/ddr/.tx/fw/legacy.nft", "legacy\n");
    write(&r, "etc/ddr/.tx/foreign/keep.txt", "keep\n");
    // A second firewall apply is an arbitrary later Tx.
    ok(
        &r,
        &[
            "firewall",
            "--backend",
            "nftables",
            "--ports",
            "443",
            "--allow",
            "203.0.113.7/32",
        ],
    );
    assert!(fw.exists(), "fw file deleted by later Tx recover");
    assert!(
        r.join("etc/ddr/.tx/fw/legacy.nft").exists(),
        "legacy fw dir deleted by recover"
    );
    assert!(r.join("etc/ddr/.tx/foreign/keep.txt").exists());
    // Legacy counterpart (same basename, pre-N2 location).
    write(&r, "etc/ddr/.tx/fw/abox.nft", "legacy\n");
    // recover command likewise.
    ok(&r, &["recover"]);
    assert!(fw.exists());
    assert!(
        r.join("etc/ddr/.tx/fw/abox.nft").exists(),
        "legacy counterpart deleted by recover command"
    );
    assert!(
        r.join("etc/ddr/.tx/fw/legacy.nft").exists(),
        "foreign legacy file deleted by recover command"
    );
    assert!(r.join("etc/ddr/.tx/foreign/keep.txt").exists());
    // Remove deletes the new location (and legacy counterpart).
    ok(
        &r,
        &[
            "firewall",
            "--backend",
            "nftables",
            "--ports",
            "443",
            "--allow",
            "203.0.113.7/32",
            "--remove",
        ],
    );
    assert!(!fw.exists(), "fw remove left etc/ddr/fw/abox.nft");
    assert!(
        !r.join("etc/ddr/.tx/fw/abox.nft").exists(),
        "fw remove left legacy counterpart etc/ddr/.tx/fw/abox.nft"
    );
    // Foreign files in the legacy dir are not ours to delete.
    assert!(r.join("etc/ddr/.tx/fw/legacy.nft").exists());
}

// ---------- N3 ----------

#[test]
fn n3_traffic_stop_writes_desired_and_probe_does_not_resurrect() {
    for openrc in [false, true] {
        let r = root(if openrc { "n3openrc" } else { "n3systemd" });
        write(&r, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=10\n");
        if openrc {
            write(
                &r,
                "etc/init.d/xray",
                "#!/sbin/openrc-run\n# Managed by A-Box\n",
            );
            write(
                &r,
                "etc/init.d/hysteria",
                "#!/sbin/openrc-run\n# Managed by A-Box\n",
            );
            write(
                &r,
                "etc/init.d/shadowsocks",
                "#!/sbin/openrc-run\n# Managed by A-Box\n",
            );
        } else {
            write(
                &r,
                "etc/systemd/system/xray.service",
                "# Managed by A-Box\n[Service]\n",
            );
            write(
                &r,
                "etc/systemd/system/hysteria.service",
                "# Managed by A-Box\n[Service]\n",
            );
            write(
                &r,
                "etc/systemd/system/shadowsocks.service",
                "# Managed by A-Box\n[Service]\n",
            );
        }
        write(&r, "etc/hysteria/config.yaml", "listen: :8443\n");
        let fixture = r.join("traffic.json");
        fs::write(&fixture, r#"{"used_gb": 99.0}"#).unwrap();
        // 2026-12-15 UTC
        let o = run_env(
            &r,
            &[
                "guard",
                "traffic",
                "--traffic-fixture",
                fixture.to_str().unwrap(),
            ],
            &[("ABOX_RS_NOW_EPOCH", "1797292800")],
        );
        assert!(o.status.success(), "{}", out(&o));
        let desired = fs::read_to_string(r.join("etc/ddr/.desired_state")).unwrap_or_default();
        assert_eq!(
            desired.trim(),
            "TRAFFIC_BLOCKED",
            "traffic stop did not write desired state (openrc={openrc})"
        );
        // Probe (per-minute cron) must not restart traffic-stopped
        // cores, and must recognise the hysteria unit by its real
        // name when not blocked (checked below after resume).
        let o = run(&r, &["guard", "probe"]);
        assert!(o.status.success(), "{}", out(&o));
        let text = out(&o);
        assert!(text.contains("TRAFFIC_BLOCKED"), "{text}");
        assert!(!text.contains("restarted"), "{text}");
        // New period: resume clears desired state.
        fs::write(&fixture, r#"{"used_gb": 1.0}"#).unwrap();
        let o = run_env(
            &r,
            &[
                "guard",
                "traffic",
                "--traffic-fixture",
                fixture.to_str().unwrap(),
            ],
            &[("ABOX_RS_NOW_EPOCH", "1799971200")], // 2027-01-15 UTC
        );
        assert!(o.status.success(), "{}", out(&o));
        let desired = fs::read_to_string(r.join("etc/ddr/.desired_state")).unwrap_or_default();
        assert_ne!(
            desired.trim(),
            "TRAFFIC_BLOCKED",
            "resume left desired blocked"
        );
        // Probe now sees hysteria (not hysteria-server).
        let o = run(&r, &["guard", "probe"]);
        let text = out(&o);
        assert!(text.contains("hysteria"), "{text}");
        assert!(!text.contains("hysteria-server"), "{text}");
    }
}

// ---------- N5 ----------

#[test]
fn n5_ssh_trial_valid_key_gate_all_users_and_timer() {
    // Garbage authorized_keys (non-empty) must refuse.
    let r = root("n5garbage");
    write(
        &r,
        "root/.ssh/authorized_keys",
        "ssh-ed25519 AAAA t\nnot a key\n",
    );
    let o = run(&r, &["guard", "ssh-key-only-trial"]);
    assert!(!o.status.success(), "garbage key accepted: {}", out(&o));
    assert!(
        !r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf")
            .exists()
            || fs::read_to_string(r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf"))
                .unwrap()
                .is_empty()
    );

    // Valid key for a non-root, non-ubuntu single user (from passwd).
    let r = root("n5alice");
    write(
        &r,
        "etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
    );
    write(&r, "home/alice/.ssh/authorized_keys", VALID_KEY);
    for (rel, mode) in [
        ("home/alice", 0o755),
        ("home/alice/.ssh", 0o700),
        ("home/alice/.ssh/authorized_keys", 0o600),
    ] {
        fs::set_permissions(r.join(rel), fs::Permissions::from_mode(mode)).unwrap();
    }
    let o = run(&r, &["guard", "ssh-key-only-trial"]);
    assert!(o.status.success(), "alice valid key refused: {}", out(&o));
    // Rollback timer installed independent of USERGUARD cron.
    let timer = r.join("etc/cron.d/abox-ssh-trial");
    assert!(timer.exists(), "no rollback timer file installed");
    let text = fs::read_to_string(&timer).unwrap();
    assert!(text.contains("guard trial-check"), "{text}");
    // Confirm removes the timer.
    ok(&r, &["guard", "trial-confirm"]);
    assert!(!timer.exists(), "timer left after confirm");

    // Expiry via probe tick (PROBE cron always installed) rolls back
    // even without USERGUARD: begin again, then probe after deadline
    // using trial-check expiry is covered elsewhere; here assert the
    // timer file is recreated and removed on rollback-now.
    let _ = fs::remove_file(r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf"));
    ok(&r, &["guard", "ssh-key-only-trial"]);
    assert!(timer.exists());
    ok(&r, &["guard", "trial-rollback-now"]);
    assert!(!timer.exists(), "timer left after rollback");
    let drop = fs::read_to_string(r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf"))
        .unwrap_or_default();
    assert!(!drop.contains("PasswordAuthentication no"), "{drop}");
}

// ---------- Q4 ----------

#[test]
fn q4_atomic_write_parent_symlink_refused() {
    let r = root("q4symlink");
    let outside = root("q4outside");
    fs::create_dir_all(r.join("etc")).unwrap();
    std::os::unix::fs::symlink(&outside, r.join("etc/ddr-link")).unwrap();
    let err = tx::atomic_write(&r.join("etc/ddr-link/evil.txt"), b"x", 0o600);
    assert!(err.is_err(), "parent symlink followed");
    assert!(!outside.join("evil.txt").exists());
    // Ancestor symlink (not just immediate parent). outside/sub
    // exists, so ENOENT cannot masquerade as symlink refusal.
    fs::create_dir_all(outside.join("sub")).unwrap();
    std::os::unix::fs::symlink(&outside, r.join("linkdir")).unwrap();
    let err = tx::atomic_write(&r.join("linkdir/sub/evil.txt"), b"x", 0o600);
    assert!(err.is_err(), "ancestor symlink followed");
    assert!(!outside.join("sub/evil.txt").exists());
}

#[test]
fn q4_atomic_write_exact_mode_and_random_tmp() {
    let r = root("q4mode");
    // Pre-plant the old predictable tmp name as a symlink to a victim;
    // write must not follow/remove it and must succeed via random tmp.
    let victim = r.join("victim.txt");
    fs::write(&victim, "victim").unwrap();
    let planted = r.join(format!(".abox-tmp-{}-cfg.txt", std::process::id()));
    std::os::unix::fs::symlink(&victim, &planted).unwrap();
    tx::atomic_write(&r.join("cfg.txt"), b"data", 0o640).unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");
    assert!(
        fs::symlink_metadata(&planted)
            .unwrap()
            .file_type()
            .is_symlink(),
        "planted tmp was removed/replaced"
    );
    let m = fs::metadata(r.join("cfg.txt")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o640);
    // No tmp litter left behind (except our planted symlink).
    for e in fs::read_dir(&r).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(".abox-tmp-") {
            assert_eq!(e.path(), planted, "tmp litter {name}");
        }
    }
}

#[test]
fn q4_tx_dir_0700_and_rollback_restores_mode() {
    let r = root("q4tx");
    write(&r, "etc/ddr/secret.txt", "old\n");
    fs::set_permissions(
        r.join("etc/ddr/secret.txt"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let mut t = tx::Tx::begin(&r).unwrap();
    let base_mode = fs::metadata(r.join("etc/ddr/.tx")).unwrap().mode() & 0o777;
    assert_eq!(base_mode, 0o700, ".tx not 0700: {base_mode:o}");
    for e in fs::read_dir(r.join("etc/ddr/.tx")).unwrap().flatten() {
        let m = e.metadata().unwrap().mode() & 0o777;
        assert_eq!(m, 0o700, "journal dir not 0700: {m:o}");
    }
    t.write("etc/ddr/secret.txt", b"new\n", 0o600).unwrap();
    t.rollback().unwrap();
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/secret.txt")).unwrap(),
        "old\n"
    );
    let m = fs::metadata(r.join("etc/ddr/secret.txt")).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o640);
    // ops.tsv records uid/gid columns for rollback ownership restore.
    let mut t = tx::Tx::begin(&r).unwrap();
    t.write("etc/ddr/secret.txt", b"new2\n", 0o600).unwrap();
    let journal = fs::read_dir(r.join("etc/ddr/.tx"))
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    let ops = fs::read_to_string(journal.join("ops.tsv")).unwrap();
    let cols: Vec<&str> = ops.trim().split('\t').collect();
    assert!(cols.len() >= 5, "ops.tsv lacks uid/gid: {ops}");
    assert_eq!(cols[3], m.uid().to_string());
    assert_eq!(cols[4], m.gid().to_string());
    t.commit().unwrap();
}

#[test]
fn q4_recover_ignores_non_tx_entries_but_rolls_back_journals() {
    let r = root("q4recover");
    write(&r, "etc/ddr/.tx/fw/abox.nft", "fw\n");
    write(&r, "etc/ddr/.tx/foreign/keep.txt", "keep\n");
    write(&r, "etc/ddr/kept.txt", "orig\n");
    // A crashed journal (legacy digits-pid name, no COMMIT).
    write(
        &r,
        "etc/ddr/.tx/123456789-4242/ops.tsv",
        "etc/ddr/kept.txt\t1\t600\n",
    );
    write(
        &r,
        "etc/ddr/.tx/123456789-4242/backup/etc/ddr/kept.txt",
        "orig\n",
    );
    write(&r, "etc/ddr/kept.txt", "half-applied\n");
    let n = tx::recover(&r).unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/kept.txt")).unwrap(),
        "orig\n"
    );
    assert!(r.join("etc/ddr/.tx/fw/abox.nft").exists());
    assert!(r.join("etc/ddr/.tx/foreign/keep.txt").exists());
}
