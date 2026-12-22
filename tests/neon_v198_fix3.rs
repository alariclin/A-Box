//! v198 fix batch 3 (Neon v197 N-18..N-24) regression tests.
//! Written before the fixes; each test failed on the batch-2 tree
//! (unit-level reds live beside the code they cover).
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix3-{tag}-{}-{n}", std::process::id()));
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

fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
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

// N-18: DoT must not write plaintext nameservers into resolv.conf
// (non-resolved consumers would bypass DoT in cleartext), and
// dns off must restore the pre-A-Box resolv.conf instead of
// leaving our nameservers behind.
#[test]
fn n18_dot_no_plaintext_resolv_and_off_restores() {
    let r = root("n18");
    write(&r, "etc/resolv.conf", "nameserver 192.0.2.1\n");
    let o = run(&r, &["dns", "set", "--provider", "cloudflare", "--dot"]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r, "etc/resolv.conf"),
        "nameserver 192.0.2.1\n",
        "DoT apply must not downgrade resolv.conf to plaintext"
    );
    // Plain apply does write resolv.conf; off restores snapshot.
    let o = run(&r, &["dns", "set", "--provider", "quad9"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(read(&r, "etc/resolv.conf").contains("9.9.9.9"));
    let o = run(&r, &["dns", "off"]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r, "etc/resolv.conf"),
        "nameserver 192.0.2.1\n",
        "dns off left our nameservers behind"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-19: users add without --protocol derives it from the live
// inbound (sing-box hy2-in is hysteria2, not the vless default).
#[test]
fn n19_users_default_protocol_from_live_inbound() {
    let r = root("n19proto");
    write(
        &r,
        "etc/ddr/.env",
        "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nMODE=ALL\nVLESS_PORT=443\nSS_PORT=8443\nHY2_BASE_PORT=443\nPRIVATE_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPUBLIC_KEY=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\nSHORT_ID=0123abcd\nSS_PASS=AAAAAAAAAAAAAAAAAAAAAA==\nHY2_PASS=hy2pass123\n",
    );
    write(
        &r,
        "etc/sing-box/config.json",
        r#"{"inbounds":[{"type":"hysteria2","tag":"hy2-in","listen_port":443,"users":[]},{"type":"vless","tag":"vless-in","listen_port":443,"users":[],"tls":{"reality":{"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":["0123abcd"]}}}]}"#,
    );
    let o = run(
        &r,
        &[
            "users",
            "add",
            "--core",
            "sing-box",
            "--tag",
            "hy2-in",
            "--name",
            "alice",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let reg = read(&r, "etc/ddr/users.d/sing-box__hy2-in.json");
    assert!(reg.contains("\"hysteria2\""), "registry protocol: {reg}");
    let cfg = read(&r, "etc/sing-box/config.json");
    assert!(cfg.contains("\"password\""), "synced user shape: {cfg}");
    let o = run(
        &r,
        &[
            "users",
            "links",
            "--core",
            "sing-box",
            "--tag",
            "hy2-in",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(out(&o).contains("hysteria2://"), "links: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// N-19: duplicate secret across users is refused (owned-set
// matching by secret would revoke both / alias identities).
#[test]
fn n19_users_duplicate_secret_refused() {
    let r = root("n19dup");
    write(
        &r,
        "etc/ddr/.env",
        "LINK_IP=203.0.113.7\nUUID=11111111-1111-4111-8111-111111111111\nMODE=ALL\nVLESS_PORT=443\nSS_PORT=8443\nHY2_BASE_PORT=443\nPRIVATE_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPUBLIC_KEY=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\nSHORT_ID=0123abcd\nSS_PASS=AAAAAAAAAAAAAAAAAAAAAA==\nHY2_PASS=hy2pass123\n",
    );
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[]},"streamSettings":{"security":"reality","realitySettings":{"privateKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortIds":["0123abcd"],"serverNames":["www.microsoft.com"]}}}]}"#,
    );
    let o = run(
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
            "--secret",
            "shared-secret-1",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let o = run(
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
            "--secret",
            "shared-secret-1",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(
        !o.status.success(),
        "duplicate secret accepted: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-19: sync must not guess the protocol from the registry when
// the live inbound disagrees; it fails closed instead of writing
// trojan password clients into a vless inbound.
#[test]
fn n19_sync_protocol_conflict_fails_closed() {
    let r = root("n19sync");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[]}}]}"#,
    );
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        r#"{"core":"xray","tag":"vless-in","protocol":"trojan","server_secret":"","users":[{"name":"alice","secret":"s3cret","uuid":"11111111-1111-4111-8111-111111111111","email":"vless-in/alice","login":"alice","disabled":false,"blocked":""}]}"#,
    );
    let o = run(
        &r,
        &["users", "sync", "--core", "xray", "--tag", "vless-in"],
    );
    assert!(
        !o.status.success(),
        "sync guessed trojan shape into vless inbound: {}",
        out(&o)
    );
    assert!(
        !read(&r, "usr/local/etc/xray/config.json").contains("s3cret"),
        "config mutated on conflict"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-19: shadowsocks-rust is single-password; per-user add/remove
// must not fake success (the shared password keeps working).
#[test]
fn n19_shadowsocks_user_revoke_not_faked() {
    let r = root("n19ss");
    write(
        &r,
        "etc/ddr/users.d/shadowsocks__ss-in.json",
        r#"{"core":"shadowsocks","tag":"ss-in","protocol":"shadowsocks","server_secret":"","users":[{"name":"alice","secret":"s3cret","uuid":"11111111-1111-4111-8111-111111111111","email":"ss-in/alice","login":"alice","disabled":false,"blocked":""}]}"#,
    );
    let o = run(
        &r,
        &[
            "users",
            "remove",
            "--core",
            "shadowsocks",
            "--tag",
            "ss-in",
            "--name",
            "alice",
        ],
    );
    assert!(
        !o.status.success(),
        "ss remove faked revocation: {}",
        out(&o)
    );
    assert!(
        out(&o).contains("single-password"),
        "error must explain: {}",
        out(&o)
    );
    assert!(
        read(&r, "etc/ddr/users.d/shadowsocks__ss-in.json").contains("alice"),
        "registry mutated despite refusal"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-19: disabling the Hy2 main user must revoke main; sync must
// not re-inject the main credential behind the disabled row.
#[test]
fn n19_hy2_disabled_main_not_reinjected() {
    let r = root("n19hy2main");
    write(&r, "etc/hysteria/config.yaml", "listen: :443\n");
    write(&r, "etc/ddr/.env", "HY2_PASS=mainpw123\n");
    write(
        &r,
        "etc/ddr/users.d/hy2__hy2-in.json",
        r#"{"core":"hy2","tag":"hy2-in","protocol":"hysteria2","server_secret":"","users":[{"name":"main","secret":"mainpw123","login":"main","disabled":true,"blocked":""},{"name":"alice","secret":"alicepw","login":"alice","disabled":false,"blocked":""}]}"#,
    );
    let o = run(&r, &["users", "sync", "--core", "hy2", "--tag", "hy2-in"]);
    assert!(o.status.success(), "{}", out(&o));
    let yaml = read(&r, "etc/hysteria/config.yaml");
    assert!(yaml.contains("alice:"), "{yaml}");
    assert!(!yaml.contains("main:"), "disabled main re-injected: {yaml}");
    let _ = fs::remove_dir_all(&r);
}

// N-20: SOCKS5 noauth is loopback-only.
#[test]
fn n20_socks_noauth_public_refused_loopback_ok() {
    let r = root("n20socks");
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--listen",
            "0.0.0.0",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(
        !o.status.success(),
        "noauth socks on 0.0.0.0 accepted: {}",
        out(&o)
    );
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--listen",
            "127.0.0.1",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(o.status.success(), "loopback noauth: {}", out(&o));
    // Authed public socks stays allowed.
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1081",
            "--listen",
            "0.0.0.0",
            "--user",
            "u1",
            "--pass",
            "p1secret",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(o.status.success(), "authed public: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// N-20: an unreadable (invalid UTF-8) existing config must not be
// silently replaced by a skeleton.
#[test]
fn n20_load_or_skeleton_no_overwrite_on_read_error() {
    let r = root("n20skel");
    let cfg = r.join("usr/local/etc/xray/config.json");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    fs::write(&cfg, [0xff, 0xfe, 0x00, 0x01]).unwrap();
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--listen",
            "127.0.0.1",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(
        !o.status.success(),
        "corrupt config overwritten: {}",
        out(&o)
    );
    assert_eq!(fs::read(&cfg).unwrap(), [0xff, 0xfe, 0x00, 0x01]);
    let _ = fs::remove_dir_all(&r);
}

// N-20: remove on a never-deployed core creates nothing.
#[test]
fn n20_remove_absent_no_side_effects() {
    let r = root("n20remove");
    let o = run(&r, &["socks5", "remove", "--core", "xray"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        !r.join("usr/local/etc/xray/config.json").exists(),
        "remove created a skeleton config"
    );
    assert!(!r.join("etc/ddr/.env").exists(), "remove created .env");
    let _ = fs::remove_dir_all(&r);
}

// N-20: collision gate covers UDP: xray socks (udp:true) on the
// sing-box hy2 UDP port collides.
#[test]
fn n20_collision_socks_udp_vs_hy2() {
    let r = root("n20collide");
    write(
        &r,
        "etc/sing-box/config.json",
        r#"{"inbounds":[{"type":"hysteria2","tag":"hy2-in","listen_port":1080}]}"#,
    );
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--listen",
            "127.0.0.1",
            "--server",
            "203.0.113.7",
        ],
    );
    assert!(
        !o.status.success(),
        "socks UDP vs hy2 UDP collision missed: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-21: a --root buried after command flags is data, not a global
// (globals scan must not swallow the whole argv).
#[test]
fn n21_globals_not_scanned_from_command_args() {
    let r = root("n21globals");
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"alice","disabled":false}]}"#,
    );
    let o = run(
        &r,
        &["users", "list", "--bogus", "--root", "/nonexistent-xyz-123"],
    );
    assert!(
        out(&o).contains("alice"),
        "trailing --root hijacked the root: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-21: read-only classification is value-aware: --dry-run as a
// flag value does not make uninstall read-only on the prod root.
// (Sandbox root here: the point is the family value is honoured,
// so this must fail as an unknown family, not run a dry-run.)
#[test]
fn n21_read_only_value_aware() {
    let r = root("n21ro");
    // --write as --candidates value must not flip health to
    // write mode; speed is a pure calculation either way, so use
    // uninstall: family "--dry-run" is not a family.
    let o = run(&r, &["uninstall", "--family", "--dry-run"]);
    assert!(
        !o.status.success(),
        "value-position --dry-run treated as flag: {}",
        out(&o)
    );
    // DS-126: failure alone cannot distinguish "--dry-run eaten as
    // a global, --family left valueless" from the fixed behaviour.
    // The family value must be honoured verbatim: unknown family
    // named --dry-run, and no dry-run plan may be produced.
    assert!(
        out(&o).contains("unknown family --dry-run"),
        "family value not honoured: {}",
        out(&o)
    );
    assert!(
        !out(&o).contains("nothing deleted"),
        "entered the dry-run path: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-22: Alpine busybox crond does not read /etc/cron.d; the SSH
// trial rollback timer must land in /etc/crontabs/root there.
#[test]
fn n22_alpine_trial_timer_in_crontabs() {
    let r = root("n22alpine");
    write(&r, "etc/alpine-release", "3.20.0\n");
    write(&r, "etc/ssh/sshd_config", "Port 22\n");
    let o = run(
        &r,
        &[
            "guard",
            "trial-begin",
            "--label",
            "t",
            "--file",
            "/etc/ssh/sshd_config",
            "--minutes",
            "5",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let crontabs = read(&r, "etc/crontabs/root");
    assert!(
        crontabs.contains("trial-check"),
        "alpine timer not in crontabs/root: {crontabs:?}"
    );
    assert!(
        !crontabs.contains("* * * * * root "),
        "crontabs/root line must not carry a user column: {crontabs}"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-22: snapshot semantics for a file that did not exist before
// the trial: rollback removes it, not restores an empty file.
// Exercised via ssh-key-only-trial with a valid key.
#[test]
fn n22_ssh_trial_absent_dropin_rollback_removes() {
    let r = root("n22snap");
    let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    write(&r, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\n");
    let sshdir = r.join("root/.ssh");
    fs::create_dir_all(&sshdir).unwrap();
    fs::write(
        sshdir.join("authorized_keys"),
        format!("ssh-ed25519 {blob} test\n"),
    )
    .unwrap();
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
    let o = run(&r, &["guard", "ssh-key-only-trial"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(r
        .join("etc/ssh/sshd_config.d/00-a-box-key-only.conf")
        .exists());
    let o = run(&r, &["guard", "trial-rollback-now"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        !r.join("etc/ssh/sshd_config.d/00-a-box-key-only.conf")
            .exists(),
        "rollback left an empty drop-in instead of restoring absence"
    );
    let _ = fs::remove_dir_all(&r);
}
