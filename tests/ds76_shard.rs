//! DeepSeek shard-76 (main.rs deploy/apply) regressions.
//! Written red-first against main 84061e1.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-ds76-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn run(r: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn write(r: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn deploy(r: &Path, manifest: &str) -> Output {
    write(r, "etc/ddr/.env", "CORE='xray'\nMODE='ALL'\n");
    let m = r.join("manifest.json");
    fs::write(&m, manifest).unwrap();
    run(r, &["deploy", "--manifest", m.to_str().unwrap(), "--apply"])
}

const DEPLOY_ACME: &str = r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","hy2_domain":"hy2.example.com","ports":{"vless":8443,"ss":9443}},"policy":{"cn_block":false}}"#;
const DEPLOY_PLAIN: &str = r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","ports":{"vless":8443,"ss":9443}},"policy":{"cn_block":false}}"#;

// Item 1: do_apply's conflict check must report the real current
// cn_block in the rc3 detail (was hardcoded false). The conflict
// itself never depended on `cur`; this pins detail truthfulness.
#[test]
fn ds76_apply_conflict_detail_shows_real_current() {
    let r = root("cur");
    write(
        &r,
        "etc/ddr/.cn-block-policy.json",
        r#"{"version":1,"cn_block":true}"#,
    );
    write(&r, "etc/ddr/.env", "CORE='xray'\n");
    let m = r.join("manifest.json");
    fs::write(
        &m,
        r#"{"version":1,"policy":{"cn_block":true,"preset":{"warp":"cn-direct"}}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &["policy", "--manifest", m.to_str().unwrap(), "--apply"],
    );
    assert_eq!(o.status.code(), Some(3), "rc3 conflict: {}", out(&o));
    assert!(
        out(&o).contains("cn_block: true -> true"),
        "detail shows real current: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 3: renew_wanted on systemd must remove a stale OpenRC
// periodic left by an init switch ("Never both"), marker-gated.
#[test]
fn ds76_renew_wanted_removes_other_init_stale() {
    let r = root("init-switch");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    write(
        &r,
        "etc/periodic/daily/abox-acme-renew",
        "#!/bin/sh\n# Managed by A-Box: daily ACME renewal check (OpenRC periodic).\n",
    );
    let o = deploy(&r, DEPLOY_ACME);
    assert!(o.status.success(), "deploy: {}", out(&o));
    assert!(
        r.join("etc/systemd/system/abox-acme-renew.timer").is_file(),
        "systemd timer written: {}",
        out(&o)
    );
    assert!(
        !r.join("etc/periodic/daily/abox-acme-renew").exists(),
        "stale OpenRC periodic removed on systemd deploy: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 5 (+4): a stale renew file whose ownership cannot be read
// (here: a directory at the periodic path) must not be silently
// kept behind a success; deploy committed => PARTIAL rc5.
#[test]
fn ds76_stale_renew_unreadable_is_partial_rc5() {
    let r = root("stale-dir");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    fs::create_dir_all(r.join("etc/periodic/daily/abox-acme-renew")).unwrap();
    write(&r, "etc/periodic/daily/abox-acme-renew/inner", "x");
    let o = deploy(&r, DEPLOY_PLAIN);
    assert_eq!(o.status.code(), Some(5), "partial rc5: {}", out(&o));
    assert!(out(&o).contains("PARTIAL(rc5)"), "{}", out(&o));
    assert!(
        r.join("usr/local/etc/xray/config.json").is_file(),
        "deploy still committed"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 2 (+4): subscription rebuild failing after commit =>
// deploy finishes its later steps (units) but reports PARTIAL
// rc5, never plain success with stale subscription links.
// Fixture: a valid registry (so the rebuild branch runs) plus a
// pre-existing .env VLESS_SNI that is not a domain. Deploy takes
// its SNI from the manifest/default and preserves the .env key
// losslessly; the rebuild derives its spec from .env and its
// link generation refuses the bad SNI -- a genuine post-commit
// rebuild Err. (A corrupt registry never gets here:
// preserve_existing fail-closes pre-commit, asserted below.)
#[test]
fn ds76_registry_rebuild_failure_is_partial_rc5() {
    let r = root("registry");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    // R2-1: registry must be the canonical file for its
    // content identity; an ok.json/{} twin is refused pre-commit.
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[]}"#,
    );
    write(
        &r,
        "etc/ddr/.env",
        "CORE='xray'\nMODE='ALL'\nVLESS_SNI='not a domain!'\n",
    );
    let m = r.join("manifest.json");
    fs::write(&m, DEPLOY_PLAIN).unwrap();
    let o = run(
        &r,
        &["deploy", "--manifest", m.to_str().unwrap(), "--apply"],
    );
    assert_eq!(o.status.code(), Some(5), "partial rc5: {}", out(&o));
    assert!(out(&o).contains("PARTIAL(rc5)"), "{}", out(&o));
    assert!(
        r.join("usr/local/etc/xray/config.json").is_file(),
        "deploy committed before partial"
    );
    assert!(
        r.join("etc/systemd/system/xray.service").is_file(),
        "later steps (units) still ran"
    );
    let _ = fs::remove_dir_all(&r);

    // Falsified half: corrupt registry is fail-closed pre-commit
    // (preserve_existing), rc4, no config committed -- it is not
    // silently skipped into a successful deploy.
    let r = root("registry-corrupt");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    write(&r, "etc/ddr/users.d/broken.json", "{corrupt");
    let o = deploy(&r, DEPLOY_PLAIN);
    assert_eq!(o.status.code(), Some(4), "fail-closed rc4: {}", out(&o));
    assert!(out(&o).contains("corrupt"), "{}", out(&o));
    assert!(
        !r.join("usr/local/etc/xray/config.json").exists(),
        "nothing committed on corrupt registry"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 6a: a pre-existing non-UTF8 core config must abort the
// deploy untouched, not be lossy-rewritten with U+FFFD.
#[test]
fn ds76_non_utf8_existing_config_not_lossy_rewritten() {
    let r = root("nonutf8-cfg");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    let orig: &[u8] = b"{\"log\":{\"level\":\"info\xff\"}}\n";
    write(&r, "etc/sing-box/config.json", orig);
    let o = deploy(&r, DEPLOY_PLAIN);
    assert!(!o.status.success(), "deploy must fail: {}", out(&o));
    assert_eq!(
        fs::read(r.join("etc/sing-box/config.json")).unwrap(),
        orig,
        "original bytes untouched"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 6b: a non-UTF8 .env must abort untouched, not be swallowed
// as empty and rewritten losing every existing key.
#[test]
fn ds76_non_utf8_env_not_swallowed() {
    let r = root("nonutf8-env");
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    let orig: &[u8] = b"CORE='xray'\nMODE='ALL'\n# \xff\nCUSTOM='keepme'\n";
    write(&r, "etc/ddr/.env", orig);
    let m = r.join("manifest.json");
    fs::write(&m, DEPLOY_PLAIN).unwrap();
    let o = run(
        &r,
        &["deploy", "--manifest", m.to_str().unwrap(), "--apply"],
    );
    assert!(!o.status.success(), "deploy must fail: {}", out(&o));
    assert_eq!(
        fs::read(r.join("etc/ddr/.env")).unwrap(),
        orig,
        ".env bytes untouched"
    );
    let _ = fs::remove_dir_all(&r);
}
