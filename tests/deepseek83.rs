//! DeepSeek shard-83 (main.rs ninth slice) regressions.
//! On the baseline tree the acme-env, cn-policy-snapshot,
//! users-links and users-sync-refresh tests failed (RED);
//! the two rollback-success pins passed and must keep passing.
//! Restart-failure, rollback-failure and service-uid decision
//! fixtures live in src/main.rs ds83_tests (live systemctl /
//! userdel cannot be injected safely from the CLI).
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-ds83-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &[u8]) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn run(r: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .arg("--root")
        .arg(r)
        .args(args)
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE")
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

// 1) ACME apply: a .env that exists but cannot be read as UTF-8
// must abort, never be treated as empty and overwritten with
// only the four ACME keys (HY2 password/obfs/port would vanish).
#[test]
fn ds83_acme_apply_unreadable_env_aborts_untouched() {
    let r = root("acme-env");
    let cfg = "listen: :443\nauth:\n  type: password\n  password: 'x'\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\n";
    write(&r, "etc/hysteria/config.yaml", cfg.as_bytes());
    let mut env = b"HY2_PASS='secretpw'\nHY2_BASE_PORT='8443'\nLINK_IP='203.0.113.9'\n".to_vec();
    env.extend_from_slice(b"BROKEN='\xff\xfe'\n");
    write(&r, "etc/ddr/.env", &env);
    let o = run(
        &r,
        &[
            "acme",
            "apply",
            "--domain",
            "hy2.example.com",
            "--type",
            "http",
        ],
    );
    assert!(!o.status.success(), "acme apply must fail: {}", out(&o));
    assert_eq!(
        fs::read(r.join("etc/ddr/.env")).unwrap(),
        env,
        ".env must be byte-identical after aborted apply"
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/hysteria/config.yaml")).unwrap(),
        cfg,
        "hysteria config must be untouched"
    );
    let _ = fs::remove_dir_all(&r);
}

// 4) cn-block: a policy file that exists but exceeds the read
// cap is not "absent". The snapshot error must abort before the
// policy merge; the old code collapsed it to None and the
// sync-failure rollback then deleted the existing policy while
// claiming "policy rolled back".
#[test]
fn ds83_cn_block_unreadable_policy_snapshot_aborts() {
    let r = root("cn-policy");
    write(&r, "usr/local/etc/xray/config.json", b"{broken json");
    let policy = vec![b'a'; (16 << 20) + 1];
    write(&r, "etc/ddr/.cn-block-policy.json", &policy);
    let o = run(&r, &["cn-block", "off", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        !out(&o).contains("policy rolled back"),
        "must not claim a rollback that never happened: {}",
        out(&o)
    );
    assert_eq!(
        fs::read(r.join("etc/ddr/.cn-block-policy.json")).unwrap(),
        policy,
        "existing policy must survive untouched"
    );
    let _ = fs::remove_dir_all(&r);
}

// 4b) cn-block sync failure with a readable prior policy still
// restores it exactly (rollback-success pin).
#[test]
fn ds83_cn_block_sync_failure_restores_prior_policy() {
    let r = root("cn-rollback");
    write(&r, "usr/local/etc/xray/config.json", b"{broken json");
    let policy = "{\"version\":1,\"cn_block\":true,\"custom\":7}\n";
    write(&r, "etc/ddr/.cn-block-policy.json", policy.as_bytes());
    let o = run(&r, &["cn-block", "off", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("policy rolled back"),
        "successful rollback may say so: {}",
        out(&o)
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap(),
        policy
    );
    let _ = fs::remove_dir_all(&r);
}

// 6) users links is read-only: on the live root it must not hit
// the prod-apply write gate (it may still error for a missing
// registry/server, just not as a writer).
#[test]
fn ds83_users_links_not_behind_write_gate() {
    let o = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args([
            "users", "links", "--core", "xray", "--tag", "vless-in", "--json",
        ])
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .output()
        .unwrap();
    assert!(
        !out(&o).contains("writing to the live host root"),
        "read-only links hit the write gate: {}",
        out(&o)
    );
}

// 3b) users sync refreshes the subscription too (when a server
// is resolvable via LINK_IP): a deleted subscription file is
// rebuilt with the synced user's link.
#[test]
fn ds83_users_sync_refreshes_subscription() {
    let r = root("sync-refresh");
    let o = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
            "--json",
        ],
    );
    assert!(o.status.success(), "deploy: {}", out(&o));
    let o = run(
        &r,
        &[
            "users", "add", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert!(o.status.success(), "add: {}", out(&o));
    let uri = r.join("etc/ddr/subscribe/uri-list.txt");
    assert!(uri.is_file(), "add built the subscription");
    fs::remove_file(&uri).unwrap();
    let _ = fs::remove_file(r.join("etc/ddr/subscribe/subscription.base64"));
    let o = run(
        &r,
        &[
            "users", "sync", "--core", "xray", "--tag", "vless-in", "--json",
        ],
    );
    assert!(o.status.success(), "sync: {}", out(&o));
    let text = fs::read_to_string(&uri).expect("sync rebuilt the subscription");
    assert!(text.contains("alice"), "alice link present: {text}");
    let _ = fs::remove_dir_all(&r);
}

// 5 pin) users add whose live-config sync fails rolls the
// registry row back and says so (protocol conflict injection:
// --protocol trojan against a vless inbound passes the tag
// check, then sync refuses the shape mismatch).
#[test]
fn ds83_users_add_sync_failure_rolls_back_registry() {
    let r = root("add-rollback");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        br#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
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
            "--protocol",
            "trojan",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("user add rolled back"),
        "successful rollback may say so: {}",
        out(&o)
    );
    let o = run(&r, &["users", "list", "--json"]);
    assert!(
        !out(&o).contains("alice"),
        "rolled-back user must not linger: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}
