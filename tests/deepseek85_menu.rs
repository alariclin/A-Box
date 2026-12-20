//! DeepSeek shard-85 (main.rs eleventh slice) menu fixtures:
//! traffic-limit .env handling, core-pin clearing, view-nodes
//! inbounds, and localized core-pin docs. Driven through the real
//! menu on a sandbox root (stdin piped, pause is a no-op).
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-ds85-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn write(r: &Path, rel: &str, body: &[u8]) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn run_menu(r: &Path, lang: &str, input: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let mut child = Command::new(bin)
        .args(["menu", "--lang", lang, "--root", r.to_str().unwrap()])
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
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "rc={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// Finding 1 (High): a .env that fails to read (non-UTF-8 here)
// must not be treated as empty and overwritten with only the two
// traffic fields, silently wiping UUID/passwords.
#[test]
fn ds85_traffic_non_utf8_env_not_overwritten() {
    let r = root("traffic-utf8");
    let orig: &[u8] = b"UUID=keep-me\nHY2_PASS=\xff\xfe\n";
    write(&r, "etc/ddr/.env", orig);
    let out = run_menu(&r, "en", "17\n1\n100\n\n0\n0\n");
    assert_eq!(
        fs::read(r.join("etc/ddr/.env")).unwrap(),
        orig,
        "unreadable .env was overwritten; menu output: {out}"
    );
    assert!(
        !out.contains("Traffic cap set"),
        "must not claim success: {out}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Finding 2 (Medium): legacy traffic-limit.json that cannot be
// removed (a directory here) must block before .env is committed,
// not fail after the new limit already took effect.
#[test]
fn ds85_traffic_legacy_dir_blocks_before_env_write() {
    let r = root("traffic-legacy");
    write(&r, "etc/ddr/.env", b"UUID=keep-me\n");
    fs::create_dir_all(r.join("etc/ddr/traffic-limit.json")).unwrap();
    let out = run_menu(&r, "en", "17\n1\n100\n\n0\n0\n");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(
        !env.contains("TRAFFIC_LIMIT_GB"),
        ".env committed before legacy cleanup failed: {env}; output: {out}"
    );
    assert!(env.contains("UUID=keep-me"), "{env}");
    let _ = fs::remove_dir_all(&r);
}

// Findings 4+8 (Medium/Low): a pin that cannot be removed (a
// directory here) must be reported by name, not swallowed behind
// a green "cleared" line; the count uses half-width parentheses
// in English.
#[test]
fn ds85_pin_clear_reports_failure() {
    let r = root("pin-clear");
    fs::create_dir_all(r.join("etc/ddr/core-history/xray.pin")).unwrap();
    write(&r, "etc/ddr/core-history/sing-box.pin", b"1.0\n");
    let out = run_menu(&r, "en", "14\n6\n5\n0\n0\n0\n");
    assert!(
        !r.join("etc/ddr/core-history/sing-box.pin").exists(),
        "removable pin should be removed: {out}"
    );
    assert!(
        out.contains("xray.pin"),
        "failed pin must be named in output: {out}"
    );
    assert!(
        !out.contains("（1）"),
        "full-width count parentheses in English UI: {out}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Finding 6 (Low): inbounds must show even when .env is missing
// or unreadable; a read error is not "no persisted vars".
#[test]
fn ds85_view_nodes_inbounds_without_env() {
    let cfg: &[u8] =
        br#"{"inbounds":[{"tag":"ds85-in","protocol":"vless","port":443}],"outbounds":[]}"#;
    // Missing .env.
    let r = root("view-noenv");
    write(&r, "usr/local/etc/xray/config.json", cfg);
    let out = run_menu(&r, "en", "12\n1\n0\n0\n");
    assert!(
        out.contains("xray ds85-in vless :443"),
        "inbound hidden when .env missing: {out}"
    );
    let _ = fs::remove_dir_all(&r);
    // Unreadable (non-UTF-8) .env: inbound still shows and the
    // read failure is reported as a failure.
    let r = root("view-badenv");
    write(&r, "usr/local/etc/xray/config.json", cfg);
    write(&r, "etc/ddr/.env", b"UUID=\xff\n");
    let out = run_menu(&r, "en", "12\n1\n0\n0\n");
    assert!(
        out.contains("xray ds85-in vless :443"),
        "inbound hidden when .env unreadable: {out}"
    );
    assert!(
        out.contains("Failed:"),
        "read error must be reported, not as no-vars: {out}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Finding 7 (Low, translation): core-pin docs lines must follow
// the menu language instead of hardcoded English.
#[test]
fn ds85_core_pin_docs_localized() {
    let r = root("pin-docs");
    let out = run_menu(&r, "zh", "14\n4\n0\n0\n");
    assert!(
        !out.contains("Auto-stable selects"),
        "hardcoded English docs in zh menu: {out}"
    );
    assert!(
        !out.contains("Explicit version: menu 14"),
        "hardcoded English docs in zh menu: {out}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Finding 3 (Medium): user asks for a pre-uninstall backup but
// the prod gate refuses (root=/ without approval env): no backup
// is made, so the N-57 "no backup" second confirmation must
// still fire. Answering no there cancels; nothing is written
// (gate blocks every write on this path, and the approval env
// is explicitly removed from the child).
#[test]
fn ds85_uninstall_gate_refused_backup_still_warns() {
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let mut child = Command::new(bin)
        .args(["menu", "--lang", "en", "--root", "/"])
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"20\n1\ny\nn\n0\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "rc={:?}", out.status);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.contains("Backup failed; continuing to uninstall leaves no backup"),
        "gate-refused backup skipped the N-57 warning: {text}"
    );
    assert!(
        text.contains("Canceled (backup failed)"),
        "answering no must cancel: {text}"
    );
}
