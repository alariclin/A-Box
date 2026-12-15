//! Deep-audit leg1 (2026-12-13) functional-equivalence fixtures.
//! Bash install.sh top-level entry points (14-selftest-main.sh main())
//! must keep working when the Rust binary replaces the script:
//! no-arg / --lang enter the menu, and every documented legacy CLI
//! alias dispatches to its Rust internal instead of "unknown command".
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_abox-rs")
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "abox-leg1-{}-{}-{}",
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

fn run(root: &PathBuf, args: &[&str], stdin: &str) -> (i32, String) {
    let mut child = Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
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
fn no_arg_and_lang_only_enter_menu() {
    let root = scratch("menu");
    let (rc, out) = run(&root, &[], "0\n");
    assert_eq!(rc, 0, "{out}");
    assert!(
        out.contains("VLESS-Vision-Reality"),
        "no-arg must open menu: {out}"
    );
    let (rc, out) = run(&root, &["--lang", "en"], "0\n");
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("Toolbox"), "--lang en must open menu: {out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn legacy_cli_aliases_dispatch() {
    let root = scratch("alias");
    // Aliases whose Rust internal succeeds on an empty sandbox root.
    for args in [
        vec!["--user-guard-tick"],
        vec!["--cn-block-refresh"],
        vec!["--status"],
        vec!["--stop"],
        vec!["--start"],
        vec!["--vless-enc", "status"],
        vec!["--vless-enc", "disable"],
        vec!["argo-refresh-temp-domains"],
        vec!["--self-test"],
    ] {
        let (rc, out) = run(&root, &args, "");
        assert!(
            !out.contains("unknown command"),
            "{args:?} must dispatch, rc={rc}: {out}"
        );
        assert_eq!(rc, 0, "{args:?} on empty root: {out}");
    }
    // Aliases that legitimately fail closed on an empty root (live
    // gate / missing key) but must not be "unknown command".
    let key_dest = root.join("exported.key");
    for args in [
        vec!["upa"],
        vec!["cf-register"],
        vec!["--export-backup-key", key_dest.to_str().unwrap()],
        vec!["--convert-legacy-backup", "missing.tar.gz"],
        vec!["--xray-config-autorecover"],
        vec!["--vless-enc", "enable"],
    ] {
        let (rc, out) = run(&root, &args, "");
        assert!(
            !out.contains("unknown command"),
            "{args:?} must dispatch, rc={rc}: {out}"
        );
    }
    // Bad vless-enc subcommand: Bash prints help to stderr, exit 2.
    let (rc, out) = run(&root, &["--vless-enc", "bogus"], "");
    assert_eq!(rc, 2, "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn trojan_core_prompt_is_not_socks5_wording() {
    let root = scratch("trojan");
    let (rc, out) = run(&root, &["menu", "--lang", "zh"], "18\n1\n0\n0\n0\n");
    assert_eq!(rc, 0, "{out}");
    assert!(
        !out.contains("纯SOCKS5"),
        "trojan prompt must use trojan_core_prompt: {out}"
    );
    assert!(out.contains("选择核心 [1] Xray [2] sing-box"), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn backup_create_then_verify_and_restore_roundtrip() {
    let root = scratch("bk");
    let (rc, out) = run(
        &root,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.7",
            "--sni",
            "www.microsoft.com",
        ],
        "",
    );
    assert_eq!(rc, 0, "{out}");
    let dest = root.join("bk1");
    let (rc, out) = run(&root, &["backup", "--dest", dest.to_str().unwrap()], "");
    assert_eq!(rc, 0, "{out}");
    let (rc, out) = run(
        &root,
        &["backup", "list", "--dest", dest.to_str().unwrap()],
        "",
    );
    assert_eq!(rc, 0, "own backup must verify: {out}");
    let (rc, out) = run(&root, &["restore", "--src", dest.to_str().unwrap()], "");
    assert_eq!(rc, 0, "own backup must restore: {out}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn toolbox_test_scripts_gate_clearly_without_live() {
    let root = scratch("tb");
    for n in ["1", "2", "3"] {
        let (rc, out) = run(
            &root,
            &["menu", "--lang", "zh"],
            &format!("11\n{n}\n0\n0\n"),
        );
        assert_eq!(rc, 0, "{out}");
        assert!(
            !out.contains("stage failed: No such file"),
            "toolbox {n} non-live must explain the live gate: {out}"
        );
        assert!(out.contains("ABOX_RS_ALLOW_LIVE"), "toolbox {n}: {out}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn help_lists_aliases_and_ota_downloader() {
    let root = scratch("help");
    let (rc, out) = run(&root, &["--help"], "");
    assert_eq!(rc, 0, "{out}");
    for needle in [
        "--self-test",
        "--status",
        "--start",
        "--stop",
        "--vless-enc enable|disable|status",
        "--export-backup-key",
        "--convert-legacy-backup",
        "ota check|update",
        "--live + ABOX_RS_ALLOW_LIVE=1",
    ] {
        assert!(out.contains(needle), "help missing {needle}: {out}");
    }
    // Production wording: no phase/sandbox-era gate text.
    for stale in ["Phase3B", "sandbox-rooted", "stop before merge"] {
        assert!(!out.contains(stale), "help still says {stale}: {out}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ota_check_update_require_live_gate() {
    let root = scratch("ota-gate");
    for sub in ["check", "update"] {
        let (rc, out) = run(&root, &["ota", sub], "");
        assert_ne!(rc, 0, "ota {sub} without live gate must refuse: {out}");
        assert!(
            out.contains("--live + ABOX_RS_ALLOW_LIVE=1"),
            "ota {sub} must name the live gate: {out}"
        );
        assert!(!out.contains("unknown command"), "{out}");
    }
    // Bare ota explains both entry points instead of a bare error.
    let (rc, out) = run(&root, &["ota"], "");
    assert_ne!(rc, 0, "{out}");
    assert!(out.contains("ota check|update"), "{out}");
    let _ = std::fs::remove_dir_all(&root);
}
