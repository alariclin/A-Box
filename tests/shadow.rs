use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}

fn samples() -> PathBuf {
    // Git cannot store 0600 modes; materialize a private copy so the
    // state-file permission gates see production-shaped fixtures on
    // any checkout (root or CI runner alike).
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/samples");
    let dst = std::env::temp_dir().join(format!(
        "abox-shadow-samples-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let (fp, tp) = (e.path(), to.join(e.file_name()));
            if fp.is_dir() {
                copy(&fp, &tp);
            } else {
                fs::copy(&fp, &tp).unwrap();
                fs::set_permissions(&tp, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }
    copy(&src, &dst);
    dst
}

fn run(args: &[&str]) -> (i32, String, String) {
    // Isolate from ambient ABOX_RS_* authorization/override vars:
    // inherited ALLOW_PROD_APPLY etc. must not flip refusal tests.
    let mut cmd = Command::new(bin());
    cmd.args(args).env("ABOX_RS_ALLOW_NONROOT_STATE", "1");
    for v in [
        "ABOX_RS_ALLOW_PROD_APPLY",
        "ABOX_RS_ALLOW_LIVE",
        "ABOX_RS_ALLOW_SANDBOX_LIVE",
        "ABOX_RS_ALLOW_FAULT",
        "ABOX_RS_FAULT",
        "ABOX_RS_FORCE_FALLBACK",
        "ABOX_RS_ROOT",
        "ABOX_RS_STATE_DIR",
        "ABOX_RS_NOW_EPOCH",
        "ABOX_RS_SERVER",
        "ABOX_RS_VERBOSE",
    ] {
        cmd.env_remove(v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn snapshot(dir: &Path) -> BTreeMap<String, (u8, u32, u64, i64, u64, String)> {
    // path -> (kind, mode, len, mtime, hash, symlink target).
    // Directories and modes are included: chmod-only or empty-dir
    // writes must not slip past zero_write_snapshot. Symlinks are
    // recorded via read_link, never followed.
    let mut map = BTreeMap::new();
    fn walk(dir: &Path, base: &Path, map: &mut BTreeMap<String, (u8, u32, u64, i64, u64, String)>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(base).unwrap().display().to_string();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p)
                    .map(|t| t.display().to_string())
                    .unwrap_or_default();
                map.insert(rel, (2, mode, meta.len(), meta.mtime(), 0, target));
            } else if meta.is_dir() {
                map.insert(rel, (1, mode, 0, meta.mtime(), 0, String::new()));
                walk(&p, base, map);
            } else {
                let bytes = fs::read(&p).unwrap_or_default();
                let mut h: u64 = 1469598103934665603;
                for b in &bytes {
                    h ^= *b as u64;
                    h = h.wrapping_mul(1099511628211);
                }
                map.insert(rel, (0, mode, meta.len(), meta.mtime(), h, String::new()));
            }
        }
    }
    walk(dir, dir, &mut map);
    map
}

#[test]
fn plan_policy_exact_detail() {
    let s = samples();
    let (rc, out, _) = run(&[
        "policy",
        "--manifest",
        s.join("manifests/policy-on.json").to_str().unwrap(),
        "--plan",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0, "{out}");
    assert_eq!(
        out.trim(),
        r#"{"action":"plan","detail":"cn_block: true -> true; whitelist_enabled=true; warp_preset=streaming; rules_to_ensure=1","exit_code":0,"ok":true}"#
    );
}

#[test]
fn plan_conflict_rc3() {
    let s = samples();
    let (rc, out, _) = run(&[
        "policy",
        "--manifest",
        s.join("manifests/policy-conflict.json").to_str().unwrap(),
        "--plan",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 3);
    assert!(out.contains("conflict: cn-direct vs cn_block"), "{out}");
}

#[test]
fn plan_deploy_and_upgrade() {
    let s = samples();
    let (rc, out, _) = run(&[
        "deploy",
        "--manifest",
        s.join("manifests/deploy-all.json").to_str().unwrap(),
        "--plan",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0, "{out}");
    assert!(
        out.contains("deploy xray/ALL (current xray/ALL); cn_block=true"),
        "{out}"
    );
    let (rc, out, _) = run(&[
        "upgrade",
        "--manifest",
        s.join("manifests/upgrade.json").to_str().unwrap(),
        "--plan",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0, "{out}");
    assert!(
        out.contains("upgrade cores: xray,sing-box; xray current=26.11.9 pin=26.11.9; sing-box current=1.14.8 pin=-"),
        "{out}"
    );
}

#[test]
fn manifest_invalid_rc2_and_apply_refused() {
    let s = samples();
    for m in ["bad-secret.json", "bad-type.json"] {
        let (rc, out, _) = run(&[
            "policy",
            "--manifest",
            s.join("manifests").join(m).to_str().unwrap(),
            "--plan",
            "--json",
            "--state-dir",
            s.join("normal").to_str().unwrap(),
        ]);
        assert_eq!(rc, 2, "{m} {out}");
        assert!(out.contains("manifest invalid"), "{out}");
    }
    let (rc, out, _) = run(&[
        "policy",
        "--manifest",
        s.join("manifests/policy-on.json").to_str().unwrap(),
        "--apply",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 2);
    assert!(out.contains("ABOX_RS_ALLOW_PROD_APPLY=1"), "{out}");
    // argv errors: silent rc2 like Bash
    let (rc, out, err) = run(&["policy", "--manifest"]);
    assert_eq!(rc, 2);
    assert!(out.is_empty(), "stdout not silent: {out}");
    assert!(err.is_empty(), "stderr not silent: {err}");
    // Valid manifest via --config: if --config were ever accepted
    // as a --manifest alias this would succeed rc0, so rc2 +
    // "invalid arguments" discriminates unknown-flag rejection
    // from a missing-file rc2.
    let (rc, out, _) = run(&[
        "deploy",
        "--config",
        s.join("manifests/policy-on.json").to_str().unwrap(),
        "--plan",
        "--json",
    ]);
    assert_eq!(
        rc, 2,
        "--config must stay unknown (real flag is --manifest): {out}"
    );
    assert!(out.contains("invalid arguments"), "{out}");
}

#[test]
fn unknown_keys_tolerated() {
    let s = samples();
    let (rc, out, _) = run(&[
        "policy",
        "--manifest",
        s.join("manifests/unknown-keys.json").to_str().unwrap(),
        "--plan",
        "--json",
        "--state-dir",
        s.join("unknown-fields").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0, "{out}");
    let (rc, out, _) = run(&[
        "inspect",
        "--json",
        "--state-dir",
        s.join("unknown-fields").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    assert!(out.contains("future_switch"), "{out}");
}

#[test]
fn inspect_normal_and_dirty_and_missing() {
    let s = samples();
    let (rc, out, _) = run(&[
        "inspect",
        "--json",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    for needle in [
        "\"enabled\":true",
        "\"whitelist_tier\":\"full\"",
        "vision-in",
        "hysteria2",
        "\"floor_status\":\"ok\"",
        "<redacted>",
        "203.0.113.0/24",
    ] {
        assert!(out.contains(needle), "missing {needle} in {out}");
    }
    assert!(!out.contains("sample-ss-pass"), "secret leaked: {out}");

    let (rc, out, _) = run(&[
        "inspect",
        "--json",
        "--state-dir",
        s.join("dirty").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    for needle in [
        "BOGUS_KEY",
        "duplicate",
        "not a legal topology",
        "canonical port",
    ] {
        assert!(out.contains(needle), "missing {needle} in {out}");
    }

    let (rc, out, _) = run(&[
        "inspect",
        "--json",
        "--state-dir",
        s.join("missing").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    assert!(out.contains("\"present\":false"), "{out}");

    let (rc, out, _) = run(&[
        "inspect",
        "--json",
        "--state-dir",
        s.join("below-floor").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    assert!(out.contains("below-floor"), "{out}");
}

#[test]
fn zero_write_snapshot() {
    let s = samples();
    let normal = s.join("normal");
    let before = snapshot(&normal);
    for args in [
        vec![
            "policy",
            "--manifest",
            s.join("manifests/policy-on.json").to_str().unwrap(),
            "--plan",
            "--json",
            "--state-dir",
            normal.to_str().unwrap(),
        ],
        vec!["inspect", "--json", "--state-dir", normal.to_str().unwrap()],
        vec!["status", "--state-dir", normal.to_str().unwrap()],
        vec![
            "deploy",
            "--manifest",
            s.join("manifests/deploy-all.json").to_str().unwrap(),
            "--apply",
            "--json",
            "--state-dir",
            normal.to_str().unwrap(),
        ],
    ] {
        let (rc, out, _) = run(&args);
        if args.contains(&"--apply") {
            assert_ne!(rc, 0, "prod apply must be refused: {out}");
        } else {
            assert_eq!(rc, 0, "{args:?}: {out}");
        }
    }
    assert_eq!(before, snapshot(&normal), "state dir changed!");
}

#[test]
fn symlink_escape_rejected_both_paths() {
    let base = std::env::temp_dir().join(format!("abox-rs-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("state")).unwrap();
    fs::write(
        base.join("outside.json"),
        "{\"version\":1,\"cn_block\":true}",
    )
    .unwrap();
    symlink(
        base.join("outside.json"),
        base.join("state/.cn-block-policy.json"),
    )
    .unwrap();
    for extra in [vec![], vec!["--force-fallback"]] {
        let state_s = base.join("state").to_str().unwrap().to_string();
        let mut args = vec!["inspect", "--json", "--state-dir", state_s.as_str()];
        args.extend(extra);
        let (rc, out, _) = run(&args);
        assert_eq!(rc, 0);
        assert!(
            out.contains("\"enabled\":false"),
            "symlinked policy must not be read: {out}"
        );
        assert!(out.contains("problems"), "{out}");
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn version_help_menu_status() {
    let (rc, out, _) = run(&["--version"]);
    assert_eq!(rc, 0);
    // Expected build string derives from the Cargo.toml single
    // source ([package.metadata.abox]), never a second literal.
    let cargo_toml =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let meta_val = |key: &str| {
        // Only inside [package.metadata.abox]: a same-named key in
        // an earlier table must not shadow the single source.
        let mut in_section = false;
        for line in cargo_toml.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_section = t == "[package.metadata.abox]";
                continue;
            }
            if in_section {
                if let Some((k, v)) = t.split_once('=') {
                    if k.trim() == key {
                        return v.trim().trim_matches('"').to_string();
                    }
                }
            }
        }
        panic!("{key} not in [package.metadata.abox]");
    };
    assert_eq!(
        out.trim(),
        format!("A-Box {} ({})", meta_val("build"), meta_val("build_epoch"))
    );
    let (rc, _, _) = run(&["--help"]);
    assert_eq!(rc, 0);
    let (rc, out, _) = run(&["menu", "--lang", "fa", "--json"]);
    assert_eq!(rc, 0);
    assert!(out.contains("2193"), "{out}");
    let s = samples();
    let (rc, out, _) = run(&[
        "--status",
        "--state-dir",
        s.join("normal").to_str().unwrap(),
    ]);
    assert_eq!(rc, 0);
    assert!(out.contains("CORE=xray MODE=ALL"), "{out}");
    let (rc, _, _) = run(&["bogus-command"]);
    assert_eq!(rc, 2);
}
