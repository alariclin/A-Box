//! DeepSeek shard-82 (main.rs eighth slice) regression tests:
//! acme renew HTTP-01 default, ops cron action validation,
//! wallos rollback compensation, backup manifest completeness
//! and strict backup-verify parsing. Offline sandbox roots only;
//! live crontab/docker legs are unit-tested in main.rs with a
//! scripted executor (never the host crontab/docker).
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-ds82-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn cli(root: &std::path::Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn write(r: &std::path::Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn wallos_install(r: &std::path::Path, port: &str, version: &str) {
    let (ok, out) = cli(
        r,
        &[
            "wallos",
            "install",
            "--port",
            port,
            "--image",
            &format!("bellamy/wallos:{version}"),
            "--version",
            version,
        ],
    );
    assert!(ok, "wallos install {version}: {out}");
}

// Item 1: an acme block with a domain but no explicit type is
// HTTP-01 (hysteria default; `acme status` already says port 80
// is needed). `acme renew` must use the same predicate, not
// challenge == "http" only.
#[test]
fn acme_renew_empty_challenge_is_http01() {
    let r = root("acme");
    write(
        &r,
        "etc/hysteria/config.yaml",
        "listen: :443\nacme:\n  domains:\n    - hy2.example.com\n  email: a@example.com\n",
    );
    let (ok, out) = cli(&r, &["acme", "status"]);
    assert!(ok && out.contains("port80_still_needed=true"), "{out}");
    let (ok, out) = cli(&r, &["acme", "renew"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("http01=true"),
        "renew must treat empty challenge + domain as HTTP-01: {out}"
    );
    let _ = fs::remove_dir_all(&r);
}

// Item 4: unknown ops cron action must error, not silently plan.
#[test]
fn ops_cron_unknown_action_errors() {
    let r = root("cron");
    let (ok, out) = cli(&r, &["ops", "cron", "aply"]);
    assert!(!ok, "typo action must fail: {out}");
    assert!(out.contains("plan|apply"), "{out}");
    let (ok, out) = cli(&r, &["ops", "cron", "plan"]);
    assert!(ok, "{out}");
    assert!(
        !r.join("etc/cron.d/abox").exists(),
        "plan must not write cron.d"
    );
    let (ok, out) = cli(&r, &["ops", "cron", "apply"]);
    assert!(ok, "{out}");
    assert!(
        r.join("etc/cron.d/abox").is_file(),
        "offline apply writes cron.d (single source offline)"
    );
    let _ = fs::remove_dir_all(&r);
}

// Items 8+10: the generated backup manifest lists every db/logos
// file with its size, and backup-verify accepts the bundle the
// backup leg itself produced (round trip), with real db_bytes.
#[test]
fn wallos_backup_manifest_round_trip() {
    let r = root("backup");
    wallos_install(&r, "8282", "1.0.0");
    write(&r, "opt/wallos/db/wallos.db", "db-content-1234");
    write(&r, "opt/wallos/db/sub/extra.bin", "xyz");
    write(&r, "opt/wallos/logos/a.png", "logo-bytes");
    let dest = r.join("bundle");
    let (ok, out) = cli(&r, &["wallos", "backup", "--dest", dest.to_str().unwrap()]);
    assert!(ok, "{out}");
    let manifest = fs::read_to_string(dest.join("backup-manifest.txt")).unwrap();
    assert!(
        manifest.contains("db/wallos.db 15"),
        "manifest must list db file + size: {manifest}"
    );
    assert!(
        manifest.contains("db/sub/extra.bin 3"),
        "manifest must list nested files: {manifest}"
    );
    assert!(
        manifest.contains("logos/a.png 10"),
        "manifest must list logos files: {manifest}"
    );
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "backup-verify",
            "--manifest",
            dest.join("backup-manifest.txt").to_str().unwrap(),
        ],
    );
    assert!(ok, "own manifest must verify: {out}");
    assert!(out.contains("db_bytes=15"), "{out}");
    // Item 8 (disk leg): a member truncated or deleted after the
    // backup must fail verification, not pass on manifest alone.
    fs::write(dest.join("db/wallos.db"), "short").unwrap();
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "backup-verify",
            "--manifest",
            dest.join("backup-manifest.txt").to_str().unwrap(),
        ],
    );
    assert!(!ok, "truncated member must fail verify: {out}");
    fs::write(dest.join("db/wallos.db"), "db-content-1234").unwrap();
    fs::remove_file(dest.join("logos/a.png")).unwrap();
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "backup-verify",
            "--manifest",
            dest.join("backup-manifest.txt").to_str().unwrap(),
        ],
    );
    assert!(!ok, "missing member must fail verify: {out}");
    let _ = fs::remove_dir_all(&r);
}

// Item 8 (fail-closed side): a backup whose db has no
// db/wallos.db is unrestorable by the own validator; backup
// must refuse and leave no partial bundle behind.
#[test]
fn wallos_backup_without_db_file_refused_and_cleaned() {
    let r = root("backup-nodb");
    wallos_install(&r, "8282", "1.0.0");
    let dest = r.join("bundle");
    let (ok, out) = cli(&r, &["wallos", "backup", "--dest", dest.to_str().unwrap()]);
    assert!(!ok, "backup without db/wallos.db must refuse: {out}");
    assert!(!dest.exists(), "partial bundle must be cleaned");
    let _ = fs::remove_dir_all(&r);
}

// Item 10: backup-verify parses the manifest strictly: a
// non-numeric size, a missing size, or trailing junk tokens are
// errors, not silently size 0 / ignored.
#[test]
fn wallos_backup_verify_strict_manifest_parse() {
    let r = root("verify");
    wallos_install(&r, "8282", "1.0.0");
    let good = "db/\ndb/wallos.db 4096\nlogos/\n.abox-state 96\n";
    for (tag, body) in [
        (
            "badsize",
            "db/\ndb/wallos.db 4096\nlogos/\n.abox-state invalid\n",
        ),
        (
            "trailing",
            "db/\ndb/wallos.db 4096 file extra\nlogos/\n.abox-state 96\n",
        ),
        ("nosize", "db/\ndb/wallos.db\nlogos/\n.abox-state 96\n"),
        (
            "negsize",
            "db/\ndb/wallos.db 4096\nlogos/\nlogos/a.png -5\n.abox-state 96\n",
        ),
    ] {
        let m = r.join(format!("m-{tag}.txt"));
        fs::write(&m, body).unwrap();
        let (ok, out) = cli(
            &r,
            &["wallos", "backup-verify", "--manifest", m.to_str().unwrap()],
        );
        assert!(!ok, "{tag} manifest must be rejected: {out}");
    }
    let m = r.join("m-good.txt");
    fs::write(&m, good).unwrap();
    let (ok, out) = cli(
        &r,
        &["wallos", "backup-verify", "--manifest", m.to_str().unwrap()],
    );
    assert!(ok, "well-formed manifest verifies: {out}");
    let _ = fs::remove_dir_all(&r);
}

// Item 5a: rollback data swap is compensated: if the logos swap
// fails after db already swapped, db is swapped back so state
// and data stay on the same generation.
#[test]
fn wallos_rollback_logos_swap_failure_restores_db() {
    let r = root("rollback-logos");
    wallos_install(&r, "8282", "1.0.0");
    write(&r, "opt/wallos/db/wallos.db", "v1-data");
    write(&r, "opt/wallos/logos/a.png", "v1-logo");
    wallos_install(&r, "8283", "2.0.0");
    write(&r, "opt/wallos/db/wallos.db", "v2-data");
    // Sabotage the logos prev leaf: a symlink is refused by the
    // swap's ensure_dir_mode, after db has already swapped.
    let prev_logos = r.join("opt/wallos/.prev-data/logos");
    fs::remove_dir_all(&prev_logos).unwrap();
    std::os::unix::fs::symlink(r.join("opt/wallos/logos"), &prev_logos).unwrap();
    let (ok, out) = cli(&r, &["wallos", "rollback"]);
    assert!(!ok, "rollback must fail: {out}");
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/db/wallos.db")).unwrap(),
        "v2-data",
        "db must be swapped back on logos failure"
    );
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/.prev-data/db/wallos.db")).unwrap(),
        "v1-data"
    );
    let state = fs::read_to_string(r.join("opt/wallos/.abox-state")).unwrap();
    assert!(state.contains("2.0.0"), "state stays v2: {state}");
    let _ = fs::remove_dir_all(&r);
}

// Item 5b: if writing the restored state/compose fails after the
// data swap, the data swap is reversed.
#[test]
fn wallos_rollback_state_write_failure_restores_data() {
    let r = root("rollback-state");
    wallos_install(&r, "8282", "1.0.0");
    write(&r, "opt/wallos/db/wallos.db", "v1-data");
    wallos_install(&r, "8283", "2.0.0");
    write(&r, "opt/wallos/db/wallos.db", "v2-data");
    // .abox-state as a directory: atomic_write onto it fails.
    let state = r.join("opt/wallos/.abox-state");
    fs::remove_file(&state).unwrap();
    fs::create_dir(&state).unwrap();
    let (ok, out) = cli(&r, &["wallos", "rollback"]);
    assert!(!ok, "rollback must fail: {out}");
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/db/wallos.db")).unwrap(),
        "v2-data",
        "data must be swapped back when state write fails"
    );
    assert_eq!(
        fs::read_to_string(r.join("opt/wallos/.prev-data/db/wallos.db")).unwrap(),
        "v1-data"
    );
    let prev = fs::read_to_string(r.join("opt/wallos/.abox-state.prev")).unwrap();
    assert!(prev.contains("1.0.0"), "prev slot intact: {prev}");
    let _ = fs::remove_dir_all(&r);
}

// Item 6 (observable leg): install snapshot failure (symlink in
// db) aborts before state/compose/prev change. The container-rm
// ordering itself is code-path only without docker; the fix
// snapshots before `docker rm` so the running container is
// untouched on this failure.
#[test]
fn wallos_install_snapshot_failure_keeps_generation() {
    let r = root("install-snap");
    wallos_install(&r, "8282", "1.0.0");
    write(&r, "opt/wallos/db/wallos.db", "v1-data");
    std::os::unix::fs::symlink(
        r.join("opt/wallos/db/wallos.db"),
        r.join("opt/wallos/db/link.db"),
    )
    .unwrap();
    let (ok, out) = cli(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8283",
            "--image",
            "bellamy/wallos:2.0.0",
            "--version",
            "2.0.0",
        ],
    );
    assert!(!ok, "install must refuse symlink snapshot: {out}");
    let state = fs::read_to_string(r.join("opt/wallos/.abox-state")).unwrap();
    assert!(state.contains("1.0.0"), "state stays v1: {state}");
    assert!(
        !r.join("opt/wallos/.abox-state.prev").exists(),
        "no prev generation forged on snapshot failure"
    );
    let _ = fs::remove_dir_all(&r);
}
