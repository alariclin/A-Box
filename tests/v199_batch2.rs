//! v199 batch2 (N-40 backup-dir migration / H-15 dir modes /
//! N-65 ACME OpenRC periodic) CLI regressions. Written before the
//! fixes (red first); unit-level helper semantics live beside the
//! code in safe_open.rs / tx.rs.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v199b2-{tag}-{}-{n}", std::process::id()));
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

fn write(r: &Path, rel: &str, body: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn seed_state(r: &Path) {
    write(r, "etc/ddr/.env", "CORE='xray'\n");
    write(r, "usr/local/etc/xray/config.json", "{\"inbounds\":[]}\n");
}

// N-40 follow-up: a default backup (no --dest) lands in
// <root>/root/A-Box-backups (0700 home + 0700 bundle), never in
// etc/ddr/backups; the sandbox root maps the new home inside
// itself. `backup list` with no --dest lists new + legacy homes;
// a legacy bundle under etc/ddr/backups still verifies and
// restores through the explicit paths.
#[test]
fn n40_default_backup_new_home_legacy_readable() {
    let r = root("bkdef");
    seed_state(&r);
    // Legacy bundle via explicit dest (semantics unchanged).
    let legacy = r.join("etc/ddr/backups/legacy-1");
    let o = run(&r, &["backup", "--dest", legacy.to_str().unwrap()]);
    assert!(o.status.success(), "explicit dest: {}", out(&o));
    assert!(legacy.join("manifest.json").is_file());

    // Default backup: no --dest.
    let o = run(&r, &["backup"]);
    assert!(o.status.success(), "default backup: {}", out(&o));
    let home = r.join("root/A-Box-backups");
    let names = entries(&home);
    assert_eq!(names.len(), 1, "one default bundle in new home: {names:?}");
    assert!(names[0].starts_with("backup-"), "{names:?}");
    assert!(
        out(&o).contains(&home.display().to_string()),
        "output names sandbox-mapped home: {}",
        out(&o)
    );
    // H-15: backup home + bundle are 0700; etc/ddr is 0711
    // (traverse-only for abox-* cn-block reads, no listing).
    assert_eq!(mode(&home), 0o700, "backup home mode");
    assert_eq!(mode(&home.join(&names[0])), 0o700, "bundle mode");
    assert_eq!(mode(&r.join("root/A-Box-backup-keys")), 0o700);
    assert_eq!(mode(&r.join("etc/ddr")), 0o711, "state dir mode");
    // No new writes into the legacy home beyond the explicit one.
    assert_eq!(entries(&r.join("etc/ddr/backups")), vec!["legacy-1"]);

    // List with no --dest covers both homes, legacy marked.
    let o = run(&r, &["backup", "list"]);
    assert!(o.status.success(), "list: {}", out(&o));
    let text = out(&o);
    assert!(text.contains(&names[0]), "list shows new bundle: {text}");
    assert!(text.contains("legacy-1"), "list shows legacy: {text}");
    assert!(text.contains("legacy"), "legacy marked: {text}");

    // Legacy bundle verifies + restores via explicit paths.
    let o = run(
        &r,
        &["backup", "verify", "--dest", legacy.to_str().unwrap()],
    );
    assert!(o.status.success(), "legacy verify: {}", out(&o));
    let r2 = root("bkdef2");
    let sep = r2.join("root/A-Box-backup-keys/legacy-1.key");
    fs::create_dir_all(sep.parent().unwrap()).unwrap();
    fs::copy(r.join("root/A-Box-backup-keys/legacy-1.key"), &sep).unwrap();
    fs::set_permissions(&sep, fs::Permissions::from_mode(0o600)).unwrap();
    let o = run(
        &r2,
        &[
            "restore",
            "--src",
            legacy.to_str().unwrap(),
            "--import-recovery-key",
        ],
    );
    assert!(o.status.success(), "legacy restore: {}", out(&o));
    assert!(r2.join("usr/local/etc/xray/config.json").is_file());
    let _ = fs::remove_dir_all(&r);
    let _ = fs::remove_dir_all(&r2);
}

// H-15: a symlinked backup home is refused, never followed into
// the link target.
#[test]
fn h15_symlinked_backup_home_refused() {
    let r = root("bksym");
    seed_state(&r);
    let outside = std::env::temp_dir().join(format!("abox-v199b2-outside-{}", std::process::id()));
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(r.join("root")).unwrap();
    std::os::unix::fs::symlink(&outside, r.join("root/A-Box-backups")).unwrap();
    let o = run(&r, &["backup"]);
    assert!(!o.status.success(), "symlink home must refuse: {}", out(&o));
    assert!(
        entries(&outside).is_empty(),
        "nothing written through symlink: {:?}",
        entries(&outside)
    );
    let _ = fs::remove_dir_all(&r);
    let _ = fs::remove_dir_all(&outside);
}

// N-40: wallos default backup lands in the new home; rotation
// prunes only the new home, legacy wallos backups are untouched.
#[test]
fn n40_wallos_default_backup_new_home_rotation_scoped() {
    let r = root("wallos");
    let o = run(
        &r,
        &[
            "wallos",
            "install",
            "--port",
            "8282",
            "--image",
            "bellamy/wallos:1.0.0",
            "--version",
            "1.0.0",
        ],
    );
    assert!(o.status.success(), "wallos install: {}", out(&o));
    write(&r, "opt/wallos/db/wallos.db", "data");
    // Six stale wallos backups in the new home + one legacy.
    for i in 1..=6 {
        write(
            &r,
            &format!("root/A-Box-backups/wallos-100000000{i}/backup-manifest.txt"),
            "x\n",
        );
    }
    write(&r, "etc/ddr/backups/wallos-1/backup-manifest.txt", "x\n");
    let o = run(&r, &["wallos", "backup"]);
    assert!(o.status.success(), "wallos backup: {}", out(&o));
    let home = r.join("root/A-Box-backups");
    let names = entries(&home);
    // keep-newest-5 rotation in the new home only.
    assert_eq!(names.len(), 5, "rotation keep 5 in new home: {names:?}");
    assert_eq!(mode(&home), 0o700, "backup home mode");
    assert!(
        r.join("etc/ddr/backups/wallos-1/backup-manifest.txt")
            .is_file(),
        "legacy wallos backup untouched by rotation"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-40 + N-65: full uninstall keeps the new backup home (and
// says where), removes a marked ACME periodic script, and keeps
// a foreign same-name periodic file.
#[test]
fn n40_n65_uninstall_keeps_backups_periodic_marker_gate() {
    let r = root("uninst");
    seed_state(&r);
    let o = run(&r, &["backup"]);
    assert!(o.status.success(), "default backup: {}", out(&o));
    write(
        &r,
        "etc/periodic/daily/abox-acme-renew",
        "#!/bin/sh\n# Managed by A-Box: daily ACME renewal check (OpenRC periodic).\nexport ABOX_RS_ALLOW_LIVE=1 ABOX_RS_ALLOW_PROD_APPLY=1\nexec /usr/local/bin/abox-rs acme renew --root / --live\n",
    );
    let o = run(&r, &["uninstall", "--family", "full"]);
    // v207: unrecorded xray family = incomplete uninstall (Err),
    // best-effort cleanup still ran (backups/periodic below).
    assert!(!o.status.success(), "uninstall: {}", out(&o));
    assert!(out(&o).contains("uninstall incomplete"), "{}", out(&o));
    let home = r.join("root/A-Box-backups");
    assert_eq!(
        entries(&home).len(),
        1,
        "backups kept: {:?}",
        entries(&home)
    );
    assert!(
        out(&o).contains("/root/A-Box-backups"),
        "uninstall names backup retention location: {}",
        out(&o)
    );
    assert!(
        !r.join("etc/periodic/daily/abox-acme-renew").exists(),
        "marked periodic removed"
    );

    // Foreign same-name file survives.
    let r2 = root("uninst2");
    seed_state(&r2);
    write(
        &r2,
        "etc/periodic/daily/abox-acme-renew",
        "#!/bin/sh\necho foreign\n",
    );
    let o = run(&r2, &["uninstall", "--family", "full"]);
    assert!(!o.status.success(), "uninstall2: {}", out(&o));
    assert!(
        r2.join("etc/periodic/daily/abox-acme-renew").is_file(),
        "foreign periodic kept"
    );
    let _ = fs::remove_dir_all(&r);
    let _ = fs::remove_dir_all(&r2);
}

// N-65: acme apply on OpenRC writes the periodic script (0755,
// marker, env gates + renew command matching the systemd
// ExecStart) and no systemd units; on systemd it writes the
// units and no periodic script.
#[test]
fn n65_acme_apply_openrc_periodic_systemd_unchanged() {
    for openrc in [true, false] {
        let r = root(if openrc { "acme-orc" } else { "acme-sd" });
        write(
            &r,
            "etc/hysteria/config.yaml",
            "listen: :443\nauth:\n  type: password\n  password: 'x'\ntls:\n  cert: /etc/hysteria/server.crt\n  key: /etc/hysteria/server.key\n",
        );
        // M08: acme apply refuses an empty Hy2 password (broken
        // main link); the fixture carries it in .env like prod.
        write(&r, "etc/ddr/.env", "HY2_PASS=x\nHY2_BASE_PORT=443\n");
        if openrc {
            fs::create_dir_all(r.join("etc/init.d")).unwrap();
        } else {
            fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
        }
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
        assert!(
            o.status.success(),
            "acme apply openrc={openrc}: {}",
            out(&o)
        );
        let periodic = r.join("etc/periodic/daily/abox-acme-renew");
        let service = r.join("etc/systemd/system/abox-acme-renew.service");
        let timer = r.join("etc/systemd/system/abox-acme-renew.timer");
        if openrc {
            assert!(periodic.is_file(), "periodic written: {}", out(&o));
            assert_eq!(mode(&periodic), 0o755, "periodic executable");
            let body = fs::read_to_string(&periodic).unwrap();
            assert!(body.contains("# Managed by A-Box"), "{body}");
            assert!(body.contains("ABOX_RS_ALLOW_LIVE=1"), "{body}");
            assert!(body.contains("ABOX_RS_ALLOW_PROD_APPLY=1"), "{body}");
            assert!(
                body.contains("/usr/local/bin/abox-rs acme renew --root / --live"),
                "{body}"
            );
            assert!(
                !service.exists() && !timer.exists(),
                "no systemd units on OpenRC"
            );
        } else {
            assert!(
                service.is_file() && timer.is_file(),
                "systemd units written"
            );
            assert!(!periodic.exists(), "no periodic on systemd");
        }
        let _ = fs::remove_dir_all(&r);
    }
}

// N-65 deploy path + H-15 modes: an ACME deploy on an OpenRC
// root writes the periodic script (0755) and no systemd units;
// state/subscribe dirs carry classified modes.
#[test]
fn n65_deploy_openrc_periodic_and_dir_modes() {
    let r = root("deploy-orc");
    write(&r, "etc/ddr/.env", "CORE='xray'\nMODE='ALL'\n");
    fs::create_dir_all(r.join("etc/init.d")).unwrap();
    let m = r.join("manifest.json");
    fs::write(
        &m,
        r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","server":"203.0.113.7","hy2_domain":"hy2.example.com","ports":{"vless":8443,"ss":9443}},"policy":{"cn_block":false}}"#,
    )
    .unwrap();
    let o = run(
        &r,
        &["deploy", "--manifest", m.to_str().unwrap(), "--apply"],
    );
    assert!(o.status.success(), "deploy: {}", out(&o));
    let periodic = r.join("etc/periodic/daily/abox-acme-renew");
    assert!(periodic.is_file(), "periodic written: {}", out(&o));
    assert_eq!(mode(&periodic), 0o755);
    assert!(
        !r.join("etc/systemd/system/abox-acme-renew.timer").exists(),
        "no systemd timer on OpenRC deploy"
    );
    assert_eq!(mode(&r.join("etc/ddr")), 0o711);
    assert_eq!(mode(&r.join("etc/ddr/subscribe")), 0o700);
    assert_eq!(mode(&r.join("etc/hysteria/acme")), 0o700);
    let _ = fs::remove_dir_all(&r);
}
