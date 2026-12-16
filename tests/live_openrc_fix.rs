//! Live OpenRC/Alpine verification fixes (2026-12-16): BusyBox tar
//! has no --force-local; sing-box builtin ACME must not install the
//! hysteria-only renew periodic/timer; stale managed renew files are
//! cleaned on redeploy without native ACME.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}

fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("abox-openrcfix-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn run(root: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(bin());
    c.arg("--root").arg(root).args(args);
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn deploy_sb(root: &Path, extra: &[&str]) -> Output {
    let mut args = vec![
        "deploy-stack",
        "--core",
        "sing-box",
        "--server",
        "203.0.113.7",
        "--vless-port",
        "41444",
        "--ss-port",
        "41443",
        "--hy2-port",
        "41445",
        "--init",
        "openrc",
        "--no-cn-block",
    ];
    args.extend_from_slice(extra);
    run(root, &args, &[])
}

#[test]
fn singbox_acme_installs_no_hysteria_renew_periodic() {
    let r = root("sbacme");
    let out = deploy_sb(
        &r,
        &[
            "--mode",
            "ALL",
            "--hy2-domain",
            "example.com",
            "--acme-type",
            "http",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !r.join("etc/periodic/daily/abox-acme-renew").exists(),
        "sing-box CertMagic renews in-process; the hysteria renew periodic always errors there"
    );
    assert!(!r.join("etc/systemd/system/abox-acme-renew.timer").exists());
}

#[test]
fn stale_managed_renew_periodic_cleaned_foreign_kept() {
    let r = root("stale");
    fs::create_dir_all(r.join("etc/periodic/daily")).unwrap();
    fs::write(
        r.join("etc/periodic/daily/abox-acme-renew"),
        "#!/bin/sh\n# Managed by A-Box: daily ACME renewal check (OpenRC periodic).\nexec /usr/local/bin/abox-rs acme renew --root / --live\n",
    )
    .unwrap();
    let out = deploy_sb(&r, &["--mode", "SS"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        !r.join("etc/periodic/daily/abox-acme-renew").exists(),
        "stale managed renew periodic must be removed when ACME is off"
    );
    // Foreign same-name file survives the same redeploy.
    fs::write(
        r.join("etc/periodic/daily/abox-acme-renew"),
        "#!/bin/sh\n# foreign renew\n",
    )
    .unwrap();
    let out = deploy_sb(&r, &["--mode", "SS"]);
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(r.join("etc/periodic/daily/abox-acme-renew")).unwrap(),
        "#!/bin/sh\n# foreign renew\n"
    );
}

#[test]
fn core_install_works_with_busybox_tar() {
    // BusyBox tar (Alpine) rejects GNU --force-local. Shim tar to
    // reproduce that rejection, delegating everything else to the
    // real tar, and install a sing-box tar.gz through the product.
    let r = root("bbtar");
    let stage = r.join("stage/sing-box-1.14.3-linux-amd64-musl");
    fs::create_dir_all(&stage).unwrap();
    // Small ELF member (the debug binary is ~100 MiB and fills
    // the 512 MiB tmpfs when tests leave roots behind).
    fs::copy("/bin/true", stage.join("sing-box")).unwrap();
    let archive = r.join("sing-box.tar.gz");
    let st = Command::new("tar")
        .args(["czf"])
        .arg(&archive)
        .arg("-C")
        .arg(r.join("stage"))
        .arg("sing-box-1.14.3-linux-amd64-musl/sing-box")
        .status()
        .unwrap();
    assert!(st.success());
    let sha = {
        let out = Command::new("sha256sum").arg(&archive).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    };
    let shim = r.join("shim");
    fs::create_dir_all(&shim).unwrap();
    fs::write(
        shim.join("tar"),
        "#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = \"--force-local\" ]; then echo \"tar: unrecognized option: force-local\" >&2; exit 1; fi; done\nexec /bin/tar \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(shim.join("tar"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = run(
        &r,
        &[
            "core",
            "--name",
            "sing-box",
            "--version",
            "1.14.3",
            "--libc",
            "musl",
            "--archive",
            archive.to_str().unwrap(),
            "--sha256",
            &sha,
        ],
        &[("PATH", &path)],
    );
    assert!(
        out.status.success(),
        "core install under BusyBox tar: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(r.join("usr/local/bin/sing-box").is_file());
}
