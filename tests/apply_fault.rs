//! Phase3B fault-injection + domain tests. Each test drives the real
//! binary against a temp --root sandbox.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}

fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("abox3b-{}-{}", tag, std::process::id()));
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

fn seed_env(root: &Path) {
    fs::write(
        root.join("etc/ddr/.env"),
        "# keep me\nCORE='xray'\nMODE='ALL'\nUNKNOWN_KEY='keep'\n",
    )
    .unwrap();
}

fn manifest(root: &Path, body: &str) -> PathBuf {
    let p = root.join("manifest.json");
    fs::write(&p, body).unwrap();
    p
}

#[test]
fn config_apply_lossless_and_idempotent() {
    let r = root("config");
    seed_env(&r);
    // cn_block deploy with Hy2 needs the geo pair (N-04 fail-closed).
    fs::create_dir_all(r.join("usr/local/share/xray")).unwrap();
    fs::write(r.join("usr/local/share/xray/geoip.dat"), b"geoip").unwrap();
    fs::write(r.join("usr/local/share/xray/geosite.dat"), b"geosite").unwrap();
    fs::write(r.join("etc/ddr/.cn-block-policy.json"), "{\"future\":1}\n").unwrap();
    let m = manifest(
        &r,
        r#"{"version":1,"deploy":{"core":"xray","mode":"ALL","ports":{"vless":443,"ss":8443},"cn_block":true},"policy":{"cn_block":true,"whitelist_tier":"full","rules":[{"match":"example.com","action":"direct"}]}}"#,
    );
    let out = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("# keep me") && env.contains("UNKNOWN_KEY='keep'"));
    assert!(env.contains("VLESS_PORT='443'") && env.contains("SS_PORT='8443'"));
    let pol = fs::read_to_string(r.join("etc/ddr/.cn-block-policy.json")).unwrap();
    assert!(
        pol.contains("\"future\": 1"),
        "unknown field preserved: {pol}"
    );
    // Idempotent second apply.
    let out2 = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert!(out2.status.success());
    assert_eq!(env, fs::read_to_string(r.join("etc/ddr/.env")).unwrap());
}

#[test]
fn prod_apply_refused_without_root() {
    let out = Command::new(bin())
        .args(["policy", "--manifest", "/nonexistent", "--apply", "--json"])
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ABOX_RS_ALLOW_PROD_APPLY=1"));
}

#[test]
fn enospc_rolls_back_original() {
    let r = root("enospc");
    seed_env(&r);
    let before = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    let m = manifest(
        &r,
        r#"{"version":1,"deploy":{"core":"xray","ports":{"vless":8443},"mode":"ALL"}}"#,
    );
    let out = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[
            ("ABOX_RS_ALLOW_FAULT", "1"),
            ("ABOX_RS_FAULT", "enospc@write"),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(before, fs::read_to_string(r.join("etc/ddr/.env")).unwrap());
}

#[test]
fn kill9_then_recover_rolls_back() {
    let r = root("kill9");
    seed_env(&r);
    let before = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    let m = manifest(
        &r,
        r#"{"version":1,"deploy":{"core":"xray","ports":{"vless":8443},"mode":"ALL"},"policy":{"cn_block":true}}"#,
    );
    // Kill after first rename: journal exists without COMMIT.
    let out = run(
        &r,
        &[
            "deploy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[
            ("ABOX_RS_ALLOW_FAULT", "1"),
            ("ABOX_RS_FAULT", "kill9@after-rename"),
        ],
    );
    assert!(!out.status.success());
    let rec = run(&r, &["recover", "--json"], &[]);
    assert!(
        rec.status.success(),
        "{}",
        String::from_utf8_lossy(&rec.stdout)
    );
    assert_eq!(before, fs::read_to_string(r.join("etc/ddr/.env")).unwrap());
}

#[test]
fn sighup_during_apply_ignored() {
    let r = root("sighup");
    seed_env(&r);
    let m = manifest(&r, r#"{"version":1,"policy":{"cn_block":true}}"#);
    let out = run(
        &r,
        &[
            "policy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[
            ("ABOX_RS_ALLOW_FAULT", "1"),
            ("ABOX_RS_FAULT", "sighup@before-rename"),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(r.join("etc/ddr/.cn-block-policy.json").exists());
}

#[test]
fn backup_restore_roundtrip_and_tamper_refused() {
    let r = root("backup");
    seed_env(&r);
    let dest = r.join("bundle");
    let out = run(
        &r,
        &["backup", "--dest", dest.to_str().unwrap(), "--json"],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    fs::write(r.join("etc/ddr/.env"), "CORE='broken'\n").unwrap();
    let out = run(
        &r,
        &["restore", "--src", dest.to_str().unwrap(), "--json"],
        &[],
    );
    assert!(out.status.success());
    assert!(fs::read_to_string(r.join("etc/ddr/.env"))
        .unwrap()
        .contains("UNKNOWN_KEY"));
    // Tamper: sha mismatch must refuse before write.
    fs::write(dest.join("etc/ddr/.env"), "CORE='evil'\n").unwrap();
    let before = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    let out = run(
        &r,
        &["restore", "--src", dest.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(before, fs::read_to_string(r.join("etc/ddr/.env")).unwrap());
}

#[test]
fn service_and_firewall_domains() {
    let r = root("svc");
    let out = run(&r, &["service", "--cores", "xray,sing-box", "--json"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let unit = fs::read_to_string(r.join("etc/systemd/system/xray.service")).unwrap();
    assert!(unit.contains("User=abox-xray") && unit.contains("CAP_NET_BIND_SERVICE"));
    // Phase5A: only the detected init family is written (systemd in
    // a fresh sandbox); OpenRC files come from --init openrc.
    assert!(r.join("etc/systemd/system/sing-box.service").exists());
    assert!(!r.join("etc/init.d/sing-box").exists());
    let out = run(
        &r,
        &[
            "service", "--cores", "sing-box", "--init", "openrc", "--json",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(r.join("etc/init.d/sing-box").exists());
    assert!(r.join("etc/conf.d/sing-box").exists());
    let out = run(
        &r,
        &[
            "firewall",
            "--ports",
            "443,8443",
            "--allow",
            "203.0.113.7/32",
            "--json",
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let rules = fs::read_to_string(r.join("etc/ddr/iptables.v4")).unwrap();
    // SSH allow precedes proxy DROP (anti-lockout ordering).
    assert!(rules.find("--dport 22").unwrap() < rules.find("-j DROP").unwrap());
    assert!(rules.contains("-s 203.0.113.7/32 --dport 443 -j ACCEPT"));
}

#[test]
fn ota_seq_expiry_sha_and_rollback_legacy() {
    // New behavior: signature is mandatory (enforced in apply,
    // no staged warning), the OTA target is the Rust binary
    // usr/local/bin/abox-rs -- never etc/ddr/A-Box.sh -- and
    // rollback restores a retained ELF generation. No test can
    // sign with the compiled-in release key, so the success
    // path is exercised via seeded generations instead.
    let r = root("ota");
    let elf = |tag: &str| format!("\x7fELF{tag}\n").into_bytes();
    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    fs::write(r.join("usr/local/bin/abox-rs"), elf("bad")).unwrap();
    fs::write(r.join("etc/ddr/A-Box.sh"), "#!/bin/bash\nlegacy\n").unwrap();
    let pkg = r.join("pkg.bin");
    fs::write(&pkg, elf("new")).unwrap();
    // sha256 of pkg via the backup-manifest trick.
    fs::copy(&pkg, r.join("etc/ddr/.env")).unwrap();
    let dest = r.join("b");
    run(&r, &["backup", "--dest", dest.to_str().unwrap()], &[]);
    let man = fs::read_to_string(dest.join("manifest.json")).unwrap();
    let sha = man
        .split("\"sha256\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let meta = r.join("meta.json");
    let ota = |body: String| -> Output {
        fs::write(&meta, body).unwrap();
        run(
            &r,
            &[
                "ota",
                "--pkg",
                pkg.to_str().unwrap(),
                "--meta",
                meta.to_str().unwrap(),
                "--json",
            ],
            &[],
        )
    };
    // Unsigned: refused outright, both targets untouched.
    let out = ota(format!(
        r#"{{"version":"2.0.0","seq":5,"expires":9999999999,"sha256":"{sha}"}}"#
    ));
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no signature"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Garbage signature: verification failure, still refused.
    let out = ota(format!(
        r#"{{"version":"2.0.0","seq":5,"expires":9999999999,"sha256":"{sha}","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}"#
    ));
    assert_eq!(out.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("signature verification failed"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Expired but unsigned: the signature gate fires first, so
    // this only pins refusal ordering -- the expiry/seq/sha
    // gates themselves are unit-tested in src/apply.rs
    // (ds117_ota_field_and_pkg_gates_reachable), since no test
    // can sign against the compiled-in trust root.
    let out = ota(format!(
        r#"{{"version":"3.0.0","seq":6,"expires":1,"sha256":"{sha}"}}"#
    ));
    assert_eq!(out.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("no signature"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("bad")
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/A-Box.sh")).unwrap(),
        "#!/bin/bash\nlegacy\n"
    );
    // One-click rollback to the retained ELF generation:
    // binary + .ota-version restored, seq high-water kept,
    // legacy script never touched.
    fs::write(r.join("etc/ddr/.ota-seq"), "5\n").unwrap();
    fs::write(r.join("etc/ddr/.ota-version"), "2.0.0\n").unwrap();
    let gen4 = r.join("etc/ddr/core-history/abox/4");
    fs::create_dir_all(&gen4).unwrap();
    fs::write(gen4.join("binary"), elf("old")).unwrap();
    fs::write(gen4.join("version"), "1.0.0\n").unwrap();
    let out = run(&r, &["rollback-legacy", "--json"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("old")
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.ota-version"))
            .unwrap()
            .trim(),
        "1.0.0"
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.ota-seq"))
            .unwrap()
            .trim(),
        "5"
    );
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/A-Box.sh")).unwrap(),
        "#!/bin/bash\nlegacy\n"
    );
    // Script-content generation guard: a Bash-era generation
    // holding A-Box.sh text must never be written into abox-rs.
    let gen3 = r.join("etc/ddr/core-history/abox/3");
    fs::create_dir_all(&gen3).unwrap();
    fs::write(gen3.join("binary"), "#!/bin/bash\nlegacy\n").unwrap();
    let out = run(&r, &["rollback-legacy", "--json"], &[]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("not an ELF"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        fs::read(r.join("usr/local/bin/abox-rs")).unwrap(),
        elf("old")
    );
}

#[test]
fn dual_lock_excludes_second_holder() {
    let r = root("lock");
    seed_env(&r);
    fs::create_dir_all(r.join("run")).unwrap();
    // Hold flock from a helper process (python3 fcntl).
    let mut holder = Command::new("python3")
        .args([
            "-c",
            &format!(
                "import fcntl,time; f=open({:?},'w'); fcntl.flock(f,fcntl.LOCK_EX); print('locked',flush=True); time.sleep(10)",
                r.join("run/A-Box.lock").to_str().unwrap()
            ),
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Wait for the holder to confirm the flock (fixed sleep
    // raced slow python3 startup and never detected a holder
    // that died before locking).
    {
        use std::io::BufRead;
        let stdout = holder.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        let line = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("lock holder did not report within 10s");
        assert_eq!(line.trim(), "locked", "holder failed to lock");
        assert!(
            holder.try_wait().unwrap().is_none(),
            "lock holder exited early"
        );
    }
    let m = manifest(&r, r#"{"version":1,"policy":{"cn_block":true}}"#);
    let out = run(
        &r,
        &[
            "policy",
            "--manifest",
            m.to_str().unwrap(),
            "--apply",
            "--json",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    holder.kill().unwrap();
    holder.wait().unwrap();
}
