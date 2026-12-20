//! DeepSeek shard-81 (main.rs seventh slice): fstab/zram/probe/
//! sni-rank/swapfile-prefix/ops-clash fail-closed fixes. Red first.
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_abox-rs"))
}
fn root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "abox-ds81-{}-{}-{:x}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|x| x.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    fs::create_dir_all(d.join("proc")).unwrap();
    fs::write(
        d.join("proc/meminfo"),
        "MemTotal:        1048576 kB\nSwapTotal:             0 kB\n",
    )
    .unwrap();
    d
}
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(bin())
        .arg("--root")
        .arg(root)
        .args(args)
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
fn write(p: &Path, s: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

// 1. Non-UTF8 fstab is a read error, not an empty fstab: ops swap
// must abort before any plan/apply instead of planning over a
// blank file it would later overwrite.
#[test]
fn ds81_fstab_read_error_aborts_not_empty() {
    let r = root("fstab-utf8");
    write(
        &r.join("etc/fstab"),
        b"/dev/sda1 / ext4 defaults 0 1\n\xff\xfe\n",
    );
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(!o.status.success(), "corrupt fstab must error: {}", out(&o));
    assert!(out(&o).contains("fstab"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 1b. Group/other-writable fstab is not safe: plan must refuse
// (fstab_safe computed, not hardcoded true).
#[test]
fn ds81_fstab_group_writable_refuses() {
    let r = root("fstab-mode");
    write(&r.join("etc/fstab"), b"/dev/sda1 / ext4 defaults 0 1\n");
    fs::set_permissions(r.join("etc/fstab"), fs::Permissions::from_mode(0o666)).unwrap();
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(out(&o).contains("fstab_not_safe"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 1c. Missing fstab alone is fine (nothing to lose): no error.
#[test]
fn ds81_fstab_missing_ok() {
    let r = root("fstab-absent");
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(!out(&o).contains("fstab_not_safe"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 2. Foreign active zram in proc/swaps must refuse, and a root
// with no kernel zram support must not plan Create.
#[test]
fn ds81_zram_real_facts_not_fabricated() {
    let r = root("zram-foreign");
    write(&r.join("etc/fstab"), b"/dev/sda1 / ext4 defaults 0 1\n");
    write(
        &r.join("proc/swaps"),
        b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/zram0\t\t\t\tpartition\t524284\t\t0\t\t100\n",
    );
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(
        out(&o).contains("RefuseForeignActive"),
        "foreign zram: {}",
        out(&o)
    );
    // No active zram and no sys/module/zram etc: no kernel support.
    write(
        &r.join("proc/swaps"),
        b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
    );
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(
        out(&o).contains("RefuseNoKernelSupport"),
        "no kernel support: {}",
        out(&o)
    );
    // Kernel support present + comp_algorithm: Create with a
    // supported algo only (zstd absent, lz4 present).
    write(&r.join("sys/module/zram/.keep"), b"");
    write(&r.join("sys/block/zram0/comp_algorithm"), b"lzo [lz4]\n");
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(out(&o).contains("Create"), "supported: {}", out(&o));
    assert!(out(&o).contains("lz4"), "algo from sysfs: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 3. Explicit illegal probe-ssh host/port errors, never falls
// back to 127.0.0.1/22; port 0 is illegal.
#[test]
fn ds81_probe_ssh_illegal_args_error() {
    let r = root("ssh-args");
    for args in [
        vec!["health", "probe-ssh", "--host", "example.com", "--json"],
        vec!["health", "probe-ssh", "--host", "999.1.1.1", "--json"],
        vec!["health", "probe-ssh", "--port", "abc", "--json"],
        vec!["health", "probe-ssh", "--port", "0", "--json"],
        vec!["health", "probe-ssh", "--port", "70000", "--json"],
    ] {
        let o = run(&r, &args);
        assert!(!o.status.success(), "{args:?} must error: {}", out(&o));
        assert!(
            out(&o).contains("--host") || out(&o).contains("--port"),
            "{args:?}: {}",
            out(&o)
        );
    }
    let _ = fs::remove_dir_all(&r);
}

// 4. probe-tls with no TLS inbound (missing/empty config) is an
// error, not "0 target(s) alive" success.
#[test]
fn ds81_probe_tls_empty_targets_error() {
    let r = root("tls-empty");
    let o = run(&r, &["health", "probe-tls", "--core", "xray", "--json"]);
    assert!(!o.status.success(), "empty targets: {}", out(&o));
    assert!(out(&o).contains("no TLS"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 5. sni-rank malformed CSV must not inflate: missing alpn/cdn,
// negative raw, bad cdn, wrong field count all error; a well
// formed row still ranks/selects.
#[test]
fn ds81_sni_rank_malformed_csv_errors() {
    let r = root("sni-rank");
    let csv = r.join("cands.csv");
    for bad in [
        "a.example.com,100,1,,1,1,1,\n",      // empty alpn + cdn
        "a.example.com,100,1,h2,1,1,1,xyz\n", // bad cdn
        "a.example.com,-5,1,h2,1,1,1,0\n",    // negative raw
        "a.example.com,100,1,h2,1,1,1,-1\n",  // negative cdn
        "a.example.com,100,1,h2,1,1,1\n",     // 7 fields
        "a.example.com,100,1,h2,1,1,1,0,x\n", // 9 fields
        "a.example.com,NaN,1,h2,1,1,1,0\n",   // NaN raw (i64: already err)
    ] {
        fs::write(&csv, bad).unwrap();
        let o = run(
            &r,
            &[
                "health",
                "sni-rank",
                "--file",
                csv.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(!o.status.success(), "{bad:?} must error: {}", out(&o));
    }
    fs::write(
        &csv,
        "domain,raw,tls13,alpn,san,asn,same_country,cdn_penalty\na.example.com,100,1,h2,1,1,1,0\n",
    )
    .unwrap();
    let o = run(
        &r,
        &[
            "health",
            "sni-rank",
            "--file",
            csv.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "good csv: {}", out(&o));
    assert!(out(&o).contains("selected=a.example.com"), "{}", out(&o));
    let _ = fs::remove_dir_all(&r);
}

// 6. /swapfile.old in fstab/proc-swaps is not /swapfile: plan
// must not claim a swapfile entry, and remove (live-gated
// offline here) must not treat it as active. The fstab-entry
// fact is observable via plan: with only /swapfile.old present
// and no swapfile, plan is Create/Refuse for other reasons but
// never AlreadyActive/ActivateExisting.
#[test]
fn ds81_swapfile_prefix_not_matched() {
    let r = root("swap-prefix");
    write(
        &r.join("etc/fstab"),
        b"/dev/sda1 / ext4 defaults 0 1\n/swapfile.old none swap sw 0 0\n/swapfile2 none swap sw 0 0\n",
    );
    // Exact entry still recognised: fstab block detection is by
    // marker; entry fact itself is internal, so assert via the
    // remove path instead: marker + block + proc/swaps carrying
    // only /swapfile.old must not swapoff (offline note is the
    // same either way, so use plan output absence of entry).
    let o = run(&r, &["ops", "swap", "plan", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        !out(&o).contains("AlreadyActive") && !out(&o).contains("ActivateExisting"),
        "{}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// 7. ops clash: a present-but-corrupt core config errors instead
// of MODE-fallback generating undeployed nodes; a missing config
// still falls back to MODE.
#[test]
fn ds81_ops_clash_corrupt_config_errors() {
    let r = root("clash-corrupt");
    write(
        &r.join("etc/ddr/.env"),
        b"MODE=ALL\nUUID=11111111-2222-4333-8444-555555555555\nPUBLIC_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSS_PASS=AAAAAAAAAAAAAAAAAAAAAA==\n",
    );
    // Missing configs: MODE fallback works.
    let o = run(&r, &["ops", "clash", "--server", "203.0.113.10", "--json"]);
    assert!(o.status.success(), "mode fallback: {}", out(&o));
    // Corrupt xray config: error, no yaml rewrite.
    write(&r.join("usr/local/etc/xray/config.json"), b"{not json");
    let o = run(&r, &["ops", "clash", "--server", "203.0.113.10", "--json"]);
    assert!(!o.status.success(), "corrupt xray: {}", out(&o));
    // Empty xray config: error too (present but unreadable as cfg).
    write(&r.join("usr/local/etc/xray/config.json"), b"");
    let o = run(&r, &["ops", "clash", "--server", "203.0.113.10", "--json"]);
    assert!(!o.status.success(), "empty xray: {}", out(&o));
    // Non-object sing-box config: error.
    fs::remove_file(r.join("usr/local/etc/xray/config.json")).unwrap();
    write(&r.join("etc/sing-box/config.json"), b"[]");
    let o = run(&r, &["ops", "clash", "--server", "203.0.113.10", "--json"]);
    assert!(!o.status.success(), "non-object sing-box: {}", out(&o));
    let _ = fs::remove_dir_all(&r);
}
