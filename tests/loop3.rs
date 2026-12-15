//! Loop3 residues: patrol offline fail accumulation, HMAC sidecar
//! trailing garbage, SNI candidate sources (last-successful +
//! auto-select library), vnStat live query instead of cache dump.
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-loop3-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}
fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}
fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_abox-rs"))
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
fn xray_reality(r: &Path, sni: &str) {
    write(
        &r.join("usr/local/etc/xray/config.json"),
        &format!(
            r#"{{"inbounds":[{{"tag":"vision","port":443,"protocol":"vless","streamSettings":{{"network":"tcp","security":"reality","realitySettings":{{"dest":"{sni}:443","serverNames":["{sni}"]}}}}}}]}}"#
        ),
    );
}

#[test]
fn patrol_offline_does_not_accumulate_fails() {
    let r = root("patrol-offline");
    xray_reality(&r, "bad.example.com");
    // Three offline (non-live, no fixture tier) forced patrols must
    // not count as probe failures: nothing was probed.
    for _ in 0..3 {
        let o = run(&r, &["guard", "patrol", "--force", "--json"]);
        assert!(o.status.success(), "{}", out(&o));
        assert!(out(&o).contains("offline"), "{}", out(&o));
        assert!(!out(&o).contains("fails=1"), "{}", out(&o));
    }
    let state = fs::read_to_string(r.join("etc/ddr/optbatch/sni-patrol.json")).unwrap_or_default();
    assert!(!state.contains("\"xray/vision\": 1"), "state: {state}");
    assert!(!state.contains("\"xray/vision\": 3"), "state: {state}");
    // The first real (fixture-probed) failure counts as 1, not 4.
    let o = run(
        &r,
        &[
            "guard",
            "patrol",
            "--force",
            "--tier",
            "bad.example.com=N",
            "--json",
        ],
    );
    assert!(out(&o).contains("fails=1"), "{}", out(&o));
}

#[test]
fn patrol_falls_back_to_auto_select_library() {
    let r = root("patrol-lib");
    xray_reality(&r, "old.example.com");
    write(
        &r.join("etc/ddr/optbatch/sni-patrol.json"),
        r#"{"last_check":0,"fails":{"xray/vision":2},"last_switch":0}"#,
    );
    // No last-successful record: the auto-select candidate library
    // (Bash cache name) is the next source. Infra prefixes and
    // comments/invalid lines are skipped, tier probe still gates.
    write(
        &r.join("etc/ddr/A-Box-sni-candidates.txt"),
        "# library\napi.lib.example.com\nnot a domain\nlib.example.com\nlib.example.com\n",
    );
    let o = run(
        &r,
        &[
            "guard",
            "patrol",
            "--force",
            "--tier",
            "old.example.com=N,lib.example.com=A,api.lib.example.com=A",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("lib.example.com"), "{cfg} / {}", out(&o));
    assert!(!cfg.contains("api.lib.example.com"), "{cfg}");
    assert!(!cfg.contains("old.example.com"), "{cfg}");
}

#[test]
fn patrol_reads_bash_last_successful_tsv_first() {
    let r = root("patrol-tsv");
    xray_reality(&r, "old.example.com");
    write(
        &r.join("etc/ddr/optbatch/sni-patrol.json"),
        r#"{"last_check":0,"fails":{"xray/vision":2},"last_switch":0}"#,
    );
    // Bash sni_save_last_successful format: sni<TAB>port<TAB>date in
    // $ABOX_DIR/A-Box-sni-last-successful; it outranks the library.
    write(
        &r.join("etc/ddr/A-Box-sni-last-successful"),
        "saved.example.com\t443\t2026-12-11\n",
    );
    write(
        &r.join("etc/ddr/A-Box-sni-candidates.txt"),
        "lib.example.com\n",
    );
    let o = run(
        &r,
        &[
            "guard",
            "patrol",
            "--force",
            "--tier",
            "old.example.com=N,saved.example.com=A,lib.example.com=A",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("saved.example.com"), "{cfg} / {}", out(&o));
    assert!(!cfg.contains("lib.example.com"), "{cfg}");
}

#[test]
fn hmac_sidecar_trailing_garbage_refused() {
    let r = root("sidecar");
    write(&r.join("etc/ddr/.env"), "CORE='xray'\n");
    let dest = r.join("bundle");
    let o = run(&r, &["backup", "--dest", dest.to_str().unwrap(), "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let verify = |r: &Path, dest: &Path| {
        run(
            r,
            &[
                "backup",
                "verify",
                "--dest",
                dest.to_str().unwrap(),
                "--json",
            ],
        )
    };
    assert!(verify(&r, &dest).status.success());
    for (name, suffix) in [
        ("extra-token", " garbage"),
        ("second-line", "\ngarbage\n"),
        ("junk-after-name", " manifest.json extra"),
    ] {
        for sidecar in ["manifest.json.hmac", "manifest.json.sha256"] {
            let p = dest.join(sidecar);
            let orig = fs::read_to_string(&p).unwrap();
            let mutated = if name == "junk-after-name" {
                // orig is "<hex>  manifest.json\n"
                format!("{}{suffix}\n", orig.trim_end())
            } else if name == "second-line" {
                format!("{}{suffix}", orig.trim_end())
            } else {
                format!("{}{suffix}\n", orig.trim_end())
            };
            fs::write(&p, &mutated).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            let o = verify(&r, &dest);
            assert!(
                !o.status.success(),
                "{name} in {sidecar} accepted: {}",
                out(&o)
            );
            fs::write(&p, &orig).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(verify(&r, &dest).status.success(), "{name} restore");
        }
    }
}

#[test]
fn traffic_menu_ignores_vnstat_cache_offline() {
    let r = root("vnstat-cache");
    write(&r.join("etc/ddr/.env"), "TRAFFIC_LIMIT_GB='100'\n");
    // Stale cache dump with a distinctive counter; offline menu must
    // not present it as current usage (live query or no data).
    write(
        &r.join("etc/ddr/optbatch/vnstat.json"),
        r#"{"interfaces":[{"name":"eth0","traffic":{"month":[{"date":{"year":2026,"month":12},"rx":1073741824,"tx":2147483648}]}}]}"#,
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .args(["menu", "--lang", "zh", "--root", r.to_str().unwrap()])
        .env("ABOX_RS_NOW_EPOCH", "1797292800") // 2026-12-15 UTC
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"17\n0\n0\n")
        .unwrap();
    let o = child.wait_with_output().unwrap();
    let text = out(&o);
    assert!(o.status.success(), "{text}");
    assert!(
        !text.contains("rx=1073741824"),
        "cache dump leaked into menu: {text}"
    );
    assert!(
        !text.contains("3.00") && !text.contains("3 GiB"),
        "cached usage presented as current: {text}"
    );
}

#[test]
fn health_traffic_live_requires_live_gate() {
    let r = root("vnstat-live");
    write(
        &r.join("etc/ddr/optbatch/vnstat.json"),
        r#"{"interfaces":[{"name":"eth0","traffic":{"month":[{"date":{"year":2026,"month":12},"rx":1,"tx":2}]}}]}"#,
    );
    // --live without the dual gate refuses; it must not silently
    // fall back to the cache dump.
    let o = run(
        &r,
        &[
            "health", "traffic", "--period", "2026-12", "--live", "--json",
        ],
    );
    assert!(!o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("live"), "{}", out(&o));
    assert!(!out(&o).contains("rx=1"), "{}", out(&o));
}
