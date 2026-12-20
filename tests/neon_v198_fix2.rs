//! v198 fix batch 2 (Neon v197 N-09..N-17) regression tests.
//! Written before the fixes; each test failed on the batch-1 tree.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix2-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn run_env(r: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn run(r: &Path, args: &[&str]) -> Output {
    run_env(r, args, &[])
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Exactly one JSON envelope line on stdout, nothing on stderr.
fn envelope(o: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must be one envelope line: {stdout:?}"
    );
    assert!(
        o.stderr.is_empty(),
        "stderr must stay empty with --json: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_str(lines[0]).unwrap_or_else(|e| panic!("bad envelope {e}: {}", lines[0]))
}

const XRAY_CFG: &str = r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","port":443,"settings":{"clients":[]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}"#;
const SB_CFG: &str = r#"{"inbounds":[{"type":"vless","tag":"vless-in","listen":"::","listen_port":443,"users":[]}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#;

// ---------------------------------------------------------------- N-09
#[test]
fn n09_health_traffic_live_flag_reaches_live_leg() {
    let r = root("n09");
    // --live given but env gate closed: the error must be the
    // dual-gate refusal from vnstat_live_month, NOT "needs --live"
    // (the dead branch claimed the flag was never passed).
    let o = run(
        &r,
        &[
            "health", "traffic", "--period", "2026-12", "--live", "--json",
        ],
    );
    assert!(!o.status.success(), "{}", out(&o));
    let v = envelope(&o);
    let detail = v["detail"].as_str().unwrap_or("");
    assert!(
        detail.contains("ABOX_RS_ALLOW_LIVE"),
        "live leg must be reached (dual-gate error): {detail}"
    );
    assert!(
        !detail.contains("needs --live, --vnstat"),
        "dead-branch error must be gone: {detail}"
    );
    // No --live at all: still the usage-style refusal.
    let o = run(&r, &["health", "traffic", "--period", "2026-12", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("needs --live"), "{}", out(&o));
}

// ---------------------------------------------------------------- N-10
#[test]
fn n10_json_envelope_has_no_silent_paths() {
    let r = root("n10");
    // argo-refresh-temp-domains without .argo-state: cron-quiet
    // without --json, but --json must still get one envelope.
    let o = run(&r, &["argo-refresh-temp-domains", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let v = envelope(&o);
    assert_eq!(v["ok"], true, "{v}");
    // Fusion unknown parameter with --json: envelope, rc 2.
    let o = run(
        &r,
        &[
            "deploy",
            "--manifest",
            "m.json",
            "--plan",
            "--bogus",
            "--json",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    let v = envelope(&o);
    assert_eq!(v["exit_code"], 2, "{v}");
    // Bare subcommand + --json resolves to status/diag (batch-1
    // stripping), still exactly one envelope.
    for cmd in ["argo", "health", "warp"] {
        let o = run(&r, &[cmd, "--json"]);
        let _ = envelope(&o);
    }
    // Verbose fusion diagnostics must not leak to stderr in
    // --json mode (merged capture would break the envelope).
    write(&r, "bad-manifest.json", "{\"bogus\":true}");
    let manifest = r.join("bad-manifest.json").to_string_lossy().into_owned();
    let o = run_env(
        &r,
        &["deploy", "--manifest", &manifest, "--plan", "--json"],
        &[("ABOX_RS_VERBOSE", "1")],
    );
    let _ = envelope(&o);
}

// ---------------------------------------------------------------- N-12
#[test]
fn n12_argo_remove_order_and_restart() {
    let r = root("n12");
    write(
        &r,
        "etc/sing-box/config.json",
        r#"{"inbounds":[{"type":"vmess","tag":"vmess-ws-in","listen_port":10001},{"type":"vless","tag":"vless-ws-in","listen_port":10002}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
    );
    write(&r, "etc/ddr/.argo-state", "mode=fixed\n");
    write(&r, "etc/ddr/.argo-token", "TOKEN=x\n");
    // Fixed mode installs argo.service; without the unit file
    // remove now skips the disable (v202 leg3 temp-mode fix).
    write(
        &r,
        "etc/systemd/system/argo.service",
        "# Managed by A-Box\n[Service]\nUser=abox-argo\n",
    );
    // Make the token undeletable-by-shape (a directory): removal
    // must fail BEFORE the inbound is deleted (token/state are
    // deleted last), leaving a coherent still-configured tunnel.
    fs::remove_file(r.join("etc/ddr/.argo-token")).unwrap();
    fs::create_dir_all(r.join("etc/ddr/.argo-token")).unwrap();
    let o = run(&r, &["argo", "remove", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(
        cfg.contains("vmess-ws-in") && cfg.contains("vless-ws-in"),
        "inbounds must survive a failed token delete: {cfg}"
    );
    assert!(r.join("etc/ddr/.argo-state").exists());

    // Clean remove: disable tunnels first, restart sing-box,
    // state/token gone, notes show the order.
    fs::remove_dir_all(r.join("etc/ddr/.argo-token")).unwrap();
    write(&r, "etc/ddr/.argo-token", "TOKEN=x\n");
    let o = run(&r, &["argo", "remove", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let s = out(&o);
    let disable = s.find("disable-now argo").expect(&s);
    let restart = s.find("restart sing-box").expect(&s);
    assert!(disable < restart, "disable before restart: {s}");
    assert!(!r.join("etc/ddr/.argo-state").exists());
    assert!(!r.join("etc/ddr/.argo-token").exists());
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(
        !cfg.contains("vmess-ws-in") && !cfg.contains("vless-ws-in"),
        "{cfg}"
    );
}

// ---------------------------------------------------------------- N-13
fn wgcf_profile(r: &Path) -> String {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let p = r.join("wgcf.conf");
    fs::write(
        &p,
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = engage.cloudflareclient.com:2408\n"
        ),
    )
    .unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn n13_warp_preset_never_creates_ghost_configs() {
    // Empty root: refuse, create nothing.
    let r = root("n13empty");
    let prof = wgcf_profile(&r);
    let o = run(
        &r,
        &["warp", "preset", "global", "--profile", &prof, "--json"],
    );
    assert!(!o.status.success(), "empty root must refuse: {}", out(&o));
    assert!(!r.join("usr/local/etc/xray/config.json").exists());
    assert!(!r.join("etc/sing-box/config.json").exists());

    // sing-box only: only sing-box written/restarted, no xray ghost.
    let r = root("n13sb");
    write(&r, "etc/sing-box/config.json", SB_CFG);
    let prof = wgcf_profile(&r);
    let o = run(
        &r,
        &["warp", "preset", "global", "--profile", &prof, "--json"],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(!r.join("usr/local/etc/xray/config.json").exists());
    let s = out(&o);
    assert!(s.contains("restart sing-box"), "{s}");
    assert!(!s.contains("restart xray"), "no ghost restart: {s}");
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(cfg.contains("warp-out"), "{cfg}");

    // No profile, warp-out only in sing-box: must not misreport
    // missing (old code only checked xray).
    let o = run(&r, &["warp", "preset", "global", "--json"]);
    assert!(o.status.success(), "sb warp-out must count: {}", out(&o));

    // xray has warp-out, sing-box does not, no profile: refuse
    // naming sing-box instead of splicing a ghost reference.
    let r = root("n13ghost");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"warp-out","protocol":"wireguard"}],"routing":{"rules":[]}}"#,
    );
    write(&r, "etc/sing-box/config.json", SB_CFG);
    let o = run(&r, &["warp", "preset", "global", "--json"]);
    assert!(
        !o.status.success(),
        "ghost reference must refuse: {}",
        out(&o)
    );
    assert!(out(&o).contains("sing-box"), "{}", out(&o));
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(!cfg.contains("warp-out"), "sb untouched: {cfg}");
}

// ---------------------------------------------------------------- N-14
#[test]
fn n14_wallos_install_removes_same_name_container_first() {
    let r = root("n14");
    let o = run(&r, &["wallos", "install", "--version", "1.0.0", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let o = run(&r, &["wallos", "install", "--version", "1.0.1", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let s = out(&o);
    let rm = s.find("docker rm -f wallos").expect(&s);
    let run_at = s.find("docker run").expect(&s);
    assert!(rm < run_at, "rm before run: {s}");
}

// ---------------------------------------------------------------- N-15
#[test]
fn n15_offline_writes_plan_restart_affected_cores() {
    // ds125: this leg is OFFLINE (run_env strips the live gate);
    // it proves the would-run restart plan. The actual live
    // executor calls + order are proven by the main.rs unit
    // test ds125_live_restart_executor_order (RecordExecutor).
    // users add/remove/disable: restart xray (revocation must
    // take effect in the running process).
    let r = root("n15users");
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
    assert!(o.status.success(), "deploy fixture: {}", out(&o));
    let o = run(
        &r,
        &[
            "users", "add", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "add: {}", out(&o));
    let o = run(
        &r,
        &[
            "users", "disable", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "disable: {}", out(&o));
    let o = run(
        &r,
        &[
            "users", "enable", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "enable: {}", out(&o));
    let o = run(
        &r,
        &[
            "users", "remove", "--core", "xray", "--tag", "vless-in", "--name", "alice", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "remove: {}", out(&o));

    // proto2 remove restarts sing-box.
    let r = root("n15tuic");
    write(
        &r,
        "etc/sing-box/config.json",
        r#"{"inbounds":[{"type":"tuic","tag":"tuic-in","listen_port":8443}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
    );
    let o = run(&r, &["tuic", "remove", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart sing-box"), "{}", out(&o));

    // trojan add + remove restart xray; socks5 likewise.
    let r = root("n15trojan");
    write(&r, "usr/local/etc/xray/config.json", XRAY_CFG);
    write(&r, "etc/ddr/.env", "CORE='xray'\n");
    let o = run(
        &r,
        &[
            "trojan",
            "--core",
            "xray",
            "--port",
            "8443",
            "--password",
            "pw1",
            "--sni",
            "example.com",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "trojan add: {}", out(&o));
    let o = run(&r, &["trojan", "remove", "--core", "xray", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("restart xray"),
        "trojan remove: {}",
        out(&o)
    );
    let o = run(
        &r,
        &[
            "socks5",
            "--core",
            "xray",
            "--port",
            "1080",
            "--user",
            "alice",
            "--pass",
            "secret",
            "--server",
            "203.0.113.7",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "socks5 add: {}", out(&o));
    let o = run(&r, &["socks5", "remove", "--core", "xray", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("restart xray"),
        "socks5 remove: {}",
        out(&o)
    );

    // cn-block on/off/sync restart cores that have configs.
    let r = root("n15cn");
    write(&r, "usr/local/etc/xray/config.json", XRAY_CFG);
    let o = run(&r, &["cn-block", "on", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "cn on: {}", out(&o));
    assert!(
        !out(&o).contains("restart sing-box"),
        "absent core: {}",
        out(&o)
    );
    let o = run(&r, &["cn-block", "off", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "cn off: {}", out(&o));
    // A sync that changes nothing must not bounce the core
    // (periodic cn-block refresh safety).
    let o = run(&r, &["cn-block", "sync", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("unchanged; restart not needed"),
        "cn sync unchanged: {}",
        out(&o)
    );
    assert!(
        !out(&o).contains("restart xray"),
        "unchanged sync must not plan a restart: {}",
        out(&o)
    );

    // geo-update --from-dir restarts xray when its config exists.
    let r = root("n15geo");
    write(&r, "usr/local/etc/xray/config.json", XRAY_CFG);
    let geo = r.join("geo-src");
    fs::create_dir_all(&geo).unwrap();
    // Minimal valid dat pair (protobuf shape, same as neon2).
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }
    fn field_bytes(no: u64, data: &[u8]) -> Vec<u8> {
        let mut out = varint((no << 3) | 2);
        out.extend(varint(data.len() as u64));
        out.extend(data);
        out
    }
    let mut dom = varint(1 << 3);
    dom.extend(varint(2));
    dom.extend(field_bytes(2, b"example.cn"));
    let mut entry = field_bytes(1, b"CN");
    entry.extend(field_bytes(2, &dom));
    fs::write(geo.join("geosite.dat"), field_bytes(1, &entry)).unwrap();
    let mut cidr = field_bytes(1, &[203, 0, 113, 0]);
    cidr.extend(varint(2 << 3));
    cidr.extend(varint(24));
    let mut ientry = field_bytes(1, b"CN");
    ientry.extend(field_bytes(2, &cidr));
    fs::write(geo.join("geoip.dat"), field_bytes(1, &ientry)).unwrap();
    let o = run(
        &r,
        &["geo-update", "--from-dir", &geo.to_string_lossy(), "--json"],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("restart xray"), "geo: {}", out(&o));
}

// ---------------------------------------------------------------- N-16
#[test]
fn n16_stop_start_sees_openrc_units() {
    let r = root("n16");
    write(
        &r,
        "etc/init.d/xray",
        "#!/sbin/openrc-run\n# Managed by A-Box\ncommand=/usr/local/bin/xray\n",
    );
    write(
        &r,
        "etc/init.d/sing-box",
        "#!/sbin/openrc-run\n# Managed by A-Box\ncommand=/usr/local/bin/sing-box\n",
    );
    write(
        &r,
        "etc/init.d/foreign",
        "#!/sbin/openrc-run\ncommand=/bin/true\n",
    );
    for cmd in ["--stop", "--start"] {
        let o = run(&r, &[cmd, "--json"]);
        let v = envelope(&o);
        let detail = v["detail"].as_str().unwrap_or("");
        assert!(
            !detail.contains("no A-Box managed units"),
            "{cmd} must see OpenRC units: {detail}"
        );
        let units = v["data"]["units"].as_array().cloned().unwrap_or_default();
        let names: Vec<&str> = units.iter().filter_map(|u| u["unit"].as_str()).collect();
        assert_eq!(names, vec!["sing-box", "xray"], "{cmd}: {v}");
    }
    // Mixed tree: systemd + OpenRC units both enumerated, deduped.
    write(
        &r,
        "etc/systemd/system/xray.service",
        "# Managed by A-Box\n[Service]\nExecStart=/usr/local/bin/xray\n",
    );
    let o = run(&r, &["--stop", "--json"]);
    let v = envelope(&o);
    let units = v["data"]["units"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = units.iter().filter_map(|u| u["unit"].as_str()).collect();
    assert_eq!(names, vec!["sing-box", "xray"], "dedup: {v}");
}

// ---------------------------------------------------------------- N-17
#[test]
fn n17_uninstall_foreign_family_refused() {
    // CLI surface: foreign xray install, no ownership record ->
    // refused, files untouched. (Zero service actions is proven
    // by the uninstall.rs unit test on the executor log.)
    let r = root("n17");
    write(
        &r,
        "etc/systemd/system/xray.service",
        "[Service]\nExecStart=/usr/local/bin/xray run\n",
    );
    write(&r, "usr/local/bin/xray", "foreign-binary");
    let o = run(&r, &["uninstall", "--family", "xray", "--json"]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("no ownership record"), "{}", out(&o));
    assert!(r.join("usr/local/bin/xray").exists());
    assert!(r.join("etc/systemd/system/xray.service").exists());
}

// ------------------------------------------------- v202 leg3
// argo remove in temp mode: argo.service was never created, so
// live `systemctl disable --now argo` fails ("Unit file
// argo.service does not exist") and remove aborted with state /
// WS inbounds left behind, re-runs stuck the same way (leg2
// real-systemd finding). A missing unit file must be Skipped
// (uninstall/live::systemctl semantics); a genuine disable
// failure on an installed unit must still abort before deletion.
#[test]
fn v202_argo_remove_temp_only_skips_missing_unit() {
    let r = root("v202rm");
    let setup = |r: &Path| {
        write(
            r,
            "etc/sing-box/config.json",
            r#"{"inbounds":[{"type":"vmess","tag":"vmess-ws-in","listen_port":10001},{"type":"vless","tag":"vless-ws-in","listen_port":10002}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}"#,
        );
        write(r, "etc/ddr/.argo-state", "mode=temp\n");
        for u in ["argo-vmess", "argo-vless"] {
            write(
                r,
                &format!("etc/systemd/system/{u}.service"),
                "# Managed by A-Box\n[Service]\nUser=abox-argo\n",
            );
        }
    };

    // Temp-only: no argo.service ever existed. Offline notes are
    // the would-run plan: installed units get disable-now, the
    // missing one is noted skipped (live: no systemctl call).
    setup(&r);
    let o = run(&r, &["argo", "remove", "--json"]);
    assert!(o.status.success(), "temp-only remove: {}", out(&o));
    assert!(!r.join("etc/ddr/.argo-state").exists(), "state left");
    let cfg = fs::read_to_string(r.join("etc/sing-box/config.json")).unwrap();
    assert!(
        !cfg.contains("vmess-ws-in") && !cfg.contains("vless-ws-in"),
        "inbounds left: {cfg}"
    );
    let s = out(&o);
    assert!(s.contains("disable-now argo-vmess"), "{s}");
    assert!(s.contains("disable-now argo-vless"), "{s}");
    assert!(
        !s.contains("disable-now argo)"),
        "missing unit must be skipped, not disabled: {s}"
    );
    assert!(
        s.contains("argo unit not installed; disable skipped"),
        "skip must be noted: {s}"
    );
    // Re-run is a clean no-op success (was: stuck rc=4 forever).
    let o = run(&r, &["argo", "remove", "--json"]);
    assert!(o.status.success(), "re-run remove: {}", out(&o));

    // ds125: the genuine-disable-failure leg used to run
    // `argo remove --live` with both live gates open, i.e. real
    // `systemctl disable --now argo-vmess` on the HOST (a PATH
    // stub cannot intercept it: hardened_command resolves only
    // trusted dirs). That abort-before-delete behaviour is now
    // proven without host side effects by the main.rs unit test
    // ds125_argo_remove_disable_failure_aborts (RecordExecutor
    // fail_on), so no live leg remains in this file.
    let _ = fs::remove_dir_all(&r);
}
