//! Round-2 fix batch A (Neon v197 N-33..N-42) CLI regressions.
//! Written before the fixes; unit-level reds live beside the code.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("abox-v198fix5-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("etc/ddr")).unwrap();
    d
}

fn write(r: &Path, rel: &str, data: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn read(r: &Path, rel: &str) -> String {
    fs::read_to_string(r.join(rel)).unwrap_or_default()
}

fn run_env(r: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    c.arg("--root").arg(r).args(args);
    c.env_remove("ABOX_RS_ALLOW_LIVE");
    c.env_remove("ABOX_RS_ALLOW_PROD_APPLY");
    c.env_remove("ABOX_RS_ALLOW_SANDBOX_LIVE");
    for (k, v) in envs {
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

// N-33/N-34: health diag must see a real UDP listener (ss -uln
// Local is field 4, not the Peer column), must not count the
// indented trafficStats listen, and must parse single-quoted /
// comment / port-hopping listen values (anchor port).
#[test]
fn n33_n34_diag_udp_listener_and_hy2_parse() {
    let r = root("diag");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    write(
        &r,
        "etc/hysteria/config.yaml",
        &format!(
            "listen: ':{port},20000-20010' # main\ntrafficStats:\n  listen: 127.0.0.1:29173\n"
        ),
    );
    let o = run_env(
        &r,
        &["health", "diag", "--live", "--json"],
        &[
            ("ABOX_RS_ALLOW_LIVE", "1"),
            ("ABOX_RS_ALLOW_SANDBOX_LIVE", "1"),
        ],
    );
    let text = out(&o);
    // DS-126: the old substring check's first branch never matches
    // the emitted object (owner/status fields sit between the
    // named keys), so it always fell back to "port appears
    // anywhere". Parse the envelope and check the typed entry.
    let v: serde_json::Value = serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("diag --json not JSON ({e}): {text}"));
    let ports = v["data"]["diag"]["ports"]
        .as_array()
        .unwrap_or_else(|| panic!("diag ports missing: {text}"));
    let entry = ports
        .iter()
        .find(|p| p["port"].as_u64() == Some(port as u64))
        .unwrap_or_else(|| panic!("diag missed anchor port {port}: {text}"));
    assert_eq!(entry["proto"], "udp", "anchor proto wrong: {text}");
    assert_eq!(
        entry["listening"], true,
        "real UDP listener judged down: {text}"
    );
    assert!(
        ports.iter().all(|p| p["port"].as_u64() != Some(29173)),
        "trafficStats listen counted: {text}"
    );
    assert!(
        !text.contains(&format!("port_not_listening {port}/udp")),
        "real UDP listener judged down: {text}"
    );
    drop(sock);
    let _ = fs::remove_dir_all(&r);
}

// N-35: a leftover .sync-pending (crash between registry commit
// and sync) must be retried by the next guard tick: the blocked
// user leaves the live config and the marker is cleared.
#[test]
fn n35_sync_pending_retried_next_tick() {
    let r = root("pending");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"main"},{"id":"22222222-2222-4222-8222-222222222222","email":"guest"}]}}],"outbounds":[]}"#,
    );
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"main","email":"main","uuid":"11111111-1111-4111-8111-111111111111","blocked":"","period":"2026-12"},{"name":"guest","email":"guest","uuid":"22222222-2222-4222-8222-222222222222","blocked":"quota","quota_gb":1,"used_up":2147483648,"used_down":0,"period":"2026-12"}]}"#,
    );
    write(&r, "etc/ddr/users.d/xray__vless-in.json.sync-pending", "");
    let o = run(
        &r,
        &[
            "guard", "tick", "--period", "2026-12", "--hhmm", "12:00", "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    let cfg = read(&r, "usr/local/etc/xray/config.json");
    assert!(
        !cfg.contains("\"guest\""),
        "blocked user still in live config after pending retry: {cfg} / {}",
        out(&o)
    );
    assert!(
        !r.join("etc/ddr/users.d/xray__vless-in.json.sync-pending")
            .exists(),
        "marker not cleared after successful retry"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-35: pure traffic-counter changes must not plant a marker.
#[test]
fn n35_counter_only_change_plants_no_marker() {
    let r = root("counter");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"11111111-1111-4111-8111-111111111111","email":"bob@example.com"}]}}],"outbounds":[]}"#,
    );
    write(
        &r,
        "etc/ddr/users.d/xray__vless-in.json",
        r#"{"core":"xray","tag":"vless-in","protocol":"vless","users":[{"name":"bob","email":"bob@example.com","uuid":"11111111-1111-4111-8111-111111111111","quota_gb":0,"period":"2026-12","used_up":0,"used_down":0,"last_up":0,"last_down":0,"blocked":"","disabled":false,"expire_at":0,"window":""}]}"#,
    );
    let stats = r.join("stats.json");
    fs::write(&stats, r#"{"bob@example.com":{"up":100,"down":50}}"#).unwrap();
    let o = run(
        &r,
        &[
            "guard",
            "tick",
            "--period",
            "2026-12",
            "--hhmm",
            "12:00",
            "--stats-fixture",
            stats.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        !r.join("etc/ddr/users.d/xray__vless-in.json.sync-pending")
            .exists(),
        "counter-only change planted a dead marker"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-36: a foreign (unmarked) unit is never driven by probe, and
// the skip is named. Managed marked unit still is.
#[test]
fn n36_probe_skips_foreign_unit() {
    let r = root("foreign");
    write(&r, "etc/ddr/.desired_state", "MANUAL_STOPPED\n");
    write(
        &r,
        "etc/systemd/system/xray.service",
        "[Unit]\nDescription=foreign\n",
    );
    write(
        &r,
        "etc/systemd/system/hysteria.service",
        "# Managed by A-Box\n[Unit]\n",
    );
    let o = run(&r, &["guard", "probe", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    let text = out(&o);
    assert!(
        text.contains("xray") && text.contains("not A-Box managed"),
        "foreign unit not named as skipped: {text}"
    );
    assert!(
        !text.contains("ghost xray"),
        "foreign unit treated as ghost core: {text}"
    );
    assert!(
        text.contains("ghost hysteria"),
        "managed unit no longer driven: {text}"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-37: desired=RUNNING (legacy) must be overwritten with
// TRAFFIC_BLOCKED on stop/stay, and resume must start services.
#[test]
fn n37_traffic_running_desired_overwritten_and_resume_starts() {
    let r = root("traffic");
    write(&r, "etc/ddr/.env", "TRAFFIC_LIMIT_GB=1\n");
    write(&r, "etc/ddr/.desired_state", "RUNNING\n");
    write(
        &r,
        "etc/systemd/system/xray.service",
        "# Managed by A-Box\n[Unit]\n",
    );
    let fixture = r.join("traffic.json");
    fs::write(&fixture, r#"{"used_gb": 5.0}"#).unwrap();
    // 2026-12-15 UTC
    let o = run_env(
        &r,
        &[
            "guard",
            "traffic",
            "--traffic-fixture",
            fixture.to_str().unwrap(),
            "--json",
        ],
        &[("ABOX_RS_NOW_EPOCH", "1797292800")],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r, "etc/ddr/.desired_state").trim(),
        "TRAFFIC_BLOCKED",
        "RUNNING kept, probe would restart stopped cores: {}",
        out(&o)
    );
    // Stay tick with desired reset to RUNNING by a legacy writer:
    // re-asserted to TRAFFIC_BLOCKED.
    write(&r, "etc/ddr/.desired_state", "RUNNING\n");
    let o = run_env(
        &r,
        &[
            "guard",
            "traffic",
            "--traffic-fixture",
            fixture.to_str().unwrap(),
            "--json",
        ],
        &[("ABOX_RS_NOW_EPOCH", "1797292800")],
    );
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r, "etc/ddr/.desired_state").trim(),
        "TRAFFIC_BLOCKED",
        "stay tick did not re-assert interlock: {}",
        out(&o)
    );
    // New period resume with desired=RUNNING: start is attempted
    // (offline note), not refused as MANUAL_STOPPED-like.
    write(&r, "etc/ddr/.desired_state", "RUNNING\n");
    fs::write(&fixture, r#"{"used_gb": 0.5}"#).unwrap();
    let o = run_env(
        &r,
        &[
            "guard",
            "traffic",
            "--traffic-fixture",
            fixture.to_str().unwrap(),
            "--json",
        ],
        &[("ABOX_RS_NOW_EPOCH", "1799971200")], // 2027-01-15 UTC
    );
    assert!(o.status.success(), "{}", out(&o));
    let text = out(&o);
    assert!(
        text.contains("start skipped offline"),
        "resume did not start under RUNNING: {text}"
    );
    assert!(
        !text.contains("not starting services"),
        "resume refused under RUNNING: {text}"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-38: geo-update restart list covers sing-box + shadowsocks
// (derived rule-set / ACL readers), not only xray+hysteria.
#[test]
fn n38_geo_update_restarts_singbox_and_shadowsocks() {
    let r = root("geo");
    write(&r, "etc/sing-box/config.json", "{\"inbounds\":[]}\n");
    write(
        &r,
        "etc/shadowsocks/config.json",
        "{\"server_port\":8443}\n",
    );
    let geo = r.join("geo-src");
    fs::create_dir_all(&geo).unwrap();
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
    let text = out(&o);
    assert!(
        text.contains("restart sing-box"),
        "sing-box not restarted for new geo data: {text}"
    );
    assert!(
        text.contains("restart shadowsocks"),
        "shadowsocks not restarted for new geo data: {text}"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-39: unknown/transient tier N must not accumulate fails;
// deterministic tier D does; a weak candidate tier B never wins.
#[test]
fn n39_patrol_unknown_not_counted_weak_candidate_rejected() {
    let r = root("patrol");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"tag":"vision","port":443,"protocol":"vless","streamSettings":{"network":"tcp","security":"reality","realitySettings":{"dest":"bad.example.com:443","serverNames":["bad.example.com"]}}}]}"#,
    );
    write(&r, "etc/ddr/.sni-last-successful", "weak.example.com\n");
    for _ in 0..3 {
        let o = run(
            &r,
            &[
                "guard",
                "patrol",
                "--force",
                "--tier",
                "bad.example.com=N,weak.example.com=A",
                "--json",
            ],
        );
        assert!(o.status.success(), "{}", out(&o));
        assert!(
            out(&o).contains("fails=0"),
            "unknown tier accumulated fails: {}",
            out(&o)
        );
    }
    assert!(read(&r, "usr/local/etc/xray/config.json").contains("bad.example.com"));
    // Deterministic failures count; weak B candidate must not win.
    for i in 1..=3 {
        let o = run(
            &r,
            &[
                "guard",
                "patrol",
                "--force",
                "--tier",
                "bad.example.com=D,weak.example.com=B",
                "--json",
            ],
        );
        assert!(o.status.success(), "{}", out(&o));
        assert!(
            out(&o).contains(&format!("fails={i}")),
            "deterministic tier not counted: {}",
            out(&o)
        );
    }
    let cfg = read(&r, "usr/local/etc/xray/config.json");
    assert!(
        cfg.contains("bad.example.com") && !cfg.contains("weak.example.com"),
        "weak candidate switched in: {cfg}"
    );
    let _ = fs::remove_dir_all(&r);
}

// N-40: uninstall full must not silently delete default backups
// under etc/ddr/backups; they are migrated to root/A-Box-backups
// and named, and the dry-run plan says so.
#[test]
fn n40_uninstall_preserves_default_backups() {
    let r = root("uninstall");
    write(&r, "etc/ddr/backups/menu-1/manifest.json", "{}\n");
    write(&r, "etc/ddr/backups/wallos-1/backup-manifest.txt", "x\n");
    write(&r, "root/A-Box-backup-keys/menu-1.key", "k\n");
    write(&r, "root/A-Box-backups/keep/manifest.json", "{}\n");
    let o = run(&r, &["uninstall", "--family", "full", "--dry-run"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("A-Box-backups") && out(&o).contains("backup"),
        "dry-run plan silent about backups: {}",
        out(&o)
    );
    // DS-126: the backup key must survive both legs untouched --
    // a migrated backup without its key is unrestorable.
    assert_eq!(
        read(&r, "root/A-Box-backup-keys/menu-1.key"),
        "k\n",
        "dry-run touched the backup key"
    );
    let o = run(&r, &["uninstall", "--family", "full"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        r.join("root/A-Box-backups/menu-1/manifest.json").is_file(),
        "menu backup deleted instead of migrated: {}",
        out(&o)
    );
    assert!(
        r.join("root/A-Box-backups/wallos-1/backup-manifest.txt")
            .is_file(),
        "wallos backup deleted instead of migrated: {}",
        out(&o)
    );
    assert!(
        r.join("root/A-Box-backups/keep/manifest.json").is_file(),
        "pre-existing backup clobbered"
    );
    assert!(
        out(&o).contains("backup"),
        "migration not reported: {}",
        out(&o)
    );
    assert_eq!(
        read(&r, "root/A-Box-backup-keys/menu-1.key"),
        "k\n",
        "full uninstall deleted or altered the backup key: {}",
        out(&o)
    );
    let _ = fs::remove_dir_all(&r);
}

// N-42: probe tick retries a leftover publish-pending: desired
// config is published from live and the marker cleared.
#[test]
fn n42_probe_retries_publish_pending() {
    let r = root("publish");
    write(
        &r,
        "usr/local/etc/xray/config.json",
        "{\"inbounds\":[{\"tag\":\"vless-in\",\"port\":443}]}\n",
    );
    write(&r, "etc/ddr/.xray-desired-publish-pending", "pending\n");
    let o = run(&r, &["guard", "probe", "--json"]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(
        read(&r, "etc/ddr/.xray-desired-config.json"),
        "{\"inbounds\":[{\"tag\":\"vless-in\",\"port\":443}]}\n",
        "desired not published by probe retry: {}",
        out(&o)
    );
    assert!(
        !r.join("etc/ddr/.xray-desired-publish-pending").exists(),
        "publish-pending not cleared"
    );
    let _ = fs::remove_dir_all(&r);
}
