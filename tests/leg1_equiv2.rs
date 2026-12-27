//! Leg1 functional-equivalence deep audit (2026-12-13): sandbox
//! comparison against the Bash original (a-box-repo) found these
//! divergences; each test pins the Bash-equivalent behavior.
//! 1. SS_PASS and HY2_PASS were one shared secret (Bash: SS is
//!    base64-16 PSK, Hy2 is independent rand_alnum 20, plus
//!    HY2_OBFS rand_alnum 16); loading a Bash .env dropped
//!    HY2_PASS and rewrote it to SS_PASS on redeploy.
//! 2. Hy2 server config (official yaml + sing-box inbound) had no
//!    salamander obfs, no bandwidth caps, no masquerade (Bash
//!    always emits all three; defaults up=100 down=1000 mbps,
//!    masq https://www.samsung.com/).
//! 3. Xray config: domainStrategy AsIs (Bash IPOnDemand, else the
//!    loopback ip guard is bypassed via domains), missing
//!    bittorrent + geosite:category-ads-all block rules, Reality
//!    dest/show/xver instead of target+minClientVer, sniffing
//!    without routeOnly. sing-box route missing resolve +
//!    bittorrent reject; inbounds missing tcp_fast_open.
//! 4. users add to a nonexistent tag left an orphan registry that
//!    still got a subscription link for a non-live user.
//! 5. Bash-tag registries (xray__vision) were silently dropped
//!    from config+subscription on Rust deploy (tag vless-in).
//! 6. ops clash: self-signed Hy2 node carried sni=<IP> and never
//!    skip-cert-verify/fingerprint/obfs; SS node emitted even in
//!    HY2-only mode (no SS server).
//! 7. HY2-only deploy generated+persisted unused UUID/Reality/
//!    SS_PASS secrets.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    // Not temp_dir: /tmp is a small tmpfs shared with other legs.
    let r = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/leg1-tmp")
        .join(format!("abox-leg1-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(&r).unwrap();
    r
}

fn run(r: &PathBuf, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .arg("--root")
        .arg(r)
        .args(args)
        .env_remove("ABOX_RS_ALLOW_LIVE")
        .env_remove("ABOX_RS_ALLOW_PROD_APPLY")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn env_val(r: &Path, key: &str) -> String {
    let text = fs::read_to_string(r.join("etc/ddr/.env")).unwrap_or_default();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix(&format!("{key}=")) {
            return v.trim().trim_matches('\'').trim_matches('"').to_string();
        }
    }
    String::new()
}

fn read(r: &Path, rel: &str) -> String {
    fs::read_to_string(r.join(rel)).unwrap_or_default()
}

#[test]
fn leg1_hy2_secret_separation_and_obfs() {
    let r = root("hy2sec");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let ss = env_val(&r, "SS_PASS");
    let hy2 = env_val(&r, "HY2_PASS");
    let obfs = env_val(&r, "HY2_OBFS");
    assert!(!ss.is_empty() && !hy2.is_empty(), "ss/hy2 pass present");
    assert_ne!(ss, hy2, "Hy2 password must not equal SS PSK");
    assert_eq!(hy2.len(), 20, "Bash HY2_PASS=rand_alnum 20: {hy2}");
    assert!(hy2.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_eq!(obfs.len(), 16, "Bash HY2_OBFS=rand_alnum 16: {obfs}");
    assert!(obfs.bytes().all(|b| b.is_ascii_alphanumeric()));
    let yaml = read(&r, "etc/hysteria/config.yaml");
    assert!(yaml.contains("obfs:"), "hy2 yaml obfs: {yaml}");
    assert!(yaml.contains("salamander"), "hy2 yaml salamander");
    assert!(yaml.contains(&obfs), "hy2 yaml carries obfs password");
    assert!(yaml.contains("bandwidth:"), "hy2 yaml bandwidth");
    assert!(yaml.contains("masquerade:"), "hy2 yaml masquerade");
    let uri = read(&r, "etc/ddr/subscribe/uri-list.txt");
    let hy2link = uri
        .lines()
        .find(|l| l.starts_with("hysteria2://"))
        .unwrap_or("");
    assert!(
        hy2link.contains("obfs=salamander"),
        "hy2 link obfs: {hy2link}"
    );
    assert!(
        hy2link.contains(&format!("obfs-password={obfs}")),
        "hy2 link obfs pw"
    );
    assert!(
        hy2link.contains(&format!("hysteria2://{hy2}@")),
        "hy2 link pw"
    );
}

#[test]
fn leg1_bash_env_hy2_pass_preserved_on_redeploy() {
    let r = root("bashenv");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    // Simulate a Bash-deployed .env: distinct SS/HY2/OBFS values.
    let env_path = r.join("etc/ddr/.env");
    let mut text = fs::read_to_string(&env_path).unwrap();
    for (k, v) in [
        ("SS_PASS", "AAAAAAAAAAAAAAAAAAAAAA=="),
        ("HY2_PASS", "bashhy2password12345"),
        ("HY2_OBFS", "bashobfs12345678"),
    ] {
        let mut lines: Vec<String> = text
            .lines()
            .filter(|l| !l.starts_with(&format!("{k}=")))
            .map(String::from)
            .collect();
        lines.push(format!("{k}='{v}'"));
        text = lines.join("\n") + "\n";
    }
    fs::write(&env_path, text).unwrap();
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    assert_eq!(env_val(&r, "HY2_PASS"), "bashhy2password12345");
    assert_eq!(env_val(&r, "HY2_OBFS"), "bashobfs12345678");
    let yaml = read(&r, "etc/hysteria/config.yaml");
    assert!(yaml.contains("bashhy2password12345"), "yaml hy2 pw: {yaml}");
    assert!(yaml.contains("bashobfs12345678"), "yaml obfs pw");
}

#[test]
fn leg1_xray_config_bash_shape() {
    let r = root("xraycfg");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let cfg = read(&r, "usr/local/etc/xray/config.json");
    assert!(cfg.contains("\"IPOnDemand\""), "domainStrategy: {cfg}");
    assert!(cfg.contains("bittorrent"), "BT block rule");
    assert!(
        !cfg.contains("geosite:category-ads-all"),
        "ads opt-in default off v229"
    );
    assert!(cfg.contains("\"target\""), "reality target");
    assert!(cfg.contains("\"minClientVer\""), "reality minClientVer");
    assert!(
        cfg.contains("\"routeOnly\": true") || cfg.contains("\"routeOnly\":true"),
        "sniffing routeOnly"
    );
}

#[test]
fn leg1_singbox_config_bash_shape() {
    let r = root("sbcfg");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "sing-box",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let cfg = read(&r, "etc/sing-box/config.json");
    assert!(cfg.contains("\"resolve\""), "route resolve action: {cfg}");
    assert!(cfg.contains("bittorrent"), "BT reject");
    assert!(cfg.contains("salamander"), "hy2 obfs");
    assert!(cfg.contains("up_mbps"), "hy2 up_mbps");
    assert!(cfg.contains("down_mbps"), "hy2 down_mbps");
    assert!(cfg.contains("masquerade"), "hy2 masquerade");
    assert!(cfg.contains("tcp_fast_open"), "tcp_fast_open");
    assert!(cfg.contains("\"h3\""), "hy2 alpn h3");
}

#[test]
fn leg1_users_add_bad_tag_no_orphan() {
    let r = root("orphan");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let before = read(&r, "etc/ddr/subscribe/uri-list.txt");
    let (rc, out) = run(
        &r,
        &[
            "users", "add", "--core", "xray", "--tag", "nosuch", "--name", "bob",
        ],
    );
    assert_ne!(rc, 0, "bad tag must fail: {out}");
    assert!(
        !r.join("etc/ddr/users.d/xray__nosuch.json").exists(),
        "no orphan registry"
    );
    // A later valid add must not resurrect a bob link from the orphan.
    let (rc, out) = run(
        &r,
        &[
            "users", "add", "--core", "xray", "--tag", "vless-in", "--name", "amy",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let uri = read(&r, "etc/ddr/subscribe/uri-list.txt");
    assert!(!uri.contains("A-Box-bob"), "no orphan link: {uri}");
    assert!(
        uri.lines().count() == before.lines().count() + 1,
        "one new link"
    );
}

#[test]
fn leg1_legacy_vision_registry_migrated() {
    let r = root("legacy");
    fs::create_dir_all(r.join("etc/ddr/users.d")).unwrap();
    fs::write(
        r.join("etc/ddr/users.d/xray__vision.json"),
        r#"{"core":"xray","protocol":"vless","revoked":[],"server_secret":"","tag":"vision","users":[{"blocked":"","disabled":false,"email":"vision/carol","flow":"xtls-rprx-vision","login":"carol","name":"carol","password_only":false,"secret":"gw3oa77IcrtkbfbFEp60Sw==","uuid":"11111111-2222-4333-8444-555555555555"}]}"#,
    )
    .unwrap();
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "VISION",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let cfg = read(&r, "usr/local/etc/xray/config.json");
    assert!(
        cfg.contains("11111111-2222-4333-8444-555555555555"),
        "carol in config: {cfg}"
    );
    let uri = read(&r, "etc/ddr/subscribe/uri-list.txt");
    assert!(
        uri.contains("11111111-2222-4333-8444-555555555555"),
        "carol link: {uri}"
    );
}

#[test]
fn leg1_clash_hy2_self_signed_and_no_bogus_ss() {
    let r = root("clash");
    let (rc, out) = run(
        &r,
        &[
            "deploy-stack",
            "--core",
            "xray",
            "--mode",
            "ALL",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    let (rc, out) = run(&r, &["ops", "clash", "--server", "203.0.113.10"]);
    assert_eq!(rc, 0, "{out}");
    let yaml = read(&r, "etc/ddr/A-Box-clash.yaml");
    assert!(
        yaml.contains("skip-cert-verify: true"),
        "clash hy2 skip: {yaml}"
    );
    assert!(yaml.contains("fingerprint:"), "clash hy2 fingerprint");
    assert!(yaml.contains("obfs: salamander"), "clash hy2 obfs");
    assert!(
        !yaml.contains("sni: \"203.0.113.10\""),
        "clash hy2 no IP sni"
    );

    let r2 = root("clashhy2only");
    let (rc, out) = run(
        &r2,
        &[
            "deploy-stack",
            "--core",
            "hysteria",
            "--mode",
            "HY2",
            "--server",
            "203.0.113.10",
        ],
    );
    assert_eq!(rc, 0, "{out}");
    assert!(env_val(&r2, "SS_PASS").is_empty(), "HY2-only: no SS_PASS");
    assert!(env_val(&r2, "UUID").is_empty(), "HY2-only: no UUID");
    let (rc, out) = run(&r2, &["ops", "clash", "--server", "203.0.113.10"]);
    assert_eq!(rc, 0, "{out}");
    let yaml = read(&r2, "etc/ddr/A-Box-clash.yaml");
    assert!(!yaml.contains("type: ss"), "no bogus SS node: {yaml}");
    assert!(yaml.contains("type: hysteria2"), "hy2 node present");
}
