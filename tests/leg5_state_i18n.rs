//! Leg5: state-path alignment with Bash + i18n completeness.
//! Bash truth (a-box-repo/src): secrets in etc/ddr/.env, routing in
//! etc/ddr/.routing-state (+ per-core applied records), DNS state
//! one-line etc/ddr/.dns-state + snapshot dir etc/ddr/.dns-backup,
//! subscription etc/ddr/subscribe/{uri-list.txt,subscription.base64},
//! Clash etc/ddr/A-Box-clash.yaml. i18n table = 02-i18n.sh plus the
//! 15-fusion/16-optbatch inline _TR_MSG tables: 2193 keys x 6 langs.
#[allow(dead_code)]
#[path = "../src/apply.rs"]
mod apply;
#[allow(dead_code)]
#[path = "../src/cert.rs"]
mod cert;
#[allow(dead_code)]
#[path = "../src/cn_whitelist.rs"]
mod cn_whitelist;
#[allow(dead_code)]
#[path = "../src/cnblock.rs"]
mod cnblock;
#[allow(dead_code)]
#[path = "../src/core.rs"]
mod core;
#[allow(dead_code)]
#[path = "../src/dns.rs"]
mod dns;
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/envfile.rs"]
mod envfile;
#[allow(dead_code)]
#[path = "../src/i18n.rs"]
mod i18n;
#[allow(dead_code)]
#[path = "../src/i18n_data.rs"]
mod i18n_data;
#[allow(dead_code)]
#[path = "../src/i18n_v202.rs"]
mod i18n_v202;
#[allow(dead_code)]
#[path = "../src/inflate.rs"]
mod inflate;
#[allow(dead_code)]
#[path = "../src/jsonc.rs"]
mod jsonc;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/schema.rs"]
mod schema;
#[allow(dead_code)]
#[path = "../src/service.rs"]
mod service;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;

use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("abox-leg5-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn write(r: &Path, rel: &str, body: &str) {
    let p = r.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

#[test]
fn i18n_full_table_six_langs() {
    for lang in i18n::LANGS {
        assert_eq!(i18n::key_count(lang), 2193, "{lang}");
        assert_eq!(i18n::KEYS_PER_LANG, 2193);
        // Keys that only exist in the 15/16 inline tables.
        for key in [
            "cn_block_title",
            "cn_block_explain",
            "core_pin_cleared",
            "tb_diag_export",
        ] {
            let v = i18n::tr(lang, key);
            assert!(!v.is_empty() && v != key, "{lang}:{key} -> {v:?}");
        }
    }
}

#[test]
fn yn_localization_matches_bash() {
    for v in ["y", "Y", "yes", "YES", "Yes"] {
        assert!(i18n::is_yes(v), "{v}");
    }
    for v in ["", "n", "no", "yeah", "1"] {
        assert!(!i18n::is_yes(v), "{v}");
    }
    for v in ["n", "N", "no", "NO"] {
        assert!(i18n::is_no(v), "{v}");
    }
    for lang in i18n::LANGS {
        let s = i18n::yn_suffix(lang);
        assert!(s.contains("[y/n]"), "{lang}: {s}");
        assert!(!s.contains("[Y/N]"), "{lang}: {s}");
    }
    assert!(i18n::yn_suffix("en").contains("Enter = No"));
    assert!(i18n::yn_suffix("zh").contains("直接回车=否"));
}

#[test]
fn routing_state_preserves_bash_fields() {
    let r = root("routing");
    write(
        &r,
        schema::ROUTING_REL,
        r#"{"version":1,"outbounds":[{"tag":"warp","xray":{},"singbox":{}}],"rules":[],"rule_seq":7,"presets":{"a":1},"future_field":"keep"}"#,
    );
    let state = schema::load_routing_state(&r);
    let rules = vec![json!({"id":"r8","owner":"warp"})];
    let out = schema::routing_state_with_rules(state, rules);
    assert_eq!(out["presets"]["a"], 1);
    assert_eq!(out["future_field"], "keep");
    assert_eq!(out["outbounds"][0]["tag"], "warp");
    assert!(out["rule_seq"].as_i64().unwrap() >= 7);
    // Applied records are per-core files with Bash shape.
    let recs = schema::applied_records(&out, &[json!("x")], &[]);
    let rels: Vec<&str> = recs.iter().map(|(rel, _)| rel.as_str()).collect();
    assert!(rels.contains(&schema::ROUTING_APPLIED_XRAY_REL), "{rels:?}");
    assert!(
        rels.contains(&schema::ROUTING_APPLIED_SINGBOX_REL),
        "{rels:?}"
    );
    // Legacy shared applied file is read as fallback.
    write(
        &r,
        "etc/ddr/.routing-state.applied",
        r#"{"outbounds":[],"absorbed_xray":["lx"],"absorbed_singbox":["ls"]}"#,
    );
    let (ax, asb) = schema::load_absorbed(&r);
    assert_eq!(ax, vec![json!("lx")]);
    assert_eq!(asb, vec![json!("ls")]);
}

#[test]
fn secrets_load_from_bash_env_and_xray_config() {
    let r = root("secrets");
    write(
        &r,
        "etc/ddr/.env",
        "UUID='11111111-2222-4333-8444-555555555555'\nSS_PASS='AAAAAAAAAAAAAAAAAAAAAA=='\nPUBLIC_KEY='pubkey'\nSHORT_ID='abcd'\n",
    );
    write(
        &r,
        "usr/local/etc/xray/config.json",
        r#"{"inbounds":[{"streamSettings":{"realitySettings":{"privateKey":"privkey","shortIds":["abcd"]}}}]}"#,
    );
    let sec = core::load_secrets(&r);
    assert_eq!(sec.uuid, "11111111-2222-4333-8444-555555555555");
    assert_eq!(sec.password, "AAAAAAAAAAAAAAAAAAAAAA==");
    assert_eq!(sec.reality_public_key, "pubkey");
    assert_eq!(sec.reality_short_id, "abcd");
    assert_eq!(sec.reality_private_key, "privkey");
    assert!(!r.join("etc/ddr/.secrets.json").exists());
}

#[test]
fn dns_state_is_bash_one_line_and_snapshot_dir() {
    assert_eq!(dns::STATE_REL, "etc/ddr/.dns-state");
    assert_eq!(dns::SNAPSHOT_REL, "etc/ddr/.dns-backup");
    let r = root("dns");
    write(&r, "etc/resolv.conf", "nameserver 192.168.1.1\n");
    // L7: backend= records the DETECTED backend; a DoT host is
    // a resolved host, so plant its marker.
    write(&r, "etc/systemd/resolved.conf", "[Resolve]\n");
    // B-C29: live evidence is the runtime dir, not the conf.
    fs::create_dir_all(r.join("run/systemd/resolve")).unwrap();
    let spec = dns::DnsSpec::from_provider("cloudflare", true).unwrap();
    dns::apply_dns(&r, &spec).unwrap();
    let state = fs::read_to_string(r.join(dns::STATE_REL)).unwrap();
    assert!(
        state.starts_with("backend=resolved;mode="),
        "bash one-line state: {state}"
    );
    assert!(state.contains("v4=1.1.1.1"), "{state}");
    assert!(r.join(dns::SNAPSHOT_REL).join("COMPLETE").exists());
    assert!(!r.join("etc/ddr/dns-state.json").exists());
    dns::dns_rollback(&r).unwrap();
    assert_eq!(
        fs::read_to_string(r.join("etc/resolv.conf")).unwrap(),
        "nameserver 192.168.1.1\n"
    );
}

#[test]
fn no_invented_state_names_in_src() {
    // Rust-invented state files that must never come back. Legacy
    // names may appear only as migration-cleanup targets; those are
    // allowlisted per file below.
    let banned = [
        "etc/ddr/subscription.txt",
        "etc/ddr/subscription.b64",
        "etc/ddr/clash.yaml",
        "etc/ddr/diagnostics.txt",
        "etc/ddr/xhttp-cdn-state.env",
        "etc/ddr/routing-rules.json",
        "etc/ddr/routing-absorbed.json",
        "etc/ddr/dns-state.json",
        "etc/ddr/autoupdate.state",
        "etc/ddr/swap.state",
        "etc/ddr/ssh-trial.state",
        "etc/ddr/crontab.abox",
        "etc/ddr/traffic-limit.json",
        "etc/ddr/specified-ip.json",
        "etc/ddr/.cf-protocol",
        "etc/ddr/abox.nft",
        "etc/ddr/ufw.rules",
        "etc/ddr/firewalld.richrules",
        "99-abox-tuning.conf",
    ];
    // ds120: exact per-file allowlist of the known legacy
    // migration/cleanup references (file, banned name, exact
    // trimmed line). The old guard passed any banned name whose
    // 15-line context mentioned remove_file/legacy, so a live
    // read/write near a legacy comment slipped through. Now any
    // other occurrence -- including a duplicate of an allowlisted
    // line in the same file -- fails.
    let allow: [(&str, &str, &str); 11] = [
        // apply.rs: restore-only legacy bundle whitelist.
        (
            "apply.rs",
            "etc/ddr/subscription.txt",
            "| \"etc/ddr/subscription.txt\"",
        ),
        (
            "apply.rs",
            "etc/ddr/dns-state.json",
            "| \"etc/ddr/dns-state.json\"",
        ),
        (
            "apply.rs",
            "etc/ddr/subscription.txt",
            "| \"etc/ddr/subscription.txt\" // legacy bundle member (ds15)",
        ),
        (
            "apply.rs",
            "etc/ddr/dns-state.json",
            "| \"etc/ddr/dns-state.json\" // legacy bundle member (ds15)",
        ),
        // bootstrap_guard.rs: legacy trial cleanup + expiry read.
        (
            "bootstrap_guard.rs",
            "etc/ddr/ssh-trial.state",
            "let _ = fs::remove_file(root.join(\"etc/ddr/ssh-trial.state\"));",
        ),
        (
            "bootstrap_guard.rs",
            "etc/ddr/ssh-trial.state",
            "let legacy = root.join(\"etc/ddr/ssh-trial.state\");",
        ),
        // core.rs: legacy subscription migration read.
        (
            "core.rs",
            "etc/ddr/subscription.txt",
            "// Legacy Rust path etc/ddr/subscription.txt migrates on",
        ),
        (
            "core.rs",
            "etc/ddr/subscription.txt",
            "root.join(\"etc/ddr/subscription.txt\"),",
        ),
        // main.rs: legacy cleanup removals.
        (
            "main.rs",
            "etc/ddr/specified-ip.json",
            "let _ = std::fs::remove_file(root.join(\"etc/ddr/specified-ip.json\"));",
        ),
        (
            "main.rs",
            "etc/ddr/traffic-limit.json",
            "let legacy = self.root().join(\"etc/ddr/traffic-limit.json\");",
        ),
        (
            "main.rs",
            "etc/ddr/traffic-limit.json",
            "\"etc/ddr/traffic-limit.json is not a regular file; remove it manually before saving the traffic limit\",",
        ),
    ];
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen: Vec<(&str, &str, &str)> = Vec::new();
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let fname = path.file_name().unwrap().to_string_lossy().into_owned();
        if fname == "i18n_data.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for (i, line) in text.lines().enumerate() {
            for b in banned {
                if !line.contains(b) {
                    continue;
                }
                let hit = allow
                    .iter()
                    .find(|(f, name, exact)| *f == fname && *name == b && *exact == line.trim());
                match hit {
                    Some(entry) if !seen.contains(entry) => seen.push(*entry),
                    _ => panic!(
                        "{}:{} invented state {b} not exact-allowlisted: {line}",
                        path.display(),
                        i + 1
                    ),
                }
            }
        }
    }
    // Stale allowlist entries must be pruned, not left as cover.
    assert_eq!(seen.len(), allow.len(), "stale allowlist entries: {seen:?}");
}
