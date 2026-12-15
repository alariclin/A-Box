use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

fn root(name: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let r = std::env::temp_dir().join(format!(
        "abox-json-diag-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn run(root: &PathBuf, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_abox-rs"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("ABOX_RS_ALLOW_NONROOT_STATE", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON object for {args:?}: {e}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (
        out.status.code().unwrap_or(-1),
        value,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn assert_envelope(v: &Value, rc: i32, action: &str) {
    assert_eq!(v["ok"], rc == 0, "{v}");
    assert_eq!(v["exit_code"], rc, "{v}");
    assert_eq!(v["action"], action, "{v}");
    assert!(v["detail"].is_string(), "{v}");
}

#[test]
fn json_envelope_is_consistent_across_entry_points() {
    let r = root("envelope");
    for (args, rc, action) in [
        (vec!["status", "--json"], 0, "status"),
        (vec!["inspect", "--json"], 0, "inspect"),
        (vec!["menu", "--json"], 0, "menu"),
        (vec!["--version", "--json"], 0, "version"),
        (vec!["--help", "--json"], 0, "help"),
        (vec!["bogus", "--json"], 2, "bogus"),
        (vec!["deploy", "--json"], 2, "deploy"),
        (vec!["dns", "providers", "--json"], 0, "dns"),
    ] {
        let (got_rc, v, _) = run(&r, &args);
        assert_eq!(got_rc, rc, "{args:?} {v}");
        assert_envelope(&v, rc, action);
    }
    let (_, v, _) = run(&r, &["dns", "providers", "--json"]);
    assert!(v["data"]["lines"].is_array(), "{v}");
    let (rc, v, _) = run(&r, &["--self-test", "--json"]);
    assert_eq!(rc, 0, "{v}");
    assert_envelope(&v, 0, "--self-test");
    assert_eq!(v["data"]["failures"], 0, "{v}");
    assert!(v["data"]["checks"]
        .as_array()
        .is_some_and(|a| a.len() >= 14));
    let _ = fs::remove_dir_all(r);
}

#[test]
fn diag_no_deployment_is_structured_failure() {
    let r = root("empty");
    let (rc, v, _) = run(&r, &["health", "diag", "--json"]);
    assert_eq!(rc, 1, "{v}");
    assert_envelope(&v, 1, "health");
    let diag = &v["data"]["diag"];
    assert_eq!(diag["overall"], "fail", "{v}");
    assert!(diag["conclusion"].as_str().unwrap().contains("fault found"));
    assert!(diag["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "deployment_none" && f["next_action"].is_string()));
    assert!(!v["detail"].as_str().unwrap().contains("diag_json="), "{v}");
    let _ = fs::remove_dir_all(r);
}

#[test]
fn diag_invalid_config_and_offline_unknown_are_honest() {
    let r = root("invalid");
    fs::create_dir_all(r.join("usr/local/etc/xray")).unwrap();
    fs::write(r.join("usr/local/etc/xray/config.json"), b"{not json").unwrap();
    let (rc, v, _) = run(&r, &["health", "diag", "--json"]);
    assert_eq!(rc, 1, "{v}");
    assert!(v["data"]["diag"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "config_xray" && f["status"] == "fail"));

    fs::write(
        r.join("usr/local/etc/xray/config.json"),
        br#"{"inbounds":[{"tag":"vless-in","port":443,"protocol":"vless","streamSettings":{"realitySettings":{"dest":"www.microsoft.com:443","serverNames":["www.microsoft.com"]}}}]}"#,
    )
    .unwrap();
    let (rc, v, _) = run(&r, &["health", "diag", "--json"]);
    assert_eq!(rc, 3, "{v}");
    let diag = &v["data"]["diag"];
    assert_eq!(diag["overall"], "unknown", "{v}");
    assert!(diag["conclusion"]
        .as_str()
        .unwrap()
        .contains("inconclusive"));
    let codes: Vec<&str> = diag["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.iter().any(|c| c.starts_with("sni_")), "{codes:?}");
    assert!(codes.contains(&"firewall_host_cloud"), "{codes:?}");
    assert!(codes.contains(&"external_reachability"), "{codes:?}");
    let _ = fs::remove_dir_all(r);
}
