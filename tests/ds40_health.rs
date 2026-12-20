//! DeepSeek shard-40 (health.rs first slice) regressions. Red first.
#![allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[path = "../src/health.rs"]
mod health;

use health::{CheckStatus, DiagItem, DiagReport};

const HDR: &str =
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";

#[test]
fn ds40_valid_iface_name_leading_dash_dot() {
    // Compiles + runs: falsifies the claimed Pattern compile error.
    assert!(health::valid_iface_name("eth0"));
    assert!(!health::valid_iface_name("-eth0"));
    assert!(!health::valid_iface_name(".eth0"));
}

#[test]
fn ds40_route_mask_must_be_zero_for_default() {
    // 0.0.0.0/8 (Destination 00000000, Mask 000000FF little-endian)
    // is not a default route.
    let only_slash8 = format!("{HDR}eth9\t00000000\t0101A8C0\t0003\t0\t0\t10\t000000FF\t0\t0\t0\n");
    assert_eq!(health::parse_default_route_iface(&only_slash8), None);
    // A /8 row with lower metric must not beat the real default.
    let mixed = format!(
        "{HDR}eth9\t00000000\t0101A8C0\t0003\t0\t0\t10\t000000FF\t0\t0\t0\n\
         eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    );
    assert_eq!(
        health::parse_default_route_iface(&mixed).as_deref(),
        Some("eth0")
    );
    // Truncated row without a Mask column is not a default route.
    let truncated = format!("{HDR}eth9\t00000000\t0101A8C0\t0003\t0\t0\t10\n");
    assert_eq!(health::parse_default_route_iface(&truncated), None);
}

#[test]
fn ds40_route_unparseable_metric_row_skipped() {
    let only_bad = format!("{HDR}eth9\t00000000\t0101A8C0\t0003\t0\t0\tabc\t00000000\t0\t0\t0\n");
    assert_eq!(health::parse_default_route_iface(&only_bad), None);
    let mixed = format!(
        "{HDR}eth9\t00000000\t0101A8C0\t0003\t0\t0\tabc\t00000000\t0\t0\t0\n\
         eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    );
    assert_eq!(
        health::parse_default_route_iface(&mixed).as_deref(),
        Some("eth0")
    );
}

#[test]
fn ds40_unknown_item_gets_no_deterministic_remediation() {
    for section in [
        "config",
        "deployment",
        "firewall",
        "sni",
        "external",
        "other",
    ] {
        let report = DiagReport {
            items: vec![DiagItem {
                section: section.into(),
                name: "probe".into(),
                status: CheckStatus::Unknown,
                detail: "not probed".into(),
            }],
            ..Default::default()
        };
        let findings = report.findings();
        assert_eq!(findings.len(), 1, "{section}");
        let next = &findings[0].next_action;
        for banned in [
            "allow the configured",
            "fix or redeploy",
            "deploy a node first",
            "replace it if it fails",
        ] {
            assert!(
                !next.contains(banned),
                "Unknown {section} item got deterministic remediation: {next}"
            );
        }
    }
    // Fail items keep their section remediation.
    let report = DiagReport {
        items: vec![DiagItem {
            section: "firewall".into(),
            name: "ports".into(),
            status: CheckStatus::Fail,
            detail: "blocked".into(),
        }],
        ..Default::default()
    };
    assert!(report.findings()[0]
        .next_action
        .contains("allow the configured"));
}
