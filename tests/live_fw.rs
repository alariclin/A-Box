//! Phase4 leg1: live executor + firewall four backends + services.
//! Binary crate has no lib target, so modules are included by path
//! (same files main.rs compiles via apply::live).

#[allow(dead_code)]
#[path = "../src/live.rs"]
mod live;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;

use live::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn root(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "abox-live-fw-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("etc/ddr")).unwrap();
    dir
}

fn spec() -> FwSpec {
    FwSpec::new(
        &[8443, 443, 443],
        &["203.0.113.7/32".to_string(), "2001:db8::1/128".to_string()],
    )
    .unwrap()
}

fn argv_join(steps: &[FwStep]) -> Vec<String> {
    steps.iter().map(|s| s.argv.join(" ")).collect()
}

#[test]
fn whitelist_rejects_shell_and_relative_paths() {
    for bad in [
        vec!["sh", "-c", "id"],
        vec!["bash"],
        vec!["rm", "-rf", "/"],
        vec!["./iptables", "-L"],
        vec!["bin/systemctl", "start", "x"],
        vec!["python3", "-c", "x"],
        vec![],
    ] {
        assert!(validate_argv(&bad).is_err(), "{bad:?}");
    }
    for ok in [
        vec!["systemctl", "daemon-reload"],
        vec!["/usr/sbin/iptables", "-L"],
        vec!["nft", "-f", "/etc/ddr/fw/abox.nft"],
        vec!["curl", "-fsSL", "https://example.invalid/x"],
        vec!["rc-service", "xray", "start"],
    ] {
        assert!(validate_argv(&ok).is_ok(), "{ok:?}");
    }
    // Record and Real both enforce it before recording/spawning.
    let mut rec = RecordExecutor::new();
    assert!(rec.run(&["sh", "-c", "id"]).is_err());
    assert!(rec.log().is_empty());
    let mut real = RealExecutor::new();
    assert!(real.run(&["sh", "-c", "id"]).is_err());
}

#[test]
fn docker_whitelisted_only_for_wallos_shapes() {
    // S1 live Wallos install died rc4 "program not whitelisted:
    // docker". The exact argv main.rs builds must pass...
    let run = vec![
        "docker",
        "run",
        "-d",
        "--name",
        "wallos",
        "--restart",
        "unless-stopped",
        "--label",
        "com.alariclin.abox.managed=true",
        "--cap-drop",
        "NET_RAW",
        "--security-opt",
        "no-new-privileges:true",
        "-e",
        "TZ=UTC",
        "-p",
        "127.0.0.1:8282:80/tcp",
        "-v",
        "/opt/wallos/db:/var/www/html/db",
        "-v",
        "/opt/wallos/logos:/var/www/html/images/uploads/logos",
        // Runtime default: v6.2.0 pinned by index digest.
        "bellamy/wallos@sha256:\
         2bafb54e0068af7a7841a4d88769c485ae6d155c4b7fcfcf3f1086dfb6621842",
    ];
    assert!(validate_argv(&run).is_ok(), "{run:?}");
    // ...including the IPv6 second publication and remove shape.
    let mut run6 = run.clone();
    run6.insert(17, "-p");
    run6.insert(18, "[::1]:8282:80/tcp");
    assert!(validate_argv(&run6).is_ok(), "{run6:?}");
    assert!(validate_argv(&["docker", "rm", "-f", "wallos"]).is_ok());
    assert!(validate_argv(&["/usr/bin/docker", "rm", "-f", "wallos"]).is_ok());
    // RecordExecutor (the live path) accepts it too.
    let mut rec = RecordExecutor::new();
    assert!(rec.run(&run).is_ok());
    // Everything else docker stays refused: docker is root-equivalent.
    let mut privileged = run.clone();
    privileged.insert(2, "--privileged");
    let mut other_image = run.clone();
    *other_image.last_mut().unwrap() = "nginx:latest";
    let mut extra_cmd = run.clone();
    extra_cmd.push("sh");
    let mut host_volume = run.clone();
    host_volume[18] = "/etc:/var/www/html/db";
    let mut no_hardening = run.clone();
    no_hardening.drain(9..13);
    for bad in [
        vec!["docker", "ps"],
        vec!["docker", "exec", "wallos", "sh"],
        vec!["docker", "rm", "-f", "other"],
        vec!["docker", "run", "-d", "bellamy/wallos:latest"],
        privileged,
        other_image,
        extra_cmd,
        host_volume,
        no_hardening,
    ] {
        assert!(validate_argv(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn record_executor_order_stdin_and_canned() {
    let mut rec = RecordExecutor::new()
        .respond("systemctl is-active", "active\n")
        .fail_on("ufw deny", "boom");
    let out = rec
        .run_stdin(&["systemctl", "is-active", "xray.service"], b"")
        .unwrap();
    assert_eq!(out, "active\n");
    rec.run_stdin(&["nft", "-f", "-"], b"table inet abox {}")
        .unwrap();
    assert!(rec.run(&["ufw", "deny", "443"]).is_err());
    assert_eq!(
        rec.log(),
        vec![
            "systemctl is-active xray.service",
            "nft -f -",
            "ufw deny 443"
        ]
    );
    assert_eq!(rec.stdin_log()[1], "table inet abox {}");
    // run_status turns failure into (false, msg), success into (true, out).
    let (ok, _) = rec.run_status(&["ufw", "deny", "443"], b"").unwrap();
    assert!(!ok);
}

#[test]
fn real_executor_stdin_stdout() {
    let mut real = RealExecutor::new();
    let out = real.run_stdin(&["sha256sum"], b"abc").unwrap();
    assert!(out.starts_with("ba7816bf8f01cfea414140de5dae2223"), "{out}");
    assert_eq!(real.log(), vec!["sha256sum"]);
    assert!(real.run(&["sha256sum", "/nonexistent-abox-file"]).is_err());
}

#[test]
fn spec_validation_and_dedupe() {
    let s = spec();
    assert_eq!(s.proxy_ports, vec![443, 8443]);
    assert_eq!(s.ssh_ports, vec![22]);
    for bad in [
        "999.1.1.1",
        "203.0.113.7/33",
        "2001:db8::1/129",
        "host.example",
        "1.2.3.4;id",
    ] {
        assert!(FwSpec::new(&[443], &[bad.to_string()]).is_err(), "{bad}");
    }
    assert!(FwSpec::new(&[0], &[]).is_err());
}

#[test]
fn iptables_generate_ssh_first_v4_v6_and_remove() {
    let plan = generate(FwBackend::Iptables(IptablesVariant::Nft), &spec());
    let v4 = &plan.files[0].1;
    let v6 = &plan.files[1].1;
    assert_eq!(plan.files[0].0, "etc/ddr/iptables.v4");
    assert_eq!(plan.files[1].0, "etc/ddr/iptables.v6");
    assert!(v4.find("--dport 22").unwrap() < v4.find("-j DROP").unwrap());
    assert!(v4.contains("-s 203.0.113.7/32 --dport 443 -j ACCEPT"));
    assert!(v4.contains("-p udp -s 203.0.113.7/32 --dport 8443 -j ACCEPT"));
    assert!(!v4.contains("2001:db8"));
    assert!(v6.contains("-s 2001:db8::1/128 --dport 443 -j ACCEPT"));
    assert!(!v6.contains("203.0.113"));
    let steps = argv_join(&plan.steps);
    // N-02 + b20: jump position re-asserted insert-first
    // (insert at 1, then prune stale jumps by number via the
    // -S probe step), insert skipped only when -S proves the
    // jump is already first. Never delete-then-insert: INPUT
    // must not pass through zero ABOX jumps.
    assert_eq!(
        steps,
        vec![
            "iptables-nft-restore --noflush /etc/ddr/iptables.v4",
            "ip6tables-nft-restore --noflush /etc/ddr/iptables.v6",
            "iptables-nft -I INPUT 1 -j ABOX",
            "iptables-nft -S INPUT",
            "ip6tables-nft -I INPUT 1 -j ABOX",
            "ip6tables-nft -S INPUT",
        ]
    );
    assert_eq!(
        plan.steps[3].prune_stale_jumps.as_deref(),
        Some("iptables-nft")
    );
    assert_eq!(
        plan.steps[2].check_first_jump.as_deref(),
        Some("iptables-nft")
    );
    assert!(plan.steps[2].check_argv.is_none());
    let remove = argv_join(&generate_remove(
        FwBackend::Iptables(IptablesVariant::Legacy),
        &spec(),
    ));
    // v211: remove deletes EVERY ABOX jump (probe step), not one.
    assert_eq!(remove[0], "iptables-legacy -S INPUT");
    assert!(remove.contains(&"ip6tables-legacy -X ABOX".to_string()));
}

#[test]
fn nftables_generate_ssh_first_v6_and_remove() {
    let plan = generate(FwBackend::Nftables, &spec());
    assert_eq!(plan.files[0].0, "etc/ddr/fw/abox.nft");
    let text = &plan.files[0].1;
    assert!(text.contains("add table inet abox\nflush table inet abox"));
    assert!(text.contains("table inet abox"));
    assert!(text.find("tcp dport 22 accept").unwrap() < text.find("drop").unwrap());
    assert!(text.contains("ip saddr { 203.0.113.7/32 } tcp dport { 443, 8443 } accept"));
    assert!(text.contains("ip6 saddr { 2001:db8::1/128 } udp dport { 443, 8443 } accept"));
    assert!(text.contains("tcp dport { 443, 8443 } drop"));
    assert_eq!(argv_join(&plan.steps), vec!["nft -f /etc/ddr/fw/abox.nft"]);
    let remove = generate_remove(FwBackend::Nftables, &spec());
    assert_eq!(argv_join(&remove), vec!["nft delete table inet abox"]);
    assert!(remove[0].tolerate_failure);
}

#[test]
fn ufw_generate_order_and_remove_keeps_ssh() {
    let plan = generate(FwBackend::Ufw, &spec());
    assert_eq!(plan.files[0].0, "etc/ddr/fw/ufw.rules");
    let steps = argv_join(&plan.steps);
    // Execution order (shard-72 + b20): SSH allow prepended
    // FIRST, then allows/denies prepended in reverse, then an
    // abox-ssh-final copy prepended and the old copies retired
    // by number (status numbered probes) so the final ufw
    // order is SSH, allows, denies and an SSH allow exists at
    // every instant (`insert 1` fails on an empty set / v6,
    // S1 dry-run N21; prepend works).
    assert_eq!(
        steps.first().unwrap(),
        "ufw prepend allow 22/tcp comment abox-ssh"
    );
    assert_eq!(steps.last().unwrap(), "ufw status numbered");
    assert!(
        steps
            .iter()
            .any(|s| s == "ufw prepend allow 22/tcp comment abox-ssh-final"),
        "{steps:?}"
    );
    assert!(
        steps
            .iter()
            .all(|s| s.starts_with("ufw prepend ") || s.as_str() == "ufw status numbered"),
        "{steps:?}"
    );
    let first_deny_exec = steps.iter().position(|s| s.contains(" deny ")).unwrap();
    let last_allow_exec = steps
        .iter()
        .rposition(|s| s.contains("prepend allow proto"))
        .unwrap();
    assert!(first_deny_exec < last_allow_exec, "{steps:?}");
    assert!(steps
        .iter()
        .any(|s| s.contains("from 2001:db8::1/128") && s.contains("port 443")));
    assert!(plan.files[0].1.find("22/tcp").unwrap() < plan.files[0].1.find("deny").unwrap());
    let remove = argv_join(&generate_remove(FwBackend::Ufw, &spec()));
    assert!(remove.iter().all(|s| !s.contains("22")));
    assert!(remove
        .iter()
        .any(|s| s == "ufw --force delete deny proto tcp from any to any port 443"));
}

#[test]
fn firewalld_rich_rule_priorities_and_remove() {
    let plan = generate(FwBackend::Firewalld, &spec());
    assert_eq!(plan.files[0].0, "etc/ddr/fw/firewalld.richrules");
    let text = &plan.files[0].1;
    let ssh = text.find("priority=\"-100\"").unwrap();
    let accept = text.find("priority=\"-50\"").unwrap();
    let drop = text.find("priority=\"-40\"").unwrap();
    assert!(ssh < accept && accept < drop);
    assert!(text.contains("family=\"ipv6\" source address=\"2001:db8::1/128\""));
    assert!(text.contains("family=\"ipv4\" source address=\"203.0.113.7/32\""));
    let steps = argv_join(&plan.steps);
    assert!(steps[0].starts_with("firewall-cmd --add-rich-rule=rule priority=\"-100\""));
    assert!(steps[1].starts_with("firewall-cmd --permanent --add-rich-rule="));
    let remove = argv_join(&generate_remove(FwBackend::Firewalld, &spec()));
    assert!(remove.iter().all(|s| !s.contains("-100")));
    assert!(remove
        .iter()
        .any(|s| s.contains("--permanent --remove-rich-rule=") && s.contains("drop")));
}

#[test]
fn empty_sources_means_no_drop() {
    let open = FwSpec::new(&[443], &[]).unwrap();
    for backend in [
        FwBackend::Iptables(IptablesVariant::Unknown),
        FwBackend::Nftables,
        FwBackend::Ufw,
        FwBackend::Firewalld,
    ] {
        let plan = generate(backend, &open);
        let all: String = plan.files.iter().map(|f| f.1.clone()).collect();
        assert!(
            !all.contains("DROP") && !all.contains(" drop"),
            "{backend:?}"
        );
        assert!(all.contains("22"), "{backend:?} ssh allow missing");
    }
}

#[test]
fn detect_backend_order_and_variants() {
    let mut rec = RecordExecutor::new().respond("ufw status", "Status: active\n");
    assert_eq!(detect_backend(&mut rec).backend, Some(FwBackend::Ufw));

    let mut rec = RecordExecutor::new()
        .respond("ufw status", "Status: inactive\n")
        .respond("firewall-cmd --state", "running\n");
    assert_eq!(detect_backend(&mut rec).backend, Some(FwBackend::Firewalld));

    let mut rec = RecordExecutor::new()
        .respond("ufw status", "Status: inactive\n")
        .fail_on("firewall-cmd --state", "not running")
        .respond(
            "nft -nn list ruleset",
            "table inet filter {\n chain input {\n  type filter hook input priority 0;\n }\n}\n",
        );
    assert_eq!(detect_backend(&mut rec).backend, Some(FwBackend::Nftables));

    // iptables-nft compat ruleset must NOT read as native nftables.
    let compat =
        "table ip filter {\n chain INPUT {\n }\n}\ntable ip6 filter {\n chain INPUT {\n }\n}\n";
    assert!(!nft_ruleset_is_native(compat));
    let mut rec = RecordExecutor::new()
        .respond("ufw status", "Status: inactive\n")
        .fail_on("firewall-cmd --state", "not running")
        .respond("nft -nn list ruleset", compat)
        .respond("iptables --version", "iptables v1.8.10 (nf_tables)\n");
    assert_eq!(
        detect_backend(&mut rec).backend,
        Some(FwBackend::Iptables(IptablesVariant::Nft))
    );

    let mut rec = RecordExecutor::new()
        .respond("ufw status", "Status: inactive\n")
        .fail_on("firewall-cmd --state", "not running")
        .respond("nft -nn list ruleset", "")
        .respond("iptables --version", "iptables v1.8.10 (legacy)\n");
    assert_eq!(
        detect_backend(&mut rec).backend,
        Some(FwBackend::Iptables(IptablesVariant::Legacy))
    );

    let mut rec = RecordExecutor::new()
        .fail_on("ufw status", "no")
        .fail_on("firewall-cmd --state", "no")
        .fail_on("nft -nn list ruleset", "no")
        .fail_on("iptables --version", "no");
    let det = detect_backend(&mut rec);
    assert_eq!(det.backend, None);
    assert!(!det.notes.is_empty());
}

#[test]
fn apply_and_remove_live_record_roundtrip() {
    let r = root("roundtrip");
    let mut rec = RecordExecutor::new();
    let changed = apply_firewall_live(&r, FwBackend::Nftables, &spec(), &mut rec).unwrap();
    assert!(changed.contains(&"etc/ddr/fw/abox.nft".to_string()));
    assert!(r.join("etc/ddr/fw/abox.nft").exists());
    let registry = fs::read_to_string(r.join(REGISTRY_REL)).unwrap();
    assert!(registry.starts_with("# backend=nftables\n"));
    assert!(registry.contains("specified-ip|nftables|443|tcp|203.0.113.7/32"));
    assert_eq!(registry_backend(&r), Some(FwBackend::Nftables));
    assert_eq!(
        rec.log(),
        vec![format!(
            "nft -f {}",
            r.join("etc/ddr/fw/abox.nft").display()
        )]
    );

    let mut rec = RecordExecutor::new();
    remove_firewall_live(&r, FwBackend::Nftables, &spec(), &mut rec).unwrap();
    assert_eq!(rec.log(), vec!["nft delete table inet abox"]);
    assert!(!r.join("etc/ddr/fw/abox.nft").exists());
    assert!(!r.join(REGISTRY_REL).exists());
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn live_failure_after_persist_is_error() {
    let r = root("livefail");
    let mut rec = RecordExecutor::new().fail_on("nft -f", "syntax error");
    let err = apply_firewall_live(&r, FwBackend::Nftables, &spec(), &mut rec).unwrap_err();
    assert!(err.to_string().contains("rc5"), "{err}");
    // Files persisted for inspection/retry despite live failure.
    assert!(r.join("etc/ddr/fw/abox.nft").exists());
    assert_eq!(registry_backend(&r), Some(FwBackend::Nftables));
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn iptables_jump_ensure_skips_when_present() {
    let r = root("jump");
    // -S shows the jump FIRST (canned) => no delete/insert (N-02:
    // mere existence somewhere in INPUT no longer skips).
    let canned = "-P INPUT ACCEPT\n-A INPUT -j ABOX\n-A INPUT -p tcp --dport 443 -j ACCEPT\n";
    let mut rec = RecordExecutor::new()
        .respond("iptables -S INPUT", canned)
        .respond("ip6tables -S INPUT", canned);
    apply_firewall_live(
        &r,
        FwBackend::Iptables(IptablesVariant::Unknown),
        &spec(),
        &mut rec,
    )
    .unwrap();
    let log = rec.log();
    assert!(log.contains(&format!(
        "iptables-restore --noflush {}",
        r.join("etc/ddr/iptables.v4").display()
    )));
    assert!(!log.iter().any(|l| l.contains(" -I INPUT")), "{log:?}");
    assert!(!log.iter().any(|l| l.contains(" -D INPUT")), "{log:?}");
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn systemctl_skip_reasons_and_done() {
    let r = root("svc");
    let mut rec = RecordExecutor::new();
    // Missing unit: skip, no exec.
    let rep = systemctl(&r, &mut rec, "start", Some("xray")).unwrap();
    assert!(matches!(rep.outcome, SvcOutcome::Skipped(ref s) if s.contains("unit not installed")));
    assert!(rec.log().is_empty());

    // Unit present, binary missing: skip, no exec.
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    fs::write(
        r.join("etc/systemd/system/xray.service"),
        "[Service]\nExecStart=/usr/local/bin/xray run -c /etc/xray.json\n",
    )
    .unwrap();
    let rep = systemctl(&r, &mut rec, "start", Some("xray")).unwrap();
    assert!(
        matches!(rep.outcome, SvcOutcome::Skipped(ref s) if s.contains("binary not installed"))
    );
    assert!(rec.log().is_empty());

    // Binary present: real exec recorded, in order.
    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    fs::write(r.join("usr/local/bin/xray"), "bin").unwrap();
    for action in ["enable", "start", "restart", "stop"] {
        let rep = systemctl(&r, &mut rec, action, Some("xray")).unwrap();
        assert_eq!(rep.outcome, SvcOutcome::Done);
    }
    let rep = systemctl(&r, &mut rec, "daemon-reload", None).unwrap();
    assert_eq!(rep.outcome, SvcOutcome::Done);
    assert_eq!(
        rec.log(),
        vec![
            "systemctl enable xray.service",
            "systemctl start xray.service",
            "systemctl restart xray.service",
            "systemctl stop xray.service",
            "systemctl daemon-reload",
        ]
    );

    // is-active parses stdout both ways.
    let mut rec = RecordExecutor::new().respond("systemctl is-active", "active\n");
    let rep = systemctl(&r, &mut rec, "is-active", Some("xray")).unwrap();
    assert_eq!(rep.outcome, SvcOutcome::Active(true));
    let mut rec = RecordExecutor::new().fail_on("systemctl is-active", "inactive");
    let rep = systemctl(&r, &mut rec, "is-active", Some("xray")).unwrap();
    assert_eq!(rep.outcome, SvcOutcome::Active(false));

    assert!(systemctl(&r, &mut rec, "mask", Some("xray")).is_err());
    assert!(systemctl(&r, &mut rec, "start", Some("../xray")).is_err());
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn openrc_skip_and_done() {
    let r = root("openrc");
    let mut rec = RecordExecutor::new();
    let rep = openrc(&r, &mut rec, "start", "xray").unwrap();
    assert!(matches!(rep.outcome, SvcOutcome::Skipped(_)));
    assert!(rec.log().is_empty());

    fs::create_dir_all(r.join("etc/init.d")).unwrap();
    fs::write(
        r.join("etc/init.d/xray"),
        "#!/sbin/openrc-run\ncommand=\"/usr/local/bin/xray\"\n",
    )
    .unwrap();
    let rep = openrc(&r, &mut rec, "start", "xray").unwrap();
    assert!(matches!(rep.outcome, SvcOutcome::Skipped(ref s) if s.contains("binary")));

    fs::create_dir_all(r.join("usr/local/bin")).unwrap();
    fs::write(r.join("usr/local/bin/xray"), "bin").unwrap();
    assert_eq!(
        openrc(&r, &mut rec, "enable", "xray").unwrap().outcome,
        SvcOutcome::Done
    );
    assert_eq!(
        openrc(&r, &mut rec, "restart", "xray").unwrap().outcome,
        SvcOutcome::Done
    );
    assert_eq!(
        rec.log(),
        vec!["rc-update add xray default", "rc-service xray restart"]
    );
    let mut rec = RecordExecutor::new().respond("rc-service xray status", " * status: started\n");
    assert_eq!(
        openrc(&r, &mut rec, "status", "xray").unwrap().outcome,
        SvcOutcome::Active(true)
    );
    let _ = fs::remove_dir_all(&r);
}

#[test]
fn allow_ports_opens_and_records_per_backend() {
    assert_eq!(normalize_port_spec("443").unwrap(), "443");
    assert_eq!(normalize_port_spec("20000-20100").unwrap(), "20000:20100");
    assert!(normalize_port_spec("0").is_err());
    assert!(normalize_port_spec("20100:20000").is_err());
    let allows = vec![
        ("443".to_string(), "tcp".to_string()),
        ("8443".to_string(), "udp".to_string()),
    ];
    // ufw
    let r = root("allow-ufw");
    let mut rec = RecordExecutor::new().respond("ufw status", "Status: active\n");
    let notes = allow_ports_live(&r, FwBackend::Ufw, &allows, &mut rec).unwrap();
    assert!(
        notes.iter().any(|n| n.contains("opened 443/tcp")),
        "{notes:?}"
    );
    assert!(
        rec.log()
            .iter()
            .any(|l| l.contains("ufw allow proto tcp") && l.contains("comment A-Box-443-tcp")),
        "{:?}",
        rec.log()
    );
    let reg = fs::read_to_string(r.join(REGISTRY_REL)).unwrap();
    assert!(reg.contains("allow|ufw|443|tcp|rule"), "{reg}");
    // foreign ufw rule refused, not adopted
    let mut rec =
        RecordExecutor::new().respond("ufw status", "Status: active\n443/tcp ALLOW Anywhere\n");
    assert!(allow_ports_live(&r, FwBackend::Ufw, &allows, &mut rec).is_err());
    // firewalld runtime+permanent, range dash form
    let r = root("allow-fwd");
    let mut rec = RecordExecutor::new();
    allow_ports_live(
        &r,
        FwBackend::Firewalld,
        &[("20000:20100".into(), "udp".into())],
        &mut rec,
    )
    .unwrap();
    assert!(
        rec.log()
            .iter()
            .any(|l| l == "firewall-cmd --add-port=20000-20100/udp"),
        "{:?}",
        rec.log()
    );
    assert!(
        rec.log()
            .iter()
            .any(|l| l == "firewall-cmd --permanent --add-port=20000-20100/udp"),
        "{:?}",
        rec.log()
    );
    // iptables check-then-insert
    let r = root("allow-ipt");
    let mut rec =
        RecordExecutor::new().fail_on("iptables -C", "Bad rule (does a matching rule exist?)");
    allow_ports_live(
        &r,
        FwBackend::Iptables(IptablesVariant::Unknown),
        &allows,
        &mut rec,
    )
    .unwrap();
    assert!(
        rec.log().iter().any(|l| l.contains("iptables -C INPUT")),
        "{:?}",
        rec.log()
    );
    // N-02: append, never head-insert in front of the ABOX jump.
    assert!(
        rec.log()
            .iter()
            .any(|l| l.contains("iptables -A INPUT") && l.contains("A-Box-443-tcp")),
        "{:?}",
        rec.log()
    );
    assert!(
        !rec.log().iter().any(|l| l.contains("iptables -I INPUT -p")),
        "{:?}",
        rec.log()
    );
    // nftables refuses like Bash
    let mut rec = RecordExecutor::new();
    assert!(allow_ports_live(&r, FwBackend::Nftables, &allows, &mut rec).is_err());
}
