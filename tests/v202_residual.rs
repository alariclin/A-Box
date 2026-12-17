//! v202 residual batch fixtures (H-18 argo de-privilege,
//! valid_domain unification, hardcoded-Chinese i18n).
//! Written red-first against v201: every test here failed on the
//! baseline for the reason named in its comment.

#[allow(dead_code)]
#[path = "../src/argo_cdn.rs"]
mod argo_cdn;
#[allow(dead_code)]
#[path = "../src/cert.rs"]
mod cert;
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
#[allow(dead_code)]
#[path = "../src/ed25519.rs"]
mod ed25519;
#[allow(dead_code)]
#[path = "../src/health.rs"]
mod health;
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
#[path = "../src/tx.rs"]
mod tx;
#[allow(dead_code)]
#[path = "../src/wallos_acme.rs"]
mod wallos_acme;

fn temp_cfg() -> argo_cdn::ArgoConfig {
    argo_cdn::ArgoConfig {
        mode: argo_cdn::ArgoMode::Temp,
        uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
        vmess_port: 28080,
        vless_port: 28081,
        vmess_domain: Some("alpha-words-here.trycloudflare.com".into()),
        vless_domain: Some("beta-words-here.trycloudflare.com".into()),
        fixed_domain: None,
        protocol: argo_cdn::CfProtocol::Http2,
    }
}

fn fixed_cfg() -> argo_cdn::ArgoConfig {
    argo_cdn::ArgoConfig {
        mode: argo_cdn::ArgoMode::Fixed,
        uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
        vmess_port: 28080,
        vless_port: 28081,
        vmess_domain: None,
        vless_domain: None,
        fixed_domain: Some("cdn.example.invalid".into()),
        protocol: argo_cdn::CfProtocol::Http2,
    }
}

// H-18 red on v201: units carried no User=/command_user, so
// cloudflared ran as root.
#[test]
fn v202_argo_systemd_units_run_as_abox_argo() {
    for (unit, cfg) in [
        ("argo-vmess", temp_cfg()),
        ("argo-vless", temp_cfg()),
        ("argo", fixed_cfg()),
    ] {
        let u = argo_cdn::render_argo_systemd_unit(unit, &cfg).unwrap();
        assert!(u.contains("User=abox-argo\n"), "{unit}: {u}");
        assert!(u.contains("Group=abox-argo\n"), "{unit}: {u}");
        assert!(u.contains("NoNewPrivileges=true\n"), "{unit}: {u}");
        // Token stays root-read via EnvironmentFile (systemd reads
        // it as root before dropping to User=); never in argv.
        assert!(!u.contains("TUNNEL_TOKEN="), "{unit}: {u}");
    }
    let fixed = argo_cdn::render_argo_systemd_unit("argo", &fixed_cfg()).unwrap();
    assert!(fixed.contains("EnvironmentFile=/etc/ddr/.argo-token\n"));
}

#[test]
fn v202_argo_openrc_units_run_as_abox_argo() {
    for (unit, cfg) in [
        ("argo-vmess", temp_cfg()),
        ("argo-vless", temp_cfg()),
        ("argo", fixed_cfg()),
    ] {
        let u = argo_cdn::render_argo_openrc_unit(unit, &cfg).unwrap();
        assert!(
            u.contains("command_user=\"abox-argo:abox-argo\""),
            "{unit}: {u}"
        );
    }
}

// valid_domain red on v201: wallos accepted a punycode TLD whose
// post-xn-- body starts with '-' (xn---a), health/argo rejected.
#[test]
fn v202_domain_punycode_edge_hyphen_rejected_everywhere() {
    for d in ["example.xn---a", "example.xn--a-", "example.xn--"] {
        assert!(!wallos_acme::valid_domain(d), "wallos {d}");
        assert!(!health::valid_domain(d), "health {d}");
        assert!(!argo_cdn::valid_domain(d), "argo {d}");
    }
}

// i18n red on v201: these keys did not exist, tr() echoed the key.
#[test]
fn v202_i18n_new_keys_resolve_in_all_six_languages() {
    for key in ["v202_cancelled", "v202_deploy_failed", "v202_ask_port"] {
        let zh = i18n::tr("zh", key);
        assert_ne!(zh, key, "{key} missing");
        for lang in ["zh-tw", "en", "ja", "ru", "fa"] {
            let v = i18n::tr(lang, key);
            assert_ne!(v, key, "{lang}:{key} missing");
            assert!(!v.is_empty(), "{lang}:{key} empty");
        }
        assert_ne!(i18n::tr("en", key), zh, "{key} en==zh");
    }
}

// i18n red on v201: ~180 zh-only string literals in main.rs.
#[test]
fn v202_main_rs_has_no_hardcoded_chinese_literals() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")).unwrap();
    let mut bad: Vec<(usize, String)> = Vec::new();
    let mut in_tests = false;
    for (i, line) in src.lines().enumerate() {
        if line.starts_with("#[cfg(test)]") {
            in_tests = true;
        }
        if in_tests || line.trim_start().starts_with("//") {
            continue;
        }
        // String literals on this line (crude, same as the audit
        // scan that found the 180 sites).
        let mut rest = line;
        while let Some(start) = rest.find('"') {
            let tail = &rest[start + 1..];
            let mut end = None;
            let mut chars = tail.char_indices();
            while let Some((j, c)) = chars.next() {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    end = Some(j);
                    break;
                }
            }
            let Some(end) = end else { break };
            let lit = &tail[..end];
            if lit.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) {
                bad.push((i + 1, lit.to_string()));
            }
            rest = &tail[end + 1..];
        }
    }
    assert!(bad.is_empty(), "hardcoded zh literals: {bad:?}");
}
