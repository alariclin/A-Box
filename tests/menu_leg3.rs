//! Leg3: menu Q&A wiring — Bash toolbox numbering, i18n labels,
//! main-menu deploy really runs deploy-stack (port/SNI/password).
#[allow(dead_code)]
#[path = "../src/menu.rs"]
mod menu;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);
const PW32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // 32 zero bytes

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-leg3-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn run_menu(root: Option<&PathBuf>, lang: &str, input: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let mut cmd = Command::new(bin);
    cmd.args(["menu", "--lang", lang]);
    if let Some(r) = root {
        cmd.args(["--root", r.to_str().unwrap()]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "rc={:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn toolbox_numbering_matches_bash() {
    let actions: Vec<&str> = menu::TOOLBOX_ITEMS.iter().map(|i| i.action).collect();
    assert_eq!(
        actions,
        [
            "acheck",
            "benchmark",
            "ip-quality",
            "diagnostics",
            "warp",
            "swap",
            "optimize",
            "host-network",
            "sni-local",
            "sni-mini",
            "sni-records",
            "node-sni",
            "backup",
            "users",
            "wallos",
            "specified-ip",
            "shortcut",
            "ssh-key-only",
            "cn-block",
            "a-ui",
            "back",
        ]
    );
    // Anchors unchanged: 16/17/18/19, 20 A-UI pairs with 19, 0 alone.
    assert_eq!(menu::toolbox_rows()[9], vec![19, 20]);
    assert_eq!(menu::toolbox_rows()[10], vec![0]);
    assert_eq!(menu::main_rows()[0], vec![1, 6]);
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 13).unwrap().label,
        "Backup / restore configuration"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 14).unwrap().label_for("zh"),
        "多用户 / 订阅链接导出"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 12).unwrap().label_for("zh"),
        "修改节点 SNI"
    );
    assert_eq!(
        menu::find(menu::TOOLBOX_ITEMS, 19).unwrap().label_for("zh"),
        "屏蔽大陆域名与 IP"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 11).unwrap().label_for("zh"),
        "综合工具箱"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 20).unwrap().label_for("ja"),
        "スクリプトとコアの完全削除"
    );
    // Every item has all six labels; protocol names untranslated.
    for i in menu::MAIN_ITEMS.iter().chain(menu::TOOLBOX_ITEMS) {
        assert!(i.labels.iter().all(|l| !l.is_empty()), "item {}", i.n);
    }
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 1).unwrap().label_for("fa"),
        "VLESS-Vision-Reality"
    );
    let zh = menu::render_two_column_lang(menu::TOOLBOX_ITEMS, "zh");
    assert!(zh.contains("13.  配置备份 / 恢复"), "{zh}");
    assert!(
        zh.lines()
            .any(|l| l.contains("19.  屏蔽大陆域名与 IP") && l.contains("20.  A-UI")),
        "{zh}"
    );
    assert!(
        zh.lines().last().unwrap().contains("0.  返回主菜单"),
        "{zh}"
    );
}

#[test]
fn deploy_qa_validation() {
    assert_eq!(menu::parse_port("", 443).unwrap(), 443);
    assert_eq!(menu::parse_port(" 8443 ", 443).unwrap(), 8443);
    for bad in ["0", "65536", "-1", "44x", "99999"] {
        assert!(menu::parse_port(bad, 443).is_err(), "{bad}");
    }
    assert!(menu::valid_hostname("www.microsoft.com"));
    for bad in [
        "localhost",
        "-bad.example.com",
        "bad..com",
        "exa mple.com",
        "",
    ] {
        assert!(!menu::valid_hostname(bad), "{bad}");
    }
    assert!(menu::password_ok("ALL", "").is_ok());
    assert!(menu::password_ok("ALL", PW32).is_ok());
    assert!(menu::password_ok("SS", "plain-password").is_err());
    assert!(menu::password_ok("HY2", "plain-password").is_ok());
    assert!(menu::password_ok("HY2", "has space").is_err());
    assert_eq!(
        menu::deploy_prompts("VISION"),
        (true, false, false, true, false)
    );
    assert_eq!(
        menu::deploy_prompts("SS"),
        (false, true, false, false, true)
    );
    assert_eq!(
        menu::deploy_preset("deploy:sing-box:ALL"),
        Some(("sing-box", "ALL"))
    );
}

#[test]
fn menu_deploy_all_runs_deploy_stack() {
    let r = root("all");
    // 5=ALL xray: server, vless, ss, hy2, sni, hy2 domain, hy2 up/down defaults, password, y, exit
    let input = format!("5\n203.0.113.7\n443\n8443\n443\nwww.microsoft.com\n\n\n\n{PW32}\ny\n0\n");
    let out = run_menu(Some(&r), "zh", &input);
    assert!(out.contains("综合工具箱"), "{out}");
    assert!(out.contains("部署完成："), "{out}");
    assert!(!out.contains(PW32), "password echoed: {out}");
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    assert!(r.join("etc/hysteria/config.yaml").exists());
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(sub.contains("203.0.113.7"), "{sub}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains(PW32), "password not saved in .env: {env}");
    assert!(!r.join("etc/ddr/.secrets.json").exists());
    assert!(env.contains("CORE='xray'"), "{env}");
}

#[test]
fn menu_deploy_ss_reprompts_and_cancel() {
    let r = root("ss");
    // 3=SS: bad port re-asked, bad password re-asked, then ok.
    let input = format!("3\n203.0.113.8\n99999\n2053\nplain\n{PW32}\ny\n0\n");
    let out = run_menu(Some(&r), "en", &input);
    assert!(
        out.contains("Port must be a number from 1 to 65535"),
        "{out}"
    );
    assert!(
        out.contains("SS-2022 password must be 16- or 32-byte base64"),
        "{out}"
    );
    assert!(out.contains("Deploy complete:"), "{out}");
    assert!(r.join("usr/local/etc/xray/config.json").exists());
    // Cancel at confirm: nothing deployed in a fresh root.
    let r2 = root("cancel");
    let out = run_menu(
        Some(&r2),
        "en",
        "1\n203.0.113.9\n443\nwww.microsoft.com\nn\n0\n",
    );
    assert!(out.contains("Deploy cancelled"), "{out}");
    assert!(!r2.join("usr/local/etc/xray/config.json").exists());
}

#[test]
fn menu_deploy_prod_gate_and_toolbox_dispatch() {
    // No --root: prod gate refuses (localized, v202), no
    // CLI-hint substitute, deploys nothing.
    let out = run_menu(None, "en", "1\n0\n");
    assert!(!out.contains("deploy-stack --core"), "{out}");
    assert!(out.contains("production not approved"), "{out}");
    // Toolbox 19 opens the cn-block sub-page (0 = back), then
    // 13 opens backup/restore and 1 really creates a backup.
    let r = root("tb");
    // Seed a backup source: an empty bundle is now refused on
    // the main side instead of reported as created.
    fs::write(r.join("etc/ddr/.env"), "CORE='xray'\n").unwrap();
    let out = run_menu(Some(&r), "zh", "11\n19\n0\n13\n1\n0\n0\n0\n");
    assert!(
        out.contains("屏蔽大陆域名与 IP（屏蔽偷偷向大陆服务器上报信息的域名与IP）"),
        "{out}"
    );
    assert!(out.contains("开启大陆黑名单"), "{out}");
    assert!(out.contains("备份已创建："), "{out}");
}

#[test]
fn menu_xhttp_direct_reality_main_mode() {
    // 18 more protocols -> 8 VLESS-XHTTP-Reality -> 1 direct Reality:
    // Bash deploy_xray XHTTP main mode (not vless-enc, not CDN).
    assert_eq!(
        menu::deploy_prompts("XHTTP"),
        (false, false, false, true, false)
    );
    let r = root("xhttp");
    let out = run_menu(
        Some(&r),
        "zh",
        "18\n8\n1\n203.0.113.10\n2053\nwww.microsoft.com\ny\n\n0\n0\n0\n",
    );
    assert!(out.contains("部署完成："), "{out}");
    // ds122: live-skipped deploy notes are localized; the zh
    // menu must not carry the English diagnostic sentence.
    assert!(out.contains("已跳过真实执行（重启 xray）"), "{out}");
    assert!(out.contains("已跳过真实执行（防火墙 allowPort）"), "{out}");
    assert!(
        out.contains("已跳过真实执行（Reality 端到端验证 SNI www.microsoft.com）"),
        "{out}"
    );
    assert!(!out.contains("live skipped"), "{out}");
    let cfg = fs::read_to_string(r.join("usr/local/etc/xray/config.json")).unwrap();
    assert!(cfg.contains("\"tag\": \"xhttp\""), "{cfg}");
    assert!(cfg.contains("\"network\": \"xhttp\""), "{cfg}");
    assert!(cfg.contains("\"security\": \"reality\""), "{cfg}");
    assert!(!cfg.contains("xhttp-enc"), "{cfg}");
    let sub = fs::read_to_string(r.join("etc/ddr/subscribe/uri-list.txt")).unwrap();
    assert!(sub.contains("type=xhttp"), "{sub}");
    assert!(sub.contains("mode=stream-one#XHTTP"), "{sub}");
    let env = fs::read_to_string(r.join("etc/ddr/.env")).unwrap();
    assert!(env.contains("MODE='XHTTP'"), "{env}");
    assert!(env.contains("XHTTP_PORT='2053'"), "{env}");
}
