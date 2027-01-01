//! Menu alignment vs Bash: semantic two-column layout, group
//! titles, labels, prompts, digit normalization, info panel.
#[allow(dead_code)]
#[path = "../src/domain.rs"]
mod domain;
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
#[path = "../src/menu.rs"]
mod menu;
#[allow(dead_code)]
#[path = "../src/menu_info.rs"]
mod menu_info;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;
#[allow(dead_code)]
#[path = "../src/tx.rs"]
mod tx;

#[test]
fn main_body_zh_exact() {
    let body = menu::render_main_body("zh", menu::Theme::plain());
    let expected = "\
[ Xray-core 部署 ]                      [ sing-box 部署 ]
1.  VLESS-Vision-Reality                6.  VLESS-Vision-Reality
2.  VLESS + SS-2022                     7.  VLESS + SS-2022
3.  Shadowsocks-2022                    8.  Shadowsocks-2022
4.  Hysteria 2 (官方)                   9.  Hysteria 2 (sing-box)
5.  全协议三合一 (Xray+Hy2)             10. 全协议三合一 (sing-box)
────────────────────────────────────────────────────────────────────────────────
[ 工具与系统 ]                          [ 运维与策略 ]
11.  综合工具箱                         16.  清空节点与重置环境
12.  查看节点配置与参数                 17.  流量管控与额度限制
13.  使用帮助与说明书                   18.  更多协议
14.  核心与脚本升级 (OTA)               19.  多语言设置 / Language
15.  VPS 一键优化                       20.  彻底卸载脚本与核心
────────────────────────────────────────────────────────────────────────────────
0.  退出脚本
────────────────────────────────────────────────────────────────────────────────
";
    assert_eq!(body, expected);
}

#[test]
fn toolbox_body_zh_exact() {
    let body = menu::render_toolbox_body("zh", menu::Theme::plain());
    let expected = "\
======================================================================
综合工具箱
[ 测试诊断 ]                              [ 系统优化 ]
 1.  A-Check IP 纯净度检测                   5.  WARP 与分流管理
 2.  系统性能与下载测速                      6.  Swap / zram 交换
 3.  IP 质量/流媒体解锁/回程测试             7.  VPS 一键优化
 4.  导出脱敏诊断包                          8.  IP / DNS / 时区 / 下载源设置

[ SNI 优选 ]                              [ 配置管理 ]
 9.  本地 SNI 优选                          13.  配置备份 / 恢复
10.  微型主机 SNI 优选                      14.  多用户 / 订阅链接导出
11.  SNI 优选记录                           15.  Wallos 安装 / 升级 / 备份
12.  修改节点 SNI                           16.  指定 IP 连接（只让名单 IP 连）

17.  自定义快捷键                           18.  SSH 只用密钥登录（关密码）
19.  屏蔽大陆域名与 IP                      20.  A-UI 网页管理面板（只读）
 0.  返回主菜单
";
    assert_eq!(body, expected);
}

#[test]
fn labels_and_groups_six_langs() {
    // 1-10 verbatim Bash, no (Xray) suffix; ja 0 full sentence.
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 1).unwrap().label_for("fa"),
        "VLESS-Vision-Reality"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 4).unwrap().label_for("ru"),
        "Hysteria 2 (официальный)"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 4).unwrap().label_for("ja"),
        "Hysteria 2（公式）"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 5).unwrap().label_for("en"),
        "All protocols: 3-in-1 (Xray+Hy2)"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 10).unwrap().label_for("zh-tw"),
        "全協議三合一 (sing-box)"
    );
    assert_eq!(
        menu::find(menu::MAIN_ITEMS, 0).unwrap().label_for("ja"),
        "スクリプトを終了します"
    );
    for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
        let main = menu::render_main_body(lang, menu::Theme::plain());
        assert!(main.contains(&"─".repeat(80)), "{lang}");
        assert_eq!(main.matches(&"─".repeat(80)).count(), 3, "{lang}");
        let tb = menu::render_toolbox_body(lang, menu::Theme::plain());
        assert!(tb.starts_with(&"=".repeat(70)), "{lang}");
        assert!(tb.contains("\n\n"), "{lang} blank lines");
    }
    assert_eq!(menu::main_rows()[0], vec![1, 6]);
    assert_eq!(menu::main_rows()[10], vec![0]);
    assert_eq!(menu::toolbox_rows()[0], vec![1, 5]);
    assert_eq!(menu::toolbox_rows()[9], vec![19, 20]);
    assert_eq!(menu::toolbox_rows()[10], vec![0]);
    assert_eq!(menu::toolbox_prompt("zh"), "请选择 [0-20]：");
    assert_eq!(
        menu::toolbox_prompt("fa"),
        "انتخاب \u{2067}[۰ تا ۲۰]\u{2069}: "
    );
    assert_eq!(menu::toolbox_prompt("ru"), "Выберите [0–20]: ");
}

#[test]
fn digit_normalization() {
    assert_eq!(menu::normalize_digits("۱۹"), "19");
    assert_eq!(menu::normalize_digits("١١"), "11");
    assert_eq!(menu::normalize_digits("r"), "r");
    assert_eq!(menu::parse_choice(menu::TOOLBOX_ITEMS, "۱۹").unwrap().n, 19);
    assert_eq!(menu::parse_choice(menu::MAIN_ITEMS, "٠").unwrap().n, 0);
    assert!(menu::parse_choice(menu::MAIN_ITEMS, "P").is_none());
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn panel_empty_machine_zh() {
    let mut d = menu_info::PanelData::default();
    d.os = "Debian GNU/Linux 13".into();
    d.kernel = "6.12.0".into();
    d.virt = "kvm".into();
    d.up_days = "3".into();
    d.cpu_model = "AMD EPYC 7763".into();
    d.cpu_n = "2".into();
    d.mem_used = "0.4".into();
    d.mem_tot = "3.8".into();
    d.disk = "20G".into();
    d.disk_kind = "SSD".into();
    d.dns4 = "1.1.1.1".into();
    d.dns_mode = "明文".into();
    let out = menu_info::render("zh", menu::Theme::plain(), &d);
    let expected = "  [ Xray        ○ ]  [ sing-box    ○ ]  [ Hy2         ○ ]  [ Trojan      ○ ]
  [ TUIC        ○ ]  [ AnyTLS      ○ ]  [ ShadowTLS   ○ ]  [ SOCKS5      ○ ]
  [ WARP        ○ ]  [ Cloudflare  ○ ]  [ Fail2ban    ○ ]  [ Wallos      ○ ]
  [ Traffic     ○ ]  [ Docker      ○ ]  [ BBR         ○ ]  [ Firewall    ○ ]
════════════════════════════════════════════════════════════════════════════════
  系统：  Debian GNU/Linux 13 · 内核 6.12.0 · kvm · 运行3天

  硬件：  AMD EPYC 7763 (2核) · 内存 0.4/3.8G · 硬盘 20G SSD

  网络：  IPv4 ○ ?
          IPv6 ○ 无
          DNS  IPv4 1.1.1.1 · IPv6 无 · 明文

  节点：  未部署节点

  状态：  ● 运行  ·  ○ 未开启  ·  ● 故障
════════════════════════════════════════════════════════════════════════════════
";
    assert_eq!(out, expected);
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn panel_populated_zh() {
    use menu_info::CellState::*;
    let mut d = menu_info::PanelData::default();
    d.cells[0] = Run;
    d.cells[2] = Stop;
    d.ipv4 = "203.0.113.7".into();
    d.geo = " 日本 · 东京 · 机房 · 原生".into();
    d.ipv6 = "2001:db8::1".into();
    d.nodes = vec!["Vision:443".into(), "SS:8443".into(), "Hy2:443".into()];
    d.sni_rows = vec![("Vision:443".into(), "www.microsoft.com".into())];
    d.user_segments = vec![(
        "Vision:443".into(),
        vec!["alice 1.5G/10G".into(), "bob -".into()],
    )];
    let out = menu_info::render("zh", menu::Theme::plain(), &d);
    assert!(out.contains("[ Xray        ● ]"), "{out}");
    assert!(
        out.contains("IPv4 ● 203.0.113.7 日本 · 东京 · 机房 · 原生"),
        "{out}"
    );
    assert!(out.contains("IPv6 ● 2001:db8::1"), "{out}");
    assert!(
        out.contains("  用户：  Vision:443  alice 1.5G/10G · bob -"),
        "{out}"
    );
    assert!(
        out.contains("  节点：  Vision:443     | SS:8443        | Hy2:443"),
        "{out}"
    );
    assert!(
        out.contains("  SNI：   Vision:443      www.microsoft.com"),
        "{out}"
    );
    // Colored: CYAN label, LBLW value, green/red dots.
    let colored = menu_info::render("zh", menu::Theme::colored(), &d);
    assert!(
        colored.contains("\x1b[38;2;0;170;255m系统：\x1b[0m"),
        "{colored:?}"
    );
    assert!(colored.contains("\x1b[0;32m●\x1b[0m"), "{colored:?}");
    assert!(colored.contains("\x1b[0;31m●\x1b[0m"), "{colored:?}");
}

#[test]
fn panel_collect_empty_root_and_orphan() {
    let root = std::env::temp_dir().join(format!("abox-align-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc/ddr")).unwrap();
    let d = menu_info::collect(&root, "zh");
    assert!(
        d.cells.iter().all(|c| *c == menu_info::CellState::None),
        "{:?}",
        d.cells
    );
    assert!(d.nodes.is_empty() && d.user_segments.is_empty());
    assert!(menu_info::orphan_line(&root, "en").is_none());
    // Orphan evidence: sing-box binary survives, config missing.
    std::fs::create_dir_all(root.join("usr/local/bin")).unwrap();
    std::fs::write(root.join("usr/local/bin/sing-box"), b"x").unwrap();
    let line = menu_info::orphan_line(&root, "en").expect("orphan line");
    assert!(line.contains("orphaned"), "{line}");
    let _ = std::fs::remove_dir_all(&root);
}
