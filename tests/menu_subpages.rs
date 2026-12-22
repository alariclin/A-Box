//! Menu sub-page layer: every main 12-20 / toolbox 4-19 feature
//! opens its Bash sub-page, 0 returns, no CLI-command hint is
//! printed as a substitute, language choice always persists.
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn root(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let r = std::env::temp_dir().join(format!("abox-subpages-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&r);
    fs::create_dir_all(r.join("etc/ddr")).unwrap();
    r
}

fn run_menu(r: &std::path::Path, input: &str) -> String {
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let mut child = Command::new(bin)
        .args(["menu", "--lang", "zh", "--root", r.to_str().unwrap()])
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
fn main_subpages_open_and_return() {
    // Needles must appear only on the sub-page, never in the
    // parent menu body (ds122: a parent-menu label passes even
    // when the selection does nothing).
    let cases: &[(u32, &str)] = &[
        (12, "查看节点参数"),
        (13, "【部署类】"),
        (14, "升级 A-Box 核心脚本"),
        (15, "应用当前内核支持的 BBR/FQ"),
        (16, "删除单个协议"),
        (17, "设定/修改每月流量上限"),
        (18, "Trojan-Reality (Xray/sing-box)"),
        (19, "简体中文"),
        (20, "全部清场（保留脚本）"),
    ];
    for (n, needle) in cases {
        let r = root(&format!("main{n}"));
        let out = run_menu(&r, &format!("{n}\n0\n0\n"));
        assert!(out.contains(needle), "main {n}: {out}");
        if *n != 13 {
            assert!(out.contains("请选择 [0-"), "main {n} prompt: {out}");
        }
        assert!(!out.contains("abox-rs "), "main {n} CLI hint: {out}");
    }
}

#[test]
fn toolbox_subpages_open_and_return() {
    // Same sub-page-only needle rule as main_subpages above.
    let cases: &[(u32, &str)] = &[
        (4, "检查服务器安不安全、证书还剩几天"),
        (5, "一键部署 WARP 出口"),
        (6, "zram 压缩交换"),
        (7, "应用当前内核支持的 BBR/FQ"),
        (8, "本机 DNS（自动测速 / DoT / DoH / 回滚）"),
        (9, "即将运行本地内置全量 SNI 优选库"),
        (10, "微型主机本地 SNI 优选"),
        (11, "未发现 SNI 优选记录"),
        (12, "没有可修改 SNI 的节点"),
        (13, "将旧版备份安全转换为 manifest v4"),
        (14, "多用户管理"),
        (15, "Wallos 订阅管理"),
        (16, "指定 IP 连接（只让名单里的 IP 连选中的代理端口）"),
        (17, "当前快捷键："),
        (18, "改设置先试10分钟"),
        (19, "开启大陆黑名单"),
    ];
    for (n, needle) in cases {
        let r = root(&format!("tb{n}"));
        let out = run_menu(&r, &format!("11\n{n}\n0\n0\n0\n"));
        assert!(out.contains(needle), "toolbox {n}: {out}");
        assert!(!out.contains("abox-rs "), "toolbox {n} CLI hint: {out}");
    }
}

#[test]
fn second_level_pages_and_language_persist() {
    let r = root("second");
    // Argo + XHTTP second levels, host-network DNS 1-10 page.
    let out = run_menu(&r, "18\n6\n0\n8\n2\n0\n0\n0\n");
    assert!(out.contains("Argo"), "{out}");
    let out = run_menu(&r, "11\n8\n2\n0\n0\n0\n0\n");
    assert!(out.contains("自动实测优选 DNS（明文）"), "{out}");
    assert!(out.contains("DNS 三模式设置（v4/v6/双栈）"), "{out}");
    // Language: pick English, prompt localizes, choice persists.
    let out = run_menu(&r, "19\n3\n0\n0\n");
    assert!(out.contains("Select [0-6]:"), "{out}");
    assert_eq!(
        fs::read_to_string(r.join("etc/ddr/.lang")).unwrap().trim(),
        "en"
    );
}

#[test]
fn menu_json_has_no_r_r_residue() {
    let bin = env!("CARGO_BIN_EXE_abox-rs");
    let out = Command::new(bin).args(["menu", "--json"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("r-R"), "{text}");
    assert!(text.contains("toolbox_items"), "{text}");
}

#[test]
fn invalid_input_echoed_and_page_redraws() {
    let r = root("invalid");
    let out = run_menu(&r, "14\n99\n0\n0\n");
    assert!(out.contains("无效输入: 99"), "{out}");
    // Page title appears at least twice (initial + redraw).
    assert!(out.matches("脚本 OTA").count() >= 2, "{out}");
}
