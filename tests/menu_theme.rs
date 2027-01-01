//! Color theme: Bash palette/banner verbatim, auto-plain rules,
//! and plain rendering byte-identical to the pre-theme output.
#[allow(dead_code)]
#[path = "../src/menu.rs"]
mod menu;
#[allow(dead_code)]
#[path = "../src/safe_open.rs"]
mod safe_open;

use menu::theme::{Theme, BLUE, BOLD, CYAN, GRAY, GREEN, LBLW, NC, RED, YELLOW};
use std::io::Write;
use std::process::{Command, Stdio};

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn palette_matches_bash_header() {
    // src/00-header.sh, verbatim.
    assert_eq!(RED, "\x1b[0;31m");
    assert_eq!(GREEN, "\x1b[0;32m");
    assert_eq!(YELLOW, "\x1b[0;33m");
    assert_eq!(BLUE, "\x1b[0;34m");
    assert_eq!(CYAN, "\x1b[38;2;0;170;255m");
    assert_eq!(GRAY, "\x1b[0;37m");
    assert_eq!(LBLW, "\x1b[0;97m");
    assert_eq!(NC, "\x1b[0m");
    assert_eq!(BOLD, "\x1b[1m");
}

#[test]
fn auto_plain_rules() {
    // NO_COLOR present, TERM=dumb, or non-TTY stdout each disable.
    assert!(!Theme::from_env(true, Some("xterm-256color"), true).enabled());
    assert!(!Theme::from_env(false, Some("dumb"), true).enabled());
    assert!(!Theme::from_env(false, Some("xterm-256color"), false).enabled());
    assert!(Theme::from_env(false, Some("xterm-256color"), true).enabled());
    assert!(Theme::from_env(false, None, true).enabled());
    // Plain helpers are the identity, so old text is untouched.
    let t = Theme::plain();
    for s in ["invalid choice", "deploy cancelled", "deploy ok: x", "> "] {
        assert_eq!(t.red(s), s);
        assert_eq!(t.yellow(s), s);
        assert_eq!(t.green(s), s);
        assert_eq!(t.cyan(s), s);
        assert_eq!(t.bold_green(s), s);
        assert_eq!(t.number(17), "17.");
    }
    let c = Theme::colored();
    assert_eq!(c.red("invalid choice"), "\x1b[0;31minvalid choice\x1b[0m");
    assert_eq!(
        c.yellow("deploy cancelled"),
        "\x1b[0;33mdeploy cancelled\x1b[0m"
    );
    assert_eq!(c.green("deploy ok: x"), "\x1b[0;32mdeploy ok: x\x1b[0m");
    assert_eq!(c.cyan("> "), "\x1b[38;2;0;170;255m> \x1b[0m");
    assert_eq!(c.number(17), "\x1b[38;2;0;170;255m17.\x1b[0m");
    assert_eq!(c.bold_green("Toolbox"), "\x1b[1m\x1b[0;32mToolbox\x1b[0m");
    assert_eq!(c.status_dot(Some(true)), "\x1b[0;32m●\x1b[0m");
    assert_eq!(c.status_dot(Some(false)), "\x1b[0;31m●\x1b[0m");
    assert_eq!(c.status_dot(None), "○");
    assert_eq!(Theme::plain().status_dot(Some(true)), "●");
    assert_eq!(
        c.label_value("系统", "Debian"),
        "\x1b[38;2;0;170;255m系统\x1b[0m  \x1b[0;97mDebian\x1b[0m"
    );
    assert_eq!(Theme::plain().label_value("系统", "Debian"), "系统  Debian");
}

#[test]
fn banner_matches_bash_menu_banner() {
    // Byte-for-byte `_menu_banner` (src/08-argo-traffic.sh): CYAN
    // 80-wide ═ rules, gradient FIGlet rows, 9-space pad.
    let rule = "═".repeat(80);
    let expected = format!(
        "\x1b[38;2;0;170;255m{rule}\x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m █████╗       \x1b[38;2;0;95;255m             \x1b[38;2;0;135;215m██████╗      \x1b[38;2;0;135;255m ██████╗      \x1b[38;2;0;175;255m██╗  ██╗\x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m██╔══██╗      \x1b[38;2;0;95;255m             \x1b[38;2;0;135;215m██╔══██╗     \x1b[38;2;0;135;255m██╔═══██╗     \x1b[38;2;0;175;255m╚██╗██╔╝\x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m███████║      \x1b[38;2;0;95;255m             \x1b[38;2;0;135;215m██████╔╝     \x1b[38;2;0;135;255m██║   ██║     \x1b[38;2;0;175;255m ╚███╔╝ \x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m██╔══██║      \x1b[38;2;0;95;255m██████╗      \x1b[38;2;0;135;215m██╔══██╗     \x1b[38;2;0;135;255m██║   ██║     \x1b[38;2;0;175;255m ██╔██╗ \x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m██║  ██║      \x1b[38;2;0;95;255m╚═════╝      \x1b[38;2;0;135;215m██████╔╝     \x1b[38;2;0;135;255m╚██████╔╝     \x1b[38;2;0;175;255m██╔╝╚██╗\x1b[0m\n\
         \x20        \x1b[38;2;0;95;215m╚═╝  ╚═╝      \x1b[38;2;0;95;255m             \x1b[38;2;0;135;215m╚═════╝      \x1b[38;2;0;135;255m ╚═════╝      \x1b[38;2;0;175;255m╚═╝  ╚═╝\x1b[0m\n\
         \x1b[38;2;0;170;255m{rule}\x1b[0m\n"
    );
    assert_eq!(Theme::colored().banner(), expected);
    // Plain banner is the same text with no escapes at all.
    let plain = Theme::plain().banner();
    assert!(!plain.contains('\x1b'), "{plain:?}");
    assert_eq!(plain, strip_ansi(&expected));
    assert_eq!(plain.lines().count(), 8);
}

#[test]
fn plain_render_byte_identical_and_colored_strips_to_it() {
    for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
        for items in [menu::MAIN_ITEMS, menu::TOOLBOX_ITEMS] {
            let plain = menu::render_two_column_lang(items, lang);
            assert!(!plain.contains('\x1b'));
            // Themed-with-plain == old plain render, byte for byte.
            assert_eq!(
                menu::render_two_column_themed(items, lang, Theme::plain()),
                plain
            );
            // Colored layout is the plain layout plus escapes only:
            // same padding, 17|18 and 19|20 rows, 0 alone last (toolbox).
            let colored = menu::render_two_column_themed(items, lang, Theme::colored());
            assert_eq!(strip_ansi(&colored), plain, "lang={lang}");
            let rows: Vec<&str> = plain.lines().collect();
            assert!(rows.iter().any(|r| r.contains("17.") && r.contains("18.")));
            let last = rows.last().unwrap();
            if items.len() == 21 && rows.iter().any(|r| r.contains("20.")) {
                // Toolbox: 19|20 share a row, 0 alone last.
                assert!(rows.iter().any(|r| r.contains("19.") && r.contains("20.")));
                assert!(last.starts_with("0."), "{last}");
            } else {
                // Main menu: 21 items, 0 = exit alone on the last row.
                assert!(last.starts_with("0."), "{last}");
            }
        }
    }
    // Numbers carry CYAN, labels stay uncolored (Bash style).
    let colored = menu::render_two_column_themed(menu::TOOLBOX_ITEMS, "zh", Theme::colored());
    assert!(
        colored.contains("\x1b[38;2;0;170;255m19.\x1b[0m  屏蔽大陆域名与 IP"),
        "{colored:?}"
    );
    assert!(
        colored.contains("\x1b[38;2;0;170;255m0.\x1b[0m  返回主菜单"),
        "{colored:?}"
    );
}

fn run_menu_piped(env: &[(&str, &str)], input: &str) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_abox-rs"));
    cmd.args(["menu", "--lang", "zh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "rc={:?}", out.status);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn piped_menu_is_plain_with_banner_and_old_text() {
    // stdout is a pipe here: theme must auto-disable even with a
    // color TERM, and NO_COLOR / TERM=dumb change nothing more.
    for env in [
        vec![("TERM", "xterm-256color")],
        vec![("TERM", "xterm-256color"), ("NO_COLOR", "")],
        vec![("TERM", "dumb")],
    ] {
        let out = run_menu_piped(&env, "99\n11\n0\n0\n");
        assert!(!out.contains('\x1b'), "escapes leaked: {out:?}");
        // Banner, info panel, semantic main body, localized
        // invalid line, then the toolbox screen.
        assert!(
            out.contains(&menu::render_main_body("zh", Theme::plain())),
            "{out}"
        );
        assert!(out.contains("无效输入: 99"), "{out}");
        assert!(
            out.contains(&menu::render_toolbox_body("zh", Theme::plain())),
            "{out}"
        );
        assert!(out.contains("请输入选项编号："), "{out}");
        assert!(out.contains("请选择 [0-20]："), "{out}");
    }
}
