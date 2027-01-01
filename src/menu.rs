//! Interactive menu data, layout, choice parsing and deploy Q&A
//! validation. main.rs owns the stdin loop and dispatch.
//!
//! Layout law (user-fixed 2026-12-11): numeric items only, no letter
//! numbering; the toolbox is two symmetric columns with the same
//! count on each side, 17/18 follow 16, and 19/0 share the last row
//! (0 = back, always last). Main menu keeps 1..=20 with 0 = exit
//! last.
//!
//! Numbering and labels mirror the Bash menus (main:
//! src/14-selftest-main.sh; toolbox: vps_benchmark_menu in
//! src/12-wallos.sh, incl. the tr_msg labels tb_nsni / tb_shortcut /
//! ssh_key_only_item / cn_block_title from src/15-fusion.sh, which
//! are not in the embedded 02-i18n table). Protocol names are never
//! translated. Label order: zh, zh-tw, en, ja, ru, fa (i18n::LANGS).

/// Color theme: the Bash palette verbatim (src/00-header.sh) plus
/// the `_menu_banner` gradient (src/08-argo-traffic.sh). Coloring
/// is presentation only: with the theme off every helper returns
/// its input unchanged, so plain output stays byte-identical to
/// the pre-theme rendering.
pub mod theme {
    pub const RED: &str = "\x1b[0;31m";
    pub const GREEN: &str = "\x1b[0;32m";
    pub const YELLOW: &str = "\x1b[0;33m";
    #[cfg(test)] // palette completeness; only blue() (test-only) reads it
    pub const BLUE: &str = "\x1b[0;34m";
    /// Bash CYAN is a truecolor electric blue, not ANSI cyan.
    pub const CYAN: &str = "\x1b[38;2;0;170;255m";
    pub const GRAY: &str = "\x1b[0;37m";
    pub const LBLW: &str = "\x1b[0;97m";
    pub const NC: &str = "\x1b[0m";
    pub const BOLD: &str = "\x1b[1m";

    /// Banner gradient segments A/H/B/O/X, left to right.
    const GRADIENT: [&str; 5] = [
        "\x1b[38;2;0;95;215m",
        "\x1b[38;2;0;95;255m",
        "\x1b[38;2;0;135;215m",
        "\x1b[38;2;0;135;255m",
        "\x1b[38;2;0;175;255m",
    ];

    /// FIGlet "ANSI Shadow" rows, segment for segment as Bash
    /// `_menu_banner` prints them (trailing spaces included).
    const BANNER_ROWS: [[&str; 5]; 6] = [
        [
            " █████╗       ",
            "             ",
            "██████╗      ",
            " ██████╗      ",
            "██╗  ██╗",
        ],
        [
            "██╔══██╗      ",
            "             ",
            "██╔══██╗     ",
            "██╔═══██╗     ",
            "╚██╗██╔╝",
        ],
        [
            "███████║      ",
            "             ",
            "██████╔╝     ",
            "██║   ██║     ",
            " ╚███╔╝ ",
        ],
        [
            "██╔══██║      ",
            "██████╗      ",
            "██╔══██╗     ",
            "██║   ██║     ",
            " ██╔██╗ ",
        ],
        [
            "██║  ██║      ",
            "╚═════╝      ",
            "██████╔╝     ",
            "╚██████╔╝     ",
            "██╔╝╚██╗",
        ],
        [
            "╚═╝  ╚═╝      ",
            "             ",
            "╚═════╝      ",
            " ╚═════╝      ",
            "╚═╝  ╚═╝",
        ],
    ];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Theme {
        enabled: bool,
    }

    impl Theme {
        #[cfg(test)] // exercised by tests; detect() is the runtime path
        pub const fn plain() -> Self {
            Theme { enabled: false }
        }

        #[cfg(test)] // exercised by tests; detect() is the runtime path
        pub const fn colored() -> Self {
            Theme { enabled: true }
        }

        /// Pure enable rule, split from the environment so tests
        /// can pin it: NO_COLOR present (any value, incl. empty),
        /// TERM=dumb, or stdout not a TTY all force plain output.
        pub fn from_env(no_color: bool, term: Option<&str>, stdout_is_tty: bool) -> Self {
            Theme {
                enabled: !no_color && term != Some("dumb") && stdout_is_tty,
            }
        }

        pub fn detect() -> Self {
            use std::io::IsTerminal;
            Self::from_env(
                std::env::var_os("NO_COLOR").is_some(),
                std::env::var("TERM").ok().as_deref(),
                std::io::stdout().is_terminal(),
            )
        }

        pub fn enabled(&self) -> bool {
            self.enabled
        }

        /// Wrap `text` in `code`..NC, Bash `${COLOR}text${NC}`
        /// style; identity when disabled.
        pub fn paint(&self, code: &str, text: &str) -> String {
            if self.enabled {
                format!("{code}{text}{NC}")
            } else {
                text.to_string()
            }
        }

        pub fn red(&self, text: &str) -> String {
            self.paint(RED, text)
        }

        pub fn green(&self, text: &str) -> String {
            self.paint(GREEN, text)
        }

        pub fn yellow(&self, text: &str) -> String {
            self.paint(YELLOW, text)
        }

        #[cfg(test)] // palette completeness; Bash uses it outside menus, no Rust caller yet
        pub fn blue(&self, text: &str) -> String {
            self.paint(BLUE, text)
        }

        pub fn cyan(&self, text: &str) -> String {
            self.paint(CYAN, text)
        }

        pub fn gray(&self, text: &str) -> String {
            self.paint(GRAY, text)
        }

        pub fn lblw(&self, text: &str) -> String {
            self.paint(LBLW, text)
        }

        #[cfg(test)] // palette completeness; no Rust caller yet
        pub fn bold(&self, text: &str) -> String {
            self.paint(BOLD, text)
        }

        /// Bash toolbox title: `${BOLD}${GREEN}Toolbox${NC}`.
        pub fn bold_green(&self, text: &str) -> String {
            if self.enabled {
                format!("{BOLD}{GREEN}{text}{NC}")
            } else {
                text.to_string()
            }
        }

        /// Menu number, Bash `${CYAN}1.${NC}`.
        pub fn number(&self, n: u32) -> String {
            self.cyan(&format!("{n}."))
        }

        /// Group/section title, Bash `${CYAN}[ ... ]${NC}`.
        pub fn group_title(&self, text: &str) -> String {
            self.cyan(text)
        }

        /// Separator rule in CYAN (Bash main menu: 80 '─').
        pub fn separator(&self, rule: &str) -> String {
            self.cyan(rule)
        }

        /// Info-panel row: CYAN label, LBLW value, Bash
        /// `  ${CYAN}label：${NC}  ${LBLW}value${NC}` minus the
        /// caller's indent/colon.
        #[cfg(test)] // palette completeness; panel rows inline the colon form
        pub fn label_value(&self, label: &str, value: &str) -> String {
            format!("{}  {}", self.cyan(label), self.lblw(value))
        }

        /// Status dot, Bash `_mi_cell`: green ● running, red ●
        /// stopped, plain ○ unknown/absent.
        pub fn status_dot(&self, running: Option<bool>) -> String {
            match running {
                Some(true) => self.green("●"),
                Some(false) => self.red("●"),
                None => "○".to_string(),
            }
        }

        /// The A-BOX banner, byte-for-byte Bash `_menu_banner`
        /// when colored (CYAN ═ rules, gradient FIGlet rows,
        /// 9-space pad); the same text without escapes when plain.
        pub fn banner(&self) -> String {
            let rule = "═".repeat(80);
            let mut out = String::new();
            out.push_str(&self.cyan(&rule));
            out.push('\n');
            for row in BANNER_ROWS {
                out.push_str("         ");
                for (seg, code) in row.iter().zip(GRADIENT) {
                    if self.enabled {
                        out.push_str(code);
                    }
                    out.push_str(seg);
                }
                if self.enabled {
                    out.push_str(NC);
                }
                out.push('\n');
            }
            out.push_str(&self.cyan(&rule));
            out.push('\n');
            out
        }
    }
}

pub use theme::Theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub n: u32,
    /// English label (== labels[2]); kept for --json consumers.
    pub label: &'static str,
    /// Stable action id the dispatcher switches on (never shown).
    pub action: &'static str,
    /// [zh, zh-tw, en, ja, ru, fa]
    pub labels: [&'static str; 6],
}

impl MenuItem {
    pub fn label_for(&self, lang: &str) -> &'static str {
        self.labels[lang_idx(lang)]
    }
}

const fn item(n: u32, action: &'static str, labels: [&'static str; 6]) -> MenuItem {
    MenuItem {
        n,
        label: labels[2],
        action,
        labels,
    }
}

/// Same label in every language (protocol names stay English).
const fn same(s: &'static str) -> [&'static str; 6] {
    [s; 6]
}

pub const MAIN_ITEMS: &[MenuItem] = &[
    // 1..=10 labels verbatim Bash main_loop (14-selftest-main.sh):
    // no (Xray) suffix (the group title carries the core), 4/5/10
    // localized in full, ja uses fullwidth parens.
    item(1, "deploy:xray:VISION", same("VLESS-Vision-Reality")),
    item(2, "deploy:xray:VLESS_SS", same("VLESS + SS-2022")),
    item(3, "deploy:xray:SS", same("Shadowsocks-2022")),
    item(
        4,
        "deploy:hysteria:HY2",
        [
            "Hysteria 2 (官方)",
            "Hysteria 2 (官方)",
            "Hysteria 2 (Official)",
            "Hysteria 2（公式）",
            "Hysteria 2 (официальный)",
            "Hysteria 2 (رسمی)",
        ],
    ),
    item(
        5,
        "deploy:xray:ALL",
        [
            "全协议三合一 (Xray+Hy2)",
            "全協議三合一 (Xray+Hy2)",
            "All protocols: 3-in-1 (Xray+Hy2)",
            "全プロトコル・3-in-1（Xray+Hy2）",
            "Все протоколы: 3 в 1 (Xray+Hy2)",
            "همهٔ پروتکل‌ها، ۳ در ۱ (Xray+Hy2)",
        ],
    ),
    item(6, "deploy:sing-box:VISION", same("VLESS-Vision-Reality")),
    item(7, "deploy:sing-box:VLESS_SS", same("VLESS + SS-2022")),
    item(8, "deploy:sing-box:SS", same("Shadowsocks-2022")),
    item(
        9,
        "deploy:sing-box:HY2",
        [
            "Hysteria 2 (sing-box)",
            "Hysteria 2 (sing-box)",
            "Hysteria 2 (sing-box)",
            "Hysteria 2（sing-box）",
            "Hysteria 2 (sing-box)",
            "Hysteria 2 (sing-box)",
        ],
    ),
    item(
        10,
        "deploy:sing-box:ALL",
        [
            "全协议三合一 (sing-box)",
            "全協議三合一 (sing-box)",
            "All protocols: 3-in-1 (sing-box)",
            "全プロトコル・3-in-1（sing-box）",
            "Все протоколы: 3 в 1 (sing-box)",
            "همهٔ پروتکل‌ها، ۳ در ۱ (sing-box)",
        ],
    ),
    item(
        11,
        "toolbox",
        [
            "综合工具箱",
            "綜合工具箱",
            "Toolbox",
            "総合ツールボックス",
            "Панель инструментов",
            "جعبه ابزار",
        ],
    ),
    item(
        12,
        "subscription",
        [
            "查看节点配置与参数",
            "查看節點配置與參數",
            "View Node Configs & Links",
            "ノード設定と情報の表示",
            "Просмотр параметров узлов",
            "مشاهده تنظیمات و پیوند گره‌ها",
        ],
    ),
    item(
        13,
        "help",
        [
            "使用帮助与说明书",
            "使用幫助與說明書",
            "User Guide & Manual",
            "ヘルプとマニュアル",
            "Справка и руководство",
            "راهنمای استفاده",
        ],
    ),
    item(
        14,
        "ota",
        [
            "核心与脚本升级 (OTA)",
            "核心與腳本升級 (OTA)",
            "Update Core & Script (OTA)",
            "コアとスクリプト更新 (OTA)",
            "Обновить ядра и скрипт (OTA)",
            "به‌روزرسانی هسته و اسکریپت (OTA)",
        ],
    ),
    item(
        15,
        "optimize",
        [
            "VPS 一键优化",
            "VPS 一鍵優化",
            "VPS Optimization",
            "VPS 最適化",
            "Оптимизация VPS",
            "بهینه‌سازی VPS",
        ],
    ),
    item(
        16,
        "reset",
        [
            "清空节点与重置环境",
            "清空節點與重置環境",
            "Wipe Nodes & Reset Env",
            "全ノード削除と環境初期化",
            "Сброс узлов и окружения",
            "پاکسازی گره‌ها و بازنشانی محیط",
        ],
    ),
    item(
        17,
        "traffic",
        [
            "流量管控与额度限制",
            "流量管控與額度限制",
            "Monthly Traffic Quota",
            "月間通信量制限と管理",
            "Лимит месячного трафика",
            "مدیریت و محدودیت ترافیک",
        ],
    ),
    item(
        18,
        "more-protocols",
        [
            "更多协议",
            "更多協議",
            "More Protocols",
            "追加のプロトコル",
            "Ещё протоколы",
            "پروتکل‌های بیشتر",
        ],
    ),
    item(
        19,
        "language",
        [
            "多语言设置 / Language",
            "多語言設置 / Language",
            "Language / 语言设置",
            "言語設定 / Language",
            "Язык / Language",
            "تنظیم زبان / Language",
        ],
    ),
    item(
        20,
        "uninstall",
        [
            "彻底卸载脚本与核心",
            "徹底卸載腳本與核心",
            "Uninstall Script & Cores",
            "スクリプトとコアの完全削除",
            "Полностью удалить A-Box",
            "حذف کامل اسکریپت و هسته",
        ],
    ),
    item(
        0,
        "exit",
        [
            "退出脚本",
            "退出指令碼",
            "Exit",
            "スクリプトを終了します",
            "Выход",
            "خروج",
        ],
    ),
];

/// Toolbox numbering == Bash vps_benchmark_menu (12-wallos.sh):
/// 1 A-Check, 2 benchmark, 3 IP quality, 4 diagnostics, 5 WARP,
/// 6 Swap, 7 optimize, 8 host network, 9/10/11 SNI, 12 node SNI,
/// 13 backup, 14 multi-user, 15 Wallos, 16 specified-IP,
/// 17 shortcut, 18 SSH key-only, 19 mainland block,
/// 20 A-UI panel (pairs with 19, 0 alone last: symmetry kept).
pub const TOOLBOX_ITEMS: &[MenuItem] = &[
    item(
        1,
        "acheck",
        [
            "A-Check IP 纯净度检测",
            "A-Check IP 純淨度檢測",
            "A-Check IP reputation check",
            "A-Check IP 品質チェック",
            "A-Check: проверка IP",
            "بررسی IP با A-Check",
        ],
    ),
    item(
        2,
        "benchmark",
        [
            "系统性能与下载测速",
            "系統性能與下載測速",
            "System benchmark & download speed",
            "システムベンチマークと速度測定",
            "Тест системы и скорости",
            "تست سیستم و سرعت دانلود",
        ],
    ),
    item(
        3,
        "ip-quality",
        [
            "IP 质量/流媒体解锁/回程测试",
            "IP 質量/流媒體解鎖/回程測試",
            "IP quality / streaming / route test",
            "IP品質/ストリーミング/ルートテスト",
            "Качество IP / стриминг / маршрут",
            "کیفیت IP / استریم / مسیر",
        ],
    ),
    item(
        4,
        "diagnostics",
        [
            "导出脱敏诊断包",
            "導出脫敏診斷包",
            "Export redacted diagnostics",
            "匿名化診断パッケージのエクスポート",
            "Экспорт обезличенной диагностики",
            "خروجی تشخیص بدون اطلاعات حساس",
        ],
    ),
    item(
        5,
        "warp",
        [
            "WARP 与分流管理",
            "WARP 與分流管理",
            "WARP & split-routing",
            "WARP と振り分け管理",
            "WARP и разделение трафика",
            "مدیریت WARP و تفکیک ترافیک",
        ],
    ),
    item(
        6,
        "swap",
        [
            "Swap / zram 交换",
            "Swap / zram 交換",
            "Swap / zram",
            "Swap / zram",
            "Swap / zram",
            "Swap / zram",
        ],
    ),
    item(
        7,
        "optimize",
        [
            "VPS 一键优化",
            "VPS 一鍵優化",
            "VPS one-click optimization",
            "VPS ワンクリック最適化",
            "Оптимизация VPS",
            "بهینه‌سازی تک‌کلیکی VPS",
        ],
    ),
    item(
        8,
        "host-network",
        [
            "IP / DNS / 时区 / 下载源设置",
            "IP / DNS / 時區 / 下載源設置",
            "IP / DNS / timezone / source",
            "IP / DNS / タイムゾーン / ソース設定",
            "IP / DNS / часовой пояс / источники",
            "تنظیم IP/DNS/منطقه زمانی/منبع دانلود",
        ],
    ),
    item(
        9,
        "sni-local",
        [
            "本地 SNI 优选",
            "本地 SNI 優選",
            "Local SNI selection",
            "ローカル SNI 最適化",
            "Подбор SNI",
            "بهینه‌سازی SNI محلی",
        ],
    ),
    item(
        10,
        "sni-mini",
        [
            "微型主机 SNI 优选",
            "微型主機 SNI 優選",
            "Mini-host SNI selection",
            "ミニホスト SNI 最適化",
            "Подбор SNI (мини-хост)",
            "بهینه‌سازی SNI مینی‌هاست",
        ],
    ),
    item(
        11,
        "sni-records",
        [
            "SNI 优选记录",
            "SNI 優選記錄",
            "SNI selection records",
            "SNI 最適化記録",
            "Записи подбора SNI",
            "سوابق بهینه‌سازی SNI",
        ],
    ),
    item(
        12,
        "node-sni",
        [
            "修改节点 SNI",
            "修改節點 SNI",
            "Change node SNI",
            "ノードの SNI を変更",
            "Изменить SNI узла",
            "تغییر SNI گره",
        ],
    ),
    item(
        13,
        "backup",
        [
            "配置备份 / 恢复",
            "配置備份 / 恢復",
            "Backup / restore configuration",
            "設定のバックアップ/復元",
            "Резервная копия/восстановление",
            "پشتیبان‌گیری / بازیابی",
        ],
    ),
    item(
        14,
        "users",
        [
            "多用户 / 订阅链接导出",
            "多用戶 / 訂閱連結導出",
            "Users / subscription export",
            "ユーザー管理 / 購読出力",
            "Пользователи / экспорт подписки",
            "کاربران / خروجی لینک اشتراک",
        ],
    ),
    item(
        15,
        "wallos",
        [
            "Wallos 安装 / 升级 / 备份",
            "Wallos 安裝 / 升級 / 備份",
            "Wallos install/update/backup",
            "Wallos 導入/更新/バックアップ",
            "Wallos: установка/обновление/бэкап",
            "نصب/به‌روزرسانی/پشتیبان Wallos",
        ],
    ),
    item(
        16,
        "specified-ip",
        [
            "指定 IP 连接（只让名单 IP 连）",
            "指定 IP 連接（只讓名單 IP 連）",
            "Specified-IP access only",
            "指定IP接続（リストのみ）",
            "Доступ только с указанных IP",
            "اتصال فقط از IPهای مشخص",
        ],
    ),
    item(
        17,
        "shortcut",
        [
            "自定义快捷键",
            "自訂快捷鍵",
            "Custom shortcut",
            "カスタムショートカット",
            "Свой ярлык",
            "میانبر دلخواه",
        ],
    ),
    item(
        18,
        "ssh-key-only",
        [
            "SSH 只用密钥登录（关密码）",
            "SSH 只用金鑰登入（關密碼）",
            "SSH key-only login",
            "SSHキーのみログイン",
            "Вход по SSH-ключу, без пароля",
            "ورود فقط با کلید SSH",
        ],
    ),
    item(
        19,
        "cn-block",
        [
            "屏蔽大陆域名与 IP",
            "屏蔽大陸域名與 IP",
            "Block mainland domains & IPs",
            "中国本土ドメインとIPをブロック",
            "Блокировка доменов и IP материкового Китая",
            "مسدودسازی دامنه و IP سرزمین اصلی",
        ],
    ),
    item(
        20,
        "a-ui",
        [
            "A-UI 网页管理面板（只读）",
            "A-UI 網頁管理面板（唯讀）",
            "A-UI web panel (read-only)",
            "A-UI Webパネル（読み取り専用）",
            "Веб-панель A-UI (только чтение)",
            "پنل وب A-UI (فقط خواندنی)",
        ],
    ),
    item(
        0,
        "back",
        [
            "返回主菜单",
            "返回主選單",
            "Back",
            "メインメニューに戻る",
            "Назад",
            "بازگشت",
        ],
    ),
];

pub fn find(items: &[MenuItem], n: u32) -> Option<&MenuItem> {
    items.iter().find(|i| i.n == n)
}

/// Parse one menu line: trimmed unsigned number only. Letters,
/// signs, empty and out-of-menu numbers are all invalid (numeric
/// layout law; a stray "P"/"E" must never dispatch).
/// Bash normalize_fa_ar_digits (11-dns-backup.sh): Persian
/// (۰-۹) and Arabic-Indic (٠-٩) digits become ASCII before any
/// numeric match; everything else passes through unchanged.
pub fn normalize_digits(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '۰'..='۹' => char::from_digit(c as u32 - '۰' as u32, 10)
                .expect("range arm bounds digit to 0..=9"),
            '٠'..='٩' => char::from_digit(c as u32 - '٠' as u32, 10)
                .expect("range arm bounds digit to 0..=9"),
            _ => c,
        })
        .collect()
}

pub fn parse_choice<'a>(items: &'a [MenuItem], line: &str) -> Option<&'a MenuItem> {
    let normalized = normalize_digits(line);
    let t = normalized.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = t.parse().ok()?;
    find(items, n)
}

/// Two-column symmetric rendering in `lang`: entries in order, left
/// then right per row, so (17,18)/(19,20) are rows and 0 is the
/// last. No trailing pad on the right cell.
fn display_width(s: &str) -> usize {
    // CJK wide chars occupy 2 terminal cells; combining marks 0.
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if (0x1100..=0x115f).contains(&cp)
                || (0x2e80..=0xa4cf).contains(&cp)
                || (0xac00..=0xd7a3).contains(&cp)
                || (0xf900..=0xfaff).contains(&cp)
                || (0xfe30..=0xfe6f).contains(&cp)
                || (0xff00..=0xff60).contains(&cp)
                || (0x20000..=0x3fffd).contains(&cp)
            {
                2
            } else if (0x300..=0x36f).contains(&cp)
                // Arabic combining marks (Mn), incl. U+0654 in fa
                // همهٔ; split around the So/Lm neighbours in
                // 06D6..=06ED (06DE/06E5/06E6/06E9 stay 1 cell).
                || (0x0610..=0x061a).contains(&cp)
                || (0x064b..=0x065f).contains(&cp)
                || cp == 0x0670
                || (0x06d6..=0x06dc).contains(&cp)
                || (0x06df..=0x06e4).contains(&cp)
                || (0x06e7..=0x06e8).contains(&cp)
                || (0x06ea..=0x06ed).contains(&cp)
                || matches!(
                    cp,
                    0x200c | 0x200d | 0x200e | 0x200f | 0x061c | 0x2066..=0x2069
                )
            {
                0
            } else {
                1
            }
        })
        .sum()
}

pub(crate) fn display_width_pub(s: &str) -> usize {
    display_width(s)
}

/// Wrap each maximal Latin/digit run in U+2066 LRI .. U+2069 PDI
/// so a terminal's bidi algorithm cannot reorder protocol names,
/// domains or numbers inside Persian (RTL) menu text. Joiners
/// (`.`, `-`, `_`, `/`, `+`, `:`) and single spaces between two
/// LTR tokens stay inside the run ("Hysteria 2", "Xray+Hy2",
/// "cdn.example.invalid:2083"); surrounding punctuation stays
/// outside. No-op when the text has no LTR run. Rendering only:
/// stored labels and --json output are untouched, and
/// display_width counts the isolates as zero cells.
pub(crate) fn bidi_isolate_ltr(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let ltr = |c: char| c.is_ascii_alphanumeric();
    let joiner = |c: char| matches!(c, '.' | '-' | '_' | '/' | '+' | ':' | ' ');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if !ltr(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        // Extend over LTR chars and joiners that are followed by
        // another LTR char (so a trailing ". " stays outside).
        let mut j = i;
        loop {
            if j < chars.len()
                && (ltr(chars[j]) || (joiner(chars[j]) && j + 1 < chars.len() && ltr(chars[j + 1])))
            {
                j += 1;
            } else if j + 3 < chars.len()
                && chars[j] == ' '
                && matches!(chars[j + 1], '+' | '/')
                && chars[j + 2] == ' '
                && ltr(chars[j + 3])
            {
                // "VLESS + SS-2022": spaced operator between tokens.
                j += 3;
            } else {
                break;
            }
        }
        out.push('\u{2066}');
        out.extend(&chars[i..j]);
        out.push('\u{2069}');
        i = j;
    }
    out
}

/// Label as rendered: fa gets bidi-isolated LTR fragments, every
/// other language is byte-identical to the stored label.
fn label_render(item: &MenuItem, lang: &str) -> String {
    if lang == "fa" {
        bidi_isolate_ltr(item.label_for(lang))
    } else {
        item.label_for(lang).to_string()
    }
}

#[cfg(test)] // layout reference; semantic renderers are the runtime path
pub fn render_two_column_lang(items: &[MenuItem], lang: &str) -> String {
    render_two_column_themed(items, lang, Theme::plain())
}

/// Same layout as `render_two_column_lang` with the item numbers
/// in CYAN (Bash `${CYAN}1.${NC} label`); padding is computed on
/// the plain cell, so stripping escapes yields the plain render
/// byte-for-byte and 17|18 / 19|20 stay on their rows, 0 alone last.
#[cfg(test)] // layout reference; semantic renderers are the runtime path
pub fn render_two_column_themed(items: &[MenuItem], lang: &str, theme: Theme) -> String {
    let plain_cell = |i: &MenuItem| format!("{}.  {}", i.n, i.label_for(lang));
    let cell = |i: &MenuItem| {
        if theme.enabled() {
            format!("{}  {}", theme.number(i.n), i.label_for(lang))
        } else {
            plain_cell(i)
        }
    };
    let width = items
        .iter()
        .step_by(2)
        .map(|i| display_width(&plain_cell(i)))
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for pair in items.chunks(2) {
        if pair.len() == 2 {
            let pad = width - display_width(&plain_cell(&pair[0])) + 2;
            out.push_str(&cell(&pair[0]));
            out.push_str(&" ".repeat(pad));
            out.push_str(&cell(&pair[1]));
        } else {
            out.push_str(&cell(&pair[0]));
        }
        out.push('\n');
    }
    out
}

/// Rows as number pairs (sequential; semantic rows are
/// main_rows/toolbox_rows). Exercised by tests.
#[cfg(test)]
pub fn rows(items: &[MenuItem]) -> Vec<Vec<u32>> {
    items
        .chunks(2)
        .map(|c| c.iter().map(|i| i.n).collect())
        .collect()
}

/// "deploy:<core>:<mode>" -> (core, mode).
pub fn deploy_preset(action: &str) -> Option<(&str, &str)> {
    let mut parts = action.split(':');
    if parts.next()? != "deploy" {
        return None;
    }
    let (core, mode) = (parts.next()?, parts.next()?);
    // B-C37: exact segment count, non-empty core/mode.
    if parts.next().is_some() || core.is_empty() || mode.is_empty() {
        return None;
    }
    Some((core, mode))
}

// ------------------------------------------------- semantic menus
//
// Bash layout verbatim: the columns are semantic, not sequential.
// Main (14-selftest-main.sh main_loop): group titles, (1,6)..(5,10),
// ─×80, group titles, (11,16)..(15,20), ─×80, 0 alone
// ─×80 (the last rule is printed after the case, before the
// prompt). Right column starts at display column 40.
// Toolbox (12-wallos.sh vps_benchmark_menu): =×70, localized title
// BOLD+GREEN, group titles (right column 42), (1,5)..(4,8), blank,
// group titles, (9,13)..(12,16), blank, (17,18), (19,20), 0 alone; item
// right column 44; the number column is uniformly right-aligned
// to width 2 in both columns (single digits carry one leading
// space, 17/18/19 none) so 17|18 and 19|20 stay symmetric — Bash
// printed an extra leading space before 17/18, fixed 2026-12-11
// at the user's request.
// Numbering: `${CYAN}N.${NC}` + two spaces, except main 10. which
// Bash prints with one space ("10. All protocols...").

pub(crate) fn lang_idx(lang: &str) -> usize {
    match lang {
        "zh-tw" => 1,
        "en" => 2,
        "ja" => 3,
        "ru" => 4,
        "fa" => 5,
        _ => 0,
    }
}

/// [zh, zh-tw, en, ja, ru, fa] x [xray, sing-box, tools, ops]
pub const MAIN_GROUPS: [[&str; 4]; 6] = [
    [
        "[ Xray-core 部署 ]",
        "[ sing-box 部署 ]",
        "[ 工具与系统 ]",
        "[ 运维与策略 ]",
    ],
    [
        "[ Xray-core 部署 ]",
        "[ sing-box 部署 ]",
        "[ 工具與系統 ]",
        "[ 運維與策略 ]",
    ],
    [
        "[ Xray-core Deployment ]",
        "[ sing-box Deployment ]",
        "[ Tools & System ]",
        "[ Ops & Policy ]",
    ],
    [
        "[ Xray-core デプロイ ]",
        "[ sing-box デプロイ ]",
        "[ ツールとシステム ]",
        "[ 運用とポリシー ]",
    ],
    [
        "[ Развёртывание Xray ]",
        "[ Развёртывание sing-box ]",
        "[ Инструменты и система ]",
        "[ Управление и политики ]",
    ],
    [
        "[ نصب Xray ]",
        "[ نصب sing-box ]",
        "[ ابزارها و سیستم ]",
        "[ عملیات و سیاست‌ها ]",
    ],
];

/// Toolbox title per language (BOLD+GREEN).
pub const TOOLBOX_TITLE: [&str; 6] = [
    "综合工具箱",
    "綜合工具箱",
    "Toolbox",
    "ツールボックス",
    "Инструменты",
    "جعبه ابزار",
];

/// [zh, zh-tw, en, ja, ru, fa] x [test, tuning, sni, config]
pub const TOOLBOX_GROUPS: [[&str; 4]; 6] = [
    [
        "[ 测试诊断 ]",
        "[ 系统优化 ]",
        "[ SNI 优选 ]",
        "[ 配置管理 ]",
    ],
    [
        "[ 測試診斷 ]",
        "[ 系統優化 ]",
        "[ SNI 優選 ]",
        "[ 配置管理 ]",
    ],
    [
        "[ Test & Diagnostics ]",
        "[ System Tuning ]",
        "[ SNI Optimization ]",
        "[ Config Management ]",
    ],
    [
        "[ テストと診断 ]",
        "[ システム最適化 ]",
        "[ SNI 最適化 ]",
        "[ 構成管理 ]",
    ],
    [
        "[ Тесты и диагностика ]",
        "[ Оптимизация системы ]",
        "[ Подбор SNI ]",
        "[ Управление конфигурацией ]",
    ],
    [
        "[ تست و عیب‌یابی ]",
        "[ بهینه‌سازی سیستم ]",
        "[ بهینه‌سازی SNI ]",
        "[ مدیریت پیکربندی ]",
    ],
];

/// Toolbox prompt per language (vps_benchmark_menu select_prompt).
pub const TOOLBOX_PROMPT: [&str; 6] = [
    "请选择 [0-20]：",
    "請選擇 [0-20]：",
    "Select [0-20]: ",
    "選択してください [0-20]: ",
    "Выберите [0–20]: ",
    "انتخاب \u{2067}[۰ تا ۲۰]\u{2069}: ",
];

pub fn toolbox_prompt(lang: &str) -> &'static str {
    TOOLBOX_PROMPT[lang_idx(lang)]
}

fn cell_plain(item: &MenuItem, lang: &str, lead: &str, spaces: usize) -> String {
    format!(
        "{lead}{}.{}{}",
        item.n,
        " ".repeat(spaces),
        label_render(item, lang)
    )
}

fn cell_themed(item: &MenuItem, lang: &str, lead: &str, spaces: usize, theme: Theme) -> String {
    if theme.enabled() {
        format!(
            "{lead}{}{}{}",
            theme.number(item.n),
            " ".repeat(spaces),
            label_render(item, lang)
        )
    } else {
        cell_plain(item, lang, lead, spaces)
    }
}

/// One semantic row: left cell padded so the right cell starts at
/// display column `col` (at least two spaces between cells, as in
/// Bash where an over-wide left label still keeps its gap).
#[allow(clippy::too_many_arguments)]
fn semantic_row(
    items: &[MenuItem],
    lang: &str,
    left: u32,
    right: u32,
    col: usize,
    lead: &dyn Fn(u32) -> &'static str,
    spaces: &dyn Fn(u32) -> usize,
    theme: Theme,
) -> String {
    let l = items.iter().find(|i| i.n == left).expect("menu item");
    let r = items.iter().find(|i| i.n == right).expect("menu item");
    let plain_left = cell_plain(l, lang, lead(left), spaces(left));
    let pad = col.saturating_sub(display_width(&plain_left)).max(2);
    format!(
        "{}{}{}\n",
        cell_themed(l, lang, lead(left), spaces(left), theme),
        " ".repeat(pad),
        cell_themed(r, lang, lead(right), spaces(right), theme)
    )
}

fn group_row(lang: &str, left: &str, right: &str, col: usize, theme: Theme) -> String {
    let (left, right) = if lang == "fa" {
        (bidi_isolate_ltr(left), bidi_isolate_ltr(right))
    } else {
        (left.to_string(), right.to_string())
    };
    let pad = col.saturating_sub(display_width(&left)).max(2);
    // Bash wraps each title in its own CYAN..NC; the pad sits
    // between the two escapes.
    format!(
        "{}{}{}\n",
        theme.group_title(&left),
        " ".repeat(pad),
        theme.group_title(&right)
    )
}

fn main_lead(_n: u32) -> &'static str {
    ""
}
fn main_spaces(n: u32) -> usize {
    if n == 10 {
        1
    } else {
        2
    }
}
fn toolbox_lead(n: u32) -> &'static str {
    // Number column is uniformly right-aligned to width 2 in both
    // columns: single digits carry one leading space, two digits
    // (incl. 17/18/19/20) carry none, so 17|18 and 19|20 line up.
    if n < 10 {
        " "
    } else {
        ""
    }
}
fn toolbox_spaces(_n: u32) -> usize {
    2
}

/// Main-menu body below the info panel: group titles, semantic
/// rows, rules, 0, final rule. `orphan` is the optional
/// singbox_orphan_banner_report line, printed (YELLOW) between the
/// banner and the panel in Bash; here the caller prints banner +
/// orphan, then panel, then this body — see render_main_screen.
pub fn render_main_body(lang: &str, theme: Theme) -> String {
    let g = &MAIN_GROUPS[lang_idx(lang)];
    let rule = theme.separator(&"─".repeat(80));
    let mut out = String::new();
    out.push_str(&group_row(lang, g[0], g[1], 40, theme));
    for (l, r) in [(1, 6), (2, 7), (3, 8), (4, 9), (5, 10)] {
        out.push_str(&semantic_row(
            MAIN_ITEMS,
            lang,
            l,
            r,
            40,
            &main_lead,
            &main_spaces,
            theme,
        ));
    }
    out.push_str(&rule);
    out.push('\n');
    out.push_str(&group_row(lang, g[2], g[3], 40, theme));
    for (l, r) in [(11, 16), (12, 17), (13, 18), (14, 19), (15, 20)] {
        out.push_str(&semantic_row(
            MAIN_ITEMS,
            lang,
            l,
            r,
            40,
            &main_lead,
            &main_spaces,
            theme,
        ));
    }
    out.push_str(&rule);
    out.push('\n');
    let exit = MAIN_ITEMS.iter().find(|i| i.n == 0).expect("exit item");
    out.push_str(&cell_themed(exit, lang, "", 2, theme));
    out.push('\n');
    // No r/R one-click Reality row: removed 2026-12-11 at the
    // user's request (item 1 covers the same deploy).
    out.push_str(&rule);
    out.push('\n');
    out
}

/// Full main screen: banner, optional orphan line, info panel,
/// menu body. Bash order: clear, _menu_banner,
/// singbox_orphan_banner_report, _menu_info_display, items, rule,
/// prompt. The panel itself ends with its ═×80 frame.
pub fn render_main_screen(lang: &str, theme: Theme, orphan: Option<&str>, panel: &str) -> String {
    let mut out = theme.banner();
    if let Some(line) = orphan {
        out.push_str(&theme.yellow(line));
        out.push('\n');
    }
    out.push_str(panel);
    out.push_str(&render_main_body(lang, theme));
    out
}

/// Toolbox screen: =×70, BOLD+GREEN localized title, group titles
/// (right column 42), semantic rows (right column 44), blank lines
/// after the (4,8) and (12,16) rows.
pub fn render_toolbox_body(lang: &str, theme: Theme) -> String {
    let g = &TOOLBOX_GROUPS[lang_idx(lang)];
    let mut out = String::new();
    out.push_str(&theme.separator(&"=".repeat(70)));
    out.push('\n');
    out.push_str(&theme.bold_green(TOOLBOX_TITLE[lang_idx(lang)]));
    out.push('\n');
    out.push_str(&group_row(lang, g[0], g[1], 42, theme));
    for (l, r) in [(1, 5), (2, 6), (3, 7), (4, 8)] {
        out.push_str(&semantic_row(
            TOOLBOX_ITEMS,
            lang,
            l,
            r,
            44,
            &toolbox_lead,
            &toolbox_spaces,
            theme,
        ));
    }
    out.push('\n');
    out.push_str(&group_row(lang, g[2], g[3], 42, theme));
    for (l, r) in [(9, 13), (10, 14), (11, 15), (12, 16)] {
        out.push_str(&semantic_row(
            TOOLBOX_ITEMS,
            lang,
            l,
            r,
            44,
            &toolbox_lead,
            &toolbox_spaces,
            theme,
        ));
    }
    out.push('\n');
    for (l, r) in [(17, 18), (19, 20)] {
        out.push_str(&semantic_row(
            TOOLBOX_ITEMS,
            lang,
            l,
            r,
            44,
            &toolbox_lead,
            &toolbox_spaces,
            theme,
        ));
    }
    let back = TOOLBOX_ITEMS.iter().find(|i| i.n == 0).expect("menu item");
    out.push_str(&cell_themed(
        back,
        lang,
        toolbox_lead(0),
        toolbox_spaces(0),
        theme,
    ));
    out.push('\n');
    out
}

/// Semantic rows for --json consumers and layout tests.
pub fn main_rows() -> Vec<Vec<u32>> {
    vec![
        vec![1, 6],
        vec![2, 7],
        vec![3, 8],
        vec![4, 9],
        vec![5, 10],
        vec![11, 16],
        vec![12, 17],
        vec![13, 18],
        vec![14, 19],
        vec![15, 20],
        vec![0],
    ]
}

pub fn toolbox_rows() -> Vec<Vec<u32>> {
    vec![
        vec![1, 5],
        vec![2, 6],
        vec![3, 7],
        vec![4, 8],
        vec![9, 13],
        vec![10, 14],
        vec![11, 15],
        vec![12, 16],
        vec![17, 18],
        vec![19, 20],
        vec![0],
    ]
}

// ------------------------------------------------------- deploy Q&A

/// Answers collected by the main-menu deploy Q&A. Empty password =
/// reuse the saved secret or auto-generate (deploy-stack default).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeployAnswers {
    pub server: String,
    pub vless_port: u16,
    pub xhttp_port: u16,
    pub ss_port: u16,
    pub hy2_port: u16,
    /// Explicit xray API port (--api-port); None = default /
    /// preserve existing / auto-avoid on live conflict.
    pub api_port: Option<u16>,
    pub sni: String,
    /// User typed this SNI explicitly: Reality verification must
    /// never auto-replace it (Bash FAIL-1). Default/accepted = auto.
    pub sni_explicit: bool,
    pub hy2_domain: String,
    /// Client-perspective Hy2 bandwidth caps (Mbps). None =
    /// preserve existing .env value / spec default (100/1000);
    /// the menu Q&A always sets Some after prompting.
    pub hy2_up_mbps: Option<u32>,
    pub hy2_down_mbps: Option<u32>,
    pub acme_type: String,
    pub acme_provider: String,
    pub acme_token: String,
    pub password: String,
}

impl DeployAnswers {
    pub fn defaults() -> Self {
        DeployAnswers {
            server: String::new(),
            vless_port: 443,
            xhttp_port: 2053,
            ss_port: 8443,
            hy2_port: 443,
            api_port: None,
            sni: "www.microsoft.com".to_string(),
            sni_explicit: false,
            hy2_domain: String::new(),
            hy2_up_mbps: None,
            hy2_down_mbps: None,
            acme_type: String::new(),
            acme_provider: String::new(),
            acme_token: String::new(),
            password: String::new(),
        }
    }
}

/// Which prompts a mode needs: (vless, ss, hy2 ports, sni, password).
pub fn deploy_prompts(mode: &str) -> (bool, bool, bool, bool, bool) {
    match mode {
        "VISION" => (true, false, false, true, false),
        // XHTTP-Reality: xhttp port (asked separately) + SNI only.
        "XHTTP" => (false, false, false, true, false),
        "VLESS_SS" => (true, true, false, true, true),
        "SS" => (false, true, false, false, true),
        "HY2" => (false, false, true, false, true),
        _ => (true, true, true, true, true), // ALL
    }
}

/// Empty = default; else a plain 1..=65535 port.
pub fn parse_port(line: &str, default: u16) -> Result<u16, String> {
    // B-C37: normalize Persian/Arabic-Indic digits like menu choice.
    let normalized: String = line
        .chars()
        .map(|c| match c {
            '\u{06f0}'..='\u{06f9}' => char::from_u32('0' as u32 + c as u32 - 0x06f0).unwrap(),
            '\u{0660}'..='\u{0669}' => char::from_u32('0' as u32 + c as u32 - 0x0660).unwrap(),
            _ => c,
        })
        .collect();
    let t = normalized.trim();
    if t.is_empty() {
        // L7: a 0 default is a caller bug, not a valid port.
        if default == 0 {
            return Err("port default must be 1-65535".to_string());
        }
        return Ok(default);
    }
    if !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("port must be a number 1-65535: {t}"));
    }
    match t.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
        _ => Err(format!("port must be 1-65535: {t}")),
    }
}

/// Empty = default; else a plain integer 1..=100000 (Mbps).
/// Persian/Arabic-Indic digits normalized like parse_port.
pub fn parse_mbps(line: &str, default: u32) -> Result<u32, String> {
    let normalized: String = line
        .chars()
        .map(|c| match c {
            '\u{06f0}'..='\u{06f9}' => char::from_u32('0' as u32 + c as u32 - 0x06f0).unwrap(),
            '\u{0660}'..='\u{0669}' => char::from_u32('0' as u32 + c as u32 - 0x0660).unwrap(),
            _ => c,
        })
        .collect();
    let t = normalized.trim();
    if t.is_empty() {
        if (1..=100_000).contains(&default) {
            return Ok(default);
        }
        return Err("bandwidth default must be 1-100000".to_string());
    }
    if !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bandwidth must be a number 1-100000: {t}"));
    }
    match t.parse::<u32>() {
        Ok(n) if (1..=100_000).contains(&n) => Ok(n),
        _ => Err(format!("bandwidth must be 1-100000: {t}")),
    }
}

/// Hostname shape for SNI / Hy2 domain: dot labels of
/// [A-Za-z0-9-], no leading/trailing hyphen or dot, has a dot.
pub fn valid_hostname(s: &str) -> bool {
    // M17: a trailing-dot FQDN is the same host; IP literals and
    // numeric-TLD shapes are not hostnames/SNI names.
    let s = s.trim().strip_suffix('.').unwrap_or(s.trim());
    if s.len() < 4 || s.len() > 253 || !s.contains('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.into_iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Decoded byte length of a strict standard-base64 string, if valid.
fn base64_decoded_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    if !b[..b.len() - pad]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    {
        return None;
    }
    // L7: canonical tail bits -- pad=1 last char low 2 bits zero,
    // pad=2 low 4 bits zero; non-canonical PSKs decode
    // differently (or are refused) in the core.
    let val = |c: u8| -> u8 {
        match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    let last = b[b.len() - pad - 1];
    if (pad == 1 && val(last) & 0x03 != 0) || (pad == 2 && val(last) & 0x0f != 0) {
        return None;
    }
    Some(b.len() / 4 * 3 - pad)
}

/// Password rule: empty always OK (reuse/auto-generate). Modes with
/// SS-2022 need a base64 PSK of 16 or 32 bytes (core::ss_method);
/// Hy2-only accepts any non-empty password without whitespace.
pub fn password_ok(mode: &str, password: &str) -> Result<(), String> {
    // B-C37: caller stores the raw value; surrounding
    // whitespace must be rejected, not trimmed-then-accepted.
    if password != password.trim() {
        return Err("password must not contain whitespace".to_string());
    }
    let p = password;
    if p.is_empty() {
        return Ok(());
    }
    if p.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("password must not contain whitespace".to_string());
    }
    let (_, has_ss, _, _, _) = deploy_prompts(mode);
    if has_ss
        && (!matches!(base64_decoded_len(p), Some(16) | Some(32))
            || p.bytes().all(|b| b == b'A' || b == b'='))
    {
        return Err("SS-2022 password must be base64 of 16 or 32 bytes \
             (Enter = auto-generate)"
            .to_string());
    }
    Ok(())
}

#[cfg(test)]
mod legc_tests {
    use super::*;

    #[test]
    fn palette_and_layout_reference() {
        let plain = Theme::plain();
        assert_eq!(plain.blue("x"), "x");
        assert_eq!(plain.bold("x"), "x");
        assert!(plain.label_value("k", "v").contains('v'));
        assert!(!theme::BLUE.is_empty());
        let colored = Theme::colored();
        assert!(colored.blue("x").contains(theme::BLUE));
        assert_eq!(
            rows(TOOLBOX_ITEMS).last().map(|r| r.as_slice()),
            Some([0].as_slice())
        );
        let text = render_two_column_lang(TOOLBOX_ITEMS, "zh");
        assert!(text.contains("19."));
        let themed = render_two_column_themed(TOOLBOX_ITEMS, "zh", colored);
        assert!(themed.contains("19."));
    }

    #[test]
    fn fa_ltr_fragments_bidi_isolated() {
        // Protocol names / numbers inside Persian text are wrapped
        // in LRI..PDI; the Persian text itself is untouched.
        assert_eq!(
            bidi_isolate_ltr("Hysteria 2 (رسمی)"),
            "\u{2066}Hysteria 2\u{2069} (رسمی)"
        );
        assert_eq!(
            bidi_isolate_ltr("همه (Xray+Hy2)"),
            "همه (\u{2066}Xray+Hy2\u{2069})"
        );
        assert_eq!(bidi_isolate_ltr("جعبه ابزار"), "جعبه ابزار");
        assert_eq!(
            bidi_isolate_ltr("VLESS + SS-2022"),
            "\u{2066}VLESS + SS-2022\u{2069}"
        );
        // Isolates are zero-width for column padding.
        let fa = render_main_body("fa", Theme::plain());
        assert!(fa.contains("\u{2066}VLESS-Vision-Reality\u{2069}"), "{fa}");
        let tb = render_toolbox_body("fa", Theme::plain());
        assert!(tb.contains("\u{2066}Wallos\u{2069}"), "{tb}");
        // Other languages render byte-identical labels (no isolates).
        assert!(!render_main_body("zh", Theme::plain()).contains('\u{2066}'));
        assert!(!render_toolbox_body("ru", Theme::plain()).contains('\u{2066}'));
    }

    #[test]
    fn ru_long_labels_fit_columns() {
        // Shortened 2026-12-14 (leg2): right-column cells must end
        // within the 80-col main rule / 70-col toolbox rule.
        for line in render_main_body("ru", Theme::plain()).lines() {
            assert!(display_width(line) <= 80, "main ru line too wide: {line}");
        }
        // Toolbox right column starts at 44, so even English
        // right-column labels overflow 80 cols; the shortened
        // ru 15/18 rows must stay within that existing envelope.
        for line in render_toolbox_body("ru", Theme::plain()).lines() {
            if line.contains("15.") || line.contains("18.") {
                assert!(display_width(line) <= 85, "toolbox ru 15/18 row: {line}");
            }
        }
        let w = |items: &[MenuItem], n: u32| display_width(find(items, n).unwrap().label_for("ru"));
        assert!(w(TOOLBOX_ITEMS, 15) <= 36, "toolbox 15 ru");
        assert!(w(TOOLBOX_ITEMS, 18) <= 36, "toolbox 18 ru");
        assert!(w(MAIN_ITEMS, 20) <= 28, "main 20 ru");
        assert!(w(MAIN_ITEMS, 14) <= 28, "main 14 ru");
    }

    #[test]
    fn ds90_arabic_marks_zero_width_and_label_terms() {
        // U+0654 ARABIC HAMZA ABOVE in fa همهٔ is a combining mark
        // (Mn): zero cells, so the (5,10) row pad is not one short.
        assert_eq!(display_width("همهٔ"), display_width("همه"));
        assert_eq!(display_width("\u{654}\u{64b}\u{670}\u{6d6}"), 0);
        // Non-mark neighbours stay one cell (So/Lm in 06D6..=06ED).
        assert_eq!(display_width("\u{6de}\u{6e5}\u{6e9}"), 3);
        // Toolbox 8 sets the timezone, not the time of day.
        let host = find(TOOLBOX_ITEMS, 8).unwrap();
        assert!(
            host.label_for("ja").contains("タイムゾーン"),
            "{}",
            host.label_for("ja")
        );
        assert!(
            host.label_for("ru").contains("часовой пояс"),
            "{}",
            host.label_for("ru")
        );
        assert!(
            host.label_for("fa").contains("منطقه زمانی"),
            "{}",
            host.label_for("fa")
        );
        // Toolbox 15 includes Wallos backup in every language.
        let wallos = find(TOOLBOX_ITEMS, 15).unwrap();
        assert!(
            wallos.label_for("ja").contains("バックアップ"),
            "{}",
            wallos.label_for("ja")
        );
        assert!(
            wallos.label_for("ru").contains("бэкап") || wallos.label_for("ru").contains("резервн"),
            "{}",
            wallos.label_for("ru")
        );
    }
}

#[cfg(test)]
mod m17_hostname_tests {
    use super::valid_hostname;
    #[test]
    fn m17_valid_hostname_rejects_ip_and_numeric_tld() {
        assert!(valid_hostname("example.com"));
        assert!(valid_hostname("example.com."));
        assert!(!valid_hostname("1.2.3.4"));
        assert!(!valid_hostname("999.999.999.999"));
        assert!(!valid_hostname("example.123"));
        assert!(!valid_hostname("localhost"));
        assert!(!valid_hostname("bad_host.example"));
    }
}

#[cfg(test)]
mod sweep_v210_b_menu {
    use super::*;
    #[test]
    fn preset_port_password_edges() {
        assert_eq!(deploy_preset("deploy:xray:ALL"), Some(("xray", "ALL")));
        assert_eq!(deploy_preset("deploy:xray:ALL:extra"), None);
        assert_eq!(deploy_preset("deploy::ALL"), None);
        assert_eq!(parse_port("\u{06f4}\u{06f4}\u{06f3}", 1).unwrap(), 443);
        assert!(password_ok("HY2", " secret").is_err());
        assert!(password_ok("SS", "AAAAAAAAAAAAAAAAAAAAAA==").is_err());
    }
    #[test]
    fn parse_mbps_edges() {
        assert_eq!(parse_mbps("", 100).unwrap(), 100);
        assert_eq!(parse_mbps(" 500 ", 100).unwrap(), 500);
        assert_eq!(parse_mbps("\u{06f5}\u{06f0}\u{06f0}", 100).unwrap(), 500);
        assert_eq!(parse_mbps("100000", 100).unwrap(), 100_000);
        for bad in ["0", "100001", "-5", "10.5", "abc", "1e3"] {
            assert!(parse_mbps(bad, 100).is_err(), "{bad}");
        }
        assert!(parse_mbps("", 0).is_err());
        let d = DeployAnswers::defaults();
        assert_eq!(d.hy2_up_mbps, None);
        assert_eq!(d.hy2_down_mbps, None);
    }
}
