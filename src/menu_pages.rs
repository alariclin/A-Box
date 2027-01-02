//! Menu sub-page layer: every main/toolbox feature opens the same
//! sub-page the Bash script opens (title / options / description
//! verbatim from src/*.sh; i18n keys via i18n::tr (the generated
//! table includes the 15-fusion/16-optbatch inline keys) and
//! inline six-language case blocks below as [zh, zh-tw, en, ja,
//! ru, fa] tables). main.rs owns the stdin loop and execution;
//! this module only renders and describes pages.
//!
//! Rendering law (Bash submenus): CYAN ===== rule, BOLD+GREEN
//! title (BOLD+RED for the uninstall page), description lines,
//! CYAN-numbered options, 0 = back last, localized
//! "请选择 [0-N]：" prompt. Invalid input is echoed in RED by the
//! caller (invalid_line) and actions end with pause_return
//! (press_return) on a TTY.

use crate::i18n;
use crate::menu::{lang_idx, Theme};

/// tr_msg equivalent. The 15-fusion/16-optbatch inline keys are
/// already in the generated i18n_data table (verified value-equal
/// in all six languages), so there is no second EXTRA_KEYS table
/// to shadow it and drift.
pub fn trx(lang: &str, key: &str) -> &'static str {
    i18n::tr(lang, key)
}

/// trx + sequential %s substitution (i18n::trf: %% collapses to
/// %, substituted args are not rescanned for later %s).
pub fn trxf(lang: &str, key: &str, args: &[&str]) -> String {
    i18n::trf(lang, key, args)
}

/// Six-language manual (Bash show_usage heredocs verbatim, minus
/// the removed r/R row), [zh, zh-tw, en, ja, ru, fa].
const MANUAL: [&str; 6] = [
"【部署类】\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  官方 Hysteria 2\n5  Xray + 官方 Hysteria 2 组合部署\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（不含 XHTTP）\n\n【运维类】\n11 综合工具箱：A-Check IP 检测、测速、IP/回程测试、SNI、WARP、Swap、备份恢复、脱敏诊断、多用户/订阅导出、节点 SNI 修改、指定 IP 连接、自定义快捷命令、BBR/FQ 应用与回滚、主机设置和 Wallos。\n12 显示节点参数与客户端配置。\n13 当前说明书。\n14 脚本 OTA、Xray Geo 数据与核心单独升级。\n15 VPS 一键优化。\n16 删除节点并重新初始化环境。\n17 vnStat 月流量限制；打开后显示截至当前用量。\n18 更多协议（含独立原生 Shadowsocks-2022，shadowsocks-rust）。SS-2022/Hysteria 2 是否使用原生伴随核心取决于部署路径，记录在 .env 的 SS_IMPL/HY2_IMPL，以该记录为准。\n19 语言设置：简体中文、繁体中文、English、日本語、Русский、فارسی。\n20 彻底卸载脚本与核心。\n\n协议安装后不会自动应用 BBR/FQ。主机设置包含 DNS 真实测速、受支持后端的 DoT/DoH 和回滚。时区列表来自本机已安装时区数据库，支持编号、分页和搜索；Locale 与 NTP 分开设置。\n\nWallos 为可选应用。菜单默认安装 `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` 并绑定 127.0.0.1；数据持久化在 /opt/wallos，上一代会快照以便回滚。公网 HTTPS 前端或隧道不内置——请自行在前面加反向代理（例如 Caddy 2.11.9 或更新版本）或隧道；切勿在明文 HTTP 上录入个人数据。\n\n测速脚本优先从上游下载，仅当 SHA256 与内置钉版一致时才运行上游版，并显示 SHA256 要求确认；上游不可用或摘要不符时，仅在签名 SHA256 校验通过后使用 A-Box `test-tools-mirror` 镜像版。两处来源都失败则不执行。",
"【部署類】\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  官方 Hysteria 2\n5  Xray + 官方 Hysteria 2 組合部署\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（不含 XHTTP）\n\n【運維類】\n11 綜合工具箱：A-Check IP 檢測、測速、IP/回程測試、SNI、WARP、Swap、備份恢復、脫敏診斷、多用戶/訂閱匯出、節點 SNI 修改、指定 IP 連接、自訂快捷指令、BBR/FQ 應用與回滾、主機設定和 Wallos。\n12 顯示節點引數與客戶端配置。\n13 當前說明書。\n14 指令碼 OTA、Xray Geo 資料與核心單獨升級。\n15 VPS 一鍵優化。\n16 刪除節點並重新初始化環境。\n17 vnStat 月流量限制；開啟後顯示截至當前用量。\n18 更多協議（含獨立原生 Shadowsocks-2022，shadowsocks-rust）。SS-2022/Hysteria 2 是否使用原生伴隨核心取決於部署路徑，記錄在 .env 的 SS_IMPL/HY2_IMPL，以該記錄為準。\n19 語言設定：簡體中文、繁體中文、English、日本語、Русский、فارسی。\n20 徹底解除安裝指令碼與核心。\n\n協議安裝後不會自動應用 BBR/FQ。主機設定包含 DNS 真實測速、受支援後端的 DoT/DoH 和回滾。時區列表來自本機已安裝時區資料庫，支援編號、分頁和搜尋；Locale 與 NTP 分開設定。\n\nWallos 為可選應用。選單預設安裝 `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` 並綁定 127.0.0.1；資料持久化在 /opt/wallos，上一代會快照以便回退。公網 HTTPS 前端或隧道不內建——請自行在前面加反向代理（例如 Caddy 2.11.9 或更新版本）或隧道；切勿在明文 HTTP 上輸入個人資料。\n\n測速指令碼優先從上游下載，僅當 SHA256 與內置釘版一致時才運行上游版，並顯示 SHA256 要求確認；上游不可用或摘要不符時，僅在簽名 SHA256 校驗透過後使用 A-Box `test-tools-mirror` 鏡像版。兩處來源都失敗則不執行。",
"[Deployment]\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  Official Hysteria 2\n5  Xray + Hysteria 2 combined deployment\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 sing-box Vision + Hysteria 2 + Shadowsocks-2022 (no XHTTP)\n\n[Operations]\n11 Toolbox: the A-Check IP checker, benchmarks, IP/route tests, SNI workflows, WARP, Swap, backup/restore, redacted diagnostics, multi-user/subscription export, node-SNI change, specified-IP access, custom shortcuts, BBR/FQ apply/rollback, host settings and Wallos.\n12 Display node parameters and client exports.\n13 This manual.\n14 Script OTA, Xray Geo data and core-only upgrade.\n15 One-click VPS optimization.\n16 Remove nodes and reinitialize the environment.\n17 Monthly vnStat traffic limits; opening the menu shows usage up to now.\n18 More protocols (incl. standalone native Shadowsocks-2022 via shadowsocks-rust). Whether SS-2022/Hysteria 2 use the native companion depends on the deployment path; SS_IMPL/HY2_IMPL in .env is the record of truth.\n19 Language selection: Simplified Chinese, Traditional Chinese, English, Japanese, Russian, Persian.\n20 Full uninstall of the script and cores.\n\nBBR/FQ does not run automatically after protocol deployment. Host DNS includes resolver benchmarking, supported DoT/DoH, and rollback. Timezone selection is based on the installed zone database and supports numbered paging/search; Locale and NTP are separate controls.\n\nWallos is optional. The menu installs `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` bound to 127.0.0.1 by default; data persists under /opt/wallos and the previous generation is snapshotted for rollback. A public HTTPS frontend or tunnel is not bundled — put your own reverse proxy (for example Caddy 2.11.9 or newer) or tunnel in front; never enter personal information over plain HTTP.\n\nToolbox test scripts download upstream first and run the upstream copy only when its SHA256 matches the built-in pinned digest, showing the SHA256 and requiring confirmation; when upstream is unavailable or the digest differs, the A-Box `test-tools-mirror` mirror copy is used only after signed SHA256 verification. If both sources fail, the script is not executed.",
"【デプロイ】\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  公式 Hysteria 2\n5  Xray + 公式 Hysteria 2 の組み合わせデプロイ\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 sing-box Vision + Hysteria 2 + Shadowsocks-2022（XHTTP を含まない）\n\n【運用】\n11 ツールボックス：A-Check IP チェック、ベンチマーク、IP / 経路テスト、SNI、WARP、Swap、バックアップ / 復元、匿名化診断、マルチユーザー / 購読エクスポート、ノード SNI 変更、指定IP接続、カスタムショートカット、BBR/FQ の適用とロールバック、ホスト設定と Wallos。\n12 ノードのパラメーターとクライアント設定を表示します。\n13 現在の説明書を表示します。\n14 A-Box スクリプト OTA、Xray Geo データ、コアの個別アップグレード。\n15 VPS ワンクリック最適化。\n16 ノードを削除し、環境を再初期化します。\n17 vnStat 月間トラフィック制限；メニューを開くと現在の使用量が表示されます。\n18 その他のプロトコル（独立したネイティブ Shadowsocks-2022、shadowsocks-rust を含む）。SS-2022/Hysteria 2 がネイティブコンパニオンを使うかはデプロイ経路次第で、.env の SS_IMPL/HY2_IMPL が正の記録です。\n19 言語選択：簡体字中国語、繁体字中国語、English、日本語、Русский、فارسی。\n20 スクリプトとコアの完全アンインストール。\n\nプロトコルのデプロイ後、BBR/FQ は自動的には適用されません。ホスト設定には DNS 実測、サポートされているバックエンドの DoT/DoH、ロールバックが含まれます。タイムゾーン一覧はホストにインストール済みのタイムゾーンデータベースに基づき、番号指定、ページング、検索に対応しています；Locale と NTP は別々に設定します。\n\nWallos はオプションのアプリです。メニューは既定で `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` を 127.0.0.1 にバインドしてインストールします。データは /opt/wallos に永続化され、前世代はロールバック用にスナップショットされます。公開 HTTPS フロントエンドやトンネルは同梱されていません。リバースプロキシ（例：Caddy 2.11.9 以降）やトンネルを自分で前段に置いてください。平文 HTTP で個人情報を入力しないでください。\n\nテストスクリプトは upstream からのダウンロードを優先しますが、SHA256 が内蔵のピン留めダイジェストと一致した場合のみ upstream 版を実行し、SHA256 を表示して確認を求めます；upstream が利用できない、またはダイジェストが一致しない場合、署名付き SHA256 検証に合格した後にのみ A-Box `test-tools-mirror` のミラー版を使用します。両方のソースが失敗した場合は実行しません。",
"[Развёртывание]\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  Официальный Hysteria 2\n5  Комбинированная установка Xray + Hysteria 2\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 sing-box Vision + Hysteria 2 + Shadowsocks-2022 (без XHTTP)\n\n[Обслуживание]\n11 Инструменты: проверка IP A-Check, тесты, качество IP/маршрута, SNI, WARP, Swap, резервное копирование/восстановление, диагностика без секретов, экспорт пользователей/подписок, смена SNI узла, доступ только с указанных IP, свои ярлыки, BBR/FQ и откат, настройки хоста и Wallos.\n12 Параметры узлов и экспорт клиентских конфигураций.\n13 Это руководство.\n14 OTA скрипта, Geo-данные Xray и отдельное обновление ядер.\n15 Оптимизация VPS в один клик.\n16 Удаление узлов и повторная инициализация окружения.\n17 Месячный лимит трафика vnStat; меню показывает расход на текущий момент.\n18 Дополнительные протоколы (включая отдельный нативный Shadowsocks-2022 через shadowsocks-rust). Используют ли SS-2022/Hysteria 2 нативный компаньон, зависит от пути установки; запись SS_IMPL/HY2_IMPL в .env — источник истины.\n19 Выбор языка: упрощённый китайский, традиционный китайский, английский, японский, русский, персидский.\n20 Полное удаление скрипта и ядер.\n\nBBR/FQ не запускается автоматически после установки протокола. Настройки DNS включают проверку задержки, поддерживаемые DoT/DoH и откат. Часовой пояс выбирается по установленной базе часовых поясов с нумерацией, страницами и поиском; Locale и NTP — отдельные настройки.\n\nWallos необязателен. Меню по умолчанию устанавливает `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` с привязкой к 127.0.0.1; данные хранятся в /opt/wallos, предыдущее поколение сохраняется для отката. Публичный HTTPS-фронтенд или туннель не входит в комплект — поставьте перед ним свой обратный прокси (например, Caddy 2.11.9 или новее) или туннель; никогда не вводите личные данные по обычному HTTP.\n\nТестовые скрипты сначала загружаются из upstream и запускаются только когда SHA256 совпадает со встроенным закреплённым дайджестом, с показом SHA256 и подтверждением; при недоступности upstream или несовпадении дайджеста зеркальная копия A-Box `test-tools-mirror` используется только после проверки подписанного SHA256. Если оба источника недоступны, скрипт не запускается.",
"[نصب]\n1  Xray VLESS Vision REALITY\n2  Xray VLESS + Shadowsocks-2022\n3  Xray Shadowsocks-2022\n4  Hysteria 2 رسمی\n5  نصب ترکیبی Xray + Hysteria 2\n6  sing-box VLESS Vision REALITY\n7  sing-box VLESS + Shadowsocks-2022\n8  sing-box Shadowsocks-2022\n9  sing-box Hysteria 2\n10 ترکیب sing-box Vision + Hysteria 2 + Shadowsocks-2022 (بدون XHTTP)\n\n[عملیات]\n11 جعبه ابزار: بررسی‌گر IP ‏A-Check، آزمون سرعت، کیفیت IP/مسیر، SNI، WARP، Swap، پشتیبان‌گیری/بازیابی، گزارش عیب‌یابی بدون اسرار، خروجی چندکاربره/اشتراک، تغییر SNI نود، اتصال فقط از IPهای مشخص، میانبرهای سفارشی، اعمال/بازگردانی BBR/FQ، تنظیمات میزبان و Wallos.\n12 نمایش پارامترهای نود و خروجی کلاینت.\n13 همین راهنما.\n14 OTA اسکریپت، داده Geo برای Xray و ارتقای مستقل هسته.\n15 بهینه‌سازی VPS با یک کلیک.\n16 حذف نودها و راه‌اندازی مجدد محیط.\n17 محدودیت ماهانه ترافیک vnStat؛ منو مصرف تا همین لحظه را نشان می‌دهد.\n18 پروتکل‌های بیشتر (از جمله Shadowsocks-2022 بومی مستقل با shadowsocks-rust). اینکه SS-2022/Hysteria 2 از همراه بومی استفاده می‌کنند به مسیر نصب بستگی دارد؛ SS_IMPL/HY2_IMPL در .env مرجع معتبر است.\n19 انتخاب زبان: چینی ساده‌شده، چینی سنتی، انگلیسی، ژاپنی، روسی، فارسی.\n20 حذف کامل اسکریپت و هسته‌ها.\n\nBBR/FQ پس از نصب پروتکل به‌صورت خودکار اجرا نمی‌شود. تنظیم DNS شامل سنجش واقعی، DoT/DoH در backend پشتیبانی‌شده و بازگردانی است. منطقه زمانی از پایگاه نصب‌شده با انتخاب شماره‌ای، صفحه‌بندی و جست‌وجو انتخاب می‌شود؛ Locale و NTP گزینه‌های مستقل هستند.\n\nWallos اختیاری است. منو به‌طور پیش‌فرض `bellamy/wallos@sha256:4a1307d062877f39b741844dcd9b2ea33aaf7a9abf33590ecc0c72a186377225` را با اتصال به 127.0.0.1 نصب می‌کند؛ داده‌ها در /opt/wallos پایدار می‌مانند و نسل قبلی برای بازگشت اسنپ‌شات می‌شود. فرانت‌اند HTTPS عمومی یا تونل همراه بسته نیست — پروکسی معکوس خودتان (مثلاً Caddy نسخهٔ 2.11.9 یا جدیدتر) یا تونل را جلوی آن بگذارید؛ هرگز روی HTTP ساده اطلاعات شخصی وارد نکنید.\n\nاسکریپت‌های آزمون ابتدا از upstream دریافت می‌شوند و نسخه upstream فقط وقتی اجرا می‌شود که SHA256 آن با دایجست پین‌شده داخلی برابر باشد، با نمایش SHA256 و تأیید صریح؛ اگر upstream در دسترس نباشد یا دایجست ناهمخوان باشد، نسخه آینه‌ای A-Box `test-tools-mirror` فقط پس از راستی‌آزمایی SHA256 امضاشده استفاده می‌شود. اگر هر دو منبع در دسترس نباشند، هیچ اسکریپتی اجرا نمی‌شود."
];

pub fn manual_text(lang: &str) -> &'static str {
    MANUAL[lang_idx(lang)]
}

#[derive(Clone, Debug)]
pub enum Text {
    Key(&'static str),
    Table([&'static str; 6]),
    Raw(String),
}

impl Text {
    pub fn resolve(&self, lang: &str) -> String {
        match self {
            Text::Key(k) => trx(lang, k).to_string(),
            Text::Table(row) => row[lang_idx(lang)].to_string(),
            Text::Raw(s) => s.clone(),
        }
    }
}

pub fn key(k: &'static str) -> Text {
    Text::Key(k)
}
pub fn table(row: [&'static str; 6]) -> Text {
    Text::Table(row)
}
pub fn raw(s: impl Into<String>) -> Text {
    Text::Raw(s.into())
}
/// Same text in every language (protocol names stay English).
pub fn same(s: &'static str) -> Text {
    Text::Table([s; 6])
}

#[derive(Clone, Debug)]
pub struct Page {
    pub title: Text,
    pub title_red: bool,
    pub notes: Vec<Text>,
    pub options: Vec<(u32, Text)>,
    pub back: Text,
}

impl Page {
    pub fn new(title: Text, options: Vec<(u32, Text)>) -> Self {
        // B-C37: drop duplicate option numbers and option 0
        // (back), first occurrence wins.
        let mut seen = std::collections::HashSet::new();
        let options: Vec<(u32, Text)> = options
            .into_iter()
            .filter(|(n, _)| *n != 0 && seen.insert(*n))
            .collect();
        Page {
            title,
            title_red: false,
            notes: Vec::new(),
            options,
            back: key("back_to_parent"),
        }
    }
    pub fn notes(mut self, notes: Vec<Text>) -> Self {
        self.notes = notes;
        self
    }
    pub fn back(mut self, back: Text) -> Self {
        self.back = back;
        self
    }
    pub fn red_title(mut self) -> Self {
        self.title_red = true;
        self
    }
    pub fn max(&self) -> u32 {
        self.options.iter().map(|(n, _)| *n).max().unwrap_or(0)
    }
    pub fn has(&self, n: u32) -> bool {
        n == 0 || self.options.iter().any(|(o, _)| *o == n)
    }
}

/// Localized select prompt, Bash per-menu variants:
/// 请选择 [0-N]： / Select [0-N]: / 選択してください [0-N]: /
/// Выберите [0–N]: / انتخاب [۰ تا N]: (fa digits for N<=19).
pub fn select_prompt(lang: &str, max: u32) -> String {
    match lang {
        "zh-tw" => format!("請選擇 [0-{max}]："),
        "en" => format!("Select [0-{max}]: "),
        "ja" => format!("選択してください [0-{max}]: "),
        "ru" => format!("Выберите [0–{max}]: "),
        "fa" => {
            let fa: String = max
                .to_string()
                .chars()
                .map(|c| char::from_u32('۰' as u32 + c.to_digit(10).unwrap_or(0)).unwrap_or(c))
                .collect();
            format!("انتخاب \u{2067}[۰ تا {fa}]\u{2069}: ")
        }
        _ => format!("请选择 [0-{max}]："),
    }
}

/// Bash invalid branch: RED "无效输入: <input>".
/// E3/E4: the echoed input is sanitized (terminal controls
/// stripped, so a pasted OSC/escape sequence cannot drive the
/// terminal) and truncated, so an over-long line cannot flood
/// the screen with its own echo. ds93: bidi controls/marks are
/// Cf, not Cc, so is_control() alone let them through to
/// reorder the echo; strip them too (ZWNJ/ZWJ stay: legitimate
/// Persian orthography). fa additionally bidi-isolates Latin/
/// digit runs in the echo, as render() does for labels.
pub fn invalid_line(lang: &str, theme: Theme, input: &str) -> String {
    let clean: String = input
        .chars()
        .filter(|c| {
            (*c == '\t' || !c.is_control())
                && !matches!(
                    c,
                    '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}'
                        | '\u{61c}'
                )
        })
        .take(64)
        .collect();
    let clean = if input.chars().count() > 64 {
        format!("{clean}\u{2026}")
    } else {
        clean
    };
    let clean = if lang == "fa" {
        crate::menu::bidi_isolate_ltr(&clean)
    } else {
        clean
    };
    theme.red(&format!("{}: {}", trx(lang, "invalid_input"), clean))
}

/// Generic sub-page render: CYAN rule, BOLD+GREEN (or BOLD+RED)
/// title, CYAN rule, description lines, CYAN-numbered options,
/// 0 = back. Plain theme = same text without escapes.
pub fn render(lang: &str, theme: Theme, page: &Page) -> String {
    // fa (RTL): isolate Latin/digit fragments (protocol names,
    // domains, numbers) so the terminal bidi algorithm keeps
    // them in place; other languages render byte-identical.
    let iso = |s: String| {
        // B-C37: raw note/label/title sanitization.
        let s: String = s
            .chars()
            .filter(|c| {
                (*c == '\t' || *c == '\n' || !c.is_control())
                    && !matches!(
                        c,
                        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}'
                            | '\u{200f}' | '\u{61c}'
                    )
            })
            .collect();
        if lang == "fa" {
            crate::menu::bidi_isolate_ltr(&s)
        } else {
            s
        }
    };
    let rule = theme.cyan(&"=".repeat(70));
    let mut out = String::new();
    out.push_str(&rule);
    out.push('\n');
    let title = iso(page.title.resolve(lang));
    if page.title_red {
        out.push_str(&theme.paint(
            &format!("{}{}", crate::menu::theme::BOLD, crate::menu::theme::RED),
            &title,
        ));
    } else {
        out.push_str(&theme.bold_green(&title));
    }
    out.push('\n');
    out.push_str(&rule);
    out.push('\n');
    for note in &page.notes {
        out.push_str(&iso(note.resolve(lang)));
        out.push('\n');
    }
    for (n, label) in &page.options {
        out.push_str(&format!(
            "{}  {}\n",
            theme.number(*n),
            iso(label.resolve(lang))
        ));
    }
    out.push_str(&format!(
        "{}  {}\n",
        theme.number(0),
        iso(page.back.resolve(lang))
    ));
    out
}

/// Localized XHTTP-CDN status line for the menu page (leg4: the
/// raw `xhttp-cdn <domain>:<port> <path> enabled=<bool>` string
/// was shown unlocalized in all six languages). Protocol/domain/
/// path stay Latin in every language; fa rendering additionally
/// bidi-isolates them (see render()).
pub fn xhttp_cdn_status(lang: &str, enabled: bool, domain: &str, port: u16, path: &str) -> String {
    let i = lang_idx(lang);
    let state = [
        ["已停用", "已启用"],
        ["已停用", "已啟用"],
        ["disabled", "enabled"],
        ["無効", "有効"],
        ["отключено", "включено"],
        ["غیرفعال", "فعال"],
    ][i][usize::from(enabled)];
    match i {
        1 => format!("狀態：{state}（網域 {domain}，源站連接埠 {port}，路徑 {path}）"),
        2 => format!("Status: {state} (domain {domain}, origin port {port}, path {path})"),
        3 => format!("状態：{state}（ドメイン {domain}、オリジンポート {port}、パス {path}）"),
        4 => format!("Статус: {state} (домен {domain}, порт origin {port}, путь {path})"),
        5 => format!("وضعیت: {state} (دامنه {domain}، پورت مبدأ {port}، مسیر {path})"),
        _ => format!("状态：{state}（域名 {domain}，源站端口 {port}，路径 {path}）"),
    }
}

/// Localized XHTTP-CDN invalid-state line (parse error detail is
/// kept verbatim after the localized prefix).
pub fn xhttp_cdn_status_invalid(lang: &str, err: &str) -> String {
    match lang_idx(lang) {
        1 => format!("狀態：設定無效（{err}）"),
        2 => format!("Status: invalid configuration ({err})"),
        3 => format!("状態：設定が無効です（{err}）"),
        4 => format!("Статус: недействительная конфигурация ({err})"),
        5 => format!("وضعیت: پیکربندی نامعتبر ({err})"),
        _ => format!("状态：配置无效（{err}）"),
    }
}

/// Localized mainland-block status line for the toolbox page
/// (leg4: the raw `cn_block=.. tier=.. whitelist=198` string was
/// shown unlocalized). The whitelist count carries its
/// composition when the data is known: full tier is
/// essential + suggested (+ enabled optional packs on top),
/// essential tier is the essential set alone.
#[allow(clippy::too_many_arguments)]
pub fn cn_block_status(
    lang: &str,
    enabled: bool,
    tier: &str,
    hktwmo: bool,
    ip_merge_apnic: bool,
    whitelist_total: usize,
    essential: usize,
    suggested: usize,
) -> String {
    let i = lang_idx(lang);
    let onoff = [
        ["关", "开"],
        ["關", "開"],
        ["off", "on"],
        ["オフ", "オン"],
        ["выкл", "вкл"],
        ["خاموش", "روشن"],
    ][i];
    let state = onoff[usize::from(enabled)];
    let hk = onoff[usize::from(hktwmo)];
    let merge = onoff[usize::from(ip_merge_apnic)];
    let tier_label = match (i, tier) {
        (0, "full") => "完整",
        (0, "essential") => "必需",
        (0, _) => "关闭",
        (1, "full") => "完整",
        (1, "essential") => "必需",
        (1, _) => "關閉",
        (2, "full") => "full",
        (2, "essential") => "essential",
        (2, _) => "off",
        (3, "full") => "フル",
        (3, "essential") => "必須",
        (3, _) => "オフ",
        (4, "full") => "полный",
        (4, "essential") => "базовый",
        (4, _) => "выкл",
        (_, "full") => "کامل",
        (_, "essential") => "ضروری",
        (_, _) => "خاموش",
    };
    // Composition note: only claim the 60+138-style breakdown
    // when the effective total matches it (optional packs add
    // on top of full and are named as such).
    let (ess_w, sug_w, pack_w) = [
        ("必需", "建议", "可选包"),
        ("必需", "建議", "可選包"),
        ("essential", "suggested", "optional packs"),
        ("必須", "推奨", "任意パック"),
        ("базовых", "рекомендуемых", "доп. пакетов"),
        ("ضروری", "پیشنهادی", "بسته اختیاری"),
    ][i];
    let base = essential + suggested;
    let composition = if tier == "full" && whitelist_total >= base {
        let extra = whitelist_total - base;
        if extra > 0 {
            format!("({essential} {ess_w} + {suggested} {sug_w} + {extra} {pack_w})")
        } else {
            format!("({essential} {ess_w} + {suggested} {sug_w})")
        }
    } else if tier == "essential" && whitelist_total == essential {
        format!("({essential} {ess_w})")
    } else {
        String::new()
    };
    let composition = if composition.is_empty() {
        composition
    } else {
        format!(" {composition}")
    };
    match i {
        1 => format!(
            "狀態：{state}；白名單檔位：{tier_label}；港澳台屏蔽：{hk}；APNIC IP 名單融合：{merge}；白名單網域：{whitelist_total}{composition}"
        ),
        2 => format!(
            "Status: {state}; whitelist tier: {tier_label}; HK/TW/MO blocking: {hk}; APNIC IP merge: {merge}; whitelist domains: {whitelist_total}{composition}"
        ),
        3 => format!(
            "状態：{state}；ホワイトリスト階層：{tier_label}；HK/TW/MO ブロック：{hk}；APNIC IP 統合：{merge}；ホワイトリストドメイン：{whitelist_total}{composition}"
        ),
        4 => format!(
            "Статус: {state}; уровень белого списка: {tier_label}; блокировка HK/TW/MO: {hk}; слияние IP APNIC: {merge}; доменов в белом списке: {whitelist_total}{composition}"
        ),
        5 => format!(
            "وضعیت: {state}؛ سطح فهرست سفید: {tier_label}؛ مسدودسازی HK/TW/MO: {hk}؛ ادغام IP ‏APNIC: {merge}؛ دامنه‌های فهرست سفید: {whitelist_total}{composition}"
        ),
        _ => format!(
            "状态：{state}；白名单档位：{tier_label}；港澳台屏蔽：{hk}；APNIC IP 名单融合：{merge}；白名单域名：{whitelist_total}{composition}"
        ),
    }
}

// ------------------------------------------------------ page defs
// Titles/options/descriptions verbatim Bash; source function in
// each constructor's comment.

/// Main 12 view_config: parameters / links / refresh public IP.
pub fn view_nodes() -> Page {
    Page::new(
        table([
            "查看节点配置与参数",
            "查看節點配置與參數",
            "View Node Configs & Links",
            "ノード設定と情報の表示",
            "Просмотр параметров узлов",
            "مشاهده تنظیمات و گره‌ها",
        ]),
        vec![
            (
                1,
                table([
                    "查看节点参数",
                    "查看節點引數",
                    "View node parameters",
                    "ノードのパラメーターを表示",
                    "Параметры узлов",
                    "پارامترهای گره",
                ]),
            ),
            (
                2,
                table([
                    "查看链接与订阅",
                    "查看連結與訂閱",
                    "View links & subscription",
                    "リンクとサブスクリプションを表示",
                    "Ссылки и подписка",
                    "لینک‌ها و اشتراک",
                ]),
            ),
            (
                3,
                table([
                    "刷新公网 IP",
                    "刷新公網 IP",
                    "Refresh public IP",
                    "パブリック IP を更新",
                    "Обновить публичный IP",
                    "به‌روزرسانی IP عمومی",
                ]),
            ),
            (
                4,
                table([
                    "导出客户端配置包 (Mihomo/sing-box/Surge/Quantumult X)",
                    "匯出客戶端配置包 (Mihomo/sing-box/Surge/Quantumult X)",
                    "Export client config bundle (Mihomo/sing-box/Surge/Quantumult X)",
                    "クライアント設定バンドルを書き出し (Mihomo/sing-box/Surge/Quantumult X)",
                    "Экспорт пакета клиентских конфигураций (Mihomo/sing-box/Surge/Quantumult X)",
                    "خروجی بسته پیکربندی کلاینت (Mihomo/sing-box/Surge/Quantumult X)",
                ]),
            ),
            (
                5,
                table([
                    "显示节点链接 QR 码",
                    "顯示節點連結 QR 碼",
                    "Show node link QR code",
                    "ノードリンクの QR コードを表示",
                    "Показать QR-код ссылки узла",
                    "نمایش کد QR لینک گره",
                ]),
            ),
        ],
    )
    .back(key("back_main"))
}

/// Main 13 show_usage manual title/back page; the body is
/// printed by the caller via manual_text (main.rs page_help),
/// so this page intentionally carries no notes of its own.
pub fn help_manual() -> Page {
    Page::new(
        same("A-Box / Full Manual / Полное руководство / راهنمای کامل"),
        vec![],
    )
    .back(key("back_main"))
}

/// Main 14 ota_and_geo_menu (13-clients.sh inline six-lang).
pub fn ota() -> Page {
    Page::new(
        table([
            "脚本 OTA、Xray Geo 与核心无损升级",
            "指令碼 OTA、Xray Geo 與核心無損升級",
            "OTA, Geo and Core-only Upgrade",
            "スクリプト OTA、Xray Geo データ、コアのみのアップグレード",
            "OTA, Geo и обновление только ядер",
            "ارتقای OTA، Geo و فقط هسته",
        ]),
        vec![
            (1, table(["升级 A-Box 核心脚本", "升級 A-Box 核心指令碼", "Upgrade A-Box script", "A-Box スクリプトをアップグレード", "Обновить скрипт A-Box", "به‌روزرسانی اسکریپت A-Box"])),
            (2, table(["立即拉取并更新 Xray Loyalsoldier Geo 资源", "立即拉取並更新 Xray Loyalsoldier Geo 資源", "Update Xray Loyalsoldier Geo resources now", "Xray Loyalsoldier Geo データを直ちに取得して更新", "Обновить Geo-ресурсы Xray Loyalsoldier", "به‌روزرسانی منابع Geo Loyalsoldier برای Xray"])),
            (3, table(["仅升级当前已安装协议核心，不重置节点参数", "僅升級當前已安裝協議核心，不重置節點引數", "Upgrade current installed proxy cores only; preserve node parameters", "インストール済みのプロトコルコアのみをアップグレード（ノードパラメーターはリセットしません）", "Обновить только установленные ядра; сохранить параметры узлов", "فقط هسته‌های نصب‌شده را ارتقا بده؛ پارامترهای نود حفظ شود"])),
            (4, table(["查看兼容钉扎说明 [U3]", "檢視相容釘扎說明 [U3]", "Show compatibility pin docs [U3]", "互換性のある固定バージョンの説明を表示 [U3]", "Показать документацию по фиксированным версиям [U3]", "نمایش مستندات نسخه‌های ثابت [U3]"])),
            (5, table(["危险：试用上游 latest 核心（失败自动回滚）[U3]", "危險：試用上游 latest 核心（失敗自動回滾）[U3]", "DANGER: try upstream latest cores (auto-rollback) [U3]", "危険: upstream の latest コアを試します（失敗時は自動ロールバック）[U3]", "ОПАСНО: попробовать последние ядра upstream (автооткат) [U3]", "خطر: امتحان آخرین هسته‌های upstream (بازگشت خودکار) [U3]"])),
            (6, key("core_rollback_title")),
        ],
    )
    .back(table(["返回主菜单", "返回主選單", "Back", "メインメニューに戻る", "Назад", "بازگشت"]))
}

/// OTA 6 core_rollback_menu (15-fusion.sh).
pub fn core_rollback(lines: Vec<Text>) -> Page {
    let mut notes = vec![key("core_rollback_explain")];
    notes.extend(lines);
    Page::new(
        key("core_rollback_title"),
        vec![
            (1, same("Xray")),
            (2, same("sing-box")),
            (3, same("Hysteria")),
            (4, same("Shadowsocks")),
            (5, key("core_pin_clear_item")),
        ],
    )
    .notes(notes)
}

/// Main 15 / toolbox 7 tune_vps (11-dns-backup.sh) + autoupdate.
pub fn optimize(autoupdate_on: bool) -> Page {
    Page::new(
        table([
            "VPS 一键优化",
            "VPS 一鍵最佳化",
            "VPS one-click optimization",
            "VPS ワンクリック最適化",
            "Оптимизация VPS",
            "بهینه‌سازی VPS",
        ]),
        vec![
            (1, table(["应用当前内核支持的 BBR/FQ 与系统调优（可回滚）", "應用當前核心支援的 BBR/FQ 與系統調優（可回滾）", "Apply supported BBR/FQ and system tuning", "現在のカーネルがサポートする BBR/FQ とシステム最適化を適用（ロールバック可能）", "Применить поддерживаемые BBR/FQ и системные настройки", "اعمال تنظیمات پشتیبانی‌شده BBR/FQ"])),
            (2, table(["恢复调优前快照", "恢復調優前快照", "Restore the previous tuning snapshot", "最適化前のスナップショットを復元", "Восстановить предыдущий снимок настроек", "بازگردانی وضعیت قبلی"])),
            (
                3,
                key(if autoupdate_on {
                    "opt_menu_autoupdate_on"
                } else {
                    "opt_menu_autoupdate_off"
                }),
            ),
        ],
    )
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Main 16 cleanup_protocols_menu (09-units-deploy.sh).
pub fn cleanup() -> Page {
    Page::new(
        key("cl_title"),
        vec![
            (1, key("cl_m_single")),
            (2, key("cl_m_all")),
            (3, key("cl_m_reset")),
        ],
    )
    .back(key("back_main"))
}

/// Main 17 traffic_management_menu (09-units-deploy.sh); the
/// dashboard lines are caller-built notes.
pub fn traffic(dashboard: Vec<Text>) -> Page {
    Page::new(
        key("traffic_management_menu_dash_title"),
        vec![
            (1, key("traffic_management_menu_set_limit")),
            (2, key("traffic_management_menu_remove_limit")),
        ],
    )
    .notes(dashboard)
    .back(key("traffic_management_menu_back"))
}

/// Main 18 other_protocols_menu (12-wallos.sh inline six-lang;
/// protocol names never translated).
pub fn more_protocols() -> Page {
    Page::new(
        table([
            "更多协议",
            "更多協議",
            "More Protocols",
            "追加のプロトコル",
            "Ещё протоколы",
            "پروتکل‌های بیشتر",
        ]),
        vec![
            (1, same("Trojan-Reality (Xray/sing-box)")),
            (2, same("TUIC (sing-box)")),
            (3, same("AnyTLS (sing-box)")),
            (4, same("SOCKS5/Mixed (Xray/sing-box)")),
            (5, same("ShadowTLS (sing-box)")),
            (6, same("Argo (CDN)")),
            (7, same("Snell-V6 (sing-box)")),
            (8, same("VLESS-XHTTP-Reality")),
            (9, same("Shadowsocks-2022 (shadowsocks-rust)")),
        ],
    )
    .back(table([
        "返回主菜单",
        "返回主選單",
        "Back",
        "メインメニューに戻る",
        "Назад",
        "بازگشت",
    ]))
}

/// Argo second level (08-argo-traffic.sh argo_menu).
pub fn argo() -> Page {
    Page::new(
        key("argo_title"),
        vec![
            (1, key("argo_m_temp")),
            (2, key("argo_m_fixed")),
            (3, key("argo_m_status")),
            (4, key("argo_m_uninstall")),
            (5, key("argo_m_cfproto")),
            (6, key("argo_m_upa")),
        ],
    )
    .back(key("argo_m_back"))
}

/// XHTTP second level (12-wallos.sh other_protocols_menu 8).
pub fn xhttp() -> Page {
    Page::new(
        key("xhttp_menu_title"),
        vec![(1, key("xhttp_menu_direct")), (2, key("xhttp_menu_cdn"))],
    )
    .back(key("xhttp_menu_back"))
}

/// XHTTP-CDN page (07-core-deploy.sh xhttp_cdn_menu).
pub fn xhttp_cdn(status: Text) -> Page {
    Page::new(
        key("xhttp_cdn_title"),
        vec![
            (1, key("xhttp_cdn_menu_deploy")),
            (2, key("xhttp_cdn_menu_disable")),
            (3, key("xhttp_cdn_menu_enable")),
            (4, key("xhttp_cdn_menu_remove")),
        ],
    )
    .notes(vec![status])
    .back(key("xhttp_menu_back"))
}

/// Main 20 clean_uninstall_menu (12-wallos.sh, BOLD+RED title).
pub fn uninstall() -> Page {
    Page::new(
        key("um_title"),
        vec![(1, key("um_item1")), (2, key("um_item2"))],
    )
    .back(key("um_back"))
    .red_title()
}

/// Toolbox 4 diag_menu (16-optbatch.sh).
pub fn diagnostics() -> Page {
    Page::new(
        key("tb_diag_export"),
        vec![(1, key("tb_diag_export")), (2, key("opt_menu_audit"))],
    )
}

/// Toolbox 5 warp_split_menu (08-argo-traffic.sh).
pub fn warp(notes: Vec<Text>) -> Page {
    Page::new(
        key("warp_split_title"),
        vec![
            (1, key("warp_deploy_item")),
            (2, key("warp_preset_item")),
            (3, key("split_add_socks_item")),
            (4, key("split_rules_item")),
            (5, key("warp_uninstall_item")),
            (6, key("cn_block_title")),
            (7, key("routing_editor_title")),
        ],
    )
    .notes(notes)
}

/// WARP 2 warp_preset_menu.
pub fn warp_preset() -> Page {
    Page::new(
        key("warp_preset_title"),
        vec![
            (1, key("warp_preset_streaming")),
            (2, key("warp_preset_cn_direct")),
            (3, key("warp_preset_global")),
        ],
    )
}

/// WARP 4 split_rules_menu / 7 routing_editor_menu: Bash uses
/// letter keys a/d/s/m/i and a/d/u/n/p; numeric layout law maps
/// them to 1.. in the same order, labels verbatim.
pub fn split_rules(rules: Vec<Text>) -> Page {
    Page::new(
        key("split_rules_title"),
        vec![
            (1, key("split_rule_add")),
            (2, key("split_rule_del")),
            (3, key("split_preset_streaming")),
            (4, key("split_preset_social")),
            (5, key("split_preset_ai")),
        ],
    )
    .notes(rules)
}

pub fn routing_editor(rules: Vec<Text>) -> Page {
    let mut notes = vec![key("routing_editor_explain")];
    notes.extend(rules);
    Page::new(
        key("routing_editor_title"),
        vec![
            (1, key("split_rule_add")),
            (2, key("split_rule_del")),
            (3, key("routing_move_up")),
            (4, key("routing_move_down")),
            (5, key("routing_preview_item")),
        ],
    )
    .notes(notes)
}

/// Toolbox 6 swap_menu (11-dns-backup.sh).
pub fn swap(status: Vec<Text>) -> Page {
    Page::new(
        key("swap_menu_title"),
        vec![
            (1, key("swap_opt_1")),
            (2, key("swap_opt_2")),
            (3, key("swap_opt_3")),
            (4, key("swap_opt_4")),
            (5, key("swap_opt_5")),
        ],
    )
    .notes(status)
    .back(key("swap_opt_0"))
}

/// Toolbox 8 host_network_menu (10-users-dns.sh inline six-lang).
pub fn host_network() -> Page {
    Page::new(
        table([
            "网络与地区设置",
            "網路與地區設定",
            "Network and regional settings",
            "ネットワークと地域の設定",
            "Сеть и региональные настройки",
            "تنظیمات شبکه و منطقه‌ای",
        ]),
        vec![
            (
                1,
                table([
                    "IP 协议偏好（IPv4 / IPv6 / 双栈）",
                    "IP 協議偏好（IPv4 / IPv6 / 雙棧）",
                    "IP protocol preference",
                    "IP プロトコルの設定（IPv4 / IPv6 / デュアルスタック）",
                    "Предпочтение IP",
                    "ترجیح IP",
                ]),
            ),
            (
                2,
                table([
                    "本机 DNS（自动测速 / DoT / DoH / 回滚）",
                    "本機 DNS（自動測速 / DoT / DoH / 回滾）",
                    "Host DNS, DNS benchmark, DoT and DoH",
                    "ホスト DNS（自動ベンチマーク / DoT / DoH / ロールバック）",
                    "DNS, автоматическое тестирование производительности, DoT и DoH",
                    "DNS، سنجش خودکار عملکرد، DoT و DoH",
                ]),
            ),
            (
                3,
                table([
                    "时区、Locale 与 NTP",
                    "時區、Locale 與 NTP",
                    "Timezone, locale and NTP",
                    "タイムゾーン、Locale、NTP",
                    "Часовой пояс, локаль и NTP",
                    "منطقه زمانی، locale و NTP",
                ]),
            ),
            (
                4,
                table([
                    "快速/严格模式与下载源",
                    "快速/嚴格模式與下載源",
                    "Fast/strict mode and download source",
                    "高速モード / 厳格モードとダウンロード元",
                    "Режим и источник загрузки",
                    "حالت و منبع دانلود",
                ]),
            ),
        ],
    )
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Host-network 1 ip_preference_menu (inline six-lang).
pub fn ip_pref(current: Text) -> Page {
    Page::new(
        table([
            "IP 协议偏好",
            "IP 協議偏好",
            "IP protocol preference",
            "IP プロトコルの設定",
            "Предпочтение IP-протокола",
            "ترجیح پروتکل IP",
        ]),
        vec![
            (
                1,
                table([
                    "仅 IPv4（监听 0.0.0.0，分享链接优先 IPv4）",
                    "僅 IPv4（監聽 0.0.0.0，分享連結優先 IPv4）",
                    "IPv4 only (0.0.0.0 listener; prefer IPv4 share links)",
                    "IPv4 のみ（0.0.0.0 でリッスンし、共有リンクでは IPv4 を優先）",
                    "Только IPv4 (слушатель 0.0.0.0)",
                    "فقط IPv4 (نشانی شنونده 0.0.0.0)",
                ]),
            ),
            (
                2,
                table([
                    "仅 IPv6（需要可用的全局 IPv6）",
                    "僅 IPv6（需要可用的全域性 IPv6）",
                    "IPv6 only (:: listener; requires working global IPv6)",
                    "IPv6 のみ（利用可能なグローバル IPv6 が必要）",
                    "Только IPv6 (требуется глобальный IPv6)",
                    "فقط IPv6 (نیازمند IPv6 عمومی فعال)",
                ]),
            ),
            (
                3,
                table([
                    "双栈（优先可用 IPv6，否则 IPv4）",
                    "雙棧（優先可用 IPv6，否則 IPv4）",
                    "Dual stack (prefer IPv6 when available, otherwise IPv4)",
                    "デュアルスタック（IPv6 が利用可能な場合は優先し、それ以外は IPv4）",
                    "Два стека (IPv6 при доступности, иначе IPv4)",
                    "دوپشته (در صورت دسترسی IPv6، وگرنه IPv4)",
                ]),
            ),
        ],
    )
    .notes(vec![current])
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Host-network 2 dns_menu (11-dns-backup.sh inline six-lang).
pub fn dns(notes: Vec<Text>) -> Page {
    Page::new(
        same("VPS host DNS"),
        vec![
            (1, table(["自动实测优选 DNS（明文）", "自動實測優選 DNS（明文）", "Auto-benchmark DNS (plain)", "DNS 自動ベンチマーク（平文）", "Автоподбор DNS (без шифрования)", "انتخاب خودکار DNS (ساده)"])),
            (2, table(["自动实测优选 DoT", "自動實測優選 DoT", "Auto-benchmark DNS over TLS (DoT)", "DoT 自動ベンチマーク", "Автоподбор DNS over TLS (DoT)", "انتخاب خودکار DNS روی TLS (DoT)"])),
            (3, table(["自动实测优选 DoH", "自動實測優選 DoH", "Auto-benchmark DNS over HTTPS (DoH)", "DoH 自動ベンチマーク", "Автоподбор DNS over HTTPS (DoH)", "انتخاب خودکار DNS روی HTTPS (DoH)"])),
            (4, table(["自定义明文 DNS（可选 IPv6）", "自定義明文 DNS（可選 IPv6）", "Custom plain DNS", "カスタム平文 DNS（IPv6 は任意）", "Пользовательский DNS без шифрования", "DNS ساده سفارشی"])),
            (5, table(["隐私 DNS DoT（预置 / 自定义）", "隱私 DNS DoT（預置 / 自定義）", "DNS over TLS (presets / custom)", "プライバシー保護 DNS over TLS（DoT、プリセット / カスタム）", "DNS over TLS (пресеты / свой)", "DNS روی TLS (پیش‌فرض / سفارشی)"])),
            (6, table(["隐私 DNS DoH（dnscrypt-proxy 本地转发，Cloudflare）", "隱私 DNS DoH（dnscrypt-proxy 本地轉發，Cloudflare）", "DNS over HTTPS via dnscrypt-proxy (Cloudflare)", "プライバシー保護 DNS over HTTPS（DoH、dnscrypt-proxy ローカル転送、Cloudflare）", "DNS over HTTPS через dnscrypt-proxy (Cloudflare)", "DNS روی HTTPS با dnscrypt-proxy (Cloudflare)"])),
            (7, table(["Cloudflare DNS（明文预置）", "Cloudflare DNS（明文、預設組態）", "Cloudflare DNS (unencrypted preset)", "Cloudflare DNS（プリセット・暗号化なし）", "Cloudflare DNS (предустановленный, без шифрования)", "DNS Cloudflare (پیش‌تنظیم، بدون رمزنگاری)"])),
            (8, table(["Quad9 DNS（明文预置）", "Quad9 DNS（明文、預設組態）", "Quad9 DNS (unencrypted preset)", "Quad9 DNS（プリセット・暗号化なし）", "Quad9 DNS (предустановленный, без шифрования)", "DNS Quad9 (پیش‌تنظیم، بدون رمزنگاری)"])),
            (9, table(["回滚到上次 DNS 修改前快照", "回滾到上次 DNS 修改前快照", "Restore the previous DNS snapshot", "前回の DNS 変更前のスナップショットにロールバック", "Восстановить предыдущую конфигурацию", "بازگردانی تنظیمات قبلی DNS"])),
            (10, table(["DNS 三模式设置（v4/v6/双栈）", "DNS 三模式設定（v4/v6/雙棧）", "DNS tri-mode setup (v4/v6/dual)", "DNS 三モード設定 (v4/v6/デュアル)", "Настройка DNS (v4/v6/dual)", "تنظیم DNS سه‌حالته (v4/v6/dual)"])),
        ],
    )
    .notes(notes)
    .back(key("dns_menu_back"))
}

/// Host-network 3 timezone_locale_ntp_menu (inline six-lang).
pub fn timezone(status: Text) -> Page {
    Page::new(
        table([
            "时间、时区与地区",
            "時間、時區與地區",
            "Time, timezone and locale",
            "時刻、タイムゾーン、Locale",
            "Время, часовой пояс и локаль",
            "زمان، منطقه زمانی و locale",
        ]),
        vec![
            (
                1,
                table([
                    "查看全部时区并按编号选择",
                    "檢視全部時區並按編號選擇",
                    "Browse all time zones by number",
                    "すべてのタイムゾーンを一覧表示し、番号で選択",
                    "Все часовые пояса по номерам",
                    "نمایش همه مناطق زمانی با شماره",
                ]),
            ),
            (
                2,
                table([
                    "搜索时区后按编号选择",
                    "搜尋時區後按編號選擇",
                    "Search a time zone and select by number",
                    "タイムゾーンを検索して番号で選択",
                    "Поиск часового пояса",
                    "جست‌وجو و انتخاب منطقه زمانی",
                ]),
            ),
            (
                3,
                table([
                    "选择已安装的系统 Locale",
                    "選擇已安裝的系統 Locale",
                    "Select an installed system locale",
                    "インストール済みのシステム Locale を選択",
                    "Выбрать установленную локаль",
                    "انتخاب locale نصب‌شده",
                ]),
            ),
            (
                4,
                table([
                    "启用 NTP 自动时间同步",
                    "啟用 NTP 自動時間同步",
                    "Enable NTP time synchronization",
                    "NTP による時刻の自動同期を有効化",
                    "Включить синхронизацию времени NTP",
                    "فعال‌کردن همگام‌سازی زمان NTP",
                ]),
            ),
            (
                5,
                table([
                    "回滚到时区修改前快照",
                    "回滾到時區修改前快照",
                    "Restore the previous timezone",
                    "タイムゾーン変更前のスナップショットにロールバック",
                    "Восстановить предыдущий часовой пояс",
                    "بازگردانی منطقه زمانی قبلی",
                ]),
            ),
        ],
    )
    .notes(vec![status])
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Host-network 4 ux_mode_menu (inline six-lang) + download
/// source lines as notes.
pub fn ux_mode(notes: Vec<Text>) -> Page {
    Page::new(
        table([
            "运行模式与核心版本策略",
            "執行模式與核心版本策略",
            "Runtime mode and core version policy",
            "実行モードとコアバージョンのポリシー",
            "Режим работы и политика версий ядер",
            "حالت اجرا و سیاست نسخه هسته‌ها",
        ]),
        vec![
            (
                1,
                table([
                    "严格模式",
                    "嚴格模式",
                    "Strict mode",
                    "厳格モード",
                    "Строгий режим",
                    "حالت سخت‌گیرانه",
                ]),
            ),
            (
                2,
                table([
                    "快速模式（只跳过非关键确认）",
                    "快速模式（只跳過非關鍵確認）",
                    "Fast mode (skips only non-critical confirmations)",
                    "高速モード（重要でない確認のみをスキップ）",
                    "Быстрый режим (пропускаются только некритичные подтверждения)",
                    "حالت سریع (فقط از تأییدهای غیرحیاتی صرف‌نظر می‌شود)",
                ]),
            ),
            (
                3,
                table([
                    "查看正式稳定版策略与固定容灾版本",
                    "檢視正式穩定版策略與固定容災版本",
                    "Show stable version policy and recovery pins",
                    "公式安定版のポリシーと固定リカバリバージョンを表示",
                    "Политика стабильных версий и закреплённые резервные версии",
                    "سیاست نسخه پایدار و نسخه‌های بازیابی",
                ]),
            ),
        ],
    )
    .notes(notes)
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Toolbox 9/10 run_local_sni_(mini_)benchmark: confirm page.
pub fn sni_run(mini: bool) -> Page {
    Page::new(
        key(if mini {
            "run_local_sni_mini_benchmark_title"
        } else {
            "run_local_sni_benchmark_title"
        }),
        vec![(
            1,
            key(if mini {
                "confirm_local_sni_mini"
            } else {
                "confirm_local_sni_full"
            }),
        )],
    )
}

/// Toolbox 11 show_sni_preference_records.
pub fn sni_records(notes: Vec<Text>) -> Page {
    Page::new(key("sr_title"), vec![]).notes(notes)
}

/// Toolbox 12 node_sni_menu: inbound rows are dynamic options,
/// patrol is the last option (Bash i+1).
pub fn node_sni(options: Vec<(u32, Text)>, notes: Vec<Text>) -> Page {
    Page::new(key("tb_nsni"), options)
        .notes(notes)
        .back(key("mu_back_word"))
}

/// Toolbox 13 backup_restore_menu (inline six-lang options).
pub fn backup() -> Page {
    Page::new(
        key("backup_restore_menu_title"),
        vec![
            (
                1,
                table([
                    "备份当前 A-Box 配置",
                    "備份當前 A-Box 配置",
                    "Backup current A-Box configuration",
                    "現在の A-Box 設定をバックアップ",
                    "Резервное копирование текущей конфигурации A-Box",
                    "پشتیبان‌گیری از پیکربندی فعلی A-Box",
                ]),
            ),
            (
                2,
                table([
                    "从备份恢复",
                    "從備份恢復",
                    "Restore from backup",
                    "バックアップから復元",
                    "Восстановление из резервной копии",
                    "بازیابی از پشتیبان",
                ]),
            ),
            (
                3,
                table([
                    "将恢复密钥导出到独立介质",
                    "將恢復金鑰匯出到獨立介質",
                    "Export recovery key to a separate medium",
                    "復旧キーを別の媒体にエクスポート",
                    "Экспорт ключа восстановления на отдельный носитель",
                    "صدور کلید بازیابی به رسانه جداگانه",
                ]),
            ),
            (
                4,
                table([
                    "将旧版备份安全转换为 manifest v4",
                    "將舊版備份安全轉換為 manifest v4",
                    "Convert a legacy backup to manifest v4",
                    "旧バージョンのバックアップを manifest v4 に安全に変換",
                    "Конвертация старой резервной копии в manifest v4",
                    "تبدیل پشتیبان قدیمی به manifest v4",
                ]),
            ),
            (
                5,
                table([
                    "清理分离的恢复密钥",
                    "清理分離的復原金鑰",
                    "Clean up separated recovery keys",
                    "分離された復旧キーをクリーンアップ",
                    "Очистка отделённых ключей восстановления",
                    "پاک‌سازی کلیدهای بازیابی جداگانه",
                ]),
            ),
        ],
    )
    // N-40: default backups live in /root/A-Box-backups (0700,
    // kept across uninstall); legacy /etc/ddr/backups bundles
    // still restore. Inline six-language note (no i18n_data key).
    .notes(vec![table([
        "默认备份目录：/root/A-Box-backups（卸载保留）；旧目录 /etc/ddr/backups 的备份仍可恢复",
        "預設備份目錄：/root/A-Box-backups（解除安裝保留）；舊目錄 /etc/ddr/backups 的備份仍可還原",
        "Default backup directory: /root/A-Box-backups (kept across uninstall); legacy /etc/ddr/backups bundles still restore",
        "既定のバックアップ先：/root/A-Box-backups（アンインストール後も保持）；旧 /etc/ddr/backups のバックアップも復元可能",
        "Каталог резервных копий по умолчанию: /root/A-Box-backups (сохраняется при удалении); старые копии из /etc/ddr/backups восстанавливаются",
        "پوشه پیش‌فرض پشتیبان: /root/A-Box-backups (هنگام حذف حفظ می‌شود)؛ پشتیبان‌های قدیمی /etc/ddr/backups قابل بازیابی‌اند",
    ])])
    .back(table(["返回", "返回", "Back", "戻る", "Назад", "بازگشت"]))
}

/// Toolbox 14 multi_user_menu: inbound rows + export/Hy2/notify
/// dynamic options built by the caller.
pub fn users(options: Vec<(u32, Text)>, notes: Vec<Text>) -> Page {
    Page::new(key("mu_title"), options)
        .notes(notes)
        .back(key("mu_back_word"))
}

/// Multi-user inbound page: options mu_a1..mu_a9 verbatim.
pub fn users_inbound(title: String, notes: Vec<Text>) -> Page {
    Page::new(
        raw(title),
        (1..=9u32)
            .map(|n| {
                (
                    n,
                    key(match n {
                        1 => "mu_a1",
                        2 => "mu_a2",
                        3 => "mu_a3",
                        4 => "mu_a4",
                        5 => "mu_a5",
                        6 => "mu_a6",
                        7 => "mu_a7",
                        8 => "mu_a8",
                        _ => "mu_a9",
                    }),
                )
            })
            .collect(),
    )
    .notes(notes)
    .back(key("mu_back_word"))
}

/// Toolbox 15 wallos_menu (12-wallos.sh).
pub fn wallos() -> Page {
    Page::new(
        key("wl_menu_title"),
        vec![
            (1, key("wl_menu_install")),
            (2, key("wl_menu_status")),
            (3, key("wl_menu_backup")),
            (4, key("wl_menu_remove")),
            (5, key("wl_menu_rollback")),
            (6, key("wl_menu_repair")),
            (7, key("wl_menu_abandon")),
        ],
    )
    .back(key("mu_back_word"))
}

/// Toolbox 16 manage_specified_ip: pick-port page, then action
/// page (09-units-deploy.sh specip_* keys).
pub fn specified_ip_pick(ports: Vec<(u32, Text)>) -> Page {
    Page::new(key("specip_title"), ports)
        .notes(vec![
            key("specip_intro"),
            key("specip_chain_warn"),
            key("specip_pick_port"),
        ])
        .back(key("specip_back"))
}

pub fn specified_ip_action(selected: Text, ssh_label: Text) -> Page {
    Page::new(
        key("specip_title"),
        vec![
            (1, key("specip_add_ip")),
            (2, key("specip_remove_ip")),
            (3, key("specip_enable_mode")),
            (4, key("specip_open_all")),
            (5, ssh_label),
        ],
    )
    .notes(vec![selected])
    .back(key("specip_back"))
}

/// Toolbox 17 shortcut_custom_menu (04-registry.sh sc_tb_*).
pub fn shortcut(current: Vec<Text>) -> Page {
    Page::new(
        key("sc_tb_title"),
        vec![
            (1, key("sc_tb_opt1")),
            (2, key("sc_tb_opt2")),
            (3, key("sc_tb_opt3")),
        ],
    )
    .notes(current)
    .back(key("sc_tb_opt0"))
}

/// Toolbox 18 ssh_settings_menu (16-optbatch.sh). Despite the
/// Bash function name this page is key-only-specific, not
/// generic SSH settings: toolbox 18's action is ssh-key-only
/// and options 1-3 are its guide / trial / confirm, so the
/// title intentionally reuses the entry label ssh_key_only_item
/// (no ssh_settings_title key exists in the i18n table).
/// diagnostics() above follows the same title = option 1
/// convention; these are the only two such pages.
pub fn ssh() -> Page {
    Page::new(
        key("ssh_key_only_item"),
        vec![
            (1, key("ssh_key_only_item")),
            (2, key("opt_menu_ssh_trial")),
            (3, key("opt_menu_trial_confirm")),
        ],
    )
}

/// Toolbox 20 A-UI panel page. Labels are six-language tables
/// (main.rs carries no hardcoded zh literals by policy).
pub fn a_ui(status: Text) -> Page {
    let item = |n: u32, t: [&'static str; 6]| (n, table(t));
    Page::new(
        same("A-UI"),
        vec![
            item(
                1,
                [
                    "启用远程面板（浏览器随时打开，打印网址+二维码+凭证）",
                    "啟用遠端面板（瀏覽器隨時打開，列印網址+二維碼+憑證）",
                    "Enable remote panel (browser anytime, prints URL+QR+credential)",
                    "リモートパネル有効化（URL+QR+認証情報を表示）",
                    "Включить удалённую панель (URL+QR+данные)",
                    "فعال‌سازی پنل راه‌دور (URL+QR+اطلاعات ورود)",
                ],
            ),
            item(
                2,
                [
                    "关闭远程面板",
                    "關閉遠端面板",
                    "Disable remote panel",
                    "リモートパネル無効化",
                    "Отключить удалённую панель",
                    "غیرفعال‌سازی پنل راه‌دور",
                ],
            ),
            item(
                3,
                [
                    "重置远程凭证（旧网址/凭证立即作废）",
                    "重置遠端憑證（舊網址/憑證立即作廢）",
                    "Reset remote credential (old URL/credential die now)",
                    "リモート認証情報をリセット",
                    "Сбросить удалённые данные",
                    "بازنشانی اطلاعات ورود راه‌دور",
                ],
            ),
            item(
                4,
                [
                    "启用本机面板（127.0.0.1:18080，备用）",
                    "啟用本機面板（127.0.0.1:18080，備用）",
                    "Enable local panel (127.0.0.1:18080, backup)",
                    "ローカルパネル有効化（予備）",
                    "Включить локальную панель (запасная)",
                    "فعال‌سازی پنل محلی (پشتیبان)",
                ],
            ),
            item(
                5,
                [
                    "停用 A-UI 面板",
                    "停用 A-UI 面板",
                    "Disable A-UI panel",
                    "A-UI パネルを無効化",
                    "Отключить панель A-UI",
                    "غیرفعال‌سازی پنل A-UI",
                ],
            ),
            item(
                6,
                [
                    "生成一次性登录令牌（enroll，10 分钟）",
                    "產生一次性登入令牌（enroll，10 分鐘）",
                    "Generate one-time login token (enroll, 10 min)",
                    "ワンタイムログイントークン生成（10分）",
                    "Создать одноразовый токен входа (10 мин)",
                    "ساخت توکن ورود یک‌بارمصرف (۱۰ دقیقه)",
                ],
            ),
            item(
                7,
                [
                    "查看 A-UI 状态",
                    "查看 A-UI 狀態",
                    "A-UI status",
                    "A-UI の状態",
                    "Статус A-UI",
                    "وضعیت A-UI",
                ],
            ),
        ],
    )
    .notes(vec![status])
}

/// Toolbox 19 cn_block_menu (15-fusion.sh): title carries the
/// user-fixed subtitle, description is the fixed explain text.
pub fn cn_block(lang: &str, status: Text) -> Page {
    Page::new(
        raw(format!(
            "{}（{}）",
            trx(lang, "cn_block_title"),
            trx(lang, "cn_block_subtitle")
        )),
        vec![
            (1, key("cn_block_enable_item")),
            (2, key("cn_block_disable_item")),
            (3, key("cn_block_refresh_item")),
            (4, key("cn_block_tier_toggle_item")),
            (5, key("cn_block_hktwmo_toggle_item")),
            (6, key("cn_block_ip_merge_toggle_item")),
            (
                7,
                table([
                    "可选白名单包开关（全部）",
                    "可選白名單包開關（全部）",
                    "Optional whitelist packs (all) on/off",
                    "任意ホワイトリストパック（全部）切替",
                    "Дополнительные пакеты белого списка (все)",
                    "بسته‌های اختیاری فهرست سفید (همه)",
                ]),
            ),
            (
                8,
                table([
                    "广告域名拦截开关（仅 Xray）",
                    "廣告域名攔截開關（僅 Xray）",
                    "Ads domain block on/off (Xray only)",
                    "広告ドメイン遮断切替（Xrayのみ）",
                    "Блокировка рекламы (только Xray)",
                    "مسدودسازی تبلیغات (فقط Xray)",
                ]),
            ),
        ],
    )
    .notes(vec![key("cn_block_explain"), status])
}

/// Main 19 language_menu (03-validate.sh).
pub fn language() -> Page {
    Page::new(
        key("lang_title"),
        vec![
            (1, key("language_menu_simplified_chinese")),
            (2, key("language_menu_traditional_chinese")),
            (3, same("English")),
            (4, key("language_menu_japanese")),
            (5, same("Русский")),
            (6, same("فارسی")),
        ],
    )
    .back(key("language_menu_back"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_e3_invalid_line_sanitizes_and_truncates() {
        let osc = invalid_line("en", Theme::plain(), "\u{1b}]52;c;SGVsbG8=\u{7}");
        assert!(!osc.contains('\u{1b}'), "{osc:?}");
        assert!(!osc.contains('\u{7}'), "{osc:?}");
        let long = invalid_line("en", Theme::plain(), &"9".repeat(5000));
        assert!(long.chars().count() < 100, "{}", long.chars().count());
    }

    #[test]
    fn ds93_invalid_line_strips_bidi_controls() {
        // Cf bidi controls/marks are not char::is_control() (Cc),
        // so they used to survive into the echo and reorder it.
        for c in [
            '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200e}', '\u{200f}', '\u{61c}',
        ] {
            let out = invalid_line("en", Theme::plain(), &format!("a{c}b"));
            assert!(!out.contains(c), "U+{:04X} survived: {out:?}", c as u32);
            assert!(out.ends_with(": ab"), "{out:?}");
        }
        // ZWNJ is legitimate Persian orthography, not a bidi
        // control: it must not be stripped with the Cf set.
        let fa = invalid_line("fa", Theme::plain(), "می\u{200c}خواهم");
        assert!(fa.contains('\u{200c}'), "{fa:?}");
    }

    #[test]
    fn ds93_invalid_line_fa_isolates_ltr_echo() {
        let fa = invalid_line("fa", Theme::plain(), "abc 123");
        assert!(fa.contains("\u{2066}abc 123\u{2069}"), "{fa:?}");
        // Other languages stay byte-identical (no isolates), and
        // a Persian-only echo needs none.
        let en = invalid_line("en", Theme::plain(), "abc 123");
        assert!(en.ends_with(": abc 123"), "{en:?}");
        assert!(!en.contains('\u{2066}'), "{en:?}");
        let fa_only = invalid_line("fa", Theme::plain(), "سلام");
        assert!(!fa_only.contains('\u{2066}'), "{fa_only:?}");
        // A user-supplied isolate is stripped, not passed through
        // unbalanced; only the renderer's own balanced pair stays.
        let spoof = invalid_line("fa", Theme::plain(), "\u{2066}abc");
        assert_eq!(spoof.matches('\u{2066}').count(), 1, "{spoof:?}");
        assert_eq!(spoof.matches('\u{2069}').count(), 1, "{spoof:?}");
    }

    fn all_pages() -> Vec<Page> {
        vec![
            view_nodes(),
            ota(),
            core_rollback(vec![]),
            optimize(false),
            cleanup(),
            traffic(vec![]),
            more_protocols(),
            argo(),
            xhttp(),
            xhttp_cdn(raw("off")),
            uninstall(),
            diagnostics(),
            warp(vec![]),
            warp_preset(),
            split_rules(vec![]),
            routing_editor(vec![]),
            swap(vec![]),
            host_network(),
            ip_pref(raw("dual")),
            dns(vec![]),
            timezone(raw("UTC")),
            ux_mode(vec![]),
            sni_run(false),
            sni_run(true),
            sni_records(vec![]),
            node_sni(vec![(1, key("opt_menu_patrol"))], vec![]),
            backup(),
            users(vec![], vec![]),
            users_inbound("vless-in".into(), vec![]),
            wallos(),
            specified_ip_pick(vec![]),
            specified_ip_action(raw("443"), key("specip_ssh_none")),
            shortcut(vec![]),
            ssh(),
            cn_block("zh", raw("off")),
            language(),
        ]
    }

    #[test]
    fn every_page_renders_rule_title_options_back() {
        for page in all_pages() {
            for lang in i18n::LANGS {
                let out = render(lang, Theme::plain(), &page);
                assert!(out.starts_with(&"=".repeat(70)), "{lang} {out}");
                assert!(out.contains("\n0.  "), "{lang} {out}");
                // No unresolved i18n key leaks as its own label.
                for (_, label) in &page.options {
                    if let Text::Key(k) = label {
                        assert_ne!(label.resolve(lang), *k, "{lang} {k}");
                    }
                }
            }
        }
    }

    #[test]
    fn zh_titles_and_options_verbatim() {
        let cases: Vec<(Page, &str, &str)> = vec![
            (
                ota(),
                "脚本 OTA、Xray Geo 与核心无损升级",
                "升级 A-Box 核心脚本",
            ),
            (
                more_protocols(),
                "更多协议",
                "Trojan-Reality (Xray/sing-box)",
            ),
            (
                cn_block("zh", raw("")),
                "屏蔽大陆域名与 IP（屏蔽偷偷向大陆服务器上报信息的域名与IP）",
                "开启大陆黑名单",
            ),
            (
                host_network(),
                "网络与地区设置",
                "本机 DNS（自动测速 / DoT / DoH / 回滚）",
            ),
            (backup(), "备份", "将旧版备份安全转换为 manifest v4"),
            (warp(vec![]), "WARP 与分流管理", "分流规则编辑器"),
        ];
        for (page, title, opt) in cases {
            let out = render("zh", Theme::plain(), &page);
            assert!(out.contains(title), "{out}");
            assert!(out.contains(opt), "{out}");
        }
        assert!(manual_text("zh").contains("20 彻底卸载脚本与核心。"));
        assert!(!manual_text("zh").contains("r/R"));
        assert_eq!(select_prompt("zh", 6), "请选择 [0-6]：");
        assert_eq!(select_prompt("en", 6), "Select [0-6]: ");
    }

    #[test]
    fn trx_resolves_former_extra_keys_from_i18n_table() {
        // Keys that used to live in the duplicate EXTRA_KEYS table
        // must resolve from i18n_data in every language.
        for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
            for key in [
                "core_rollback_title",
                "opt_menu_patrol",
                "cn_block_title",
                "routing_editor_title",
                "opt_menu_title",
            ] {
                let v = trx(lang, key);
                assert!(!v.is_empty() && v != key, "{lang}:{key} -> {v:?}");
                assert_eq!(v, i18n::tr(lang, key));
            }
        }
    }

    #[test]
    fn status_lines_localized_six_langs() {
        // XHTTP-CDN: localized state word in every language, the
        // domain/port/path facts present, no raw enabled= string.
        for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
            let s = xhttp_cdn_status(lang, true, "cdn.example.invalid", 2083, "/xhttp-cdn");
            assert!(s.contains("cdn.example.invalid"), "{lang}: {s}");
            assert!(s.contains("2083"), "{lang}: {s}");
            assert!(s.contains("/xhttp-cdn"), "{lang}: {s}");
            assert!(!s.contains("enabled="), "{lang}: {s}");
            let off = xhttp_cdn_status(lang, false, "cdn.example.invalid", 2083, "/xhttp-cdn");
            assert_ne!(s, off, "{lang} on/off must differ");
        }
        assert!(
            xhttp_cdn_status("en", true, "cdn.example.invalid", 2083, "/xhttp-cdn")
                .starts_with("Status: enabled")
        );
        assert!(
            xhttp_cdn_status("zh", true, "cdn.example.invalid", 2083, "/xhttp-cdn")
                .contains("已启用")
        );
        // CN block: 220 = 60 essential + 160 suggested composition
        // in every language; no raw cn_block=/tier= keys.
        for lang in ["zh", "zh-tw", "en", "ja", "ru", "fa"] {
            let s = cn_block_status(lang, false, "full", false, true, 220, 60, 160);
            assert!(s.contains("220"), "{lang}: {s}");
            assert!(s.contains("60"), "{lang}: {s}");
            assert!(s.contains("160"), "{lang}: {s}");
            assert!(!s.contains("cn_block="), "{lang}: {s}");
            assert!(!s.contains("tier="), "{lang}: {s}");
            assert!(!s.contains("whitelist="), "{lang}: {s}");
        }
        assert!(
            cn_block_status("en", true, "full", false, true, 220, 60, 160)
                .contains("(60 essential + 160 suggested)")
        );
        assert!(
            cn_block_status("zh", true, "full", false, true, 220, 60, 160)
                .contains("220 (60 必需 + 160 建议)")
        );
        // Optional packs on top of full are named, not hidden.
        assert!(
            cn_block_status("en", true, "full", false, true, 232, 60, 160)
                .contains("+ 12 optional packs")
        );
        // fa page render isolates the Latin domain fragment.
        let page = xhttp_cdn(raw(xhttp_cdn_status(
            "fa",
            true,
            "cdn.example.invalid",
            2083,
            "/xhttp-cdn",
        )));
        let out = render("fa", Theme::plain(), &page);
        assert!(out.contains("\u{2066}cdn.example.invalid\u{2069}"), "{out}");
    }

    #[test]
    fn ds94_ssh_title_is_toolbox18_entry_label_in_all_langs() {
        // shard-94 claimed the ssh() title must not reuse option
        // 1's key because the page is generic SSH settings.
        // Toolbox 18 itself is the key-only entry and every
        // option is key-only-specific, so the title
        // intentionally equals that entry label (zh/zh-tw
        // verbatim); the suggested ssh_settings_title key does
        // not resolve in the i18n table.
        let page = ssh();
        let entry = crate::menu::find(crate::menu::TOOLBOX_ITEMS, 18).unwrap();
        assert_eq!(entry.action, "ssh-key-only");
        for lang in i18n::LANGS {
            let title = page.title.resolve(lang);
            assert_ne!(title, "ssh_key_only_item", "{lang} title unresolved");
            assert_eq!(title, page.options[0].1.resolve(lang), "{lang}");
            let out = render(lang, Theme::plain(), &page);
            // fa render bidi-isolates the Latin SSH fragment;
            // compare with isolates stripped.
            let plain: String = out
                .chars()
                .filter(|c| !matches!(c, '\u{2066}' | '\u{2069}'))
                .collect();
            assert!(plain.contains(&title), "{lang} {out}");
        }
        assert_eq!(page.title.resolve("zh"), entry.label_for("zh"));
        assert_eq!(page.title.resolve("zh-tw"), entry.label_for("zh-tw"));
        assert_eq!(trx("zh", "ssh_settings_title"), "ssh_settings_title");
        // diagnostics() is the only other title = option 1 page.
        let diag = diagnostics();
        assert_eq!(diag.title.resolve("zh"), diag.options[0].1.resolve("zh"));
    }

    #[test]
    fn colored_render_has_cyan_number_and_bold_green_title() {
        let out = render("zh", Theme::colored(), &ota());
        assert!(out.contains("\x1b[38;2;0;170;255m"), "{out:?}");
        assert!(out.contains("\x1b[1m\x1b[0;32m"), "{out:?}");
        let out = render("zh", Theme::colored(), &uninstall());
        assert!(out.contains("\x1b[1m\x1b[0;31m"), "{out:?}");
    }
}
