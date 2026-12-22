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
// Scanner is a small Rust lexer, not line grep: it skips line and
// (nested) block comments, decodes normal/raw/byte string literals
// including \u{...} escapes across lines, skips char literals and
// lifetimes, and skips only the item following each #[cfg(test)]
// (production code after a test module is still scanned).
fn is_chinese(c: char) -> bool {
    matches!(c,
        '\u{3000}'..='\u{303f}'   // CJK punctuation
        | '\u{3400}'..='\u{4dbf}' // Ext A
        | '\u{4e00}'..='\u{9fff}' // Unified
        | '\u{f900}'..='\u{faff}' // Compatibility
        | '\u{fe30}'..='\u{fe6f}' // CJK compat forms
        | '\u{ff00}'..='\u{ff60}' // Fullwidth
        | '\u{20000}'..='\u{2fa1f}') // Ext B.. compat supplement
}

struct Lexer {
    chars: Vec<char>,
    i: usize,
    line: usize,
}

impl Lexer {
    fn peek(&self, n: usize) -> Option<char> {
        self.chars.get(self.i + n).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek(0)?;
        if c == '\n' {
            self.line += 1;
        }
        self.i += 1;
        Some(c)
    }
    fn starts_with(&self, s: &str) -> bool {
        s.chars().enumerate().all(|(n, c)| self.peek(n) == Some(c))
    }
    fn skip_line_comment(&mut self) {
        while let Some(c) = self.peek(0) {
            if c == '\n' {
                break;
            }
            self.bump();
        }
    }
    fn skip_block_comment(&mut self) {
        let mut depth = 0usize;
        while self.peek(0).is_some() {
            if self.starts_with("/*") {
                depth += 1;
                self.bump();
                self.bump();
            } else if self.starts_with("*/") {
                depth -= 1;
                self.bump();
                self.bump();
                if depth == 0 {
                    break;
                }
            } else {
                self.bump();
            }
        }
    }
    /// Consume a "..." literal (opening quote at cursor), return
    /// decoded contents.
    fn string_literal(&mut self) -> String {
        self.bump(); // opening quote
        let mut out = String::new();
        while let Some(c) = self.bump() {
            match c {
                '"' => break,
                '\\' => match self.bump() {
                    Some('u') => {
                        if self.peek(0) == Some('{') {
                            self.bump();
                            let mut hex = String::new();
                            while let Some(d) = self.bump() {
                                if d == '}' {
                                    break;
                                }
                                if d != '_' {
                                    hex.push(d);
                                }
                            }
                            if let Some(ch) =
                                u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                            {
                                out.push(ch);
                            }
                        }
                    }
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\n') => {
                        // Line continuation: skip leading whitespace.
                        while matches!(self.peek(0), Some(' ' | '\t' | '\r' | '\n')) {
                            self.bump();
                        }
                    }
                    Some(other) => out.push(other),
                    None => break,
                },
                _ => out.push(c),
            }
        }
        out
    }
    /// If cursor is at r#*" / br#*" / b" , consume and return
    /// contents; else None without consuming.
    fn raw_or_byte_string(&mut self) -> Option<String> {
        let save = (self.i, self.line);
        if self.peek(0) == Some('b') {
            self.bump();
            if self.peek(0) == Some('"') {
                return Some(self.string_literal());
            }
        }
        if self.peek(0) == Some('r') {
            self.bump();
            let mut hashes = 0usize;
            while self.peek(0) == Some('#') {
                hashes += 1;
                self.bump();
            }
            if self.peek(0) == Some('"') {
                self.bump();
                let mut out = String::new();
                loop {
                    match self.bump() {
                        None => break,
                        Some('"') => {
                            let mut ok = true;
                            for n in 0..hashes {
                                if self.peek(n) != Some('#') {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                for _ in 0..hashes {
                                    self.bump();
                                }
                                break;
                            }
                            out.push('"');
                        }
                        Some(c) => out.push(c),
                    }
                }
                return Some(out);
            }
        }
        self.i = save.0;
        self.line = save.1;
        None
    }
    /// Consume a char literal if present ('x', '\n', '\u{4e2d}');
    /// lifetimes ('a, 'static) are left alone.
    fn char_literal(&mut self) -> Option<char> {
        if self.peek(0) != Some('\'') {
            return None;
        }
        // '\u{...}' / '\n' etc.
        if self.peek(1) == Some('\\') {
            let save = (self.i, self.line);
            self.bump();
            self.bump();
            let decoded = match self.bump() {
                Some('u') if self.peek(0) == Some('{') => {
                    self.bump();
                    let mut hex = String::new();
                    while let Some(d) = self.bump() {
                        if d == '}' {
                            break;
                        }
                        if d != '_' {
                            hex.push(d);
                        }
                    }
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                Some('n') => Some('\n'),
                Some('t') => Some('\t'),
                Some('r') => Some('\r'),
                Some(other) => Some(other),
                None => None,
            };
            if self.peek(0) == Some('\'') {
                self.bump();
                return decoded;
            }
            self.i = save.0;
            self.line = save.1;
            return None;
        }
        if self.peek(2) == Some('\'') && self.peek(1) != Some('\n') {
            self.bump();
            let c = self.bump();
            self.bump();
            return c;
        }
        None
    }
    /// Skip one item (balanced braces, or up to ';').
    fn skip_item(&mut self) {
        // Skip whitespace, comments and further attributes.
        loop {
            match self.peek(0) {
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                _ if self.starts_with("//") => self.skip_line_comment(),
                _ if self.starts_with("/*") => self.skip_block_comment(),
                Some('#') if self.peek(1) == Some('[') => {
                    let mut depth = 0usize;
                    while let Some(c) = self.bump() {
                        match c {
                            '[' => depth += 1,
                            ']' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => break,
            }
        }
        let mut depth = 0usize;
        let mut saw_brace = false;
        while let Some(c) = self.peek(0) {
            if self.starts_with("//") {
                self.skip_line_comment();
            } else if self.starts_with("/*") {
                self.skip_block_comment();
            } else if c == '"' {
                self.string_literal();
            } else if self.raw_or_byte_string().is_some() || self.char_literal().is_some() {
            } else {
                self.bump();
                match c {
                    '{' => {
                        depth += 1;
                        saw_brace = true;
                    }
                    '}' => {
                        depth -= 1;
                        if saw_brace && depth == 0 {
                            break;
                        }
                    }
                    ';' if !saw_brace => break,
                    _ => {}
                }
            }
        }
    }
}

fn hardcoded_chinese_literals(src: &str) -> Vec<(usize, String)> {
    let mut lx = Lexer {
        chars: src.chars().collect(),
        i: 0,
        line: 1,
    };
    let mut bad = Vec::new();
    while let Some(c) = lx.peek(0) {
        if lx.starts_with("#[cfg(test)]") {
            for _ in 0.."#[cfg(test)]".len() {
                lx.bump();
            }
            lx.skip_item();
        } else if lx.starts_with("//") {
            lx.skip_line_comment();
        } else if lx.starts_with("/*") {
            lx.skip_block_comment();
        } else if c == '"' {
            let line = lx.line;
            let lit = lx.string_literal();
            if lit.chars().any(is_chinese) {
                bad.push((line, lit));
            }
        } else if let Some(lit) = lx.raw_or_byte_string() {
            if lit.chars().any(is_chinese) {
                bad.push((lx.line, lit));
            }
        } else if let Some(ch) = lx.char_literal() {
            if is_chinese(ch) {
                bad.push((lx.line, ch.to_string()));
            }
        } else {
            lx.bump();
        }
    }
    bad
}

#[test]
fn v202_chinese_scanner_lexer_cases() {
    // Raw multi-line, \u escape, fullwidth punct: caught.
    assert_eq!(
        hardcoded_chinese_literals("let s = r#\"\n中文\"#;").len(),
        1
    );
    assert_eq!(
        hardcoded_chinese_literals(r#"let s = "\u{4e2d}\u{6587}";"#).len(),
        1
    );
    assert_eq!(hardcoded_chinese_literals("let s = \"ok。\";").len(), 1);
    assert_eq!(hardcoded_chinese_literals("let c = '中';").len(), 1);
    // Comments (incl. block with quotes) and test items: ignored,
    // and production code after a test module is still scanned.
    assert!(hardcoded_chinese_literals("/* \"中文\" */ let s = \"ok\";").is_empty());
    assert!(hardcoded_chinese_literals("// \"中文\"\nlet s = \"ok\";").is_empty());
    let src = "#[cfg(test)]\nmod t { fn f() { let s = \"中文\"; } }\nlet s = \"中文\";";
    assert_eq!(hardcoded_chinese_literals(src).len(), 1);
    let src = "#[cfg(test)]\nuse std::fmt;\nlet s = \"ok\";";
    assert!(hardcoded_chinese_literals(src).is_empty());
    // Lifetimes and brace char literals do not derail the lexer.
    let src = "fn f<'a>(x: &'a str) -> &'a str { let c = '{'; x }";
    assert!(hardcoded_chinese_literals(src).is_empty());
}

#[test]
fn v202_main_rs_has_no_hardcoded_chinese_literals() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")).unwrap();
    let bad = hardcoded_chinese_literals(&src);
    assert!(bad.is_empty(), "hardcoded zh literals: {bad:?}");
}
