//! Single domain-name validator (v202 unification).
//!
//! Before v202 this logic existed in eight near-copies
//! (envfile, manifest, core, proto, dns::valid_dot_name,
//! argo_cdn::valid_domain, argo_cdn::valid_routing_domain,
//! health, wallos_acme) whose rules had drifted in ways that
//! were mostly caller semantics, not bugs. The caller semantics
//! are preserved exactly as named presets below; the shared
//! mechanics (label shape, length caps, TLD rule) live only
//! here. Two drift bugs were tightened, both fail-closed:
//!   * argo routing domains had no 63-char label cap;
//!   * wallos accepted a punycode TLD whose body starts with
//!     '-' (`example.xn---a`), which health/argo rejected.
//!
//! Differential fixtures against verbatim copies of the old
//! implementations live in this module's tests.
//!
//! IDN note: raw Unicode labels are rejected by every preset
//! (charset is ASCII); callers that accept user-typed IDN must
//! punycode-encode first, as before. Underscores are rejected
//! everywhere (no preset ever allowed them in a domain).

/// TLD rule: any label shape, or the Bash `valid_domain` shape
/// (2..=63 ASCII letters, or an `xn--` punycode label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TldRule {
    Any,
    AlphaOrPuny {
        /// health/wallos match `xn--` case-insensitively,
        /// argo only lowercase (its fixed domain is stored
        /// as typed and matched against certificates verbatim).
        puny_case_insensitive: bool,
        /// Minimum punycode body length: wallos required a
        /// >=6-char TLD label (body >=2), health/argo >=1.
        puny_min_body: usize,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct DomainRules {
    pub min_len: usize,
    pub require_dot: bool,
    pub allow_trailing_dot: bool,
    pub lowercase_only: bool,
    pub tld: TldRule,
}

/// Bash `valid_domain` as used for SNI / ACME hostnames
/// (health, wallos_acme): mixed case, dot required, strict TLD.
pub const STRICT: DomainRules = DomainRules {
    min_len: 1,
    require_dot: true,
    allow_trailing_dot: false,
    lowercase_only: false,
    tld: TldRule::AlphaOrPuny {
        puny_case_insensitive: true,
        puny_min_body: 1,
    },
};

/// wallos_acme variant: punycode body at least 2 chars.
pub const STRICT_WALLOS: DomainRules = DomainRules {
    tld: TldRule::AlphaOrPuny {
        puny_case_insensitive: true,
        puny_min_body: 2,
    },
    ..STRICT
};

/// argo_cdn variant: punycode prefix lowercase only.
pub const STRICT_ARGO: DomainRules = DomainRules {
    tld: TldRule::AlphaOrPuny {
        puny_case_insensitive: false,
        puny_min_body: 1,
    },
    ..STRICT
};

/// routing_valid_domain (manifest, core, proto, argo routing):
/// lowercase only, dot required, any TLD (numeric allowed --
/// routing matchers compare against observed hostnames, and
/// core/proto callers lowercase before checking).
pub const ROUTING: DomainRules = DomainRules {
    min_len: 3,
    require_dot: true,
    allow_trailing_dot: false,
    lowercase_only: true,
    tld: TldRule::Any,
};

/// envfile state validation: shape only -- single label and a
/// trailing root dot are allowed, mixed case, any TLD. State
/// values are revalidated strictly at their use sites.
pub const STATE_SHAPE: DomainRules = DomainRules {
    min_len: 1,
    require_dot: false,
    allow_trailing_dot: true,
    lowercase_only: false,
    tld: TldRule::Any,
};

/// dns DoT authentication name: mixed case, dot required, any
/// TLD (a DoT name may legitimately be an internal name).
pub const DOT_NAME: DomainRules = DomainRules {
    min_len: 1,
    require_dot: true,
    allow_trailing_dot: false,
    lowercase_only: false,
    tld: TldRule::Any,
};

fn label_ok(label: &str, lowercase_only: bool) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.bytes().all(|b| {
            b.is_ascii_digit()
                || b == b'-'
                || if lowercase_only {
                    b.is_ascii_lowercase()
                } else {
                    b.is_ascii_alphabetic()
                }
        })
        && label.bytes().next().is_some_and(|b| b != b'-')
        && label.bytes().last().is_some_and(|b| b != b'-')
}

fn tld_ok(tld: &str, rule: TldRule) -> bool {
    match rule {
        TldRule::Any => label_ok(tld, false),
        TldRule::AlphaOrPuny {
            puny_case_insensitive,
            puny_min_body,
        } => {
            if (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                return true;
            }
            let body = if puny_case_insensitive {
                tld.get(..4)
                    .filter(|p| p.eq_ignore_ascii_case("xn--"))
                    .map(|_| &tld[4..])
            } else {
                tld.strip_prefix("xn--")
            };
            match body {
                Some(rest) => {
                    rest.len() >= puny_min_body
                        && rest.len() <= 59
                        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && rest
                            .bytes()
                            .next()
                            .is_some_and(|b| b.is_ascii_alphanumeric())
                        && rest
                            .bytes()
                            .last()
                            .is_some_and(|b| b.is_ascii_alphanumeric())
                }
                None => false,
            }
        }
    }
}

/// Validate `v` under one preset. Total length cap 253 is
/// measured on the input as given (before any trailing-dot
/// strip), matching every pre-v202 copy.
pub fn valid_domain(v: &str, rules: DomainRules) -> bool {
    if v.len() < rules.min_len || v.len() > 253 {
        return false;
    }
    let v = if rules.allow_trailing_dot {
        v.strip_suffix('.').unwrap_or(v)
    } else {
        v
    };
    if v.is_empty() || (rules.require_dot && !v.contains('.')) {
        return false;
    }
    let labels: Vec<&str> = v.split('.').collect();
    if rules.require_dot && labels.len() < 2 {
        return false;
    }
    let (head, tld) = labels.split_at(labels.len() - 1);
    head.iter().all(|l| label_ok(l, rules.lowercase_only))
        && match rules.tld {
            // Any-TLD presets still apply the caller's case rule
            // to the final label (routing rejects uppercase TLD).
            TldRule::Any => label_ok(tld[0], rules.lowercase_only),
            strict => tld_ok(tld[0], strict),
        }
}

// =====================================================================
// Shared YAML top-level key recognition (R4-3). Lives in this
// leaf module because every consumer (core/cnblock/users/
// health/proto/toolbox/state/wallos_acme) already depends on
// it, directly or transitively, in both the binary and the
// standalone #[path] test harnesses; ops.rs is not reachable
// from several of them.
// =====================================================================

/// R4-3: the top-level (column-0) YAML mapping key a line
/// declares, tolerating every legal spelling of the key/colon:
/// `key:`, `key :`, `"key":`, `"key" :`, `'key':`, `'key' :`.
/// Strip/gate/preserve/cnblock each recognised only a subset,
/// so a spaced or quoted header (`auth :`) was neither stripped
/// nor refused and a duplicate key was appended. One parser for
/// all of them. Indented lines are nested, never top-level.
pub fn yaml_top_key(line: &str) -> Option<&str> {
    yaml_top_entry(line).map(|(k, _)| k)
}

/// R4-3: like `yaml_top_key`, plus the value text after the
/// colon (`listen : :443` -> ("listen", " :443")).
pub fn yaml_top_entry(line: &str) -> Option<(&str, &str)> {
    // R5-3: a file-head BOM before the first key is legal YAML;
    // without stripping it the key was neither stripped nor
    // refused and a duplicate was appended. Per-line stripping
    // is harmless (BOM elsewhere is not a key start either).
    let line = line.trim_end_matches(['\n', '\r']);
    let line = line.strip_prefix('\u{feff}').unwrap_or(line);
    if line.starts_with([' ', '\t', '#']) {
        return None;
    }
    let (key, rest) = if let Some(r) = line.strip_prefix('"') {
        let end = r.find('"')?;
        (&r[..end], &r[end + 1..])
    } else if let Some(r) = line.strip_prefix('\'') {
        let end = r.find('\'')?;
        (&r[..end], &r[end + 1..])
    } else {
        let end = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
            .unwrap_or(line.len());
        if end == 0 {
            return None;
        }
        (&line[..end], &line[end..])
    };
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    // Optional spaces before the colon (`key : value`).
    let rest = rest.trim_start_matches([' ', '\t']);
    let value = rest.strip_prefix(':')?;
    Some((key, value))
}

/// R4-3: a flow-mapping spelling of `key` on one line
/// (`{auth: ...}`, `{ auth : ...}`, `..., "auth": ...}`), the
/// shape block strippers cannot remove and gates must refuse.
/// R6-3: explicit flow keys (`{? auth : ...}`), escaped
/// double-quoted keys (`"au\u0074h":`) and null-valued flow
/// keys (`{auth}`) are the same key and count too.
pub fn yaml_flow_key_present(line: &str, key: &str) -> bool {
    yaml_flow_key_shape(line, key).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum YamlKeyForm {
    Plain,
    DoubleQuoted,
    SingleQuoted,
}

struct YamlKeyToken<'a> {
    decoded: String,
    rest: &'a str,
    form: YamlKeyForm,
    escaped: bool,
}

/// Decode a YAML double-quoted scalar at the start of `s`
/// (which must begin with `"`), resolving every escape form
/// that can spell a plain key letter (`\xXX`, `\uXXXX`,
/// `\UXXXXXXXX`, plus the single-letter escapes).
fn yaml_double_quoted(s: &str) -> Option<(String, &str, bool)> {
    let mut out = String::new();
    let mut escaped = false;
    let mut chars = s[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[1 + i + 1..], escaped)),
            '\\' => {
                escaped = true;
                let (_, e) = chars.next()?;
                let hex = |chars: &mut std::str::CharIndices<'_>, n: usize| -> Option<char> {
                    let mut v: u32 = 0;
                    for _ in 0..n {
                        let (_, h) = chars.next()?;
                        v = v.checked_mul(16)?.checked_add(h.to_digit(16)?)?;
                    }
                    char::from_u32(v)
                };
                let decoded = match e {
                    '0' => '\0',
                    'a' => '\u{7}',
                    'b' => '\u{8}',
                    't' | '\t' => '\t',
                    'n' => '\n',
                    'v' => '\u{b}',
                    'f' => '\u{c}',
                    'r' => '\r',
                    'e' => '\u{1b}',
                    ' ' => ' ',
                    '"' => '"',
                    '/' => '/',
                    '\\' => '\\',
                    'N' => '\u{85}',
                    '_' => '\u{a0}',
                    'L' => '\u{2028}',
                    'P' => '\u{2029}',
                    'x' => hex(&mut chars, 2)?,
                    'u' => hex(&mut chars, 4)?,
                    'U' => hex(&mut chars, 8)?,
                    _ => return None,
                };
                out.push(decoded);
            }
            _ => out.push(c),
        }
    }
    None
}

/// Decode a YAML single-quoted scalar at the start of `s`
/// (`''` is an embedded quote; no other escapes exist).
fn yaml_single_quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s[1..].char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\'' {
            if chars.peek().is_some_and(|(_, n)| *n == '\'') {
                chars.next();
                out.push('\'');
            } else {
                return Some((out, &s[1 + i + 1..]));
            }
        } else {
            out.push(c);
        }
    }
    None
}

/// One YAML mapping-key token at the start of `s`: plain,
/// double-quoted (escapes decoded) or single-quoted.
fn yaml_key_token(s: &str) -> Option<YamlKeyToken<'_>> {
    if s.starts_with('"') {
        let (decoded, rest, escaped) = yaml_double_quoted(s)?;
        Some(YamlKeyToken {
            decoded,
            rest,
            form: YamlKeyForm::DoubleQuoted,
            escaped,
        })
    } else if s.starts_with('\'') {
        let (decoded, rest) = yaml_single_quoted(s)?;
        Some(YamlKeyToken {
            decoded,
            rest,
            form: YamlKeyForm::SingleQuoted,
            escaped: false,
        })
    } else {
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .unwrap_or(s.len());
        if end == 0 {
            return None;
        }
        Some(YamlKeyToken {
            decoded: s[..end].to_string(),
            rest: &s[end..],
            form: YamlKeyForm::Plain,
            escaped: false,
        })
    }
}

/// Skip YAML anchor (`&name`) / tag (`!!str`, `!<...>`, `!x`)
/// prefixes before a key; returns (rest, had_prefix).
fn yaml_skip_anchor_tag(mut s: &str) -> (&str, bool) {
    let mut had = false;
    loop {
        let t = s.trim_start_matches([' ', '\t']);
        if let Some(r) = t.strip_prefix('&') {
            let end = r
                .find(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '{' | '}' | ','))
                .unwrap_or(r.len());
            if end == 0 {
                break;
            }
            s = &r[end..];
            had = true;
        } else if t.starts_with('!') {
            let end = if t.starts_with("!<") {
                match t.find('>') {
                    Some(i) => i + 1,
                    None => break,
                }
            } else {
                t.find(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '{' | '}' | ','))
                    .unwrap_or(t.len())
            };
            if end <= 1 {
                break;
            }
            s = &t[end..];
            had = true;
        } else {
            break;
        }
    }
    (s.trim_start_matches([' ', '\t']), had)
}

/// Shape name when `line` carries `key` as a flow-mapping key
/// in any spelling; None otherwise.
fn yaml_flow_key_shape(line: &str, key: &str) -> Option<&'static str> {
    for (i, c) in line.char_indices() {
        if c != '{' && c != ',' {
            continue;
        }
        let mut rest = line[i + c.len_utf8()..].trim_start_matches([' ', '\t']);
        let mut explicit = false;
        if let Some(r) = rest.strip_prefix('?') {
            if r.starts_with([' ', '\t']) {
                explicit = true;
                rest = r.trim_start_matches([' ', '\t']);
            }
        }
        let (rest, anchored) = yaml_skip_anchor_tag(rest);
        let Some(tok) = yaml_key_token(rest) else {
            continue;
        };
        if tok.decoded != key {
            continue;
        }
        let after = tok.rest.trim_start_matches([' ', '\t']);
        // `{key: v}`, `{key : v}`, and null-valued `{key}` /
        // `{key, ...}` are all the same mapping key.
        if after.starts_with([':', ',', '}']) {
            return Some(if explicit {
                "explicit flow key"
            } else if tok.escaped {
                "escaped quoted flow key"
            } else if tok.form != YamlKeyForm::Plain {
                "quoted flow key"
            } else if anchored {
                "anchored/tagged flow key"
            } else {
                "flow key"
            });
        }
    }
    None
}

struct YamlBlockKey<'a> {
    decoded: String,
    /// Value text after the colon (empty for explicit keys).
    value: &'a str,
    form: YamlKeyForm,
    escaped: bool,
    explicit: bool,
    anchored: bool,
    spaced_colon: bool,
    glued_colon: bool,
}

/// Parse a block-mapping key at the start of `body` (indent,
/// sequence dash and document marker already removed by the
/// caller): plain/quoted/escaped, explicit `? key`, optional
/// anchor/tag prefix, optional spaces before the colon.
fn yaml_block_key(body: &str) -> Option<YamlBlockKey<'_>> {
    let mut explicit = false;
    let mut rest = body;
    if let Some(r) = rest.strip_prefix('?') {
        if r.starts_with([' ', '\t']) || r.is_empty() {
            explicit = true;
            rest = r.trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                return None;
            }
        }
    }
    let (rest, anchored) = yaml_skip_anchor_tag(rest);
    let tok = yaml_key_token(rest)?;
    if explicit {
        // `? key`, `? key : value`, `? key # comment`.
        let after = tok.rest.trim_start_matches([' ', '\t']);
        if after.is_empty() || after.starts_with([':', '#']) {
            return Some(YamlBlockKey {
                decoded: tok.decoded,
                value: "",
                form: tok.form,
                escaped: tok.escaped,
                explicit,
                anchored,
                spaced_colon: false,
                glued_colon: false,
            });
        }
        return None;
    }
    let spaced_colon = tok.rest.starts_with([' ', '\t']);
    let after = tok.rest.trim_start_matches([' ', '\t']);
    let value = after.strip_prefix(':')?;
    let glued_colon = !value.is_empty() && !value.starts_with([' ', '\t']);
    Some(YamlBlockKey {
        decoded: tok.decoded,
        value,
        form: tok.form,
        escaped: tok.escaped,
        explicit,
        anchored,
        spaced_colon,
        glued_colon,
    })
}

/// R6-3 fail-closed gate: describe the first suspicious
/// (non-generated-shape) top-level spelling of `key` in a
/// Hy2 YAML text, or None when every occurrence is either the
/// exact generated head (`key:` at column 0) or — only when
/// `allow_nested` — clearly nested under a mapping ancestor
/// (masquerade.proxy.acl is not the top-level acl). Explicit
/// keys, escaped/quoted keys, flow keys, BOM, indentation,
/// spaced/glued colons, anchors/tags and document markers are
/// all suspicious: callers refuse by name instead of appending
/// a duplicate key. The description never carries line text
/// (an auth line may hold a secret).
pub fn yaml_suspicious_top_key(text: &str, key: &str, allow_nested: bool) -> Option<String> {
    let mut stack: Vec<usize> = Vec::new();
    let mut pending_explicit = false;
    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let bom = raw.starts_with('\u{feff}');
        let line = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        let trimmed = &line[indent..];
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Flow spelling anywhere on the line (a nested flow
        // value included) is refused: block strippers cannot
        // remove it and proving it nested needs a full parser.
        if let Some(shape) = yaml_flow_key_shape(line, key) {
            return Some(format!("{shape} '{key}' at line {line_no}"));
        }
        // `?` alone on a line: the key scalar follows.
        if pending_explicit {
            pending_explicit = false;
            let (body, _) = yaml_skip_anchor_tag(trimmed);
            if yaml_key_token(body).is_some_and(|t| t.decoded == key && t.rest.trim().is_empty()) {
                return Some(format!("explicit key '{key}' at line {line_no}"));
            }
        }
        if trimmed == "?" {
            pending_explicit = true;
            continue;
        }
        let (mut body, mut body_indent, mut sequenced) = (trimmed, indent, false);
        if let Some(r) = body.strip_prefix("- ") {
            body = r.trim_start_matches([' ', '\t']);
            body_indent = indent + (trimmed.len() - body.len());
            sequenced = true;
        } else if body == "-" {
            continue;
        }
        let mut document = false;
        if let Some(r) = body.strip_prefix("---") {
            if r.starts_with([' ', '\t']) {
                document = true;
                body = r.trim_start_matches([' ', '\t']);
                if body.is_empty() {
                    continue;
                }
                if let Some(shape) = yaml_flow_key_shape(body, key) {
                    return Some(format!("{shape} '{key}' at line {line_no}"));
                }
            }
        }
        // Unterminated quoted key whose visible letters are a
        // prefix of `key` (multi-line / escaped spelling we
        // cannot decode on one line): fail closed.
        if body.starts_with(['"', '\'']) && yaml_key_token(body).is_none() {
            let letters: String = body.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if !letters.is_empty() && key.starts_with(&letters) {
                return Some(format!("quoted key '{key}' at line {line_no}"));
            }
        }
        let Some(parsed) = yaml_block_key(body) else {
            continue;
        };
        while stack.last().is_some_and(|i| *i >= body_indent) {
            stack.pop();
        }
        let nested = !stack.is_empty();
        if parsed.decoded == key {
            let exact = !bom
                && indent == 0
                && !sequenced
                && !document
                && !parsed.explicit
                && !parsed.anchored
                && !parsed.spaced_colon
                && !parsed.glued_colon
                && parsed.form == YamlKeyForm::Plain;
            if !exact && !(allow_nested && nested) {
                let shape = if bom {
                    "BOM-headed key"
                } else if parsed.explicit {
                    "explicit key"
                } else if parsed.escaped {
                    "escaped quoted key"
                } else if parsed.form != YamlKeyForm::Plain {
                    "quoted key"
                } else if parsed.anchored {
                    "anchored/tagged key"
                } else if document {
                    "document-marker key"
                } else if sequenced {
                    "sequence key"
                } else if indent > 0 {
                    "indented key"
                } else if parsed.spaced_colon {
                    "spaced-colon key"
                } else {
                    "glued-colon key"
                };
                return Some(format!("{shape} '{key}' at line {line_no}"));
            }
        }
        // Only a key with an empty/comment-only value (or an
        // explicit key, whose value follows) can be a mapping
        // ancestor for deeper keys.
        let v = parsed.value.trim();
        if parsed.explicit || v.is_empty() || v.starts_with('#') {
            stack.push(body_indent);
        }
    }
    None
}

/// Scan one YAML line outside quotes/comments: exotic shape
/// (explicit `?` key token, multi-line flow, multi-line quoted
/// scalar, unbalanced flow close) plus whether a block mapping
/// colon is present. Quoted bytes never count: a generated
/// password may carry `? { } #` inside quotes.
fn yaml_scan_line(body: &str) -> (Option<&'static str>, bool) {
    let chars: Vec<char> = body.chars().collect();
    let mut quote: Option<char> = None;
    let mut depth: i32 = 0;
    let mut prev_sig: Option<char> = None;
    let mut prev_char: Option<char> = None;
    let mut mapping_colon = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if q == '"' && c == '\\' {
                i += 2;
                prev_char = Some(c);
                continue;
            }
            if c == q {
                if q == '\'' && chars.get(i + 1) == Some(&'\'') {
                    i += 2;
                    prev_char = Some(c);
                    continue;
                }
                quote = None;
                prev_sig = Some(q);
            }
            prev_char = Some(c);
            i += 1;
            continue;
        }
        if c == '#' && prev_char.is_none_or(|p| p == ' ' || p == '\t') {
            break;
        }
        if (c == '\'' || c == '"')
            && prev_sig.is_none_or(|p| matches!(p, ':' | '{' | '[' | ',' | '-' | '?'))
        {
            quote = Some(c);
            prev_sig = Some(c);
            prev_char = Some(c);
            i += 1;
            continue;
        }
        if c == '?' {
            let explicit_ctx = prev_sig.is_none_or(|p| matches!(p, '{' | '[' | ',' | '-' | ':'));
            let next_ok = chars
                .get(i + 1)
                .is_none_or(|n| matches!(n, ' ' | '\t' | '"' | '\'' | '{' | '['));
            if explicit_ctx && next_ok {
                return (Some("explicit key"), mapping_colon);
            }
        }
        match c {
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return (Some("unbalanced flow closing"), mapping_colon);
                }
            }
            ':' if chars.get(i + 1).is_none_or(|n| matches!(n, ' ' | '\t')) => {
                mapping_colon = true;
            }
            _ => {}
        }
        if c != ' ' && c != '\t' {
            prev_sig = Some(c);
        }
        prev_char = Some(c);
        i += 1;
    }
    if quote.is_some() {
        return (Some("multi-line quoted scalar"), mapping_colon);
    }
    if depth > 0 {
        return (Some("multi-line flow"), mapping_colon);
    }
    (None, mapping_colon)
}

/// True when the line opens a block scalar (`key: |`, `- >-`):
/// following indented lines are literal content, not structure.
fn yaml_block_scalar_header(body: &str) -> bool {
    let value = if let Some(rest) = body.strip_prefix("- ") {
        rest.trim()
    } else if let Some((_, rest)) = body.split_once(": ") {
        rest.trim()
    } else {
        return false;
    };
    let mut chars = value.chars();
    if !matches!(chars.next(), Some('|' | '>')) {
        return false;
    }
    let rest: String = chars.collect();
    let rest = rest.trim();
    rest.is_empty()
        || rest.starts_with('#')
        || rest
            .chars()
            .all(|c| matches!(c, '+' | '-' | '0'..='9' | ' ' | '\t'))
            && !rest.contains('#')
}

/// R7 fail-closed gate for Hy2 YAML rewrites (users sync,
/// cn-block inject): name the first non-generated shape that
/// line-based strip/append cannot rewrite safely, or None for
/// generated/plain block documents. Covers flow top-level
/// documents, explicit `?` keys (block, flow, and split across
/// lines), multi-line flow/quoted scalars, column-0 comments
/// inside a block (they truncate strip ranges and orphan the
/// indented tail), bare/cross-line top-level keys, top-level
/// sequences, multi-document markers, directives and tab
/// indentation. The description never carries line text (an
/// auth line may hold a secret). Plain foreign sections,
/// section comments, inline single-line flow values under an
/// exact key, quoted secrets and block scalars stay allowed.
pub fn yaml_hy2_exotic_shape(text: &str) -> Option<String> {
    // Raw control / Unicode line separators split lines for a
    // YAML parser but not for the line stripper; generated
    // configs only ever carry them escaped inside quotes.
    for (i, c) in text.char_indices() {
        if (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}')
        {
            let line_no = text[..i].matches('\n').count() + 1;
            return Some(format!("raw control/line-separator at line {line_no}"));
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut seen_meaningful = false;
    let mut block_scalar: Option<usize> = None;
    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let line = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        let trimmed = &line[indent..];
        if let Some(parent) = block_scalar {
            if trimmed.is_empty() || indent > parent {
                continue;
            }
            block_scalar = None;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if indent == 0 {
                // A column-0 comment whose block continues with
                // an indented line truncates strip ranges
                // (R7-3); section comments before a column-0
                // key (managed markers included) are fine.
                for next in &lines[idx + 1..] {
                    let n = next.strip_prefix('\u{feff}').unwrap_or(next);
                    let ni = n.len() - n.trim_start_matches([' ', '\t']).len();
                    let nt = &n[ni..];
                    if nt.is_empty() || nt.starts_with('#') {
                        continue;
                    }
                    if ni > 0 {
                        return Some(format!("column-0 comment inside a block at line {line_no}"));
                    }
                    break;
                }
            }
            continue;
        }
        if line[..indent].contains('\t') {
            return Some(format!("tab indentation at line {line_no}"));
        }
        let first = !seen_meaningful;
        seen_meaningful = true;
        if indent == 0 && trimmed.starts_with('%') {
            return Some(format!("YAML directive at line {line_no}"));
        }
        if trimmed == "..." || trimmed.starts_with("... ") {
            return Some(format!("document-end marker at line {line_no}"));
        }
        let mut body = trimmed;
        if trimmed == "---" || trimmed.starts_with("--- ") || trimmed.starts_with("---\t") {
            if !first {
                return Some(format!("multi-document marker at line {line_no}"));
            }
            body = trimmed[3..].trim_start_matches([' ', '\t']);
            if body.is_empty() {
                continue;
            }
        }
        let (exotic, mapping_colon) = yaml_scan_line(body);
        if let Some(shape) = exotic {
            return Some(format!("{shape} at line {line_no}"));
        }
        // Anchor/tag prefixes do not change the shape:
        // `&a {listen: ...}` is still a flow document.
        let (sbody, _) = yaml_skip_anchor_tag(body);
        if (sbody.starts_with('{') || sbody.starts_with('[')) && (first || indent == 0) {
            return Some(format!("flow top-level document at line {line_no}"));
        }
        if first && (sbody == "-" || sbody.starts_with("- ")) {
            return Some(format!("top-level sequence document at line {line_no}"));
        }
        if sbody == ":" || sbody.starts_with(": ") {
            return Some(format!("cross-line explicit value at line {line_no}"));
        }
        if indent == 0
            && sbody != "-"
            && !sbody.starts_with("- ")
            && yaml_block_key(body).is_none()
            && !mapping_colon
        {
            return Some(format!(
                "bare top-level scalar / cross-line key at line {line_no}"
            ));
        }
        if yaml_block_scalar_header(body) {
            block_scalar = Some(indent);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- verbatim pre-v202 implementations (reference oracle) ----
    fn old_envfile(v: &str) -> bool {
        if v.is_empty() || v.len() > 253 {
            return false;
        }
        let v = v.strip_suffix('.').unwrap_or(v);
        if v.is_empty() {
            return false;
        }
        v.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    }
    fn old_routing(v: &str) -> bool {
        // manifest / core / proto (identical bodies)
        v.len() >= 3
            && v.len() <= 253
            && v.contains('.')
            && v.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    }
    fn old_argo_routing(d: &str) -> bool {
        // argo_cdn::valid_routing_domain: NO label cap (bug)
        (3..=253).contains(&d.len())
            && d.contains('.')
            && d.split('.').all(|l| {
                !l.is_empty()
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && l.bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    && l.bytes()
                        .last()
                        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
    }
    fn old_dns(v: &str) -> bool {
        !v.is_empty()
            && v.len() <= 253
            && v.contains('.')
            && v.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    }
    fn old_argo(d: &str) -> bool {
        if d.is_empty() || d.len() > 253 || !d.is_ascii() {
            return false;
        }
        let labels: Vec<&str> = d.split('.').collect();
        if labels.len() < 2 {
            return false;
        }
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && l.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                && l.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
        };
        if !labels[..labels.len() - 1].iter().all(|l| label_ok(l)) {
            return false;
        }
        let tld = labels[labels.len() - 1];
        if (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
            return true;
        }
        if let Some(rest) = tld.strip_prefix("xn--") {
            return !rest.is_empty()
                && rest.len() <= 59
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && rest
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && rest
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric());
        }
        false
    }
    fn old_health(domain: &str) -> bool {
        if domain.len() > 253 || domain.is_empty() {
            return false;
        }
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() < 2 {
            return false;
        }
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if !labels[..labels.len() - 1].iter().all(|l| label_ok(l)) {
            return false;
        }
        let tld = labels[labels.len() - 1];
        if (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
            return true;
        }
        if let Some(rest) = tld
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("xn--"))
            .map(|_| &tld[4..])
        {
            return !rest.is_empty()
                && rest.len() <= 59
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !rest.starts_with('-')
                && !rest.ends_with('-');
        }
        false
    }
    fn old_wallos(domain: &str) -> bool {
        if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
            return false;
        }
        let labels: Vec<&str> = domain.split('.').collect();
        for (i, label) in labels.iter().enumerate() {
            if label.is_empty() || label.len() > 63 {
                return false;
            }
            let bytes = label.as_bytes();
            if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            {
                return false;
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
            if i == labels.len() - 1 {
                let tld_ok = (2..=63).contains(&label.len())
                    && label.bytes().all(|b| b.is_ascii_alphabetic());
                let puny_ok = label.len() >= 6
                    && label[..4].eq_ignore_ascii_case("xn--")
                    && label[4..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
                if !tld_ok && !puny_ok {
                    return false;
                }
            }
        }
        true
    }

    fn corpus() -> Vec<String> {
        let mut v: Vec<String> = [
            "",
            ".",
            "..",
            "a",
            "a.b",
            "a.bc",
            "example.com",
            "EXAMPLE.COM",
            "Example.Com",
            "example.com.",
            "example..com",
            ".example.com",
            "-bad.example.com",
            "bad-.example.com",
            "exa_mple.com",
            "_dmarc.example.com",
            "example.c",
            "example.123",
            "example.1a",
            "1.2.3.4",
            "localhost",
            "xn--nxasmq6b.example",
            "example.xn--nxasmq6b",
            "example.XN--NXASMQ6B",
            "example.xn--a",
            "example.xn--ab",
            "example.xn---a",
            "example.xn--a-",
            "example.xn--",
            "example.xn---",
            "مثال.اختبار",
            "例子.测试",
            "a b.com",
            "a/b.com",
            "a:b.com",
            "a*.com",
            "*.example.com",
            "example.com\n",
            " example.com",
            "example.com ",
            "a-b.c-d.example",
            "0.example",
            "example.0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Length boundaries: label 63/64, total 253/254, TLD 63/64,
        // puny body 59/60.
        v.push(format!("{}.com", "a".repeat(63)));
        v.push(format!("{}.com", "a".repeat(64)));
        v.push(format!("example.{}", "a".repeat(63)));
        v.push(format!("example.{}", "a".repeat(64)));
        v.push(format!("example.xn--{}", "a".repeat(59)));
        v.push(format!("example.xn--{}", "a".repeat(60)));
        let total253 = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(total253.len(), 253);
        v.push(total253.clone());
        v.push(format!("{total253}e"));
        v.push(format!("{total253}."));
        // Generated label-shape cross product.
        for a in ["a", "A", "1", "-", "a-", "-a", "a_b", "xn--a", ""] {
            for b in ["com", "COM", "c", "123", "xn--ab", "XN--AB", "-x", "x-", ""] {
                v.push(format!("{a}.{b}"));
                v.push(format!("sub.{a}.{b}"));
            }
        }
        v
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn differential_vs_old_implementations() {
        // (preset, old oracle, documented tightenings allowed:
        // inputs where new=false, old=true must match a predicate)
        let cases: Vec<(DomainRules, fn(&str) -> bool, &str)> = vec![
            (STATE_SHAPE, old_envfile, "envfile"),
            (ROUTING, old_routing, "manifest/core/proto"),
            (DOT_NAME, old_dns, "dns"),
            (STRICT_ARGO, old_argo, "argo"),
            (STRICT, old_health, "health"),
            (STRICT_WALLOS, old_wallos, "wallos"),
        ];
        for (rules, old, name) in cases {
            for d in corpus() {
                let (new, was) = (valid_domain(&d, rules), old(&d));
                if new == was {
                    continue;
                }
                // Only documented tightening: wallos puny body
                // starting with '-' (xn---...).
                let documented = name == "wallos"
                    && !new
                    && was
                    && d.rsplit('.').next().is_some_and(|t| {
                        t.len() > 4
                            && t[..4].eq_ignore_ascii_case("xn--")
                            && t.as_bytes()[4] == b'-'
                    });
                assert!(documented, "{name}: {d:?} new={new} old={was}");
            }
        }
        // argo routing: only documented tightening is the
        // 63-char label cap.
        for d in corpus() {
            let (new, was) = (valid_domain(&d, ROUTING), old_argo_routing(&d));
            if new == was {
                continue;
            }
            let documented = !new && was && d.split('.').any(|l| l.len() > 63);
            assert!(documented, "argo-routing: {d:?} new={new} old={was}");
        }
    }

    #[test]
    fn preset_semantics_spot_checks() {
        assert!(valid_domain("example.com", STRICT));
        assert!(!valid_domain("example.com.", STRICT));
        assert!(valid_domain("example.com.", STATE_SHAPE));
        assert!(valid_domain("localhost", STATE_SHAPE));
        assert!(!valid_domain("localhost", STRICT));
        assert!(valid_domain("example.123", ROUTING));
        assert!(!valid_domain("EXAMPLE.com", ROUTING));
        assert!(valid_domain("EXAMPLE.com", DOT_NAME));
        assert!(!valid_domain("例子.测试", STRICT));
        assert!(valid_domain("xn--fsq.example", STRICT));
        assert!(!valid_domain("_dmarc.example.com", STRICT));
    }
}

#[cfg(test)]
mod round5_domain {
    use super::*;
    #[test]
    fn r5_3_flow_comma_spacing_and_bom() {
        for line in [
            "{listen: \":443\",auth: {type: password}}",
            "{listen: \":443\",  auth: {type: password}}",
            "{listen: \":443\",\tauth : {type: password}}",
            "{auth: {type: password}}",
            "{  auth: {type: password}}",
            "{listen: \":443\",\"auth\": {type: password}}",
        ] {
            assert!(yaml_flow_key_present(line, "auth"), "{line}");
        }
        // A longer key sharing the prefix is not the key.
        assert!(!yaml_flow_key_present("{authx: 1}", "auth"));
        assert!(!yaml_flow_key_present(
            "{listen: \":443\",authx: 1}",
            "auth"
        ));
        // BOM-headed top-level key parses like the plain form.
        assert_eq!(yaml_top_key("\u{feff}auth:"), Some("auth"));
        assert_eq!(
            yaml_top_entry("\u{feff}listen: :443"),
            Some(("listen", " :443"))
        );
    }
}
