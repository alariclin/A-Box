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
    let tok = yaml_key_token(line)?;
    if tok.decoded.is_empty()
        || !tok
            .decoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    // Optional spaces before the colon (`key : value`).
    let spaced_colon = tok.rest.starts_with([' ', '\t']);
    let rest = tok.rest.trim_start_matches([' ', '\t']);
    let value = rest.strip_prefix(':')?;
    // R16-4: a plain key's glued colon (`listen::8443`) is
    // one plain scalar, not a mapping; quoted keys and
    // spaced colons have no separation requirement.
    if matches!(tok.form, YamlKeyForm::Plain)
        && ((!spaced_colon && !value.is_empty() && !value.starts_with([' ', '\t']))
            || value.starts_with('#'))
    {
        return None;
    }
    // R10-3 read side: a case-variant or escaped-quoted head
    // (`Listen:`, `"lis\\u0074en":`) is the same struct field
    // to Hy2's case-folding decoder; canonicalise known Hy2
    // keys so read consumers (listen ports, acl/tls/acme
    // presence) judge the real section instead of absent.
    // Write-side gates still refuse these spellings before
    // any rewrite, so canonicalising the read never licenses
    // a strip/append past them.
    if let Some(canon) = HY2_TOP_KEYS
        .iter()
        .find(|k| k.eq_ignore_ascii_case(&tok.decoded))
    {
        return Some((canon, value));
    }
    if tok.escaped {
        return None;
    }
    let key = match tok.form {
        YamlKeyForm::Plain => &line[..tok.decoded.len()],
        _ => &line[1..1 + tok.decoded.len()],
    };
    Some((key, value))
}

/// R10-1/2/3 nested-field read: the value text of a nested
/// mapping line whose key spells `key` in any form Hy2's
/// decoder folds to the same field -- plain, quoted,
/// escaped-quoted, spaced colon, case variant (`Type:`,
/// `"type" :`, `Secret:`, `Domains:`). Exact-spelling reads
/// judged such lines absent: userpass credentials dropped
/// on redeploy, stats secret rotated, managed acl judged
/// foreign, acme reported not-configured. Sequence items
/// and glued colons (`type:userpass` is a plain scalar, not
/// a mapping) are not nested fields. Value is returned
/// trimmed, quotes/comments left for the caller.
pub fn yaml_nested_value(line: &str, key: &str) -> Option<String> {
    let body = line.trim_start_matches([' ', '\t']);
    if body.starts_with('#') || body == "-" || body.starts_with("- ") {
        return None;
    }
    let parsed = yaml_block_key(body)?;
    if parsed.explicit || parsed.glued_colon || !parsed.decoded.eq_ignore_ascii_case(key) {
        return None;
    }
    Some(yaml_trim(parsed.value).to_string())
}

/// R11-2: strip YAML anchor (`&name`) / tag (`!!str`,
/// `!<...>`, `!x`) prefixes from a value text. They are
/// node properties, not part of the scalar: `type: !!str
/// dns` and `dir: &a /path` decode to `dns` / `/path`, and
/// leaving them in misjudged challenge and dir. A prefix
/// only counts when whitespace and a value follow it, so a
/// plain scalar that merely starts with `&`/`!` is kept.
pub fn yaml_value_without_prefix(v: &str) -> &str {
    let mut v = yaml_trim_start(v);
    loop {
        // R18-3/R18-4: whole-line comments may precede the
        // value or sit between anchor/tag and value.
        if let Some(rest) = v.strip_prefix('#') {
            match rest.find('\n') {
                Some(i) => {
                    v = yaml_trim_start(&rest[i + 1..]);
                    continue;
                }
                None => return "",
            }
        }
        let Some(first) = v.chars().next() else {
            return v;
        };
        if first != '&' && first != '!' {
            return v;
        }
        let end = if v.starts_with("!<") {
            match v.find('>') {
                Some(i) => i + 1,
                None => return v,
            }
        } else {
            v.find(yaml_ws).unwrap_or(v.len())
        };
        // R28-2: bare `!` + whitespace is a non-specific tag.
        if end <= 1 && !(first == '!' && (v.len() == 1 || yaml_ws(v[1..].chars().next().unwrap())))
        {
            return v;
        }
        let rest = yaml_trim_start(&v[end..]);
        if rest.is_empty() {
            // R19-2: a bare anchor/tag is a null node.
            return "";
        }
        v = rest;
    }
}

/// R10: decode a single-line YAML scalar value text (as
/// returned by `yaml_nested_value`): strip a trailing
/// comment outside quotes, then unquote plain/single/
/// double spellings (double-quote escapes decoded).
/// R11-2: anchor/tag prefixes are stripped first.
/// R12-2: a quote only opens a quoted scalar at a scalar
/// start (after whitespace or a flow indicator); an
/// apostrophe inside a plain scalar (`/etc/it's/acme`) is
/// literal text and must not flip quote state, or every
/// following comma/comment is misread.
/// R13-1/R13-2: shared YAML lexical state for the read
/// paths. A flow bracket or quote only opens at a scalar
/// start (document start, after a `:`/`-`/`?` indicator,
/// after a flow `,`/`{`/`[`, or after an anchor/tag word);
/// the same characters inside a plain scalar (`a {b`,
/// `a 'b`) are literal text -- opening state on them
/// poisoned every later top-level key. A `#` glued to a
/// flow/quote close (`}#`, `'#`) starts a comment, while
/// a `#` glued to a plain scalar (`a#b`) stays literal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum YamlTok {
    Normal,
    Skip,
    CommentStart,
    InComment,
    Comma,
    OpenBrace,
    OpenBracket,
    Close,
}

#[derive(Clone, Debug)]
pub(crate) struct YamlLex {
    pub(crate) depth: i32,
    single: bool,
    double: bool,
    escaped: bool,
    comment: bool,
    skip_next: bool,
    at_start: bool,
    anchor_word: bool,
    tag_word: bool,
    verbatim: bool,
    just_closed: bool,
    prev_structural: bool,
    bol: bool,
    line_indent: usize,
    plain_ctx: Option<usize>,
    pending_ctx: Option<usize>,
    value_plain: bool,
    prev: Option<char>,
}

impl Default for YamlLex {
    fn default() -> Self {
        YamlLex {
            depth: 0,
            single: false,
            double: false,
            escaped: false,
            comment: false,
            skip_next: false,
            at_start: true,
            anchor_word: false,
            tag_word: false,
            verbatim: false,
            just_closed: false,
            prev_structural: false,
            bol: true,
            line_indent: 0,
            plain_ctx: None,
            pending_ctx: None,
            value_plain: false,
            prev: None,
        }
    }
}

pub(crate) fn yaml_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\n', '\r'])
}
pub(crate) fn yaml_trim_start(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\n', '\r'])
}
pub(crate) fn yaml_trim_end(s: &str) -> &str {
    s.trim_end_matches([' ', '\t', '\n', '\r'])
}

pub(crate) fn yaml_ws(c: char) -> bool {
    // R15-3: YAML separation space is only SP/TAB/LF/CR;
    // Unicode spaces (NBSP etc.) are plain-scalar content.
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

impl YamlLex {
    pub(crate) fn clean(&self) -> bool {
        self.depth <= 0 && !self.single && !self.double
    }
    pub(crate) fn in_comment(&self) -> bool {
        self.comment
    }
    pub(crate) fn feed_line(&mut self, line: &str) {
        self.line_indent = 0;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            self.feed(c, chars.peek().copied());
        }
        self.feed('\n', None);
    }
    pub(crate) fn feed(&mut self, c: char, next: Option<char>) -> YamlTok {
        if self.skip_next {
            self.skip_next = false;
            self.prev = Some(c);
            return YamlTok::Skip;
        }
        if self.bol && matches!(c, ' ' | '\t') {
            self.line_indent += 1;
        }
        if self.comment {
            if c == '\n' {
                self.comment = false;
                self.bol = true;
                self.line_indent = 0;
            }
            self.prev = Some(c);
            return YamlTok::InComment;
        }
        if self.escaped {
            self.escaped = false;
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        if self.double && c == '\\' {
            self.escaped = true;
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        if self.single && c == '\'' && next == Some('\'') {
            self.skip_next = true;
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        if self.single || self.double {
            let closes = (self.single && c == '\'') || (self.double && c == '"');
            if closes {
                self.single = false;
                self.double = false;
                self.just_closed = true;
                self.at_start = false;
            }
            if c == '\n' {
                self.bol = true;
                self.line_indent = 0;
            } else if !yaml_ws(c) {
                self.bol = false;
            }
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        // R14-2: verbatim tag `!<...>` is consumed whole;
        // its URI may contain `,`/`]`/`[`/quotes.
        if self.verbatim {
            if c == '>' {
                self.verbatim = false;
                self.anchor_word = true;
            }
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        // R28-1: shorthand tag URI may contain , ] [ ;
        // consume the tag word whole until whitespace.
        if self.tag_word && !yaml_ws(c) {
            self.prev = Some(c);
            return YamlTok::Normal;
        }
        // Outside quotes. R14-3: `,`/`{`/`[` before `#`
        // only start a comment when structural, not when
        // literal inside a block plain scalar (`a,#x`).
        if c == '#' && (self.just_closed || self.prev_structural || self.prev.is_none_or(yaml_ws)) {
            self.comment = true;
            self.just_closed = false;
            self.prev = Some(c);
            return YamlTok::CommentStart;
        }
        let was_bol = self.bol;
        if c == '\n' {
            self.bol = true;
            self.line_indent = 0;
        } else if !yaml_ws(c) {
            self.bol = false;
        }
        let sep_next =
            next.is_none_or(|n| yaml_ws(n) || (self.depth > 0 && matches!(n, ',' | '}' | ']')));
        let tok = match c {
            '\'' | '"' if self.at_start => {
                if c == '\'' {
                    self.single = true;
                } else {
                    self.double = true;
                }
                self.at_start = false;
                self.plain_ctx = None;
                YamlTok::Normal
            }
            '{' | '[' if self.at_start => {
                self.depth += 1;
                self.at_start = true;
                self.plain_ctx = None;
                if c == '{' {
                    YamlTok::OpenBrace
                } else {
                    YamlTok::OpenBracket
                }
            }
            '}' | ']' if self.depth > 0 => {
                self.depth -= 1;
                self.at_start = false;
                self.plain_ctx = None;
                self.just_closed = true;
                self.prev = Some(c);
                return YamlTok::Close;
            }
            ',' if self.depth > 0 => {
                self.at_start = true;
                self.plain_ctx = None;
                YamlTok::Comma
            }
            ':' if sep_next => {
                self.at_start = true;
                self.plain_ctx = None;
                self.pending_ctx = Some(self.line_indent);
                YamlTok::Normal
            }
            // R14-1: a bol `-`/`?` deeper than the plain
            // scalar's context indent is scalar continuation
            // text, not an indicator.
            // R15-1: inside flow, a plain scalar in progress
            // makes a bol `-` literal at any indent.
            '-' | '?'
                if (sep_next || (c == '?' && self.depth > 0 && next == Some('#')))
                    && !self.value_plain
                    && (self.at_start
                        || (was_bol
                            && !(self.depth > 0 && self.plain_ctx.is_some())
                            && self.plain_ctx.is_none_or(|ctx| self.line_indent <= ctx))) =>
            {
                self.at_start = true;
                self.plain_ctx = None;
                self.pending_ctx = Some(self.line_indent);
                // R17-2: `?#mine` glued comment in flow.
                self.prev_structural = true;
                YamlTok::Normal
            }
            '&' | '!' if self.at_start => {
                if c == '!' && next == Some('<') {
                    self.verbatim = true;
                } else if c == '!' {
                    self.tag_word = true;
                } else {
                    self.anchor_word = true;
                }
                self.at_start = false;
                YamlTok::Normal
            }
            c if yaml_ws(c) => {
                if self.anchor_word || self.tag_word {
                    self.anchor_word = false;
                    self.tag_word = false;
                    self.at_start = true;
                }
                YamlTok::Normal
            }
            _ => {
                if !self.anchor_word {
                    if self.at_start && self.plain_ctx.is_none() {
                        self.plain_ctx = Some(self.pending_ctx.unwrap_or(self.line_indent));
                    }
                    self.at_start = false;
                }
                YamlTok::Normal
            }
        };
        self.prev_structural = self.prev_structural && c == '?'
            || matches!(
                tok,
                YamlTok::Comma | YamlTok::OpenBrace | YamlTok::OpenBracket
            );
        self.just_closed = false;
        self.prev = Some(c);
        tok
    }
}

/// R15-5: is this line a literal/folded block scalar head?
/// The comment start is located with YamlLex so a ` # `
/// inside a quoted key does not truncate the head.
pub(crate) fn yaml_block_scalar_head(line: &str) -> bool {
    let mut probe = YamlLex::default();
    let mut end = line.len();
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if probe.feed(c, chars.peek().map(|(_, n)| *n)) == YamlTok::CommentStart {
            end = i;
            break;
        }
    }
    let head = yaml_trim_end(&line[..end]);
    let ind = head
        .trim_end_matches(['+', '-'])
        .trim_end_matches(|c: char| c.is_ascii_digit())
        .trim_end_matches(['+', '-']);
    (ind.ends_with('|') || ind.ends_with('>'))
        && (ind.len() == 1
            || ind[..ind.len() - 1]
                .chars()
                .last()
                .is_some_and(|p| yaml_ws(p) || p == ':' || p == '-'))
}

/// R20-1: a deeper continuation line is a scalar node
/// only when it is not a block mapping/sequence head.
pub(crate) fn yaml_continuation_is_scalar(line: &str) -> bool {
    let t = yaml_trim(line);
    if t == "-" || t.starts_with("- ") || t.starts_with("-\t") {
        return false;
    }
    // R21-1: explicit-key mapping head is a mapping.
    if t == "?" || t.starts_with("? ") || t.starts_with("?\t") {
        return false;
    }
    if t.starts_with(['"', '\'']) {
        // R22-1: a quoted-key mapping head (`'type': dns`)
        // is a mapping, not a quoted scalar node.
        return yaml_block_key(t).is_none();
    }
    if t.starts_with(['[', '{']) {
        return true;
    }
    match yaml_block_key(t) {
        Some(parsed) => parsed.glued_colon,
        // Plain key outside the narrow key charset
        // (`my key: v`, `a/b: v`) is still a mapping head:
        // a `: ` separator cannot occur in a plain scalar.
        None => !t.contains(": ") && !t.ends_with(':'),
    }
}

fn yaml_block_explicit_indent(head: &str, base: usize) -> Option<usize> {
    let t = yaml_trim(head);
    let rest = t.strip_prefix(['|', '>'])?;
    let digit = rest.chars().find(|c| c.is_ascii_digit())?;
    // Only a digit in the indicator token (`|2`, `|-2`, `|2-`)
    // counts, not one in a trailing comment.
    let token = rest.split_whitespace().next().unwrap_or("");
    token
        .contains(digit)
        .then(|| base + digit.to_digit(10).unwrap_or(0) as usize)
}

fn yaml_append_scalar_rest<S: AsRef<str>>(
    joined: &mut String,
    lines: &[S],
    start: usize,
    base: usize,
    block_scalar: bool,
    head: &str,
) {
    // R23-3: explicit indent indicator fixes the content bound;
    // otherwise the first non-blank line (a `#` line inside a
    // block scalar is content, not a comment) fixes it.
    let mut content_indent: Option<usize> = if block_scalar {
        yaml_block_explicit_indent(head, base)
    } else {
        None
    };
    // R23-5: an unclosed flow/quoted node may dedent to base
    // or column 0; keep joining until the lex state closes.
    let mut lex = YamlLex::default();
    if !block_scalar {
        lex.feed_line(head);
    }
    for line in &lines[start..] {
        let line = line.as_ref();
        let t = yaml_trim(line);
        if t.is_empty() {
            joined.push('\n');
            joined.push_str(line);
            continue;
        }
        if !block_scalar && !lex.clean() {
            joined.push('\n');
            joined.push_str(line);
            lex.feed_line(line);
            continue;
        }
        let indent = yaml_line_indent(line);
        if indent <= base {
            break;
        }
        if block_scalar {
            if let Some(content) = content_indent {
                // R22-4: a shallower line ends the block
                // scalar; in particular a comment between
                // base and content indent is outside it.
                if indent < content {
                    break;
                }
            } else {
                content_indent = Some(indent);
            }
        }
        joined.push('\n');
        joined.push_str(line);
        if !block_scalar {
            lex.feed_line(line);
        }
    }
}

/// R22-2/R22-4: join a scalar node on a deeper continuation
/// line (blank/comment lines may intervene), using the
/// continuation's actual index and block-scalar content bound.
pub(crate) fn yaml_join_scalar_continuation<S: AsRef<str>>(
    lines: &[S],
    start: usize,
    base: usize,
) -> Option<String> {
    let mut j = start;
    while j < lines.len()
        && (yaml_trim(lines[j].as_ref()).is_empty()
            || lines[j]
                .as_ref()
                .trim_start_matches([' ', '\t'])
                .starts_with('#'))
    {
        j += 1;
    }
    if j >= lines.len() || !yaml_continuation_is_scalar(lines[j].as_ref()) {
        return None;
    }
    let first = yaml_trim(lines[j].as_ref());
    let bare = yaml_value_without_prefix(first);
    // R24-3: prefixed head (`&x |2`) is still a block scalar.
    let block_scalar = yaml_block_scalar_head(bare) && bare.starts_with(['|', '>']);
    // R24-2: a bare block-scalar head may sit at base indent
    // (content deeper); other nodes must be deeper.
    let indent = yaml_line_indent(lines[j].as_ref());
    if indent < base || (indent == base && !(block_scalar && bare == first)) {
        return None;
    }
    // R25-3: prefix-only first line, block head on a later
    // line (`&x` / `|2`, head possibly at base indent):
    // join as a block scalar so the content bound applies.
    if bare.is_empty() {
        let mut k = j + 1;
        loop {
            while k < lines.len()
                && (yaml_trim(lines[k].as_ref()).is_empty()
                    || lines[k]
                        .as_ref()
                        .trim_start_matches([' ', '\t'])
                        .starts_with('#'))
            {
                k += 1;
            }
            if k >= lines.len() {
                break;
            }
            let head_first = yaml_trim(lines[k].as_ref());
            let head_bare = yaml_value_without_prefix(head_first);
            if head_bare.is_empty() && yaml_line_indent(lines[k].as_ref()) > base {
                k += 1;
                continue;
            }
            if yaml_block_scalar_head(head_bare) && head_bare.starts_with(['|', '>']) {
                let head_indent = yaml_line_indent(lines[k].as_ref());
                if head_indent > base || (head_indent == base && head_bare == head_first) {
                    let mut joined = first.to_string();
                    for line in &lines[j + 1..=k] {
                        joined.push('\n');
                        joined.push_str(line.as_ref());
                    }
                    yaml_append_scalar_rest(&mut joined, lines, k + 1, base, true, head_bare);
                    return Some(joined);
                }
            }
            break;
        }
    }
    let mut joined = first.to_string();
    yaml_append_scalar_rest(&mut joined, lines, j + 1, base, block_scalar, bare);
    Some(joined)
}

/// R22-3: value text is an inline block-scalar head
/// (`&x |`, `|`); join its deeper content lines.
pub(crate) fn yaml_join_block_scalar_value<S: AsRef<str>>(
    value: &str,
    lines: &[S],
    start: usize,
    base: usize,
) -> Option<String> {
    let bare = yaml_value_without_prefix(yaml_trim(value));
    if !bare.starts_with(['|', '>']) || !yaml_block_scalar_head(bare.lines().next().unwrap_or("")) {
        return None;
    }
    let mut joined = value.to_string();
    yaml_append_scalar_rest(&mut joined, lines, start, base, true, bare);
    (joined != value).then_some(joined)
}

/// R24-5: value text opens a flow/quoted node that closes on
/// a later line (dedent allowed); join until lex-clean.
pub(crate) fn yaml_join_unclosed_value<S: AsRef<str>>(
    value: &str,
    lines: &[S],
    start: usize,
) -> Option<String> {
    let bare = yaml_value_without_prefix(yaml_trim(value));
    if !bare.starts_with(['{', '[', '"', '\'']) {
        return None;
    }
    let mut probe = YamlLex::default();
    probe.feed_line(value);
    if probe.clean() {
        return None;
    }
    let mut joined = value.to_string();
    for line in &lines[start..] {
        let line = line.as_ref();
        joined.push('\n');
        joined.push_str(line);
        probe.feed_line(line);
        if probe.clean() {
            break;
        }
    }
    Some(joined)
}

/// R26-2: decode an explicit key node that is a block scalar
/// or multiline quoted scalar (`? >-` + `type`, `? "ty\` +
/// `pe"`); None for ordinary single-line key text.
pub(crate) fn yaml_decode_key_node<S: AsRef<str>>(
    first: &str,
    lines: &[S],
    start: usize,
    base: usize,
) -> Option<String> {
    let bare = yaml_value_without_prefix(yaml_trim(first));
    if bare.starts_with(['|', '>']) && yaml_block_scalar_head(bare) {
        // R27-2/R27-3: exact key text -- chomping, extra
        // indent and trailing spaces are part of the key;
        // explicit-indicator content bound excludes shallow
        // comment lines.
        let folded = bare.starts_with('>');
        let token = bare.split_whitespace().next().unwrap_or("");
        let bound = yaml_block_explicit_indent(bare, base);
        let mut content: Vec<String> = Vec::new();
        let mut content_indent = bound;
        for line in &lines[start..] {
            let line = line.as_ref();
            if yaml_trim(line).is_empty() {
                content.push(String::new());
                continue;
            }
            let indent = yaml_line_indent(line);
            let bound = match content_indent {
                Some(b) => b,
                None => {
                    content_indent = Some(indent);
                    indent
                }
            };
            if indent < bound {
                break;
            }
            content.push(line[bound.min(line.len())..].to_string());
        }
        while content.last().is_some_and(|l| l.is_empty()) {
            content.pop();
        }
        let mut decoded = if folded {
            content.join(" ")
        } else {
            content.join("\n")
        };
        if !token.contains('-') {
            decoded.push('\n');
        }
        return Some(decoded);
    }
    if bare.starts_with(['"', '\'']) {
        if let Some(joined) = yaml_join_unclosed_value(first, lines, start) {
            // Exact decoded text, no trim (R27-2).
            return Some(yaml_scalar_value(&joined));
        }
    }
    None
}

/// R27-4: first item text of a flow sequence body (after
/// `[`), split with YamlLex so plain glued quotes and
/// verbatim tags do not open state / split.
pub(crate) fn yaml_flow_first_item(inner: &str) -> &str {
    let mut lex = YamlLex {
        depth: 1,
        ..Default::default()
    };
    let mut chars = inner.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match lex.feed(c, chars.peek().map(|(_, n)| *n)) {
            YamlTok::Comma if lex.depth == 1 => return &inner[..i],
            YamlTok::Close if lex.depth == 0 => return &inner[..i],
            _ => {}
        }
    }
    inner
}

pub fn yaml_scalar_value(v: &str) -> String {
    let v = yaml_value_without_prefix(yaml_trim(v));
    // R21-4: block scalar node (`|`/`>` head + content).
    if yaml_block_scalar_head(v.lines().next().unwrap_or(""))
        && (v.starts_with('|') || v.starts_with('>'))
    {
        let folded = v.starts_with('>');
        let raw_parts: Vec<&str> = v.lines().skip(1).collect();
        // R23-3: explicit indicator lines were already bounded
        // at join time (base unknown here); automatic indent is
        // fixed by the first non-blank line, `#` included.
        let head = v.lines().next().unwrap_or("");
        let explicit = yaml_block_explicit_indent(head, 0).is_some();
        let content_indent = if explicit {
            None
        } else {
            raw_parts
                .iter()
                .filter(|l| !yaml_trim(l).is_empty())
                .map(|l| yaml_line_indent(l))
                .next()
        };
        let mut parts: Vec<&str> = Vec::new();
        for line in raw_parts {
            let t = yaml_trim(line);
            if !t.is_empty()
                && content_indent.is_some_and(|content| yaml_line_indent(line) < content)
            {
                break;
            }
            parts.push(t);
        }
        while parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        return if folded {
            parts.join(" ")
        } else {
            let mut out = parts.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            out
        };
    }
    // R16-3: this text is already a value; a bol `-`/`?`
    // in a multiline plain value is continuation text.
    let mut lex = YamlLex {
        value_plain: true,
        ..Default::default()
    };
    let mut end = v.len();
    let mut chars = v.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if lex.feed(c, chars.peek().map(|(_, n)| *n)) == YamlTok::CommentStart {
            end = i;
            break;
        }
    }
    let v = yaml_trim(&v[..end]);
    // R26-2: double-quoted escaped line break folds away.
    let owned;
    let v = if v.starts_with('"') && v.contains("\\\n") {
        let mut cleaned = String::with_capacity(v.len());
        let mut chars = v.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && chars.peek() == Some(&'\n') {
                chars.next();
                while matches!(chars.peek(), Some(' ' | '\t')) {
                    chars.next();
                }
            } else {
                cleaned.push(c);
            }
        }
        owned = cleaned;
        &owned
    } else {
        v
    };
    if v.starts_with('"') {
        if let Some((decoded, rest, _)) = yaml_double_quoted(v) {
            if yaml_trim(rest).is_empty() {
                return decoded;
            }
        }
    } else if v.starts_with('\'') {
        if let Some((decoded, rest)) = yaml_single_quoted(v) {
            if yaml_trim(rest).is_empty() {
                return decoded;
            }
        }
    }
    v.to_string()
}

/// R12-2: remove `#` comments (to end of line) outside
/// quotes, keeping the newline as separation. Plain-scalar
/// apostrophes do not open quotes (YamlLex), and a
/// `#` glued to a scalar (`a#b`) is literal.
pub(crate) fn yaml_strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // R16-3: entry parts come from inside a flow mapping;
    // keep that context so a flow plain continuation
    // (`- 'def # mine`) does not reopen quote state.
    let mut lex = YamlLex {
        depth: 1,
        ..Default::default()
    };
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match lex.feed(c, chars.peek().copied()) {
            YamlTok::CommentStart => {}
            YamlTok::InComment => {
                if c == '\n' {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// R11-1/2: entries of a flow mapping value
/// (`{domains: [a.example.com], type: dns}`), decoded keys
/// with raw value texts. Nested flow collections and quoted
/// commas/colons do not split entries. Explicit flow keys
/// (`{? type : dns}`) count. Returns empty for non-flow text.
pub fn yaml_flow_entries(value: &str) -> Vec<(String, String)> {
    let v = yaml_value_without_prefix(yaml_trim(value));
    let Some(inner) = v.strip_prefix('{') else {
        return Vec::new();
    };
    // Split the outermost mapping body on top-level commas.
    // R12-2: `#` comments run to end of line (a `}` inside
    // one is not the close) and plain-scalar apostrophes do
    // not open quotes (see YamlLex).
    let mut parts: Vec<&str> = Vec::new();
    let mut lex = YamlLex::default();
    lex.feed('{', inner.chars().next());
    let mut start = 0usize;
    let mut end = inner.len();
    let mut chars = inner.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match lex.feed(c, chars.peek().map(|(_, n)| *n)) {
            YamlTok::Comma if lex.depth == 1 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            YamlTok::Close if lex.depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..end]);
    let mut out = Vec::new();
    for part in parts {
        // R12-2: a comment may precede the key or trail the
        // value inside the entry text.
        let part = yaml_strip_comments(part);
        let part = yaml_trim(&part);
        if part.is_empty() {
            continue;
        }
        // R16-2: `?` is the explicit-key indicator; it may
        // be followed by a comment (stripped above) or glued
        // to the key in flow context.
        let part = match part.strip_prefix('?') {
            Some(r) => yaml_trim_start(r),
            None => part,
        };
        let (part, _) = yaml_skip_anchor_tag(part);
        let Some(tok) = yaml_key_token(part) else {
            continue;
        };
        let spaced_colon = tok.rest.starts_with([' ', '\t', '\n', '\r']);
        let after = tok.rest.trim_start_matches([' ', '\t', '\n', '\r']);
        let Some(val) = after.strip_prefix(':') else {
            // Null-valued flow key (`{acl}`) is still the key.
            if after.is_empty() {
                out.push((tok.decoded, String::new()));
            }
            continue;
        };
        // R16-4: a plain key's colon must be separated
        // (whitespace, spaced colon, or a flow indicator)
        // to be a mapping colon; otherwise the whole part
        // is one plain key (`{listen:8443}`).
        if matches!(tok.form, YamlKeyForm::Plain)
            && ((!spaced_colon
                && !val.is_empty()
                && !val.starts_with([' ', '\t', '\n', '\r', ',', '}', ']', '{', '[']))
                || val.starts_with('#'))
        {
            out.push((yaml_trim(part).to_string(), String::new()));
            continue;
        }
        let val = if val.starts_with([',', '}', ']']) {
            ""
        } else {
            yaml_trim(val)
        };
        out.push((tok.decoded, val.to_string()));
    }
    out
}

fn yaml_line_indent(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '\t']).len()
}

fn yaml_content_line(line: &str) -> bool {
    let t = yaml_trim(line);
    !t.is_empty() && !t.starts_with('#')
}

/// R11-1/2: every top-level value text for `key` in a whole
/// Hy2 YAML document, in any legal document shape: block
/// mapping at column 0, whole-file-indented mapping (the
/// first content line sets the base indent; deeper lines
/// stay nested, so trafficStats.listen never counts), flow
/// document (`{listen: ':8443', ...}`), explicit key
/// (`? listen` / `: :8443`), and the case/escaped spellings
/// `yaml_top_entry` already canonicalises. Read consumers
/// that only scanned column-0 lines judged the other shapes
/// absent: the port-collision gate failed open, hy2-in
/// presence and acme facts read as not-configured. Write
/// paths keep their whitelist/suspicious gates; this only
/// widens reading.
pub fn yaml_top_values(text: &str, key: &str) -> Vec<String> {
    yaml_top_blocks(text, key)
        .into_iter()
        .map(|(v, _)| v)
        .collect()
}

/// R11-1/2: is `key` present at the document top level in
/// any legal shape (see `yaml_top_values`)?
pub fn yaml_has_top_key(text: &str, key: &str) -> bool {
    !yaml_top_blocks(text, key).is_empty()
}

/// R11-2: first top-level `key` with its value text and the
/// dedented block lines under it (empty for flow/scalar
/// values), in any legal document shape.
pub fn yaml_top_block(text: &str, key: &str) -> Option<(String, Vec<String>)> {
    yaml_top_blocks(text, key).into_iter().next()
}

fn yaml_top_blocks(text: &str, key: &str) -> Vec<(String, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    // R12-1: directive (`%YAML ...`) and document-marker
    // (`---` alone / with a comment) lines carry no mapping;
    // base indent and the flow-document decision come from the
    // first real content line after them, so `---` followed
    // by a whole-file-indented mapping/flow still reads.
    // Returns the content body of a line, or None for a
    // directive/marker-only line.
    fn doc_body(line: &str) -> Option<&str> {
        let t = line.trim_start_matches([' ', '\t']);
        let t = t.strip_prefix('\u{feff}').unwrap_or(t);
        if line.starts_with('%') {
            return None;
        }
        if let Some(r) = t.strip_prefix("---") {
            if r.is_empty() || r.starts_with([' ', '\t']) {
                let r = yaml_trim_start(r);
                if r.is_empty() || r.starts_with('#') {
                    return None;
                }
                return Some(r);
            }
        }
        Some(t)
    }
    let Some(first_idx) = lines
        .iter()
        .position(|l| yaml_content_line(l) && doc_body(l).is_some())
    else {
        return Vec::new();
    };
    let first = doc_body(lines[first_idx]).unwrap_or("");
    // Flow document: the whole mapping is one flow value,
    // possibly spanning lines.
    if yaml_value_without_prefix(first).starts_with('{') {
        let mut joined = first.to_string();
        for l in &lines[first_idx + 1..] {
            joined.push('\n');
            joined.push_str(l);
        }
        return yaml_flow_entries(&joined)
            .into_iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| (v, Vec::new()))
            .collect();
    }
    let base = yaml_line_indent(lines[first_idx]);
    // R12-2: lexical state across lines. A line that starts
    // inside a flow collection or a quoted scalar is a
    // continuation, never a top-level key -- a col0
    // `listen:` inside a multiline flow value (or quoted
    // password) was misread as a second top-level listen.
    // Flow brackets only open at a scalar start (a `[`/`{`
    // glued inside a plain scalar is literal), comments run
    // to end of line, plain apostrophes stay literal.
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut lex = YamlLex::default();
    let mut block_scalar_indent: Option<usize> = None;
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        // Literal/folded block scalar content is raw text:
        // quotes/brackets/col0-looking lines inside it are
        // not structure. Content is indented past its head.
        if let Some(head) = block_scalar_indent {
            if yaml_trim(line).is_empty() || yaml_line_indent(line) > head {
                i += 1;
                continue;
            }
            block_scalar_indent = None;
        }
        let clean = lex.clean();
        lex.feed_line(line);
        if clean && yaml_block_scalar_head(line) {
            block_scalar_indent = Some(yaml_line_indent(line));
        }
        if i < first_idx || !clean || !yaml_content_line(line) || yaml_line_indent(line) != base {
            i += 1;
            continue;
        }
        let body = &line[base.min(line.len())..];
        let Some(body) = doc_body(body) else {
            i += 1;
            continue;
        };
        if body == "..." {
            break;
        }
        let mut value: Option<String> = None;
        let mut value_line = i;
        // R19-1: explicit key on a following deeper line
        // (`?` / `? &a #mine` then `  listen` then `: v`).
        if value.is_none() {
            let mut probe = body;
            if let Some(r) = probe.strip_prefix('?') {
                probe = yaml_trim_start(r);
                let (rest, _) = yaml_skip_anchor_tag(probe);
                if yaml_trim(rest).is_empty() || yaml_trim(rest).starts_with('#') {
                    let mut j = i + 1;
                    // R26-1: prefix-only lines keep probing.
                    while j < lines.len()
                        && (yaml_trim(lines[j]).is_empty()
                            || lines[j].trim_start_matches([' ', '\t']).starts_with('#')
                            || (yaml_line_indent(lines[j]) > base
                                && yaml_value_without_prefix(yaml_trim(lines[j])).is_empty()))
                    {
                        j += 1;
                    }
                    if j < lines.len() && yaml_line_indent(lines[j]) > base {
                        if let Some(decoded) = yaml_decode_key_node(lines[j], &lines, j + 1, base) {
                            if decoded.eq_ignore_ascii_case(key) {
                                let mut k = j + 1;
                                while k < lines.len()
                                    && !(yaml_line_indent(lines[k]) == base
                                        && lines[k][base..].starts_with(':'))
                                {
                                    k += 1;
                                }
                                if k < lines.len() {
                                    value = Some(yaml_trim(&lines[k][base + 1..]).to_string());
                                    value_line = k;
                                }
                            }
                        }
                        let kline = yaml_trim(lines[j]);
                        let (kline, _) = yaml_skip_anchor_tag(kline);
                        if let Some(tok) = yaml_key_token(kline) {
                            if tok.decoded.eq_ignore_ascii_case(key)
                                && (yaml_trim(tok.rest).is_empty()
                                    || yaml_trim(tok.rest).starts_with('#'))
                            {
                                let mut k = j + 1;
                                while k < lines.len() && !yaml_content_line(lines[k]) {
                                    k += 1;
                                }
                                if k < lines.len()
                                    && yaml_line_indent(lines[k]) == base
                                    && lines[k][base..].starts_with(':')
                                {
                                    value = Some(yaml_trim(&lines[k][base + 1..]).to_string());
                                    value_line = k;
                                }
                            }
                        }
                    }
                }
            }
        }
        // Explicit key: `? key` then `: value` (or a block).
        // R12-1: `? key # comment` is the same explicit key.
        if value.is_none() {
            if let Some(r) = body.strip_prefix('?') {
                if r.starts_with([' ', '\t']) {
                    if let Some(decoded) =
                        yaml_decode_key_node(yaml_trim_start(r), &lines, i + 1, base)
                    {
                        if decoded.eq_ignore_ascii_case(key) {
                            let mut k = i + 1;
                            while k < lines.len()
                                && !(yaml_line_indent(lines[k]) == base
                                    && lines[k][base..].starts_with(':'))
                            {
                                k += 1;
                            }
                            if k < lines.len() {
                                value = Some(yaml_trim(&lines[k][base + 1..]).to_string());
                                value_line = k;
                            }
                        }
                    }
                }
            }
        }
        if let Some(r) = body.strip_prefix('?') {
            if r.starts_with([' ', '\t']) {
                let (r, _) = yaml_skip_anchor_tag(yaml_trim_start(r));
                if let Some(tok) = yaml_key_token(r) {
                    let after = tok.rest.trim_start_matches([' ', '\t']);
                    // R24-1: `? key : v` / `? key: v` in block
                    // form makes {key: v} the mapping KEY, not
                    // a field; only empty/comment after the key
                    // is an explicit field awaiting `: v`.
                    if tok.decoded.eq_ignore_ascii_case(key)
                        && (after.is_empty() || after.starts_with('#'))
                    {
                        {
                            // Value on the following `: ...` line.
                            let mut j = i + 1;
                            while j < lines.len() && !yaml_content_line(lines[j]) {
                                j += 1;
                            }
                            if j < lines.len()
                                && yaml_line_indent(lines[j]) == base
                                && lines[j][base..].starts_with(':')
                            {
                                value = Some(yaml_trim(&lines[j][base + 1..]).to_string());
                                value_line = j;
                                // The colon line is consumed as
                                // the value; feed it to the lex
                                // state when the loop reaches it
                                // (it is not a candidate: it does
                                // not parse as a key).
                            } else {
                                value = Some(String::new());
                            }
                        }
                    }
                }
            }
        }
        if value.is_none() {
            if let Some((k, v)) = yaml_top_entry(body) {
                if k.eq_ignore_ascii_case(key) {
                    value = Some(yaml_trim(v).to_string());
                }
            } else if let Some(parsed) = yaml_block_key(body) {
                // R12-1: anchor/tag-prefixed block key
                // (`&a listen: :8443`, `!!str listen: :8443`)
                // is the same key; yaml_top_entry cannot see
                // past the prefix.
                if parsed.anchored
                    && !parsed.explicit
                    && !parsed.glued_colon
                    && parsed.decoded.eq_ignore_ascii_case(key)
                {
                    value = Some(yaml_trim(parsed.value).to_string());
                }
            }
        }
        let Some(mut value) = value else {
            i += 1;
            continue;
        };
        // R12-2: a flow (or quoted) value spanning lines is
        // joined until balanced; feeding only the first line
        // truncated acme facts whose domains sat on a
        // continuation line. Continuation lines are not
        // candidates above (lex state), so they are not
        // double-read as top-level keys either.
        let mut joined_multiline = false;
        {
            // R18-4/R19-1: value text is only prefix/comment
            // (`&x`, `!!str #a`): the node sits on a later
            // deeper-indented content line (blank/comment
            // lines may intervene).
            // R23-2: the node may carry its own prefix on the
            // continuation line; probe whenever the value text
            // is empty (helper rejects mapping/sequence heads).
            if yaml_value_without_prefix(yaml_trim(&value)).is_empty() {
                if let Some(joined) = yaml_join_scalar_continuation(&lines, value_line + 1, base) {
                    value.push('\n');
                    value.push_str(&joined);
                    joined_multiline = true;
                }
            }
            if !joined_multiline {
                if let Some(joined) =
                    yaml_join_block_scalar_value(&value, &lines, value_line + 1, base)
                {
                    value = joined;
                    joined_multiline = true;
                }
            }
            let bare = yaml_value_without_prefix(yaml_trim(&value));
            if bare.starts_with(['{', '[', '"', '\'']) {
                let mut probe = YamlLex::default();
                probe.feed_line(&value);
                let mut j = value_line + 1;
                while !probe.clean() && j < lines.len() {
                    value.push('\n');
                    value.push_str(lines[j]);
                    probe.feed_line(lines[j]);
                    joined_multiline = true;
                    j += 1;
                }
            }
        }
        // Block lines: following lines deeper than base
        // (blank/comment lines ride along), dedented by base.
        let mut block: Vec<String> = Vec::new();
        if !joined_multiline {
            let mut j = value_line + 1;
            // R24-5: an unclosed flow/quoted nested value may
            // dedent; keep collecting until it closes.
            let mut probe = YamlLex::default();
            while j < lines.len() {
                let l = lines[j];
                if probe.clean() && yaml_content_line(l) && yaml_line_indent(l) <= base {
                    break;
                }
                let cut = base.min(yaml_line_indent(l));
                block.push(l[cut..].to_string());
                probe.feed_line(l);
                j += 1;
            }
        }
        out.push((value, block));
        i += 1;
    }
    out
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
        // '@' rides along: generated userpass usernames may be
        // email-shaped plain keys (`alice@example.com:`).
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@')))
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
        let t = yaml_trim_start(s);
        if let Some(rest) = t.strip_prefix('#') {
            match rest.find('\n') {
                Some(i) => {
                    s = &rest[i + 1..];
                    continue;
                }
                None => break,
            }
        }
        if let Some(r) = t.strip_prefix('&') {
            let end = r
                .find(|c: char| yaml_ws(c) || matches!(c, '[' | ']' | '{' | '}' | ','))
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
                // R28-1: shorthand tag URI may contain , ] [.
                t.find(yaml_ws).unwrap_or(t.len())
            };
            if end <= 1
                && !(t.len() == 1
                    || t.strip_prefix('!')
                        .is_some_and(|r| r.chars().next().is_some_and(yaml_ws)))
            {
                break;
            }
            s = &t[end..];
            had = true;
        } else {
            break;
        }
    }
    (yaml_trim_start(s), had)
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
        // S9-1: a case variant (`ACL:` for `acl`) is the same
        // struct field to a case-folding YAML decoder and no
        // exact-key stripper sees it: suspicious by name.
        if !tok.decoded.eq_ignore_ascii_case(key) {
            continue;
        }
        let after = tok.rest.trim_start_matches([' ', '\t']);
        // `{key: v}`, `{key : v}`, and null-valued `{key}` /
        // `{key, ...}` are all the same mapping key.
        if after.starts_with([':', ',', '}']) {
            return Some(if tok.decoded != key {
                "case-variant flow key"
            } else if explicit {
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
/// spaced/glued colons, anchors/tags, document markers and
/// (S9-1) case variants (`Auth:` for `auth`) are all
/// suspicious: callers refuse by name instead of appending
/// a duplicate key. The description never carries line text
/// (an auth line may hold a secret).
///
/// Four-consumer unification (R9-1): users sync and cn-block
/// inject strip only the exact generated head, so they gate
/// with this exact form; preserve and acme apply extract /
/// strip through `yaml_top_key`, which also recognises
/// spaced and quoted原文 heads, so they gate with
/// `yaml_unstrippable_top_key` — the same scan, except a
/// recognised head passes and only spellings the extractor
/// cannot see (escaped, indented-orphan, case-variant, ...)
/// refuse. No consumer rewrites a spelling it cannot see.
pub fn yaml_suspicious_top_key(text: &str, key: &str, allow_nested: bool) -> Option<String> {
    yaml_suspicious_scan(text, key, allow_nested, false)
}

/// R9-1 second gate for preserve / acme apply: like
/// `yaml_suspicious_top_key`, but a head `yaml_top_key`
/// recognises (plain, spaced-colon, or unescaped quoted at
/// column 0) passes, since those consumers strip/extract it
/// correctly. Escaped-quoted, indented-orphan, case-variant
/// and every other unseen spelling refuse by name instead of
/// being silently dropped or duplicated.
pub fn yaml_unstrippable_top_key(text: &str, key: &str, allow_nested: bool) -> Option<String> {
    yaml_suspicious_scan(text, key, allow_nested, true)
}

fn yaml_suspicious_scan(
    text: &str,
    key: &str,
    allow_nested: bool,
    allow_recognised: bool,
) -> Option<String> {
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
            if yaml_key_token(body)
                .is_some_and(|t| t.decoded.eq_ignore_ascii_case(key) && t.rest.trim().is_empty())
            {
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
            if !letters.is_empty()
                && key
                    .to_ascii_lowercase()
                    .starts_with(&letters.to_ascii_lowercase())
            {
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
        if parsed.decoded.eq_ignore_ascii_case(key) {
            let case_variant = parsed.decoded != key;
            let exact = !case_variant
                && !bom
                && indent == 0
                && !sequenced
                && !document
                && !parsed.explicit
                && !parsed.anchored
                && !parsed.spaced_colon
                && !parsed.glued_colon
                && parsed.form == YamlKeyForm::Plain;
            // Recognised head (preserve/acme extractors): plain
            // or unescaped-quoted at column 0, spaced colon ok.
            let recognised = allow_recognised
                && !case_variant
                && !bom
                && indent == 0
                && !sequenced
                && !document
                && !parsed.explicit
                && !parsed.anchored
                && !parsed.escaped
                && !parsed.glued_colon;
            if !exact && !recognised && !(allow_nested && nested) {
                let shape = if case_variant {
                    "case-variant key"
                } else if bom {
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

/// Hy2 top-level config keys (generated set plus the other
/// server fields a hand-edited config may carry): a
/// case-variant spelling of any of these at column 0 is
/// S9-1 suspicious, since a case-folding YAML decoder reads
/// it as the same section exact-key strippers cannot see.
const HY2_TOP_KEYS: &[&str] = &[
    "listen",
    "tls",
    "acme",
    "realm",
    "obfs",
    "auth",
    "resolver",
    "acl",
    "outbounds",
    "masquerade",
    "bandwidth",
    "ignoreClientBandwidth",
    "speedTest",
    "disableUDP",
    "udpIdleTimeout",
    "authTimeout",
    "sniff",
    "quic",
    "trafficStats",
];

/// R8 whitelist gate for Hy2 YAML edits (users sync, cn-block
/// inject, preserve, acme apply): the generated shape is plain
/// block mappings / indented sequences with single-line plain or
/// quoted scalars, comments and blank lines -- nothing else.
/// Every other YAML feature refuses by name before any
/// strip/append, ending the exotic-shape class instead of
/// chasing spellings: anchors (`&`), aliases (`*`), tags (`!`),
/// merge keys (`<<`), block scalars (`|`/`>`), flow collections
/// (`{}`/`[]`, the generated empty `userpass: {}` excepted),
/// explicit `?` keys, multi-line quoted/plain scalars, lone CR
/// and other raw line separators, directives, document markers,
/// BOM, tab indentation, indentless/top-level sequences, any
/// line that is not a mapping/sequence/comment line, a
/// whole-file-indented document (R9-2: first content line off
/// column 0 -- legal YAML whose top-level keys every
/// column-0 stripper misses, so appended blocks land outside
/// the mapping and corrupt the file) and case-variant
/// top-level keys (S9-1: `Auth:`/`ACL:`/`TrafficStats:` --
/// the same struct field to a case-folding decoder, invisible
/// to exact-key strippers). Quoted
/// bytes never count (a generated password may carry
/// `? { } # & * !` inside quotes); plain scalars may carry
/// `&`/`*`/`!` mid-token (unquoted masquerade URL query). The
/// description never carries line text (an auth line may hold a
/// secret). CRLF files stay allowed.
pub fn yaml_hy2_whitelist_shape(text: &str) -> Option<String> {
    // Raw separators split lines for a YAML parser but not for
    // the line stripper; generated configs carry them only
    // escaped inside quotes. Lone CR is a YAML b-break too
    // (R8-2); CRLF is fine because lines() strips it.
    let bytes = text.as_bytes();
    for (i, c) in text.char_indices() {
        let bad = if c == '\r' {
            bytes.get(i + 1) != Some(&b'\n')
        } else {
            (c.is_control() && !matches!(c, '\t' | '\n'))
                || matches!(
                    c,
                    '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
                )
        };
        if bad {
            let line_no = text[..i].matches('\n').count() + 1;
            let shape = if c == '\r' {
                "lone CR line separator"
            } else {
                "raw control/line-separator"
            };
            return Some(format!("{shape} at line {line_no}"));
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut seen_content = false;
    for (idx, raw) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if raw.starts_with('\u{feff}') {
            return Some(format!("BOM at line {line_no}"));
        }
        let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
        let trimmed = &raw[indent..];
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if indent == 0 && seen_content {
                // A column-0 comment whose block continues with
                // an indented line truncates strip ranges
                // (R7-3); section comments before a column-0
                // key (managed markers included) are fine.
                for next in &lines[idx + 1..] {
                    let ni = next.len() - next.trim_start_matches([' ', '\t']).len();
                    let nt = &next[ni..];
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
        if raw[..indent].contains('\t') {
            return Some(format!("tab indentation at line {line_no}"));
        }
        // R9-2 top-level anchor: the first content line must
        // sit at column 0 (generated shape; empty/comment-only
        // documents pass). A uniformly indented mapping or an
        // indented sequence document is legal YAML, but every
        // consumer appends column-0 blocks, which would land
        // outside the indented mapping and corrupt the file.
        if !seen_content {
            seen_content = true;
            if indent > 0 {
                return Some(format!("whole-file indentation at line {line_no}"));
            }
        }
        // S9-1: case-variant spelling of a known Hy2 top-level
        // key at column 0 (plain or quoted). Exact generated
        // keys -- trafficStats camelCase included -- and
        // foreign keys pass; nested variants are not top-level.
        if indent == 0 {
            if let Some(tok) = yaml_key_token(trimmed) {
                let after = tok.rest.trim_start_matches([' ', '\t']);
                if after.starts_with(':') {
                    if let Some(k) = HY2_TOP_KEYS
                        .iter()
                        .find(|k| **k != tok.decoded && k.eq_ignore_ascii_case(&tok.decoded))
                    {
                        return Some(format!(
                            "case-variant top-level key '{k}' at line {line_no}"
                        ));
                    }
                }
            }
        }
        if indent == 0 && trimmed.starts_with('%') {
            return Some(format!("YAML directive at line {line_no}"));
        }
        if indent == 0
            && (trimmed == "---"
                || trimmed.starts_with("--- ")
                || trimmed.starts_with("---\t")
                || trimmed == "..."
                || trimmed.starts_with("... "))
        {
            return Some(format!("document marker at line {line_no}"));
        }
        // Bash-vintage generated acl file form is one exact
        // line whose plain value carries `: `; whitelist it
        // verbatim (strip/ownership rules judge it downstream).
        // R11-3: trailing comment on that exact line is fine.
        if indent == 0
            && trimmed.split(" #").next().unwrap_or(trimmed).trim_end()
                == "acl: file: /etc/hysteria/abox-cn.acl"
        {
            continue;
        }
        if let Some(shape) = yaml_whitelist_line(trimmed, indent) {
            return Some(format!("{shape} at line {line_no}"));
        }
    }
    None
}

/// One non-comment line against the whitelist grammar: an
/// indented sequence item (`- scalar` / `- key: value`) or a
/// mapping line (`key: value` / `key:`). Anything else names
/// its exotic feature or falls to "non-generated line".
fn yaml_whitelist_line(body: &str, indent: usize) -> Option<&'static str> {
    if body == "-" || body.starts_with("- ") {
        if indent == 0 {
            return Some("top-level/indentless sequence");
        }
        let rest = body[1..].trim_start_matches(' ');
        if rest.is_empty() || rest.starts_with('#') {
            return None;
        }
        // `- key: value` is a mapping; `- scalar` a scalar. A
        // glued colon (`- example.com:443`) stays a scalar.
        return match yaml_whitelist_mapping(rest) {
            Some(shape) => shape,
            None => yaml_whitelist_scalar(rest),
        };
    }
    match yaml_whitelist_mapping(body) {
        Some(shape) => shape,
        None => Some(yaml_whitelist_scalar(body).unwrap_or("non-generated line")),
    }
}

/// Mapping line check: Some(shape) when the line is a mapping
/// (shape None = clean) or carries a named key-side feature;
/// None when it is not a mapping line at all.
fn yaml_whitelist_mapping(body: &str) -> Option<Option<&'static str>> {
    if let Some(rest) = body.strip_prefix("<<") {
        if rest.trim_start_matches([' ', '\t']).starts_with(':') {
            return Some(Some("merge key"));
        }
    }
    match body.chars().next() {
        Some('&') => return Some(Some("anchor")),
        Some('*') => return Some(Some("alias")),
        Some('!') => return Some(Some("tag")),
        Some('?') if body[1..].is_empty() || body[1..].starts_with([' ', '\t']) => {
            return Some(Some("explicit key"));
        }
        Some('{' | '[' | '}' | ']') => return Some(Some("flow collection")),
        Some('|' | '>') => return Some(Some("block scalar")),
        _ => {}
    }
    let tok = yaml_key_token(body)?;
    if tok.decoded == "<<" {
        return Some(Some("merge key"));
    }
    if tok.decoded.is_empty()
        || !tok
            .decoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
    {
        return None;
    }
    let after = tok.rest.trim_start_matches(' ');
    let value = after.strip_prefix(':')?;
    if !value.is_empty() && !value.starts_with([' ', '\t']) {
        return None; // glued colon: plain scalar, not a mapping
    }
    Some(yaml_whitelist_scalar(value.trim_start_matches(' ')))
}

/// Single-line scalar value check (the text after `key:` or
/// `- `): plain or quoted, optional trailing comment.
fn yaml_whitelist_scalar(v: &str) -> Option<&'static str> {
    if v.is_empty() || v.starts_with('#') {
        return None;
    }
    // Generated empty flow (`userpass: {}`) with optional comment.
    for empty in ["{}", "[]"] {
        if let Some(rest) = v.strip_prefix(empty) {
            let rest = rest.trim_start_matches(' ');
            if rest.is_empty() || rest.starts_with('#') {
                return None;
            }
        }
    }
    match v.chars().next() {
        Some('&') => return Some("anchor"),
        Some('*') => return Some("alias"),
        Some('!') => return Some("tag"),
        Some('|' | '>') => return Some("block scalar"),
        Some('{' | '[' | '}' | ']') => return Some("flow collection"),
        Some('?') if v[1..].is_empty() || v[1..].starts_with([' ', '\t']) => {
            return Some("explicit key");
        }
        Some('-') if v[1..].starts_with(' ') => return Some("non-generated line"),
        Some(',' | '@' | '`') => return Some("non-generated line"),
        Some(':') if v[1..].is_empty() || v[1..].starts_with([' ', '\t']) => {
            return Some("non-generated line");
        }
        Some(q @ ('"' | '\'')) => {
            let parsed = if q == '"' {
                yaml_double_quoted(v).map(|(_, rest, _)| rest)
            } else {
                yaml_single_quoted(v).map(|(_, rest)| rest)
            };
            let Some(rest) = parsed else {
                return Some("multi-line quoted scalar");
            };
            let rest = rest.trim_start_matches(' ');
            if rest.is_empty() || rest.starts_with('#') {
                return None;
            }
            return Some(match rest.chars().next() {
                Some('&') => "anchor",
                Some('*') => "alias",
                Some('!') => "tag",
                Some('{' | '[' | '}' | ']') => "flow collection",
                _ => "non-generated line",
            });
        }
        _ => {}
    }
    // Plain scalar: no flow brackets, no tab, no `: ` (a nested
    // mapping in plain clothing); ` #` starts the comment and
    // comment bytes never count.
    let v = match v.find(" #") {
        Some(i) => &v[..i],
        None => v,
    };
    for c in v.chars() {
        match c {
            '{' | '[' | '}' | ']' => return Some("flow collection"),
            '\t' => return Some("tab in plain scalar"),
            _ => {}
        }
    }
    if v.contains(": ") || (v.trim_end().ends_with(':') && !v.starts_with(':')) {
        return Some("non-generated line");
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

#[cfg(test)]
mod round9_domain {
    use super::*;
    #[test]
    fn r9_whole_file_indentation_refused() {
        // R9-1: a uniformly indented document is legal YAML
        // whose top-level keys sit off column 0; every
        // line-wise stripper misses them and appends duplicates.
        for text in [
            "  listen: :443\n  auth:\n    type: password\n    password: oldpw\n",
            "# head\n\n    listen: :443\n    acl:\n      inline:\n        - direct(all)\n",
            "  - direct(all)\n",
        ] {
            let shape = yaml_hy2_whitelist_shape(text).unwrap_or_default();
            assert!(
                shape.contains("whole-file indentation"),
                "{text:?}: {shape}"
            );
            assert!(!shape.contains("oldpw"), "secret in shape: {shape}");
        }
        // Indented comments / nested children stay legal.
        for text in [
            "  # indented comment\nlisten: :443\nauth:\n  type: password\n",
            "listen: :443\nmasquerade:\n  proxy:\n    acl: keepme\n",
            "# only a comment\n\n",
            "",
        ] {
            assert_eq!(yaml_hy2_whitelist_shape(text), None, "{text:?}");
        }
    }
    #[test]
    fn s9_case_variant_top_keys_refused() {
        // S9-1: Hy2's YAML decoder matches struct fields
        // case-insensitively, so `Auth:`/`ACL:`/`TrafficStats:`
        // are the real sections to the parser while exact-key
        // strippers miss them and append duplicates.
        for text in [
            "listen: :443\nAuth:\n  type: password\n",
            "listen: :443\nAUTH:\n  type: password\n",
            "Listen: :443\n",
            "listen: :443\nACL:\n  inline:\n    - direct(all)\n",
            "listen: :443\nOutbounds:\n  - name: mine\n    type: direct\n",
            "listen: :443\nACME:\n  domains:\n    - example.com\n",
            "listen: :443\nTLS:\n  cert: /x.crt\n",
            "listen: :443\nTrafficStats:\n  listen: 127.0.0.1:9999\n",
            "listen: :443\ntrafficstats:\n  listen: 127.0.0.1:9999\n",
            "listen: :443\n\"Auth\":\n  type: password\n",
            "listen: :443\n'ACL' :\n  inline:\n    - direct(all)\n",
        ] {
            let shape = yaml_hy2_whitelist_shape(text).unwrap_or_default();
            assert!(
                shape.contains("case-variant top-level key"),
                "{text:?}: {shape}"
            );
        }
        // Exact generated keys (trafficStats camelCase included)
        // and foreign keys pass; nested case variants are not
        // top-level.
        for text in [
            "listen: :443\ntrafficStats:\n  listen: 127.0.0.1:9999\n  secret: \"0123456789abcdef0123456789abcdef\"\n",
            "listen: :443\nNote: keepme\nmasquerade:\n  proxy:\n    ACL: keepme\n    Auth: keepme\n",
        ] {
            assert_eq!(yaml_hy2_whitelist_shape(text), None, "{text:?}");
        }
        // Suspicious gate itself names case variants in every
        // spelling the whitelist does not already end (orphan
        // indented, flow), and honours allow_nested.
        for (text, key) in [
            ("listen: :443\n  Auth:\n    type: password\n", "auth"),
            ("listen: :443\nAuth:\n  type: password\n", "auth"),
            ("{listen: ':443', ACL: []}\n", "acl"),
            ("listen: :443\n? Acme\n: {}\n", "acme"),
        ] {
            let shape = yaml_suspicious_top_key(text, key, true).unwrap_or_default();
            assert!(shape.contains("case-variant"), "{text:?}: {shape}");
            assert!(shape.contains(key), "{text:?}: {shape}");
        }
        assert_eq!(
            yaml_suspicious_top_key(
                "listen: :443\nmasquerade:\n  proxy:\n    Auth: keepme\n",
                "auth",
                true
            ),
            None
        );
        assert_eq!(
            yaml_suspicious_top_key("listen: :443\nauth:\n  type: password\n", "auth", false),
            None
        );
    }
    #[test]
    fn r9_unstrippable_gate_recognised_spellings_pass() {
        // R9-1 second gate for preserve/acme apply: spellings
        // yaml_top_key recognises (plain/spaced/quoted原文)
        // strip/extract fine and pass; escaped, indented
        // orphan and case-variant spellings refuse by name.
        for text in [
            "listen: :443\nacme:\n  domains:\n    - example.com\n",
            "listen: :443\nacme :\n  domains:\n    - example.com\n",
            "listen: :443\n\"acme\":\n  domains:\n    - example.com\n",
            "listen: :443\n'acme' :\n  domains:\n    - example.com\n",
            "listen: :443\nmasquerade:\n  proxy:\n    acme: keepme\n",
        ] {
            assert_eq!(
                yaml_unstrippable_top_key(text, "acme", true),
                None,
                "{text:?}"
            );
        }
        for text in [
            "listen: :443\n\"ac\\u006de\":\n  domains:\n    - example.com\n",
            "listen: :443\n  acme:\n    domains:\n      - example.com\n",
            "listen: :443\nACME:\n  domains:\n    - example.com\n",
            "listen: :443\n\"ACME\":\n  domains:\n    - example.com\n",
        ] {
            let shape = yaml_unstrippable_top_key(text, "acme", true).unwrap_or_default();
            assert!(shape.contains("acme"), "{text:?}: {shape}");
        }
    }
}
#[cfg(test)]
mod round10_domain {
    use super::*;
    #[test]
    fn r10_read_side_top_key_canonicalises() {
        // R10-3: read-side consumers compare yaml_top_key
        // against the canonical spelling; a case-variant or
        // escaped-quoted head is the same field to Hy2's
        // decoder and must not read as absent (listen port
        // missed, acl/tls/acme misjudged). Write-side gates
        // still refuse these spellings before any rewrite.
        for (line, want) in [
            ("Listen: :443", "listen"),
            ("LISTEN : :443", "listen"),
            ("\"lis\\u0074en\": :443", "listen"),
            ("'ACL':", "acl"),
            ("Acme:", "acme"),
            ("TLS:", "tls"),
            ("TrafficStats:", "trafficStats"),
            ("trafficstats:", "trafficStats"),
            ("Auth:", "auth"),
            ("Note: keepme", "Note"),
        ] {
            assert_eq!(yaml_top_key(line), Some(want), "{line:?}");
        }
        assert_eq!(yaml_top_entry("Listen: :443"), Some(("listen", " :443")));
        // Nested lines stay non-top-level.
        assert_eq!(yaml_top_key("  Listen: :443"), None);
    }
    #[test]
    fn r10_nested_key_value_spellings() {
        for (line, key, want) in [
            ("  type: userpass", "type", "userpass"),
            ("  Type: userpass", "type", "userpass"),
            ("  \"type\" : \"userpass\"", "type", "\"userpass\""),
            ("  'secret': abc", "secret", "abc"),
            ("  Secret: abc", "secret", "abc"),
            ("  \"sec\\u0072et\": abc", "secret", "abc"),
            ("  Domains:", "domains", ""),
        ] {
            assert_eq!(
                yaml_nested_value(line, key).as_deref(),
                Some(want),
                "{line:?}"
            );
        }
        assert_eq!(yaml_nested_value("  typex: userpass", "type"), None);
        assert_eq!(yaml_nested_value("  - type: userpass", "type"), None);
    }
}
#[cfg(test)]
mod round11_domain {
    use super::*;
    #[test]
    fn r11_top_values_all_document_shapes() {
        // R11-1: flow / whole-file-indented / explicit-key
        // listen read as absent before; nested stays nested.
        for text in [
            "{listen: ':8443', auth: {type: password}}\n",
            "  listen: :8443\n  auth:\n    type: password\n",
            "? listen\n: :8443\n",
            "Listen: :8443\n",
            "listen: \":\\u0038443\"\n",
            "listen: !!str :8443\n",
            "listen: &a :8443\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            assert_eq!(yaml_scalar_value(&vals[0]), ":8443", "{text:?}");
            assert!(yaml_has_top_key(text, "listen"), "{text:?}");
        }
        let nested = "listen: :443\ntrafficStats:\n  listen: 127.0.0.1:9999\n";
        assert_eq!(yaml_top_values(nested, "listen"), vec![":443"]);
        let indented_nested = "  listen: :443\n  trafficStats:\n    listen: 127.0.0.1:9999\n";
        assert_eq!(yaml_top_values(indented_nested, "listen"), vec![":443"]);
        assert!(!yaml_has_top_key("auth:\n  type: password\n", "listen"));
    }
    #[test]
    fn r11_scalar_strips_tag_anchor() {
        assert_eq!(yaml_scalar_value("!!str dns"), "dns");
        assert_eq!(
            yaml_scalar_value("&a /etc/hysteria/acme"),
            "/etc/hysteria/acme"
        );
        assert_eq!(yaml_scalar_value("&a !!str dns # x"), "dns");
        assert_eq!(yaml_scalar_value("!important"), "");
        assert_eq!(yaml_scalar_value("&alone"), "");
    }
}

#[cfg(test)]
mod round12_domain {
    use super::*;
    #[test]
    fn r12_marker_anchor_explicit_comment_shapes() {
        // R12-1: `---`/directive then whole-file indent,
        // anchor/tag block keys, explicit key with a
        // trailing comment all read as absent.
        for text in [
            "---\n  listen: :8443\n  auth:\n    type: password\n",
            "---\n  {listen: ':8443', auth: {type: password}}\n",
            "%YAML 1.2\n---\n  listen: :8443\n",
            "--- # mine\n  listen: :8443\n",
            "&listen_anchor listen: :8443\n",
            "!!str listen: :8443\n",
            "? listen # mine\n: :8443\n",
            "--- listen: :8443\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            assert_eq!(yaml_scalar_value(&vals[0]), ":8443", "{text:?}");
        }
        // Nested stays nested behind a marker too.
        let nested = "---\n  trafficStats:\n    listen: 127.0.0.1:9999\n";
        assert!(yaml_top_values(nested, "listen").is_empty());
    }
    #[test]
    fn r12_multiline_flow_and_lexical_shapes() {
        // R12-2: flow continuation col0 keys are not
        // top-level; comments/apostrophes do not truncate.
        let masq = "listen: :8443\nmasquerade: {type: proxy,\nlisten: ':9999'}\n";
        assert_eq!(yaml_top_values(masq, "listen"), vec![":8443"]);
        let only_nested = "masquerade: {type: proxy,\nlisten: ':9999'}\n";
        assert!(yaml_top_values(only_nested, "listen").is_empty());
        let commented = "{ # mine }\n  listen: ':8443'}\n";
        assert_eq!(yaml_top_values(commented, "listen"), vec!["':8443'"]);
        let entries = yaml_flow_entries(
            "{domains: [a.example.com], type: dns, dir: /etc/it's/acme, email: a@example.com}",
        );
        assert!(
            entries.contains(&("dir".into(), "/etc/it's/acme".into())),
            "{entries:?}"
        );
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
        // Multiline quoted scalar content is not a key.
        let quoted = "auth:\n  password: \"x\nlisten: :9999\n\"\nlisten: :8443\n";
        assert_eq!(yaml_top_values(quoted, "listen"), vec![":8443"]);
        // Block scalar content does not poison later keys.
        let block = "auth:\n  password: |\n    'secret\nlisten: :8443\n";
        assert_eq!(yaml_top_values(block, "listen"), vec![":8443"]);
    }
}

#[cfg(test)]
mod round13_domain {
    use super::*;
    #[test]
    fn r13_plain_scalar_brackets_quotes_do_not_poison() {
        // R13-1: unbalanced ` {`/` [`/space-quote inside a
        // plain scalar is literal text; the Lex opened
        // flow/quote state and every later top key vanished.
        for text in [
            "auth:\n  password: a {b\nlisten: :8443\n",
            "auth:\n  password: p@ss [word\nlisten: :8443\n",
            "auth:\n  password: a 'b\nlisten: :8443\n",
            "auth:\n  password: a \"b\nlisten: :8443\n",
            "auth:\n  password: abc\n    'def\nlisten: :8443\n",
            "masquerade:\n  proxy:\n    url: https://x.example/a {b\nlisten: :8443\n",
        ] {
            assert_eq!(yaml_top_values(text, "listen"), vec![":8443"], "{text:?}");
        }
        let entries = yaml_flow_entries("{dir: /etc/a 'b, email: a@example.com}");
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
        assert_eq!(yaml_scalar_value("a 'b # mine"), "a 'b");
        assert_eq!(yaml_scalar_value("a {b # mine"), "a {b");
        // True flow/quoted values still open (controls).
        assert_eq!(
            yaml_top_values("acme: {type: dns}\nlisten: :8443\n", "listen"),
            vec![":8443"]
        );
        assert_eq!(
            yaml_top_values("auth:\n  password: 'x\ny'\nlisten: :8443\n", "listen"),
            vec![":8443"]
        );
    }
    #[test]
    fn r13_glued_comment_after_close() {
        // R13-2: `}#`/`]#`/`'#` is a comment; brackets in
        // it poisoned later top keys.
        for text in [
            "acme: {type: dns}# mine {\nlisten: :8443\n",
            "acme:\n  domains: [a.example.com]# mine [\nlisten: :8443\n",
            "auth:\n  password: 'x'# mine {\nlisten: :8443\n",
            "auth:\n  password: \"x\"# mine '\nlisten: :8443\n",
        ] {
            assert_eq!(yaml_top_values(text, "listen"), vec![":8443"], "{text:?}");
        }
        // Plain glued `#` stays literal (control).
        assert_eq!(yaml_scalar_value("a#b"), "a#b");
        assert_eq!(yaml_scalar_value("'x'# mine"), "x");
    }
}

#[cfg(test)]
mod round14_domain {
    use super::*;
    #[test]
    fn r14_plain_continuation_indicator_literal() {
        for text in [
            "auth:\n  password: abc\n    - {def\nlisten: :8443\n",
            "auth:\n  password: abc\n    - 'def\nlisten: :8443\n",
            "auth:\n  password: abc\n    ? {def\nlisten: :8443\n",
            "auth:\n  password: abc\n    ? \"def\nlisten: :8443\n",
            "x:\n  - abc\n    - {def\nlisten: :8443\n",
        ] {
            assert_eq!(yaml_top_values(text, "listen"), vec![":8443"], "{text:?}");
        }
        // True seq flow entry still suppresses col0 pseudo-key.
        let seq = "masquerade:\n  - abc\n  - {type: proxy,\nlisten: ':9999'}\nlisten: :8443\n";
        assert_eq!(yaml_top_values(seq, "listen"), vec![":8443"]);
    }
    #[test]
    fn r14_verbatim_tag_and_plain_hash() {
        let entries = yaml_flow_entries("{type: !<a]b> dns, email: a@example.com}");
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
        let entries = yaml_flow_entries("{type: !<a,b> dns, email: a@example.com}");
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
        assert_eq!(
            yaml_top_values("{auth: !<a]b> x, listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        assert_eq!(yaml_scalar_value("a,#x"), "a,#x");
        assert_eq!(yaml_scalar_value("a{#x"), "a{#x");
        assert_eq!(yaml_scalar_value("a[#x"), "a[#x");
        assert_eq!(yaml_scalar_value("a # mine"), "a");
    }
}

#[cfg(test)]
mod round15_domain {
    use super::*;
    #[test]
    fn r15_flow_plain_continuation_and_close_ctx() {
        assert_eq!(
            yaml_top_values("{auth: abc\n    - 'def, listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        assert_eq!(
            yaml_top_values("{auth: abc\n- 'def, listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        let entries = yaml_flow_entries("{dir: abc\n  - 'def, email: a@example.com}");
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
        let seq = "x:\n    - {'a': '1',\n'b': abc}\n    - {type: other,\nlisten: ':9999'}\nlisten: :8443\n";
        assert_eq!(yaml_top_values(seq, "listen"), vec![":8443"]);
    }
    #[test]
    fn r15_unicode_space_and_block_scalar_head() {
        for ws in ['\u{a0}', '\u{2003}', '\u{202f}', '\u{3000}'] {
            let text = format!("auth:\n  password:{ws}'abc\nlisten: :8443\n");
            assert_eq!(yaml_top_values(&text, "listen"), vec![":8443"], "{text:?}");
            assert_eq!(yaml_scalar_value(&format!("a{ws}#x")), format!("a{ws}#x"));
        }
        assert_eq!(
            yaml_top_values("'a # b': |\n  x: 'b\nlisten: :8443\n", "listen"),
            vec![":8443"]
        );
        assert_eq!(
            yaml_top_values("\"a # b\": >\n  x: 'b\nlisten: :8443\n", "listen"),
            vec![":8443"]
        );
    }
}

#[cfg(test)]
mod round16_domain {
    use super::*;
    #[test]
    fn r16_unicode_ws_consumers() {
        assert!(yaml_top_values("listen: \u{a0}:8443\n", "listen")
            .iter()
            .all(|v| yaml_scalar_value(v) != ":8443"));
        assert_eq!(
            yaml_top_values("{\u{a0}listen: ':9999', listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
    }
    #[test]
    fn r16_flow_explicit_key_and_glued_colon() {
        for text in [
            "{?listen : ':8443'}\n",
            "{?'listen' : ':8443'}\n",
            "{?\"listen\" : ':8443'}\n",
            "{?&a listen : ':8443'}\n",
            "{?!!str listen : ':8443'}\n",
            "{? # mine\n listen : ':8443'}\n",
        ] {
            assert_eq!(yaml_top_values(text, "listen"), vec!["':8443'"], "{text:?}");
        }
        for text in [
            "{listen:8443}\n",
            "{listen:':8443'}\n",
            "{?listen:':8443'}\n",
            "listen::8443\n",
        ] {
            assert!(yaml_top_values(text, "listen").is_empty(), "{text:?}");
        }
        let entries = yaml_flow_entries("{type:dns, email: a@example.com}");
        assert!(!entries.iter().any(|(k, _)| k == "type"), "{entries:?}");
        assert_eq!(
            yaml_top_values("{listen:, auth: x}\n", "listen"),
            vec!["".to_string()]
        );
    }
    #[test]
    fn r16_flow_plain_continuation_comment_stripped() {
        let entries = yaml_flow_entries("{dir: abc\n- 'def # mine\n, email: a@example.com}");
        assert!(
            entries.contains(&("dir".into(), "abc\n- 'def".into())),
            "{entries:?}"
        );
        assert!(
            entries.contains(&("email".into(), "a@example.com".into())),
            "{entries:?}"
        );
    }
}

#[cfg(test)]
mod round17_domain {
    use super::*;
    #[test]
    fn r17_explicit_glued_comment_and_cr() {
        assert_eq!(
            yaml_top_values("{?#mine\n listen : ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        assert_eq!(
            yaml_top_values("{?#mine, x\n listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        assert_eq!(yaml_scalar_value("a?#x"), "a?#x");
        let entries = yaml_flow_entries("{altPort:\r\n80, x: 1}");
        assert!(
            entries.contains(&("altPort".into(), "80".into())),
            "{entries:?}"
        );
    }
}

#[cfg(test)]
mod round18_domain {
    use super::*;
    #[test]
    fn r18_dash_hash_and_colon_comment() {
        assert_eq!(
            yaml_top_values("{x: [-#a, b], listen: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        assert!(yaml_top_values("{listen:#mine\n ':8443'}\n", "listen").is_empty());
        assert!(yaml_top_values("{listen :#mine\n ':8443'}\n", "listen").is_empty());
        let vals = yaml_top_values("{'listen':#mine\n ':8443'}\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), ":8443");
        let entries = yaml_flow_entries("{'altPort':#mine\n 80, x: 1}");
        assert_eq!(yaml_scalar_value(&entries[0].1), "80");
    }
    #[test]
    fn r18_prefix_comment_interleave() {
        for text in [
            "{listen: &x #a\n ':8443'}\n",
            "{listen: !!str #a\n ':8443'}\n",
            "{? &a #mine\n listen : ':8443'}\n",
            "listen: &x #a\n  ':8443'\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            assert_eq!(yaml_scalar_value(&vals[0]), ":8443", "{text:?}");
        }
    }
}

#[cfg(test)]
mod round19_domain {
    use super::*;
    #[test]
    fn r19_block_continuation_forms() {
        for text in [
            "listen: &x\n  ':8443'\n",
            "listen: !!str\n  ':8443'\n",
            "listen: &x #a\n  #b\n  ':8443'\n",
            "listen: &x #a\n\n  ':8443'\n",
            "?\n  listen\n: ':8443'\n",
            "? &a #mine\n  listen\n: ':8443'\n",
            "? !!str #mine\n  listen\n: ':8443'\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            assert_eq!(yaml_scalar_value(&vals[0]), ":8443", "{text:?}");
        }
        // Anchor null does not swallow the next key.
        let vals = yaml_top_values("listen: &x\nauth: y\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), "");
        assert_eq!(yaml_scalar_value("&x"), "");
    }
}

#[cfg(test)]
mod round20_domain {
    use super::*;
    #[test]
    fn r20_continuation_node_type_and_explicit() {
        let (v, block) = yaml_top_block(
            "acme: &x #a\n  type: dns\n  domains:\n    - a.example.com\n",
            "acme",
        )
        .unwrap();
        assert!(!block.is_empty(), "v={v:?} block={block:?}");
        assert!(yaml_top_values("?\n  listen #mine\n: ':8443'\n", "listen")
            .iter()
            .any(|v| yaml_scalar_value(v) == ":8443"));
        assert_eq!(
            yaml_top_values("{? listen\n: ':8443'}\n", "listen"),
            vec!["':8443'"]
        );
        // Scalar continuation still joins.
        let vals = yaml_top_values("listen: &x #a\n  ':8443'\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), ":8443");
    }
}

#[cfg(test)]
mod round21_domain {
    use super::*;
    #[test]
    fn r21_continuation_and_key_prefix() {
        let (v, block) = yaml_top_block(
            "acme: &x\n  ? type\n  : dns\n  domains:\n    - a.example.com\n",
            "acme",
        )
        .unwrap();
        assert!(!block.is_empty(), "v={v:?}");
        for text in [
            "&a listen:\n  ':8443'\n",
            "!!str listen:\n  ':8443'\n",
            "? &a listen\n:\n  ':8443'\n",
            "listen: &x\n  |\n    :8443\n",
            "listen: &x\n  :8443,\n  20000-30000\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            let got = yaml_scalar_value(&vals[0]);
            assert!(got.contains(":8443"), "{text:?} got={got:?}");
        }
        let vals = yaml_top_values("listen: &x\n  :8443,\n  20000-30000\n", "listen");
        assert!(yaml_scalar_value(&vals[0]).contains("20000-30000"));
    }
}

#[cfg(test)]
mod round22_domain {
    use super::*;
    #[test]
    fn r22_quoted_key_inline_block_and_comment_bound() {
        let (v, block) = yaml_top_block(
            "acme: &x\n  'type': dns\n  domains:\n    - a.example.com\n",
            "acme",
        )
        .unwrap();
        assert!(!block.is_empty(), "v={v:?} block={block:?}");
        // Quoted scalar continuation remains a scalar.
        let vals = yaml_top_values("listen: &x\n  ':8443'\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), ":8443");
        // Quoted-key mapping is not a listen scalar.
        let vals = yaml_top_values("&a listen:\n  'port': 8443\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), "");
        for text in [
            "listen: &x |\n  :8443\n",
            "&a listen: |\n  :8443\n",
            "listen: |\n  :8443\n",
            "listen: &x\n  |\n    :8443\n   #c\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(vals.len(), 1, "{text:?}");
            assert_eq!(yaml_trim(&yaml_scalar_value(&vals[0])), ":8443", "{text:?}");
        }
        // A # line at content indent is literal content.
        let vals = yaml_top_values("listen: &x\n  |\n    #c\n    :8443\n", "listen");
        assert!(yaml_scalar_value(&vals[0]).contains("#c"));
    }
}

#[cfg(test)]
mod round23_domain {
    use super::*;
    #[test]
    fn r23_prefix_on_node_block_bound_and_flow_dedent() {
        for text in [
            "listen:\n  &x\n  :8443\n",
            "listen:\n  &x ':8443'\n",
            "listen:\n  &x |\n    :8443\n",
            "listen: #mine\n  :8443\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(yaml_trim(&yaml_scalar_value(&vals[0])), ":8443", "{text:?}");
        }
        // Mapping continuation still not a scalar.
        let vals = yaml_top_values("listen:\n  port: 8443\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), "");
        for text in [
            "listen: |2\n     :8443,\n  20000-30000\n",
            "listen: |\n #c\n  :8443\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            let got = yaml_scalar_value(&vals[0]);
            assert!(got.contains(":8443"), "{text:?} got={got:?}");
        }
        let vals = yaml_top_values("listen: |2\n     :8443,\n  20000-30000\n", "listen");
        assert!(yaml_scalar_value(&vals[0]).contains("20000-30000"));
        let (v, _block) = yaml_top_block(
            "acme: &x\n  {type: dns,\ndomains: [a.example.com]}\n",
            "acme",
        )
        .unwrap();
        assert!(v.contains("a.example.com"), "v={v:?}");
        assert_eq!(v.matches("type: dns").count(), 1, "v={v:?}");
    }
}

#[cfg(test)]
mod round24_domain {
    use super::*;
    #[test]
    fn r24_explicit_mapping_key_and_base_block_head() {
        for text in ["? listen : ':8443'\n", "? listen: ':8443'\n"] {
            let vals = yaml_top_values(text, "listen");
            assert!(
                vals.iter().all(|v| yaml_scalar_value(v) != ":8443"),
                "{text:?} {vals:?}"
            );
        }
        for text in [
            "listen:\n|\n  :8443\n",
            "listen:\n  &x |2\n    :8443\n #c\nother: 1\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(yaml_trim(&yaml_scalar_value(&vals[0])), ":8443", "{text:?}");
        }
    }
}

#[cfg(test)]
mod round25_domain {
    use super::*;
    #[test]
    fn r25_prefix_line_then_block_head() {
        for text in [
            "listen:\n  &x\n  |2\n    :8443\n #c\nother: 1\n",
            "listen:\n  !!str\n  |2\n    :8443\n #c\nother: 1\n",
            "listen:\n  &x\n\n  #c\n  |2\n    :8443\n #c\nother: 1\n",
            "listen:\n  &x\n|\n  :8443\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert_eq!(yaml_trim(&yaml_scalar_value(&vals[0])), ":8443", "{text:?}");
        }
    }
}

#[cfg(test)]
mod round26_domain {
    use super::*;
    #[test]
    fn r26_explicit_prefix_line_and_block_key() {
        for text in [
            "?\n  &a\n  listen\n: ':8443'\n",
            "?\n  &a\n  !!str\n  listen\n: ':8443'\n",
            "? >-\n  listen\n: ':8443'\n",
            "? \"lis\\\n  ten\"\n: ':8443'\n",
        ] {
            let vals = yaml_top_values(text, "listen");
            assert!(
                vals.iter().any(|v| yaml_scalar_value(v) == ":8443"),
                "{text:?} {vals:?}"
            );
        }
    }
}

#[cfg(test)]
mod round28_domain {
    use super::*;
    #[test]
    fn r28_bare_bang_prefix() {
        let vals = yaml_top_values("listen: ! ':8443'\n", "listen");
        assert_eq!(yaml_scalar_value(&vals[0]), ":8443");
    }
}
