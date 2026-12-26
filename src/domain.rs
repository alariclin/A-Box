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
pub fn yaml_flow_key_present(line: &str, key: &str) -> bool {
    // R5-3: zero-to-many spaces/tabs after `{`/`,` and before
    // the colon are all legal flow spellings (`,auth:` slipped
    // past the old exactly-one-space forms).
    let spellings = [key.to_string(), format!("\"{key}\""), format!("'{key}'")];
    for (i, c) in line.char_indices() {
        if c != '{' && c != ',' {
            continue;
        }
        let rest = line[i + c.len_utf8()..].trim_start_matches([' ', '\t']);
        for spelling in &spellings {
            if let Some(after) = rest.strip_prefix(spelling.as_str()) {
                if after.trim_start_matches([' ', '\t']).starts_with(':') {
                    return true;
                }
            }
        }
    }
    false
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
