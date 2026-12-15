//! Phase5B i18n: full Bash message table embedded (2,193 keys x 6
//! languages, generated into i18n_data.rs from every src/*.sh
//! _TR_MSG table: 02-i18n.sh plus the 15-fusion/16-optbatch inline
//! tables, whose 122 keys the 02-only generation missed).
//! Lookup mirrors Bash tr_msg: exact lang, then zh fallback, then the
//! key itself. `%s` placeholders are substituted in order (tprintf).
//!
//! Storage (leg3 optimization, measured): the plain blob+offsets
//! table is 1,267,079 bytes of .rodata; DEFLATE-compressed per
//! block (keys + one block per language) it is 338,687 bytes.
//! Only the keys and the one language actually used are
//! decompressed, once, on first lookup (OnceLock + leak, bounded
//! by one language block); --version/--help paths that never call
//! tr() pay nothing. Decompressed bytes are verified against the
//! embedded FNV-1a64 before use; a mismatch (corrupt build) makes
//! lookup fall back to the key itself, never a wrong string.
//! The decoder (src/inflate.rs) is dependency-free: the crate
//! stays serde_json + libc only.

use crate::i18n_data::{Block, TR_KEYS_PER_LANG, TR_KEY_BLOCK, TR_LANGS, TR_VALUE_BLOCKS};
use std::path::Path;
use std::sync::OnceLock;

pub const LANGS: &[&str] = &["zh", "zh-tw", "en", "ja", "ru", "fa"];
pub const KEYS_PER_LANG: usize = TR_KEYS_PER_LANG;

pub fn valid_lang(lang: &str) -> bool {
    LANGS.contains(&lang)
}

/// One decompressed blob+offsets table, leaked to 'static.
#[derive(Clone, Copy)]
struct Table {
    blob: &'static str,
    offsets: &'static [u32],
}

impl Table {
    fn at(&self, i: usize) -> &'static str {
        &self.blob[self.offsets[i] as usize..self.offsets[i + 1] as usize]
    }
}

fn decode_block(block: &Block, entries: usize) -> Option<Table> {
    let plain = crate::inflate::inflate(block.data, block.plain_len as usize)?;
    if crate::inflate::fnv1a64(&plain) != block.fnv1a64 {
        return None;
    }
    let off_bytes = (entries + 1) * 4;
    let (blob, off_raw) = plain.split_at(plain.len().checked_sub(off_bytes)?);
    let offsets: Vec<u32> = off_raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    if offsets.len() != entries + 1
        || offsets[0] != 0
        || *offsets.last()? as usize != blob.len()
        || !offsets.windows(2).all(|w| w[0] < w[1])
    {
        return None;
    }
    let blob: &'static str = Box::leak(String::from_utf8(blob.to_vec()).ok()?.into_boxed_str());
    let offsets: &'static [u32] = Box::leak(offsets.into_boxed_slice());
    Some(Table { blob, offsets })
}

fn keys_table() -> Option<Table> {
    static KEYS: OnceLock<Option<Table>> = OnceLock::new();
    *KEYS.get_or_init(|| decode_block(&TR_KEY_BLOCK, KEYS_PER_LANG))
}

fn values_table(lang_idx: usize) -> Option<Table> {
    static VALUES: [OnceLock<Option<Table>>; 6] = [const { OnceLock::new() }; 6];
    *VALUES
        .get(lang_idx)?
        .get_or_init(|| decode_block(TR_VALUE_BLOCKS[lang_idx], KEYS_PER_LANG))
}

#[cfg(test)]
fn key_at(i: usize) -> &'static str {
    keys_table().map(|t| t.at(i)).unwrap_or("")
}

/// Exact (lang, key) lookup: binary search over the sorted bare
/// keys, then the value at the same index in the language block.
fn lookup(lang: &str, key: &str) -> Option<&'static str> {
    let lang_idx = TR_LANGS.iter().position(|l| *l == lang)?;
    let keys = keys_table()?;
    let (mut lo, mut hi) = (0usize, KEYS_PER_LANG);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match keys.at(mid).cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                return Some(values_table(lang_idx)?.at(mid));
            }
        }
    }
    None
}

/// Binary search over the sorted generated table.
pub fn tr(lang: &str, key: &str) -> &'static str {
    let lang = if valid_lang(lang) { lang } else { "zh" };
    let found = lookup(lang, key).or_else(|| (lang != "zh").then(|| lookup("zh", key)).flatten());
    if let Some(v) = found {
        return v;
    }
    // Unknown key: Bash prints the key. Leak is bounded by distinct
    // unknown keys a caller asks for; keys are static in practice.
    Box::leak(key.to_string().into_boxed_str())
}

/// tr + sequential %s substitution (extra args ignored, missing
/// placeholders left as %s, %% collapses to %).
pub fn trf(lang: &str, key: &str, args: &[&str]) -> String {
    let template = tr(lang, key);
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    let mut argi = 0;
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.peek() {
                Some('s') => {
                    chars.next();
                    if argi < args.len() {
                        out.push_str(args[argi]);
                        argi += 1;
                    } else {
                        out.push_str("%s");
                    }
                }
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                _ => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Normalize a persisted / operator language tag to one of LANGS:
/// bare tag, `LANG=`/`LANGUAGE=` prefix, quotes, and locale forms
/// (zh_CN, zh-Hant, en_US.UTF-8) all resolve; anything else None.
pub fn normalize_lang(raw: &str) -> Option<&'static str> {
    let first = raw.lines().next().unwrap_or("").trim();
    let v = first
        .strip_prefix("LANG=")
        .or_else(|| first.strip_prefix("LANGUAGE="))
        .unwrap_or(first)
        .trim()
        .trim_matches(['"', '\''])
        .trim();
    let v = v.split(['.', '@']).next().unwrap_or(v);
    let lower = v.to_ascii_lowercase().replace('_', "-");
    match lower.as_str() {
        "zh" | "zh-cn" | "zh-hans" | "zh-sg" => Some("zh"),
        "zh-tw" | "zh-hant" | "zh-hk" | "zh-mo" => Some("zh-tw"),
        "en" | "ja" | "ru" | "fa" => LANGS.iter().copied().find(|l| *l == lower),
        _ => {
            let base = lower.split('-').next().unwrap_or("");
            LANGS.iter().copied().find(|l| *l == base && base != "zh")
        }
    }
}

/// Persisted language: etc/ddr/.lang (Bash), default zh.
pub fn load_lang(root: &Path) -> String {
    let raw = crate::safe_open::read_capped_string(
        root.join("etc/ddr/.lang"),
        crate::safe_open::CAP_CONFIG_BYTES,
    )
    .unwrap_or_default();
    normalize_lang(&raw).unwrap_or("zh").to_string()
}

pub fn save_lang(root: &Path, lang: &str) -> std::io::Result<()> {
    if !valid_lang(lang) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("bad lang {lang}"),
        ));
    }
    crate::tx::atomic_write(
        &root.join("etc/ddr/.lang"),
        format!("{lang}\n").as_bytes(),
        0o600,
    )
}

/// Keys present for a language (table audit / tests).
#[cfg(test)] // table audit
pub fn key_count(lang: &str) -> usize {
    if TR_LANGS.contains(&lang) {
        KEYS_PER_LANG
    } else {
        0
    }
}

/// Bash is_yes / is_no (03-validate.sh): y/Y/yes in any case counts
/// as yes, n/N/no as no; anything else (incl. empty/EOF) is neither,
/// and confirm_yes_no refuses on a failed read.
pub fn is_yes(v: &str) -> bool {
    v.eq_ignore_ascii_case("y") || v.eq_ignore_ascii_case("yes")
}

#[cfg(test)] // Bash parity; confirm path only needs is_yes
pub fn is_no(v: &str) -> bool {
    v.eq_ignore_ascii_case("n") || v.eq_ignore_ascii_case("no")
}

/// Localized "[y/n] (Enter = No): " suffix, phrasing verbatim from
/// the Bash table values (e.g. bk_create_prompt in each language).
/// Append only to prompts whose table value lacks "[y/n]".
pub fn yn_suffix(lang: &str) -> &'static str {
    match lang {
        "zh-tw" => " [y/n] （直接回車=否）：",
        "en" => " [y/n] (Enter = No): ",
        "ja" => " [y/n] （Enter=いいえ）: ",
        "ru" => " [y/n] (Enter = нет): ",
        "fa" => " [y/n] (Enter = خیر): ",
        _ => " [y/n] （直接回车=否）：",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_lang_normalizes_persisted_forms() {
        for (raw, want) in [
            ("en\n", "en"),
            ("LANG=ja\n", "ja"),
            ("'ru'", "ru"),
            ("zh_TW.UTF-8", "zh-tw"),
            ("zh-Hans", "zh"),
            ("en_US", "en"),
            ("xx", "zh"),
            ("", "zh"),
        ] {
            let root = std::env::temp_dir().join(format!(
                "abox-i18n-{}-{}",
                std::process::id(),
                raw.len() * 31 + want.len()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("etc/ddr")).unwrap();
            std::fs::write(root.join("etc/ddr/.lang"), raw).unwrap();
            assert_eq!(load_lang(&root), want, "raw={raw:?}");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn blob_table_invariants_hold() {
        // Layout contract a regeneration must keep (see
        // i18n_data.rs header + scripts/gen-i18n-data.py): every
        // block decompresses and FNV-verifies (decode_block
        // returns Some), offsets bounded/monotonic, keys strictly
        // sorted, every lang/key resolves non-empty. The FNV check
        // inside decode_block is what makes this a byte-exact
        // round-trip proof of the compressed table, not a sample.
        let keys = keys_table().expect("keys block must decode+verify");
        assert_eq!(keys.offsets.len(), KEYS_PER_LANG + 1);
        assert_eq!(keys.offsets[0], 0);
        assert_eq!(*keys.offsets.last().unwrap() as usize, keys.blob.len());
        assert!(keys.offsets.windows(2).all(|w| w[0] < w[1]));
        for i in 1..KEYS_PER_LANG {
            assert!(key_at(i - 1) < key_at(i), "keys unsorted at {i}");
        }
        // Compression must stay a clear win (leg3: 338,687 stored
        // vs 1,267,079 plain); a regeneration that bloats past
        // half the plain size has broken the format.
        let stored: usize =
            TR_KEY_BLOCK.data.len() + TR_VALUE_BLOCKS.iter().map(|b| b.data.len()).sum::<usize>();
        let plain: usize = TR_KEY_BLOCK.plain_len as usize
            + TR_VALUE_BLOCKS
                .iter()
                .map(|b| b.plain_len as usize)
                .sum::<usize>();
        assert!(stored * 2 < plain, "stored {stored} plain {plain}");
        for (lang_idx, lang) in TR_LANGS.iter().enumerate() {
            let values = values_table(lang_idx).expect("value block must decode+verify");
            assert_eq!(values.offsets.len(), KEYS_PER_LANG + 1, "{lang}");
            assert!(values.offsets.windows(2).all(|w| w[0] < w[1]), "{lang}");
            assert_eq!(key_count(lang), KEYS_PER_LANG, "{lang}");
            for i in 0..KEYS_PER_LANG {
                let v = lookup(lang, key_at(i)).unwrap();
                assert!(!v.is_empty(), "{lang}:{}", key_at(i));
                assert_eq!(v, tr(lang, key_at(i)));
                assert_eq!(v, values.at(i));
            }
        }
        assert_eq!(key_count("xx"), 0);
        for lang in LANGS {
            assert!(lookup(lang, key_at(0)).is_some());
            assert!(lookup(lang, key_at(KEYS_PER_LANG - 1)).is_some());
        }
    }

    #[test]
    fn is_no_bash_parity() {
        assert!(is_no("n") && is_no("No") && !is_no("y") && !is_no(""));
    }

    #[test]
    fn tr_fallback_and_unknown_key() {
        assert_eq!(
            tr("xx", "setup_swap_2g_title"),
            tr("zh", "setup_swap_2g_title")
        );
        assert_eq!(tr("en", "no_such_key_legc"), "no_such_key_legc");
        assert_ne!(
            tr("en", "setup_swap_2g_title"),
            tr("zh", "setup_swap_2g_title")
        );
    }
}
