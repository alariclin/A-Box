//! Phase5B i18n: full Bash message table embedded (2,193 keys x 6
//! languages, generated into i18n_data.rs from every src/*.sh
//! _TR_MSG table: 02-i18n.sh plus the 15-fusion/16-optbatch inline
//! tables, whose 122 keys the 02-only generation missed).
//! Lookup mirrors Bash tr_msg: exact lang, then zh fallback, then the
//! key itself. `%s` placeholders are substituted in order (tprintf).
//!
//! Storage (leg3 + best-v196 leg2, measured): the plain
//! blob+offsets table is 1,267,079 bytes of .rodata; stored
//! DEFLATE-compressed per block (keys + one block per language)
//! it is 312,174 bytes. Before compression each block is
//! transformed so DEFLATE sees less entropy: the sorted key
//! block is front-coded (per entry: varint shared-prefix length
//! and varint suffix length, then all suffixes), and each value
//! block is `u32-LE blob_len || blob || entry lengths` with
//! lengths as u8 (255 escapes to a u16-LE) instead of u32
//! offsets. That transform alone took the stored table from
//! 338,687 to 312,174 bytes (-7.8%) with the same decoder.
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

fn inflate_verified(block: &Block) -> Option<Vec<u8>> {
    let plain = crate::inflate::inflate(block.data, block.plain_len as usize)?;
    (crate::inflate::fnv1a64(&plain) == block.fnv1a64).then_some(plain)
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut value: u64 = 0;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return usize::try_from(value).ok();
        }
    }
    None
}

fn leak_table(blob: Vec<u8>, offsets: Vec<u32>) -> Option<Table> {
    if offsets.first() != Some(&0)
        || offsets.last().map(|o| *o as usize) != Some(blob.len())
        || !offsets.windows(2).all(|w| w[0] < w[1])
    {
        return None;
    }
    Some(Table {
        blob: Box::leak(String::from_utf8(blob).ok()?.into_boxed_str()),
        offsets: Box::leak(offsets.into_boxed_slice()),
    })
}

/// Front-coded block (sorted keys): per entry a varint
/// shared-prefix length (bytes shared with the previous entry)
/// and a varint suffix length, then every suffix concatenated.
/// Reconstructs the plain blob+offsets table; any inconsistency
/// (prefix longer than the previous entry, suffix overrun,
/// trailing bytes, empty entry) fails closed to None.
fn decode_front_block(block: &Block, entries: usize) -> Option<Table> {
    let plain = inflate_verified(block)?;
    let mut pos = 0usize;
    let mut meta: Vec<(usize, usize)> = Vec::with_capacity(entries);
    for _ in 0..entries {
        meta.push((
            read_varint(&plain, &mut pos)?,
            read_varint(&plain, &mut pos)?,
        ));
    }
    let suffixes = &plain[pos..];
    if meta.iter().map(|m| m.1).sum::<usize>() != suffixes.len() {
        return None;
    }
    let mut blob: Vec<u8> = Vec::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(entries + 1);
    offsets.push(0);
    let mut suffix_pos = 0usize;
    let mut prev_len = 0usize;
    for &(shared, suffix_len) in &meta {
        if shared > prev_len || shared + suffix_len == 0 {
            return None;
        }
        let start = blob.len() - prev_len;
        blob.extend_from_within(start..start + shared);
        blob.extend_from_slice(&suffixes[suffix_pos..suffix_pos + suffix_len]);
        suffix_pos += suffix_len;
        prev_len = shared + suffix_len;
        offsets.push(u32::try_from(blob.len()).ok()?);
    }
    leak_table(blob, offsets)
}

/// Value block: `u32-LE blob_len || blob || entry lengths`,
/// each length one u8, or 255 followed by a u16-LE for the
/// rare long entry. Lengths must be non-zero and consume the
/// block exactly; anything else fails closed to None.
fn decode_value_block(block: &Block, entries: usize) -> Option<Table> {
    let plain = inflate_verified(block)?;
    let blob_len = u32::from_le_bytes(plain.get(..4)?.try_into().ok()?) as usize;
    let blob = plain.get(4..4 + blob_len)?.to_vec();
    let mut pos = 4 + blob_len;
    let mut offsets: Vec<u32> = Vec::with_capacity(entries + 1);
    offsets.push(0);
    for _ in 0..entries {
        let first = *plain.get(pos)?;
        pos += 1;
        let len = if first == 255 {
            let raw: [u8; 2] = plain.get(pos..pos + 2)?.try_into().ok()?;
            pos += 2;
            usize::from(u16::from_le_bytes(raw))
        } else {
            usize::from(first)
        };
        if len == 0 {
            return None;
        }
        offsets.push(offsets.last()?.checked_add(u32::try_from(len).ok()?)?);
    }
    if pos != plain.len() || offsets.last().map(|o| *o as usize) != Some(blob.len()) {
        return None;
    }
    leak_table(blob, offsets)
}

fn keys_table() -> Option<Table> {
    static KEYS: OnceLock<Option<Table>> = OnceLock::new();
    *KEYS.get_or_init(|| decode_front_block(&TR_KEY_BLOCK, KEYS_PER_LANG))
}

fn values_table(lang_idx: usize) -> Option<Table> {
    static VALUES: [OnceLock<Option<Table>>; 6] = [const { OnceLock::new() }; 6];
    *VALUES
        .get(lang_idx)?
        .get_or_init(|| decode_value_block(TR_VALUE_BLOCKS[lang_idx], KEYS_PER_LANG))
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
    if let Some(v) = crate::i18n_v202::lookup(lang, key) {
        return v;
    }
    let found = lookup(lang, key).or_else(|| (lang != "zh").then(|| lookup("zh", key)).flatten());
    if let Some(v) = found {
        return v;
    }
    // Unknown key: Bash prints the key. Dedup cache so repeated
    // lookups of the same unknown key leak once, not per call
    // (H-12); distinct keys are static in practice.
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static UNKNOWN: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let cache = UNKNOWN.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(mut set) = cache.lock() {
        if let Some(hit) = set.get(key) {
            return hit;
        }
        // B-C37: cap distinct unknown-key leaks; beyond the
        // cap return a static placeholder instead of leaking
        // unbounded caller-controlled strings.
        if set.len() >= 256 {
            return "unknown";
        }
        let leaked: &'static str = Box::leak(key.to_string().into_boxed_str());
        set.insert(leaked);
        return leaked;
    }
    "unknown"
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
    // N-63: LANGUAGE is a POSIX colon-separated preference list;
    // take the first supported entry.
    if v.contains(':') {
        return v.split(':').find_map(|part| normalize_lang(part.trim()));
    }
    let v = v.split(['.', '@']).next().unwrap_or(v);
    let lower = v.to_ascii_lowercase().replace('_', "-");
    // Script subtags decide zh vs zh-tw even with a trailing
    // region (zh-Hans-CN, zh-Hant-TW); check them before the
    // exact table and the base-tag fallback (which excludes zh).
    if lower == "zh-hans" || lower.starts_with("zh-hans-") {
        return Some("zh");
    }
    if lower == "zh-hant" || lower.starts_with("zh-hant-") {
        return Some("zh-tw");
    }
    match lower.as_str() {
        "zh" | "zh-cn" | "zh-sg" => Some("zh"),
        "zh-tw" | "zh-hk" | "zh-mo" => Some("zh-tw"),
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
        // block decompresses and FNV-verifies (the decode_*
        // functions return Some), offsets bounded/monotonic, keys strictly
        // sorted, every lang/key resolves non-empty. The FNV check
        // inside the decoders is what makes this a byte-exact
        // round-trip proof of the compressed table, not a sample.
        let keys = keys_table().expect("keys block must decode+verify");
        assert_eq!(keys.offsets.len(), KEYS_PER_LANG + 1);
        assert_eq!(keys.offsets[0], 0);
        assert_eq!(*keys.offsets.last().unwrap() as usize, keys.blob.len());
        assert!(keys.offsets.windows(2).all(|w| w[0] < w[1]));
        for i in 1..KEYS_PER_LANG {
            assert!(key_at(i - 1) < key_at(i), "keys unsorted at {i}");
        }
        // Compression must stay a clear win (312,174 stored vs
        // ~1.22 MB transformed plain); a regeneration that bloats past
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

#[cfg(test)]
mod fixc_tests {
    use super::*;
    #[test]
    fn n63_language_colon_list() {
        assert_eq!(normalize_lang("LANGUAGE=zh_TW:en_US"), Some("zh-tw"));
        assert_eq!(normalize_lang("LANGUAGE=fr:ja"), Some("ja"));
        assert_eq!(normalize_lang("LANGUAGE=ja:fr"), Some("ja"));
        assert_eq!(normalize_lang("LANGUAGE=en_US.UTF-8:zh_CN"), Some("en"));
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_normalize_lang_script_region() {
        assert_eq!(normalize_lang("zh-Hans-CN"), Some("zh"));
        assert_eq!(normalize_lang("zh_Hant_TW.UTF-8"), Some("zh-tw"));
        assert_eq!(normalize_lang("zh-Hans"), Some("zh"));
        assert_eq!(normalize_lang("en-GB"), Some("en"));
    }
}

#[cfg(test)]
mod sweep_v210_b_i18n_data {
    use super::*;
    #[test]
    fn all_keys_decode_all_languages() {
        // B-S16: full-table decode fixture.
        let keys = keys_table().expect("key table decodes");
        assert_eq!(KEYS_PER_LANG, 2193);
        let mut prev = "";
        for i in 0..KEYS_PER_LANG {
            let k = keys.at(i);
            assert!(!k.is_empty() && k > prev, "key {i} sorted/unique");
            prev = k;
            for lang in TR_LANGS {
                let v = lookup(lang, k).unwrap_or_else(|| panic!("{lang}/{k}"));
                assert!(!v.is_empty(), "{lang}/{k} empty");
            }
        }
    }
}
