#!/usr/bin/env python3
"""Compress the SNI candidate library into the DEFLATE-embedded
layout src/sni_library.rs consumes.

Usage:
  gen-sni-library.py --from-candidates data/sni-candidates.txt \
      > src/sni_library.rs
  gen-sni-library.py PLAIN_SNI_LIBRARY_RS > src/sni_library.rs
      (legacy: plain blob+offsets StrTable input)

Same front-coding as the i18n key block in
scripts/gen-i18n-data.py: the sorted hosts are stored as
per-entry varint shared-prefix + suffix lengths followed by
all suffixes, raw-DEFLATE compressed (zlib level 9,
memLevel 8). Measured 21,903 -> 3,605 stored bytes: sorted
hostnames share long prefixes, and the old u32 offsets were
DEFLATE-hostile. Plain length and FNV-1a64 of the
transformed bytes are recorded for runtime verification in
src/inflate.rs. Candidates come from data/sni-candidates.txt,
which scripts/refresh-sni-library.py re-verifies live (DoH +
certificate-checked TLS 1.3/h2) before each regeneration; this
generator only validates shape, sorting and uniqueness.
"""
import re
import sys
import zlib


def check(cond, msg):
    # Explicit check, not assert: must also fire under python -O.
    if not cond:
        raise SystemExit(msg)


def fnv1a64(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def hosts_from_candidates(path):
    hosts = []
    for line in open(path, encoding="utf-8"):
        token = line.split("#", 1)[0].strip()
        if not token:
            continue
        check(_HOST_RE.match(token) is not None,
              f"invalid candidate hostname {token!r}")
        hosts.append(token)
    check(len(hosts) >= 100,
          f"only {len(hosts)} candidates (<100): refusing to embed")
    check(hosts == sorted(set(hosts)),
          "candidates must be sorted and unique "
          "(run scripts/refresh-sni-library.py)")
    return hosts


def hosts_from_plain_rs(path):
    text = open(path, encoding="utf-8").read()
    # H-22: start at the blob literal so quoted strings in
    # comments above it are not counted as hosts.
    blob_start = text.find("blob: concat!(")
    if blob_start >= 0:
        text = text[blob_start:]
    blob_part, _, offsets_part = text.partition("offsets: &[")
    hosts = re.findall(r'"([a-z0-9.\-]+)"', blob_part)
    # Only the closed offsets array: numbers after its `];`
    # (later code/tests/comments) are not offsets.
    offsets_end = offsets_part.find("];")
    check(offsets_end >= 0, "offsets array not closed with ];")
    offsets = [int(x) for x in re.findall(r"\d+", offsets_part[:offsets_end])]
    blob = "".join(hosts).encode()
    check(hosts and offsets, "plain input has no hosts/offsets")
    check(hosts == sorted(set(hosts)), "plain hosts must be sorted and unique")
    check(len(offsets) == len(hosts) + 1,
          f"offsets {len(offsets)} != hosts+1 {len(hosts) + 1}")
    check(offsets[0] == 0 and offsets[-1] == len(blob),
          f"offsets span {offsets[0]}..{offsets[-1]} != 0..{len(blob)}")
    check(all(offsets[i] < offsets[i + 1] for i in range(len(offsets) - 1)),
          "offsets not strictly increasing")
    for i, h in enumerate(hosts):
        check(blob[offsets[i]:offsets[i + 1]].decode() == h,
              f"offset slice mismatch for host {h!r}")
    return hosts


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--from-candidates":
        hosts = hosts_from_candidates(sys.argv[2])
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        hosts = hosts_from_plain_rs(sys.argv[1])
    else:
        raise SystemExit(
            "usage: gen-sni-library.py --from-candidates "
            "data/sni-candidates.txt > src/sni_library.rs"
        )

    def varint(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    meta = bytearray()
    suffixes = bytearray()
    prev = b""
    for h in hosts:
        e = h.encode()
        shared = 0
        while shared < min(len(prev), len(e)) and prev[shared] == e[shared]:
            shared += 1
        meta += varint(shared)
        meta += varint(len(e) - shared)
        suffixes += e[shared:]
        prev = e
    plain = bytes(meta) + bytes(suffixes)
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 8)
    comp = c.compress(plain) + c.flush()

    out = []
    out.append("//! GENERATED: DEFLATE-compressed SNI candidate library")
    out.append(f"//! ({len(hosts)} hosts). Do not hand-edit. Regenerate:")
    out.append("//!   scripts/refresh-sni-library.py   # live DoH+TLS re-verify")
    out.append("//!   scripts/gen-sni-library.py --from-candidates \\")
    out.append("//!       data/sni-candidates.txt > src/sni_library.rs")
    out.append("//!")
    out.append("//! Every host passed DoH resolution to public addresses plus a")
    out.append("//! certificate-verified TLS 1.3 / ALPN h2 handshake at refresh")
    out.append("//! time (see data/sni-candidates.txt header for the date).")
    out.append("//! A hostname here is only a candidate: it enters use after a")
    out.append("//! live tier probe from the current VPS. The block is raw")
    out.append("//! DEFLATE of the front-coded table (per entry: varint")
    out.append("//! shared-prefix + suffix lengths, then all suffixes; same")
    out.append("//! format as the i18n key block); it is decompressed")
    out.append("//! and FNV-verified once,")
    out.append("//! on first use, by src/inflate.rs. Order is preserved")
    out.append("//! exactly. len() does not decompress.")
    out.append("")
    out.append("use std::sync::OnceLock;")
    out.append("")
    out.append(f"pub const SNI_LIBRARY_LEN: usize = {len(hosts)};")
    out.append(f"const PLAIN_LEN: u32 = {len(plain)};")
    out.append(f"const FNV1A64: u64 = {fnv1a64(plain):#018x};")
    out.append("#[rustfmt::skip]")
    out.append("static DATA: &[u8] = &[")
    for i in range(0, len(comp), 16):
        out.append("    " + ",".join(str(b) for b in comp[i:i + 16]) + ",")
    out.append("];")
    out.append("")
    out.append("/// Lazily reconstructed blob+offsets table (leaked to")
    out.append("/// 'static, bounded by the one library block).")
    out.append("#[derive(Clone, Copy)]")
    out.append("pub struct StrTable {")
    out.append("    blob: &'static str,")
    out.append("    offsets: &'static [u32],")
    out.append("}")
    out.append("")
    out.append("fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {")
    out.append("    let mut value: u64 = 0;")
    out.append("    for shift in (0..35).step_by(7) {")
    out.append("        let byte = *bytes.get(*pos)?;")
    out.append("        *pos += 1;")
    out.append("        value |= u64::from(byte & 0x7f) << shift;")
    out.append("        if byte & 0x80 == 0 {")
    out.append("            return usize::try_from(value).ok();")
    out.append("        }")
    out.append("    }")
    out.append("    None")
    out.append("}")
    out.append("")
    out.append("fn table() -> Option<StrTable> {")
    out.append("    static TABLE: OnceLock<Option<StrTable>> = OnceLock::new();")
    out.append("    *TABLE.get_or_init(|| {")
    out.append("        let plain = crate::inflate::inflate(DATA, PLAIN_LEN as usize)?;")
    out.append("        if crate::inflate::fnv1a64(&plain) != FNV1A64 {")
    out.append("            return None;")
    out.append("        }")
    out.append("        // Front-coded: per entry varint shared-prefix length +")
    out.append("        // varint suffix length, then every suffix. Any")
    out.append("        // inconsistency fails closed to no candidates.")
    out.append("        let mut pos = 0usize;")
    out.append("        let mut meta: Vec<(usize, usize)> = Vec::with_capacity(SNI_LIBRARY_LEN);")
    out.append("        for _ in 0..SNI_LIBRARY_LEN {")
    out.append("            meta.push((")
    out.append("                read_varint(&plain, &mut pos)?,")
    out.append("                read_varint(&plain, &mut pos)?,")
    out.append("            ));")
    out.append("        }")
    out.append("        let suffixes = &plain[pos..];")
    out.append("        if meta.iter().try_fold(0usize, |a, m| a.checked_add(m.1)) != Some(suffixes.len()) {")
    out.append("            return None;")
    out.append("        }")
    out.append("        let mut blob: Vec<u8> = Vec::new();")
    out.append("        let mut offsets: Vec<u32> = Vec::with_capacity(SNI_LIBRARY_LEN + 1);")
    out.append("        offsets.push(0);")
    out.append("        let mut suffix_pos = 0usize;")
    out.append("        let mut prev_len = 0usize;")
    out.append("        for &(shared, suffix_len) in &meta {")
    out.append("            if shared > prev_len || shared + suffix_len == 0 {")
    out.append("                return None;")
    out.append("            }")
    out.append("            let start = blob.len() - prev_len;")
    out.append("            blob.extend_from_within(start..start + shared);")
    out.append("            blob.extend_from_slice(&suffixes[suffix_pos..suffix_pos + suffix_len]);")
    out.append("            suffix_pos += suffix_len;")
    out.append("            prev_len = shared + suffix_len;")
    out.append("            offsets.push(u32::try_from(blob.len()).ok()?);")
    out.append("        }")
    out.append("        Some(StrTable {")
    out.append("            blob: Box::leak(String::from_utf8(blob).ok()?.into_boxed_str()),")
    out.append("            offsets: Box::leak(offsets.into_boxed_slice()),")
    out.append("        })")
    out.append("    })")
    out.append("}")
    out.append("")
    out.append("pub struct SniLibrary;")
    out.append("")
    out.append("pub static SNI_LIBRARY: SniLibrary = SniLibrary;")
    out.append("")
    out.append("impl SniLibrary {")
    out.append("    pub fn len(&self) -> usize {")
    out.append("        SNI_LIBRARY_LEN")
    out.append("    }")
    out.append("    pub fn get(&self, i: usize) -> Option<&'static str> {")
    out.append("        if i >= self.len() {")
    out.append("            return None;")
    out.append("        }")
    out.append("        let t = table()?;")
    out.append("        Some(&t.blob[t.offsets[i] as usize..t.offsets[i + 1] as usize])")
    out.append("    }")
    out.append("    pub fn iter(&self) -> impl Iterator<Item = &'static str> + '_ {")
    out.append("        // A corrupt embedded block yields no candidates rather")
    out.append("        // than wrong ones; the FNV check in table() is the gate")
    out.append("        // and the unit test proves the shipped block passes it.")
    out.append("        (0..self.len()).filter_map(move |i| self.get(i))")
    out.append("    }")
    out.append("}")
    out.append("")
    out.append("#[cfg(test)]")
    out.append("mod tests {")
    out.append("    use super::*;")
    out.append("")
    out.append("    #[test]")
    out.append("    fn library_decodes_and_verifies() {")
    out.append("        assert_eq!(SNI_LIBRARY.len(), SNI_LIBRARY_LEN);")
    out.append("        let hosts: Vec<&str> = SNI_LIBRARY.iter().collect();")
    out.append("        assert_eq!(hosts.len(), SNI_LIBRARY_LEN);")
    out.append("        assert!(hosts.iter().all(|h| h.contains('.') && !h.is_empty()));")
    out.append("        // Refresh output contract: a real pool (>=100), sorted")
    out.append("        // and unique. A stale synthetic-variant library or a")
    out.append("        // botched regeneration breaks one of these offline.")
    out.append("        assert!(hosts.len() >= 100);")
    out.append("        assert!(hosts.windows(2).all(|w| w[0] < w[1]));")
    out.append("        assert_eq!(SNI_LIBRARY.get(0), hosts.first().copied());")
    out.append("        assert_eq!(SNI_LIBRARY.get(SNI_LIBRARY_LEN - 1), hosts.last().copied());")
    out.append("        assert_eq!(SNI_LIBRARY.get(SNI_LIBRARY_LEN), None);")
    out.append("        // Compression must stay a clear win over the")
    out.append("        // front-coded plain table.")
    out.append("        assert!(DATA.len() * 2 < PLAIN_LEN as usize);")
    out.append("    }")
    out.append("}")
    sys.stdout.write("\n".join(out) + "\n")
    print(f"sni compressed {len(comp)} plain {len(plain)}", file=sys.stderr)


if __name__ == "__main__":
    main()
