#!/usr/bin/env python3
"""Compress a plain sni_library.rs (blob+offsets StrTable) into the
DEFLATE-embedded layout src/sni_library.rs consumes.

Usage: gen-sni-library.py PLAIN_SNI_LIBRARY_RS > src/sni_library.rs

Same block format as scripts/gen-i18n-data.py: raw DEFLATE of
`blob bytes || offsets as little-endian u32`, with plain length
and FNV-1a64 recorded for runtime verification in
src/inflate.rs. The plain file is generated from
data/sni-candidates.txt in a-box-repo.
"""
import re
import struct
import sys
import zlib


def fnv1a64(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def main():
    text = open(sys.argv[1], encoding="utf-8").read()
    blob_part, _, offsets_part = text.partition("offsets: &[")
    hosts = re.findall(r'"([a-z0-9.\-]+)"', blob_part)
    offsets = [int(x) for x in re.findall(r"\d+", offsets_part)]
    blob = "".join(hosts).encode()
    assert len(offsets) == len(hosts) + 1, (len(offsets), len(hosts))
    assert offsets[0] == 0 and offsets[-1] == len(blob)
    assert all(offsets[i] < offsets[i + 1] for i in range(len(offsets) - 1))
    for i, h in enumerate(hosts):
        assert blob[offsets[i]:offsets[i + 1]].decode() == h
    plain = blob + struct.pack("<%dI" % len(offsets), *offsets)
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
    comp = c.compress(plain) + c.flush()

    out = []
    out.append("//! GENERATED: DEFLATE-compressed SNI candidate library")
    out.append(f"//! ({len(hosts)} hosts). Do not hand-edit. Regenerate: first")
    out.append("//! regenerate the plain blob+offsets table from a-box-repo")
    out.append("//! data/sni-candidates.txt, then run:")
    out.append("//!   scripts/gen-sni-library.py PLAIN_SNI_LIBRARY_RS > src/sni_library.rs")
    out.append("//!")
    out.append("//! A hostname here is only a candidate: it enters use after a")
    out.append("//! live tier probe from the current VPS. The block is raw")
    out.append("//! DEFLATE of `blob || u32-LE offsets` (same format as")
    out.append("//! i18n_data.rs); it is decompressed and FNV-verified once,")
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
    out.append("/// Lazily decompressed blob+offsets table (leaked to 'static,")
    out.append("/// bounded by the one library block).")
    out.append("#[derive(Clone, Copy)]")
    out.append("pub struct StrTable {")
    out.append("    blob: &'static str,")
    out.append("    offsets: &'static [u32],")
    out.append("}")
    out.append("")
    out.append("fn table() -> Option<StrTable> {")
    out.append("    static TABLE: OnceLock<Option<StrTable>> = OnceLock::new();")
    out.append("    *TABLE.get_or_init(|| {")
    out.append("        let plain = crate::inflate::inflate(DATA, PLAIN_LEN as usize)?;")
    out.append("        if crate::inflate::fnv1a64(&plain) != FNV1A64 {")
    out.append("            return None;")
    out.append("        }")
    out.append("        let off_bytes = (SNI_LIBRARY_LEN + 1) * 4;")
    out.append("        let (blob, off_raw) = plain.split_at(plain.len().checked_sub(off_bytes)?);")
    out.append("        let offsets: Vec<u32> = off_raw")
    out.append("            .as_chunks::<4>()")
    out.append("            .0")
    out.append("            .iter()")
    out.append("            .map(|c| u32::from_le_bytes(*c))")
    out.append("            .collect();")
    out.append("        if offsets.len() != SNI_LIBRARY_LEN + 1")
    out.append("            || offsets[0] != 0")
    out.append("            || *offsets.last()? as usize != blob.len()")
    out.append("            || !offsets.windows(2).all(|w| w[0] < w[1])")
    out.append("        {")
    out.append("            return None;")
    out.append("        }")
    out.append("        Some(StrTable {")
    out.append("            blob: Box::leak(String::from_utf8(blob.to_vec()).ok()?.into_boxed_str()),")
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
    out.append("        assert_eq!(SNI_LIBRARY.get(0), hosts.first().copied());")
    out.append("        assert_eq!(SNI_LIBRARY.get(SNI_LIBRARY_LEN - 1), hosts.last().copied());")
    out.append("        assert_eq!(SNI_LIBRARY.get(SNI_LIBRARY_LEN), None);")
    out.append("        // Compression must stay a clear win (leg3: ~16 KB stored")
    out.append("        // vs ~85 KB plain).")
    out.append("        assert!(DATA.len() * 2 < PLAIN_LEN as usize);")
    out.append("    }")
    out.append("}")
    sys.stdout.write("\n".join(out) + "\n")
    print(f"sni compressed {len(comp)} plain {len(plain)}", file=sys.stderr)


if __name__ == "__main__":
    main()
