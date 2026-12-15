#!/usr/bin/env python3
"""Compress a plain i18n_data.rs (blob+offsets layout) into the
DEFLATE-embedded layout src/i18n.rs consumes.

Usage: gen-i18n-data.py PLAIN_I18N_DATA_RS > src/i18n_data.rs

The plain file is the one generated from the Bash _TR_MSG tables
(02-i18n.sh + 15-fusion/16-optbatch inline tables). Each block
(keys, then one value block per language in TR_LANGS order) is
stored as raw DEFLATE (RFC 1951, zlib level 9) of
`blob bytes || offsets as little-endian u32`, with the plain
length and FNV-1a64 of the plain bytes recorded so the runtime
decoder (src/i18n.rs, no dependencies) can verify integrity
before trusting a single string. Only the language actually
used is decompressed at runtime.
"""
import re
import struct
import sys
import zlib


def section(lines, name):
    i = next(i for i, l in enumerate(lines) if l.startswith("pub static " + name))
    out = []
    for l in lines[i + 1:]:
        if l.strip() in (");", "];"):
            break
        out.append(l)
    return out


def blob(lines, name):
    parts = []
    for l in section(lines, name):
        l = l.strip().rstrip(",")
        if l.startswith('"'):
            parts.append(eval(l))  # Rust string literal; escapes are Python-compatible here
    return "".join(parts).encode()


def offs(lines, name):
    return [int(x) for l in section(lines, name) for x in re.findall(r"\d+", l)]


def fnv1a64(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def deflate(plain):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
    return c.compress(plain) + c.flush()


def emit_block(out, name, plain):
    comp = deflate(plain)
    out.append("#[rustfmt::skip]")
    out.append(f"pub static {name}: Block = Block {{")
    out.append(f"    plain_len: {len(plain)},")
    out.append(f"    fnv1a64: {fnv1a64(plain):#018x},")
    out.append("    data: &[")
    for i in range(0, len(comp), 16):
        out.append("        " + ",".join(str(b) for b in comp[i:i + 16]) + ",")
    out.append("    ],")
    out.append("};")
    return len(comp)


def main():
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
    langs_line = next(l for l in lines if l.startswith("pub static TR_LANGS"))
    langs = re.findall(r'"([^"]+)"', langs_line)
    keys_per_lang = int(re.search(
        r"TR_KEYS_PER_LANG: usize = (\d+)",
        next(l for l in lines if "TR_KEYS_PER_LANG: usize" in l)).group(1))
    kb, vb = blob(lines, "TR_KEY_BLOB"), blob(lines, "TR_VALUE_BLOB")
    ko, vo = offs(lines, "TR_KEY_OFFSETS"), offs(lines, "TR_VALUE_OFFSETS")
    assert len(ko) == keys_per_lang + 1 and ko[-1] == len(kb)
    assert len(vo) == keys_per_lang * len(langs) + 1 and vo[-1] == len(vb)
    assert all(ko[i] < ko[i + 1] for i in range(len(ko) - 1))
    assert all(vo[i] < vo[i + 1] for i in range(len(vo) - 1))
    keys = [kb[ko[i]:ko[i + 1]] for i in range(keys_per_lang)]
    assert keys == sorted(keys) and len(set(keys)) == keys_per_lang

    out = []
    out.append("//! GENERATED: DEFLATE-compressed i18n table (2193 keys x 6")
    out.append("//! languages). Do not hand-edit. Regenerate: first regenerate")
    out.append("//! the plain blob+offsets table from every a-box-repo src/*.sh")
    out.append("//! _TR_MSG table (02-i18n.sh plus the 15-fusion/16-optbatch")
    out.append("//! inline tables), then run:")
    out.append("//!   scripts/gen-i18n-data.py PLAIN_I18N_DATA_RS > src/i18n_data.rs")
    out.append("//!")
    out.append("//! Layout: one block for the sorted bare keys, one value block")
    out.append("//! per language in TR_LANGS order (each block in bare-key")
    out.append("//! order). A block is raw DEFLATE of `blob || u32-LE offsets`;")
    out.append("//! plain_len + fnv1a64 let the decoder in src/i18n.rs verify")
    out.append("//! the decompressed bytes before use. Only the keys and the")
    out.append("//! one language actually used are decompressed at runtime,")
    out.append("//! so the other five languages cost compressed bytes only.")
    out.append("pub static TR_LANGS: &[&str] = &[" + ", ".join(f'"{l}"' for l in langs) + "];")
    out.append(f"pub const TR_KEYS_PER_LANG: usize = {keys_per_lang};")
    out.append("")
    out.append("pub struct Block {")
    out.append("    pub plain_len: u32,")
    out.append("    pub fnv1a64: u64,")
    out.append("    pub data: &'static [u8],")
    out.append("}")
    out.append("")
    total = emit_block(out, "TR_KEY_BLOCK", kb + struct.pack("<%dI" % len(ko), *ko))
    out.append("")
    out.append("/// Value blocks in TR_LANGS order.")
    # Emit per-lang statics then the array, so each block is named.
    names = []
    for li, lang in enumerate(langs):
        seg = vb[vo[li * keys_per_lang]:vo[(li + 1) * keys_per_lang]]
        o = [x - vo[li * keys_per_lang] for x in vo[li * keys_per_lang:(li + 1) * keys_per_lang + 1]]
        name = "TR_VALUE_BLOCK_" + lang.upper().replace("-", "_")
        names.append(name)
        total += emit_block(out, name, seg + struct.pack("<%dI" % len(o), *o))
        out.append("")
    out.append("pub static TR_VALUE_BLOCKS: &[&Block] = &[")
    for n in names:
        out.append(f"    &{n},")
    out.append("];")
    sys.stdout.write("\n".join(out) + "\n")
    print(f"compressed total {total} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
