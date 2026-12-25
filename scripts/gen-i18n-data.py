#!/usr/bin/env python3
"""Compress a plain i18n_data.rs (blob+offsets layout) into the
DEFLATE-embedded layout src/i18n.rs consumes.

Usage: gen-i18n-data.py PLAIN_I18N_DATA_RS > src/i18n_data.rs

The plain file is the one generated from the Bash _TR_MSG tables
(02-i18n.sh + 15-fusion/16-optbatch inline tables). Each block
(keys, then one value block per language in TR_LANGS order) is
stored as raw DEFLATE (RFC 1951, zlib level 9, memLevel 8 --
measured smaller than 9 on every block) of a transformed
plain layout, with the plain length and FNV-1a64 of the
transformed bytes recorded so the runtime
decoder (src/i18n.rs, no dependencies) can verify integrity
before trusting a single string. Only the language actually
used is decompressed at runtime.
"""
import ast
import re
import struct
import sys
import zlib


def check(cond, msg):
    # Explicit check, not assert: must also fire under python -O.
    if not cond:
        raise SystemExit(msg)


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
            parts.append(ast.literal_eval(l))  # Rust string literal; escapes are Python-compatible here
    return "".join(parts).encode()


def offs(lines, name):
    return [int(x) for l in section(lines, name) for x in re.findall(r"\d+", l)]


def fnv1a64(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def deflate(plain):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 8)
    return c.compress(plain) + c.flush()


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


def front_plain(entries):
    """Front-coded sorted entries: per entry varint shared-prefix
    length + varint suffix length, then all suffixes. Measured
    16,744 -> 11,903 stored bytes for the key block."""
    meta = bytearray()
    suffixes = bytearray()
    prev = b""
    for e in entries:
        shared = 0
        while shared < min(len(prev), len(e)) and prev[shared] == e[shared]:
            shared += 1
        meta += varint(shared)
        meta += varint(len(e) - shared)
        suffixes += e[shared:]
        prev = e
    return bytes(meta) + bytes(suffixes)


def value_plain(seg, offsets):
    """`u32-LE blob_len || blob || entry lengths` (u8, 255 escapes
    to u16-LE) instead of u32 offsets: offsets are monotonic and
    DEFLATE-hostile; lengths are small and skewed."""
    lens = bytearray()
    for i in range(len(offsets) - 1):
        n = offsets[i + 1] - offsets[i]
        check(0 < n < 65536, f"value entry length out of range: {n}")
        if n < 255:
            lens.append(n)
        else:
            lens.append(255)
            lens += struct.pack("<H", n)
    return struct.pack("<I", len(seg)) + seg + bytes(lens)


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
    if len(sys.argv) != 2:
        raise SystemExit("usage: gen-i18n-data.py PLAIN_I18N_DATA_RS")
    try:
        lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
    except OSError as e:
        raise SystemExit(f"gen-i18n-data: cannot read {sys.argv[1]}: {e}")
    for marker in ("pub static TR_LANGS", "TR_KEYS_PER_LANG: usize",
                   "TR_KEY_BLOB", "TR_VALUE_BLOB",
                   "TR_KEY_OFFSETS", "TR_VALUE_OFFSETS"):
        if not any(marker in l for l in lines):
            raise SystemExit(f"gen-i18n-data: plain input missing {marker}")
    langs_line = next(l for l in lines if l.startswith("pub static TR_LANGS"))
    langs = re.findall(r'"([^"]+)"', langs_line)
    keys_per_lang = int(re.search(
        r"TR_KEYS_PER_LANG: usize = (\d+)",
        next(l for l in lines if "TR_KEYS_PER_LANG: usize" in l)).group(1))
    kb, vb = blob(lines, "TR_KEY_BLOB"), blob(lines, "TR_VALUE_BLOB")
    ko, vo = offs(lines, "TR_KEY_OFFSETS"), offs(lines, "TR_VALUE_OFFSETS")
    check(len(ko) == keys_per_lang + 1,
          f"key offsets {len(ko)} != keys_per_lang+1 {keys_per_lang + 1}")
    check(ko[0] == 0 and ko[-1] == len(kb),
          f"key offsets span {ko[0]}..{ko[-1]} != 0..{len(kb)}")
    check(len(vo) == keys_per_lang * len(langs) + 1,
          f"value offsets {len(vo)} != keys*langs+1 "
          f"{keys_per_lang * len(langs) + 1}")
    check(vo[0] == 0 and vo[-1] == len(vb),
          f"value offsets span {vo[0]}..{vo[-1]} != 0..{len(vb)}")
    check(all(ko[i] < ko[i + 1] for i in range(len(ko) - 1)),
          "key offsets not strictly increasing")
    check(all(vo[i] < vo[i + 1] for i in range(len(vo) - 1)),
          "value offsets not strictly increasing")
    keys = [kb[ko[i]:ko[i + 1]] for i in range(keys_per_lang)]
    check(keys == sorted(keys) and len(set(keys)) == keys_per_lang,
          "keys not sorted/unique")

    out = []
    out.append(f"//! GENERATED: DEFLATE-compressed i18n table ({keys_per_lang} keys x {len(langs)}")
    out.append("//! languages). Do not hand-edit. Regenerate: first regenerate")
    out.append("//! the plain blob+offsets table from every a-box-repo src/*.sh")
    out.append("//! _TR_MSG table (02-i18n.sh plus the 15-fusion/16-optbatch")
    out.append("//! inline tables), then run:")
    out.append("//!   scripts/gen-i18n-data.py PLAIN_I18N_DATA_RS > src/i18n_data.rs")
    out.append("//!")
    out.append("//! Layout: one block for the sorted bare keys, one value block")
    out.append("//! per language in TR_LANGS order (each block in bare-key")
    out.append("//! order). The key block is front-coded (varint shared-prefix")
    out.append("//! and suffix lengths, then suffixes); a value block is")
    out.append("//! `u32-LE blob_len || blob || u8/u16 entry lengths`. Each")
    out.append("//! block is raw DEFLATE of that transformed plain layout;")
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
    total = emit_block(out, "TR_KEY_BLOCK", front_plain(keys))
    out.append("")
    out.append("/// Value blocks in TR_LANGS order.")
    # Emit per-lang statics then the array, so each block is named.
    names = []
    for li, lang in enumerate(langs):
        seg = vb[vo[li * keys_per_lang]:vo[(li + 1) * keys_per_lang]]
        o = [x - vo[li * keys_per_lang] for x in vo[li * keys_per_lang:(li + 1) * keys_per_lang + 1]]
        name = "TR_VALUE_BLOCK_" + lang.upper().replace("-", "_")
        names.append(name)
        total += emit_block(out, name, value_plain(seg, o))
        out.append("")
    out.append("pub static TR_VALUE_BLOCKS: &[&Block] = &[")
    for n in names:
        out.append(f"    &{n},")
    out.append("];")
    sys.stdout.write("\n".join(out) + "\n")
    print(f"compressed total {total} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
