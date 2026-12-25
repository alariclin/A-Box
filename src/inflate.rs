//! Minimal DEFLATE (RFC 1951) inflate for embedded, trusted data.
//! Canonical Huffman with a 9-bit primary lookup table; no deps.

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }
    #[inline]
    fn refill(&mut self) {
        while self.bitcnt <= 56 {
            match self.data.get(self.pos) {
                Some(&b) => {
                    self.bitbuf |= (b as u64) << self.bitcnt;
                    self.pos += 1;
                    self.bitcnt += 8;
                }
                None => break,
            }
        }
    }
    #[inline]
    fn bits(&mut self, need: u32) -> Option<u32> {
        if self.bitcnt < need {
            self.refill();
            if self.bitcnt < need {
                return None;
            }
        }
        let v = (self.bitbuf & ((1u64 << need) - 1)) as u32;
        self.bitbuf >>= need;
        self.bitcnt -= need;
        Some(v)
    }
    #[inline]
    fn peek9(&mut self) -> u32 {
        if self.bitcnt < 9 {
            self.refill();
        }
        (self.bitbuf & 0x1FF) as u32
    }
    #[inline]
    fn drop_bits(&mut self, n: u32) {
        self.bitbuf >>= n;
        self.bitcnt -= n;
    }
}

const TABLE_BITS: u32 = 9;
// peek9() hard-codes a 9-bit peek; changing TABLE_BITS alone
// silently corrupts decoding (audit19 candidate B finding).
const _: () = assert!(TABLE_BITS == 9);

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
    /// Primary table indexed by next TABLE_BITS bits (LSB-first, i.e.
    /// bit-reversed code). Entry: (symbol, code_len); len 0 = slow path.
    table: Vec<(u16, u8)>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Huffman> {
        Self::new_inner(lengths, false)
    }
    /// Distance tree may be all-zero when the block has no
    /// matches (RFC 1951 allows one distance code of zero bits);
    /// decoding from it then fails, as it must.
    fn new_allow_empty(lengths: &[u8]) -> Option<Huffman> {
        Self::new_inner(lengths, true)
    }
    fn new_inner(lengths: &[u8], allow_empty: bool) -> Option<Huffman> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return None;
            }
            counts[l as usize] += 1;
        }
        if counts[0] as usize == lengths.len() && !allow_empty {
            return None;
        }
        let mut left: i32 = 1;
        for &count in &counts[1..] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return None;
            }
        }
        // B-C40: incomplete code rejected (single-code table
        // is the DEFLATE exception).
        let total_codes: u32 = counts[1..].iter().map(|&c| c as u32).sum();
        if left > 0 && total_codes > 1 {
            return None;
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let total: usize = counts[1..].iter().map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total];
        // Canonical codes, for table construction.
        let mut next_code = [0u32; 16];
        let mut code: u32 = 0;
        counts[0] = 0; // H-13: explicit, not math-cancellation luck
        for len in 1..16 {
            code = (code + counts[len - 1] as u32) << 1;
            next_code[len] = code;
        }
        let mut table = vec![(0u16, 0u8); 1 << TABLE_BITS];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
                let c = next_code[l as usize];
                next_code[l as usize] += 1;
                if (l as u32) <= TABLE_BITS {
                    // Reverse code bits: stream is LSB-first.
                    let rev = (c as u16).reverse_bits() >> (16 - l);
                    let step = 1usize << l;
                    let mut idx = rev as usize;
                    while idx < table.len() {
                        table[idx] = (sym as u16, l);
                        idx += step;
                    }
                }
            }
        }
        Some(Huffman {
            counts,
            symbols,
            table,
        })
    }
    #[inline]
    fn decode(&self, b: &mut Bits) -> Option<u16> {
        let (sym, len) = self.table[b.peek9() as usize];
        if len != 0 {
            if (len as u32) > b.bitcnt {
                return None;
            }
            b.drop_bits(len as u32);
            return Some(sym);
        }
        // Slow path: bit-by-bit (puff).
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= b.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Some(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn inflate_block(
    b: &mut Bits,
    out: &mut Vec<u8>,
    lit: &Huffman,
    dist: &Huffman,
    cap: usize,
) -> Option<()> {
    loop {
        let sym = lit.decode(b)?;
        match sym {
            0..=255 => {
                if out.len() >= cap {
                    return None;
                }
                out.push(sym as u8)
            }
            256 => return Some(()),
            257..=285 => {
                let i = (sym - 257) as usize;
                let len = LENGTH_BASE[i] as usize + b.bits(LENGTH_EXTRA[i])? as usize;
                let dsym = dist.decode(b)? as usize;
                if dsym >= 30 {
                    return None;
                }
                let d = DIST_BASE[dsym] as usize + b.bits(DIST_EXTRA[dsym])? as usize;
                if d > out.len() || len > cap.saturating_sub(out.len()) {
                    return None;
                }
                if d >= len {
                    let start = out.len() - d;
                    out.extend_from_within(start..start + len);
                } else {
                    // Overlapping match: repeat the last d bytes.
                    let start = out.len() - d;
                    for k in 0..len {
                        let byte = out[start + k];
                        out.push(byte);
                    }
                }
            }
            _ => return None,
        }
    }
}

/// Decompress raw DEFLATE stream; `expected` is the exact output size.
pub fn inflate(data: &[u8], expected: usize) -> Option<Vec<u8>> {
    let out = inflate_limit(data, expected)?;
    if out.len() == expected {
        Some(out)
    } else {
        None
    }
}

/// Decompress raw DEFLATE stream with an output cap (zip entries:
/// exact size is checked by the caller against the header).
/// Initial allocation is capped so a huge limit does not
/// pre-allocate hundreds of MiB for a small archive.
pub fn inflate_limit(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let expected = limit;
    let mut b = Bits::new(data);
    let mut out: Vec<u8> = Vec::with_capacity(expected.min(1 << 20));
    loop {
        let last = b.bits(1)?;
        let btype = b.bits(2)?;
        match btype {
            0 => {
                let drop = b.bitcnt % 8;
                b.drop_bits(drop);
                let mut hdr = [0u8; 4];
                for h in &mut hdr {
                    *h = b.bits(8)? as u8;
                }
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != (!nlen) as usize {
                    return None;
                }
                if len > expected.saturating_sub(out.len()) {
                    return None;
                }
                // Bulk copy: drain whole bytes already in the
                // bit buffer, then slice-copy the rest (the
                // byte-at-a-time bits(8) loop was 20x slower
                // than the old core.rs stored path, measured
                // 2026-12-15).
                let mut remaining = len;
                while remaining > 0 && b.bitcnt >= 8 {
                    out.push((b.bitbuf & 0xFF) as u8);
                    b.bitbuf >>= 8;
                    b.bitcnt -= 8;
                    remaining -= 1;
                }
                if remaining > 0 {
                    let end = b.pos.checked_add(remaining)?;
                    out.extend_from_slice(b.data.get(b.pos..end)?);
                    b.pos = end;
                }
            }
            1 => {
                let mut lit_len = [8u8; 288];
                lit_len[144..256].fill(9);
                lit_len[256..280].fill(7);
                let lit = Huffman::new(&lit_len)?;
                let dist = Huffman::new(&[5u8; 30])?;
                inflate_block(&mut b, &mut out, &lit, &dist, expected)?;
            }
            2 => {
                let hlit = b.bits(5)? as usize + 257;
                let hdist = b.bits(5)? as usize + 1;
                let hclen = b.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 32 {
                    return None;
                }
                let mut clen = [0u8; 19];
                for &idx in CLEN_ORDER.iter().take(hclen) {
                    clen[idx] = b.bits(3)? as u8;
                }
                let chuff = Huffman::new(&clen)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut i = 0;
                while i < total {
                    let sym = chuff.decode(&mut b)?;
                    match sym {
                        0..=15 => {
                            lengths[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return None;
                            }
                            let prev = lengths[i - 1];
                            let rep = 3 + b.bits(2)? as usize;
                            if i + rep > total {
                                return None;
                            }
                            lengths[i..i + rep].fill(prev);
                            i += rep;
                        }
                        17 => {
                            let rep = 3 + b.bits(3)? as usize;
                            if i + rep > total {
                                return None;
                            }
                            i += rep;
                        }
                        18 => {
                            let rep = 11 + b.bits(7)? as usize;
                            if i + rep > total {
                                return None;
                            }
                            i += rep;
                        }
                        _ => return None,
                    }
                }
                if lengths[256] == 0 {
                    return None;
                }
                let lit = Huffman::new(&lengths[..hlit])?;
                let dist = Huffman::new_allow_empty(&lengths[hlit..])?;
                inflate_block(&mut b, &mut out, &lit, &dist, expected)?;
            }
            _ => return None,
        }
        if out.len() > expected {
            return None;
        }
        if last == 1 {
            break;
        }
    }
    // B-C40: trailing garbage after the final block rejected
    // (padding bits in the last consumed byte are allowed).
    let consumed_bits = b.pos * 8 - b.bitcnt as usize;
    let consumed_bytes = consumed_bits.div_ceil(8);
    if b.data[consumed_bytes..].iter().any(|&x| x != 0) {
        return None;
    }
    Some(out)
}

pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in data {
        h ^= byte as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
