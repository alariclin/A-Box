//! JSONC read-only comment stripping, byte-compatible in spirit with the
//! Bash `jsonc_strip_comments` (13-clients): `//` line and `/* */` block
//! comments outside strings are removed; an unterminated block comment is
//! an error (Bash falls back to `cat`, which then fails in jq -- we report
//! the precise error instead). Comments are never preserved or written back.

pub fn strip_comments(input: &str) -> Result<String, String> {
    // A UTF-8 BOM (Windows-edited config) is not JSON; strip it
    // like envfile does for .env, else every parse fails.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if in_str {
            // Push the original UTF-8 char, not a latin-1 byte.
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&input[i..i + ch_len]);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            i += ch_len;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            match input[i + 2..].find("*/") {
                Some(j) => {
                    out.push(' ');
                    // Preserve newlines inside the block so line numbers
                    // in later JSON errors stay truthful.
                    for b in &bytes[i..i + 2 + j + 2] {
                        if *b == b'\n' {
                            out.push('\n');
                        }
                    }
                    i = i + 2 + j + 2;
                }
                None => return Err("unterminated JSONC block comment".to_string()),
            }
            continue;
        }
        let ch_len = utf8_len(bytes[i]);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    Ok(out)
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

pub fn parse_jsonc(text: &str) -> Result<serde_json::Value, String> {
    let stripped = strip_comments(text)?;
    serde_json::from_str(&stripped).map_err(|e| format!("invalid JSON: {e}"))
}

/// Collect unknown keys of an object against a known set (sorted).
/// Unknown fields are reported, never dropped silently and never fatal
/// by themselves (Bash manifest validation is equally tolerant).
pub fn unknown_keys(v: &serde_json::Value, known: &[&str]) -> Vec<String> {
    match v.as_object() {
        Some(map) => {
            let mut out: Vec<String> = map
                .keys()
                .filter(|k| !known.contains(&k.as_str()))
                .cloned()
                .collect();
            out.sort();
            out
        }
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ds70_line_comment_ends_at_cr() {
        // CR-only line endings: the comment must end at '\r', not swallow
        // the rest of the file looking for '\n'.
        let v = parse_jsonc("// comment\r{\"a\":1}\r").expect("CR-only JSONC must parse");
        assert_eq!(v["a"], 1);
        // CRLF: both terminator bytes survive stripping.
        assert_eq!(
            strip_comments("// c\r\n{\"a\":1}").unwrap(),
            "\r\n{\"a\":1}"
        );
        // LF behaviour unchanged; '//' inside a string untouched.
        assert_eq!(
            strip_comments("// c\n{\"a\":\"//x\"}").unwrap(),
            "\n{\"a\":\"//x\"}"
        );
    }
}

#[cfg(test)]
mod arena_d_tests {
    use super::*;
    #[test]
    fn arena_d_jsonc_bom() {
        let v = parse_jsonc("\u{feff}{\"a\":1}").unwrap();
        assert_eq!(v["a"], 1);
    }
}
