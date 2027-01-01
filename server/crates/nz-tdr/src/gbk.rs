//! Python 3.13 `gbk` 编解码的逐字节等价实现。
//!
//! 映射表由 `tools/gen_gbk_tables.py` 从 oracle 的 `gbk` codec 全量导出
//! （双字节 21791 项，ASCII 0x00..0x7F 直通，0x80..0xFF 仅查表）。
//! 错误文案与 Python `UnicodeDecodeError` / `UnicodeEncodeError` 的 `str()` 一致。

use std::sync::OnceLock;

static DECODE_TABLE: &[u8] = include_bytes!("../data/gbk_decode.bin");
static ENCODE_TABLE: &[u8] = include_bytes!("../data/gbk_encode.bin");

struct Tables {
    decode: Vec<(u16, u32)>,
    encode: Vec<(u32, u16)>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let dcount = u32::from_le_bytes(DECODE_TABLE[0..4].try_into().unwrap()) as usize;
        let mut decode = Vec::with_capacity(dcount);
        for i in 0..dcount {
            let p = 4 + i * 6;
            let key = u16::from_le_bytes([DECODE_TABLE[p], DECODE_TABLE[p + 1]]);
            let cp = u32::from_le_bytes([
                DECODE_TABLE[p + 2],
                DECODE_TABLE[p + 3],
                DECODE_TABLE[p + 4],
                DECODE_TABLE[p + 5],
            ]);
            decode.push((key, cp));
        }
        let ecount = u32::from_le_bytes(ENCODE_TABLE[0..4].try_into().unwrap()) as usize;
        let mut encode = Vec::with_capacity(ecount);
        for i in 0..ecount {
            let p = 4 + i * 6;
            let cp = u32::from_le_bytes([
                ENCODE_TABLE[p],
                ENCODE_TABLE[p + 1],
                ENCODE_TABLE[p + 2],
                ENCODE_TABLE[p + 3],
            ]);
            let key = u16::from_le_bytes([ENCODE_TABLE[p + 4], ENCODE_TABLE[p + 5]]);
            encode.push((cp, key));
        }
        Tables { decode, encode }
    })
}

/// 双字节对 -> Unicode 字符（未收录返回 None）。
pub fn decode_pair(key: u16) -> Option<char> {
    let t = tables();
    t.decode
        .binary_search_by_key(&key, |e| e.0)
        .ok()
        .and_then(|i| char::from_u32(t.decode[i].1))
}

/// Unicode 非 ASCII 码点 -> 双字节对（未收录返回 None）。
pub fn encode_pair(cp: u32) -> Option<u16> {
    let t = tables();
    t.encode
        .binary_search_by_key(&cp, |e| e.0)
        .ok()
        .map(|i| t.encode[i].1)
}

fn format_py_char(c: char) -> String {
    let cp = c as u32;
    if cp <= 0xFF {
        format!("\\x{cp:02x}")
    } else if cp <= 0xFFFF {
        format!("\\u{cp:04x}")
    } else {
        format!("\\U{cp:08x}")
    }
}

/// Python `bytes.decode("gbk", errors="strict")`；错误文案与 UnicodeDecodeError 一致。
pub fn decode(data: &[u8]) -> Result<String, String> {
    let mut out = String::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let b1 = data[i];
        if b1 < 0x80 {
            out.push(b1 as char);
            i += 1;
            continue;
        }
        if i + 1 >= data.len() {
            return Err(format!(
                "'gbk' codec can't decode byte 0x{b1:02x} in position {i}: incomplete multibyte sequence"
            ));
        }
        let key = ((b1 as u16) << 8) | data[i + 1] as u16;
        match decode_pair(key) {
            Some(c) => {
                out.push(c);
                i += 2;
            }
            None => {
                return Err(format!(
                    "'gbk' codec can't decode byte 0x{b1:02x} in position {i}: illegal multibyte sequence"
                ));
            }
        }
    }
    Ok(out)
}

/// Python `str.encode("gbk", errors="strict")`；错误文案与 UnicodeEncodeError 一致。
pub fn encode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len());
    for (pos, c) in text.chars().enumerate() {
        let cp = c as u32;
        if cp < 0x80 {
            out.push(cp as u8);
            continue;
        }
        match encode_pair(cp) {
            Some(key) => {
                out.push((key >> 8) as u8);
                out.push((key & 0xff) as u8);
            }
            None => {
                return Err(format!(
                    "'gbk' codec can't encode character '{}' in position {pos}: illegal multibyte sequence",
                    format_py_char(c)
                ));
            }
        }
    }
    Ok(out)
}

/// 编码并追加 NUL 终止符（TDR 字符串字段通用）。
pub fn encode_nul(text: &str) -> Result<Vec<u8>, String> {
    let mut out = encode(text)?;
    out.push(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_roundtrip() {
        for b in 0u8..0x80 {
            let s = (b as char).to_string();
            assert_eq!(encode(&s).unwrap(), vec![b]);
            assert_eq!(decode(&[b]).unwrap(), s);
        }
    }

    #[test]
    fn errors_match_python() {
        assert_eq!(
            decode(b"\x81").unwrap_err(),
            "'gbk' codec can't decode byte 0x81 in position 0: incomplete multibyte sequence"
        );
        assert_eq!(
            decode(b"A\x81 ").unwrap_err(),
            "'gbk' codec can't decode byte 0x81 in position 1: illegal multibyte sequence"
        );
        assert_eq!(
            encode("a\u{20ac}b").unwrap_err(),
            "'gbk' codec can't encode character '\\u20ac' in position 1: illegal multibyte sequence"
        );
        assert_eq!(
            encode("😀").unwrap_err(),
            "'gbk' codec can't encode character '\\U0001f600' in position 0: illegal multibyte sequence"
        );
    }
}
