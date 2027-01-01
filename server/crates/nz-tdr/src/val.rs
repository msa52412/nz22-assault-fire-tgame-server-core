//! Python 值语义辅助：`type(x) is int` 判定与 `struct.pack(">fmt")` 范围检查。

use serde_json::Value;

/// 仅 JSON 整数（serde_json 存为 i64/u64 的数字）视为 Python `int`；浮点与布尔不算。
pub fn py_int(v: &Value) -> Option<i128> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i as i128)
            } else if let Some(u) = n.as_u64() {
                Some(u as i128)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn py_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

/// Python 真值（`item or x` 用）。
pub fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(u) = n.as_u64() {
                u != 0
            } else {
                n.as_f64().map(|f| f != 0.0).unwrap_or(false)
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// 按 Python `struct.pack(">" + fmt, item or 0)` 追加一个大端整数；越界返回 None。
pub fn pack_int(out: &mut Vec<u8>, fmt: char, v: i128) -> Option<()> {
    match fmt {
        'b' => {
            if !(-128..=127).contains(&v) {
                return None;
            }
            out.push((v as i8) as u8);
        }
        'B' => {
            if !(0..=255).contains(&v) {
                return None;
            }
            out.push(v as u8);
        }
        'h' => {
            if !(-32768..=32767).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as i16).to_be_bytes());
        }
        'H' => {
            if !(0..=65535).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
        'i' => {
            if !(i32::MIN as i128..=i32::MAX as i128).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as i32).to_be_bytes());
        }
        'I' => {
            if !(0..=u32::MAX as i128).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
        'q' => {
            if !(i64::MIN as i128..=i64::MAX as i128).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as i64).to_be_bytes());
        }
        'Q' => {
            if !(0..=u64::MAX as i128).contains(&v) {
                return None;
            }
            out.extend_from_slice(&(v as u64).to_be_bytes());
        }
        _ => return None,
    }
    Some(())
}

/// Python `struct.error` 的越界文案（`"'>fmt' format requires lo <= number <= hi"`）。
pub fn pack_error(fmt: char, v: i128) -> String {
    let (lo, hi) = match fmt {
        'b' => (-128i128, 127i128),
        'B' => (0, 255),
        'h' => (-32768, 32767),
        'H' => (0, 65535),
        'i' => (i32::MIN as i128, i32::MAX as i128),
        'I' => (0, u32::MAX as i128),
        'q' => (i64::MIN as i128, i64::MAX as i128),
        'Q' => (0, u64::MAX as i128),
        _ => return format!("bad format {fmt} for {v}"),
    };
    format!("'{fmt}' format requires {lo} <= number <= {hi}")
}

/// Python `struct.error: required argument is not an integer`。
pub const NOT_INT_MSG: &str = "required argument is not an integer";

pub fn fmt_size(fmt: char) -> Option<usize> {
    Some(match fmt {
        'b' | 'B' => 1,
        'h' | 'H' => 2,
        'i' | 'I' => 4,
        'q' | 'Q' => 8,
        _ => return None,
    })
}

/// 从大端字节解出整数（按 Python struct 符号规则）。
pub fn unpack_int(fmt: char, raw: &[u8]) -> Option<i128> {
    if raw.len() != fmt_size(fmt)? {
        return None;
    }
    Some(match fmt {
        'b' => raw[0] as i8 as i128,
        'B' => raw[0] as i128,
        'h' => i16::from_be_bytes([raw[0], raw[1]]) as i128,
        'H' => u16::from_be_bytes([raw[0], raw[1]]) as i128,
        'i' => i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as i128,
        'I' => u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as i128,
        'q' => i64::from_be_bytes(raw.try_into().ok()?) as i128,
        'Q' => u64::from_be_bytes(raw.try_into().ok()?) as i128,
        _ => return None,
    })
}

pub fn int_to_value(v: i128) -> Value {
    if v >= 0 && v <= u64::MAX as i128 {
        Value::from(v as u64)
    } else if v >= i64::MIN as i128 && v <= i64::MAX as i128 {
        Value::from(v as i64)
    } else {
        // 超出 u64/i64 的整数在 Python 合法；向量边界内不会出现，退化为 f64 保持可表示。
        Value::from(v as f64)
    }
}

/// Python `tdr64`：低 32 位在前、高 32 位在后（各大端）。
pub fn tdr64(v: u64) -> [u8; 8] {
    let low = (v & 0xffff_ffff) as u32;
    let high = (v >> 32) as u32;
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&low.to_be_bytes());
    out[4..8].copy_from_slice(&high.to_be_bytes());
    out
}
