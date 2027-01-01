//! Python `json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)`
//! 的逐字节实现（回执摘要 / 配置 digest / 规则 digest 的 canonical JSON）。
//!
//! - 键按 Unicode 码点排序（UTF-8 字节序与码点序一致）。
//! - 浮点按 Python `repr(float)` 格式：最短往返数字；`decpt <= -4 || decpt > 16` 用科学计数法，
//!   指数至少两位；定点格式必带 `.0`。
//! - 字符串仅转义 `"`、`\` 与 <0x20 控制字符（`\b \f \n \r \t` 或 `\u00xx`）。

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalError {
    /// Python 侧 TypeError/ValueError/RecursionError（不可序列化、非有限数、嵌套过深）。
    InvalidData,
    /// UTF-8 字节数超过 limit。
    SizeLimit,
}

/// Python `repr(float)`。
pub fn format_py_float(x: f64) -> String {
    if x == 0.0 {
        return if x.is_sign_negative() { "-0.0".to_string() } else { "0.0".to_string() };
    }
    let neg = x.is_sign_negative();
    let ax = x.abs();
    // 逐精度寻找最短且能往返的十进制数字；Rust 固定精度格式化使用精确舍入（与 Python 的
    // David Gay dtoa 同为“最短 + 最近值”），避免 std 默认 `{:e}` 在个别值上选到相邻数字。
    let mut sci = String::new();
    for p in 0..=16usize {
        let cand = format!("{:.*e}", p, ax);
        if cand.parse::<f64>() == Ok(ax) {
            sci = cand;
            break;
        }
    }
    if sci.is_empty() {
        sci = format!("{ax:e}");
    }
    let (mant, exp_str) = sci.split_once('e').expect("scientific format");
    let exp: i32 = exp_str.parse().expect("exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let ndigits = digits.len() as i32;
    let decpt = exp + 1;
    let mut out = String::with_capacity(24);
    if neg {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        out.push(digits.as_bytes()[0] as char);
        if ndigits > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        let ae = exp.abs();
        if ae < 10 {
            out.push('0');
        }
        out.push_str(&ae.to_string());
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        out.push_str(&digits);
    } else if decpt >= ndigits {
        out.push_str(&digits);
        for _ in 0..(decpt - ndigits) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    }
    out
}

fn write_py_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

const MAX_DEPTH: usize = 256;

/// Python `json.dumps(value, ensure_ascii=False)`（默认分隔符 `", "` / `": "`，保持键插入顺序）。
/// 用于与 oracle 落库文本（如 `gm_audit.details`）逐字一致。
pub fn dumps_python_default(value: &Value) -> Result<String, CanonicalError> {
    fn write(out: &mut String, v: &Value, depth: usize) -> Result<(), CanonicalError> {
        if depth > MAX_DEPTH {
            return Err(CanonicalError::InvalidData);
        }
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    out.push_str(&i.to_string());
                } else if let Some(u) = n.as_u64() {
                    out.push_str(&u.to_string());
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(CanonicalError::InvalidData);
                    }
                    out.push_str(&format_py_float(f));
                } else {
                    return Err(CanonicalError::InvalidData);
                }
            }
            Value::String(s) => write_py_string(out, s),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write(out, item, depth + 1)?;
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                for (i, (k, val)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write_py_string(out, k);
                    out.push_str(": ");
                    write(out, val, depth + 1)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
    let mut out = String::new();
    write(&mut out, value, 0)?;
    Ok(out)
}

fn write_value(out: &mut String, v: &Value, depth: usize) -> Result<(), CanonicalError> {
    if depth > MAX_DEPTH {
        return Err(CanonicalError::InvalidData);
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CanonicalError::InvalidData);
                }
                out.push_str(&format_py_float(f));
            } else {
                return Err(CanonicalError::InvalidData);
            }
        }
        Value::String(s) => write_py_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_py_string(out, k);
                out.push(':');
                write_value(out, &map[*k], depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// 无限定长度的 canonical 输出。
pub fn canonical_json(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(&mut out, value, 0)?;
    Ok(out)
}

/// 带字节上限的 canonical 输出（对齐 Python `canonical(value, limit)`：先序列化再查 UTF-8 长度）。
pub fn canonical_json_limited(value: &Value, limit: usize) -> Result<String, CanonicalError> {
    let out = canonical_json(value)?;
    if out.len() > limit {
        return Err(CanonicalError::SizeLimit);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_repr_matches_python() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (-1.5, "-1.5"),
            (0.1, "0.1"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (1.5e-5, "1.5e-05"),
            (1.2345678901234567e+20, "1.2345678901234567e+20"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (123456.789, "123456.789"),
            (9999999999999998.0, "9999999999999998.0"),
        ];
        for (x, want) in cases {
            assert_eq!(&format_py_float(*x), want, "value {x}");
        }
    }

    #[test]
    fn canonical_doc() {
        let v: Value = serde_json::from_str(r#"{"b":[1,2.0,true,null],"a":"x\u0001\"y"}"#).unwrap();
        assert_eq!(canonical_json(&v).unwrap(), "{\"a\":\"x\\u0001\\\"y\",\"b\":[1,2.0,true,null]}");
        assert_eq!(canonical_json_limited(&v, 10), Err(CanonicalError::SizeLimit));
        let v2: Value = serde_json::from_str(r#"{"z":1,"a":[1,2.0],"b":{"k":true}}"#).unwrap();
        assert_eq!(dumps_python_default(&v2).unwrap(), r#"{"z": 1, "a": [1, 2.0], "b": {"k": true}}"#);
    }
}
