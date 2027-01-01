//! 文本扫描辅助：严格对齐 Python `str.splitlines()` / 字段名边界语义。
//!
//! Python 字段定位使用 `(?<!\w)` 与 `re.escape(name)`：字段名 ASCII，前置字符不能是
//! Unicode 字母/数字/下划线；本模块手工扫描，不依赖 lookaround 正则。

pub fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

/// Python `str.splitlines()`（识别 \r\n、\n、\r、\v、\f、\x1c..\x1e、\x85、\u2028、\u2029）。
pub fn py_splitlines(s: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        let is_break = matches!(
            ch,
            '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if is_break {
            lines.push(&s[start..i]);
            let mut next = i + len;
            if ch == '\r' && next < bytes.len() && bytes[next] == b'\n' {
                next += 1;
            }
            start = next;
            i = next;
        } else {
            i += len;
        }
    }
    if start < s.len() {
        lines.push(&s[start..]);
    }
    lines
}

/// Python `\w`（判边界用）：Unicode 字母/数字/下划线。
pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// 从 `start` 起跳过 Unicode 空白，返回新的字节下标。
pub fn skip_ws(s: &str, mut i: usize) -> usize {
    while i < s.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

/// 在 `line` 中从 `from` 起查找 `name`（可选大小写不敏感），要求前置字符不是 `\w`。
/// 返回匹配起点字节下标。
pub fn find_field_name(line: &str, name: &str, from: usize, case_insensitive: bool) -> Option<usize> {
    if !case_insensitive {
        let mut search = from;
        while let Some(rel) = line[search..].find(name) {
            let pos = search + rel;
            let ok = match line[..pos].chars().next_back() {
                None => true,
                Some(c) => !is_word_char(c),
            };
            if ok {
                return Some(pos);
            }
            search = pos + 1;
            if search > line.len() {
                break;
            }
        }
        None
    } else {
        let lower_line = line.to_lowercase();
        let lower_name = name.to_lowercase();
        // 小写化可能改变字节长度（个别 Unicode 字符），仅当长度不变时可直接映射下标。
        if lower_line.len() != line.len() || lower_name.len() != name.len() {
            // 数据行字段名均为 ASCII；退化路径逐字符比较。
            let mut search = from;
            while search < line.len() {
                let mut it = line[search..].char_indices();
                let mut matched = true;
                let mut idx = search;
                for nc in name.chars() {
                    match it.next() {
                        Some((_, c)) if c.eq_ignore_ascii_case(&nc) => {}
                        _ => {
                            matched = false;
                            break;
                        }
                    }
                }
                if matched {
                    let _ = &mut idx;
                    let ok = match line[..search].chars().next_back() {
                        None => true,
                        Some(c) => !is_word_char(c),
                    };
                    if ok {
                        return Some(search);
                    }
                }
                let ch = line[search..].chars().next().unwrap();
                search += ch.len_utf8();
            }
            return None;
        }
        let mut search = from;
        while let Some(rel) = lower_line[search..].find(&lower_name) {
            let pos = search + rel;
            let ok = match line[..pos].chars().next_back() {
                None => true,
                Some(c) => !is_word_char(c),
            };
            if ok {
                return Some(pos);
            }
            search = pos + 1;
            if search > line.len() {
                break;
            }
        }
        None
    }
}

/// Python 字符串 `s.replace(a, b)` 顺序替换（用于 catalog 引号反转义）。
pub fn replace_seq(s: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = s.to_string();
    for (a, b) in pairs {
        out = out.replace(a, b);
    }
    out
}

/// 十六进制小写（sha256 输出）。
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}
