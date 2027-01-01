//! 对齐 Python `nz_weapon_catalog`：客户端 ItemLibrary 导出武器目录（加载 + 提取/分类）。

use crate::text::{hex_lower, py_splitlines, replace_seq, skip_ws, strip_bom};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const FIELDS: &[(&str, &str)] = &[
    ("id", "nItemID"),
    ("name", "ItemName"),
    ("chinese", "ItemChineseName"),
    ("res1", "ResID1"),
    ("res2", "ResID2"),
    ("location", "Location"),
    ("main_show", "MainShowType"),
    ("sub_show", "SubShowType"),
    ("durable_max", "DurableMax"),
    ("hidden", "bHidden"),
];

#[derive(Debug, Clone)]
enum WScalar {
    Int(i64),
    Bool(bool),
    Str(String),
}

fn weapon_field(line: &str, name: &str, default: Option<WScalar>) -> Result<WScalar, String> {
    let mut from = 0usize;
    let bytes = line.as_bytes();
    while let Some(pos) = crate::text::find_field_name(line, name, from, true) {
        let mut i = pos + name.len();
        i = skip_ws(line, i);
        if bytes.get(i) == Some(&b'=') {
            i += 1;
            i = skip_ws(line, i);
            if i < line.len() && bytes[i] == b'"' {
                let mut j = i + 1;
                let mut closed = false;
                let mut it = line[j..].char_indices();
                while let Some((off, ch)) = it.next() {
                    if ch == '\\' {
                        if it.next().is_some() {
                            continue;
                        }
                        break;
                    } else if ch == '"' {
                        j = j + off + 1;
                        closed = true;
                        break;
                    }
                }
                if closed {
                    let k = skip_ws(line, j);
                    if matches!(bytes.get(k), Some(b',') | Some(b')')) {
                        let inner = &line[i + 1..j - 1];
                        return Ok(WScalar::Str(replace_seq(inner, &[("\\\"", "\""), ("\\\\", "\\")])));
                    }
                }
            } else {
                // -?\d+
                let mut k = i;
                if bytes.get(k) == Some(&b'-') {
                    k += 1;
                }
                let dstart = k;
                while k < line.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k > dstart {
                    let after = skip_ws(line, k);
                    if matches!(bytes.get(after), Some(b',') | Some(b')')) {
                        let token = &line[i..k];
                        let v = token
                            .parse::<i64>()
                            .map_err(|_| format!("invalid literal for int() with base 10: '{token}'"))?;
                        return Ok(WScalar::Int(v));
                    }
                }
                for word in ["true", "false"] {
                    if let Some(slice) = bytes.get(i..i + word.len()) {
                        if slice.eq_ignore_ascii_case(word.as_bytes()) {
                            let end = i + word.len();
                            let after = skip_ws(line, end);
                            if matches!(bytes.get(after), Some(b',') | Some(b')')) {
                                return Ok(WScalar::Bool(word == "true"));
                            }
                        }
                    }
                }
            }
        }
        from = pos + 1;
    }
    match default {
        Some(v) => Ok(v),
        None => Err(format!("Missing ItemLibrary field {name}")),
    }
}

fn as_int(v: WScalar) -> Option<i64> {
    match v {
        WScalar::Int(x) => Some(x),
        _ => None,
    }
}
fn as_bool(v: WScalar) -> Option<bool> {
    match v {
        WScalar::Bool(x) => Some(x),
        _ => None,
    }
}
fn as_str(v: WScalar) -> Option<String> {
    match v {
        WScalar::Str(x) => Some(x),
        _ => None,
    }
}

pub fn classify_weapon(main_show: i64, sub_show: i64, location: i64, res1: i64) -> Option<&'static str> {
    let resource_class = (res1 >> 28) & 15;
    if main_show == 0 && resource_class == 2 && (0..=3).contains(&sub_show) && (0..=5).contains(&location) {
        return Some(["primary", "secondary", "melee", "throwable"][sub_show as usize]);
    }
    if main_show == 2 && resource_class == 2 && location == 55 && sub_show == 5 {
        return Some("special_weapon");
    }
    if main_show == 0 && resource_class == 5 && sub_show == 0 && location == 0 {
        return Some("special_weapon");
    }
    None
}

#[derive(Debug, Clone)]
pub struct WeaponRow {
    pub id: i64,
    pub name: String,
    pub chinese: String,
    pub res1: i64,
    pub res2: i64,
    pub location: i64,
    pub main_show: i64,
    pub sub_show: i64,
    pub durable_max: i64,
    pub hidden: bool,
    pub category: String,
    pub source_line: usize,
}

impl WeaponRow {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::from(self.id));
        m.insert("name".into(), Value::from(self.name.clone()));
        m.insert("chinese".into(), Value::from(self.chinese.clone()));
        m.insert("res1".into(), Value::from(self.res1));
        m.insert("res2".into(), Value::from(self.res2));
        m.insert("location".into(), Value::from(self.location));
        m.insert("main_show".into(), Value::from(self.main_show));
        m.insert("sub_show".into(), Value::from(self.sub_show));
        m.insert("durable_max".into(), Value::from(self.durable_max));
        m.insert("hidden".into(), Value::from(self.hidden));
        m.insert("category".into(), Value::from(self.category.clone()));
        m.insert("source_line".into(), Value::from(self.source_line as u64));
        Value::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct WeaponCatalog {
    counts: Value,
    pub rows: Vec<WeaponRow>,
}

impl WeaponCatalog {
    /// 对齐 `nz_weapon_catalog._document()` 的加载与校验。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if doc.get("schema_version").and_then(Value::as_i64) != Some(1) {
            return Err("Unsupported weapon catalog schema".to_string());
        }
        let weapons = doc
            .get("weapons")
            .and_then(Value::as_array)
            .ok_or_else(|| "Unsupported weapon catalog schema".to_string())?;
        let total = doc
            .get("counts")
            .and_then(|c| c.get("total"))
            .and_then(Value::as_i64)
            .ok_or_else(|| "Weapon catalog count mismatch".to_string())?;
        if weapons.len() as i64 != total {
            return Err("Weapon catalog count mismatch".to_string());
        }
        let mut rows = Vec::with_capacity(weapons.len());
        for row in weapons {
            let geti = |k: &str| row.get(k).and_then(Value::as_i64);
            let rows_ok = (|| -> Option<WeaponRow> {
                Some(WeaponRow {
                    id: geti("id")?,
                    name: row.get("name")?.as_str()?.to_string(),
                    chinese: row.get("chinese")?.as_str()?.to_string(),
                    res1: geti("res1")?,
                    res2: geti("res2")?,
                    location: geti("location")?,
                    main_show: geti("main_show")?,
                    sub_show: geti("sub_show")?,
                    durable_max: geti("durable_max")?,
                    hidden: row.get("hidden")?.as_bool()?,
                    category: row.get("category")?.as_str()?.to_string(),
                    source_line: geti("source_line")? as usize,
                })
            })();
            rows.push(rows_ok.ok_or_else(|| "Unsupported weapon catalog schema".to_string())?);
        }
        Ok(Self { counts: doc["counts"].clone(), rows })
    }

    pub fn get(&self, item_id: i64) -> Option<&WeaponRow> {
        self.rows.iter().find(|r| r.id == item_id)
    }

    pub fn search(
        &self,
        query: &str,
        include_hidden: bool,
        category: Option<&str>,
        location: Option<i64>,
    ) -> Vec<&WeaponRow> {
        let needle = query.trim().to_lowercase();
        self.rows
            .iter()
            .filter(|row| {
                (include_hidden || !row.hidden)
                    && category.map(|c| row.category == c).unwrap_or(true)
                    && location.map(|l| row.location == l).unwrap_or(true)
                    && (needle.is_empty()
                        || row.id.to_string().to_lowercase().contains(&needle)
                        || row.name.to_lowercase().contains(&needle)
                        || row.chinese.to_lowercase().contains(&needle))
            })
            .collect()
    }

    pub fn counts(&self) -> Value {
        self.counts.clone()
    }

    pub fn to_json_rows(&self) -> Value {
        Value::Array(self.rows.iter().map(|r| r.to_json()).collect())
    }
}

/// 对齐 `nz_weapon_catalog.extract_catalog(source)`。
pub fn extract_catalog(source: &Path, root: &Path) -> Result<Value, String> {
    let raw = fs::read(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let sha = hex_lower(&Sha256::digest(&raw));
    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let text = strip_bom(&text);
    let source_str = if let Ok(rel) = source.strip_prefix(root) {
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(std::path::MAIN_SEPARATOR_STR)
    } else {
        source.to_string_lossy().into_owned()
    };

    let mut rows: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut excluded = 0usize;
    let mut total = 0usize;
    let mut category_counts: Vec<(String, usize)> = Vec::new();
    let mut visible = 0usize;
    let mut hidden = 0usize;

    for (idx, line) in py_splitlines(text).into_iter().enumerate() {
        let number = idx + 1;
        if !line.starts_with("ItemDatas=") {
            continue;
        }
        total += 1;
        let defaults = |key: &str| -> Option<WScalar> {
            match key {
                "main_show" => Some(WScalar::Int(-1)),
                "sub_show" => Some(WScalar::Int(-1)),
                "durable_max" => Some(WScalar::Int(0)),
                "hidden" => Some(WScalar::Bool(false)),
                "chinese" => Some(WScalar::Str(String::new())),
                _ => None,
            }
        };
        let mut vals: std::collections::HashMap<&str, WScalar> = std::collections::HashMap::new();
        for (key, fname) in FIELDS {
            let v = weapon_field(line, fname, defaults(key))?;
            vals.insert(key, v);
        }
        let id = as_int(vals.remove("id").unwrap()).ok_or_else(|| "Missing ItemLibrary field nItemID".to_string())?;
        let name = as_str(vals.remove("name").unwrap()).ok_or_else(|| "Missing ItemLibrary field ItemName".to_string())?;
        let chinese = as_str(vals.remove("chinese").unwrap()).unwrap_or_default();
        let res1 = as_int(vals.remove("res1").unwrap()).ok_or_else(|| "Missing ItemLibrary field ResID1".to_string())?;
        let res2 = as_int(vals.remove("res2").unwrap()).ok_or_else(|| "Missing ItemLibrary field ResID2".to_string())?;
        let location = as_int(vals.remove("location").unwrap()).ok_or_else(|| "Missing ItemLibrary field Location".to_string())?;
        let main_show = as_int(vals.remove("main_show").unwrap()).unwrap_or(-1);
        let sub_show = as_int(vals.remove("sub_show").unwrap()).unwrap_or(-1);
        let durable_max = as_int(vals.remove("durable_max").unwrap()).unwrap_or(0);
        let hidden_flag = as_bool(vals.remove("hidden").unwrap()).unwrap_or(false);
        let category = match classify_weapon(main_show, sub_show, location, res1) {
            Some(c) => c,
            None => {
                excluded += 1;
                continue;
            }
        };
        if !seen.insert(id) {
            return Err(format!("Duplicate weapon item ID {id}"));
        }
        if hidden_flag {
            hidden += 1;
        } else {
            visible += 1;
        }
        match category_counts.iter_mut().find(|(c, _)| c == category) {
            Some(entry) => entry.1 += 1,
            None => category_counts.push((category.to_string(), 1)),
        }
        let row = WeaponRow {
            id,
            name,
            chinese,
            res1,
            res2,
            location,
            main_show,
            sub_show,
            durable_max,
            hidden: hidden_flag,
            category: category.to_string(),
            source_line: number,
        };
        rows.push(row.to_json());
    }

    let mut counts_map = Map::new();
    counts_map.insert("total".into(), Value::from(rows.len() as u64));
    counts_map.insert("visible".into(), Value::from(visible as u64));
    counts_map.insert("hidden".into(), Value::from(hidden as u64));
    let mut by_cat = Map::new();
    for (c, n) in category_counts {
        by_cat.insert(c, Value::from(n as u64));
    }
    counts_map.insert("by_category".into(), Value::Object(by_cat));

    let mut doc = Map::new();
    doc.insert("schema_version".into(), Value::from(1));
    doc.insert("source".into(), Value::from(source_str));
    doc.insert("source_sha256".into(), Value::from(sha));
    doc.insert("source_item_count".into(), Value::from(total as u64));
    doc.insert("excluded_nonweapon_count".into(), Value::from(excluded as u64));
    doc.insert(
        "classification".into(),
        Value::from("Explicit MainShowType + resource high nibble + equipment slot; accessory/role/prop classes excluded"),
    );
    doc.insert("weapons".into(), Value::Array(rows));
    doc.insert("counts".into(), Value::Object(counts_map));
    Ok(Value::Object(doc))
}
