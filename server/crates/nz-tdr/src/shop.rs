//! 对齐 Python `nz_shop_codec`：商城/仓库 TDR 编解码（`shop_schema.json`，镜像 GID 字段）。

use crate::gbk;
use crate::val::{int_to_value, pack_int, py_int, py_truthy, tdr64, unpack_int};
use nz_wire::ProtocolError;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const SHOP_SCHEMA_JSON: &str = include_str!("../../../data/shop_schema.json");

#[derive(Debug, Clone)]
struct Field {
    name: String,
    ty: i64,
    size: usize,
    capacity: usize,
    count_ref: Option<String>,
    nested: Option<String>,
    string_limit: usize,
}

#[derive(Debug, Clone)]
pub struct ShopCodec {
    structures: HashMap<String, Vec<Field>>,
}

fn mirrored(name: &str) -> bool {
    matches!(
        name,
        "GID" | "PropGid" | "PropGidLst" | "PropRenewLst" | "BuyerRoleType"
    )
}

impl ShopCodec {
    pub fn embedded() -> &'static ShopCodec {
        static CODEC: OnceLock<ShopCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(SHOP_SCHEMA_JSON).expect("shop schema"))
    }

    pub fn from_schema_json(text: &str) -> Result<Self, ProtocolError> {
        let doc: Value = serde_json::from_str(text).map_err(|e| ProtocolError::new(e.to_string()))?;
        let map = doc["structures"]
            .as_object()
            .ok_or_else(|| ProtocolError::new("shop schema missing structures"))?;
        let mut structures = HashMap::new();
        for (name, def) in map {
            let arr = def["fields"]
                .as_array()
                .ok_or_else(|| ProtocolError::new("shop schema fields invalid"))?;
            let mut fields = Vec::with_capacity(arr.len());
            for f in arr {
                fields.push(Field {
                    name: f["name"].as_str().unwrap_or_default().to_string(),
                    ty: f["type"].as_i64().unwrap_or(0),
                    size: f["size"].as_u64().unwrap_or(0) as usize,
                    capacity: f["capacity"].as_u64().unwrap_or(1) as usize,
                    count_ref: f["count_ref"].as_str().map(|s| s.to_string()),
                    nested: f["nested"].as_str().map(|s| s.to_string()),
                    string_limit: f["string_limit"].as_u64().unwrap_or(0) as usize,
                });
            }
            structures.insert(name.clone(), fields);
        }
        Ok(Self { structures })
    }

    pub fn encode(&self, name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
        self.encode_at(name, values, 0)
    }

    fn encode_at(&self, name: &str, values: &Value, depth: usize) -> Result<Vec<u8>, ProtocolError> {
        if depth > 8 {
            return Err(ProtocolError::new("Shop TDR nesting bound"));
        }
        let fields = self
            .structures
            .get(name)
            .ok_or_else(|| ProtocolError::new(format!("Shop TDR structure invalid: {name}")))?;
        let empty = Map::new();
        let obj = values.as_object().unwrap_or(&empty);
        let mut out = Vec::new();
        for f in fields {
            let count = if let Some(cref) = &f.count_ref {
                match obj.get(cref) {
                    Some(v) => py_int(v).unwrap_or(-1),
                    None => 0,
                }
            } else {
                f.capacity as i128
            };
            if count < 0 || count > f.capacity as i128 {
                return Err(ProtocolError::new("Shop TDR array bound"));
            }
            let count = count as usize;
            let array = f.count_ref.is_some() || f.capacity != 1;
            let value = obj.get(&f.name);
            let arr: Vec<Value> = if array {
                match value {
                    None | Some(Value::Null) => vec![Value::from(0); count],
                    Some(Value::Array(a)) => {
                        if a.len() != count {
                            return Err(ProtocolError::new("Shop TDR count mismatch"));
                        }
                        a.clone()
                    }
                    _ => return Err(ProtocolError::new("Shop TDR count mismatch")),
                }
            } else {
                vec![value.cloned().unwrap_or(Value::Null)]
            };
            for item in &arr {
                if let Some(nested) = &f.nested {
                    let child = if py_truthy(item) { item.clone() } else { Value::Object(Map::new()) };
                    out.extend_from_slice(&self.encode_at(nested, &child, depth + 1)?);
                    continue;
                }
                if f.ty == 21 {
                    let text = match item {
                        Value::String(s) => s.as_str(),
                        v if !py_truthy(v) => "",
                        _ => return Err(ProtocolError::new("Shop text encoding")),
                    };
                    let raw = match gbk::encode_nul(text) {
                        Ok(r) => r,
                        Err(_) => return Err(ProtocolError::new("Shop text encoding")),
                    };
                    let interior_nul = raw[..raw.len() - 1].contains(&0);
                    if interior_nul || raw.is_empty() || raw.len() > f.string_limit {
                        return Err(ProtocolError::new("Shop string bound"));
                    }
                    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                    out.extend_from_slice(&raw);
                    continue;
                }
                let item_int = match item {
                    Value::Null => Some(0),
                    _ => match item {
                        Value::Bool(_) => None,
                        _ => py_int(item),
                    },
                };
                let v = item_int.ok_or_else(|| ProtocolError::new("Shop scalar requires integer"))?;
                if f.ty == 12 && mirrored(&f.name) {
                    if !(0..=(u64::MAX as i128)).contains(&v) {
                        return Err(ProtocolError::new("Shop GID bound"));
                    }
                    out.extend_from_slice(&tdr64(v as u64));
                    continue;
                }
                let fmt = format_fmt(f.ty)
                    .ok_or_else(|| ProtocolError::new("Shop scalar outside wire bounds"))?;
                pack_int(&mut out, fmt, v)
                    .ok_or_else(|| ProtocolError::new("Shop scalar outside wire bounds"))?;
            }
        }
        Ok(out)
    }

    pub fn decode(&self, name: &str, data: &[u8]) -> Result<Value, ProtocolError> {
        let mut cursor = Cursor::new(data);
        let values = self.decode_at(name, &mut cursor, 0)?;
        if cursor.pos != data.len() {
            return Err(ProtocolError::new("Shop TDR trailing bytes"));
        }
        Ok(values)
    }

    fn decode_at(&self, name: &str, cursor: &mut Cursor<'_>, depth: usize) -> Result<Value, ProtocolError> {
        if depth > 8 {
            return Err(ProtocolError::new("Shop TDR nesting bound"));
        }
        let fields = self
            .structures
            .get(name)
            .ok_or_else(|| ProtocolError::new(format!("Shop TDR structure invalid: {name}")))?;
        let mut result = Map::new();
        for f in fields {
            let count = if let Some(cref) = &f.count_ref {
                result.get(cref).and_then(py_int).ok_or_else(|| ProtocolError::new("Shop TDR array bound"))?
            } else {
                f.capacity as i128
            };
            if count < 0 || count > f.capacity as i128 {
                return Err(ProtocolError::new("Shop TDR array bound"));
            }
            let mut arr = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let value = if let Some(nested) = &f.nested {
                    self.decode_at(nested, cursor, depth + 1)?
                } else if f.ty == 21 {
                    let raw_len = cursor.take(4)?;
                    let n = u32::from_be_bytes(raw_len.try_into().unwrap()) as usize;
                    if n == 0 || n > f.string_limit {
                        return Err(ProtocolError::new("Shop TDR string bound"));
                    }
                    let raw = cursor.take(n)?;
                    let last_nul = raw.last() == Some(&0);
                    let interior_nul = raw[..n - 1].contains(&0);
                    if !last_nul || interior_nul {
                        return Err(ProtocolError::new("Shop TDR string terminator"));
                    }
                    let text = gbk::decode(&raw[..n - 1]).map_err(|_| ProtocolError::new("Shop text encoding"))?;
                    Value::String(text)
                } else if f.ty == 12 && mirrored(&f.name) {
                    let raw = cursor.take(8)?;
                    let low = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
                    let high = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
                    Value::from(low | (high << 32))
                } else {
                    let fmt = format_fmt(f.ty)
                        .ok_or_else(|| ProtocolError::new("Shop scalar outside wire bounds"))?;
                    let raw = cursor.take(f.size)?;
                    let v = unpack_int(fmt, raw)
                        .ok_or_else(|| ProtocolError::new("Shop scalar outside wire bounds"))?;
                    int_to_value(v)
                };
                arr.push(value);
            }
            let value = if f.count_ref.is_some() || f.capacity != 1 {
                Value::Array(arr)
            } else {
                arr.pop().unwrap_or(Value::Null)
            };
            result.insert(f.name.clone(), value);
        }
        Ok(Value::Object(result))
    }
}

fn format_fmt(ty: i64) -> Option<char> {
    Some(match ty {
        2 => 'b',
        3 => 'B',
        5 => 'h',
        6 => 'H',
        7 => 'i',
        8 => 'I',
        11 => 'q',
        12 => 'Q',
        15 => 'Q',
        _ => return None,
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        if self.pos + n > self.data.len() {
            return Err(ProtocolError::new("Shop TDR truncated"));
        }
        let raw = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(raw)
    }
}


