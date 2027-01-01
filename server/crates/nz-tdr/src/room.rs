//! 对齐 Python `nz_room_codec`：schema 驱动的房间 TDR 编解码（`room_schema.json`）。

use crate::gbk;
use crate::val::{int_to_value, pack_int, py_int, py_truthy, unpack_int};
use nz_wire::ProtocolError;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const ROOM_SCHEMA_JSON: &str = include_str!("../../../data/room_schema.json");
/// 22（2022 Win64）房间结构：`data22/room_schema.json`（由 scripts/export_tdr_schema.py 从 22 TDR 导出）。
const ROOM_SCHEMA_22_JSON: &str = include_str!("../../../data22/room_schema.json");

#[derive(Debug, Clone)]
struct Field {
    name: String,
    ty: i64,
    size: usize,
    capacity: usize,
    count_ref: Option<String>,
    nested: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RoomCodec {
    structures: HashMap<String, Vec<Field>>,
}

impl RoomCodec {
    pub fn embedded() -> &'static RoomCodec {
        static CODEC: OnceLock<RoomCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(ROOM_SCHEMA_JSON).expect("room schema"))
    }

    /// 21 内嵌 schema（同 [`RoomCodec::embedded`]，显式命名便于 22 版并存）。
    pub fn embedded_21() -> &'static RoomCodec {
        Self::embedded()
    }

    /// 22 内嵌 schema（`data22/room_schema.json`：21 的 19 个房间结构 + `ZN2C_NtfStartMatch` 等）。
    pub fn embedded_22() -> &'static RoomCodec {
        static CODEC: OnceLock<RoomCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(ROOM_SCHEMA_22_JSON).expect("room schema 22"))
    }

    pub fn from_schema_json(text: &str) -> Result<Self, ProtocolError> {
        let doc: Value = serde_json::from_str(text).map_err(|e| ProtocolError::new(e.to_string()))?;
        let map = doc["structures"]
            .as_object()
            .ok_or_else(|| ProtocolError::new("room schema missing structures"))?;
        let mut structures = HashMap::new();
        for (name, def) in map {
            structures.insert(name.clone(), parse_fields(&def["fields"])?);
        }
        Ok(Self { structures })
    }

    /// 该编解码器是否包含指定结构（用于按协议版本区分 21/22 行为，例如 22 才有 `ZN2C_NtfStartMatch`）。
    pub fn has_structure(&self, name: &str) -> bool {
        self.structures.contains_key(name)
    }

    pub fn encode(&self, name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
        self.encode_at(name, values, 0)
    }

    fn encode_at(&self, name: &str, values: &Value, depth: usize) -> Result<Vec<u8>, ProtocolError> {
        if depth > 12 {
            return Err(ProtocolError::new("Room nesting exceeds bound"));
        }
        let fields = self
            .structures
            .get(name)
            .ok_or_else(|| ProtocolError::new(format!("Room TDR structure invalid: {name}")))?;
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
                return Err(ProtocolError::new("Room refer count exceeds TDR capacity"));
            }
            let count = count as usize;
            let value = obj.get(&f.name);
            let is_array = f.count_ref.is_some() || f.capacity != 1;
            let mut items: Vec<Value> = Vec::new();
            if is_array {
                match value {
                    None | Some(Value::Null) => {
                        items = vec![Value::from(0); count];
                    }
                    Some(Value::Array(a)) => {
                        if a.len() != count {
                            return Err(ProtocolError::new("Room array count mismatch"));
                        }
                        items = a.clone();
                    }
                    Some(_) => return Err(ProtocolError::new("Room array count mismatch")),
                }
            } else {
                items.push(value.cloned().unwrap_or(Value::Null));
            }
            for item in &items {
                if f.ty == 1 {
                    let nested = f
                        .nested
                        .as_deref()
                        .ok_or_else(|| ProtocolError::new("Unhandled room TDR field"))?;
                    let child = if py_truthy(item) { item.clone() } else { Value::Object(Map::new()) };
                    out.extend_from_slice(&self.encode_at(nested, &child, depth + 1)?);
                } else if f.ty == 21 {
                    let text = match item {
                        Value::String(s) => s.as_str(),
                        v if !py_truthy(v) => "",
                        _ => "",
                    };
                    let raw = gbk::encode_nul(text).map_err(ProtocolError::new)?;
                    if raw.len() > 4096 {
                        return Err(ProtocolError::new("Room string size invalid"));
                    }
                    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                    out.extend_from_slice(&raw);
                } else {
                    let fmt = format_fmt(f.ty)
                        .ok_or_else(|| ProtocolError::new("Unhandled room TDR field"))?;
                    let v = if py_truthy(item) {
                        match item {
                            Value::Bool(true) => 1,
                            _ => py_int(item).ok_or_else(|| ProtocolError::new(crate::val::NOT_INT_MSG))?,
                        }
                    } else {
                        0
                    };
                    if pack_int(&mut out, fmt, v).is_none() {
                        return Err(ProtocolError::new(crate::val::pack_error(fmt, v)));
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn decode(&self, name: &str, data: &[u8]) -> Result<Value, ProtocolError> {
        let mut cursor = Cursor::new(data);
        let value = self.decode_from(name, &mut cursor, 0)?;
        if cursor.pos != data.len() {
            return Err(ProtocolError::new("Room TDR trailing bytes"));
        }
        Ok(value)
    }

    fn decode_from(&self, name: &str, cursor: &mut Cursor<'_>, depth: usize) -> Result<Value, ProtocolError> {
        if depth > 12 {
            return Err(ProtocolError::new("Room nesting exceeds bound"));
        }
        let fields = self
            .structures
            .get(name)
            .ok_or_else(|| ProtocolError::new(format!("Room TDR structure invalid: {name}")))?;
        let mut result = Map::new();
        for f in fields {
            let count = if let Some(cref) = &f.count_ref {
                result.get(cref).and_then(py_int).ok_or_else(|| ProtocolError::new("Room refer count exceeds TDR capacity"))?
            } else {
                f.capacity as i128
            };
            if count < 0 || count > f.capacity as i128 {
                return Err(ProtocolError::new("Room refer count exceeds TDR capacity"));
            }
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let value = if f.ty == 1 {
                    let nested = f
                        .nested
                        .as_deref()
                        .ok_or_else(|| ProtocolError::new("Unhandled room TDR field"))?;
                    self.decode_from(nested, cursor, depth + 1)?
                } else if f.ty == 21 {
                    let raw_len = cursor.take(4)?;
                    let length = u32::from_be_bytes(raw_len.try_into().unwrap()) as usize;
                    if !(1..=4096).contains(&length) {
                        return Err(ProtocolError::new("Room string size invalid"));
                    }
                    let raw = cursor.take(length)?;
                    if raw.last() != Some(&0) {
                        return Err(ProtocolError::new("Room string missing NUL"));
                    }
                    let text = gbk::decode(&raw[..length - 1]).map_err(ProtocolError::new)?;
                    Value::String(text)
                } else {
                    let fmt = format_fmt(f.ty)
                        .ok_or_else(|| ProtocolError::new("Unhandled room TDR field"))?;
                    let raw = cursor.take(f.size)?;
                    let v = unpack_int(fmt, raw)
                        .ok_or_else(|| ProtocolError::new("Room TDR numeric size mismatch"))?;
                    int_to_value(v)
                };
                items.push(value);
            }
            let value = if f.count_ref.is_some() || f.capacity != 1 {
                Value::Array(items)
            } else {
                items.pop().unwrap_or(Value::Null)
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
        19 => 'I',
        _ => return None,
    })
}

fn parse_fields(fields: &Value) -> Result<Vec<Field>, ProtocolError> {
    let arr = fields
        .as_array()
        .ok_or_else(|| ProtocolError::new("room schema fields invalid"))?;
    let mut out = Vec::with_capacity(arr.len());
    for f in arr {
        let fsize = f["size"].as_u64().unwrap_or(0) as usize;
        out.push(Field {
            name: f["name"].as_str().unwrap_or_default().to_string(),
            ty: f["type"].as_i64().unwrap_or(0),
            size: fsize,
            capacity: f["capacity"].as_u64().unwrap_or(1) as usize,
            count_ref: f["count_ref"].as_str().map(|s| s.to_string()),
            nested: f["nested"].as_str().map(|s| s.to_string()),
        });
    }
    Ok(out)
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
            return Err(ProtocolError::new("Room TDR truncated"));
        }
        let raw = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(raw)
    }
}


