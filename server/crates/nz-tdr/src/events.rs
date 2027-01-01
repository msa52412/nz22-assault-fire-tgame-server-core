//! 对齐 Python `nz_events_codec`：活动 TDR 标量/数组编解码（`events_wire_schema.json`）。
//!
//! uint64（type 12/15）必须显式传 `u64_modes`：`"network"` 或 `"mirrored"`（低 u32 在前）。

use crate::gbk;
use crate::val::{int_to_value, pack_int, py_int, unpack_int};
use nz_wire::ProtocolError;
use serde_json::{Map, Value};
use std::collections::HashMap;

pub const MAX_BODY: usize = 65535;
pub const MAX_SCHEMA_BYTES: usize = 262144;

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

#[derive(Debug, Clone, Default)]
pub struct EventsCodec {
    structures: HashMap<String, Vec<Field>>,
    commands: HashMap<u16, String>,
}

type U64Modes = HashMap<String, String>;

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

fn mode_of(name: &str, field: &str, modes: Option<&U64Modes>) -> Result<String, ProtocolError> {
    let key = format!("{name}.{field}");
    match modes.and_then(|m| m.get(&key)) {
        Some(m) if m == "network" || m == "mirrored" => Ok(m.clone()),
        _ => Err(ProtocolError::new(format!(
            "Event uint64 field needs explicit verified byte interpretation: {key}"
        ))),
    }
}

impl EventsCodec {
    pub fn from_schema_json(text: &str) -> Result<Self, ProtocolError> {
        if text.len() > MAX_SCHEMA_BYTES {
            return Err(ProtocolError::new("Event schema exceeds bounded byte budget"));
        }
        let doc: Value = serde_json::from_str(text).map_err(|e| ProtocolError::new(e.to_string()))?;
        let map = doc["structures"]
            .as_object()
            .ok_or_else(|| ProtocolError::new("event schema missing structures"))?;
        let mut structures = HashMap::new();
        for (name, def) in map {
            let arr = def["fields"]
                .as_array()
                .ok_or_else(|| ProtocolError::new("event schema fields invalid"))?;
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
        let mut commands = HashMap::new();
        if let Some(mappings) = doc["mappings"].as_array() {
            for m in mappings {
                if let (Some(cmd), Some(structure)) = (m["command"].as_str(), m["structure"].as_str()) {
                    let hex = cmd.trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(v) = u16::from_str_radix(hex, 16) {
                        commands.insert(v, structure.to_string());
                    }
                }
            }
        }
        Ok(Self { structures, commands })
    }

    pub fn structure_for_command(&self, command: u16) -> Option<&str> {
        self.commands.get(&command).map(|s| s.as_str())
    }

    pub fn has_structure(&self, name: &str) -> bool {
        self.structures.contains_key(name)
    }

    pub fn encode(&self, name: &str, values: &Value, modes: Option<&U64Modes>) -> Result<Vec<u8>, ProtocolError> {
        self.encode_at(name, values, modes, 0)
    }

    fn encode_at(
        &self,
        name: &str,
        values: &Value,
        modes: Option<&U64Modes>,
        depth: usize,
    ) -> Result<Vec<u8>, ProtocolError> {
        let fields = match self.structures.get(name) {
            Some(f) if depth <= 8 && values.is_object() => f,
            _ => return Err(ProtocolError::new("Invalid event schema, values or nesting")),
        };
        let obj = values.as_object().unwrap();
        let expected: std::collections::HashSet<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        if obj.len() != expected.len() || obj.keys().any(|k| !expected.contains(k.as_str())) {
            return Err(ProtocolError::new("Event TDR missing or unknown field"));
        }
        let mut result = Vec::new();
        for f in fields {
            let count = if let Some(cref) = &f.count_ref {
                obj.get(cref).and_then(py_int).ok_or_else(|| ProtocolError::new("Event TDR array count outside capacity"))?
            } else {
                f.capacity as i128
            };
            if count < 0 || count > f.capacity as i128 {
                return Err(ProtocolError::new("Event TDR array count outside capacity"));
            }
            let array = f.count_ref.is_some() || f.capacity != 1;
            let value = obj.get(&f.name).unwrap();
            let entries: Vec<Value> = if array {
                match value {
                    Value::Array(a) => {
                        if a.len() as i128 != count {
                            return Err(ProtocolError::new("Event TDR array count mismatch"));
                        }
                        a.clone()
                    }
                    _ => return Err(ProtocolError::new("Event TDR array count mismatch")),
                }
            } else {
                vec![value.clone()]
            };
            for entry in &entries {
                if let Some(nested) = &f.nested {
                    result.extend(self.encode_at(nested, entry, modes, depth + 1)?);
                    continue;
                }
                if f.ty == 21 {
                    let text = match entry {
                        Value::String(s) => s,
                        _ => return Err(ProtocolError::new("Event TDR string requires text")),
                    };
                    let raw = gbk::encode_nul(text)
                        .map_err(|_| ProtocolError::new("Event TDR string requires original GBK charset"))?;
                    let interior_nul = raw[..raw.len() - 1].contains(&0);
                    if interior_nul || raw.is_empty() || raw.len() > f.string_limit {
                        return Err(ProtocolError::new("Event TDR string bound or terminator"));
                    }
                    result.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                    result.extend_from_slice(&raw);
                    continue;
                }
                let v = match entry {
                    Value::Bool(_) => None,
                    _ => py_int(entry),
                }
                .ok_or_else(|| ProtocolError::new("Event TDR scalar requires integer"))?;
                if (f.ty == 12 || f.ty == 15) && mode_of(name, &f.name, modes)? == "mirrored" {
                    if !(0..=(u64::MAX as i128)).contains(&v) {
                        return Err(ProtocolError::new("Event uint64 range"));
                    }
                    result.extend_from_slice(&((v as u64) as u32).to_be_bytes());
                    result.extend_from_slice(&(((v as u64) >> 32) as u32).to_be_bytes());
                    continue;
                }
                let fmt = format_fmt(f.ty)
                    .ok_or_else(|| ProtocolError::new("Event scalar outside original TDR bounds"))?;
                pack_int(&mut result, fmt, v)
                    .ok_or_else(|| ProtocolError::new("Event scalar outside original TDR bounds"))?;
            }
            if result.len() > MAX_BODY {
                return Err(ProtocolError::new("Event body exceeds transport u16 bound"));
            }
        }
        Ok(result)
    }

    pub fn decode(&self, name: &str, data: &[u8], modes: Option<&U64Modes>) -> Result<Value, ProtocolError> {
        if data.len() > MAX_BODY {
            return Err(ProtocolError::new("Event body byte budget exceeded"));
        }
        let mut cursor = Cursor::new(data);
        let values = self.decode_at(name, &mut cursor, modes, 0)?;
        if cursor.position != data.len() {
            return Err(ProtocolError::new("Event TDR body has trailing bytes"));
        }
        Ok(values)
    }

    fn decode_at(
        &self,
        name: &str,
        cursor: &mut Cursor<'_>,
        modes: Option<&U64Modes>,
        depth: usize,
    ) -> Result<Value, ProtocolError> {
        let fields = match self.structures.get(name) {
            Some(f) if depth <= 8 => f,
            _ => return Err(ProtocolError::new("Invalid event schema or nesting")),
        };
        let mut values = Map::new();
        for f in fields {
            let count = if let Some(cref) = &f.count_ref {
                values.get(cref).and_then(py_int).ok_or_else(|| ProtocolError::new("Event TDR array count outside capacity"))?
            } else {
                f.capacity as i128
            };
            if count < 0 || count > f.capacity as i128 {
                return Err(ProtocolError::new("Event TDR array count outside capacity"));
            }
            let mut entries = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let value = if let Some(nested) = &f.nested {
                    self.decode_at(nested, cursor, modes, depth + 1)?
                } else if f.ty == 21 {
                    let raw_len = cursor.take(4)?;
                    let length = u32::from_be_bytes(raw_len.try_into().unwrap()) as usize;
                    if length == 0 || length > f.string_limit {
                        return Err(ProtocolError::new("Event TDR string length outside original capacity"));
                    }
                    let raw = cursor.take(length)?;
                    let last_nul = raw.last() == Some(&0);
                    let interior_nul = raw[..length - 1].contains(&0);
                    if !last_nul || interior_nul {
                        return Err(ProtocolError::new("Event TDR string terminator invalid"));
                    }
                    let text = gbk::decode(&raw[..length - 1])
                        .map_err(|_| ProtocolError::new("Event TDR string charset invalid"))?;
                    Value::String(text)
                } else {
                    let raw = cursor.take(f.size)?;
                    let v = if (f.ty == 12 || f.ty == 15) && mode_of(name, &f.name, modes)? == "mirrored" {
                        if raw.len() != 8 {
                            return Err(ProtocolError::new("Invalid event TDR primitive size"));
                        }
                        let low = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
                        let high = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
                        Value::from(low | (high << 32))
                    } else {
                        let fmt = format_fmt(f.ty)
                            .ok_or_else(|| ProtocolError::new("Invalid event TDR primitive size"))?;
                        let n = unpack_int(fmt, raw)
                            .ok_or_else(|| ProtocolError::new("Invalid event TDR primitive size"))?;
                        int_to_value(n)
                    };
                    v
                };
                entries.push(value);
            }
            let value = if f.count_ref.is_some() || f.capacity != 1 {
                Value::Array(entries)
            } else {
                entries.pop().unwrap_or(Value::Null)
            };
            values.insert(f.name.clone(), value);
        }
        Ok(Value::Object(values))
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8], ProtocolError> {
        if self.position + size > self.data.len() {
            return Err(ProtocolError::new("Event TDR body truncated"));
        }
        let raw = &self.data[self.position..self.position + size];
        self.position += size;
        Ok(raw)
    }
}


