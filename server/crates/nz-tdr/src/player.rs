//! 对齐 Python `nz_player.encode_structure`：仅固定数组/基础类型/嵌套结构（`player_schema.json`）。

use crate::gbk;
use crate::val::{pack_int, py_int, py_truthy, tdr64};
// 注意：数值格式大小在下方 `fmt_size_of` 中按 Python `struct.calcsize` 规则校验。
use nz_wire::ProtocolError;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const PLAYER_SCHEMA_JSON: &str = include_str!("../../../data/player_schema.json");
const PLAYER_SCHEMA_22_JSON: &str = include_str!("../../../data22/player_schema.json");

#[derive(Debug, Clone)]
struct Field {
    name: String,
    ty: i64,
    size: usize,
    capacity: usize,
    count_ref: String,
    nested: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlayerCodec {
    structures: HashMap<String, Vec<Field>>,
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

impl PlayerCodec {
    pub fn embedded() -> &'static PlayerCodec {
        static CODEC: OnceLock<PlayerCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(PLAYER_SCHEMA_JSON).expect("player schema"))
    }

    /// 22 版 PlayerInfo（末尾新增 KillTotal98K/KillTotalTigerAK/KillTotalSSQXT/Th5TreasureResetTime）。
    pub fn embedded_22() -> &'static PlayerCodec {
        static CODEC: OnceLock<PlayerCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(PLAYER_SCHEMA_22_JSON).expect("player schema 22"))
    }

    pub fn from_schema_json(text: &str) -> Result<Self, ProtocolError> {
        let doc: Value = serde_json::from_str(text).map_err(|e| ProtocolError::new(e.to_string()))?;
        let map = doc.as_object().ok_or_else(|| ProtocolError::new("player schema invalid"))?;
        let mut structures = HashMap::new();
        for (name, def) in map {
            let arr = def["fields"]
                .as_array()
                .ok_or_else(|| ProtocolError::new("player schema fields invalid"))?;
            let mut fields = Vec::with_capacity(arr.len());
            for f in arr {
                fields.push(Field {
                    name: f["name"].as_str().unwrap_or_default().to_string(),
                    ty: f["type"].as_i64().unwrap_or(0),
                    size: f["size"].as_u64().unwrap_or(0) as usize,
                    capacity: f["capacity"].as_u64().unwrap_or(1) as usize,
                    count_ref: f["count_ref"].as_str().unwrap_or_default().to_string(),
                    nested: f["nested"].as_str().map(|s| s.to_string()),
                });
            }
            structures.insert(name.clone(), fields);
        }
        Ok(Self { structures })
    }

    pub fn encode_structure(&self, name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
        self.encode_at(name, values)
    }

    fn encode_at(&self, name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
        let fields = self
            .structures
            .get(name)
            .ok_or_else(|| ProtocolError::new(format!("Player TDR structure invalid: {name}")))?;
        let empty = Map::new();
        let obj = values.as_object().unwrap_or(&empty);
        let mut result = Vec::new();
        for f in fields {
            if f.count_ref != "0xffffffff" {
                return Err(ProtocolError::new("Variable array unsupported in player-only encoder"));
            }
            let value = obj.get(&f.name);
            for i in 0..f.capacity {
                let item: Option<&Value> = match value {
                    Some(Value::Array(a)) => a.get(i),
                    other => other,
                };
                if f.ty == 1 {
                    let nested = f
                        .nested
                        .as_deref()
                        .ok_or_else(|| ProtocolError::new("Unhandled player TDR primitive 1"))?;
                    let child = if item.map(py_truthy).unwrap_or(false) {
                        item.unwrap().clone()
                    } else {
                        Value::Object(Map::new())
                    };
                    result.extend_from_slice(&self.encode_at(nested, &child)?);
                    continue;
                }
                if f.ty == 21 {
                    let text = match item {
                        Some(Value::String(s)) => s.as_str(),
                        Some(v) if !py_truthy(v) => "",
                        None => "",
                        _ => return Err(ProtocolError::new("Parameter must be str")),
                    };
                    let raw = gbk::encode_nul(text).map_err(ProtocolError::new)?;
                    result.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                    result.extend_from_slice(&raw);
                    continue;
                }
                let fmt = format_fmt(f.ty).ok_or_else(|| {
                    ProtocolError::new(format!("Unhandled player TDR primitive {}", f.ty))
                })?;
                if fmt_size_of(fmt) != f.size {
                    return Err(ProtocolError::new("TDR numeric size does not match encoder"));
                }
                let v = match item {
                    None | Some(Value::Null) => 0,
                    Some(Value::Bool(b)) => *b as i128,
                    Some(v) => py_int(v).ok_or_else(|| ProtocolError::new(crate::val::NOT_INT_MSG))?,
                };
                if matches!(f.ty, 11 | 12 | 15) && f.name != "Uin" {
                    let number = v.rem_euclid(1i128 << 64) as u64;
                    result.extend_from_slice(&tdr64(number));
                    continue;
                }
                if pack_int(&mut result, fmt, v).is_none() {
                    return Err(ProtocolError::new(crate::val::pack_error(fmt, v)));
                }
            }
        }
        Ok(result)
    }
}

fn fmt_size_of(fmt: char) -> usize {
    match fmt {
        'b' | 'B' => 1,
        'h' | 'H' => 2,
        'i' | 'I' => 4,
        'q' | 'Q' => 8,
        _ => 0,
    }
}
