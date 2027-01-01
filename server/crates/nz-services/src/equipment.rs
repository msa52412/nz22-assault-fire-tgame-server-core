//! 对齐 `nz_equipment`：固定标量装备 TDR 编解码 + `EquipmentService`。

use crate::packets::zone_packet;
use crate::ServiceError;
use nz_domain::equipment::{BAD_GID, BAD_PARAM, TAKE_OFF, TYPE_MISMATCH};
use nz_store::{Store, StoreError};
use nz_tdr::val::tdr64;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const SCHEMA_JSON: &str = include_str!("../../../data/equip_schema.json");
pub const REQ_PROP_OPERATION: u16 = 40968;
pub const RES_PROP_OPERATION: u16 = 40969;
pub const NTF_PROP_OPERATION: u16 = 40971;
pub const SUCCESS: i64 = 33024;

#[derive(Debug, Clone)]
struct Field {
    name: String,
    ty: i64,
    size: usize,
}

#[derive(Debug, Clone)]
pub struct EquipmentCodec {
    structures: HashMap<String, Vec<Field>>,
}

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

impl EquipmentCodec {
    pub fn embedded() -> &'static EquipmentCodec {
        static CODEC: OnceLock<EquipmentCodec> = OnceLock::new();
        CODEC.get_or_init(|| Self::from_schema_json(SCHEMA_JSON).expect("equip schema"))
    }

    pub fn from_schema_json(text: &str) -> Result<Self, ProtocolError> {
        let doc: Value = serde_json::from_str(text).map_err(|e| proto(e.to_string()))?;
        let map = doc["structures"].as_object().ok_or_else(|| proto("equipment schema missing structures"))?;
        let mut structures = HashMap::new();
        for (name, def) in map {
            // 对齐 Python：仅在实际编解码某结构时拒绝非固定标量字段（惰性校验）。
            let arr = match def["fields"].as_array() {
                Some(a) => a,
                None => continue,
            };
            let mut fields = Vec::with_capacity(arr.len());
            let mut fixed = true;
            for f in arr {
                if f["capacity"].as_u64() != Some(1)
                    || f["nested"].as_str().map(|s| !s.is_empty()).unwrap_or(false)
                    || f["count_ref"].as_str().map(|s| !s.is_empty()).unwrap_or(false)
                {
                    fixed = false;
                    break;
                }
                fields.push(Field {
                    name: f["name"].as_str().unwrap_or_default().to_string(),
                    ty: f["type"].as_i64().unwrap_or(0),
                    size: f["size"].as_u64().unwrap_or(0) as usize,
                });
            }
            if fixed {
                structures.insert(name.clone(), fields);
            }
        }
        Ok(Self { structures })
    }

    fn fields(&self, name: &str) -> Result<&Vec<Field>, ProtocolError> {
        self.structures.get(name).ok_or_else(|| proto("Equipment codec requires fixed scalar fields"))
    }

    pub fn decode(&self, name: &str, data: &[u8]) -> Result<Value, ProtocolError> {
        let fields = self.fields(name)?;
        let mut result = Map::new();
        let mut pos = 0usize;
        for f in fields {
            let end = pos + f.size;
            if end > data.len() {
                return Err(proto("Equipment TDR truncated"));
            }
            let raw = &data[pos..end];
            let value: Value = if f.ty == 12 {
                if f.name == "TargetGID" && raw == 1u64.to_be_bytes() {
                    Value::from(1)
                } else {
                    let low = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
                    let high = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
                    Value::from((high << 32) | low)
                }
            } else {
                match f.ty {
                    2 => Value::from(raw[0] as i8),
                    3 => Value::from(raw[0]),
                    5 => Value::from(i16::from_be_bytes([raw[0], raw[1]])),
                    6 => Value::from(u16::from_be_bytes([raw[0], raw[1]])),
                    7 => Value::from(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
                    8 => Value::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
                    11 => Value::from(i64::from_be_bytes([
                        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    ])),
                    _ => return Err(proto("Unsupported equipment TDR field")),
                }
            };
            result.insert(f.name.clone(), value);
            pos = end;
        }
        if pos != data.len() {
            return Err(proto("Equipment TDR trailing bytes"));
        }
        Ok(Value::Object(result))
    }

    pub fn encode(&self, name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
        let fields = self.fields(name)?;
        let empty = Map::new();
        let obj = values.as_object().unwrap_or(&empty);
        let mut out = Vec::new();
        for f in fields {
            let value = match obj.get(&f.name) {
                None | Some(Value::Null) => 0i128,
                Some(Value::Number(n)) => {
                    if let Some(i) = n.as_i64() {
                        i as i128
                    } else if let Some(u) = n.as_u64() {
                        u as i128
                    } else {
                        return Err(proto("Equipment field must be integer"));
                    }
                }
                Some(_) => return Err(proto("Equipment field must be integer")),
            };
            if f.ty == 12 {
                if !(0..=u64::MAX as i128).contains(&value) {
                    return Err(proto("Equipment GID outside u64"));
                }
                let number = value as u64;
                if f.name == "TargetGID" {
                    out.extend_from_slice(&if number == 1 { 1u64.to_be_bytes() } else { tdr64(number) });
                } else {
                    out.extend_from_slice(&tdr64(number));
                }
                continue;
            }
            let ok = match f.ty {
                2 => {
                    if (-128..=127).contains(&value) {
                        out.push((value as i8) as u8);
                        true
                    } else {
                        false
                    }
                }
                3 => {
                    if (0..=255).contains(&value) {
                        out.push(value as u8);
                        true
                    } else {
                        false
                    }
                }
                5 => {
                    if (-32768..=32767).contains(&value) {
                        out.extend_from_slice(&(value as i16).to_be_bytes());
                        true
                    } else {
                        false
                    }
                }
                6 => {
                    if (0..=65535).contains(&value) {
                        out.extend_from_slice(&(value as u16).to_be_bytes());
                        true
                    } else {
                        false
                    }
                }
                7 => {
                    if (i32::MIN as i128..=i32::MAX as i128).contains(&value) {
                        out.extend_from_slice(&(value as i32).to_be_bytes());
                        true
                    } else {
                        false
                    }
                }
                8 => {
                    if (0..=u32::MAX as i128).contains(&value) {
                        out.extend_from_slice(&(value as u32).to_be_bytes());
                        true
                    } else {
                        false
                    }
                }
                11 => {
                    if (i64::MIN as i128..=i64::MAX as i128).contains(&value) {
                        out.extend_from_slice(&(value as i64).to_be_bytes());
                        true
                    } else {
                        false
                    }
                }
                _ => return Err(proto("Unsupported equipment TDR field")),
            };
            if !ok {
                return Err(proto("Equipment field outside TDR bounds"));
            }
        }
        Ok(out)
    }

    pub fn response(&self, values: &Value, result: i64) -> Result<AppPacket, ProtocolError> {
        let mut obj = values.as_object().cloned().unwrap_or_default();
        obj.insert("Result".into(), Value::from(result));
        let body = self.encode("ZN2C_ResPropOperation", &Value::Object(obj))?;
        Ok(zone_packet(RES_PROP_OPERATION, body))
    }

    pub fn notification(&self, operation: i64, subject_gid: i64, target_gid: i64, location: i64) -> Result<AppPacket, ProtocolError> {
        let mut obj = Map::new();
        obj.insert("Operation".into(), Value::from(operation));
        obj.insert("SubjectGID".into(), Value::from(subject_gid));
        obj.insert("TargetGID".into(), Value::from(target_gid));
        obj.insert("Location".into(), Value::from(location));
        let body = self.encode("ZN2C_NtfPropOperation", &Value::Object(obj))?;
        Ok(zone_packet(NTF_PROP_OPERATION, body))
    }

    /// 对齐 `EquipmentService.handle`；仅当命令为 40968 时返回 Some。
    pub fn handle(&self, store: &Store, account: &str, packet: &AppPacket) -> Result<Option<Vec<AppPacket>>, ServiceError> {
        if packet.command != REQ_PROP_OPERATION {
            return Ok(None);
        }
        if packet.magic != crate::packets::ZONE_MAGIC || !packet.extra_header.is_empty() {
            return Err(ServiceError::Protocol(proto("Equipment application header invalid")));
        }
        let values = self.decode("C2ZN_ReqPropOperation", &packet.body)?;
        let get = |k: &str| -> i128 {
            match values.get(k) {
                Some(Value::Number(n)) => n.as_i64().map(|v| v as i128).or_else(|| n.as_u64().map(|v| v as i128)).unwrap_or(0),
                _ => 0,
            }
        };
        let to_i64 = |v: i128| -> i64 {
            if v > i64::MAX as i128 {
                i64::MAX
            } else if v < i64::MIN as i128 {
                i64::MIN
            } else {
                v as i64
            }
        };
        let operation = to_i64(get("Operation"));
        let subject = to_i64(get("SubjectGID"));
        let target = to_i64(get("TargetGID"));
        let location = to_i64(get("Location"));
        match store.apply_prop_operation(account, operation, subject, target, location) {
            Ok(outcome) => {
                let mut packets = Vec::new();
                for item in &outcome.changed_items {
                    if item.item.gid != subject {
                        packets.push(self.notification(TAKE_OFF, item.item.gid, 0, item.item.location)?);
                    }
                }
                let mut req_obj = values.as_object().cloned().unwrap_or_default();
                req_obj.insert("TargetGID".into(), Value::from(outcome.target_gid));
                req_obj.insert("Location".into(), Value::from(outcome.location));
                packets.push(self.response(&Value::Object(req_obj), SUCCESS)?);
                Ok(Some(packets))
            }
            Err(StoreError::Equipment(exc)) => Ok(Some(vec![self.response(&values, exc.result)?])),
            Err(e) => Err(ServiceError::Store(e)),
        }
    }
}

#[allow(dead_code)]
fn _consts() {
    let _ = (BAD_GID, BAD_PARAM, TAKE_OFF, TYPE_MISMATCH);
}
