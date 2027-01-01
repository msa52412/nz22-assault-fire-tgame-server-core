//! 对齐 Python `nz_warehouse_codec`：仓库 TDR v11 静态结构表与镜像 GID 语义。

use crate::val::{int_to_value, pack_int, py_int, tdr64, unpack_int};
use nz_wire::ProtocolError;
use serde_json::{Map, Value};

pub const SOURCE_SHA256: &str = "c7777202d48d5b15264a911c91680ead38baf352485b77f73cf35083cd7d5d43";

/// `(字段名, 类型字符或嵌套结构名, 容量, count_ref)`；与 Python `FIELDS` 顺序一致。
const FIELDS: &[(&str, &[(&str, &str, usize, Option<&str>)])] = &[
    ("C2ZN_ReqPropDecompose", &[("Uin", "Q", 1, None), ("PropCount", "H", 1, None), ("PropGIDList", "Q", 60, Some("PropCount"))]),
    ("ZN2C_ResPropDecompose", &[("Uin", "Q", 1, None), ("Result", "H", 1, None), ("OutputItemID", "i", 1, None)]),
    ("C2ZN_ReqPropCompose", &[("Uin", "Q", 1, None), ("PropIndex", "i", 1, None), ("ComposeType", "H", 1, None), ("ComposeCount", "H", 1, None)]),
    ("ZN2C_ResPropCompose", &[("Result", "H", 1, None), ("Uin", "Q", 1, None), ("PropIndex", "i", 1, None), ("ComposeCount", "H", 1, None), ("SuccCount", "H", 1, None), ("SpecialtyLevel", "H", 1, None), ("ComposeType", "H", 1, None), ("CoolDownTime", "Q", 1, None)]),
    ("C2ZN_ReqMaterialDecompose", &[("Uin", "Q", 1, None), ("MaterialCount", "H", 1, None), ("MaterialGIDList", "Q", 30, Some("MaterialCount"))]),
    ("ZN2C_ResMaterialDecompose", &[("Uin", "Q", 1, None), ("Result", "H", 1, None)]),
    ("C2ZN_ReqMaterialCompose", &[("Uin", "Q", 1, None), ("MaterialId", "i", 1, None)]),
    ("ZN2C_ResMaterialCompose", &[("Result", "H", 1, None), ("Uin", "Q", 1, None)]),
    ("C2ZN_ReqPropExchange", &[("ItemGid", "Q", 1, None), ("StackNum", "i", 1, None)]),
    ("ZN2C_ResPropExchange", &[("Result", "H", 1, None)]),
    ("C2ZN_ReqFortuneExchange", &[("FortuneKeyType", "i", 1, None), ("ItemId", "i", 1, None), ("ItemGid", "Q", 1, None), ("FortuneKeyCount", "i", 1, None), ("PredictProp", "PropInfo", 1, None)]),
    ("ZN2C_ResFortuneExchange", &[("Result", "H", 1, None), ("FortuneKeyType", "i", 1, None), ("FortuneKeyCount", "i", 1, None), ("RewardEXP", "i", 1, None), ("Count", "H", 1, None), ("Props", "PropInfo", 100, Some("Count"))]),
    ("C2ZN_ReqUseExpansionCard", &[("FortuneKeyType", "i", 1, None), ("ItemId", "i", 1, None), ("ItemGid", "Q", 1, None), ("FortuneKeyCount", "i", 1, None)]),
    ("ZN2C_ResUseExpansionCard", &[("Result", "H", 1, None), ("FortuneKeyType", "i", 1, None), ("FortuneKeyCount", "i", 1, None), ("DepositExpansionCapacity", "i", 1, None), ("DepositCapacity", "i", 1, None)]),
    ("PropInfo", &[("Uin", "Q", 1, None), ("GID", "Q", 1, None), ("ItemId", "i", 1, None), ("ResFlag", "Q", 1, None), ("StackNum", "i", 1, None), ("ObtainTime", "q", 1, None), ("Validity", "i", 1, None), ("Durability", "i", 1, None), ("DurabilityMax", "i", 1, None), ("OwnerGID", "Q", 1, None), ("Location", "b", 1, None), ("AvailbilityHour", "i", 1, None), ("UseHour", "i", 1, None), ("GainType", "B", 1, None)]),
];

fn fields_of(name: &str) -> Option<&'static [(&'static str, &'static str, usize, Option<&'static str>)]> {
    FIELDS.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

fn is_structure(kind: &str) -> bool {
    FIELDS.iter().any(|(n, _)| *n == kind)
}

fn mirrored(name: &str, key: &str) -> bool {
    matches!(
        (name, key),
        ("PropInfo", "GID")
            | ("PropInfo", "ResFlag")
            | ("PropInfo", "OwnerGID")
            | ("PropInfo", "Uin")
            | ("C2ZN_ReqPropDecompose", "PropGIDList")
            | ("C2ZN_ReqPropExchange", "ItemGid")
            | ("C2ZN_ReqFortuneExchange", "ItemGid")
            | ("C2ZN_ReqUseExpansionCard", "ItemGid")
            | ("C2ZN_ReqMaterialDecompose", "MaterialGIDList")
    )
}

fn fmt_size(kind: &str) -> Option<usize> {
    Some(match kind {
        "b" | "B" => 1,
        "h" | "H" => 2,
        "i" | "I" => 4,
        "q" | "Q" => 8,
        _ => return None,
    })
}

pub fn encode(name: &str, values: &Value) -> Result<Vec<u8>, ProtocolError> {
    if fields_of(name).is_none() || !values.is_object() {
        return Err(ProtocolError::new("Warehouse TDR structure invalid"));
    }
    let obj = values.as_object().unwrap();
    let fields = fields_of(name).unwrap();
    let known: std::collections::HashSet<&str> = fields.iter().map(|f| f.0).collect();
    if obj.keys().any(|k| !known.contains(k.as_str())) {
        return Err(ProtocolError::new("Warehouse TDR unknown fields"));
    }
    let mut out = Vec::new();
    for (key, kind, capacity, count_ref) in fields {
        let count = match count_ref {
            Some(cref) => match obj.get(*cref).and_then(py_int) {
                Some(c) => c,
                None => return Err(ProtocolError::new("Warehouse TDR array bound")),
            },
            None => 1,
        };
        if count < 0 || count > *capacity as i128 {
            return Err(ProtocolError::new("Warehouse TDR array bound"));
        }
        let count = count as usize;
        let value = obj.get(*key);
        let arr: Vec<Value> = if count_ref.is_some() {
            match value {
                None => Vec::new(),
                Some(Value::Array(a)) => a.clone(),
                _ => return Err(ProtocolError::new("Warehouse TDR count mismatch")),
            }
        } else {
            let default = if is_structure(kind) {
                Value::Object(Map::new())
            } else {
                Value::from(0)
            };
            vec![value.cloned().unwrap_or(default)]
        };
        if count_ref.is_some() && arr.len() != count {
            return Err(ProtocolError::new("Warehouse TDR count mismatch"));
        }
        for item in &arr {
            if is_structure(kind) {
                out.extend(encode(kind, item)?);
                continue;
            }
            let v = match item {
                Value::Bool(_) => None,
                _ => py_int(item),
            }
            .ok_or_else(|| ProtocolError::new("Warehouse TDR scalar requires integer"))?;
            if mirrored(name, key) && !(name == "PropInfo" && *key == "OwnerGID" && v == 1) {
                if !(0..=(u64::MAX as i128)).contains(&v) {
                    return Err(ProtocolError::new("Warehouse GID outside u64"));
                }
                out.extend_from_slice(&tdr64(v as u64));
                continue;
            }
            pack_int(&mut out, kind.chars().next().unwrap(), v)
                .ok_or_else(|| ProtocolError::new("Warehouse scalar outside wire bounds"))?;
        }
    }
    Ok(out)
}

pub fn decode(name: &str, data: &[u8]) -> Result<Value, ProtocolError> {
    let fields = fields_of(name).ok_or_else(|| ProtocolError::new("Warehouse TDR structure invalid"))?;
    let (value, pos) = decode_at(name, fields, data, 0)?;
    if pos != data.len() {
        return Err(ProtocolError::new("Warehouse TDR trailing bytes"));
    }
    Ok(value)
}

fn decode_at(
    name: &str,
    fields: &'static [(&'static str, &'static str, usize, Option<&'static str>)],
    data: &[u8],
    mut pos: usize,
) -> Result<(Value, usize), ProtocolError> {
    let mut result = Map::new();
    for (key, kind, capacity, count_ref) in fields {
        let count = match count_ref {
            Some(cref) => result.get(*cref).and_then(py_int).unwrap_or(-1),
            None => 1,
        };
        if count < 0 || count > *capacity as i128 {
            return Err(ProtocolError::new("Warehouse TDR array bound"));
        }
        let mut arr = Vec::new();
        for _ in 0..count {
            let value = if is_structure(kind) {
                let nested_fields = fields_of(kind).unwrap();
                let (v, next) = decode_at(kind, nested_fields, data, pos)?;
                pos = next;
                v
            } else {
                let size = fmt_size(kind).ok_or_else(|| ProtocolError::new("Warehouse TDR structure invalid"))?;
                if pos + size > data.len() {
                    return Err(ProtocolError::new("Warehouse TDR truncated"));
                }
                let raw = &data[pos..pos + size];
                pos += size;
                if mirrored(name, key) {
                    if name == "PropInfo" && *key == "OwnerGID" && raw == 1u64.to_be_bytes() {
                        Value::from(1)
                    } else {
                        let low = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
                        let high = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as u64;
                        Value::from(low | (high << 32))
                    }
                } else {
                    let v = unpack_int(kind.chars().next().unwrap(), raw)
                        .ok_or_else(|| ProtocolError::new("Warehouse TDR truncated"))?;
                    int_to_value(v)
                }
            };
            arr.push(value);
        }
        let value = if count_ref.is_some() {
            Value::Array(arr)
        } else {
            arr.pop().unwrap_or(Value::Null)
        };
        result.insert((*key).to_string(), value);
    }
    Ok((Value::Object(result), pos))
}

/// 供测试/服务层使用的结构名校验。
pub fn has_structure(name: &str) -> bool {
    fields_of(name).is_some()
}

/// 结构名列表（按 Python dict 声明顺序）。
pub fn structure_names() -> Vec<&'static str> {
    FIELDS.iter().map(|(n, _)| *n).collect()
}


