//! 对齐 `nz_localmatch`：本地地图目录校验 + 启动意图（不连接真实 DS、不合成 DS）。

use serde_json::{Map, Value};
use std::path::Path;

const MAPS_JSON: &str = include_str!("../../../data/nz_local_maps.json");

fn maps() -> Vec<Value> {
    serde_json::from_str::<Value>(MAPS_JSON)
        .ok()
        .and_then(|v| v["maps"].as_array().cloned())
        .unwrap_or_default()
}

fn py_repr_value(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
        _ => nz_tdr::canonical::dumps_python_default(v).unwrap_or_default(),
    }
}

fn as_int(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0)
}

/// 返回 `LocalMatchIntent` 字段对象（顺序与 dataclass 字段一致）。
pub fn build_start_intent(
    settings: &Value,
    uin: i64,
    room_id: i64,
    client_root: &Path,
) -> Result<Value, String> {
    let mode_id = as_int(settings.get("ModeId"));
    let map_id = as_int(settings.get("MapId"));
    let map = maps()
        .into_iter()
        .find(|m| m["mode_id"].as_i64() == Some(mode_id) && m["map_id"].as_i64() == Some(map_id))
        .ok_or_else(|| format!("No audited local map for mode/map ({}, {})", mode_id, map_id))?;
    let map_id = map["map_id"].as_i64().unwrap_or(map_id);
    let submodes: Vec<i64> = map["submodes"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_i64).collect())
        .unwrap_or_default();
    let submode_value = settings.get("SubModeId").cloned().unwrap_or(Value::from(0));
    let submode = match submode_value.as_i64() {
        Some(v) if v == 0 || submodes.contains(&v) => v,
        _ => {
            return Err(format!(
                "Invalid submode {} for map{}",
                py_repr_value(&submode_value),
                map_id
            ))
        }
    };
    let submode = if submode == 0 {
        match submodes.first() {
            Some(first) => *first,
            None => return Err(format!("Invalid submode 0 for map{}", map_id)),
        }
    } else {
        submode
    };
    let supplied = settings.get("MapString").and_then(Value::as_str).unwrap_or("");
    let package = map["package"].as_str().unwrap_or("");
    if !supplied.is_empty() && supplied.to_lowercase() != package.to_lowercase() {
        return Err(format!("Room MapString disagrees with map{}: {}", map_id, supplied));
    }
    let relative = map["relative_resource"].as_str().unwrap_or("");
    let resource_path = client_root.join(relative);
    if !resource_path.is_file() {
        return Err(format!("Local map resource absent: {}", resource_path.to_string_lossy()));
    }
    let resolved = std::fs::canonicalize(&resource_path).unwrap_or(resource_path);
    let resolved_str = resolved.to_string_lossy().to_string();
    let resource = resolved_str.strip_prefix(r"\\?\").unwrap_or(&resolved_str).to_string();
    let game_class = map["game_class"].as_str().unwrap_or("");
    let flags = as_int(settings.get("Flags"));
    let mut m = Map::new();
    m.insert("room_id".into(), Value::from(room_id));
    m.insert("uin".into(), Value::from(uin));
    m.insert("mode_id".into(), Value::from(map["mode_id"].as_i64().unwrap_or(mode_id)));
    m.insert("map_id".into(), Value::from(map_id));
    m.insert("submode_id".into(), Value::from(submode));
    m.insert("settings_flags".into(), Value::from(flags));
    m.insert("map_name".into(), map["display_name"].clone());
    m.insert("map_package".into(), map["package"].clone());
    m.insert("game_class".into(), map["game_class"].clone());
    m.insert("resource".into(), Value::from(resource));
    m.insert("console_command".into(), Value::from(format!("open {}?Game={}", package, game_class)));
    m.insert("authority_kind".into(), Value::from("ue3_local_authority_candidate"));
    m.insert("distinct_from_real_ds".into(), Value::Bool(true));
    m.insert("real_ds_allocated".into(), Value::Bool(false));
    m.insert("account_inventory_context".into(), Value::from("existing_client_process"));
    m.insert("ai_verified".into(), Value::Bool(false));
    m.insert("travel_verified".into(), Value::Bool(false));
    Ok(Value::Object(m))
}
