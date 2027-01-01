//! 对齐 `nz_events_native`：原生碎片兑换（FA08/FA0A/FA0C/FA0E/FA16）服务适配。

use crate::packets::{balance_notification, prop_updates, zone_packet, ZONE_MAGIC};
use crate::{proto_err, ServiceError};
use nz_store::{Store, StoreError};
use nz_tdr::events::EventsCodec;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{Map, Value};
use std::collections::HashMap;

const SCHEMA_JSON: &str = include_str!("../../../data/events_audit/events_wire_schema.json");

pub const PAGE: u16 = 14208;
pub const REQ_IDS: u16 = 64010;
pub const REQ_DRAW: u16 = 64012;
pub const REQ_CONFIRM: u16 = 64014;
pub const REQ_POOL: u16 = 64022;
pub const COMMANDS: [u16; 5] = [PAGE, REQ_IDS, REQ_DRAW, REQ_CONFIRM, REQ_POOL];
const USE_COMPONENT: i64 = 40;

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

fn codec() -> &'static EventsCodec {
    static CODEC: std::sync::OnceLock<EventsCodec> = std::sync::OnceLock::new();
    CODEC.get_or_init(|| EventsCodec::from_schema_json(SCHEMA_JSON).expect("events wire schema"))
}

pub fn u64_modes() -> HashMap<String, String> {
    let mut modes = HashMap::new();
    modes.insert("ExchangePropPoolInfo.BeginTime".to_string(), "network".to_string());
    modes.insert("ExchangePropPoolInfo.EndTime".to_string(), "network".to_string());
    modes
}

fn req_structure(command: u16) -> Option<&'static str> {
    Some(match command {
        PAGE => "C2ZN_NtfFragmentPageOperate",
        REQ_IDS => "C2ZN_ReqLotteryExchangePropIds",
        REQ_DRAW => "C2ZN_ReqLotteryExchangeRand",
        REQ_CONFIRM => "C2ZN_ReqLotteryExchangeRandConfirm",
        REQ_POOL => "C2ZN_ReqLotteryExchangePropPool",
        _ => return None,
    })
}

fn resp_contract(command: u16) -> Option<(u16, &'static str)> {
    Some(match command {
        REQ_IDS => (64011, "ZN2C_ResLotteryExchangePropIds"),
        REQ_DRAW => (64013, "ZN2C_ResLotteryExchangeRand"),
        REQ_CONFIRM => (64015, "ZN2C_ResLotteryExchangeRandConfirm"),
        REQ_POOL => (64023, "ZN2C_ResLotteryExchangePropPool"),
        _ => return None,
    })
}

fn empty_pool(fragment_id: Value) -> Value {
    let mut m = Map::new();
    m.insert("FragmentId".into(), fragment_id);
    m.insert("PropCount".into(), Value::from(0));
    m.insert("PropInfos".into(), Value::Array(Vec::new()));
    m.insert("CommodityId".into(), Value::from(0));
    m.insert("ResetTime".into(), Value::from(""));
    m.insert("ExchangeId".into(), Value::from(0));
    m.insert("BeginTime".into(), Value::from(0));
    m.insert("EndTime".into(), Value::from(0));
    Value::Object(m)
}

/// 对齐 `nz_events_native.encode_result(outcome, u64_modes=...)`。
pub fn encode_result(outcome: &Value, now: i64) -> Result<Vec<AppPacket>, ProtocolError> {
    let command = outcome["command"].as_i64().unwrap_or(0) as u16;
    let req = &outcome["request"];
    let result = outcome["result"].as_i64().unwrap_or(0);
    if command == PAGE {
        return Ok(Vec::new());
    }
    let mut pairs: Vec<(i64, Value)> = Vec::new();
    for pair in outcome["prop_updates"].as_array().cloned().unwrap_or_default() {
        if let Some(arr) = pair.as_array() {
            if arr.len() == 2 {
                pairs.push((arr[0].as_i64().unwrap_or(0), arr[1].clone()));
            }
        }
    }
    let uin = outcome["uin"].as_i64().unwrap_or(0);
    let mut packets = prop_updates(uin, &pairs, USE_COMPONENT, now).map_err(|e| proto(e.to_string()))?;
    if let Some(wallet) = outcome.get("wallet").filter(|w| !w.is_null()) {
        packets.push(balance_notification(
            wallet["nzx"].as_i64().unwrap_or(0),
            wallet["gp"].as_i64().unwrap_or(0),
            wallet["mp"].as_i64().unwrap_or(0),
        )?);
    }
    let fragment_id = req.get("FragmentId").cloned().unwrap_or(Value::from(0));
    let values = match command {
        REQ_POOL => {
            let mut m = Map::new();
            m.insert("Result".into(), Value::from(result));
            let data = outcome
                .get("pool")
                .filter(|p| !p.is_null() && !p.as_object().map(|o| o.is_empty()).unwrap_or(true))
                .cloned()
                .unwrap_or_else(|| empty_pool(fragment_id));
            m.insert("Data".into(), data);
            Value::Object(m)
        }
        REQ_IDS => {
            let prop_ids = outcome
                .get("prop_ids")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut m = Map::new();
            m.insert("Result".into(), Value::from(result));
            m.insert("FragmentId".into(), fragment_id);
            m.insert("PropCount".into(), Value::from(prop_ids.len() as u64));
            m.insert("PropIds".into(), Value::Array(prop_ids));
            m.insert(
                "VoucherCount".into(),
                outcome.get("fragment_cost").cloned().unwrap_or(Value::from(0)),
            );
            m.insert(
                "ResetTime".into(),
                outcome.get("reset_time").cloned().unwrap_or(Value::from("")),
            );
            Value::Object(m)
        }
        REQ_DRAW => {
            let mut extra = Map::new();
            extra.insert("RewardPropId".into(), Value::from(0));
            extra.insert("RewardPropNum".into(), Value::from(0));
            extra.insert("RewardPropTime".into(), Value::from(0));
            let mut m = Map::new();
            m.insert("Result".into(), Value::from(result));
            m.insert("FragmentId".into(), fragment_id);
            m.insert("PropId".into(), outcome.get("prop_id").cloned().unwrap_or(Value::from(0)));
            m.insert("Compensate".into(), Value::from(0));
            m.insert("ReturnConsume".into(), Value::from(0));
            m.insert("Flag".into(), Value::from(0));
            m.insert("RandExtraReward".into(), Value::Object(extra));
            Value::Object(m)
        }
        REQ_CONFIRM => {
            let mut m = Map::new();
            m.insert("Result".into(), Value::from(result));
            m.insert("FragmentId".into(), fragment_id);
            m.insert("PropId".into(), req.get("PropId").cloned().unwrap_or(Value::from(0)));
            Value::Object(m)
        }
        _ => return Err(proto("Unsupported native event response")),
    };
    let (response_command, name) = resp_contract(command).ok_or_else(|| proto("Unsupported native event response"))?;
    let modes = u64_modes();
    let body = codec().encode(name, &values, Some(&modes))?;
    packets.push(zone_packet(response_command, body));
    for p in &packets {
        p.encode()?;
    }
    Ok(packets)
}

/// 对齐 `EventsNativeService.handle`；仅当命令属于 COMMANDS 时返回 Some。
pub fn handle(
    store: &Store,
    packet: &AppPacket,
    session_id: &str,
    request_id: &str,
) -> Result<Option<Vec<AppPacket>>, ServiceError> {
    let req_name = match req_structure(packet.command) {
        Some(n) => n,
        None => return Ok(None),
    };
    if packet.magic != ZONE_MAGIC || !packet.extra_header.is_empty() {
        return Err(ServiceError::Protocol(proto(
            "Native events application header requires exact zone magic and no extension",
        )));
    }
    let modes = u64_modes();
    let request = codec().decode(req_name, &packet.body, Some(&modes))?;
    let command = packet.command;
    let prepare = move |outcome: &Value| -> Result<Value, StoreError> {
        let now = nz_store::now() as i64;
        let packets = encode_result(outcome, now).map_err(proto_err)?;
        let mut hexes = Vec::with_capacity(packets.len());
        for p in &packets {
            let encoded = p.encode().map_err(proto_err)?;
            hexes.push(Value::from(nz_domain::hex::hex_lower(&encoded)));
        }
        Ok(Value::Array(hexes))
    };
    let response = store.native_events_request(session_id, command, &request, &Value::from(request_id), prepare)?;
    let mut packets = Vec::new();
    if let Some(arr) = response["delivery"].as_array() {
        for raw in arr {
            let text = raw.as_str().unwrap_or("");
            let bytes = nz_domain::hex::hex_decode(text).ok_or_else(|| proto("native delivery hex invalid"))?;
            packets.push(AppPacket::decode(&bytes)?);
        }
    }
    Ok(Some(packets))
}
