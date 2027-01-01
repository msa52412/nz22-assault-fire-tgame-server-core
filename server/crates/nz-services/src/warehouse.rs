//! 对齐 `nz_warehouse.WarehouseService`：7 类仓库操作的编解码、失败结果族与事务投递。

use crate::packets::{balance_notification, prop_updates, zone_packet, ZONE_MAGIC};
use crate::{proto_err, ServiceError};
use nz_store::shop::row_json_to_item;
use nz_store::warehouse::WarehouseOutcome;
use nz_store::{Store, StoreError};
use nz_tdr::warehouse;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{Map, Value};

fn contract(command: u16) -> Option<(&'static str, &'static str, &'static str, u16)> {
    match command {
        62466 => Some(("decompose", "C2ZN_ReqPropDecompose", "ZN2C_ResPropDecompose", 62467)),
        62468 => Some(("compose", "C2ZN_ReqPropCompose", "ZN2C_ResPropCompose", 62469)),
        62470 => Some(("material_decompose", "C2ZN_ReqMaterialDecompose", "ZN2C_ResMaterialDecompose", 62471)),
        62472 => Some(("material_compose", "C2ZN_ReqMaterialCompose", "ZN2C_ResMaterialCompose", 62473)),
        41841 => Some(("gift", "C2ZN_ReqPropExchange", "ZN2C_ResPropExchange", 41842)),
        41845 => Some(("chest", "C2ZN_ReqFortuneExchange", "ZN2C_ResFortuneExchange", 41846)),
        16982 => Some(("expansion", "C2ZN_ReqUseExpansionCard", "ZN2C_ResUseExpansionCard", 16983)),
        _ => None,
    }
}

pub const COMMANDS: [u16; 7] = [62466, 62468, 62470, 62472, 41841, 41845, 16982];

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

fn failure_result(kind: &str, error: &nz_domain::warehouse_rules::WarehouseError) -> i64 {
    if let Some(r) = error.result {
        return r;
    }
    if kind == "decompose" || kind == "material_decompose" {
        if matches!(error.code, "disabled" | "rule_missing") {
            return 9874;
        }
        if matches!(error.code, "missing_prop" | "equipped_prop" | "expired_prop" | "has_children") {
            return if kind == "decompose" { 9863 } else { 9881 };
        }
        if error.code == "insufficient_input" {
            return 9862;
        }
        return 9857;
    }
    if kind == "compose" || kind == "material_compose" {
        if matches!(error.code, "disabled" | "rule_missing") {
            return 9875;
        }
        if matches!(error.code, "insufficient_input" | "missing_prop") {
            return 9862;
        }
        return 9857;
    }
    if kind == "expansion" {
        return if error.code == "capacity_limit" { 1803 } else { 1802 };
    }
    if matches!(error.code, "missing_prop" | "rule_missing" | "disabled") {
        return 1795;
    }
    if error.code == "insufficient_input" {
        return 1799;
    }
    1794
}

fn response_values(kind: &str, req: &Value, uin: i64, result: i64, outcome: Option<&WarehouseOutcome>) -> Value {
    let mut values = Map::new();
    values.insert("Result".into(), Value::from(result));
    let get = |k: &str| req.get(k).cloned().unwrap_or(Value::from(0));
    match kind {
        "decompose" => {
            values.insert("Uin".into(), Value::from(uin));
            values.insert(
                "OutputItemID".into(),
                outcome.and_then(|o| o.output_item_id).map(Value::from).unwrap_or(Value::from(0)),
            );
        }
        "compose" => {
            values.insert("Uin".into(), Value::from(uin));
            values.insert("PropIndex".into(), get("PropIndex"));
            values.insert("ComposeCount".into(), get("ComposeCount"));
            values.insert(
                "SuccCount".into(),
                outcome.and_then(|o| o.succ_count).map(Value::from).unwrap_or(Value::from(0)),
            );
            values.insert(
                "SpecialtyLevel".into(),
                outcome.and_then(|o| o.proficiency).map(Value::from).unwrap_or(Value::from(0)),
            );
            values.insert("ComposeType".into(), get("ComposeType"));
            values.insert(
                "CoolDownTime".into(),
                outcome.and_then(|o| o.cooldown_time).map(Value::from).unwrap_or(Value::from(0)),
            );
        }
        "material_decompose" | "material_compose" => {
            values.insert("Uin".into(), Value::from(uin));
        }
        "chest" => {
            values.insert("FortuneKeyType".into(), get("FortuneKeyType"));
            values.insert(
                "FortuneKeyCount".into(),
                if outcome.is_some() { get("FortuneKeyCount") } else { Value::from(0) },
            );
            values.insert("RewardEXP".into(), Value::from(0));
            values.insert("Count".into(), Value::from(0));
            values.insert("Props".into(), Value::Array(Vec::new()));
        }
        "expansion" => {
            values.insert("FortuneKeyType".into(), get("FortuneKeyType"));
            values.insert(
                "FortuneKeyCount".into(),
                if outcome.is_some() { get("FortuneKeyCount") } else { Value::from(0) },
            );
            values.insert(
                "DepositExpansionCapacity".into(),
                outcome.and_then(|o| o.extra_capacity).map(Value::from).unwrap_or(Value::from(0)),
            );
            values.insert(
                "DepositCapacity".into(),
                outcome.and_then(|o| o.extra_capacity).map(Value::from).unwrap_or(Value::from(0)),
            );
        }
        _ => {}
    }
    Value::Object(values)
}

/// 对齐 `WarehouseService`；构造时校验会话标识非空（其余身份校验在仓储事务内）。
pub struct WarehouseService {
    store: std::sync::Arc<Store>,
    session_id: String,
}

impl WarehouseService {
    pub fn new(store: std::sync::Arc<Store>, session_id: impl Into<String>) -> Result<Self, StoreError> {
        let session_id = session_id.into();
        if session_id.is_empty() {
            return Err(StoreError::Login("仓库服务需要已认证登录会话".into()));
        }
        Ok(Self { store, session_id })
    }

    pub fn handle(
        &self,
        request: &AppPacket,
        account: &str,
        uin: i64,
        request_id: Option<&str>,
    ) -> Result<Option<Vec<AppPacket>>, ServiceError> {
        let (kind, req_name, res_name, res_command) = match contract(request.command) {
            Some(c) => c,
            None => return Ok(None),
        };
        if request.magic != ZONE_MAGIC || !request.extra_header.is_empty() {
            return Err(ServiceError::Protocol(proto("Warehouse application header invalid")));
        }
        let req = warehouse::decode(req_name, &request.body)?;
        let req_for_prepare = req.clone();
        let prepare = move |outcome: &WarehouseOutcome| -> Result<Vec<Vec<u8>>, StoreError> {
            let now = nz_store::now() as i64;
            let mut packets = prop_updates(uin, &outcome.updates, outcome.reason, now)?;
            if outcome.cost.nzx != 0 || outcome.cost.gp != 0 || outcome.cost.mp != 0 {
                let p = balance_notification(outcome.wallet.nzx, outcome.wallet.gp, outcome.wallet.mp)
                    .map_err(proto_err)?;
                packets.push(p);
            }
            let values = response_values(kind, &req_for_prepare, uin, outcome.result, Some(outcome));
            let body = if kind == "chest" {
                let rows = &outcome.reward_rows;
                if rows.len() > 100 {
                    return Err(proto_err(proto("Warehouse reward array bound")));
                }
                let mut body = Vec::new();
                body.extend_from_slice(&(outcome.result as u16).to_be_bytes());
                body.extend_from_slice(&(req_for_prepare["FortuneKeyType"].as_i64().unwrap_or(0) as i32).to_be_bytes());
                body.extend_from_slice(&(req_for_prepare["FortuneKeyCount"].as_i64().unwrap_or(0) as i32).to_be_bytes());
                body.extend_from_slice(&0i32.to_be_bytes());
                body.extend_from_slice(&(rows.len() as u16).to_be_bytes());
                for row in rows {
                    let item = row_json_to_item(row)
                        .ok_or_else(|| StoreError::Db("reward row invalid".into()))?;
                    body.extend_from_slice(&nz_tdr::prop::encode_prop(uin as u64, &item.wire_item(), now));
                }
                body
            } else {
                warehouse::encode(res_name, &values).map_err(proto_err)?
            };
            packets.push(zone_packet(res_command, body));
            let mut out = Vec::with_capacity(packets.len());
            for p in packets {
                out.push(p.encode().map_err(proto_err)?);
            }
            Ok(out)
        };
        let rid_value = request_id.map(Value::from);
        match self
            .store
            .warehouse_operate(&self.session_id, account, uin, kind, &req, prepare, rid_value.as_ref())
        {
            Ok(raw_packets) => {
                let mut packets = Vec::with_capacity(raw_packets.len());
                for bytes in raw_packets {
                    packets.push(AppPacket::decode(&bytes)?);
                }
                Ok(Some(packets))
            }
            Err(StoreError::Warehouse(exc)) => {
                let result = failure_result(kind, &exc);
                let values = response_values(kind, &req, uin, result, None);
                let body = warehouse::encode(res_name, &values)?;
                Ok(Some(vec![zone_packet(res_command, body)]))
            }
            Err(e) => Err(ServiceError::Store(e)),
        }
    }
}
