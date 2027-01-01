//! 对齐 `nz_shop.ShopService`：A505/A506、A509/A50A、A50B/A50C、A167/A168 与推荐查询。

use crate::packets::{balance_notification, prop_updates, zone_packet, ZONE_MAGIC};
use crate::{proto_err, ServiceError};
use nz_store::shop::ShopOutcome;
use nz_store::{Store, StoreError};
use nz_tdr::shop::ShopCodec;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{Map, Value};

pub const REQ_BUY: u16 = 42245;
pub const REQ_ADD_PERIOD: u16 = 42249;
pub const REQ_REPAIR: u16 = 42251;
pub const REQ_DELETE: u16 = 41319;
pub const REQ_RECOMMEND: u16 = 13313;
pub const NTF_RECOMMEND_PRESENT: u16 = 13315;
pub const COMMANDS: [u16; 6] = [REQ_BUY, REQ_ADD_PERIOD, REQ_REPAIR, REQ_DELETE, REQ_RECOMMEND, NTF_RECOMMEND_PRESENT];

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

fn contract(command: u16) -> Option<(&'static str, &'static str, &'static str, u16)> {
    match command {
        REQ_BUY => Some(("buy", "C2ZN_ReqBuyCommodity", "ZN2C_ResBuyCommodity", 42246)),
        REQ_ADD_PERIOD => Some(("add_period", "C2ZN_ReqPropAddAvaildPeriod", "ZN2C_ResPropAddAvaildPeriod", 42250)),
        REQ_REPAIR => Some(("repair", "C2ZN_ReqPropRenew", "ZN2C_ResPropRenew", 42252)),
        REQ_DELETE => Some(("delete", "C2ZN_ReqDelDepotProp", "ZN2C_ResDelDepotProp", 41320)),
        _ => None,
    }
}

fn response_values(
    command: u16,
    req: &Value,
    result: i64,
    wallet: Option<&nz_store::shop::Wallet>,
    cost: Option<&nz_store::shop::Wallet>,
    outcome: Option<&ShopOutcome>,
) -> Value {
    let zero = nz_store::shop::Wallet::zero();
    let wallet = wallet.unwrap_or(&zero);
    let cost = cost.unwrap_or(&zero);
    let mut values = Map::new();
    values.insert("Result".into(), Value::from(result));
    values.insert("TPBalance".into(), Value::from(wallet.nzx));
    values.insert("ConsumeTP".into(), Value::from(cost.nzx));
    values.insert("ConsumeGP".into(), Value::from(cost.gp));
    values.insert("ConsumeMP".into(), Value::from(cost.mp));
    let get = |k: &str| req.get(k).cloned().unwrap_or(Value::from(0));
    match command {
        REQ_BUY => {
            let goods = outcome.map(|o| o.goods.clone()).unwrap_or_default();
            values.insert("BuyType".into(), get("BuyType"));
            values.insert("PayType".into(), get("PayType"));
            values.insert("ConsignneNickName".into(), Value::from(""));
            values.insert("Count".into(), Value::from(goods.len() as u64));
            values.insert("CommodityList".into(), Value::Array(goods));
            values.insert("ConsignneUin".into(), get("Consignne"));
            values.insert("BuyerRoleType".into(), Value::from(1));
        }
        REQ_REPAIR => {
            let gids: Vec<Value> = outcome
                .map(|o| {
                    o.updates
                        .iter()
                        .map(|(_, row)| row.to_json().get("gid").cloned().unwrap_or(Value::from(0)))
                        .collect()
                })
                .unwrap_or_default();
            values.insert("Count".into(), Value::from(gids.len() as u64));
            values.insert("PropGidLst".into(), Value::Array(gids));
        }
        REQ_ADD_PERIOD => {
            let item = outcome.and_then(|o| o.item.clone()).unwrap_or(Value::Null);
            let avail = item.get("availability_hours").and_then(Value::as_i64).unwrap_or(0);
            let durable = item.get("durable").and_then(Value::as_i64).unwrap_or(0);
            values.insert("PropGid".into(), get("PropGid"));
            values.insert("AvailableHour".into(), Value::from(avail));
            values.insert("Durability".into(), Value::from(durable));
            values.insert("PayType".into(), get("PayType"));
            values.insert("CommodityId".into(), get("CommodityId"));
        }
        REQ_DELETE => {
            values.insert("PropGid".into(), get("PropGid"));
            values.insert("ItemId".into(), get("ItemId"));
        }
        _ => {}
    }
    Value::Object(values)
}

/// 对齐 `ShopService.handle`；仅当命令属于 COMMANDS 时返回 Some。
pub fn handle(
    store: &Store,
    account: &str,
    uin: i64,
    request: &AppPacket,
    request_id: Option<&str>,
) -> Result<Option<Vec<AppPacket>>, ServiceError> {
    if !COMMANDS.contains(&request.command) {
        return Ok(None);
    }
    if request.magic != ZONE_MAGIC || !request.extra_header.is_empty() {
        return Err(ServiceError::Protocol(proto("Shop application header invalid")));
    }
    let codec = ShopCodec::embedded();
    if request.command == NTF_RECOMMEND_PRESENT {
        codec.decode("C2ZN_CommodityRecommendPresent", &request.body)?;
        return Ok(Some(Vec::new()));
    }
    if request.command == REQ_RECOMMEND {
        let req = codec.decode("C2ZN_ReqCommodityRecommend", &request.body)?;
        let count = req.get("ReqCommodityCount").and_then(Value::as_i64).unwrap_or(-1);
        if !(0..=64).contains(&count) {
            return Err(ServiceError::Protocol(proto("Recommendation count invalid")));
        }
        let mut values = Map::new();
        values.insert("Result".into(), Value::from(10241));
        values.insert("CommodityId".into(), req.get("CommodityId").cloned().unwrap_or(Value::from(0)));
        values.insert("ResCommodityCount".into(), Value::from(0));
        values.insert("CommodityIds".into(), Value::Array(Vec::new()));
        let body = codec.encode("ZN2C_ResCommodityRecommend", &Value::Object(values))?;
        return Ok(Some(vec![zone_packet(13314, body)]));
    }
    let (kind, req_name, res_name, res_command) = contract(request.command).unwrap();
    let req = codec.decode(req_name, &request.body)?;
    let command = request.command;
    let req_for_prepare = req.clone();
    let prepare = move |outcome: &ShopOutcome| -> Result<Vec<Vec<u8>>, StoreError> {
        let now = nz_store::now() as i64;
        let pairs: Vec<(i64, Value)> = outcome.updates.iter().map(|(op, row)| (*op, row.to_json())).collect();
        let mut packets = prop_updates(uin, &pairs, outcome.reason, now)?;
        if kind != "delete" {
            let packet = balance_notification(outcome.wallet.nzx, outcome.wallet.gp, outcome.wallet.mp)
                .map_err(proto_err)?;
            packets.push(packet);
        }
        let values = response_values(
            command,
            &req_for_prepare,
            outcome.result,
            Some(&outcome.wallet),
            Some(&outcome.cost),
            Some(outcome),
        );
        let body = ShopCodec::embedded().encode(res_name, &values).map_err(proto_err)?;
        packets.push(zone_packet(res_command, body));
        let mut out = Vec::with_capacity(packets.len());
        for p in packets {
            out.push(p.encode().map_err(proto_err)?);
        }
        Ok(out)
    };
    match store.shop_operate(account, uin, kind, &req, prepare, request_id) {
        Ok(raw_packets) => {
            let mut packets = Vec::with_capacity(raw_packets.len());
            for bytes in raw_packets {
                packets.push(AppPacket::decode(&bytes)?);
            }
            Ok(Some(packets))
        }
        Err(StoreError::Shop(exc)) => {
            let wallet = store.load_wallet(account)?;
            let values = response_values(command, &req, exc.result, Some(&wallet), None, None);
            let body = ShopCodec::embedded().encode(res_name, &values)?;
            Ok(Some(vec![zone_packet(res_command, body)]))
        }
        Err(e) => Err(ServiceError::Store(e)),
    }
}
