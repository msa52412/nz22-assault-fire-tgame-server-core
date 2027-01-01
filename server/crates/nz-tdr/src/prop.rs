//! 对齐 Python `nz_inventory.encode_prop`：登录库存快照单条道具的 70 字节 TDR。

use crate::val::tdr64;

/// 规范化后的库存道具字段（校验规则在 `nz-domain`，此处只做 TDR 编码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropWireItem {
    pub gid: u64,
    pub item_id: i32,
    pub res1: u32,
    pub res2: u32,
    pub owner: u64,
    pub location: i8,
    pub durable: i32,
    pub durable_max: i32,
    pub quantity: i32,
    pub expire_time: i64,
    pub availability_hours: i32,
    pub obtained_at: i64,
    pub validity: i32,
}

/// 仓库/背包之外的可用时长（小时）；`now` 为注入的当前时间戳（秒）。
pub fn availability(item: &PropWireItem, now: i64) -> i32 {
    if item.obtained_at != 0 {
        if item.expire_time == -1 {
            -1
        } else {
            let diff = item.expire_time - now + 3599;
            diff.div_euclid(3600).max(0) as i32
        }
    } else {
        item.availability_hours
    }
}

fn owner_wire(owner: u64) -> [u8; 8] {
    if owner == 1 {
        1u64.to_be_bytes()
    } else {
        tdr64(owner)
    }
}

/// 对齐 `encode_prop(uin, item)`。
pub fn encode_prop(uin: u64, item: &PropWireItem, now: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(70);
    out.extend_from_slice(&tdr64(uin));
    out.extend_from_slice(&tdr64(item.gid));
    out.extend_from_slice(&item.item_id.to_be_bytes());
    let res = ((item.res2 as u64) << 32) | item.res1 as u64;
    out.extend_from_slice(&tdr64(res));
    out.extend_from_slice(&item.quantity.to_be_bytes());
    out.extend_from_slice(&item.obtained_at.to_be_bytes());
    out.extend_from_slice(&item.validity.to_be_bytes());
    out.extend_from_slice(&item.durable.to_be_bytes());
    out.extend_from_slice(&item.durable_max.to_be_bytes());
    out.extend_from_slice(&owner_wire(item.owner));
    out.push(item.location as u8);
    out.extend_from_slice(&availability(item, now).to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes());
    out.push(0);
    out
}
