//! 对齐 Python `nz_inventory`：初始七件套、规范化校验、70 字节属性编码与 40966 通知分包。

use nz_tdr::prop::{self, PropWireItem};
use nz_wire::{AppPacket, APP_MAGIC_ZONE};
use serde_json::{Map, Value};

/// Python 起始七件套 `(gid, item_id, res1, res2, owner, location, durable)`（保持与 Python oracle 一致，勿改）。
pub const ITEMS: &[(i64, i64, i64, i64, i64, i64, i64)] = &[
    (10, 101007, 1916796928, 65536, 1, 10, 0),
    (11, 100016, 1881145344, 0, 1, 11, 0),
    (12, 100026, 1073741824, 17, 1, 12, 0),
    (20, 100001, 537133056, 81, 12, 0, 2160),
    (21, 100009, 570490880, 33, 12, 1, 2160),
    (22, 100013, 603979776, 17, 12, 2, 0),
    (23, 100010, 637534208, 17, 12, 3, 0),
];

/// 角色 101007（FamilyBossGirl/黑暗天使）的隐藏外观部件（22 版 `DefaultItemLibrary.ini`：
/// `BossWomen 手部`=300143、`BossWomen 上身`=300144）：owner=10 指向角色道具 gid，location=-1。
/// 客户端 `GetClientCharSyncArray` 会把 owner=gid10 的部件 itemID 填进 avatar_items；缺了会每帧报
/// `Can't find first arms ... FamilyID:0` 卡加载门（对照 25 版 `ensure_role_components`）。
/// 由 store seed 时追加（见 `nz-store::gm::seed_tx`），不进 `ITEMS` 以免破坏 oracle 向量。
pub const ROLE_PARTS: &[(i64, i64, i64, i64, i64, i64, i64)] = &[
    (13, 300143, 1048576, 2359313, 10, -1, 0),
    (14, 300144, 2097152, 2359313, 10, -1, 0),
];

pub const DEFAULT_ROLE_ITEM: (i64, i64, i64, i64, i64, i64, i64) = ITEMS[0];
pub const CURRENT_ROLE_GID: i64 = 10;

pub fn storage_location() -> i64 {
    -1
}

pub fn storage_owner() -> i64 {
    0
}

/// 规范化后的库存道具行（字段对应 `normalize_item` 返回字典）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryItem {
    pub gid: i64,
    pub item_id: i64,
    pub res1: i64,
    pub res2: i64,
    pub owner: i64,
    pub location: i64,
    pub durable: i64,
    pub durable_max: i64,
    pub quantity: i64,
    pub expire_time: i64,
    pub availability_hours: i64,
    pub obtained_at: i64,
    pub validity: i64,
}

impl InventoryItem {
    pub fn from_tuple(t: (i64, i64, i64, i64, i64, i64, i64)) -> Self {
        let (gid, item_id, res1, res2, owner, location, durable) = t;
        Self {
            gid,
            item_id,
            res1,
            res2,
            owner,
            location,
            durable,
            durable_max: durable,
            quantity: 1,
            expire_time: -1,
            availability_hours: 0,
            obtained_at: 0,
            validity: -1,
        }
    }

    /// 默认七件套（`normalize_item` 后）。
    pub fn default_items() -> Vec<InventoryItem> {
        ITEMS.iter().map(|t| InventoryItem::from_tuple(*t)).collect()
    }

    /// 对齐 `normalize_item` 的校验顺序与文案。
    pub fn validate(&self) -> Result<(), String> {
        for (name, v) in [("res1", self.res1), ("res2", self.res2)] {
            if !(0..=4_294_967_295).contains(&v) {
                return Err(format!("Inventory resource outside u32 bounds: {name}"));
            }
        }
        if !(-128..=127).contains(&self.location) {
            return Err("Inventory location outside signed byte".to_string());
        }
        if !(1..=2_147_483_647).contains(&self.quantity) {
            return Err("Inventory quantity outside positive i32".to_string());
        }
        if self.gid == 0 {
            return Err("Inventory gid zero is not a prop".to_string());
        }
        if !(1..=2_147_483_647).contains(&self.item_id) {
            return Err("Inventory item id invalid".to_string());
        }
        if !(0 <= self.durable && self.durable <= self.durable_max && self.durable_max <= 2_147_483_647) {
            return Err("Inventory durability invalid".to_string());
        }
        if self.expire_time < -1 {
            return Err("Inventory server expiration outside i64".to_string());
        }
        if !matches!(self.validity, -1 | 0 | 1) {
            return Err("Inventory validity must be inactive or active".to_string());
        }
        if !(-1..=2_147_483_647).contains(&self.availability_hours) {
            return Err("Inventory availability outside i32".to_string());
        }
        if self.obtained_at < 0 {
            return Err("Inventory obtain time outside i64".to_string());
        }
        if self.gid < 0 {
            return Err("Inventory u64 outside bounds: gid".to_string());
        }
        if self.owner < 0 {
            return Err("Inventory u64 outside bounds: owner".to_string());
        }
        Ok(())
    }

    pub fn wire_item(&self) -> PropWireItem {
        PropWireItem {
            gid: self.gid as u64,
            item_id: self.item_id as i32,
            res1: self.res1 as u32,
            res2: self.res2 as u32,
            owner: self.owner as u64,
            location: self.location as i8,
            durable: self.durable as i32,
            durable_max: self.durable_max as i32,
            quantity: self.quantity as i32,
            expire_time: self.expire_time,
            availability_hours: self.availability_hours as i32,
            obtained_at: self.obtained_at,
            validity: self.validity as i32,
        }
    }

    /// 数据库 `SELECT *` 列顺序的 JSON（account 在首位）。
    pub fn to_db_json(&self, account: &str) -> Value {
        let mut m = Map::new();
        m.insert("account".into(), Value::from(account));
        m.insert("gid".into(), Value::from(self.gid));
        m.insert("item_id".into(), Value::from(self.item_id));
        m.insert("res1".into(), Value::from(self.res1));
        m.insert("res2".into(), Value::from(self.res2));
        m.insert("owner".into(), Value::from(self.owner));
        m.insert("location".into(), Value::from(self.location));
        m.insert("durable".into(), Value::from(self.durable));
        m.insert("durable_max".into(), Value::from(self.durable_max));
        m.insert("quantity".into(), Value::from(self.quantity));
        m.insert("expire_time".into(), Value::from(self.expire_time));
        m.insert("availability_hours".into(), Value::from(self.availability_hours));
        m.insert("obtained_at".into(), Value::from(self.obtained_at));
        Value::Object(m)
    }

    pub fn encode_prop(&self, uin: u64, now: i64) -> Vec<u8> {
        prop::encode_prop(uin, &self.wire_item(), now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueErr(pub String);

impl std::fmt::Display for ValueErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn pack_notify_head(zone_flag: i64, count: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&33024u16.to_be_bytes());
    out.push(zone_flag as u8);
    out.extend_from_slice(&(count as i16).to_be_bytes());
    out
}

fn pack_notifications(uin: i64, rows: &[InventoryItem], now: i64, stack_of: Option<&dyn Fn(&InventoryItem) -> i64>) -> Result<Vec<AppPacket>, ValueErr> {
    if !(0..=i64::MAX).contains(&uin) {
        return Err(ValueErr("Invalid inventory UIN".into()));
    }
    for row in rows {
        row.validate().map_err(ValueErr)?;
    }
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        if !seen.insert(row.gid) {
            return Err(ValueErr("Duplicate inventory GID".into()));
        }
    }
    let encoded: Vec<Vec<u8>> = rows
        .iter()
        .map(|r| match stack_of {
            Some(f) => {
                let mut wire = r.clone();
                wire.quantity = f(r);
                wire.encode_prop(uin as u64, now)
            }
            None => r.encode_prop(uin as u64, now),
        })
        .collect();
    if encoded.is_empty() {
        return Ok(vec![AppPacket {
            command: 40966,
            body: pack_notify_head(1, 0),
            extra_header: Vec::new(),
            magic: APP_MAGIC_ZONE,
        }]);
    }
    let mut packets = Vec::new();
    for start in (0..encoded.len()).step_by(5) {
        let chunk = &encoded[start..(start + 5).min(encoded.len())];
        let last = (start + chunk.len() == encoded.len()) as i64;
        let mut body = pack_notify_head(last, chunk.len() as i64);
        for item in chunk {
            body.extend_from_slice(item);
        }
        packets.push(AppPacket {
            command: 40966,
            body,
            extra_header: Vec::new(),
            magic: APP_MAGIC_ZONE,
        });
    }
    Ok(packets)
}

/// 对齐 `nz_inventory.notifications(uin, items)`；`now` 为注入时间戳（秒）。
pub fn notifications(uin: i64, items: Option<&[InventoryItem]>, now: i64) -> Result<Vec<AppPacket>, ValueErr> {
    let rows: Vec<InventoryItem> = match items {
        Some(list) => list.to_vec(),
        None => InventoryItem::default_items(),
    };
    pack_notifications(uin, &rows, now, None)
}

/// 客户端显示用的库存通知：DB 校验仍按 `quantity >= 1`，但线格式 `PropInfo.StackNum`
/// 可按 `stack_of` 改写（22 版不可叠加功能道具/陷阱发 0，避免道具页名称显示 "(1个)"）。
pub fn notifications_with_stack(
    uin: i64,
    items: &[InventoryItem],
    now: i64,
    stack_of: &dyn Fn(&InventoryItem) -> i64,
) -> Result<Vec<AppPacket>, ValueErr> {
    pack_notifications(uin, items, now, Some(stack_of))
}
