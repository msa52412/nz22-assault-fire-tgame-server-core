//! 对齐 `nz_shop_store.ShopStore`：购买/续期/维修/删除 + 钱包扣款 + 交易回执。
//!
//! 事务由 `Store` 的 `BEGIN IMMEDIATE` 串行化；编码在事务提交前由 `prepare` 闭包完成；
//! 回执以 `(account, request_id)` 幂等，摘要绑定 `[kind, req]` 的 canonical JSON。

use crate::equipment_tx::{fetch_item, fetch_item_by_item_id};
use crate::gm::{audit_tx, next_gid_tx, require_account, seed_tx, with_immediate};
use crate::{int_time, DbItem, ShopError, Store, StoreError, MAX_BALANCE};
use nz_catalog::store_catalog::Commodity;
use nz_domain::inventory::InventoryItem;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::Digest;

pub const SUCCESS: i64 = 33280;
pub const ZONE_SUCCESS: i64 = 33024;
pub const NOT_EXIST: i64 = 513;
pub const OFFSALE: i64 = 514;
pub const BAD_PERIOD: i64 = 519;
pub const EMPTY_CART: i64 = 523;
pub const NO_MONEY: i64 = 524;
pub const BAD_PAY: i64 = 525;
pub const CANNOT_RENEW: i64 = 526;
pub const DUPLICATE: i64 = 528;
pub const BAD_PRICE: i64 = 537;
pub const PERMANENT: i64 = 539;
pub const BAD_GID: i64 = 264;
pub const DELETE_DENIED: i64 = 1062;
pub const MAX_ITEMS: i64 = 10000;

pub fn shop_error(result: i64, message: impl Into<String>) -> StoreError {
    StoreError::Shop(ShopError { result, message: message.into() })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wallet {
    pub nzx: i64,
    pub gp: i64,
    pub mp: i64,
}

impl Wallet {
    pub fn zero() -> Self {
        Self { nzx: 0, gp: 0, mp: 0 }
    }
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("nzx".into(), Value::from(self.nzx));
        m.insert("gp".into(), Value::from(self.gp));
        m.insert("mp".into(), Value::from(self.mp));
        Value::Object(m)
    }
    pub fn get(&self, key: &str) -> i64 {
        match key {
            "nzx" => self.nzx,
            "gp" => self.gp,
            _ => self.mp,
        }
    }
    pub fn set(&mut self, key: &str, v: i64) {
        match key {
            "nzx" => self.nzx = v,
            "gp" => self.gp = v,
            _ => self.mp = v,
        }
    }
}

/// 交易结果（对齐 Python `outcome` 字典）。
#[derive(Debug, Clone)]
pub struct ShopOutcome {
    pub result: i64,
    pub cost: Wallet,
    pub wallet: Wallet,
    pub updates: Vec<(i64, DbItem)>,
    pub goods: Vec<Value>,
    pub reason: i64,
    /// `add_period` 的修改后道具行 JSON（其他操作 None）。
    pub item: Option<Value>,
}

impl ShopOutcome {
    pub fn changed_gids(&self) -> Vec<i64> {
        self.updates.iter().map(|(_, r)| r.item.gid).collect()
    }
    pub fn changed_json(&self) -> Vec<Value> {
        self.updates.iter().map(|(_, r)| r.to_json()).collect()
    }
}

pub(crate) fn wallet_tx(conn: &Connection, account: &str) -> Result<Wallet, StoreError> {
    let (nzx, gp): (i64, i64) = conn.query_row(
        "SELECT nzx,gp FROM currency WHERE account=?",
        params![account],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mp: Option<i64> = conn
        .query_row("SELECT mp FROM extra_wallet WHERE account=?", params![account], |r| r.get(0))
        .optional()?;
    Ok(Wallet { nzx, gp, mp: mp.unwrap_or(0) })
}

pub(crate) fn charge_tx(conn: &Connection, account: &str, cost: &Wallet) -> Result<Wallet, StoreError> {
    let mut wallet = wallet_tx(conn, account)?;
    for v in [cost.nzx, cost.gp, cost.mp] {
        if !(0..=MAX_BALANCE).contains(&v) {
            return Err(shop_error(BAD_PRICE, "商品金额超出余额范围"));
        }
    }
    if wallet.nzx < cost.nzx || wallet.gp < cost.gp || wallet.mp < cost.mp {
        return Err(shop_error(NO_MONEY, "余额不足"));
    }
    wallet.nzx -= cost.nzx;
    wallet.gp -= cost.gp;
    wallet.mp -= cost.mp;
    conn.execute(
        "UPDATE currency SET nzx=?,gp=? WHERE account=?",
        params![wallet.nzx, wallet.gp, account],
    )?;
    conn.execute(
        "INSERT INTO extra_wallet(account,mp) VALUES(?,?) ON CONFLICT(account) DO UPDATE SET mp=excluded.mp",
        params![account, wallet.mp],
    )?;
    Ok(wallet)
}

fn int_or(req: &Value, key: &str, default: i64) -> i64 {
    req.get(key).and_then(Value::as_i64).unwrap_or(default)
}

fn truthy(req: &Value, key: &str) -> bool {
    req.get(key).map(nz_tdr::val::py_truthy).unwrap_or(false)
}

fn pay_key(money: &str) -> Option<&'static str> {
    match money {
        "GP" => Some("gp"),
        "TP" => Some("nzx"),
        "MP" => Some("mp"),
        _ => None,
    }
}

struct OfferCheck {
    offer: Commodity,
    price: i64,
    period: i64,
    key: &'static str,
}

fn check_offer(store: &Store, req: &Value, pay_type: i64) -> Result<OfferCheck, StoreError> {
    let commodities = store.catalog.commodities().map_err(StoreError::Catalog)?;
    let commodity_id = int_or(req, "CommodityId", 0);
    let offer = match commodities.get(commodity_id) {
        Some(c) => c.clone(),
        None => return Err(shop_error(NOT_EXIST, "商品ID未找到")),
    };
    let today: i64 = chrono::Local::now().format("%Y%m%d").to_string().parse().unwrap_or(0);
    if !offer.visible || offer.sale_date > today || offer.recall_date < today {
        return Err(shop_error(OFFSALE, "当前商品未上架"));
    }
    if offer.team || pay_key(&offer.money).map(|k| pay_type_of(k)) != Some(pay_type) {
        return Err(shop_error(BAD_PAY, "商品支付方式不匹配"));
    }
    if offer.grade > 1 {
        return Err(shop_error(527, "当前玩家等级未达到商品购买条件"));
    }
    let index = match req.get("PriceIndex").and_then(Value::as_i64) {
        Some(i) => i,
        None => return Err(shop_error(BAD_PERIOD, "商品期限选项无效")),
    };
    if !(0..offer.prices.len() as i64).contains(&index) {
        return Err(shop_error(BAD_PERIOD, "商品期限选项无效"));
    }
    let idx = index as usize;
    let price = offer.prices[idx] * offer.common_rebate / 100;
    if truthy(req, "VoucherId") || truthy(req, "IsPermanent") {
        return Err(shop_error(BAD_PRICE, "优惠券或折算永久选项未匹配本地定价"));
    }
    if req.get("Price").and_then(Value::as_i64) != Some(price) {
        return Err(shop_error(BAD_PRICE, "商品价格与服务端目录不一致"));
    }
    let prop_count = int_or(req, "PropCount", 0);
    if prop_count != 0 {
        let equal = match req.get("Props") {
            Some(Value::Array(items)) => {
                items.len() == offer.item_ids.len()
                    && items
                        .iter()
                        .zip(offer.item_ids.iter())
                        .all(|(v, id)| v.as_i64() == Some(*id))
            }
            _ => false,
        };
        if !equal {
            return Err(shop_error(NOT_EXIST, "客户端礼包清单与目录不一致"));
        }
    }
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    for id in &offer.item_ids {
        if items.get(*id).is_none() {
            return Err(shop_error(NOT_EXIST, "商品引用的物品不在当前版本物品库"));
        }
    }
    let period = *offer.periods.get(idx).unwrap_or(&0);
    let stack = offer.stack;
    if (stack && period <= 0) || !(stack || period == -1 || (1..=2_147_483_647).contains(&period)) {
        return Err(shop_error(BAD_PERIOD, "商品期限或数量无效"));
    }
    let key = match pay_type {
        1 => "gp",
        2 => "nzx",
        3 => "mp",
        _ => return Err(shop_error(BAD_PAY, "商品支付方式不匹配")),
    };
    Ok(OfferCheck { offer, price, period, key })
}

fn pay_type_of(key: &str) -> i64 {
    match key {
        "gp" => 1,
        "nzx" => 2,
        _ => 3,
    }
}

fn next_gid_events(store: &Store, conn: &Connection, account: &str) -> Result<i64, StoreError> {
    let gid = next_gid_tx(conn, account).map_err(StoreError::Login)?;
    let conflict: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM events_fragment_props WHERE account=? AND gid=?",
            params![account, gid],
            |r| r.get(0),
        )
        .optional()?;
    if conflict.is_some() {
        return Err(StoreError::Events(nz_domain::events_rules::EventsError {
            code: "inventory_bounds".into(),
            message: "Reserved fragment GID allocation conflict".into(),
        }));
    }
    Ok(gid)
}

fn fetch_row(conn: &Connection, account: &str, gid: i64) -> Result<DbItem, StoreError> {
    fetch_item(conn, account, gid)?.ok_or_else(|| StoreError::Db("inventory row disappeared".into()))
}

fn purchase_tx(store: &Store, conn: &Connection, account: &str, uin: i64, req: &Value) -> Result<ShopOutcome, StoreError> {
    // 对齐 EventsStore._purchase：保留碎片域不得进入原生商城。
    let reserved = reserved_fragment_ids(store, conn)?;
    if let Ok(commodities) = store.catalog.commodities() {
        for requested in req["CommodityList"].as_array().cloned().unwrap_or_default() {
            let cid = requested["CommodityId"].as_i64().unwrap_or(0);
            if let Some(offer) = commodities.get(cid) {
                if offer.item_ids.iter().any(|id| reserved.contains(id)) {
                    return Err(shop_error(BAD_PAY, "该碎片使用活动账本，请通过活动配置发放与消耗"));
                }
            }
        }
    }
    let buy_type = int_or(req, "BuyType", 0);
    if ![1, 2, 6, 13].contains(&buy_type) {
        return Err(shop_error(BAD_PAY, "仅接入给当前账号购买及续期"));
    }
    let consignne = int_or(req, "Consignne", 0);
    if consignne != 0 && consignne != uin {
        return Err(shop_error(BAD_PAY, "收货账号与登录账号不一致"));
    }
    if truthy(req, "ConvertMP") {
        return Err(shop_error(BAD_PAY, "混合支付余额配置未匹配"));
    }
    if int_or(req, "Count", 0) == 0 {
        return Err(shop_error(EMPTY_CART, "购物车为空"));
    }
    let pay_type = int_or(req, "PayType", 0);
    let mut cost = Wallet::zero();
    let mut updates: Vec<(i64, DbItem)> = Vec::new();
    let mut goods: Vec<Value> = Vec::new();
    let now = int_time();
    let mut seen: Vec<i64> = Vec::new();
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let commodity_list = req.get("CommodityList").and_then(Value::as_array).cloned().unwrap_or_default();
    for requested in &commodity_list {
        let chk = check_offer(store, requested, pay_type)?;
        let offer = &chk.offer;
        if seen.contains(&offer.id) {
            return Err(shop_error(DUPLICATE, "同一购物车内重复商品"));
        }
        seen.push(offer.id);
        if offer.limit > 0 {
            let count: Option<i64> = conn
                .query_row(
                    "SELECT count FROM commodity_purchases WHERE account=? AND commodity_id=?",
                    params![account, offer.id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(c) = count {
                if c >= offer.limit {
                    return Err(shop_error(531, "达到商品限购数量"));
                }
            }
        }
        let mut props: Vec<Value> = Vec::new();
        for item_id in &offer.item_ids {
            let item = items.get(*item_id).ok_or_else(|| shop_error(NOT_EXIST, "商品引用的物品不在当前版本物品库"))?;
            let existing = fetch_item_by_item_id(conn, account, *item_id)?;
            if (buy_type == 6 || buy_type == 13) && (existing.is_none() || offer.stack) {
                return Err(shop_error(CANNOT_RENEW, "续期目标未找到或属于堆叠物品"));
            }
            if let Some(ex) = &existing {
                if !offer.stack && ex.item.expire_time == -1 {
                    return Err(shop_error(DUPLICATE, "仓库已拥有永久物品"));
                }
            }
            let mut quantity = if offer.stack { chk.period } else { 1 };
            let expires = if offer.stack || chk.period == -1 {
                -1
            } else {
                let base = match &existing {
                    Some(ex) => now.max(ex.item.expire_time),
                    None => now,
                };
                base + chk.period * 3600
            };
            let avail = if offer.stack { 0 } else { chk.period };
            let (gid, op);
            if let Some(ex) = &existing {
                if offer.stack {
                    quantity = ex.item.quantity + quantity;
                    if quantity > MAX_BALANCE {
                        return Err(shop_error(532, "物品堆叠数量已满"));
                    }
                } else {
                    quantity = ex.item.quantity;
                }
                conn.execute(
                    "UPDATE inventory SET quantity=?,expire_time=?,availability_hours=? WHERE account=? AND gid=?",
                    params![quantity, expires, avail, account, ex.item.gid],
                )?;
                gid = ex.item.gid;
                op = if offer.stack { 4 } else { 3 };
            } else {
                let total: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM inventory WHERE account=?",
                    params![account],
                    |r| r.get(0),
                )?;
                if total >= MAX_ITEMS {
                    return Err(shop_error(532, "仓库已满"));
                }
                gid = next_gid_events(store, conn, account)?;
                conn.execute(
                    "INSERT INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity,expire_time,availability_hours,obtained_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    params![
                        account,
                        gid,
                        item_id,
                        item.res1,
                        item.res2,
                        0,
                        -1,
                        item.durable_max,
                        item.durable_max,
                        quantity,
                        expires,
                        avail,
                        now
                    ],
                )?;
                op = 1;
            }
            let changed = fetch_row(conn, account, gid)?;
            let a_valid_hour = if expires == -1 { -1 } else { ((expires - now + 3599) / 3600).max(1) };
            let mut pm = Map::new();
            pm.insert("GID".into(), Value::from(gid));
            pm.insert("ItemId".into(), Value::from(*item_id));
            pm.insert("AvalidHour".into(), Value::from(a_valid_hour));
            pm.insert("Durability".into(), Value::from(changed.item.durable));
            props.push(Value::Object(pm));
            updates.push((op, changed));
        }
        cost.set(chk.key, cost.get(chk.key) + chk.price);
        conn.execute(
            "INSERT INTO commodity_purchases VALUES(?,?,1) ON CONFLICT(account,commodity_id) DO UPDATE SET count=count+1",
            params![account, offer.id],
        )?;
        let mut gm = Map::new();
        gm.insert("CommodityId".into(), Value::from(offer.id));
        gm.insert("PriceIndex".into(), requested.get("PriceIndex").cloned().unwrap_or(Value::from(0)));
        gm.insert("Count".into(), Value::from(props.len() as u64));
        gm.insert("PropLst".into(), Value::Array(props));
        goods.push(Value::Object(gm));
    }
    let wallet = charge_tx(conn, account, &cost)?;
    Ok(ShopOutcome {
        result: SUCCESS,
        cost,
        wallet,
        updates,
        goods,
        reason: if buy_type == 6 || buy_type == 13 { 8 } else { 2 },
        item: None,
    })
}

fn add_period_tx(store: &Store, conn: &Connection, account: &str, req: &Value) -> Result<ShopOutcome, StoreError> {
    let prop_gid = int_or(req, "PropGid", 0);
    let row = match fetch_item(conn, account, prop_gid)? {
        Some(r) => r,
        None => return Err(shop_error(BAD_GID, "物品GID未找到")),
    };
    // 对齐 EventsStore._add_period：保留碎片域不可续期。
    if is_reserved_fragment(store, conn, row.item.item_id)? {
        return Err(shop_error(BAD_PAY, "活动碎片采用永久数量账本，原仓库碎片请先显式迁移"));
    }
    let pay_type = int_or(req, "PayType", 0);
    let chk = check_offer(store, req, pay_type)?;
    let offer = &chk.offer;
    if truthy(req, "ConvertMP")
        || offer.stack
        || !offer.item_ids.contains(&row.item.item_id)
        || offer.item_ids.len() != 1
    {
        return Err(shop_error(CANNOT_RENEW, "续期商品与目标物品不匹配"));
    }
    if row.item.expire_time == -1 {
        return Err(shop_error(PERMANENT, "永久物品无需续期"));
    }
    let expires = if chk.period == -1 {
        -1
    } else {
        int_time().max(row.item.expire_time) + chk.period * 3600
    };
    conn.execute(
        "UPDATE inventory SET expire_time=?,availability_hours=? WHERE account=? AND gid=?",
        params![expires, chk.period, account, row.item.gid],
    )?;
    let mut cost = Wallet::zero();
    cost.set(chk.key, chk.price);
    let wallet = charge_tx(conn, account, &cost)?;
    let mut changed = fetch_row(conn, account, row.item.gid)?;
    // Python：changed["availability_hours"] = -1 if expires == -1 else max(0,(expires-now+3599)//3600)
    changed.item.availability_hours = if expires == -1 {
        -1
    } else {
        ((expires - int_time() + 3599) / 3600).max(0)
    };
    let item_value = changed.to_json();
    Ok(ShopOutcome {
        result: SUCCESS,
        cost,
        wallet,
        updates: vec![(3, changed)],
        goods: Vec::new(),
        reason: 8,
        item: Some(item_value),
    })
}

fn reserved_fragment_ids(store: &Store, conn: &Connection) -> Result<Vec<i64>, StoreError> {
    let mut reserved: Vec<i64> = {
        let mut stmt = conn.prepare("SELECT item_id FROM events_fragment_types")?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };
    for f in store.template()["fragments"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = f["item_id"].as_i64() {
            if !reserved.contains(&id) {
                reserved.push(id);
            }
        }
    }
    Ok(reserved)
}

fn is_reserved_fragment(store: &Store, conn: &Connection, item_id: i64) -> Result<bool, StoreError> {
    Ok(reserved_fragment_ids(store, conn)?.contains(&item_id))
}

fn repair_tx(store: &Store, conn: &Connection, account: &str, req: &Value) -> Result<ShopOutcome, StoreError> {
    let gids: Vec<i64> = match req.get("PropRenewLst").and_then(Value::as_array) {
        Some(arr) if !arr.is_empty() => arr.iter().filter_map(Value::as_i64).collect(),
        _ => return Err(shop_error(CANNOT_RENEW, "维修列表为空或重复")),
    };
    let arr_len = req["PropRenewLst"].as_array().map(|a| a.len()).unwrap_or(0);
    if gids.len() != arr_len {
        return Err(shop_error(CANNOT_RENEW, "维修列表为空或重复"));
    }
    let mut unique = gids.clone();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != gids.len() {
        return Err(shop_error(CANNOT_RENEW, "维修列表为空或重复"));
    }
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let mut cost = Wallet::zero();
    let mut updates = Vec::new();
    for gid in &gids {
        let row = match fetch_item(conn, account, *gid)? {
            Some(r) => r,
            None => return Err(shop_error(BAD_GID, "维修物品GID未找到")),
        };
        let item = match items.get(row.item.item_id) {
            Some(i) if [0, 2, 3].contains(&i.repair_type) && row.item.durable_max > 0 => i,
            _ => return Err(shop_error(CANNOT_RENEW, "该道具通过商品续期或无需维修")),
        };
        let missing = row.item.durable_max - row.item.durable;
        if missing < 0 {
            return Err(shop_error(CANNOT_RENEW, "物品耐久记录无效"));
        }
        let price = if item.repair_type == 0 {
            0
        } else {
            (missing * item.repair_price + row.item.durable_max - 1) / row.item.durable_max
        };
        let key = if item.repair_type == 3 { "nzx" } else { "gp" };
        cost.set(key, cost.get(key) + price);
        conn.execute(
            "UPDATE inventory SET durable=durable_max WHERE account=? AND gid=?",
            params![account, gid],
        )?;
        updates.push((3, fetch_row(conn, account, *gid)?));
    }
    let wallet = charge_tx(conn, account, &cost)?;
    Ok(ShopOutcome { result: SUCCESS, cost, wallet, updates, goods: Vec::new(), reason: 6, item: None })
}

fn delete_tx(store: &Store, conn: &Connection, account: &str, req: &Value) -> Result<ShopOutcome, StoreError> {
    let prop_gid = int_or(req, "PropGid", 0);
    let item_id = int_or(req, "ItemId", 0);
    let row = match fetch_item(conn, account, prop_gid)? {
        Some(r) if r.item.item_id == item_id => r,
        _ => return Err(shop_error(1059, "仓库物品未找到")),
    };
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let item = items.get(row.item.item_id);
    let deletable = item.map(|i| i.deletable).unwrap_or(false);
    if !deletable || row.item.owner != 0 || row.item.location != -1 {
        return Err(shop_error(DELETE_DENIED, "装备中的物品、角色背包根或目录标记的保留物品需先保留"));
    }
    let has_children: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM inventory WHERE account=? AND owner=?",
            params![account, row.item.gid],
            |r| r.get(0),
        )
        .optional()?;
    if has_children.is_some() {
        return Err(shop_error(DELETE_DENIED, "背包仍有装备"));
    }
    conn.execute("DELETE FROM inventory WHERE account=? AND gid=?", params![account, row.item.gid])?;
    let wallet = wallet_tx(conn, account)?;
    Ok(ShopOutcome {
        result: ZONE_SUCCESS,
        cost: Wallet::zero(),
        wallet,
        updates: vec![(2, row)],
        goods: Vec::new(),
        reason: 79,
        item: None,
    })
}

impl Store {
    pub fn load_wallet(&self, account: &str) -> Result<Wallet, StoreError> {
        let conn = self.lock();
        require_account(&conn, account)?;
        wallet_tx(&conn, account)
    }

    /// 对齐 `ShopStore.operate`：`prepare(outcome)` 在事务提交前生成全部回包字节。
    pub fn shop_operate<F>(
        &self,
        account: &str,
        uin: i64,
        kind: &str,
        req: &Value,
        prepare: F,
        request_id: Option<&str>,
    ) -> Result<Vec<Vec<u8>>, StoreError>
    where
        F: FnOnce(&ShopOutcome) -> Result<Vec<Vec<u8>>, StoreError>,
    {
        let digest = {
            let input = json!([kind, req]);
            let canon = nz_tdr::canonical::canonical_json(&input).map_err(|e| StoreError::Db(format!("{e:?}")))?;
            nz_domain::hex::hex_lower(&sha2::Sha256::digest(canon.as_bytes()))
        };
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            require_account(conn, account)?;
            seed_tx(conn, account)?;
            let db_uin: i64 = conn.query_row(
                "SELECT uin FROM accounts WHERE account=?",
                params![account],
                |r| r.get(0),
            )?;
            if db_uin != uin {
                return Err(shop_error(BAD_PAY, "账号身份不一致"));
            }
            if let Some(rid) = request_id.filter(|r| !r.is_empty()) {
                if rid.chars().count() > 256 {
                    return Err(shop_error(BAD_PRICE, "交易请求标识超长"));
                }
                let previous: Option<(String, String)> = conn
                    .query_row(
                        "SELECT digest,response FROM commerce_receipts WHERE account=? AND request_id=?",
                        params![account, rid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((prev_digest, response)) = previous {
                    if prev_digest != digest {
                        return Err(shop_error(BAD_PRICE, "同一请求标识内容冲突"));
                    }
                    let arr: Value = serde_json::from_str(&response).map_err(|e| StoreError::Db(e.to_string()))?;
                    let mut out = Vec::new();
                    for hex in arr.as_array().cloned().unwrap_or_default() {
                        let s = hex.as_str().unwrap_or("");
                        out.push(nz_domain::hex::hex_decode(s).ok_or_else(|| StoreError::Db("bad receipt hex".into()))?);
                    }
                    return Ok(out);
                }
            }
            let outcome = match kind {
                "buy" => purchase_tx(self, conn, account, uin, req)?,
                "add_period" => add_period_tx(self, conn, account, req)?,
                "repair" => repair_tx(self, conn, account, req)?,
                "delete" => delete_tx(self, conn, account, req)?,
                other => return Err(StoreError::Db(format!("unknown shop kind: {other}"))),
            };
            let packets = prepare(&outcome)?;
            let encoded: Vec<Value> = packets.iter().map(|p| Value::from(nz_domain::hex::hex_lower(p))).collect();
            let mut details = Map::new();
            details.insert("request".into(), req.clone());
            details.insert("cost".into(), outcome.cost.to_json());
            details.insert("wallet".into(), outcome.wallet.to_json());
            details.insert(
                "changed_gids".into(),
                Value::Array(outcome.changed_gids().into_iter().map(Value::from).collect()),
            );
            let action = format!("client_shop_{kind}");
            audit_tx(conn, account, &action, &Value::Object(details))?;
            if let Some(rid) = request_id.filter(|r| !r.is_empty()) {
                let response = nz_tdr::canonical::dumps_python_default(&Value::Array(encoded))
                    .map_err(|e| StoreError::Db(format!("{e:?}")))?;
                conn.execute(
                    "INSERT INTO commerce_receipts VALUES(?,?,?,?,?)",
                    params![account, rid, digest, response, int_time()],
                )?;
            }
            Ok(packets)
        })
    }
}

/// 从数据库行 JSON 还原 `InventoryItem`（对齐 `normalize_item(dict)` 的字段来源与默认值）。
pub fn row_json_to_item(row: &Value) -> Option<InventoryItem> {
    let g = |k: &str| row.get(k).and_then(Value::as_i64);
    let obtained_at = g("obtained_at").unwrap_or(0);
    Some(InventoryItem {
        gid: g("gid")?,
        item_id: g("item_id").or_else(|| g("id"))?,
        res1: g("res1")?,
        res2: g("res2")?,
        owner: g("owner")?,
        location: g("location")?,
        durable: g("durable")?,
        durable_max: g("durable_max").unwrap_or_else(|| g("durable").unwrap_or(0)),
        quantity: g("quantity").unwrap_or(1),
        expire_time: g("expire_time").unwrap_or(-1),
        availability_hours: g("availability_hours").unwrap_or(0),
        obtained_at,
        validity: g("validity").unwrap_or(if obtained_at != 0 { 1 } else { -1 }),
    })
}


