//! 对齐 `nz_warehouse_store.WarehouseStore`：本地仓库规则发布、容量、GM 发放
//! 与 7 类仓库操作（分解/合成/礼包/宝箱/扩容）单一幂等事务。

use crate::events::grant_tx;
use crate::gm::{audit_tx, seed_tx, with_immediate};
use crate::shop::{charge_tx, wallet_tx, Wallet};
use crate::{int_time, DbItem, Store, StoreError, MAX_BALANCE};
use nz_domain::warehouse_rules as W;
use nz_domain::warehouse_rules::WarehouseError;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const FACTORY_KINDS: [&str; 4] = ["decompose", "compose", "material_decompose", "material_compose"];
pub const OPERATION_KINDS: [&str; 7] = [
    "decompose",
    "compose",
    "material_decompose",
    "material_compose",
    "chest",
    "gift",
    "expansion",
];

fn w_err(code: &'static str, message: impl Into<String>, result: Option<i64>) -> StoreError {
    StoreError::Warehouse(WarehouseError::new(code, message, result))
}

fn w<T>(code: &'static str, message: impl Into<String>, result: Option<i64>) -> Result<T, StoreError> {
    Err(w_err(code, message, result))
}

fn randbelow(bound: u64) -> Result<u64, StoreError> {
    if bound == 0 {
        return Ok(0);
    }
    let bits = 64 - (bound - 1).leading_zeros();
    let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let mut buf = [0u8; 8];
    loop {
        getrandom::fill(&mut buf).map_err(|e| StoreError::Db(e.to_string()))?;
        let v = u64::from_le_bytes(buf) & mask;
        if v < bound {
            return Ok(v);
        }
    }
}

fn random_hex(n: usize) -> Result<String, StoreError> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| StoreError::Db(e.to_string()))?;
    Ok(nz_domain::hex::hex_lower(&buf))
}

#[derive(Debug, Clone)]
pub(crate) struct WConfig {
    pub revision: i64,
    pub digest: String,
    pub document: Value,
    pub published: bool,
}

impl WConfig {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("revision".into(), Value::from(self.revision));
        m.insert("digest".into(), Value::from(self.digest.clone()));
        m.insert("document".into(), self.document.clone());
        m.insert("published".into(), Value::from(self.published));
        Value::Object(m)
    }
}

fn ctx(store: &Store) -> Result<(std::sync::Arc<crate::WarehouseCtx>, std::sync::Arc<nz_catalog::store_catalog::ItemIndex>), StoreError> {
    let wctx = store
        .warehouse_ctx()
        .map_err(|e| w_err("invalid_rules", e, None))?;
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    Ok((wctx.clone(), items.clone()))
}

fn validate_doc(store: &Store, document: &Value) -> Result<Value, StoreError> {
    let (wctx, items) = ctx(store)?;
    let rc = W::RulesContext { items: &items, eligibility: &wctx.eligibility, catalog_sha256: &wctx.sha };
    Ok(W::validate_rules(document, &rc)?)
}

fn config_tx(store: &Store, conn: &Connection) -> Result<WConfig, StoreError> {
    let row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT revision,digest,document FROM warehouse_configuration WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (wctx, _items) = ctx(store)?;
    match row {
        None => {
            let document = W::empty_rules(&wctx.sha);
            let digest = W::digest(&document)?;
            Ok(WConfig { revision: 0, digest, document, published: false })
        }
        Some((revision, digest, text)) => {
            let parsed: Value = serde_json::from_str(&text).map_err(|_| w_err("config_integrity", "仓库规则完整性校验失败", None))?;
            let document = match validate_doc(store, &parsed) {
                Ok(d) => d,
                Err(StoreError::Warehouse(_)) => return w("config_integrity", "仓库规则完整性校验失败", None),
                Err(e) => return Err(e),
            };
            let actual = W::digest(&document)?;
            if actual != digest {
                return w("config_integrity", "仓库规则哈希校验失败", None);
            }
            Ok(WConfig { revision, digest, document, published: true })
        }
    }
}

fn references(document: &Value) -> Vec<i64> {
    let mut set = std::collections::BTreeSet::new();
    for rule in document["decompose"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = rule["item_id"].as_i64() {
            set.insert(id);
        }
        for r in rule["rewards"].as_array().cloned().unwrap_or_default() {
            if let Some(id) = r["item_id"].as_i64() {
                set.insert(id);
            }
        }
    }
    for rule in document["compose"].as_array().cloned().unwrap_or_default() {
        for list in [rule["inputs"].as_array().cloned().unwrap_or_default(), rule["rewards"].as_array().cloned().unwrap_or_default()] {
            for r in list {
                if let Some(id) = r["item_id"].as_i64() {
                    set.insert(id);
                }
            }
        }
    }
    for rule in document["exchange"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = rule["input_item_id"].as_i64() {
            set.insert(id);
        }
        for r in rule["rewards"].as_array().cloned().unwrap_or_default() {
            if let Some(id) = r["item_id"].as_i64() {
                set.insert(id);
            }
        }
        for entry in rule["pool"].as_array().cloned().unwrap_or_default() {
            for r in entry["rewards"].as_array().cloned().unwrap_or_default() {
                if let Some(id) = r["item_id"].as_i64() {
                    set.insert(id);
                }
            }
        }
    }
    for rule in document["expansion"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = rule["input_item_id"].as_i64() {
            set.insert(id);
        }
    }
    set.into_iter().collect()
}

fn domains_tx(conn: &Connection, document: &Value) -> Result<(), StoreError> {
    let reserved: Vec<i64> = {
        let mut stmt = conn.prepare("SELECT item_id FROM events_fragment_types")?;
        let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };
    let refs = references(document);
    let conflict: Vec<i64> = reserved.into_iter().filter(|id| refs.contains(id)).collect();
    if !conflict.is_empty() {
        let joined = conflict.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",");
        return w(
            "fragment_domain_conflict",
            format!("规则引用了独立碎片账本物品:{joined}"),
            None,
        );
    }
    Ok(())
}

fn capacity_tx(conn: &Connection, account: &str) -> Result<(i64, Value), StoreError> {
    let current: Option<i64> = conn
        .query_row("SELECT extra FROM warehouse_capacity WHERE account=?", params![account], |r| r.get(0))
        .optional()?;
    let extra = current.unwrap_or(0);
    if !(0..=W::WAREHOUSE_MAX_EXTRA).contains(&extra) {
        return w("capacity_integrity", "仓库额外容量与原生上限不一致", None);
    }
    let mut m = Map::new();
    m.insert("base_capacity".into(), Value::from(W::WAREHOUSE_BASE_CAPACITY));
    m.insert("extra_capacity".into(), Value::from(extra));
    m.insert("max_extra_capacity".into(), Value::from(W::WAREHOUSE_MAX_EXTRA));
    m.insert("capacity".into(), Value::from(W::WAREHOUSE_BASE_CAPACITY + extra));
    m.insert("max_capacity".into(), Value::from(W::WAREHOUSE_MAX_CAPACITY));
    Ok((extra, Value::Object(m)))
}

fn warehouse_request_id(value: Option<&Value>) -> Result<String, StoreError> {
    match value {
        None => Ok(format!("generated:{}", random_hex(16)?)),
        Some(Value::Null) => Ok(format!("generated:{}", random_hex(16)?)),
        Some(v) => match v.as_str() {
            Some(s) => {
                let n = s.chars().count();
                if (1..=256).contains(&n) && !s.chars().any(|c| !(33..=126).contains(&(c as u32))) {
                    Ok(s.to_string())
                } else {
                    w("request_id", "请求标识需要1到256位可打印ASCII", None)
                }
            }
            None => w("request_id", "请求标识需要1到256位可打印ASCII", None),
        },
    }
}

fn int_of(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn arr_of(v: &Value, key: &str) -> Vec<Value> {
    v.get(key).and_then(Value::as_array).cloned().unwrap_or_default()
}

fn warehouse_row(store: &Store, conn: &Connection, account: &str, gid: &Value, now: i64) -> Result<Value, StoreError> {
    let gid = match gid.as_i64() {
        Some(g) if (1..=i64::MAX).contains(&g) => g,
        _ => return w("missing_prop", "道具GID无效", None),
    };
    let row: Option<DbItem> = conn
        .query_row(
            "SELECT * FROM inventory WHERE account=? AND gid=?",
            params![account, gid],
            crate::row_to_item,
        )
        .optional()?;
    let row = match row {
        Some(r) => r,
        None => return w("missing_prop", "仓库未找到待使用道具", None),
    };
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let item = items.get(row.item.item_id);
    let matched = item.map(|i| (row.item.res1, row.item.res2) == (i.res1, i.res2)).unwrap_or(false);
    if !matched {
        return w("catalog_mismatch", "道具资源与可信物品库不一致", None);
    }
    if row.item.owner != nz_domain::inventory::storage_owner()
        || row.item.location != nz_domain::inventory::storage_location()
    {
        return w("equipped_prop", "请先卸下待使用道具", None);
    }
    if row.item.expire_time != -1 && row.item.expire_time <= now {
        return w("expired_prop", "道具期限已到", None);
    }
    let children: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM inventory WHERE account=? AND owner=? LIMIT 1",
            params![account, gid],
            |r| r.get(0),
        )
        .optional()?;
    if children.is_some() {
        return w("has_children", "道具仍包含已装备子道具", None);
    }
    let reserved: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM events_fragment_types WHERE item_id=?",
            params![row.item.item_id],
            |r| r.get(0),
        )
        .optional()?;
    if reserved.is_some() {
        return w("fragment_domain_conflict", "碎片物品使用独立账本", None);
    }
    Ok(row.to_json())
}

fn warehouse_consume(conn: &Connection, account: &str, row: &Value, quantity: i64) -> Result<(i64, Value), StoreError> {
    if !(1..=MAX_BALANCE).contains(&quantity) {
        return w("amount_bounds", "消耗数量无效", None);
    }
    let current = int_of(row, "quantity");
    if current < quantity {
        return w("insufficient_input", "道具数量不足", None);
    }
    let gid = int_of(row, "gid");
    if current == quantity {
        conn.execute("DELETE FROM inventory WHERE account=? AND gid=?", params![account, gid])?;
        return Ok((2, row.clone()));
    }
    let new_qty = current - quantity;
    conn.execute(
        "UPDATE inventory SET quantity=? WHERE account=? AND gid=?",
        params![new_qty, account, gid],
    )?;
    let mut r = row.clone();
    if let Some(obj) = r.as_object_mut() {
        obj.insert("quantity".into(), Value::from(new_qty));
    }
    Ok((4, r))
}

fn warehouse_grant(
    store: &Store,
    conn: &Connection,
    account: &str,
    reward: &Value,
    now: i64,
) -> Result<(Option<(i64, Value)>, Value), StoreError> {
    let item_id = int_of(reward, "item_id");
    let previous: Option<i64> = conn
        .query_row(
            "SELECT gid FROM inventory WHERE account=? AND item_id=?",
            params![account, item_id],
            |r| r.get(0),
        )
        .optional()?;
    let grant = match grant_tx(store, conn, account, reward, now) {
        Ok(g) => g,
        Err(StoreError::Events(e)) => return w("grant_failed", e.message, None),
        Err(StoreError::Login(m)) => return w("grant_failed", m, None),
        Err(e) => return Err(e),
    };
    let row: Value = conn
        .query_row(
            "SELECT * FROM inventory WHERE account=? AND item_id=?",
            params![account, item_id],
            crate::row_to_item,
        )
        .map(|r| r.to_json())?;
    if grant.effect == "already_permanent" {
        return Ok((None, row.clone()));
    }
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let is_stack = items.get(item_id).map(nz_domain::events_rules::stackable).unwrap_or(false);
    let op = if previous.is_some() {
        if is_stack {
            4
        } else {
            3
        }
    } else {
        1
    };
    Ok((Some((op, row.clone())), row))
}

fn warehouse_rule(rules: &[Value], predicate: impl Fn(&Value) -> bool) -> Result<Value, StoreError> {
    match rules.iter().find(|r| predicate(r)) {
        Some(rule) if rule["enabled"].as_bool().unwrap_or(false) => Ok(rule.clone()),
        _ => w("rule_missing", "该按钮需要已发布的明确本地规则", None),
    }
}

fn wallet_from_cost(v: &Value, count: i64) -> Wallet {
    Wallet {
        nzx: int_of(v, "nzx") * count,
        gp: int_of(v, "gp") * count,
        mp: int_of(v, "mp") * count,
    }
}

fn charge_w(conn: &Connection, account: &str, cost: &Wallet, result: i64) -> Result<Wallet, StoreError> {
    match charge_tx(conn, account, cost) {
        Ok(w) => Ok(w),
        Err(StoreError::Shop(e)) => w("insufficient_money", e.message, Some(result)),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone)]
pub struct WarehouseOutcome {
    pub result: i64,
    pub updates: Vec<(i64, Value)>,
    pub reason: i64,
    pub reward_rows: Vec<Value>,
    pub cost: Wallet,
    pub wallet: Wallet,
    /// 是否由处理器显式设置 wallet（否则提交前读取当前钱包，对齐 `outcome.setdefault("wallet", ...)`）。
    pub wallet_set: bool,
    pub draws: Vec<Value>,
    pub extra_capacity: Option<i64>,
    pub capacity: Option<i64>,
    pub succ_count: Option<i64>,
    pub proficiency: Option<i64>,
    pub cooldown_time: Option<i64>,
    pub output_item_id: Option<i64>,
}

fn decompose_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    req: &Value,
    document: &Value,
    now: i64,
    material: bool,
) -> Result<WarehouseOutcome, StoreError> {
    let key = if material { "MaterialGIDList" } else { "PropGIDList" };
    let gids = arr_of(req, key);
    if gids.is_empty() {
        return w("missing_prop", "未选择待分解道具", Some(if material { 9881 } else { 9863 }));
    }
    let mut seen: Vec<i64> = Vec::new();
    for g in &gids {
        let id = g.as_i64().unwrap_or(0);
        if seen.contains(&id) {
            return w("duplicate_gids", "同批分解包含重复GID", Some(9865));
        }
        seen.push(id);
    }
    let kind = if material { "material" } else { "prop" };
    let mut updates: Vec<(i64, Value)> = Vec::new();
    let mut rewards: Vec<Value> = Vec::new();
    let rules = arr_of(document, "decompose");
    for gid in &gids {
        let row = warehouse_row(store, conn, account, gid, now)?;
        let item_id = int_of(&row, "item_id");
        let rule = warehouse_rule(&rules, |r| r["kind"].as_str() == Some(kind) && r["item_id"].as_i64() == Some(item_id))?;
        rewards.extend(arr_of(&rule, "rewards"));
        updates.push(warehouse_consume(conn, account, &row, 1)?);
    }
    let mut granted: Vec<Value> = Vec::new();
    for reward in &rewards {
        let (change, row) = warehouse_grant(store, conn, account, reward, now)?;
        if let Some(ch) = change {
            updates.push(ch);
        }
        granted.push(row);
    }
    let output_item_id = int_of(&rewards[0], "item_id");
    Ok(WarehouseOutcome {
        result: 9856,
        updates,
        reason: if material { 83 } else { 69 },
        reward_rows: granted,
        cost: Wallet::zero(),
        wallet: Wallet::zero(),
        wallet_set: false,
        draws: Vec::new(),
        extra_capacity: None,
        capacity: None,
        succ_count: None,
        proficiency: None,
        cooldown_time: None,
        output_item_id: Some(output_item_id),
    })
}

fn compose_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    req: &Value,
    document: &Value,
    now: i64,
    material: bool,
) -> Result<WarehouseOutcome, StoreError> {
    let index = if material { int_of(req, "MaterialId") } else { int_of(req, "PropIndex") };
    let typ = if material { 1 } else { int_of(req, "ComposeType") };
    let count = if material { 1 } else { int_of(req, "ComposeCount") };
    if !(1..=60).contains(&count) {
        return w("batch_bounds", "合成数量超出单批上限", Some(9865));
    }
    let kind = if material { "material" } else { "prop" };
    let rules = arr_of(document, "compose");
    let rule = warehouse_rule(&rules, |r| {
        r["kind"].as_str() == Some(kind)
            && r["prop_index"].as_i64() == Some(index)
            && r["compose_type"].as_i64() == Some(typ)
    })?;
    if count > int_of(&rule, "max_batch") {
        return w("batch_bounds", "合成数量超过规则上限", Some(9865));
    }
    let state_row: Option<(i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT proficiency,next_direct,next_paid,total FROM warehouse_factory_state WHERE account=? AND prop_index=?",
            params![account, index],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (mut proficiency, mut next_direct, mut next_paid, total) =
        state_row.unwrap_or((0, 0, 0, 0));
    let cooldown_key_direct = typ == 1;
    let cooldown_seconds = int_of(&rule, "cooldown_seconds");
    let current_cooldown = if cooldown_key_direct { next_direct } else { next_paid };
    if now < current_cooldown {
        return w("cooldown", "道具制造冷却尚未完成", Some(9873));
    }
    if cooldown_seconds != 0 && count != 1 {
        return w("batch_cooldown", "冷却合成每次仅处理一件", Some(9865));
    }
    if total + count > MAX_BALANCE {
        return w("state_bounds", "工厂合成计数已满", None);
    }
    let mut updates: Vec<(i64, Value)> = Vec::new();
    for amount in arr_of(&rule, "inputs") {
        let item_id = int_of(&amount, "item_id");
        let gid: Option<i64> = conn
            .query_row(
                "SELECT gid FROM inventory WHERE account=? AND item_id=?",
                params![account, item_id],
                |r| r.get(0),
            )
            .optional()?;
        let gid = match gid {
            Some(g) => g,
            None => return w("insufficient_input", "合成材料不足", Some(9862)),
        };
        let value = warehouse_row(store, conn, account, &Value::from(gid), now)?;
        let need = int_of(&amount, "quantity") * count;
        updates.push(warehouse_consume(conn, account, &value, need)?);
    }
    let cost = wallet_from_cost(&rule["cost"], count);
    let wallet = charge_w(conn, account, &cost, 9862)?;
    let mut granted: Vec<Value> = Vec::new();
    for _ in 0..count {
        for reward in arr_of(&rule, "rewards") {
            let (change, row) = warehouse_grant(store, conn, account, &reward, now)?;
            if let Some(ch) = change {
                updates.push(ch);
            }
            granted.push(row);
        }
    }
    proficiency = (proficiency + int_of(&rule, "proficiency_gain") * count).min(65535);
    let cooldown_time = if cooldown_seconds != 0 { now + cooldown_seconds } else { 0 };
    if cooldown_key_direct {
        next_direct = cooldown_time;
    } else {
        next_paid = cooldown_time;
    }
    conn.execute(
        "INSERT INTO warehouse_factory_state VALUES(?,?,?,?,?,?) ON CONFLICT(account,prop_index) DO UPDATE SET proficiency=excluded.proficiency,next_direct=excluded.next_direct,next_paid=excluded.next_paid,total=excluded.total",
        params![account, index, proficiency, next_direct, next_paid, total + count],
    )?;
    Ok(WarehouseOutcome {
        result: 9856,
        updates,
        reason: if material { 84 } else { 70 },
        reward_rows: granted,
        cost,
        wallet,
        wallet_set: true,
        draws: Vec::new(),
        extra_capacity: None,
        capacity: None,
        succ_count: Some(count),
        proficiency: Some(proficiency),
        cooldown_time: Some(cooldown_time),
        output_item_id: None,
    })
}

fn exchange_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    req: &Value,
    document: &Value,
    now: i64,
    gift: bool,
) -> Result<WarehouseOutcome, StoreError> {
    let mut count = if gift { int_of(req, "StackNum") } else { int_of(req, "FortuneKeyCount") };
    if gift && req.get("StackNum").and_then(Value::as_i64) == Some(0) {
        count = 1;
    }
    if !(1..=60).contains(&count) {
        return w("batch_bounds", "兑换数量无效", Some(1799));
    }
    if !gift {
        let predicted = req
            .get("PredictProp")
            .and_then(Value::as_object)
            .map(|m| m.values().any(nz_tdr::val::py_truthy))
            .unwrap_or(false);
        if predicted {
            return w("prediction_unsupported", "占卜指定奖励尚未接入本地规则", Some(1794));
        }
    }
    let ft = if gift { 0 } else { int_of(req, "FortuneKeyType") };
    let eid = if gift { 0 } else { int_of(req, "ItemId") };
    let rules = arr_of(document, "exchange");
    let (value, rule);
    if !gift && int_of(req, "ItemGid") == 0 {
        rule = warehouse_rule(&rules, |r| {
            r["channel"].as_str() == Some("chest")
                && r["fortune_type"].as_i64() == Some(ft)
                && r["exchange_id"].as_i64() == Some(eid)
        })?;
        let input_id = int_of(&rule, "input_item_id");
        let candidate: Option<i64> = conn
            .query_row(
                "SELECT gid FROM inventory WHERE account=? AND item_id=?",
                params![account, input_id],
                |r| r.get(0),
            )
            .optional()?;
        let gid = match candidate {
            Some(g) => g,
            None => return w("missing_prop", "仓库未找到该入口对应的宝箱", None),
        };
        value = warehouse_row(store, conn, account, &Value::from(gid), now)?;
    } else {
        value = warehouse_row(store, conn, account, &req["ItemGid"], now)?;
        let item_id = int_of(&value, "item_id");
        let channel = if gift { "gift" } else { "chest" };
        rule = warehouse_rule(&rules, |r| {
            r["channel"].as_str() == Some(channel)
                && r["input_item_id"].as_i64() == Some(item_id)
                && r["fortune_type"].as_i64() == Some(ft)
                && r["exchange_id"].as_i64() == Some(eid)
        })?;
    }
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let value_item_id = int_of(&value, "item_id");
    W::warehouse_input_type(value_item_id, if gift { "gift" } else { "chest" }, &items)?;
    if count > int_of(&rule, "max_batch") {
        return w("batch_bounds", "兑换数量超过规则上限", Some(1799));
    }
    let input_need = int_of(&rule, "input_quantity") * count;
    let mut updates = vec![warehouse_consume(conn, account, &value, input_need)?];
    let cost = wallet_from_cost(&rule["cost"], count);
    let wallet = charge_w(conn, account, &cost, 1794)?;
    let mut rewards: Vec<Value> = Vec::new();
    let mut draws: Vec<Value> = Vec::new();
    let pool = arr_of(&rule, "pool");
    let fixed_rewards = arr_of(&rule, "rewards");
    for _ in 0..count {
        let mut selected = fixed_rewards.clone();
        let mut index: Value = Value::Null;
        if !pool.is_empty() {
            let total: i64 = pool.iter().map(|e| int_of(e, "weight")).sum();
            let mut value_rng = randbelow(total.max(0) as u64)? as i64;
            for (i, entry) in pool.iter().enumerate() {
                let weight = int_of(entry, "weight");
                if value_rng < weight {
                    selected = arr_of(entry, "rewards");
                    index = Value::from(i as u64);
                    break;
                }
                value_rng -= weight;
            }
        }
        let mut dm = Map::new();
        dm.insert("pool_index".into(), index);
        dm.insert("rewards".into(), Value::Array(selected.clone()));
        draws.push(Value::Object(dm));
        rewards.extend(selected);
    }
    if rewards.len() > 100 {
        return w("reward_bounds", "本批奖励超过原生回包上限", Some(1794));
    }
    let mut granted: Vec<Value> = Vec::new();
    for reward in &rewards {
        let (change, row) = warehouse_grant(store, conn, account, reward, now)?;
        if let Some(ch) = change {
            updates.push(ch);
        }
        granted.push(row);
    }
    Ok(WarehouseOutcome {
        result: 1793,
        updates,
        reason: if gift { 43 } else { 34 },
        reward_rows: granted,
        cost,
        wallet,
        wallet_set: true,
        draws,
        extra_capacity: None,
        capacity: None,
        succ_count: None,
        proficiency: None,
        cooldown_time: None,
        output_item_id: None,
    })
}

fn expansion_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    req: &Value,
    document: &Value,
    now: i64,
) -> Result<WarehouseOutcome, StoreError> {
    if int_of(req, "FortuneKeyCount") != 1 {
        return w("batch_bounds", "扩容卡每次处理一张", Some(1803));
    }
    let value = warehouse_row(store, conn, account, &req["ItemGid"], now)?;
    let value_item_id = int_of(&value, "item_id");
    let ft = int_of(req, "FortuneKeyType");
    let eid = int_of(req, "ItemId");
    let rules = arr_of(document, "expansion");
    let rule = warehouse_rule(&rules, |r| {
        r["input_item_id"].as_i64() == Some(value_item_id)
            && r["fortune_type"].as_i64() == Some(ft)
            && r["exchange_id"].as_i64() == Some(eid)
    })?;
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    W::warehouse_input_type(value_item_id, "expansion", &items)?;
    let (mut extra, _snap) = capacity_tx(conn, account)?;
    let slots = int_of(&rule, "slots");
    let base_capacity = int_of(&rule, "base_capacity");
    let max_capacity = int_of(&rule, "max_capacity");
    if extra + slots > W::WAREHOUSE_MAX_EXTRA || extra + base_capacity + slots > max_capacity {
        return w("capacity_limit", "仓库扩容已达到上限", Some(1803));
    }
    let update = warehouse_consume(conn, account, &value, int_of(&rule, "input_quantity"))?;
    extra += slots;
    conn.execute(
        "INSERT INTO warehouse_capacity VALUES(?,?) ON CONFLICT(account) DO UPDATE SET extra=excluded.extra",
        params![account, extra],
    )?;
    Ok(WarehouseOutcome {
        result: 33024,
        updates: vec![update],
        reason: 43,
        reward_rows: Vec::new(),
        cost: Wallet::zero(),
        wallet: Wallet::zero(),
        wallet_set: false,
        draws: Vec::new(),
        extra_capacity: Some(extra),
        capacity: Some(base_capacity + extra),
        succ_count: None,
        proficiency: None,
        cooldown_time: None,
        output_item_id: None,
    })
}

impl Store {
    pub fn gm_warehouse_configuration(&self, session_id: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        Ok(config_tx(self, &conn)?.to_json())
    }

    pub fn warehouse_capacity_snapshot(&self, session_id: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        let (account, uin) = self.session_tx(&conn, session_id, false)?;
        let (_extra, snap) = capacity_tx(&conn, &account)?;
        let mut m = Map::new();
        m.insert("account".into(), Value::from(account));
        m.insert("uin".into(), Value::from(uin));
        if let Some(obj) = snap.as_object() {
            for (k, v) in obj {
                m.insert(k.clone(), v.clone());
            }
        }
        Ok(Value::Object(m))
    }

    pub fn gm_validate_warehouse_rules(&self, session_id: &str, document: &Value) -> Result<Value, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        let clean = validate_doc(self, document)?;
        domains_tx(&conn, &clean)?;
        let digest = W::digest(&clean)?;
        let refs = references(&clean);
        let mut m = Map::new();
        m.insert("valid".into(), Value::from(true));
        m.insert("digest".into(), Value::from(digest));
        m.insert("document".into(), clean);
        m.insert("item_references".into(), Value::Array(refs.into_iter().map(Value::from).collect()));
        Ok(Value::Object(m))
    }

    pub fn gm_publish_warehouse_rules(
        &self,
        session_id: &str,
        document: &Value,
        expected_revision: &Value,
    ) -> Result<Value, StoreError> {
        let expected = W::integer(expected_revision, "expected_revision", 0, W::MAX)?;
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (actor, _) = self.session_tx(conn, session_id, true)?;
            let clean = validate_doc(self, document)?;
            domains_tx(conn, &clean)?;
            let current = config_tx(self, conn)?;
            if current.revision != expected {
                return w("revision_conflict", "仓库规则已更新，请重新读取版本", None);
            }
            let revision = W::integer(&Value::from(expected + 1), "revision", 1, W::MAX)?;
            let raw = W::canonical(&clean)?;
            let sha = W::digest(&clean)?;
            let now = int_time();
            conn.execute(
                "INSERT INTO warehouse_configuration VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,document=excluded.document,at=excluded.at,actor=excluded.actor",
                params![revision, sha, raw, now, actor],
            )?;
            let mut details = Map::new();
            details.insert("actor".into(), Value::from(actor.clone()));
            details.insert("revision".into(), Value::from(revision));
            details.insert("digest".into(), Value::from(sha.clone()));
            details.insert("previous_digest".into(), Value::from(current.digest.clone()));
            audit_tx(conn, &actor, "gm_warehouse_publish", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("revision".into(), Value::from(revision));
            m.insert("digest".into(), Value::from(sha));
            m.insert("document".into(), clean);
            m.insert("published".into(), Value::from(true));
            Ok(Value::Object(m))
        })
    }

    pub fn gm_warehouse_grant_items(
        &self,
        session_id: &str,
        account: &str,
        rewards: &Value,
        request_id: &Value,
    ) -> Result<Value, StoreError> {
        let acc_chars: Vec<char> = account.chars().collect();
        if !(5..=20).contains(&acc_chars.len()) || !account.bytes().all(|b| b.is_ascii_digit()) {
            return w("account", "目标账号无效", None);
        }
        if request_id.is_null() {
            return w("request_id", "GM发放需要明确请求标识", None);
        }
        let request_id = warehouse_request_id(Some(request_id))?;
        let items = self.catalog.items().map_err(StoreError::Catalog)?;
        let clean = W::amount_list(rewards, "grant.rewards", true, &items)?;
        if clean.is_empty() {
            return w("invalid_rules", "GM发放物品列表为空", None);
        }
        let digest_input = json!(["gm_warehouse_grant_items", account, clean]);
        let sha = nz_domain::hex::hex_lower(&Sha256::digest(W::canonical(&digest_input)?.as_bytes()));
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (actor, _) = self.session_tx(conn, session_id, true)?;
            let previous: Option<(String, String)> = conn
                .query_row(
                    "SELECT digest,response FROM warehouse_gm_receipts WHERE actor=? AND request_id=?",
                    params![actor, request_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((prev_digest, response)) = previous {
                if prev_digest != sha {
                    return w("request_conflict", "GM请求标识已绑定其他内容", None);
                }
                return serde_json::from_str(&response).map_err(|e| StoreError::Db(e.to_string()));
            }
            if !self.account_exists(account)? {
                return w("account", "目标账号尚未注册", None);
            }
            seed_tx(conn, account)?;
            let now = int_time();
            let mut rows = Vec::new();
            for reward in &clean {
                let (change, row) = warehouse_grant(self, conn, account, reward, now)?;
                let mut rm = Map::new();
                rm.insert(
                    "operation".into(),
                    change.map(|(op, _)| Value::from(op)).unwrap_or(Value::Null),
                );
                rm.insert("item".into(), row);
                rows.push(Value::Object(rm));
            }
            let mut result = Map::new();
            result.insert("actor".into(), Value::from(actor.clone()));
            result.insert("account".into(), Value::from(account));
            result.insert("request_id".into(), Value::from(request_id.clone()));
            result.insert("rewards".into(), Value::Array(clean.clone()));
            result.insert("items".into(), Value::Array(rows));
            result.insert("inventory_refresh_required".into(), Value::from(true));
            let raw = W::canonical(&Value::Object(result))?;
            conn.execute(
                "INSERT INTO warehouse_gm_receipts VALUES(?,?,?,?,?)",
                params![actor, request_id, sha, raw, now],
            )?;
            let mut details = Map::new();
            details.insert("target".into(), Value::from(account));
            details.insert("request_id".into(), Value::from(request_id.clone()));
            details.insert("rewards".into(), Value::Array(clean));
            audit_tx(conn, &actor, "gm_warehouse_grant_items", &Value::Object(details))?;
            serde_json::from_str(&raw).map_err(|e| StoreError::Db(e.to_string()))
        })
    }

    /// 对齐 `WarehouseStore.warehouse_operate`：单一事务内完成扣减/奖励/回执/审计。
    pub fn warehouse_operate<F>(
        &self,
        session_id: &str,
        account: &str,
        uin: i64,
        kind: &str,
        req: &Value,
        prepare: F,
        request_id: Option<&Value>,
    ) -> Result<Vec<Vec<u8>>, StoreError>
    where
        F: FnOnce(&WarehouseOutcome) -> Result<Vec<Vec<u8>>, StoreError>,
    {
        if !OPERATION_KINDS.contains(&kind) {
            return w("operation", "仓库操作类型无效", None);
        }
        let request_id = warehouse_request_id(request_id)?;
        let digest_input = json!([kind, req]);
        let sha = nz_domain::hex::hex_lower(&Sha256::digest(W::canonical(&digest_input)?.as_bytes()));
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (principal_account, principal_uin) = self.session_tx(conn, session_id, false)?;
            let req_uin_ok = match req.get("Uin") {
                Some(v) => v.as_i64() == Some(uin),
                None => true,
            };
            if principal_account != account || principal_uin != uin || !req_uin_ok {
                return Err(StoreError::Login("仓库请求身份与登录会话不一致".into()));
            }
            let previous: Option<(String, String)> = conn
                .query_row(
                    "SELECT digest,response FROM warehouse_receipts WHERE account=? AND request_id=?",
                    params![account, request_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((prev_digest, response)) = previous {
                if prev_digest != sha {
                    return w("request_conflict", "同一请求标识绑定了其他内容", None);
                }
                let arr: Value = serde_json::from_str(&response).map_err(|e| StoreError::Db(e.to_string()))?;
                let mut packets = Vec::new();
                for hex in arr.as_array().cloned().unwrap_or_default() {
                    let s = hex.as_str().unwrap_or("");
                    packets.push(nz_domain::hex::hex_decode(s).ok_or_else(|| StoreError::Db("bad receipt hex".into()))?);
                }
                return Ok(packets);
            }
            let config = config_tx(self, conn)?;
            if !config.published || !config.document["enabled"].as_bool().unwrap_or(false) {
                return w("disabled", "仓库本地规则尚未发布或已关闭", None);
            }
            let rules = config.document.clone();
            domains_tx(conn, &rules)?;
            seed_tx(conn, account)?;
            let now = int_time();
            let mut outcome = match kind {
                "decompose" => decompose_tx(self, conn, account, req, &rules, now, false)?,
                "material_decompose" => decompose_tx(self, conn, account, req, &rules, now, true)?,
                "compose" => compose_tx(self, conn, account, req, &rules, now, false)?,
                "material_compose" => compose_tx(self, conn, account, req, &rules, now, true)?,
                "gift" => exchange_tx(self, conn, account, req, &rules, now, true)?,
                "chest" => exchange_tx(self, conn, account, req, &rules, now, false)?,
                _ => expansion_tx(self, conn, account, req, &rules, now)?,
            };
            if !outcome.wallet_set {
                outcome.wallet = wallet_tx(conn, account)?;
            }
            let packets = prepare(&outcome)?;
            if packets.is_empty() {
                return w("operation", "Warehouse delivery requires native packets", None);
            }
            let encoded: Vec<String> = packets.iter().map(|p| nz_domain::hex::hex_lower(p)).collect();
            if encoded.iter().map(|s| s.len()).sum::<usize>() > 2_097_152 {
                return w("operation", "Warehouse receipt delivery exceeds byte budget", None);
            }
            let response = nz_tdr::canonical::dumps_python_default(&Value::Array(
                encoded.iter().map(|s| Value::from(s.clone())).collect(),
            ))
            .map_err(|e| StoreError::Db(format!("{e:?}")))?;
            conn.execute(
                "INSERT INTO warehouse_receipts VALUES(?,?,?,?,?,?)",
                params![account, request_id, sha, response, config.revision, now],
            )?;
            let mut details = Map::new();
            details.insert("request_id".into(), Value::from(request_id.clone()));
            details.insert("request".into(), req.clone());
            details.insert("revision".into(), Value::from(config.revision));
            details.insert("rules_digest".into(), Value::from(config.digest.clone()));
            details.insert("cost".into(), outcome.cost.to_json());
            let mut ups = Vec::new();
            for (op, row) in &outcome.updates {
                let mut um = Map::new();
                um.insert("op".into(), Value::from(*op));
                um.insert("gid".into(), Value::from(int_of(row, "gid")));
                um.insert("item_id".into(), Value::from(int_of(row, "item_id")));
                um.insert("quantity".into(), Value::from(int_of(row, "quantity")));
                ups.push(Value::Object(um));
            }
            details.insert("updates".into(), Value::Array(ups));
            details.insert("draws".into(), Value::Array(outcome.draws.clone()));
            let action = format!("client_warehouse_{kind}");
            audit_tx(conn, account, &action, &Value::Object(details))?;
            Ok(packets)
        })
    }
}


