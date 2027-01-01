//! 对齐 `nz_events_store.EventsStore`（含 `EventsService`/`AuthorizedEventsGM` 的仓储事务）
//! 与 `nz_events_native.native_operation/native_error` 的事务内逻辑。
//!
//! 所有写操作在 `BEGIN IMMEDIATE` 内执行；回执以 `(account, request_id)` 幂等并存储
//! 规范化 JSON（含投递包 hex）。原生活动的包编码由调用方 `prepare` 闭包在提交前完成。

use crate::gm::{audit_tx, next_gid_tx, require_account, seed_tx, with_immediate};
use crate::shop::{charge_tx, shop_error, wallet_tx, Wallet, BAD_PAY};
use crate::{int_time, DbItem, Store, StoreError, MAX_BALANCE};
use nz_domain::events_rules as E;
use nz_domain::events_rules::EventsError;
use nz_domain::inventory::{storage_location, storage_owner};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const PAGE: u16 = 14208;
pub const REQ_IDS: u16 = 64010;
pub const REQ_DRAW: u16 = 64012;
pub const REQ_CONFIRM: u16 = 64014;
pub const REQ_POOL: u16 = 64022;
pub const NATIVE_COMMANDS: [u16; 5] = [PAGE, REQ_IDS, REQ_DRAW, REQ_CONFIRM, REQ_POOL];
pub const NATIVE_SUCCESS: i64 = 33024;
pub const NATIVE_FAIL: i64 = 256;
pub const NOT_ENOUGH: i64 = 9478;
pub const POOL_CHANGED: i64 = 9481;
pub const NOT_IN_TIME: i64 = 9482;
pub const REEXCHANGE: i64 = 9477;
pub const USE_COMPONENT: i64 = 40;

fn ev_err(code: &'static str, message: impl Into<String>) -> StoreError {
    StoreError::Events(EventsError::new(code, message))
}

fn ev<T>(code: &'static str, message: impl Into<String>) -> Result<T, StoreError> {
    Err(ev_err(code, message))
}

pub(crate) fn next_gid_events_tx(conn: &Connection, account: &str) -> Result<i64, StoreError> {
    seed_tx(conn, account)?;
    let gid = next_gid_tx(conn, account).map_err(StoreError::Login)?;
    let conflict: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM events_fragment_props WHERE account=? AND gid=?",
            params![account, gid],
            |r| r.get(0),
        )
        .optional()?;
    if conflict.is_some() {
        return ev("inventory_bounds", "Reserved fragment GID allocation conflict");
    }
    Ok(gid)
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
pub(crate) struct Config {
    pub revision: i64,
    pub digest: String,
    pub document: Value,
    pub published: bool,
}

impl Config {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("revision".into(), Value::from(self.revision));
        m.insert("digest".into(), Value::from(self.digest.clone()));
        m.insert("document".into(), self.document.clone());
        m.insert("published".into(), Value::from(self.published));
        Value::Object(m)
    }
}

fn configuration_tx(store: &Store, conn: &Connection) -> Result<Config, StoreError> {
    let row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT revision,digest,document FROM events_configuration WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((revision, digest, document_text)) = row {
        let parsed = E::parse_config(document_text.as_bytes())?;
        let clean = E::validate_config(&parsed, &store.catalog)?;
        let actual = E::config_digest(&clean)?;
        if actual != digest {
            return ev("config_integrity", "Published configuration digest differs from document");
        }
        return Ok(Config { revision, digest, document: clean, published: true });
    }
    let document = store.template().clone();
    let digest = E::config_digest(&document)?;
    Ok(Config { revision: 0, digest, document, published: false })
}

fn request_id_value(value: &Value) -> Result<String, StoreError> {
    match value.as_str() {
        Some(s) => {
            let n = s.chars().count();
            if !(1..=256).contains(&n) || s.chars().any(|c| !(33..=126).contains(&(c as u32))) {
                return ev("invalid_request", "request_id requires 1..256 printable ASCII without whitespace");
            }
            Ok(s.to_string())
        }
        None => ev("invalid_request", "request_id requires 1..256 printable ASCII without whitespace"),
    }
}

fn request_digest(kind: &str, values: Value) -> Result<String, StoreError> {
    let input = json!([kind, values]);
    let canon = E::canonical(&input, E::MAX_CONFIG_BYTES)?;
    Ok(nz_domain::hex::hex_lower(&Sha256::digest(canon.as_bytes())))
}

fn previous_tx(conn: &Connection, account: &str, request_id: &str, digest: &str) -> Result<Option<Value>, StoreError> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT digest,response FROM events_receipts WHERE account=? AND request_id=?",
            params![account, request_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((stored_digest, response)) => {
            if stored_digest != digest {
                return ev("request_conflict", "A receipt already binds this request_id to different content");
            }
            let value: Value = serde_json::from_str(&response).map_err(|e| StoreError::Db(e.to_string()))?;
            Ok(Some(value))
        }
        None => Ok(None),
    }
}

fn receipt_tx(
    conn: &Connection,
    account: &str,
    request_id: &str,
    digest: &str,
    response: &Value,
    revision: i64,
    now: i64,
) -> Result<Value, StoreError> {
    let raw = E::canonical(response, E::MAX_RECEIPT_BYTES)?;
    conn.execute(
        "INSERT INTO events_receipts VALUES(?,?,?,?,?,?)",
        params![account, request_id, digest, raw, revision, now],
    )?;
    serde_json::from_str(&raw).map_err(|e| StoreError::Db(e.to_string()))
}

fn references(store: &Store, document: &Value) -> Result<Vec<i64>, StoreError> {
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let mut ids = std::collections::BTreeSet::new();
    for f in document["fragments"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = f["item_id"].as_i64() {
            ids.insert(id);
        }
    }
    for event in document["events"].as_array().cloned().unwrap_or_default() {
        for id in event["conditions"]["required_items"].as_array().cloned().unwrap_or_default() {
            if let Some(v) = id.as_i64() {
                ids.insert(v);
            }
        }
        for action in event["actions"].as_array().cloned().unwrap_or_default() {
            for id in action["conditions"]["required_items"].as_array().cloned().unwrap_or_default() {
                if let Some(v) = id.as_i64() {
                    ids.insert(v);
                }
            }
            let groups: Vec<Vec<Value>> = if action["kind"].as_str() == Some("claim") {
                vec![action["rewards"].as_array().cloned().unwrap_or_default()]
            } else {
                action["pool"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|p| p["rewards"].as_array().cloned().unwrap_or_default())
                    .collect()
            };
            for rewards in groups {
                for r in rewards {
                    if let Some(v) = r["item_id"].as_i64() {
                        ids.insert(v);
                    }
                }
            }
        }
    }
    Ok(ids.into_iter().collect())
}

fn fragment_balance(conn: &Connection, account: &str, item_id: i64) -> Result<i64, StoreError> {
    let row: Option<i64> = conn
        .query_row(
            "SELECT balance FROM events_fragments WHERE account=? AND item_id=?",
            params![account, item_id],
            |r| r.get(0),
        )
        .optional()?;
    let value = row.unwrap_or(0);
    if !(0..=MAX_BALANCE).contains(&value) {
        return ev("balance_corrupt", "Stored fragment balance outside signed-i32 range");
    }
    Ok(value)
}

fn fragment_change(
    conn: &Connection,
    account: &str,
    item_id: i64,
    delta: i64,
    request_id: &str,
    reason: &str,
    now: i64,
) -> Result<i64, StoreError> {
    if !(-MAX_BALANCE..=MAX_BALANCE).contains(&delta) {
        return ev("balance_bounds", "Fragment delta outside signed-i32 range");
    }
    let conflict: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM inventory WHERE account=? AND item_id=?",
            params![account, item_id],
            |r| r.get(0),
        )
        .optional()?;
    if conflict.is_some() {
        return ev("fragment_inventory_conflict", "Fragment exists in inventory; reviewed migration required");
    }
    let balance = fragment_balance(conn, account, item_id)? + delta;
    if balance < 0 {
        return ev("insufficient_fragments", "Fragment balance is insufficient");
    }
    if balance > MAX_BALANCE {
        return ev("balance_bounds", "Fragment balance would exceed signed-i32 range");
    }
    conn.execute(
        "INSERT INTO events_fragments VALUES(?,?,?) ON CONFLICT(account,item_id) DO UPDATE SET balance=excluded.balance",
        params![account, item_id, balance],
    )?;
    conn.execute(
        "INSERT INTO events_fragment_ledger(account,item_id,delta,balance,request_id,reason,at) VALUES(?,?,?,?,?,?,?)",
        params![account, item_id, delta, balance, request_id, reason, now],
    )?;
    Ok(balance)
}

fn balances_tx(conn: &Connection, account: &str, document: &Value) -> Result<Value, StoreError> {
    require_account(conn, account)?;
    let wallet = wallet_tx(conn, account)?;
    if ![wallet.nzx, wallet.gp, wallet.mp].iter().all(|v| (0..=MAX_BALANCE).contains(v)) {
        return ev("balance_corrupt", "Stored wallet outside signed-i32 range");
    }
    let rows: Vec<(i64, String)> = {
        let mut stmt = conn.prepare("SELECT item_id,label FROM events_fragment_types ORDER BY item_id")?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = Vec::new();
        for r in mapped {
            out.push(r?);
        }
        out
    };
    let active: Vec<i64> = document["fragments"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f["item_id"].as_i64())
        .collect();
    let mut fragments = Vec::new();
    for (item_id, label) in rows {
        let balance = fragment_balance(conn, account, item_id)?;
        let mut fm = Map::new();
        fm.insert("item_id".into(), Value::from(item_id));
        fm.insert("label".into(), Value::from(label));
        fm.insert("balance".into(), Value::from(balance));
        fm.insert("active".into(), Value::from(active.contains(&item_id)));
        fragments.push(Value::Object(fm));
    }
    let mut m = Map::new();
    m.insert("wallet".into(), wallet.to_json());
    m.insert("fragments".into(), Value::Array(fragments));
    Ok(Value::Object(m))
}

fn conditions_tx(conn: &Connection, account: &str, conditions: &Value, now: i64) -> Result<(), StoreError> {
    let level = conditions["min_level"].as_i64().unwrap_or(0);
    if level > E::AUTHORITATIVE_LEVEL {
        return ev("condition_level", "Current authoritative player level is below the configured condition");
    }
    for item_id in conditions["required_items"].as_array().cloned().unwrap_or_default() {
        let id = item_id.as_i64().unwrap_or(0);
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT expire_time,quantity FROM inventory WHERE account=? AND item_id=?",
                params![account, id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let ok = match row {
            Some((expire, quantity)) => quantity >= 1 && (expire == -1 || expire > now),
            None => false,
        };
        if !ok {
            return ev("condition_item", "Required live inventory item was not found");
        }
    }
    for frag in conditions["required_fragments"].as_array().cloned().unwrap_or_default() {
        let id = frag["item_id"].as_i64().unwrap_or(0);
        let qty = frag["quantity"].as_i64().unwrap_or(0);
        if fragment_balance(conn, account, id)? < qty {
            return ev("condition_fragment", "Required fragment balance was not met");
        }
    }
    Ok(())
}

fn funds_check_tx(conn: &Connection, account: &str, action: &Value, count: i64) -> Result<Wallet, StoreError> {
    let wallet = wallet_tx(conn, account)?;
    if ![wallet.nzx, wallet.gp, wallet.mp].iter().all(|v| (0..=MAX_BALANCE).contains(v)) {
        return ev("balance_corrupt", "Stored wallet outside signed-i32 range");
    }
    let wallet_cost = &action["cost"]["wallet"];
    for key in ["nzx", "gp", "mp"] {
        let v = wallet_cost[key].as_i64().unwrap_or(0);
        if v * count > MAX_BALANCE {
            return ev("balance_bounds", "Batch wallet cost exceeds signed-i32 range");
        }
    }
    for key in ["nzx", "gp", "mp"] {
        let v = wallet_cost[key].as_i64().unwrap_or(0);
        if wallet.get(key) < v * count {
            return ev("insufficient_wallet", "Wallet balance is insufficient");
        }
    }
    for value in action["cost"]["fragments"].as_array().cloned().unwrap_or_default() {
        let id = value["item_id"].as_i64().unwrap_or(0);
        let amount = value["quantity"].as_i64().unwrap_or(0) * count;
        if amount > MAX_BALANCE {
            return ev("balance_bounds", "Batch fragment cost exceeds signed-i32 range");
        }
        if fragment_balance(conn, account, id)? < amount {
            return ev("insufficient_fragments", "Fragment balance is insufficient");
        }
    }
    Ok(wallet)
}

fn enabled_tx(event: &Value, action: &Value, now: i64) -> Result<(), StoreError> {
    if !event["enabled"].as_bool().unwrap_or(false) || !action["enabled"].as_bool().unwrap_or(false) {
        return ev("disabled", "Configured event/action is disabled");
    }
    let starts = event["starts_at"].as_i64().unwrap_or(0);
    if starts != 0 && now < starts {
        return ev("not_started", "Event has not started");
    }
    let ends = event["ends_at"].as_i64().unwrap_or(0);
    if ends != 0 && now >= ends {
        return ev("ended", "Event has ended");
    }
    Ok(())
}

fn usage_tx(
    conn: &Connection,
    account: &str,
    event_id: &str,
    action_id: &str,
    count: i64,
    limits: &Value,
    now: i64,
) -> Result<Value, StoreError> {
    let row: Option<(i64, i64, i64, i64)> = conn
        .query_row(
            "SELECT total,day,daily,last_at FROM events_action_usage WHERE account=? AND event_id=? AND action_id=?",
            params![account, event_id, action_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let day = now / 86400;
    let (total, daily, last) = match row {
        Some((total, row_day, daily, last)) => (total, if row_day == day { daily } else { 0 }, last),
        None => (0, 0, 0),
    };
    if total < 0 || daily < 0 {
        return ev("usage_corrupt", "Stored event usage is invalid");
    }
    if total + count > MAX_BALANCE || daily + count > MAX_BALANCE {
        return ev("usage_limit", "Event counter capacity exceeded");
    }
    let lim_total = limits["total"].as_i64().unwrap_or(0);
    let lim_daily = limits["daily"].as_i64().unwrap_or(0);
    let lim_cooldown = limits["cooldown_seconds"].as_i64().unwrap_or(0);
    if lim_total != 0 && total + count > lim_total {
        return ev("total_limit", "Total event action limit reached");
    }
    if lim_daily != 0 && daily + count > lim_daily {
        return ev("daily_limit", "Daily event action limit reached");
    }
    if lim_cooldown != 0 && row.is_some() && now < last + lim_cooldown {
        return ev("cooldown", "Event action cooldown is active");
    }
    if lim_cooldown != 0 && count > 1 {
        return ev("cooldown", "Cooldown actions accept a single execution per request");
    }
    let mut m = Map::new();
    m.insert("total".into(), Value::from(total + count));
    m.insert("day".into(), Value::from(day));
    m.insert("daily".into(), Value::from(daily + count));
    m.insert("last_at".into(), Value::from(now));
    Ok(Value::Object(m))
}

pub(crate) struct Grant {
    pub operation: i64,
    pub effect: String,
    pub item: Value,
    pub gid: i64,
}

/// 对齐 `EventsStore._grant`。
pub(crate) fn grant_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    reward: &Value,
    now: i64,
) -> Result<Grant, StoreError> {
    let items = store.catalog.items().map_err(StoreError::Catalog)?;
    let reward_item_id = reward["item_id"].as_i64().unwrap_or(0);
    let item = match items.get(reward_item_id) {
        Some(i) => i,
        None => return ev("unknown_item", "Reward disappeared from the trusted catalog"),
    };
    let reserved: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM events_fragment_types WHERE item_id=?",
            params![item.id],
            |r| r.get(0),
        )
        .optional()?;
    if reserved.is_some() {
        return ev("fragment_domain_conflict", "A reserved fragment uses its own ledger");
    }
    let row: Option<DbItem> = conn
        .query_row(
            "SELECT * FROM inventory WHERE account=? AND item_id=?",
            params![account, item.id],
            crate::row_to_item,
        )
        .optional()?;
    if let Some(prev) = &row {
        if (prev.item.res1, prev.item.res2) != (item.res1, item.res2) {
            return ev("catalog_mismatch", "Existing inventory resource differs from trusted catalog");
        }
    }
    let mut quantity = reward["quantity"].as_i64().unwrap_or(1);
    let period = reward["period_hours"].as_i64().unwrap_or(-1);
    let expires;
    let hours;
    let changed_op;
    let effect: String;
    if E::stackable(item) {
        if let Some(prev) = &row {
            quantity += prev.item.quantity;
        }
        if quantity > MAX_BALANCE {
            return ev("inventory_full", "Reward stack capacity exceeded");
        }
        expires = -1;
        hours = 0;
        changed_op = if row.is_some() { 4 } else { 1 };
        effect = "stack_added".into();
    } else {
        quantity = match &row {
            Some(prev) => prev.item.quantity,
            None => 1,
        };
        let prev_permanent = row.as_ref().map(|p| p.item.expire_time == -1).unwrap_or(false);
        expires = if period == -1 || prev_permanent {
            -1
        } else {
            let base = match &row {
                Some(prev) => now.max(prev.item.expire_time),
                None => now,
            };
            base + period * 3600
        };
        hours = if expires == -1 { -1 } else { (expires - now + 3599) / 3600 };
        if hours > MAX_BALANCE {
            return ev("inventory_bounds", "Accumulated reward duration exceeds wire signed-i32 hours");
        }
        changed_op = if row.is_some() { 3 } else { 1 };
        effect = if prev_permanent {
            "already_permanent".into()
        } else if row.is_some() {
            "extended".into()
        } else {
            "granted".into()
        };
    }
    let gid;
    if let Some(prev) = &row {
        conn.execute(
            "UPDATE inventory SET quantity=?,expire_time=?,availability_hours=? WHERE account=? AND gid=?",
            params![quantity, expires, hours, account, prev.item.gid],
        )?;
        gid = prev.item.gid;
    } else {
        let total: i64 = conn.query_row(
            "SELECT COUNT(*) FROM inventory WHERE account=?",
            params![account],
            |r| r.get(0),
        )?;
        if total >= crate::shop::MAX_ITEMS {
            return ev("inventory_full", "Warehouse item limit reached");
        }
        gid = next_gid_events_tx(conn, account)?;
        conn.execute(
            "INSERT INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity,expire_time,availability_hours,obtained_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                account,
                gid,
                item.id,
                item.res1,
                item.res2,
                storage_owner(),
                storage_location(),
                item.durable_max,
                item.durable_max,
                quantity,
                expires,
                hours,
                now
            ],
        )?;
    }
    let changed: DbItem = conn.query_row(
        "SELECT * FROM inventory WHERE account=? AND gid=?",
        params![account, gid],
        crate::row_to_item,
    )?;
    Ok(Grant { operation: changed_op, effect, gid, item: changed.to_json() })
}

fn execute_tx(
    store: &Store,
    conn: &Connection,
    account: &str,
    uin: i64,
    config: &Config,
    event_id: &str,
    action_id: &str,
    request_id: &str,
    count: i64,
    now: i64,
) -> Result<Value, StoreError> {
    if !config.published {
        return ev("unpublished", "Events template requires an explicit GM publication");
    }
    let (event, action) = E::find_action(&config.document, event_id, action_id)?;
    enabled_tx(&event, &action, now)?;
    if action["kind"].as_str() == Some("claim") && count != 1 {
        return ev("invalid_request", "Claim actions execute once per request");
    }
    seed_tx(conn, account)?;
    conditions_tx(conn, account, &event["conditions"], now)?;
    conditions_tx(conn, account, &action["conditions"], now)?;
    let usage = usage_tx(conn, account, event_id, action_id, count, &action["limits"], now)?;
    let mut cost = Wallet::zero();
    for key in ["nzx", "gp", "mp"] {
        let v = action["cost"]["wallet"][key].as_i64().unwrap_or(0);
        cost.set(key, v * count);
    }
    for v in [cost.nzx, cost.gp, cost.mp] {
        if v > MAX_BALANCE {
            return ev("balance_bounds", "Batch wallet cost exceeds signed-i32 range");
        }
    }
    funds_check_tx(conn, account, &action, count)?;
    let mut fragment_cost: Vec<Value> = Vec::new();
    for value in action["cost"]["fragments"].as_array().cloned().unwrap_or_default() {
        let item_id = value["item_id"].as_i64().unwrap_or(0);
        let amount = value["quantity"].as_i64().unwrap_or(0) * count;
        if amount > MAX_BALANCE {
            return ev("balance_bounds", "Batch fragment cost exceeds signed-i32 range");
        }
        fragment_change(conn, account, item_id, -amount, request_id, "event_cost", now)?;
        let mut fm = Map::new();
        fm.insert("item_id".into(), Value::from(item_id));
        fm.insert("quantity".into(), Value::from(amount));
        fragment_cost.push(Value::Object(fm));
    }
    charge_tx(conn, account, &cost)?;
    let mut draws: Vec<Value> = Vec::new();
    let mut updates: Vec<Value> = Vec::new();
    let kind = action["kind"].as_str().unwrap_or("claim");
    for index in 0..count {
        let rewards: Vec<Value>;
        let entry_id: Value;
        let roll: Value;
        let total: Value;
        if kind == "lottery" {
            let pool = action["pool"].as_array().cloned().unwrap_or_default();
            let sum: i64 = pool.iter().map(|e| e["weight"].as_i64().unwrap_or(0)).sum();
            let r = randbelow(sum.max(0) as u64)? as i64;
            let mut cursor = r;
            let mut selected = pool.last().cloned().unwrap_or(Value::Null);
            for entry in &pool {
                let w = entry["weight"].as_i64().unwrap_or(0);
                if cursor < w {
                    selected = entry.clone();
                    break;
                }
                cursor -= w;
            }
            rewards = selected["rewards"].as_array().cloned().unwrap_or_default();
            entry_id = selected["id"].clone();
            roll = Value::from(r);
            total = Value::from(sum);
        } else {
            rewards = action["rewards"].as_array().cloned().unwrap_or_default();
            entry_id = Value::Null;
            roll = Value::Null;
            total = Value::Null;
        }
        let mut grants: Vec<Value> = Vec::new();
        for reward in &rewards {
            if reward["kind"].as_str() == Some("fragment") {
                let item_id = reward["item_id"].as_i64().unwrap_or(0);
                let balance = fragment_change(
                    conn,
                    account,
                    item_id,
                    reward["quantity"].as_i64().unwrap_or(0),
                    request_id,
                    "event_reward",
                    now,
                )?;
                let mut gm = Map::new();
                gm.insert("reward".into(), reward.clone());
                gm.insert("balance".into(), Value::from(balance));
                gm.insert("effect".into(), Value::from("fragment_added"));
                grants.push(Value::Object(gm));
            } else {
                let grant = grant_tx(store, conn, account, reward, now)?;
                let mut gm = Map::new();
                gm.insert("reward".into(), reward.clone());
                gm.insert("gid".into(), Value::from(grant.gid));
                gm.insert("effect".into(), Value::from(grant.effect.clone()));
                grants.push(Value::Object(gm));
                updates.push(grant.item.clone());
            }
        }
        let mut dm = Map::new();
        dm.insert("index".into(), Value::from(index));
        dm.insert("entry_id".into(), entry_id);
        dm.insert("roll".into(), roll);
        dm.insert("total_weight".into(), total);
        dm.insert("grants".into(), Value::Array(grants));
        draws.push(Value::Object(dm));
    }
    conn.execute(
        "INSERT INTO events_action_usage VALUES(?,?,?,?,?,?,?) ON CONFLICT(account,event_id,action_id) DO UPDATE SET total=excluded.total,day=excluded.day,daily=excluded.daily,last_at=excluded.last_at",
        params![
            account,
            event_id,
            action_id,
            usage["total"].as_i64().unwrap_or(0),
            usage["day"].as_i64().unwrap_or(0),
            usage["daily"].as_i64().unwrap_or(0),
            usage["last_at"].as_i64().unwrap_or(0)
        ],
    )?;
    let balances = balances_tx(conn, account, &config.document)?;
    let mut cost_m = Map::new();
    cost_m.insert("wallet".into(), cost.to_json());
    cost_m.insert("fragments".into(), Value::Array(fragment_cost));
    let mut m = Map::new();
    m.insert("api_version".into(), Value::from(1));
    m.insert("operation".into(), Value::from(kind));
    m.insert("native_opcode".into(), Value::Null);
    m.insert("request_id".into(), Value::from(request_id));
    m.insert("account".into(), Value::from(account));
    m.insert("uin".into(), Value::from(uin));
    m.insert("event_id".into(), Value::from(event_id));
    m.insert("action_id".into(), Value::from(action_id));
    m.insert("count".into(), Value::from(count));
    m.insert("revision".into(), Value::from(config.revision));
    m.insert("config_digest".into(), Value::from(config.digest.clone()));
    m.insert("at".into(), Value::from(now));
    m.insert("cost".into(), Value::Object(cost_m));
    m.insert("draws".into(), Value::Array(draws));
    m.insert("updates".into(), Value::Array(updates));
    m.insert("balances".into(), balances);
    m.insert("usage".into(), usage);
    Ok(Value::Object(m))
}

impl Store {
    pub fn gm_events_configuration(&self, session_id: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        Ok(configuration_tx(self, &conn)?.to_json())
    }

    pub fn gm_events_validate_config(&self, session_id: &str, document: &Value) -> Result<Value, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        let clean = E::validate_config(document, &self.catalog)?;
        let digest = E::config_digest(&clean)?;
        let refs = references(self, &clean)?;
        let items = self.catalog.items().map_err(StoreError::Catalog)?;
        let mut ref_rows = Vec::new();
        for id in refs {
            let item = items.get(id);
            let mut rm = Map::new();
            rm.insert("item_id".into(), Value::from(id));
            rm.insert("name".into(), Value::from(item.map(|i| i.name.clone()).unwrap_or_default()));
            rm.insert("chinese".into(), Value::from(item.map(|i| i.chinese.clone()).unwrap_or_default()));
            rm.insert("source_line".into(), Value::from(item.map(|i| i.source_line as u64).unwrap_or(0)));
            ref_rows.push(Value::Object(rm));
        }
        let mut m = Map::new();
        m.insert("valid".into(), Value::from(true));
        m.insert("digest".into(), Value::from(digest));
        m.insert("document".into(), clean);
        m.insert("item_references".into(), Value::Array(ref_rows));
        m.insert("native_opcode".into(), Value::Null);
        Ok(Value::Object(m))
    }

    pub fn gm_events_save_config(
        &self,
        session_id: &str,
        document: &Value,
        expected_revision: &Value,
    ) -> Result<Value, StoreError> {
        E::integer(expected_revision, "expected_revision", 0, MAX_BALANCE)?;
        let expected = expected_revision.as_i64().unwrap_or(0);
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (actor, _) = self.session_tx(conn, session_id, true)?;
            let clean = E::validate_config(document, &self.catalog)?;
            let current = configuration_tx(self, conn)?;
            if current.revision != expected {
                return ev("revision_conflict", "Configuration changed; reload its current revision");
            }
            let revision = current.revision + 1;
            E::integer(&Value::from(revision), "next revision", 1, MAX_BALANCE)?;
            let raw = E::canonical(&clean, E::MAX_CONFIG_BYTES)?;
            let digest = E::config_digest(&clean)?;
            let now = int_time();
            for fragment in clean["fragments"].as_array().cloned().unwrap_or_default() {
                let item_id = fragment["item_id"].as_i64().unwrap_or(0);
                let existing: Option<i64> = conn
                    .query_row("SELECT 1 FROM inventory WHERE item_id=? LIMIT 1", params![item_id], |r| r.get(0))
                    .optional()?;
                if existing.is_some() {
                    return ev("fragment_inventory_conflict", "Existing inventory contains fragment; explicit reviewed migration required");
                }
                conn.execute(
                    "INSERT INTO events_fragment_types VALUES(?,?,?) ON CONFLICT(item_id) DO UPDATE SET label=excluded.label,catalog_sha256=excluded.catalog_sha256",
                    params![item_id, fragment["label"].as_str().unwrap_or(""), clean["catalog_sha256"].as_str().unwrap_or("")],
                )?;
            }
            let reserved: Vec<i64> = {
                let mut stmt = conn.prepare("SELECT item_id FROM events_fragment_types")?;
                let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            for event in clean["events"].as_array().cloned().unwrap_or_default() {
                for action in event["actions"].as_array().cloned().unwrap_or_default() {
                    let groups: Vec<Vec<Value>> = if action["kind"].as_str() == Some("claim") {
                        vec![action["rewards"].as_array().cloned().unwrap_or_default()]
                    } else {
                        action["pool"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default()
                            .iter()
                            .map(|p| p["rewards"].as_array().cloned().unwrap_or_default())
                            .collect()
                    };
                    for rewards in groups {
                        for r in rewards {
                            if r["kind"].as_str() == Some("item")
                                && reserved.contains(&r["item_id"].as_i64().unwrap_or(0))
                            {
                                return ev("fragment_domain_conflict", "Reserved fragment ledger item cannot become inventory reward");
                            }
                        }
                    }
                }
            }
            conn.execute(
                "INSERT INTO events_configuration VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,document=excluded.document,at=excluded.at,actor=excluded.actor",
                params![revision, digest, raw, now, actor],
            )?;
            let mut details = Map::new();
            details.insert("actor".into(), Value::from(actor.clone()));
            details.insert("revision".into(), Value::from(revision));
            details.insert("digest".into(), Value::from(digest.clone()));
            details.insert("previous_digest".into(), Value::from(current.digest.clone()));
            let ids: Vec<Value> = clean["events"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|e| e["id"].clone())
                .collect();
            details.insert("events".into(), Value::Array(ids));
            audit_tx(conn, &actor, "gm_events_config", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("revision".into(), Value::from(revision));
            m.insert("digest".into(), Value::from(digest));
            m.insert("published".into(), Value::from(true));
            m.insert("document".into(), clean);
            Ok(Value::Object(m))
        })
    }

    pub fn gm_events_catalog(&self, session_id: &str, query: &str, limit: &Value) -> Result<Vec<Value>, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        if query.chars().count() > 80 {
            return ev("invalid_request", "Catalog query exceeds 80 characters");
        }
        E::integer(limit, "limit", 1, 200)?;
        let limit = limit.as_i64().unwrap_or(100);
        let q = query.to_lowercase();
        let items = self.catalog.items().map_err(StoreError::Catalog)?;
        let mut rows = Vec::new();
        for item in items.values() {
            let hay = format!("{} {} {}", item.id, item.name, item.chinese).to_lowercase();
            if !hay.contains(&q) {
                continue;
            }
            let mut m = Map::new();
            m.insert("item_id".into(), Value::from(item.id));
            m.insert("name".into(), Value::from(item.name.clone()));
            m.insert("chinese".into(), Value::from(item.chinese.clone()));
            m.insert("stackable".into(), Value::from(E::stackable(item)));
            m.insert("res1".into(), Value::from(item.res1));
            m.insert("res2".into(), Value::from(item.res2));
            m.insert("source_line".into(), Value::from(item.source_line as u64));
            rows.push(Value::Object(m));
            if rows.len() as i64 >= limit {
                break;
            }
        }
        Ok(rows)
    }

    pub fn gm_events_balances(&self, session_id: &str, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        let config = configuration_tx(self, &conn)?;
        balances_tx(&conn, account, &config.document)
    }

    pub fn gm_events_adjust_fragments(
        &self,
        session_id: &str,
        account: &str,
        item_id: &Value,
        delta: &Value,
        request_id: &Value,
        reason: &Value,
    ) -> Result<Value, StoreError> {
        let item_id = E::integer(item_id, "item_id", 1, MAX_BALANCE)?;
        let delta = E::integer(delta, "delta", -MAX_BALANCE, MAX_BALANCE)?;
        if delta == 0 {
            return ev("invalid_request", "Fragment adjustment must be nonzero");
        }
        let reason = E::text(reason, "reason", 240)?;
        let request_id = request_id_value(request_id)?;
        let now = int_time();
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (actor, _) = self.session_tx(conn, session_id, true)?;
            require_account(conn, account)?;
            let digest = request_digest(
                "gm_adjust",
                json!({"actor": actor, "item_id": item_id, "delta": delta, "reason": reason}),
            )?;
            if let Some(prev) = previous_tx(conn, account, &request_id, &digest)? {
                return Ok(prev);
            }
            let config = configuration_tx(self, conn)?;
            let active = config.document["fragments"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .any(|f| f["item_id"].as_i64() == Some(item_id));
            if !config.published || !active {
                return ev("unknown_fragment", "Publish a configuration containing this real fragment first");
            }
            let balance = fragment_change(
                conn,
                account,
                item_id,
                delta,
                &request_id,
                &format!("gm:{reason}"),
                now,
            )?;
            let mut response = Map::new();
            response.insert("api_version".into(), Value::from(1));
            response.insert("operation".into(), Value::from("gm_adjust"));
            response.insert("account".into(), Value::from(account));
            response.insert("actor".into(), Value::from(actor));
            response.insert("item_id".into(), Value::from(item_id));
            response.insert("delta".into(), Value::from(delta));
            response.insert("balance".into(), Value::from(balance));
            response.insert("request_id".into(), Value::from(request_id.clone()));
            response.insert("revision".into(), Value::from(config.revision));
            response.insert("at".into(), Value::from(now));
            let response = Value::Object(response);
            audit_tx(conn, account, "gm_events_fragment_adjust", &response)?;
            receipt_tx(conn, account, &request_id, &digest, &response, config.revision, now)
        })
    }

    pub fn events_activities(&self, session_id: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        let (account, _) = self.session_tx(&conn, session_id, false)?;
        let config = configuration_tx(self, &conn)?;
        let now = int_time();
        let mut rows = Vec::new();
        for event in config.document["events"].as_array().cloned().unwrap_or_default() {
            let mut actions = Vec::new();
            for action in event["actions"].as_array().cloned().unwrap_or_default() {
                let reason: Option<&'static str> = (|| {
                    if !config.published {
                        return Some("unpublished");
                    }
                    if enabled_tx(&event, &action, now).is_err() {
                        return Some(match enabled_tx(&event, &action, now) {
                            Err(StoreError::Events(e)) => e.code,
                            _ => "disabled",
                        });
                    }
                    if conditions_tx(&conn, &account, &event["conditions"], now).is_err()
                        || conditions_tx(&conn, &account, &action["conditions"], now).is_err()
                    {
                        return Some(match conditions_tx(&conn, &account, &action["conditions"], now) {
                            Err(StoreError::Events(e)) => e.code,
                            _ => "condition_item",
                        });
                    }
                    if let Err(StoreError::Events(e)) = usage_tx(
                        &conn,
                        &account,
                        event["id"].as_str().unwrap_or(""),
                        action["id"].as_str().unwrap_or(""),
                        1,
                        &action["limits"],
                        now,
                    ) {
                        return Some(e.code);
                    }
                    if let Err(StoreError::Events(e)) = funds_check_tx(&conn, &account, &action, 1) {
                        return Some(e.code);
                    }
                    None
                })();
                let mut am = Map::new();
                am.insert("id".into(), action["id"].clone());
                am.insert("label".into(), action["label"].clone());
                am.insert("kind".into(), action["kind"].clone());
                am.insert("available".into(), Value::from(reason.is_none()));
                am.insert(
                    "unavailable_reason".into(),
                    reason.map(Value::from).unwrap_or(Value::Null),
                );
                am.insert("cost".into(), action["cost"].clone());
                actions.push(Value::Object(am));
            }
            let mut em = Map::new();
            em.insert("id".into(), event["id"].clone());
            em.insert("title".into(), event["title"].clone());
            em.insert("button".into(), event["button"].clone());
            em.insert(
                "enabled".into(),
                Value::from(event["enabled"].as_bool().unwrap_or(false) && config.published),
            );
            em.insert("starts_at".into(), event["starts_at"].clone());
            em.insert("ends_at".into(), event["ends_at"].clone());
            em.insert("actions".into(), Value::Array(actions));
            rows.push(Value::Object(em));
        }
        let balances = balances_tx(&conn, &account, &config.document)?;
        let mut m = Map::new();
        m.insert("api_version".into(), Value::from(1));
        m.insert("native_opcode".into(), Value::Null);
        m.insert("revision".into(), Value::from(config.revision));
        m.insert("digest".into(), Value::from(config.digest.clone()));
        m.insert("published".into(), Value::from(config.published));
        m.insert("authoritative_level".into(), Value::from(E::AUTHORITATIVE_LEVEL));
        m.insert("events".into(), Value::Array(rows));
        m.insert("balances".into(), balances);
        Ok(Value::Object(m))
    }

    pub fn events_activate(
        &self,
        session_id: &str,
        event_id: &Value,
        action_id: &Value,
        request_id: &Value,
        count: &Value,
        prepare: Option<&dyn Fn(&Value) -> Result<Value, StoreError>>,
    ) -> Result<Value, StoreError> {
        let event_id = E::logical_id(event_id, "event_id")?;
        let action_id = E::logical_id(action_id, "action_id")?;
        let request_id = request_id_value(request_id)?;
        let count = E::integer(count, "count", 1, E::MAX_DRAW_COUNT)?;
        let digest = request_digest(
            "activate",
            json!({"event_id": event_id, "action_id": action_id, "count": count}),
        )?;
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (account, uin) = self.session_tx(conn, session_id, false)?;
            if let Some(prev) = previous_tx(conn, &account, &request_id, &digest)? {
                return Ok(prev);
            }
            let config = configuration_tx(self, conn)?;
            let now = int_time();
            let outcome = execute_tx(self, conn, &account, uin, &config, &event_id, &action_id, &request_id, count, now)?;
            let outcome_raw = E::canonical(&outcome, E::MAX_RECEIPT_BYTES)?;
            let outcome: Value = serde_json::from_str(&outcome_raw).map_err(|e| StoreError::Db(e.to_string()))?;
            let delivery = match prepare {
                Some(f) => {
                    let copy: Value = serde_json::from_str(&outcome_raw).map_err(|e| StoreError::Db(e.to_string()))?;
                    f(&copy)?
                }
                None => Value::Null,
            };
            let mut response = Map::new();
            response.insert("outcome".into(), outcome.clone());
            response.insert("delivery".into(), delivery);
            let response = Value::Object(response);
            let mut details = Map::new();
            details.insert("request_id".into(), Value::from(request_id.clone()));
            details.insert("event_id".into(), Value::from(event_id.clone()));
            details.insert("action_id".into(), Value::from(action_id.clone()));
            details.insert("count".into(), Value::from(count));
            details.insert("revision".into(), Value::from(config.revision));
            details.insert("digest".into(), Value::from(config.digest.clone()));
            details.insert("draws".into(), outcome["draws"].clone());
            let action = format!("events_{}", outcome["operation"].as_str().unwrap_or(""));
            audit_tx(conn, &account, &action, &Value::Object(details))?;
            receipt_tx(conn, &account, &request_id, &digest, &response, config.revision, now)
        })
    }

    pub fn gm_events_preview(
        &self,
        session_id: &str,
        account: &str,
        event_id: &Value,
        action_id: &Value,
        count: &Value,
    ) -> Result<Value, StoreError> {
        let event_id = E::logical_id(event_id, "event_id")?;
        let action_id = E::logical_id(action_id, "action_id")?;
        let count = E::integer(count, "count", 1, E::MAX_DRAW_COUNT)?;
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result: Result<Value, StoreError> = (|| {
            let (actor, _) = self.session_tx(&conn, session_id, true)?;
            require_account(&conn, account)?;
            let uin: i64 = conn.query_row(
                "SELECT uin FROM accounts WHERE account=?",
                params![account],
                |r| r.get(0),
            )?;
            let config = configuration_tx(self, &conn)?;
            let request_id = format!("preview:{}", random_hex(12)?);
            let outcome = execute_tx(
                self,
                &conn,
                account,
                uin,
                &config,
                &event_id,
                &action_id,
                &request_id,
                count,
                int_time(),
            )?;
            let raw = E::canonical(&outcome, E::MAX_RECEIPT_BYTES)?;
            let outcome: Value = serde_json::from_str(&raw).map_err(|e| StoreError::Db(e.to_string()))?;
            Ok(json!({"actor": actor, "outcome": outcome, "revision": config.revision}))
        })();
        let _ = conn.execute_batch("ROLLBACK");
        let value = result?;
        let actor = value["actor"].as_str().unwrap_or("").to_string();
        let outcome = value["outcome"].clone();
        let revision = value["revision"].as_i64().unwrap_or(0);
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let audit_result: Result<Value, StoreError> = (|| {
            self.session_tx(&conn, session_id, true)?;
            let mut details = Map::new();
            details.insert("actor".into(), Value::from(actor));
            details.insert("event_id".into(), Value::from(event_id.clone()));
            details.insert("action_id".into(), Value::from(action_id.clone()));
            details.insert("count".into(), Value::from(count));
            details.insert("revision".into(), Value::from(revision));
            details.insert("rollback_only".into(), Value::from(true));
            audit_tx(&conn, account, "gm_events_preview", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("preview".into(), Value::from(true));
            m.insert("rollback_only".into(), Value::from(true));
            m.insert("native_opcode".into(), Value::Null);
            m.insert("outcome".into(), outcome);
            Ok(Value::Object(m))
        })();
        match audit_result {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn gm_events_migrate_fragments(
        &self,
        session_id: &str,
        account: &str,
        item_ids: &Value,
        request_id: &Value,
        reason: &Value,
    ) -> Result<Value, StoreError> {
        let ids: Vec<i64> = match item_ids.as_array() {
            Some(arr) if (1..=64).contains(&arr.len()) => {
                let mut out = Vec::new();
                for v in arr {
                    match E::integer(v, "item_id", 1, MAX_BALANCE) {
                        Ok(id) => out.push(id),
                        Err(e) => return Err(StoreError::Events(e)),
                    }
                }
                out
            }
            _ => return ev("invalid_request", "Migration requires 1..64 explicit fragment IDs"),
        };
        let mut sorted_ids = ids.clone();
        sorted_ids.sort_unstable();
        sorted_ids.dedup();
        if sorted_ids.len() != ids.len() {
            return ev("invalid_request", "Duplicate migration fragment ID");
        }
        let request_id = request_id_value(request_id)?;
        let reason = E::text(reason, "reason", 240)?;
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (actor, _) = self.session_tx(conn, session_id, true)?;
            require_account(conn, account)?;
            let digest = request_digest(
                "gm_fragment_migrate",
                json!({"actor": actor, "item_ids": sorted_ids, "reason": reason}),
            )?;
            if let Some(prev) = previous_tx(conn, account, &request_id, &digest)? {
                return Ok(prev);
            }
            let config = configuration_tx(self, conn)?;
            let now = int_time();
            let items = self.catalog.items().map_err(StoreError::Catalog)?;
            let reserved: Vec<i64> = {
                let mut stmt = conn.prepare("SELECT item_id FROM events_fragment_types")?;
                let rows = stmt.query_map([], |r| r.get::<_, i64>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            let active: Vec<(i64, Value)> = config.document["fragments"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter_map(|f| f["item_id"].as_i64().map(|id| (id, f.clone())))
                .collect();
            let mut allowed: Vec<i64> = reserved.clone();
            for (id, _) in &active {
                if !allowed.contains(id) {
                    allowed.push(*id);
                }
            }
            let mut transfers: Vec<Map<String, Value>> = Vec::new();
            for item_id in &ids {
                let item = items.get(*item_id);
                let real = match item {
                    Some(it) => {
                        E::stackable(it) && format!("{}{}", it.name, it.chinese).contains("碎片")
                    }
                    None => false,
                };
                if !allowed.contains(item_id) || !real {
                    return ev("unknown_fragment", "Migration ID is not a configured real fragment counter");
                }
                let item = item.unwrap();
                let row: Option<DbItem> = conn
                    .query_row(
                        "SELECT * FROM inventory WHERE account=? AND item_id=?",
                        params![account, item_id],
                        crate::row_to_item,
                    )
                    .optional()?;
                let row = match row {
                    Some(r) => r,
                    None => continue,
                };
                if (row.item.res1, row.item.res2) != (item.res1, item.res2)
                    || row.item.owner != 0
                    || row.item.location != -1
                    || row.item.expire_time != -1
                    || row.item.durable_max != item.durable_max
                {
                    return ev(
                        "migration_invalid_prop",
                        "Legacy fragment must match catalog and be loose permanent warehouse storage",
                    );
                }
                let owns: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM inventory WHERE account=? AND owner=? LIMIT 1",
                        params![account, row.item.gid],
                        |r| r.get(0),
                    )
                    .optional()?;
                if owns.is_some() {
                    return ev("migration_invalid_prop", "Legacy fragment unexpectedly owns equipment");
                }
                let selected: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM role_selection WHERE account=? AND gid=?",
                        params![account, row.item.gid],
                        |r| r.get(0),
                    )
                    .optional()?;
                if selected.is_some() {
                    return ev(
                        "migration_invalid_prop",
                        "Legacy fragment unexpectedly participates in role selection",
                    );
                }
                let balance = fragment_balance(conn, account, *item_id)?;
                if balance + row.item.quantity > MAX_BALANCE {
                    return ev("balance_bounds", "Migration would overflow fragment ledger balance");
                }
                let mut tm = Map::new();
                tm.insert("item_id".into(), Value::from(*item_id));
                tm.insert("gid".into(), Value::from(row.item.gid));
                tm.insert("quantity".into(), Value::from(row.item.quantity));
                tm.insert("previous_balance".into(), Value::from(balance));
                transfers.push(tm);
            }
            for item_id in &ids {
                if let Some((_, fragment)) = active.iter().find(|(id, _)| id == item_id) {
                    conn.execute(
                        "INSERT OR IGNORE INTO events_fragment_types VALUES(?,?,?)",
                        params![
                            item_id,
                            fragment["label"].as_str().unwrap_or(""),
                            config.document["catalog_sha256"].as_str().unwrap_or("")
                        ],
                    )?;
                }
            }
            for transfer in transfers.iter_mut() {
                let gid = transfer["gid"].as_i64().unwrap_or(0);
                let item_id = transfer["item_id"].as_i64().unwrap_or(0);
                let quantity = transfer["quantity"].as_i64().unwrap_or(0);
                conn.execute("DELETE FROM inventory WHERE account=? AND gid=?", params![account, gid])?;
                let balance = fragment_change(
                    conn,
                    account,
                    item_id,
                    quantity,
                    &request_id,
                    &format!("migration:{reason}"),
                    now,
                )?;
                transfer.insert("balance".into(), Value::from(balance));
            }
            let mut response = Map::new();
            response.insert("api_version".into(), Value::from(1));
            response.insert("operation".into(), Value::from("gm_fragment_migrate"));
            response.insert("actor".into(), Value::from(actor));
            response.insert("account".into(), Value::from(account));
            response.insert("request_id".into(), Value::from(request_id.clone()));
            response.insert("at".into(), Value::from(now));
            response.insert("revision".into(), Value::from(config.revision));
            response.insert(
                "transfers".into(),
                Value::Array(transfers.into_iter().map(Value::Object).collect()),
            );
            let response = Value::Object(response);
            audit_tx(conn, account, "gm_events_fragment_migration", &response)?;
            receipt_tx(conn, account, &request_id, &digest, &response, config.revision, now)
        })
    }

    fn fragment_prop_tx(&self, conn: &Connection, account: &str, item_id: i64, now: i64) -> Result<Value, StoreError> {
        let conflict: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM inventory WHERE account=? AND item_id=?",
                params![account, item_id],
                |r| r.get(0),
            )
            .optional()?;
        if conflict.is_some() {
            return ev("fragment_inventory_conflict", "Legacy fragment inventory requires reviewed migration");
        }
        let items = self.catalog.items().map_err(StoreError::Catalog)?;
        let item = match items.get(item_id) {
            Some(i) if E::stackable(i) && format!("{}{}", i.name, i.chinese).contains("碎片") => i,
            _ => return ev("catalog_mismatch", "Native fragment prop requires current catalog metadata"),
        };
        let row: Option<(i64, i64)> = conn
            .query_row(
                "SELECT gid,at FROM events_fragment_props WHERE account=? AND item_id=?",
                params![account, item_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (gid, at) = match row {
            Some((gid, at)) => (gid, at),
            None => {
                let gid = next_gid_events_tx(conn, account)?;
                conn.execute(
                    "INSERT INTO events_fragment_props VALUES(?,?,?,?)",
                    params![account, item_id, gid, now],
                )?;
                (gid, now)
            }
        };
        let collide: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM inventory WHERE account=? AND gid=?",
                params![account, gid],
                |r| r.get(0),
            )
            .optional()?;
        if collide.is_some() {
            return ev("fragment_gid_conflict", "Ledger native GID collides with inventory");
        }
        let quantity = fragment_balance(conn, account, item_id)?;
        let mut m = Map::new();
        m.insert("account".into(), Value::from(account));
        m.insert("gid".into(), Value::from(gid));
        m.insert("item_id".into(), Value::from(item_id));
        m.insert("res1".into(), Value::from(item.res1));
        m.insert("res2".into(), Value::from(item.res2));
        m.insert("owner".into(), Value::from(0));
        m.insert("location".into(), Value::from(-1));
        m.insert("durable".into(), Value::from(0));
        m.insert("durable_max".into(), Value::from(0));
        m.insert("quantity".into(), Value::from(quantity));
        m.insert("expire_time".into(), Value::from(-1));
        m.insert("availability_hours".into(), Value::from(0));
        m.insert("obtained_at".into(), Value::from(at));
        m.insert("validity".into(), Value::from(1));
        m.insert("ledger_projection".into(), Value::from(true));
        Ok(Value::Object(m))
    }

    /// 对齐 `EventsStore.native_inventory_snapshot`：真实库存 + 正余额碎片账本投影。
    pub fn native_inventory_snapshot(&self, session_id: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<Value, StoreError> {
            let (account, uin) = self.session_tx(&conn, session_id, false)?;
            seed_tx(&conn, &account)?;
            let _ = configuration_tx(self, &conn)?;
            let mut real = Vec::new();
            {
                let mut stmt = conn.prepare("SELECT * FROM inventory WHERE account=? ORDER BY gid")?;
                let rows = stmt.query_map(params![account], crate::row_to_item)?;
                for r in rows {
                    real.push(r?.to_json());
                }
            }
            let ids: Vec<i64> = {
                let mut stmt = conn.prepare(
                    "SELECT item_id FROM events_fragments WHERE account=? AND balance>0 ORDER BY item_id",
                )?;
                let rows = stmt.query_map(params![account], |r| r.get::<_, i64>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            let now = int_time();
            let mut projections = Vec::new();
            for item_id in ids {
                projections.push(self.fragment_prop_tx(&conn, &account, item_id, now)?);
            }
            let mut items = real;
            items.extend(projections.iter().cloned());
            let mut m = Map::new();
            m.insert("account".into(), Value::from(account));
            m.insert("uin".into(), Value::from(uin));
            m.insert("items".into(), Value::Array(items));
            m.insert("fragment_props".into(), Value::Array(projections));
            Ok(Value::Object(m))
        })();
        match result {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn gm_events_history(&self, session_id: &str, account: &str, limit: &Value) -> Result<Value, StoreError> {
        E::integer(limit, "limit", 1, 200)?;
        let limit = limit.as_i64().unwrap_or(50);
        let conn = self.lock();
        self.session_tx(&conn, session_id, true)?;
        require_account(&conn, account)?;
        let receipts: Vec<Value> = {
            let mut stmt = conn.prepare(
                "SELECT request_id,revision,at,response FROM events_receipts WHERE account=? ORDER BY at DESC,request_id LIMIT ?",
            )?;
            let rows = stmt.query_map(params![account, limit], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (request_id, revision, at, response) = r?;
                let parsed: Value = serde_json::from_str(&response).map_err(|e| StoreError::Db(e.to_string()))?;
                let mut m = Map::new();
                m.insert("request_id".into(), Value::from(request_id));
                m.insert("revision".into(), Value::from(revision));
                m.insert("at".into(), Value::from(at));
                m.insert("response".into(), parsed);
                out.push(Value::Object(m));
            }
            out
        };
        let ledger: Vec<Value> = {
            let mut stmt = conn.prepare(
                "SELECT item_id,delta,balance,request_id,reason,at FROM events_fragment_ledger WHERE account=? ORDER BY id DESC LIMIT ?",
            )?;
            let rows = stmt.query_map(params![account, limit], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (item_id, delta, balance, request_id, reason, at) = r?;
                let mut m = Map::new();
                m.insert("item_id".into(), Value::from(item_id));
                m.insert("delta".into(), Value::from(delta));
                m.insert("balance".into(), Value::from(balance));
                m.insert("request_id".into(), Value::from(request_id));
                m.insert("reason".into(), Value::from(reason));
                m.insert("at".into(), Value::from(at));
                out.push(Value::Object(m));
            }
            out
        };
        let mut m = Map::new();
        m.insert("receipts".into(), Value::Array(receipts));
        m.insert("ledger".into(), Value::Array(ledger));
        Ok(Value::Object(m))
    }

    // ---------------- 原生碎片交换（对齐 `nz_events_native` 事务部分）

    fn native_binding(config: &Config, fragment_id: i64) -> Result<(Value, Value), StoreError> {
        if !config.published {
            return ev("unpublished", "Native event mapping needs a GM-published revision");
        }
        let mut found: Vec<(Value, Value)> = Vec::new();
        for event in config.document["events"].as_array().cloned().unwrap_or_default() {
            for action in event["actions"].as_array().cloned().unwrap_or_default() {
                if action.get("native_fragment_id").and_then(Value::as_i64) == Some(fragment_id) {
                    found.push((event.clone(), action.clone()));
                }
            }
        }
        if found.len() != 1 {
            return ev("native_mapping", "Original fragment ItemId has no unique configured lottery");
        }
        Ok(found.pop().unwrap())
    }

    fn native_pool_tx(
        &self,
        conn: &Connection,
        config: &Config,
        event: &Value,
        action: &Value,
    ) -> Result<Value, StoreError> {
        let fragment_id = action["native_fragment_id"].as_i64().unwrap_or(0);
        let digest_input = json!([config.digest, event, action]);
        let digest = nz_domain::hex::hex_lower(&Sha256::digest(
            E::canonical(&digest_input, E::MAX_CONFIG_BYTES)?.as_bytes(),
        ));
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT exchange_id,digest FROM events_native_pools WHERE revision=? AND item_id=?",
                params![config.revision, fragment_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let code_add = match row {
            Some((code, stored_digest)) => {
                if stored_digest != digest {
                    return ev("config_integrity", "Native pool token digest differs from published rules");
                }
                code
            }
            None => {
                let mut picked: Option<i64> = None;
                for _ in 0..8 {
                    let candidate = randbelow(2_147_483_646)? as i64 + 1;
                    let exists: Option<i64> = conn
                        .query_row(
                            "SELECT 1 FROM events_native_pools WHERE item_id=? AND exchange_id=?",
                            params![fragment_id, candidate],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if exists.is_none() {
                        picked = Some(candidate);
                        break;
                    }
                }
                let code = match picked {
                    Some(c) => c,
                    None => return ev("native_pool_capacity", "Native pool token generator exhausted collision attempts"),
                };
                conn.execute(
                    "INSERT INTO events_native_pools VALUES(?,?,?,?)",
                    params![config.revision, fragment_id, code, digest],
                )?;
                code
            }
        };
        let mut infos = Vec::new();
        let pool = action["pool"].as_array().cloned().unwrap_or_default();
        for entry in &pool {
            let r = entry["rewards"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
            let mut pm = Map::new();
            pm.insert("PropId".into(), r["item_id"].clone());
            pm.insert("PropPeriod".into(), r["period_hours"].clone());
            pm.insert("PropCount".into(), r["quantity"].clone());
            infos.push(Value::Object(pm));
        }
        let mut m = Map::new();
        m.insert("FragmentId".into(), Value::from(fragment_id));
        m.insert("PropCount".into(), Value::from(infos.len() as u64));
        m.insert("PropInfos".into(), Value::Array(infos));
        m.insert("CommodityId".into(), Value::from(0));
        m.insert("ResetTime".into(), Value::from(""));
        m.insert("ExchangeId".into(), Value::from(code_add));
        m.insert("BeginTime".into(), event["starts_at"].clone());
        m.insert("EndTime".into(), event["ends_at"].clone());
        Ok(Value::Object(m))
    }

    fn native_operation_tx(
        &self,
        conn: &Connection,
        account: &str,
        uin: i64,
        config: &Config,
        command: u16,
        request: &Value,
        request_id: &str,
        now: i64,
    ) -> Result<Value, StoreError> {
        let mut common = Map::new();
        common.insert("account".into(), Value::from(account));
        common.insert("uin".into(), Value::from(uin));
        common.insert("command".into(), Value::from(command));
        common.insert("result".into(), Value::from(NATIVE_SUCCESS));
        common.insert("revision".into(), Value::from(config.revision));
        common.insert("prop_updates".into(), Value::Array(Vec::new()));
        common.insert("wallet".into(), Value::Null);
        common.insert("request".into(), request.clone());
        if command == PAGE {
            let operate = request["Operate"].as_i64().unwrap_or(0);
            if operate != 1 && operate != 2 {
                return ev("invalid_request", "Original fragment page operation requires open1/close2");
            }
            return Ok(Value::Object(common));
        }
        let fragment_id = request["FragmentId"].as_i64().unwrap_or(0);
        let (event, action) = Self::native_binding(config, fragment_id)?;
        enabled_tx(&event, &action, now)?;
        if command == REQ_CONFIRM {
            return ev("native_no_pending", "No pending native refund-confirmation transaction");
        }
        let pool = self.native_pool_tx(conn, config, &event, &action)?;
        if command == REQ_POOL {
            common.insert("pool".into(), pool);
            return Ok(Value::Object(common));
        }
        if request["ExchangeId"].as_i64() != pool["ExchangeId"].as_i64() {
            return ev("native_pool_changed", "Client pool verification code differs from published revision");
        }
        seed_tx(conn, account)?;
        conditions_tx(conn, account, &event["conditions"], now)?;
        conditions_tx(conn, account, &action["conditions"], now)?;
        if command == REQ_IDS {
            let event_id = event["id"].as_str().unwrap_or("");
            let action_id = action["id"].as_str().unwrap_or("");
            usage_tx(conn, account, event_id, action_id, 1, &action["limits"], now)?;
            let prop_ids: Vec<Value> = pool["PropInfos"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|p| p["PropId"].clone())
                .collect();
            common.insert("prop_ids".into(), Value::Array(prop_ids));
            common.insert(
                "fragment_cost".into(),
                action["cost"]["fragments"][0]["quantity"].clone(),
            );
            common.insert("reset_time".into(), pool["ResetTime"].clone());
            return Ok(Value::Object(common));
        }
        if command != REQ_DRAW {
            return Err(StoreError::Db("Native events command is outside exact contract".into()));
        }
        let before = self.fragment_prop_tx(conn, account, fragment_id, now)?;
        let event_id = event["id"].as_str().unwrap_or("");
        let action_id = action["id"].as_str().unwrap_or("");
        let outcome = execute_tx(self, conn, account, uin, config, event_id, action_id, request_id, 1, now)?;
        let after = self.fragment_prop_tx(conn, account, fragment_id, now)?;
        let mut updates: Vec<Value> = Vec::new();
        for g in outcome["updates"].as_array().cloned().unwrap_or_default() {
            updates.push(json!([g["operation"], g["item"]]));
        }
        let after_qty = after["quantity"].as_i64().unwrap_or(0);
        let before_qty = before["quantity"].as_i64().unwrap_or(0);
        if after_qty > 0 {
            updates.push(json!([if before_qty > 0 { 4 } else { 1 }, after.clone()]));
        } else if before_qty > 0 {
            updates.push(json!([2, before.clone()]));
        }
        let reward = outcome["draws"][0]["grants"][0]["reward"].clone();
        common.insert("prop_updates".into(), Value::Array(updates));
        common.insert("wallet".into(), outcome["balances"]["wallet"].clone());
        common.insert("prop_id".into(), reward["item_id"].clone());
        common.insert("event_id".into(), Value::from(event_id));
        common.insert("action_id".into(), Value::from(action_id));
        common.insert("event_outcome".into(), outcome);
        common.insert("fragment_balance".into(), Value::from(after_qty));
        common.insert("fragment_gid".into(), after["gid"].clone());
        Ok(Value::Object(common))
    }

    fn native_error_outcome(command: u16, request: &Value, error: &EventsError, config: &Config, account: &str, uin: i64) -> Value {
        let result = match error.code {
            "native_pool_changed" => POOL_CHANGED,
            "insufficient_fragments" => NOT_ENOUGH,
            "insufficient_wallet" => 524,
            "not_started" | "ended" | "disabled" => NOT_IN_TIME,
            "native_no_pending" => REEXCHANGE,
            "inventory_full" | "inventory_bounds" => 532,
            _ => NATIVE_FAIL,
        };
        let mut em = Map::new();
        em.insert("code".into(), Value::from(error.code));
        em.insert("message".into(), Value::from(error.message.clone()));
        let mut m = Map::new();
        m.insert("account".into(), Value::from(account));
        m.insert("uin".into(), Value::from(uin));
        m.insert("command".into(), Value::from(command));
        m.insert("request".into(), request.clone());
        m.insert("revision".into(), Value::from(config.revision));
        m.insert("result".into(), Value::from(result));
        m.insert("error".into(), Value::Object(em));
        m.insert("prop_updates".into(), Value::Array(Vec::new()));
        m.insert("wallet".into(), Value::Null);
        Value::Object(m)
    }

    /// 对齐 `EventsStore.native_events_request`；`prepare` 在事务内把 outcome 编码为投递 hex 列表
    ///（对应 Python 的 `encode_result` + `lambda packets: [p.encode().hex() ...]`）。
    pub fn native_events_request<F>(
        &self,
        session_id: &str,
        command: u16,
        request: &Value,
        request_id: &Value,
        prepare: F,
    ) -> Result<Value, StoreError>
    where
        F: FnOnce(&Value) -> Result<Value, StoreError>,
    {
        let request_id = request_id_value(request_id)?;
        let digest = request_digest("native_events", json!({"command": command, "request": request}))?;
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            let (account, uin) = self.session_tx(conn, session_id, false)?;
            let now = int_time();
            if let Some(prev) = previous_tx(conn, &account, &request_id, &digest)? {
                return Ok(prev);
            }
            let config = configuration_tx(self, conn)?;
            conn.execute_batch("SAVEPOINT native_events_action")?;
            let outcome = match self.native_operation_tx(conn, &account, uin, &config, command, request, &request_id, now) {
                Ok(v) => {
                    conn.execute_batch("RELEASE native_events_action")?;
                    v
                }
                Err(StoreError::Events(exc)) => {
                    conn.execute_batch("ROLLBACK TO native_events_action")?;
                    conn.execute_batch("RELEASE native_events_action")?;
                    Self::native_error_outcome(command, request, &exc, &config, &account, uin)
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK TO native_events_action");
                    let _ = conn.execute_batch("RELEASE native_events_action");
                    return Err(e);
                }
            };
            let delivery = prepare(&outcome)?;
            let mut response = Map::new();
            response.insert("outcome".into(), outcome.clone());
            response.insert("delivery".into(), delivery);
            let response = Value::Object(response);
            let rejected = outcome.get("error").map(|e| !e.is_null()).unwrap_or(false);
            let audit_action = if rejected { "native_events_rejected" } else { "native_events_committed" };
            let mut details = Map::new();
            details.insert("request_id".into(), Value::from(request_id.clone()));
            details.insert("command".into(), Value::from(command));
            details.insert("request".into(), request.clone());
            details.insert("revision".into(), Value::from(config.revision));
            details.insert("result".into(), outcome.get("result").cloned().unwrap_or(Value::Null));
            details.insert("error".into(), outcome.get("error").cloned().unwrap_or(Value::Null));
            audit_tx(conn, &account, audit_action, &Value::Object(details))?;
            receipt_tx(conn, &account, &request_id, &digest, &response, config.revision, now)
        })
    }
}

#[allow(dead_code)]
fn _touch(_: Wallet, _: fn(i64, String) -> StoreError) {
    let _ = shop_error(BAD_PAY, "");
}
