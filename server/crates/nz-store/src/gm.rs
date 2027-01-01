//! 对齐 `nz_gm_store.GMStore`：可审计离线 GM 操作（背包/装备/角色/货币/审计）。

use crate::equipment_tx::{
    apply_loadout_prop, apply_role, ensure_six, fetch_item, fetch_item_by_item_id, load_current, matching, rule_of,
    selected_bag, weapon_as_item, Outcome,
};
use crate::{int_time, login_err, now, row_to_item, DbItem, Store, StoreError, ITERATIONS};
use nz_domain::bags::{bag_index, valid_bag_fields, BAG_ITEM_IDS};
use nz_domain::equipment::{EquipmentError, BAD_GID, BAD_PARAM, EQUIP, TAKE_OFF};
use nz_domain::inventory::{storage_location, storage_owner, InventoryItem, ITEMS};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{Map, Value};
use std::sync::Arc;

// ---------------- 事务内公共辅助

pub(crate) fn audit_tx(conn: &Connection, account: &str, action: &str, details: &Value) -> Result<(), StoreError> {
    let text = nz_tdr::canonical::dumps_python_default(details)
        .map_err(|_| StoreError::Db("audit details serialization failed".into()))?;
    conn.execute(
        "INSERT INTO gm_audit(at,account,action,details) VALUES(?,?,?,?)",
        params![now(), account, action, text],
    )?;
    Ok(())
}

pub(crate) fn account_exists(conn: &Connection, account: &str) -> Result<bool, StoreError> {
    let row: Option<i64> = conn
        .query_row("SELECT 1 FROM accounts WHERE account=?", params![account], |r| r.get(0))
        .optional()?;
    Ok(row.is_some())
}

pub(crate) fn require_account(conn: &Connection, account: &str) -> Result<(), StoreError> {
    if !account_exists(conn, account)? {
        return login_err("本地账号不存在");
    }
    Ok(())
}

/// 对齐 `GMStore._seed`（不含 EventsStore 的碎片 GID 水位）。
pub(crate) fn seed_tx(conn: &Connection, account: &str) -> Result<(), StoreError> {
    require_account(conn, account)?;
    let seeded: Option<i64> = conn
        .query_row("SELECT seeded FROM inventory_state WHERE account=?", params![account], |r| r.get(0))
        .optional()?;
    if seeded.is_none() {
        for (gid, item_id, res1, res2, owner, location, durable) in ITEMS {
            conn.execute(
                "INSERT OR IGNORE INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity) VALUES(?,?,?,?,?,?,?,?,?,?)",
                params![account, gid, item_id, res1, res2, owner, location, durable, durable, 1],
            )?;
        }
        conn.execute("INSERT INTO inventory_state(account,seeded,next_gid) VALUES(?,1,1000)", params![account])?;
    }
    // 对齐 `EventsStore._seed`：碎片账本 GID 与库存共享分配器，推进水位避开投影行。
    let maximum: i64 = conn.query_row(
        "SELECT COALESCE(MAX(gid),999)+1 FROM events_fragment_props WHERE account=?",
        params![account],
        |r| r.get(0),
    )?;
    conn.execute(
        "UPDATE inventory_state SET next_gid=MAX(next_gid,?) WHERE account=?",
        params![maximum, account],
    )?;
    Ok(())
}

/// 对齐 `GMStore._next_gid`。
pub(crate) fn next_gid_tx(conn: &Connection, account: &str) -> Result<i64, String> {
    let row: Option<i64> = conn
        .query_row("SELECT next_gid FROM inventory_state WHERE account=?", params![account], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    let maximum: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(gid),0)+1 FROM inventory WHERE account=?",
            params![account],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    let gid = 1000i64.max(row.unwrap_or(0)).max(maximum);
    if gid >= i64::MAX {
        return Err("物品GID容量已满".to_string());
    }
    conn.execute(
        "UPDATE inventory_state SET next_gid=? WHERE account=?",
        params![gid + 1, account],
    )
    .map_err(|e| e.to_string())?;
    Ok(gid)
}

/// 对齐 `GMStore._migrate_weapon_storage`。
pub(crate) fn migrate_weapon_storage(conn: &Connection, catalog: &nz_catalog::Catalog, account: &str) -> Result<usize, StoreError> {
    let items = catalog.items().map_err(StoreError::Catalog)?;
    let rows: Vec<(i64, i64, i64, i64)> = {
        let mut stmt = conn.prepare("SELECT gid,item_id,res1,res2 FROM inventory WHERE account=? AND owner=1 AND location=?")?;
        let mapped = stmt.query_map(params![account, storage_location()], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        let mut out = Vec::new();
        for r in mapped {
            out.push(r?);
        }
        out
    };
    let mut gids = Vec::new();
    for (gid, item_id, res1, res2) in rows {
        let item = matching(&items, item_id, res1, res2);
        if let Some(rule) = item.and_then(|it| rule_of(catalog, it)) {
            if rule.kind == "weapon" {
                gids.push(gid);
            }
        }
    }
    for gid in &gids {
        conn.execute(
            "UPDATE inventory SET owner=? WHERE account=? AND gid=?",
            params![storage_owner(), account, gid],
        )?;
    }
    if !gids.is_empty() {
        let mut details = Map::new();
        details.insert("count".into(), Value::from(gids.len() as u64));
        details.insert("from".into(), Value::from(1));
        details.insert("to".into(), Value::from(storage_owner()));
        audit_tx(conn, account, "migrate_weapon_storage_owner", &Value::Object(details))?;
    }
    Ok(gids.len())
}

/// 带事务执行（BEGIN IMMEDIATE；闭包返回 Err 时回滚）。
pub(crate) fn with_immediate<T, F>(conn: &Connection, f: F) -> Result<T, StoreError>
where
    F: FnOnce(&Connection) -> Result<T, StoreError>,
{
    conn.execute_batch("BEGIN IMMEDIATE")?;
    match f(conn) {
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

fn inventory_rows(conn: &Connection, catalog: &nz_catalog::Catalog, account: &str) -> Result<Vec<Value>, StoreError> {
    seed_tx(conn, account)?;
    migrate_weapon_storage(conn, catalog, account)?;
    let mut stmt = conn.prepare("SELECT * FROM inventory WHERE account=? ORDER BY gid")?;
    let rows = stmt.query_map(params![account], row_to_item)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?.to_json());
    }
    Ok(out)
}

impl Store {
    pub fn load_inventory(&self, account: &str) -> Result<Vec<Value>, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| inventory_rows(conn, &self.catalog, account))
    }

    pub fn load_current_role(&self, account: &str) -> Result<(i64, i64), StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            load_current(conn, &self.catalog, account, int_time())
        })
    }

    pub fn grant_weapons(&self, account: &str, item_ids: Option<&[i64]>) -> Result<Value, StoreError> {
        let weapons_cat = self.catalog.weapons().map_err(StoreError::Catalog)?;
        let weapons: Vec<nz_catalog::weapon_catalog::WeaponRow> = match item_ids {
            None => weapons_cat.rows.clone(),
            Some(ids) => {
                let mut out = Vec::new();
                for id in ids {
                    match weapons_cat.get(*id) {
                        Some(w) => out.push(w.clone()),
                        None => return login_err("武器ID未在当前客户端物品库中找到"),
                    }
                }
                out
            }
        };
        let requested = weapons.len();
        let conn = self.lock();
        let granted: usize = with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            let mut granted = 0usize;
            for item in &weapons {
                let exists: Option<i64> = conn
                    .query_row(
                        "SELECT 1 FROM inventory WHERE account=? AND item_id=?",
                        params![account, item.id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_some() {
                    continue;
                }
                let gid = next_gid_tx(conn, account).map_err(StoreError::Login)?;
                let durable = item.durable_max.max(0);
                let changed = conn.execute(
                    "INSERT INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    params![account, gid, item.id, item.res1, item.res2, storage_owner(), storage_location(), durable, durable, 1],
                )?;
                if changed > 0 {
                    granted += 1;
                }
            }
            let mut details = Map::new();
            details.insert("requested".into(), Value::from(requested as u64));
            details.insert("granted".into(), Value::from(granted as u64));
            audit_tx(conn, account, "grant_weapons", &Value::Object(details))?;
            Ok(granted)
        })?;
        // Python 在事务提交后调用 self.load_inventory 统计 total
        let total = inventory_rows(&conn, &self.catalog, account)?.len();
        let mut m = Map::new();
        m.insert("requested".into(), Value::from(requested as u64));
        m.insert("granted".into(), Value::from(granted as u64));
        m.insert("total".into(), Value::from(total as u64));
        m.insert("apply".into(), Value::from("重新登录游戏后读取"));
        Ok(Value::Object(m))
    }

    pub fn enable_bags(&self, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            ensure_six(conn, &self.catalog, account, int_time()).map_err(StoreError::Login)
        })
    }

    pub fn load_bags(&self, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            let items = self.catalog.items().map_err(StoreError::Catalog)?;
            let mut result = Vec::new();
            let rows: Vec<(i64, i64, i64, i64, i64, i64)> = {
                let mut stmt = conn.prepare(
                    "SELECT gid,item_id,res1,res2,owner,expire_time FROM inventory WHERE account=? AND ((res1 >> 28) & 15)=4 ORDER BY res1",
                )?;
                let mapped = stmt.query_map(params![account], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                })?;
                let mut out = Vec::new();
                for r in mapped {
                    out.push(r?);
                }
                out
            };
            for (gid, item_id, res1, res2, owner, expire_time) in rows {
                if !valid_bag_fields(item_id, res1, res2, &items) {
                    continue;
                }
                let index = bag_index(res1).unwrap_or(-1);
                let weapons: Vec<Value> = {
                    let mut stmt = conn.prepare("SELECT gid,item_id,location FROM inventory WHERE account=? AND owner=? ORDER BY location")?;
                    let mapped = stmt.query_map(params![account, gid], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                    })?;
                    let mut out = Vec::new();
                    for r in mapped {
                        let (wgid, witem, wloc) = r?;
                        let mut w = Map::new();
                        w.insert("gid".into(), Value::from(wgid));
                        w.insert("item_id".into(), Value::from(witem));
                        w.insert("location".into(), Value::from(wloc));
                        out.push(Value::Object(w));
                    }
                    out
                };
                let mut m = Map::new();
                m.insert("number".into(), Value::from(index + 1));
                m.insert("gid".into(), Value::from(gid));
                m.insert("item_id".into(), Value::from(item_id));
                m.insert("selected".into(), Value::from(owner == 1));
                m.insert("weapons".into(), Value::Array(weapons));
                m.insert("expire_time".into(), Value::from(expire_time));
                result.push(Value::Object(m));
            }
            Ok(Value::Array(result))
        })
    }

    pub fn select_bag(&self, account: &str, number: i64) -> Result<Value, StoreError> {
        if !(1..=6).contains(&number) {
            return login_err("背包序号应为1至6");
        }
        self.enable_bags(account)?;
        let gid: i64 = {
            let conn = self.lock();
            conn.query_row(
                "SELECT gid FROM inventory WHERE account=? AND item_id=?",
                params![account, BAG_ITEM_IDS[(number - 1) as usize]],
                |r| r.get(0),
            )?
        };
        let outcome = self.apply_prop_operation(account, EQUIP, gid, 1, 12)?;
        let mut m = Map::new();
        m.insert("number".into(), Value::from(number));
        m.insert("gid".into(), Value::from(gid));
        m.insert("apply".into(), Value::from("重新登录游戏后读取"));
        m.insert(
            "changed_gids".into(),
            Value::Array(outcome.changed_items.iter().map(|r| Value::from(r.item.gid)).collect()),
        );
        Ok(Value::Object(m))
    }

    pub fn equip_weapon(&self, account: &str, item_id: i64, bag_number: Option<i64>) -> Result<Value, StoreError> {
        let weapons_cat = self.catalog.weapons().map_err(StoreError::Catalog)?;
        let item = match weapons_cat.get(item_id) {
            Some(i) => i.clone(),
            None => return login_err("武器ID未找到"),
        };
        let item_as_item = weapon_as_item(&item);
        let rule = rule_of(&self.catalog, &item_as_item);
        if rule.as_ref().map(|r| r.kind != "weapon").unwrap_or(true) {
            return login_err("该武器未在原版装备目录中确认");
        }
        if let Some(n) = bag_number {
            if !(1..=6).contains(&n) {
                return login_err("背包序号应为1至6");
            }
        }
        let conn = self.lock();
        let outcome: Outcome = with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            let owner = match bag_number {
                None => selected_bag(conn, &self.catalog, account, int_time()).map_err(StoreError::Login)?,
                Some(n) => {
                    let bag: Option<(i64, i64)> = conn
                        .query_row(
                            "SELECT gid,expire_time FROM inventory WHERE account=? AND item_id=?",
                            params![account, BAG_ITEM_IDS[(n - 1) as usize]],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    let (gid, expire_time) = match bag {
                        Some(b) => b,
                        None => return login_err("请先启用六个背包"),
                    };
                    if expire_time != -1 && expire_time <= int_time() {
                        return login_err("背包期限已到");
                    }
                    gid
                }
            };
            let row = fetch_item_by_item_id(conn, account, item.id)?.ok_or_else(|| StoreError::Login("请先发放武器再装备".into()))?;
            let outcome = apply_loadout_prop(conn, &self.catalog, account, EQUIP, &row, owner, -1, int_time())
                .map_err(|e| StoreError::Login(e.message))?;
            let mut details = Map::new();
            details.insert("item_id".into(), Value::from(item.id));
            details.insert("slot".into(), Value::from(outcome.location));
            details.insert("bag_gid".into(), Value::from(outcome.target_gid));
            audit_tx(conn, account, "equip_weapon", &Value::Object(details))?;
            Ok(outcome)
        })?;
        let mut m = Map::new();
        m.insert("equipped".into(), Value::from(item.id));
        m.insert("slot".into(), Value::from(outcome.location));
        m.insert("bag_gid".into(), Value::from(outcome.target_gid));
        m.insert("apply".into(), Value::from("重新登录游戏后读取"));
        Ok(Value::Object(m))
    }

    /// 供事件服务事务内调用（已持有连接锁）。
    pub(crate) fn apply_prop_operation_locked(
        &self,
        conn: &Connection,
        account: &str,
        operation: i64,
        subject_gid: i64,
        target_gid: i64,
        location: i64,
    ) -> Result<Outcome, EquipmentError> {
        if operation != EQUIP && operation != TAKE_OFF {
            return Err(EquipmentError::new(BAD_PARAM, "装备操作类型尚未接入"));
        }
        if subject_gid <= 0 || target_gid < 0 {
            return Err(EquipmentError::new(BAD_GID, "物品GID未找到"));
        }
        if !(-128..=127).contains(&location) {
            return Err(EquipmentError::new(BAD_PARAM, "装备位置超出原协议范围"));
        }
        let db_err = |e: rusqlite::Error| EquipmentError::new(BAD_PARAM, e.to_string());
        seed_tx(conn, account).map_err(|e| match e {
            StoreError::Login(m) => EquipmentError::new(BAD_GID, m),
            other => EquipmentError::new(BAD_PARAM, other.to_string()),
        })?;
        migrate_weapon_storage(conn, &self.catalog, account).map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let row: DbItem = fetch_item(conn, account, subject_gid)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?
            .ok_or_else(|| EquipmentError::new(BAD_GID, "物品GID未找到"))?;
        let outcome = apply_loadout_prop(conn, &self.catalog, account, operation, &row, target_gid, location, int_time())?;
        let action = match outcome.kind.as_str() {
            "role" => "client_role_operation",
            "bag" => "client_bag_operation",
            _ => "client_prop_operation",
        };
        let mut details = Map::new();
        details.insert("operation".into(), Value::from(operation));
        details.insert("subject_gid".into(), Value::from(subject_gid));
        details.insert("target_gid".into(), Value::from(outcome.target_gid));
        details.insert("location".into(), Value::from(outcome.location));
        details.insert(
            "changed_gids".into(),
            Value::Array(outcome.changed_items.iter().map(|r| Value::from(r.item.gid)).collect()),
        );
        audit_tx(conn, account, action, &Value::Object(details)).map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let _ = db_err;
        Ok(outcome)
    }

    pub fn apply_prop_operation(
        &self,
        account: &str,
        operation: i64,
        subject_gid: i64,
        target_gid: i64,
        location: i64,
    ) -> Result<Outcome, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            Ok(self.apply_prop_operation_locked(conn, account, operation, subject_gid, target_gid, location)?)
        })
    }

    pub fn repair_all(&self, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            let count = conn.execute("UPDATE inventory SET durable=durable_max WHERE account=?", params![account])?;
            let mut details = Map::new();
            details.insert("count".into(), Value::from(count as u64));
            audit_tx(conn, account, "repair_all", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("repaired".into(), Value::from(count as u64));
            Ok(Value::Object(m))
        })
    }

    pub fn reset_inventory(&self, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            require_account(conn, account)?;
            conn.execute("DELETE FROM role_selection WHERE account=?", params![account])?;
            conn.execute("DELETE FROM inventory WHERE account=?", params![account])?;
            conn.execute("DELETE FROM inventory_state WHERE account=?", params![account])?;
            seed_tx(conn, account)?;
            let mut details = Map::new();
            details.insert("count".into(), Value::from(ITEMS.len() as u64));
            audit_tx(conn, account, "reset_inventory", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("total".into(), Value::from(ITEMS.len() as u64));
            Ok(Value::Object(m))
        })
    }

    pub fn reset_password(&self, account: &str, password: &str) -> Result<Value, StoreError> {
        let n = password.chars().count();
        if !(1..=1024).contains(&n) {
            return login_err("密码长度应为1到1024字符");
        }
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| StoreError::Db(e.to_string()))?;
        let digest = crate::accounts::pbkdf2(password.as_bytes(), &salt, ITERATIONS);
        let conn = self.lock();
        with_immediate(&conn, |conn| {
            require_account(conn, account)?;
            conn.execute(
                "UPDATE accounts SET salt=?,password_hash=?,iterations=? WHERE account=?",
                params![salt.as_slice(), digest.as_slice(), ITERATIONS, account],
            )?;
            conn.execute("UPDATE sessions SET revoked=1 WHERE account=?", params![account])?;
            let mut details = Map::new();
            details.insert("sessions_revoked".into(), Value::from(true));
            audit_tx(conn, account, "reset_password", &Value::Object(details))?;
            let mut m = Map::new();
            m.insert("reset".into(), Value::from(true));
            m.insert("sessions_revoked".into(), Value::from(true));
            Ok(Value::Object(m))
        })
    }

    pub fn set_role(&self, account: &str, item_id: i64) -> Result<Value, StoreError> {
        let items = self.catalog.items().map_err(StoreError::Catalog)?;
        let item = match items.get(item_id) {
            Some(i) if (i.res1 >> 28) & 15 == 7 => i.clone(),
            _ => return login_err("角色ID未在当前角色目录中找到"),
        };
        let conn = self.lock();
        let (gid, _): (i64, Outcome) = with_immediate(&conn, |conn| {
            seed_tx(conn, account)?;
            let existing = fetch_item_by_item_id(conn, account, item.id)?;
            let (gid, row) = match existing {
                Some(r) => (r.item.gid, r),
                None => {
                    let gid = next_gid_tx(conn, account).map_err(StoreError::Login)?;
                    conn.execute(
                        "INSERT INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity) VALUES(?,?,?,?,?,0,-1,0,0,1)",
                        params![account, gid, item.id, item.res1, item.res2],
                    )?;
                    let row = fetch_item(conn, account, gid)?.ok_or_else(|| StoreError::Login("物品GID未找到".into()))?;
                    (gid, row)
                }
            };
            let outcome = apply_role(conn, &self.catalog, account, EQUIP, &row, 1, item.location, int_time())?;
            let mut details = Map::new();
            details.insert("item_id".into(), Value::from(item.id));
            details.insert("gid".into(), Value::from(gid));
            details.insert("old_roles_preserved".into(), Value::from(true));
            audit_tx(conn, account, "set_role", &Value::Object(details))?;
            Ok((gid, outcome))
        })?;
        let mut set_role = Map::new();
        set_role.insert("item_id".into(), Value::from(item.id));
        set_role.insert("name".into(), Value::from(item.chinese.clone()));
        set_role.insert("gid".into(), Value::from(gid));
        let mut m = Map::new();
        m.insert("set_role".into(), Value::Object(set_role));
        m.insert("relogin".into(), Value::from("重新登录游戏后读取"));
        Ok(Value::Object(m))
    }

    pub fn history(&self, account: &str, limit: i64) -> Result<Vec<Value>, StoreError> {
        let limit = limit.clamp(1, 200);
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT at,action,details FROM gm_audit WHERE account=? ORDER BY id DESC LIMIT ?")?;
        let rows = stmt.query_map(params![account, limit], |r| {
            Ok((r.get::<_, f64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (at, action, details) = r?;
            let parsed: Value = serde_json::from_str(&details).map_err(|e| StoreError::Db(e.to_string()))?;
            let mut m = Map::new();
            m.insert("at".into(), Value::from(at));
            m.insert("action".into(), Value::from(action));
            m.insert("details".into(), parsed);
            out.push(Value::Object(m));
        }
        Ok(out)
    }
}

#[allow(dead_code)]
pub fn _inventory_item_type_check(item: &InventoryItem) -> bool {
    item.gid > 0
}

#[allow(dead_code)]
fn _unused_arc(_: Option<Arc<()>>) {}
