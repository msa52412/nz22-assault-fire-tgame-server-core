//! 事务内装备/角色/背包归属变更（对齐 `nz_equipment.apply_loadout_prop`、
//! `nz_roles.apply_role/load_current`、`nz_bags.apply_bag/ensure_six/selected_bag/summary`）。

use crate::gm::{audit_tx, next_gid_tx, seed_tx};
use crate::{row_to_item, DbItem, StoreError};
use nz_catalog::equipment_catalog::{self, character_id, skill_grids, socket_family};
use nz_catalog::store_catalog::{Item, ItemIndex};
use nz_catalog::weapon_catalog::WeaponRow;
use nz_catalog::Catalog;
use nz_domain::bags::{bag_index, valid_bag_fields, BAG_ITEM_IDS};
use nz_domain::equipment::{
    alive, is_role_resource, EquipmentError, ProfileRule, BAD_GID, BAD_PARAM, EQUIP, TAKE_OFF, TYPE_MISMATCH,
};
use nz_domain::inventory::{storage_location, storage_owner, InventoryItem};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
pub struct Outcome {
    pub target_gid: i64,
    pub location: i64,
    pub changed_items: Vec<DbItem>,
    pub kind: String,
}

impl Outcome {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("target_gid".into(), Value::from(self.target_gid));
        m.insert("location".into(), Value::from(self.location));
        m.insert(
            "changed_items".into(),
            Value::Array(self.changed_items.iter().map(|i| i.to_json()).collect()),
        );
        m.insert("kind".into(), Value::from(self.kind.clone()));
        Value::Object(m)
    }
}

fn catalog_items(catalog: &Catalog) -> Result<std::sync::Arc<ItemIndex>, EquipmentError> {
    catalog.items().map(|a| a.clone()).map_err(|e| EquipmentError::new(TYPE_MISMATCH, e))
}

pub fn rule_of(catalog: &Catalog, item: &Item) -> Option<ProfileRule> {
    catalog
        .profile(item)
        .ok()
        .flatten()
        .and_then(|v| ProfileRule::from_json(&v))
}

pub fn matching<'a>(items: &'a ItemIndex, item_id: i64, res1: i64, res2: i64) -> Option<&'a Item> {
    equipment_catalog::matching_item(items, item_id, res1, res2)
}

pub fn fetch_item(conn: &Connection, account: &str, gid: i64) -> Result<Option<DbItem>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT * FROM inventory WHERE account=? AND gid=?",
            params![account, gid],
            row_to_item,
        )
        .optional()?)
}

pub fn fetch_item_by_item_id(conn: &Connection, account: &str, item_id: i64) -> Result<Option<DbItem>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT * FROM inventory WHERE account=? AND item_id=?",
            params![account, item_id],
            row_to_item,
        )
        .optional()?)
}

pub fn fetch_all_simple(conn: &Connection, sql: &str, account: &str) -> Result<Vec<DbItem>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![account], row_to_item)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// 将武器目录行视作物品目录项（profile 只需 id/res1/res2/location/main_show/sub_show）。
pub fn weapon_as_item(row: &WeaponRow) -> Item {
    Item {
        id: row.id,
        name: row.name.clone(),
        res1: row.res1,
        res2: row.res2,
        chinese: row.chinese.clone(),
        location: row.location,
        durable_max: row.durable_max,
        consume_type: 0,
        stack_max: 0,
        unique: false,
        deletable: false,
        droppable: false,
        repair_type: 0,
        repair_price: 0,
        repair_price1: 0,
        hidden: row.hidden,
        main_show: row.main_show,
        sub_show: row.sub_show,
        can_unequip: false,
        source_line: row.source_line,
    }
}

fn row_alive(item: &InventoryItem, now: i64) -> bool {
    alive(item.quantity, item.expire_time, now)
}

/// 对齐 `nz_roles.apply_role`（返回 Outcome，kind 由调用方补 "role"）。
pub fn apply_role(
    conn: &Connection,
    catalog: &Catalog,
    account: &str,
    operation: i64,
    row: &DbItem,
    target_gid: i64,
    location: i64,
    now: i64,
) -> Result<Outcome, EquipmentError> {
    let items = catalog_items(catalog)?;
    if !is_role_resource(row.item.res1) {
        return Err(EquipmentError::new(TYPE_MISMATCH, "角色资源与当前版本目录不匹配"));
    }
    if row.account != account {
        return Err(EquipmentError::new(BAD_GID, "角色GID应属于当前登录账号"));
    }
    let item = match matching(&items, row.item.item_id, row.item.res1, row.item.res2) {
        Some(i) => i,
        None => return Err(EquipmentError::new(TYPE_MISMATCH, "角色资源与当前版本目录不匹配")),
    };
    let rule = rule_of(catalog, item);
    let camp = (item.res2 >> 16) & 15;
    let rule = match rule {
        Some(r) if r.kind == "role" && (0..4).contains(&camp) => r,
        _ => return Err(EquipmentError::new(TYPE_MISMATCH, "角色阵营或装备槽类型无效")),
    };
    if target_gid != 0 && target_gid != 1 {
        return Err(EquipmentError::new(BAD_GID, "角色应装备到根归属1"));
    }
    if location != -1 && location != item.location {
        return Err(EquipmentError::new(TYPE_MISMATCH, "角色装备槽类型不匹配"));
    }
    if operation == TAKE_OFF {
        let selected: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM role_selection WHERE account=? AND gid=?",
                params![account, row.item.gid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        if selected.is_some() || row.item.owner == 1 {
            return Err(EquipmentError::new(BAD_PARAM, "已选角色通过装备另一角色进行替换"));
        }
        return Ok(Outcome { target_gid: 0, location: -1, changed_items: vec![row.clone()], kind: "role".into() });
    }
    if operation != EQUIP {
        return Err(EquipmentError::new(BAD_PARAM, "角色装备操作类型无效"));
    }
    if !row_alive(&row.item, now) {
        return Err(EquipmentError::new(BAD_PARAM, "角色期限已到，请先续期"));
    }
    let displaced: Vec<(i64, i64, i64, i64)> = {
        let mut stmt = conn
            .prepare(
                "SELECT gid,item_id,res1,res2 FROM inventory WHERE account=? AND gid<>? AND owner=1 AND ((res1 >> 28) & 15)=7 AND ((res2 >> 16) & 15)=?",
            )
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let rows = stmt
            .query_map(params![account, row.item.gid, camp], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?);
        }
        out
    };
    for rec in &displaced {
        let old = matching(&items, rec.1, rec.2, rec.3);
        if old.and_then(|o| rule_of(catalog, o)).is_some() {
            continue;
        }
        return Err(EquipmentError::new(TYPE_MISMATCH, "同阵营原角色资源与目录不匹配"));
    }
    let mut gids: Vec<i64> = displaced.iter().map(|r| r.0).collect();
    for gid in &gids {
        conn.execute(
            "UPDATE inventory SET owner=0,location=-1 WHERE account=? AND gid=?",
            params![account, gid],
        )
        .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    }
    conn.execute("UPDATE role_selection SET active=0 WHERE account=?", params![account])
        .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    conn.execute(
        "INSERT INTO role_selection(account,camp,gid,active) VALUES(?,?,?,1) ON CONFLICT(account,camp) DO UPDATE SET gid=excluded.gid,active=1",
        params![account, camp, row.item.gid],
    )
    .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    conn.execute(
        "UPDATE inventory SET owner=1,location=? WHERE account=? AND gid=?",
        params![item.location, account, row.item.gid],
    )
    .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    gids.push(row.item.gid);
    let mut changed = Vec::new();
    for gid in gids {
        let r = fetch_item(conn, account, gid)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?
            .ok_or_else(|| EquipmentError::new(BAD_GID, "物品GID未找到"))?;
        changed.push(r);
    }
    let _ = rule;
    Ok(Outcome { target_gid: 1, location: item.location, changed_items: changed, kind: "role".into() })
}

/// 对齐 `nz_bags.selected_bag`；错误为 LoginError 文案。
pub fn selected_bag(conn: &Connection, catalog: &Catalog, account: &str, now: i64) -> Result<i64, String> {
    let items = catalog.items().map_err(|e| e.to_string())?;
    let rows = fetch_all_simple(
        conn,
        "SELECT * FROM inventory WHERE account=? AND owner=1 AND ((res1 >> 28) & 15)=4 ORDER BY gid",
        account,
    )
    .map_err(|e| e.to_string())?;
    let mut selected = Vec::new();
    for row in rows {
        if !valid_bag_fields(row.item.item_id, row.item.res1, row.item.res2, &items) {
            return Err("默认背包资源未在原版目录中确认".to_string());
        }
        if row.item.location == 12
            && row.item.quantity > 0
            && (row.item.expire_time == -1 || row.item.expire_time > now)
        {
            selected.push(row.item.gid);
        }
    }
    if selected.len() == 1 {
        return Ok(selected[0]);
    }
    Err("请先选中唯一有效默认背包".to_string())
}

/// 对齐 `nz_bags.ensure_six`；错误为 LoginError 文案。
pub fn ensure_six(conn: &Connection, catalog: &Catalog, account: &str, now: i64) -> Result<Value, String> {
    let items = catalog.items().map_err(|e| e.to_string())?;
    let mut existing: Vec<i64> = Vec::new();
    let mut added: Vec<i64> = Vec::new();
    for (index, item_id) in BAG_ITEM_IDS.iter().enumerate() {
        let item = match items.get(*item_id) {
            Some(i) => i,
            None => return Err("原版六背包目录校验异常".to_string()),
        };
        let entry_ok = valid_bag_fields(item.id, item.res1, item.res2, &items)
            && bag_index(item.res1) == Some(index as i64);
        if !entry_ok {
            return Err("原版六背包目录校验异常".to_string());
        }
        let row: Option<(i64, i64, i64, i64, i64, i64)> = conn
            .query_row(
                "SELECT gid,item_id,res1,res2,quantity,expire_time FROM inventory WHERE account=? AND item_id=?",
                params![account, item_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(r) = row {
            if !valid_bag_fields(r.1, r.2, r.3, &items) {
                return Err("已有背包资源与原版目录不匹配".to_string());
            }
            existing.push(r.0);
            continue;
        }
        let gid = next_gid_tx(conn, account)?;
        conn.execute(
            "INSERT INTO inventory(account,gid,item_id,res1,res2,owner,location,durable,durable_max,quantity) VALUES(?,?,?,?,?,0,12,0,0,1)",
            params![account, gid, item_id, item.res1, item.res2],
        )
        .map_err(|e| e.to_string())?;
        existing.push(gid);
        added.push(gid);
    }
    let selected_gids: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT gid FROM inventory WHERE account=? AND owner=1 AND ((res1 >> 28) & 15)=4 ORDER BY gid")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        out
    };
    let healthy: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT gid FROM inventory WHERE account=? AND quantity>0 AND (expire_time=-1 OR expire_time>?)")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account, now], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let gid = r.map_err(|e| e.to_string())?;
            if existing.contains(&gid) {
                out.push(gid);
            }
        }
        out
    };
    let valid_selected: Vec<i64> = selected_gids.into_iter().filter(|g| healthy.contains(g)).collect();
    if healthy.is_empty() {
        return Err("六个背包均已到期或数量无效".to_string());
    }
    let default = if !valid_selected.is_empty() { valid_selected[0] } else { healthy[0] };
    let placeholders = existing.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let mut changed: Vec<i64> = Vec::new();
    {
        let sql = format!(
            "SELECT gid FROM inventory WHERE account=? AND gid IN ({placeholders}) AND (location<>12 OR owner<>CASE WHEN gid=? THEN 1 ELSE 0 END)"
        );
        let mut args: Vec<rusqlite::types::Value> = vec![account.to_string().into()];
        for g in &existing {
            args.push((*g).into());
        }
        args.push(default.into());
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(args.iter()), |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string())?;
        for r in rows {
            changed.push(r.map_err(|e| e.to_string())?);
        }
    }
    if !changed.is_empty() {
        let sql = format!(
            "UPDATE inventory SET owner=CASE WHEN gid=? THEN 1 ELSE 0 END, location=12 WHERE account=? AND gid IN ({placeholders})"
        );
        let mut args: Vec<rusqlite::types::Value> = vec![default.into(), account.to_string().into()];
        for g in &existing {
            args.push((*g).into());
        }
        conn.execute(&sql, rusqlite::params_from_iter(args.iter())).map_err(|e| e.to_string())?;
    }
    if !added.is_empty() || !changed.is_empty() {
        let mut details = Map::new();
        details.insert("added_gids".into(), Value::Array(added.iter().map(|g| Value::from(*g)).collect()));
        details.insert(
            "repaired_gids".into(),
            Value::Array(changed.iter().map(|g| Value::from(*g)).collect()),
        );
        details.insert("selected_gid".into(), Value::from(default));
        audit_tx(conn, account, "enable_six_bags", &Value::Object(details)).map_err(|e| e.to_string())?;
    }
    let mut out = Map::new();
    out.insert("added_gids".into(), Value::Array(added.iter().map(|g| Value::from(*g)).collect()));
    out.insert("bag_gids".into(), Value::Array(existing.iter().map(|g| Value::from(*g)).collect()));
    out.insert("selected_gid".into(), Value::from(default));
    Ok(Value::Object(out))
}

/// 对齐 `nz_bags.apply_bag`。
pub fn apply_bag(
    conn: &Connection,
    catalog: &Catalog,
    account: &str,
    operation: i64,
    row: &DbItem,
    target_gid: i64,
    location: i64,
) -> Result<Option<Outcome>, EquipmentError> {
    if bag_index(row.item.res1).is_none() {
        return Ok(None);
    }
    let items = catalog_items(catalog)?;
    if !valid_bag_fields(row.item.item_id, row.item.res1, row.item.res2, &items) {
        return Err(EquipmentError::new(TYPE_MISMATCH, "背包资源索引与原版目录不匹配"));
    }
    if operation != EQUIP || target_gid != 1 || location != 12 {
        return Err(EquipmentError::new(BAD_PARAM, "默认背包操作需要装备到根槽12"));
    }
    let old_rows: Vec<DbItem> = {
        let mut stmt = conn
            .prepare("SELECT * FROM inventory WHERE account=? AND owner=1 AND ((res1 >> 28) & 15)=4 AND gid<>? ORDER BY gid")
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let rows = stmt
            .query_map(params![account, row.item.gid], row_to_item)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?);
        }
        out
    };
    if old_rows
        .iter()
        .any(|r| !valid_bag_fields(r.item.item_id, r.item.res1, r.item.res2, &items))
    {
        return Err(EquipmentError::new(TYPE_MISMATCH, "已有默认背包资源未在原版目录中确认"));
    }
    let mut gids: Vec<i64> = old_rows.iter().map(|r| r.item.gid).collect();
    for gid in &gids {
        conn.execute(
            "UPDATE inventory SET owner=0,location=12 WHERE account=? AND gid=?",
            params![account, gid],
        )
        .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    }
    conn.execute(
        "UPDATE inventory SET owner=1,location=12 WHERE account=? AND gid=?",
        params![account, row.item.gid],
    )
    .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
    gids.push(row.item.gid);
    let mut rows = Vec::new();
    for gid in gids {
        let r = fetch_item(conn, account, gid)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?
            .ok_or_else(|| EquipmentError::new(BAD_GID, "物品GID未找到"))?;
        rows.push(r);
    }
    Ok(Some(Outcome { target_gid: 1, location: 12, changed_items: rows, kind: "bag".into() }))
}

/// 对齐 `nz_equipment._root_entitlement`。
pub fn root_entitlement(conn: &Connection, catalog: &Catalog, account: &str, slot: i64, now: i64) -> bool {
    let items = match catalog.items() {
        Ok(i) => i,
        Err(_) => return false,
    };
    let mut stmt = match conn.prepare("SELECT * FROM inventory WHERE account=? AND owner=1 AND location=?") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mapped = match stmt.query_map(params![account, slot], row_to_item) {
        Ok(m) => m,
        Err(_) => return false,
    };
    for r in mapped.flatten() {
        let item = matching(&items, r.item.item_id, r.item.res1, r.item.res2);
        let rule = item.and_then(|it| rule_of(catalog, it));
        if let Some(rule) = rule {
            if rule.kind == "function" && rule.slot == slot && row_alive(&r.item, now) {
                return true;
            }
        }
    }
    false
}

/// 对齐 `nz_equipment.apply_loadout_prop`。
pub fn apply_loadout_prop(
    conn: &Connection,
    catalog: &Catalog,
    account: &str,
    operation: i64,
    row: &DbItem,
    target_gid: i64,
    location: i64,
    now: i64,
) -> Result<Outcome, EquipmentError> {
    if row.account != account {
        return Err(EquipmentError::new(BAD_GID, "物品GID应属于当前登录账号"));
    }
    let items = catalog_items(catalog)?;
    let synthetic;
    let item = match matching(&items, row.item.item_id, row.item.res1, row.item.res2) {
        Some(i) => i,
        None if matches!(row.item.item_id, 106880 | 106881 | 106882)
            && row.item.res1 == 0x51F00000
            && row.item.location == -1 =>
        {
            // 22 客户端运行时新增的塔防陷阱本体（聚能高射炮/电磁频谱器/离子发射器），
            // 旧 TItemLibrary.ini.txt 无条目；按其运行期定义构造目录项以走 root/function 规则。
            synthetic = Item {
                id: row.item.item_id,
                name: String::new(),
                res1: row.item.res1,
                res2: row.item.res2,
                chinese: String::new(),
                location: -1,
                durable_max: 0,
                consume_type: 0,
                stack_max: 0,
                unique: true,
                deletable: false,
                droppable: false,
                repair_type: 0,
                repair_price: 0,
                repair_price1: 0,
                hidden: false,
                main_show: 2,
                sub_show: 5,
                can_unequip: true,
                source_line: 0,
            };
            &synthetic
        }
        None => return Err(EquipmentError::new(TYPE_MISMATCH, "物品资源或装备类型未在原版目录中确认")),
    };
    let rule = match rule_of(catalog, item) {
        Some(r) => r,
        None => {
            // 22 版塔防陷阱等“唯一功能道具”在 TItemLibrary 中 Location=-1（MainShowType 1|2，
            // ResID1 高半字节 kind=5）。客户端道具页点“装备”会以 OwnerPropID=1、Location=-1
            // 发 EquipWithProp；原版 oracle 的 profile 只接受 0..=127 槽位，这里按根归属
            // 功能装备（slot=-1）接收，否则返回 265 装备位错误。
            let kind = (item.res1 >> 28) & 15;
            if kind == 5 && matches!(item.main_show, 1 | 2) && item.location == -1 {
                ProfileRule { kind: "function".into(), owner: "root".into(), slot: -1, throwable: false }
            } else {
                return Err(EquipmentError::new(TYPE_MISMATCH, "物品资源或装备类型未在原版目录中确认"));
            }
        }
    };
    if operation == EQUIP && !row_alive(&row.item, now) {
        return Err(EquipmentError::new(BAD_PARAM, "物品期限已到或数量无效，请先续期"));
    }
    if rule.kind == "role" {
        let mut out = apply_role(conn, catalog, account, operation, row, target_gid, location, now)?;
        out.kind = "role".into();
        return Ok(out);
    }
    if rule.kind == "bag" {
        return match apply_bag(conn, catalog, account, operation, row, target_gid, location)? {
            Some(o) => Ok(o),
            None => Err(EquipmentError::new(TYPE_MISMATCH, "背包资源索引与原版目录不匹配")),
        };
    }
    let db_err = |e: rusqlite::Error| EquipmentError::new(BAD_PARAM, e.to_string());
    if operation == TAKE_OFF {
        if row.item.owner != 0 && !item.can_unequip {
            return Err(EquipmentError::new(BAD_PARAM, "原版目录规定该物品不能卸下"));
        }
        conn.execute(
            "UPDATE inventory SET owner=?,location=? WHERE account=? AND gid=?",
            params![storage_owner(), storage_location(), account, row.item.gid],
        )
        .map_err(db_err)?;
        let changed = fetch_item(conn, account, row.item.gid)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?
            .ok_or_else(|| EquipmentError::new(BAD_GID, "物品GID未找到"))?;
        return Ok(Outcome {
            target_gid: 0,
            location,
            changed_items: vec![changed],
            kind: rule.kind.clone(),
        });
    }
    if operation != EQUIP {
        return Err(EquipmentError::new(BAD_PARAM, "装备操作类型无效"));
    }
    let owner: i64;
    if rule.owner == "root" {
        if target_gid != 0 && target_gid != 1 {
            return Err(EquipmentError::new(BAD_GID, "功能装备应装备到根归属1"));
        }
        owner = 1;
    } else if rule.owner == "role" {
        if target_gid <= 1 || target_gid == row.item.gid {
            return Err(EquipmentError::new(BAD_GID, "人物挂件需要目标角色GID"));
        }
        let target = fetch_item(conn, account, target_gid).map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let target_item = target
            .as_ref()
            .and_then(|t| matching(&items, t.item.item_id, t.item.res1, t.item.res2));
        let target_rule = target_item.and_then(|it| rule_of(catalog, it));
        let target_rule = match target_rule {
            Some(r) if r.kind == "role" => r,
            _ => return Err(EquipmentError::new(BAD_GID, "目标角色GID未找到")),
        };
        let _ = target_rule;
        let target = target.unwrap();
        if !row_alive(&target.item, now) {
            return Err(EquipmentError::new(BAD_PARAM, "目标角色期限已到"));
        }
        if character_id(target_item.unwrap()) != socket_family(item) {
            return Err(EquipmentError::new(TYPE_MISMATCH, "人物挂件与角色家族不匹配"));
        }
        owner = target_gid;
    } else {
        if target_gid != 0 {
            owner = target_gid;
        } else {
            owner = selected_bag(conn, catalog, account, now).map_err(|m| EquipmentError::new(BAD_GID, m))?;
        }
        let target = fetch_item(conn, account, owner).map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
        let target = match target {
            Some(t) if valid_bag_fields(t.item.item_id, t.item.res1, t.item.res2, &items) => t,
            _ => return Err(EquipmentError::new(BAD_GID, "目标背包GID未找到")),
        };
        if !row_alive(&target.item, now) {
            return Err(EquipmentError::new(BAD_PARAM, "目标背包期限已到"));
        }
    }
    let mut slot = rule.slot;
    let throw = rule.throwable;
    if throw {
        let mut allowed: Vec<i64> = vec![-1, slot, 3];
        if root_entitlement(conn, catalog, account, 18, now) {
            allowed.push(4);
            allowed.push(5);
        }
        if !allowed.contains(&location) {
            return Err(EquipmentError::new(TYPE_MISMATCH, "投掷武器装备槽或扩展雷包不匹配"));
        }
        if location != -1 {
            slot = location;
        }
    } else if location != -1 && location != slot {
        return Err(EquipmentError::new(TYPE_MISMATCH, "装备槽与原版目录不匹配"));
    }
    let occupants: Vec<DbItem> = {
        let mut stmt = conn
            .prepare("SELECT * FROM inventory WHERE account=? AND owner=? AND gid<>? ORDER BY gid")
            .map_err(db_err)?;
        let rows = stmt.query_map(params![account, owner, row.item.gid], row_to_item).map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        out
    };
    let mut displaced: Vec<i64> = Vec::new();
    let mut grid_total: i64 = 0;
    if rule.kind == "mutation_skill" {
        let mutation = catalog
            .mutation_group(item.id)
            .ok()
            .flatten()
            .ok_or_else(|| EquipmentError::new(TYPE_MISMATCH, "物品资源或装备类型未在原版目录中确认"))?;
        let entitlement_id = mutation["MItemId"].as_i64().unwrap_or(0);
        if entitlement_id != 0 {
            let ent = fetch_item_by_item_id(conn, account, entitlement_id)
                .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?;
            let ok = match &ent {
                Some(e) => {
                    matching(&items, e.item.item_id, e.item.res1, e.item.res2).is_some() && row_alive(&e.item, now)
                }
                None => false,
            };
            if !ok {
                return Err(EquipmentError::new(BAD_PARAM, "变异技能类别需要原版解锁道具"));
            }
        }
        let group_ids: Vec<i64> = mutation["MutationSkillItemIDArray"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_i64).collect())
            .unwrap_or_default();
        let group_props: Vec<&DbItem> = occupants.iter().filter(|o| group_ids.contains(&o.item.item_id)).collect();
        if group_props
            .iter()
            .any(|o| matching(&items, o.item.item_id, o.item.res1, o.item.res2).is_none())
        {
            return Err(EquipmentError::new(TYPE_MISMATCH, "已有变异技能资源与原版目录不匹配"));
        }
        let already = row.item.owner == owner;
        if !already {
            let equip_num = mutation["EquipNum"].as_i64().unwrap_or(1);
            let count_to_clear = (group_props.len() as i64 - equip_num + 1).max(0) as usize;
            for old in group_props.iter().take(count_to_clear) {
                displaced.push(old.item.gid);
            }
        }
    }
    for old in &occupants {
        let old_item = matching(&items, old.item.item_id, old.item.res1, old.item.res2);
        let old_rule = old_item.and_then(|it| rule_of(catalog, it));
        if rule.kind == "skill" && (old.item.res1 >> 28) & 15 == 6 && old_rule.is_none() {
            return Err(EquipmentError::new(TYPE_MISMATCH, "背包已有未确认的技能资源"));
        }
        let same_slot = slot != -1 && old.item.location == slot;
        let same_skill = rule.kind == "skill"
            && old_rule.as_ref().map(|r| r.kind == "skill").unwrap_or(false)
            && old_item
                .map(|oi| (oi.res1, oi.res2 & -16) == (item.res1, item.res2 & -16))
                .unwrap_or(false);
        let same_throw = throw
            && old_rule.as_ref().map(|r| r.throwable).unwrap_or(false)
            && old_item.map(|oi| oi.location == item.location).unwrap_or(false);
        if same_slot || same_skill || same_throw {
            if old_rule.as_ref().map(|r| r.owner != rule.owner).unwrap_or(true) {
                return Err(EquipmentError::new(TYPE_MISMATCH, "目标槽中的原装备归属类型不匹配"));
            }
            displaced.push(old.item.gid);
            continue;
        } else if rule.kind == "skill"
            && old_rule.as_ref().map(|r| r.kind == "skill").unwrap_or(false)
            && row_alive(&old.item, now)
        {
            if let Some(oi) = old_item {
                grid_total += skill_grids(oi);
            }
        }
    }
    if rule.kind == "skill" {
        let capacity = if root_entitlement(conn, catalog, account, 8, now) { 4 } else { 3 };
        if grid_total + skill_grids(item) > capacity {
            return Err(EquipmentError::new(353, "背包技能格容量不足"));
        }
    }
    for gid in &displaced {
        conn.execute(
            "UPDATE inventory SET owner=?,location=? WHERE account=? AND gid=?",
            params![storage_owner(), storage_location(), account, gid],
        )
        .map_err(db_err)?;
    }
    conn.execute(
        "UPDATE inventory SET owner=?,location=? WHERE account=? AND gid=?",
        params![owner, slot, account, row.item.gid],
    )
    .map_err(db_err)?;
    let mut gids = displaced.clone();
    gids.push(row.item.gid);
    let mut changed = Vec::new();
    for gid in gids {
        let r = fetch_item(conn, account, gid)
            .map_err(|e| EquipmentError::new(BAD_PARAM, e.to_string()))?
            .ok_or_else(|| EquipmentError::new(BAD_GID, "物品GID未找到"))?;
        changed.push(r);
    }
    Ok(Outcome { target_gid: owner, location: slot, changed_items: changed, kind: rule.kind })
}

/// 对齐 `nz_roles._alive`。
pub fn role_alive(catalog: &Catalog, row: &DbItem, now: i64) -> bool {
    let items = match catalog.items() {
        Ok(i) => i,
        Err(_) => return false,
    };
    let item = matching(&items, row.item.item_id, row.item.res1, row.item.res2);
    let rule = item.and_then(|it| rule_of(catalog, it));
    matches!(rule, Some(r) if r.kind == "role") && row_alive(&row.item, now)
}

/// 对齐 `nz_roles.load_current`；返回 `(gid, camp)`。
pub fn load_current(conn: &Connection, catalog: &Catalog, account: &str, now: i64) -> Result<(i64, i64), StoreError> {
    // 查询带 active/camp 列，需手写行映射。
    let selected: Vec<(DbItem, i64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT i.*,s.active,s.camp FROM role_selection s JOIN inventory i ON i.account=s.account AND i.gid=s.gid WHERE s.account=? ORDER BY s.active DESC,s.camp",
        )?;
        let rows = stmt.query_map(params![account], |r| {
            let mut item = row_to_item(r)?;
            // row_to_item 读取 0..12 列；i.* 共 13 列，active/camp 在 13/14。
            let active: i64 = r.get(13)?;
            let camp: i64 = r.get(14)?;
            let _ = &mut item;
            Ok((item, active, camp))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };
    let selected: Vec<(DbItem, i64, i64)> = selected
        .into_iter()
        .filter(|(row, _, camp)| *camp == ((row.item.res2 >> 16) & 15))
        .collect();
    if let Some((active, _, camp)) = selected.iter().find(|(_, a, _)| *a != 0) {
        if is_role_resource(active.item.res1) && role_alive(catalog, active, now) {
            return Ok((active.item.gid, *camp));
        }
        if let Some((same, _, scamp)) = selected
            .iter()
            .find(|(r, _, c)| *c == *camp && is_role_resource(r.item.res1) && role_alive(catalog, r, now))
        {
            return Ok((same.item.gid, *scamp));
        }
    }
    if let Some(default) = fetch_item(conn, account, 10)? {
        if is_role_resource(default.item.res1) && role_alive(catalog, &default, now) {
            return Ok((10, (default.item.res2 >> 16) & 15));
        }
    }
    if let Some((row, _, camp)) = selected
        .iter()
        .find(|(r, _, _)| is_role_resource(r.item.res1) && role_alive(catalog, r, now))
    {
        return Ok((row.item.gid, *camp));
    }
    let rows = fetch_all_simple(conn, "SELECT * FROM inventory WHERE account=? ORDER BY gid", account)?;
    for row in rows {
        if is_role_resource(row.item.res1)
            && role_alive(catalog, &row, now)
            && (0..4).contains(&((row.item.res2 >> 16) & 15))
        {
            return Ok((row.item.gid, (row.item.res2 >> 16) & 15));
        }
    }
    Ok((0, 1))
}

pub fn _ensure_used(conn: &Connection, account: &str) -> Result<(), StoreError> {
    seed_tx(conn, account)
}
