//! 对齐 Python `nz_equipment_catalog`：装备归属规则（mutation groups + profile）。

use crate::store_catalog::{Item, ItemIndex};
use crate::text::hex_lower;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// 六个原版背包物品 ID（`nz_bags.BAG_ITEM_IDS`）。
pub const BAG_ITEM_IDS: [i64; 6] = [100026, 100063, 100035, 100036, 100037, 100933];

pub fn skill_type(item: &Item) -> i64 {
    (((item.res2 >> 20) & 15) << 2) | ((item.res1 >> 26) & 3)
}

pub fn binding(item: &Item) -> i64 {
    (item.res1 >> 28) & 15
}

pub fn character_id(item: &Item) -> i64 {
    (item.res1 >> 20) & 255
}

pub fn socket_family(item: &Item) -> i64 {
    (item.res2 >> 16) & 255
}

pub fn skill_grids(item: &Item) -> i64 {
    (item.res2 >> 16) & 15
}

#[derive(Debug, Clone)]
pub struct RulesIndex {
    pub groups: Vec<Value>,
    pub group_of: HashMap<i64, usize>,
}

/// 对齐 `nz_equipment_catalog._mutation_groups()`。
pub fn load_rules(rules_path: &Path, item_path: &Path, items: &ItemIndex) -> Result<RulesIndex, String> {
    let text = fs::read_to_string(rules_path).map_err(|e| format!("{}: {e}", rules_path.display()))?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if doc.get("schema_version").and_then(Value::as_i64) != Some(1) {
        return Err("Unsupported equipment rules schema".to_string());
    }
    let raw_items = fs::read(item_path).map_err(|e| format!("{}: {e}", item_path.display()))?;
    let sha = hex_lower(&Sha256::digest(&raw_items));
    if doc.get("item_source_sha256").and_then(Value::as_str) != Some(sha.as_str()) {
        return Err("Equipment rules ItemLibrary hash mismatch".to_string());
    }
    let groups = doc
        .get("mutation_groups")
        .and_then(Value::as_array)
        .ok_or_else(|| "Original mutation group count mismatch".to_string())?;
    if groups.len() != 8 {
        return Err("Original mutation group count mismatch".to_string());
    }
    let mut seen_groups: HashSet<i64> = HashSet::new();
    let mut seen_items: HashSet<i64> = HashSet::new();
    let mut group_of: HashMap<i64, usize> = HashMap::new();
    for (gi, group) in groups.iter().enumerate() {
        let n_index = match group.get("nIndex").and_then(Value::as_i64) {
            Some(v) if (0..8).contains(&v) && !seen_groups.contains(&v) => v,
            _ => return Err("Original mutation group bounds mismatch".to_string()),
        };
        if group.get("EquipNum").and_then(Value::as_i64) != Some(1) {
            return Err("Original mutation group bounds mismatch".to_string());
        }
        let ids_val = group
            .get("MutationSkillItemIDArray")
            .and_then(Value::as_array)
            .ok_or_else(|| "Original mutation group bounds mismatch".to_string())?;
        if ids_val.is_empty() {
            return Err("Original mutation group bounds mismatch".to_string());
        }
        let mut ids = Vec::with_capacity(ids_val.len());
        let mut local: HashSet<i64> = HashSet::new();
        for v in ids_val {
            let id = v.as_i64().ok_or_else(|| "Original mutation group bounds mismatch".to_string())?;
            if !local.insert(id) || seen_items.contains(&id) {
                return Err("Original mutation group bounds mismatch".to_string());
            }
            ids.push(id);
        }
        let entitlement = group.get("MItemId").and_then(Value::as_i64).unwrap_or(0);
        if entitlement != 0 && !items.map.contains_key(&entitlement) {
            return Err("Unknown mutation entitlement".to_string());
        }
        for id in &ids {
            let ok = match items.map.get(id) {
                Some(item) => {
                    binding(item) == 6
                        && skill_type(item) == 7
                        && item.main_show == 7
                        && item.location == -1
                }
                None => false,
            };
            if !ok {
                return Err("Mutation group ItemLibrary resource mismatch".to_string());
            }
        }
        seen_groups.insert(n_index);
        for id in ids {
            seen_items.insert(id);
            group_of.insert(id, gi);
        }
    }
    Ok(RulesIndex { groups: groups.clone(), group_of })
}

fn rule(kind: &str, owner: &str, slot: i64) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("kind".into(), Value::from(kind));
    m.insert("owner".into(), Value::from(owner));
    m.insert("slot".into(), Value::from(slot));
    m
}

/// 对齐 `nz_equipment_catalog.profile(item)`；None 对应 Python 的 None。
pub fn profile(item: &Item, group_of: &HashMap<i64, usize>) -> Option<Value> {
    let kind = binding(item);
    let slot = item.location;
    let main = item.main_show;
    let sub = item.sub_show;
    if kind == 7 && matches!(slot, 10 | 11 | 64) {
        let f = (item.res2 >> 16) & 15;
        if (0..4).contains(&f) {
            return Some(Value::Object(rule("role", "root", slot)));
        }
    }
    if kind == 4 && slot == 12 {
        let index = (item.res1 >> 20) & 255;
        if (index as usize) < BAG_ITEM_IDS.len() && item.id == BAG_ITEM_IDS[index as usize] {
            return Some(Value::Object(rule("bag", "root", slot)));
        }
    }
    if kind == 1 && main == 1 && matches!(slot, 0 | 1 | 2) {
        return Some(Value::Object(rule("socket", "role", slot)));
    }
    if kind == 2 && matches!(main, 0 | 2) && (0..=127).contains(&slot) {
        let mut m = rule("weapon", "bag", slot);
        let throwable = ((item.res1 >> 25) & 7) == 3 && matches!(slot, 3 | 4 | 5);
        m.insert("throwable".into(), Value::from(throwable));
        return Some(Value::Object(m));
    }
    if kind == 5 && (0..=127).contains(&slot) {
        if main == 0 && sub == 0 && slot == 0 {
            let mut m = rule("weapon", "bag", slot);
            m.insert("throwable".into(), Value::from(false));
            return Some(Value::Object(m));
        }
        if main == 3 && sub == 2 && slot == 80 {
            return Some(Value::Object(rule("massacre_talent", "bag", slot)));
        }
        if matches!(main, 1 | 2) {
            return Some(Value::Object(rule("function", "root", slot)));
        }
    }
    if kind == 6 {
        let native = skill_type(item);
        if main == 3 && sub == 3 && matches!(native, 3 | 4 | 5) && matches!(slot, 47 | 48 | 49) {
            return Some(Value::Object(rule("mecha_skill", "bag", slot)));
        }
        if main == 3 && sub == 1 && matches!(native, 0 | 1) && slot == -1 && (1..=4).contains(&skill_grids(item)) {
            return Some(Value::Object(rule("skill", "bag", -1)));
        }
        if main == 7 && native == 7 && slot == -1 && group_of.contains_key(&item.id) {
            return Some(Value::Object(rule("mutation_skill", "root", -1)));
        }
    }
    None
}

/// 对齐 `nz_equipment_catalog.matching_item(row)`：资源双字完全匹配才可信。
pub fn matching_item<'a>(items: &'a ItemIndex, item_id: i64, res1: i64, res2: i64) -> Option<&'a Item> {
    items.get(item_id).filter(|item| (item.res1, item.res2) == (res1, res2))
}
