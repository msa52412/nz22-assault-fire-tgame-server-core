//! 对齐 Python `nz_store_catalog`：可信本地商城 + 全物品元数据（`resource_audit/*.ini.txt`）。

use crate::text::{find_field_name, hex_lower, py_splitlines, replace_seq, skip_ws, strip_bom};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub enum Scalar {
    Int(i64),
    Bool(bool),
    Str(String),
    List(Vec<i64>),
}

impl Scalar {
    fn into_int(self) -> Option<i64> {
        match self {
            Scalar::Int(v) => Some(v),
            _ => None,
        }
    }
    fn into_bool(self) -> Option<bool> {
        match self {
            Scalar::Bool(v) => Some(v),
            _ => None,
        }
    }
    fn into_str(self) -> Option<String> {
        match self {
            Scalar::Str(v) => Some(v),
            _ => None,
        }
    }
    fn into_list(self) -> Option<Vec<i64>> {
        match self {
            Scalar::List(v) => Some(v),
            _ => None,
        }
    }
}

/// Python `field(line, name, default)`；返回 None 表示字段缺失。
pub fn field(line: &str, name: &str) -> Result<Option<Scalar>, String> {
    let pos = match find_field_name(line, name, 0, false) {
        Some(p) => p,
        None => return Ok(None),
    };
    let mut i = pos + name.len();
    i = skip_ws(line, i);
    if line.as_bytes().get(i) != Some(&b'=') {
        return Ok(None);
    }
    i += 1;
    i = skip_ws(line, i);
    let start = i;
    let mut quoted = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut end = start;
    let mut it = line[start..].char_indices();
    while let Some((off, ch)) = it.next() {
        let abs = start + off;
        if escaped {
            escaped = false;
        } else if ch == '\\' && quoted {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                if depth == 0 {
                    end = abs;
                    break;
                }
                depth -= 1;
            } else if ch == ',' && depth == 0 {
                end = abs;
                break;
            }
        }
        end = abs + ch.len_utf8();
    }
    let token = line[start..end].trim();
    interpret(token, name).map(Some)
}

fn interpret(token: &str, name: &str) -> Result<Scalar, String> {
    if token.starts_with('(') && token.ends_with(')') {
        let inner = &token[1..token.len() - 1];
        let mut values = Vec::new();
        for part in inner.split(',') {
            let t = part.trim();
            if t.is_empty() {
                continue;
            }
            match t.parse::<i64>() {
                Ok(v) => values.push(v),
                Err(_) => return Err(format!("invalid literal for int() with base 10: '{t}'")),
            }
        }
        return Ok(Scalar::List(values));
    }
    if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        let inner = &token[1..token.len() - 1];
        return Ok(Scalar::Str(replace_seq(inner, &[("\\\"", "\""), ("\\\\", "\\")])));
    }
    let lower = token.to_lowercase();
    if lower == "true" || lower == "false" {
        return Ok(Scalar::Bool(lower == "true"));
    }
    match token.parse::<i64>() {
        Ok(v) => Ok(Scalar::Int(v)),
        Err(_) => Err(format!("Invalid catalog scalar: {name}")),
    }
}

#[derive(Debug, Clone)]
pub struct Item {
    pub id: i64,
    pub name: String,
    pub res1: i64,
    pub res2: i64,
    pub chinese: String,
    pub location: i64,
    pub durable_max: i64,
    pub consume_type: i64,
    pub stack_max: i64,
    pub unique: bool,
    pub deletable: bool,
    pub droppable: bool,
    pub repair_type: i64,
    pub repair_price: i64,
    pub repair_price1: i64,
    pub hidden: bool,
    pub main_show: i64,
    pub sub_show: i64,
    pub can_unequip: bool,
    pub source_line: usize,
}

impl Item {
    /// 按 Python `items()` 字典键顺序输出。
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::from(self.id));
        m.insert("name".into(), Value::from(self.name.clone()));
        m.insert("res1".into(), Value::from(self.res1));
        m.insert("res2".into(), Value::from(self.res2));
        m.insert("chinese".into(), Value::from(self.chinese.clone()));
        m.insert("location".into(), Value::from(self.location));
        m.insert("durable_max".into(), Value::from(self.durable_max));
        m.insert("consume_type".into(), Value::from(self.consume_type));
        m.insert("stack_max".into(), Value::from(self.stack_max));
        m.insert("unique".into(), Value::from(self.unique));
        m.insert("deletable".into(), Value::from(self.deletable));
        m.insert("droppable".into(), Value::from(self.droppable));
        m.insert("repair_type".into(), Value::from(self.repair_type));
        m.insert("repair_price".into(), Value::from(self.repair_price));
        m.insert("repair_price1".into(), Value::from(self.repair_price1));
        m.insert("hidden".into(), Value::from(self.hidden));
        m.insert("main_show".into(), Value::from(self.main_show));
        m.insert("sub_show".into(), Value::from(self.sub_show));
        m.insert("can_unequip".into(), Value::from(self.can_unequip));
        m.insert("source_line".into(), Value::from(self.source_line as u64));
        Value::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct Commodity {
    pub id: i64,
    pub name: String,
    pub money: String,
    pub prices: Vec<i64>,
    pub periods: Vec<i64>,
    pub item_ids: Vec<i64>,
    pub visible: bool,
    pub package: bool,
    pub stack: bool,
    pub common_rebate: i64,
    pub grade: i64,
    pub limit: i64,
    pub sale_date: i64,
    pub recall_date: i64,
    pub team: bool,
    pub permanent_upgrade: bool,
    pub permanent_price: i64,
    pub permanent_item: i64,
    pub source_line: usize,
}

impl Commodity {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), Value::from(self.id));
        m.insert("name".into(), Value::from(self.name.clone()));
        m.insert("money".into(), Value::from(self.money.clone()));
        m.insert("prices".into(), Value::from(self.prices.clone()));
        m.insert("periods".into(), Value::from(self.periods.clone()));
        m.insert("item_ids".into(), Value::from(self.item_ids.clone()));
        m.insert("visible".into(), Value::from(self.visible));
        m.insert("package".into(), Value::from(self.package));
        m.insert("stack".into(), Value::from(self.stack));
        m.insert("common_rebate".into(), Value::from(self.common_rebate));
        m.insert("grade".into(), Value::from(self.grade));
        m.insert("limit".into(), Value::from(self.limit));
        m.insert("sale_date".into(), Value::from(self.sale_date));
        m.insert("recall_date".into(), Value::from(self.recall_date));
        m.insert("team".into(), Value::from(self.team));
        m.insert("permanent_upgrade".into(), Value::from(self.permanent_upgrade));
        m.insert("permanent_price".into(), Value::from(self.permanent_price));
        m.insert("permanent_item".into(), Value::from(self.permanent_item));
        m.insert("source_line".into(), Value::from(self.source_line as u64));
        Value::Object(m)
    }
}

#[derive(Debug)]
pub struct ItemIndex {
    pub map: HashMap<i64, Item>,
    pub order: Vec<i64>,
}

impl ItemIndex {
    pub fn get(&self, id: i64) -> Option<&Item> {
        self.map.get(&id)
    }
    pub fn len(&self) -> usize {
        self.order.len()
    }
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
    pub fn values(&self) -> impl Iterator<Item = &Item> {
        self.order.iter().filter_map(|id| self.map.get(id))
    }
    pub fn to_json_list(&self) -> Value {
        Value::Array(self.values().map(|i| i.to_json()).collect())
    }
}

#[derive(Debug)]
pub struct CommodityIndex {
    pub map: HashMap<i64, Commodity>,
    pub order: Vec<i64>,
}

impl CommodityIndex {
    pub fn get(&self, id: i64) -> Option<&Commodity> {
        self.map.get(&id)
    }
    pub fn len(&self) -> usize {
        self.order.len()
    }
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
    pub fn values(&self) -> impl Iterator<Item = &Commodity> {
        self.order.iter().filter_map(|id| self.map.get(id))
    }
    pub fn to_json_list(&self) -> Value {
        Value::Array(self.values().map(|c| c.to_json()).collect())
    }
}

fn read_text(path: &Path) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8(raw).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text)
}

/// 对齐 `nz_store_catalog.items()`。
pub fn parse_items(path: &Path) -> Result<ItemIndex, String> {
    let text = read_text(path)?;
    let text = strip_bom(&text);
    let mut map = HashMap::new();
    let mut order = Vec::new();
    for (idx, line) in py_splitlines(text).into_iter().enumerate() {
        let number = idx + 1;
        if !line.starts_with("ItemDatas=") {
            continue;
        }
        let req = |name: &str| -> Result<Scalar, String> {
            field(line, name)?.ok_or_else(|| format!("Incomplete ItemLibrary at {number}"))
        };
        let id = req("nItemID")?.into_int().ok_or_else(|| format!("Incomplete ItemLibrary at {number}"))?;
        let name = req("ItemName")?.into_str().ok_or_else(|| format!("Incomplete ItemLibrary at {number}"))?;
        let res1 = req("ResID1")?.into_int().ok_or_else(|| format!("Incomplete ItemLibrary at {number}"))?;
        let res2 = req("ResID2")?.into_int().ok_or_else(|| format!("Incomplete ItemLibrary at {number}"))?;
        let opt = |name: &str| -> Result<Option<Scalar>, String> { field(line, name) };
        let opt_i = |name: &str, default: i64| -> Result<i64, String> {
            Ok(match opt(name)? {
                None => default,
                Some(v) => v.into_int().ok_or_else(|| format!("Invalid catalog scalar: {name}"))?,
            })
        };
        let opt_b = |name: &str, default: bool| -> Result<bool, String> {
            Ok(match opt(name)? {
                None => default,
                Some(v) => v.into_bool().ok_or_else(|| format!("Invalid catalog scalar: {name}"))?,
            })
        };
        let opt_s = |name: &str| -> Result<String, String> {
            Ok(match opt(name)? {
                None => String::new(),
                Some(v) => v.into_str().ok_or_else(|| format!("Invalid catalog scalar: {name}"))?,
            })
        };
        let item = Item {
            id,
            name,
            res1,
            res2,
            chinese: opt_s("ItemChineseName")?,
            location: opt_i("Location", -1)?,
            durable_max: opt_i("DurableMax", 0)?,
            consume_type: opt_i("ConsumeType", 0)?,
            stack_max: opt_i("StackNum", 0)?,
            unique: opt_b("bHasUniqueness", false)?,
            deletable: opt_b("bCanDeleteItem", false)?,
            droppable: opt_b("bDroppable", false)?,
            repair_type: opt_i("RepairType", 0)?,
            repair_price: opt_i("nRepairPrice", 0)?,
            repair_price1: opt_i("nRepairPrice1", 0)?,
            hidden: opt_b("bHidden", false)?,
            main_show: opt_i("MainShowType", -1)?,
            sub_show: opt_i("SubShowType", -1)?,
            can_unequip: opt_b("bCanUnequip", false)?,
            source_line: number,
        };
        if map.contains_key(&id) {
            return Err(format!("Duplicate item ID {id}"));
        }
        order.push(id);
        map.insert(id, item);
    }
    Ok(ItemIndex { map, order })
}

/// 对齐 `nz_store_catalog.commodities()`。
pub fn parse_commodities(path: &Path) -> Result<CommodityIndex, String> {
    let text = read_text(path)?;
    let text = strip_bom(&text);
    let mut map = HashMap::new();
    let mut order = Vec::new();
    for (idx, line) in py_splitlines(text).into_iter().enumerate() {
        let number = idx + 1;
        if !line.starts_with("RawCommodityDatas=") {
            continue;
        }
        let req = |name: &str| -> Result<Scalar, String> {
            field(line, name)?.ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))
        };
        let id = req("nCommodityID")?.into_int().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let name = req("sItemName")?.into_str().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let money = req("sCommodityType")?.into_str().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let prices = req("nPriceArray")?.into_list().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let periods = req("nAvailPreiodArray")?.into_list().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let item_ids = req("nItemIDArray")?.into_list().ok_or_else(|| format!("Incomplete CommodityLibrary at {number}"))?;
        let opt = |name: &str| -> Result<Option<Scalar>, String> { field(line, name) };
        let opt_i = |name: &str, default: i64| -> Result<i64, String> {
            Ok(match opt(name)? {
                None => default,
                Some(v) => v.into_int().ok_or_else(|| format!("Invalid catalog scalar: {name}"))?,
            })
        };
        let opt_b = |name: &str, default: bool| -> Result<bool, String> {
            Ok(match opt(name)? {
                None => default,
                Some(v) => v.into_bool().ok_or_else(|| format!("Invalid catalog scalar: {name}"))?,
            })
        };
        if !(1 <= prices.len() && prices.len() == periods.len() && periods.len() <= 16) {
            return Err(format!("Price/period count {id}"));
        }
        if !(1..=12).contains(&item_ids.len()) {
            return Err(format!("Commodity item count {id}"));
        }
        let c = Commodity {
            id,
            name,
            money,
            prices,
            periods,
            item_ids,
            visible: opt_b("bShowCommodity", false)?,
            package: opt_b("bIsPackage", false)?,
            stack: opt_b("bStackProp", false)?,
            common_rebate: opt_i("nCommonRebate", 100)?,
            grade: opt_i("nBuyGrade", 0)?,
            limit: opt_i("nBuyLimitedNum", 0)?,
            sale_date: opt_i("ItemOnSaleDate", 0)?,
            recall_date: opt_i("ItemRecallDate", 21120101)?,
            team: opt_b("bTeamCommodity", false)?,
            permanent_upgrade: opt_b("bCanUpgradeToPermanent", false)?,
            permanent_price: opt_i("PermanentMeasuredPrice", 0)?,
            permanent_item: opt_i("PermanentMeasuredItemId", 0)?,
            source_line: number,
        };
        if map.contains_key(&id) {
            return Err(format!("Duplicate commodity ID {id}"));
        }
        order.push(id);
        map.insert(id, c);
    }
    Ok(CommodityIndex { map, order })
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(hex_lower(&Sha256::digest(&raw)))
}

/// 对齐 `nz_store_catalog.provenance()`。
pub struct Provenance {
    pub items: usize,
    pub commodities: usize,
    pub visible: usize,
    pub supported_payment: usize,
    pub missing_item_ids: Vec<i64>,
    pub item_sha256: String,
    pub commodity_sha256: String,
}

impl Provenance {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("items".into(), Value::from(self.items as u64));
        m.insert("commodities".into(), Value::from(self.commodities as u64));
        m.insert("visible".into(), Value::from(self.visible as u64));
        m.insert("supported_payment".into(), Value::from(self.supported_payment as u64));
        m.insert(
            "missing_item_ids".into(),
            Value::Array(self.missing_item_ids.iter().map(|v| Value::from(*v)).collect()),
        );
        m.insert("item_sha256".into(), Value::from(self.item_sha256.clone()));
        m.insert("commodity_sha256".into(), Value::from(self.commodity_sha256.clone()));
        Value::Object(m)
    }
}

pub fn provenance(
    item_path: &Path,
    commodity_path: &Path,
    items: &ItemIndex,
    commodities: &CommodityIndex,
) -> Result<Provenance, String> {
    let mut visible = 0usize;
    let mut supported_payment = 0usize;
    let mut missing = std::collections::BTreeSet::new();
    for c in commodities.values() {
        if c.visible {
            visible += 1;
            if matches!(c.money.as_str(), "TP" | "GP" | "MP") {
                supported_payment += 1;
            }
        }
        for id in &c.item_ids {
            if !items.map.contains_key(id) {
                missing.insert(*id);
            }
        }
    }
    Ok(Provenance {
        items: items.len(),
        commodities: commodities.len(),
        visible,
        supported_payment,
        missing_item_ids: missing.into_iter().collect(),
        item_sha256: sha256_file(item_path)?,
        commodity_sha256: sha256_file(commodity_path)?,
    })
}
