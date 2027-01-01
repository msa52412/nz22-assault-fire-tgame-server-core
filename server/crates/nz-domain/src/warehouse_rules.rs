//! 对齐 Python `nz_warehouse_rules`：显式本地仓库规则的严格校验、摘要与输入类型判定。

use crate::events_rules::stackable;
use crate::hex::hex_lower;
use nz_catalog::store_catalog::{Item, ItemIndex};
use nz_catalog::Catalog;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const MAX: i64 = 2_147_483_647;
pub const WAREHOUSE_BASE_CAPACITY: i64 = 1800;
pub const WAREHOUSE_MAX_EXTRA: i64 = 1000;
pub const WAREHOUSE_MAX_CAPACITY: i64 = WAREHOUSE_BASE_CAPACITY + WAREHOUSE_MAX_EXTRA;
pub const MAX_RULES_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarehouseError {
    pub code: &'static str,
    pub message: String,
    pub result: Option<i64>,
}

impl WarehouseError {
    pub fn new(code: &'static str, message: impl Into<String>, result: Option<i64>) -> Self {
        Self { code, message: message.into(), result }
    }
}

impl fmt::Display for WarehouseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WarehouseError {}

pub fn fail<T>(code: &'static str, message: impl Into<String>, result: Option<i64>) -> Result<T, WarehouseError> {
    Err(WarehouseError::new(code, message, result))
}

pub fn canonical(value: &Value) -> Result<String, WarehouseError> {
    match nz_tdr::canonical::canonical_json(value) {
        Ok(raw) => {
            if raw.len() > MAX_RULES_BYTES {
                return fail("rules_bounds", "规则文档超过1MiB", None);
            }
            Ok(raw)
        }
        Err(_) => fail("invalid_rules", "规则JSON无效", None),
    }
}

pub fn digest(value: &Value) -> Result<String, WarehouseError> {
    let raw = canonical(value)?;
    Ok(hex_lower(&Sha256::digest(raw.as_bytes())))
}

pub fn strict_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else {
                n.as_u64().and_then(|u| i64::try_from(u).ok())
            }
        }
        _ => None,
    }
}

pub fn integer(value: &Value, label: &str, low: i64, high: i64) -> Result<i64, WarehouseError> {
    match strict_int(value) {
        Some(v) if low <= v && v <= high => Ok(v),
        _ => fail("invalid_rules", format!("{label}超出整数范围"), None),
    }
}

pub fn obj(value: &Value, keys: &[&str], required: &[&str], label: &str) -> Result<(), WarehouseError> {
    let map = match value.as_object() {
        Some(m) => m,
        None => return fail("invalid_rules", format!("{label}字段无效"), None),
    };
    if map.keys().any(|k| !keys.contains(&k.as_str())) || required.iter().any(|r| !map.contains_key(*r)) {
        return fail("invalid_rules", format!("{label}字段无效"), None);
    }
    Ok(())
}

fn arr<'a>(value: &'a Value, label: &str, maximum: usize) -> Result<&'a Vec<Value>, WarehouseError> {
    match value.as_array() {
        Some(a) if a.len() <= maximum => Ok(a),
        _ => fail("invalid_rules", format!("{label}列表长度无效"), None),
    }
}

fn txt(value: &Value, label: &str) -> Result<String, WarehouseError> {
    match value.as_str() {
        Some(s) => {
            let n = s.chars().count();
            if !(1..=240).contains(&n) || s.chars().any(|c| (c as u32) < 32) {
                return fail("invalid_rules", format!("{label}需要可读文字"), None);
            }
            Ok(s.to_string())
        }
        None => fail("invalid_rules", format!("{label}需要可读文字"), None),
    }
}

fn boolean(value: &Value, label: &str) -> Result<bool, WarehouseError> {
    match value.as_bool() {
        Some(b) => Ok(b),
        None => fail("invalid_rules", format!("{label}需要布尔值"), None),
    }
}

fn item_ref(value: &Value, label: &str, items: &ItemIndex) -> Result<i64, WarehouseError> {
    let id = integer(value, label, 1, MAX)?;
    if !items.map.contains_key(&id) {
        return fail("unknown_item", format!("{label}未在可信物品库中找到"), None);
    }
    Ok(id)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Eligibility {
    pub decompose_type: i64,
    pub disassemble: bool,
}

fn find_field(line: &str, name: &str, from: usize, ci: bool) -> Option<usize> {
    let mut search = from;
    while search < line.len() {
        let rest = &line[search..];
        let rel = if ci {
            // 字段名 ASCII，直接在字节层做大小写不敏感匹配。
            let lb = rest.as_bytes();
            let mut found = None;
            for i in 0..lb.len() {
                if i + name.len() > lb.len() {
                    break;
                }
                if lb[i..i + name.len()].eq_ignore_ascii_case(name.as_bytes()) {
                    found = Some(i);
                    break;
                }
            }
            found?
        } else {
            rest.find(name)?
        };
        let pos = search + rel;
        let boundary = match line[..pos].chars().next_back() {
            None => true,
            Some(c) => !(c.is_alphanumeric() || c == '_'),
        };
        if boundary {
            return Some(pos);
        }
        search = pos + 1;
    }
    None
}

fn capture_after_eq<'a>(line: &'a str, name: &str, ci: bool) -> Option<&'a str> {
    let pos = find_field(line, name, 0, ci)?;
    let mut i = pos + name.len();
    let b = line.as_bytes();
    while i < line.len() && (b[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    if b.get(i) != Some(&b'=') {
        return None;
    }
    i += 1;
    while i < line.len() && (b[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    Some(&line[i..])
}

fn leading_digits(s: &str, signed: bool) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut end = 0usize;
    if signed && bytes.get(0) == Some(&b'-') {
        end = 1;
    }
    let dstart = end;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if end == dstart {
        None
    } else {
        Some(&s[..end])
    }
}

/// 对齐 `nz_warehouse_rules.eligibility()`：逐行解析 ItemLibrary 的分解/拆解标记。
pub fn eligibility_from_text(text: &str) -> HashMap<i64, Eligibility> {
    let mut result = HashMap::new();
    for line in text.lines() {
        if !line.starts_with("ItemDatas=") {
            continue;
        }
        let id = match capture_after_eq(line, "nItemID", false).and_then(|s| leading_digits(s, false)) {
            Some(d) => match d.parse::<i64>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => continue,
        };
        let decomp = capture_after_eq(line, "nDecomPoseType", false)
            .and_then(|s| leading_digits(s, true))
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(0);
        let mut disassemble = false;
        if let Some(rest) = capture_after_eq(line, "bCanDisassemble", true) {
            if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("true") {
                disassemble = true;
            }
        }
        result.insert(id, Eligibility { decompose_type: decomp, disassemble });
    }
    result
}

pub fn functional_type(item: &Item) -> (Option<i64>, Option<i64>) {
    if item.res1 >> 28 != 5 {
        return (None, None);
    }
    (Some((item.res1 >> 20) & 255), Some((item.res2 >> 16) & 511))
}

pub fn warehouse_input_type(iid: i64, kind: &str, items: &ItemIndex) -> Result<(i64, i64), WarehouseError> {
    let item = match items.map.get(&iid) {
        Some(i) => i,
        None => return fail("unknown_item", "输入物品未在可信物品库中找到", None),
    };
    let (typ, sub) = functional_type(item);
    let allowed = match kind {
        "gift" => typ == Some(24),
        "chest" => typ == Some(26),
        "expansion" => typ == Some(32) && sub == Some(258),
        _ => false,
    };
    if !allowed {
        return fail("input_type", format!("{kind}输入物品与原始按钮功能类型不匹配"), None);
    }
    Ok((typ.unwrap_or(0), sub.unwrap_or(0)))
}

pub fn amount_list(
    value: &Value,
    label: &str,
    rewards: bool,
    items: &ItemIndex,
) -> Result<Vec<Value>, WarehouseError> {
    let mut result = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    for v in arr(value, label, 100)? {
        let keys: &[&str] = if rewards {
            &["item_id", "quantity", "period_hours"]
        } else {
            &["item_id", "quantity"]
        };
        obj(v, keys, &["item_id", "quantity"], label)?;
        let iid = item_ref(&v["item_id"], &format!("{label}.item_id"), items)?;
        let qty = integer(&v["quantity"], &format!("{label}.quantity"), 1, MAX)?;
        if seen.contains(&iid) {
            return fail("invalid_rules", format!("{label}存在重复物品"), None);
        }
        seen.insert(iid);
        let mut clean = Map::new();
        clean.insert("item_id".into(), Value::from(iid));
        clean.insert("quantity".into(), Value::from(qty));
        if rewards {
            let period = match v.get("period_hours") {
                Some(p) => integer(p, &format!("{label}.period_hours"), -1, MAX)?,
                None => integer(&Value::from(-1), &format!("{label}.period_hours"), -1, MAX)?,
            };
            if period == 0 {
                return fail("invalid_rules", "奖励期限需要永久或正数小时", None);
            }
            let item = &items.map[&iid];
            if stackable(item) {
                if period != -1 {
                    return fail("invalid_rules", "堆叠奖励使用永久数量账", None);
                }
            } else if qty != 1 {
                return fail("invalid_rules", "独立物品奖励数量应为1", None);
            }
            clean.insert("period_hours".into(), Value::from(period));
        }
        result.push(Value::Object(clean));
    }
    Ok(result)
}

fn base_rule(
    v: &Value,
    keys: &[&str],
    required: &[&str],
    label: &str,
) -> Result<Map<String, Value>, WarehouseError> {
    let mut all_keys: Vec<&str> = keys.to_vec();
    all_keys.extend(["enabled", "source"]);
    let mut all_req: Vec<&str> = required.to_vec();
    all_req.push("source");
    obj(v, &all_keys, &all_req, label)?;
    let enabled = match v.get("enabled") {
        Some(e) => boolean(e, &format!("{label}.enabled"))?,
        None => boolean(&Value::Bool(true), &format!("{label}.enabled"))?,
    };
    let source = txt(&v["source"], &format!("{label}.source"))?;
    let mut m = Map::new();
    m.insert("enabled".into(), Value::from(enabled));
    m.insert("source".into(), Value::from(source));
    Ok(m)
}

pub struct RulesContext<'a> {
    pub items: &'a ItemIndex,
    pub eligibility: &'a HashMap<i64, Eligibility>,
    pub catalog_sha256: &'a str,
}

pub fn validate_rules(value: &Value, ctx: &RulesContext<'_>) -> Result<Value, WarehouseError> {
    canonical(value)?;
    let keys = ["version", "label", "catalog_sha256", "enabled", "decompose", "compose", "exchange", "expansion"];
    obj(value, &keys, &keys, "warehouse")?;
    let doc = value.as_object().unwrap();
    match strict_int(&doc["version"]) {
        Some(1) => {}
        _ => return fail("invalid_rules", "规则版本需要1", None),
    }
    if doc["catalog_sha256"].as_str() != Some(ctx.catalog_sha256) {
        return fail("catalog_mismatch", "规则物品库哈希与当前版本不一致", None);
    }
    let mut result = Map::new();
    result.insert("version".into(), Value::from(1));
    result.insert("label".into(), Value::from(txt(&doc["label"], "label")?));
    result.insert("catalog_sha256".into(), Value::from(ctx.catalog_sha256));
    result.insert("enabled".into(), Value::from(boolean(&doc["enabled"], "enabled")?));
    let mut decompose_out = Vec::new();
    let mut compose_out = Vec::new();
    let mut exchange_out = Vec::new();
    let mut expansion_out = Vec::new();

    // ---- decompose
    let mut seen: HashSet<(String, i64)> = HashSet::new();
    for v in arr(&doc["decompose"], "decompose", 500)? {
        let mut clean = base_rule(v, &["kind", "item_id", "rewards"], &["kind", "item_id", "rewards"], "decompose")?;
        let kind = v["kind"].as_str().unwrap_or("");
        let iid = item_ref(&v["item_id"], "decompose.item_id", ctx.items)?;
        if !(kind == "prop" || kind == "material") {
            return fail("invalid_rules", "分解类型无效", None);
        }
        let key = (kind.to_string(), iid);
        if seen.contains(&key) {
            return fail("invalid_rules", "分解规则重复", None);
        }
        seen.insert(key);
        let flags = ctx.eligibility.get(&iid).copied().unwrap_or_default();
        if kind == "prop" && !matches!(flags.decompose_type, 1 | 2 | 3) {
            return fail("invalid_rules", "原物品库未标记工程分解类型", None);
        }
        if kind == "material" && !flags.disassemble {
            return fail("invalid_rules", "原物品库未标记配件拆解资格", None);
        }
        let rewards = amount_list(&v["rewards"], "decompose.rewards", true, ctx.items)?;
        if rewards.is_empty() {
            return fail("invalid_rules", "分解产出为空", None);
        }
        clean.insert("kind".into(), Value::from(kind));
        clean.insert("item_id".into(), Value::from(iid));
        clean.insert("rewards".into(), Value::Array(rewards));
        decompose_out.push(Value::Object(clean));
    }

    // ---- compose
    let mut seen: HashSet<(String, i64, i64)> = HashSet::new();
    for v in arr(&doc["compose"], "compose", 500)? {
        let ckeys = ["kind", "prop_index", "compose_type", "inputs", "rewards", "cost", "cooldown_seconds", "proficiency_gain", "max_batch"];
        let mut clean = base_rule(v, &ckeys, &ckeys, "compose")?;
        let kind = v["kind"].as_str().unwrap_or("");
        if !(kind == "prop" || kind == "material") {
            return fail("invalid_rules", "合成类型无效", None);
        }
        let index = integer(&v["prop_index"], "prop_index", 1, MAX)?;
        let typ = integer(&v["compose_type"], "compose_type", 1, 2)?;
        if kind == "material" {
            item_ref(&Value::from(index), "material_id", ctx.items)?;
        }
        let key = (kind.to_string(), index, typ);
        if seen.contains(&key) || (kind == "material" && typ != 1) {
            return fail("invalid_rules", "合成规则重复或配件方式无效", None);
        }
        seen.insert(key);
        let inputs = amount_list(&v["inputs"], "compose.inputs", false, ctx.items)?;
        let rewards = amount_list(&v["rewards"], "compose.rewards", true, ctx.items)?;
        if inputs.is_empty() || rewards.is_empty() {
            return fail("invalid_rules", "合成需要明确投入及产出", None);
        }
        obj(&v["cost"], &["nzx", "gp", "mp"], &["nzx", "gp", "mp"], "cost")?;
        let mut cost = Map::new();
        for k in ["nzx", "gp", "mp"] {
            cost.insert(k.to_string(), Value::from(integer(&v["cost"][k], &format!("cost.{k}"), 0, MAX)?));
        }
        clean.insert("kind".into(), Value::from(kind));
        clean.insert("prop_index".into(), Value::from(index));
        clean.insert("compose_type".into(), Value::from(typ));
        clean.insert("inputs".into(), Value::Array(inputs));
        clean.insert("rewards".into(), Value::Array(rewards));
        clean.insert("cost".into(), Value::Object(cost));
        clean.insert("cooldown_seconds".into(), Value::from(integer(&v["cooldown_seconds"], "cooldown", 0, 31_536_000)?));
        clean.insert("proficiency_gain".into(), Value::from(integer(&v["proficiency_gain"], "proficiency_gain", 0, 65535)?));
        clean.insert("max_batch".into(), Value::from(integer(&v["max_batch"], "max_batch", 1, 60)?));
        compose_out.push(Value::Object(clean));
    }

    // ---- exchange
    let mut seen_chest: HashSet<(String, i64, i64)> = HashSet::new();
    let mut seen_gift: HashSet<(String, i64, i64, i64)> = HashSet::new();
    for v in arr(&doc["exchange"], "exchange", 500)? {
        let ekeys = [
            "channel",
            "input_item_id",
            "fortune_type",
            "exchange_id",
            "input_quantity",
            "cost",
            "rewards",
            "pool",
            "max_batch",
        ];
        let mut clean = base_rule(v, &ekeys, &ekeys, "exchange")?;
        let channel = v["channel"].as_str().unwrap_or("");
        if !(channel == "gift" || channel == "chest") {
            return fail("invalid_rules", "兑换通道无效", None);
        }
        let iid = item_ref(&v["input_item_id"], "input_item_id", ctx.items)?;
        warehouse_input_type(iid, channel, ctx.items)?;
        let ft = integer(&v["fortune_type"], "fortune_type", 0, MAX)?;
        let eid = integer(&v["exchange_id"], "exchange_id", 0, MAX)?;
        if channel == "gift" && (ft != 0 || eid != 0) {
            return fail("invalid_rules", "礼包通道没有兑换类型字段", None);
        }
        if channel == "chest" {
            let key = (channel.to_string(), ft, eid);
            if seen_chest.contains(&key) {
                return fail("invalid_rules", "兑换规则重复或无GID宝箱入口存在歧义", None);
            }
            seen_chest.insert(key);
        } else {
            let key = (channel.to_string(), iid, ft, eid);
            if seen_gift.contains(&key) {
                return fail("invalid_rules", "兑换规则重复或无GID宝箱入口存在歧义", None);
            }
            seen_gift.insert(key);
        }
        obj(&v["cost"], &["nzx", "gp", "mp"], &["nzx", "gp", "mp"], "cost")?;
        let mut cost = Map::new();
        for k in ["nzx", "gp", "mp"] {
            cost.insert(k.to_string(), Value::from(integer(&v["cost"][k], &format!("cost.{k}"), 0, MAX)?));
        }
        let rewards = amount_list(&v["rewards"], "exchange.rewards", true, ctx.items)?;
        let mut pool = Vec::new();
        for entry in arr(&v["pool"], "pool", 100)? {
            obj(entry, &["weight", "rewards"], &["weight", "rewards"], "pool")?;
            let rr = amount_list(&entry["rewards"], "pool.rewards", true, ctx.items)?;
            if rr.is_empty() {
                return fail("invalid_rules", "奖池产出为空", None);
            }
            let mut pm = Map::new();
            pm.insert("weight".into(), Value::from(integer(&entry["weight"], "weight", 1, 1_000_000)?));
            pm.insert("rewards".into(), Value::Array(rr));
            pool.push(Value::Object(pm));
        }
        if rewards.is_empty() == pool.is_empty() {
            return fail("invalid_rules", "兑换需要定量奖励或权重奖池二选一", None);
        }
        clean.insert("channel".into(), Value::from(channel));
        clean.insert("input_item_id".into(), Value::from(iid));
        clean.insert("fortune_type".into(), Value::from(ft));
        clean.insert("exchange_id".into(), Value::from(eid));
        clean.insert("input_quantity".into(), Value::from(integer(&v["input_quantity"], "input_quantity", 1, MAX)?));
        clean.insert("cost".into(), Value::Object(cost));
        clean.insert("rewards".into(), Value::Array(rewards));
        clean.insert("pool".into(), Value::Array(pool));
        clean.insert("max_batch".into(), Value::from(integer(&v["max_batch"], "max_batch", 1, 60)?));
        exchange_out.push(Value::Object(clean));
    }

    // ---- expansion
    let mut seen_exp: HashSet<(i64, i64, i64)> = HashSet::new();
    for v in arr(&doc["expansion"], "expansion", 100)? {
        let xkeys = ["input_item_id", "fortune_type", "exchange_id", "input_quantity", "slots", "base_capacity", "max_capacity"];
        let mut clean = base_rule(v, &xkeys, &xkeys, "expansion")?;
        let iid = item_ref(&v["input_item_id"], "input_item_id", ctx.items)?;
        warehouse_input_type(iid, "expansion", ctx.items)?;
        let ft = integer(&v["fortune_type"], "fortune_type", 0, MAX)?;
        let eid = integer(&v["exchange_id"], "exchange_id", 0, MAX)?;
        let key = (iid, ft, eid);
        if seen_exp.contains(&key) {
            return fail("invalid_rules", "扩容规则重复", None);
        }
        seen_exp.insert(key);
        let base = integer(&v["base_capacity"], "base_capacity", WAREHOUSE_BASE_CAPACITY, WAREHOUSE_BASE_CAPACITY)?;
        let maximum = integer(&v["max_capacity"], "max_capacity", base, WAREHOUSE_MAX_CAPACITY)?;
        let slots = integer(&v["slots"], "slots", 1, WAREHOUSE_MAX_EXTRA)?;
        if slots > maximum - base {
            return fail("invalid_rules", "单次扩容超过原生额外容量上限", None);
        }
        clean.insert("input_item_id".into(), Value::from(iid));
        clean.insert("fortune_type".into(), Value::from(ft));
        clean.insert("exchange_id".into(), Value::from(eid));
        clean.insert("input_quantity".into(), Value::from(integer(&v["input_quantity"], "input_quantity", 1, MAX)?));
        clean.insert("slots".into(), Value::from(slots));
        clean.insert("base_capacity".into(), Value::from(base));
        clean.insert("max_capacity".into(), Value::from(maximum));
        expansion_out.push(Value::Object(clean));
    }

    result.insert("decompose".into(), Value::Array(decompose_out));
    result.insert("compose".into(), Value::Array(compose_out));
    result.insert("exchange".into(), Value::Array(exchange_out));
    result.insert("expansion".into(), Value::Array(expansion_out));
    let result = Value::Object(result);
    canonical(&result)?;
    Ok(result)
}

pub fn empty_rules(catalog_sha256: &str) -> Value {
    let mut m = Map::new();
    m.insert("version".into(), Value::from(1));
    m.insert("label".into(), Value::from("本地仓库规则（未发布）"));
    m.insert("catalog_sha256".into(), Value::from(catalog_sha256));
    m.insert("enabled".into(), Value::from(false));
    m.insert("decompose".into(), Value::Array(Vec::new()));
    m.insert("compose".into(), Value::Array(Vec::new()));
    m.insert("exchange".into(), Value::Array(Vec::new()));
    m.insert("expansion".into(), Value::Array(Vec::new()));
    Value::Object(m)
}

/// 便捷入口：从目录读取物品库并校验规则（内部读取文本；供非热路径/GM 使用）。
pub fn load_eligibility(catalog: &Catalog) -> Result<HashMap<i64, Eligibility>, WarehouseError> {
    let text = std::fs::read_to_string(catalog.item_source_path()).map_err(|e| WarehouseError::new("invalid_rules", e.to_string(), None))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(eligibility_from_text(text))
}
