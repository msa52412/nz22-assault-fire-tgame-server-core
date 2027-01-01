//! 对齐 Python `nz_events` 的纯规则：严格配置校验、摘要、动作查找、可堆叠判定。
//!
//! `canonical` 与 `digest` 使用 `nz-tdr` 的 canonical JSON 实现；目录通过 `nz-catalog` 只读传入。

use nz_catalog::store_catalog::Item;
use nz_catalog::Catalog;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

pub const MAX_BALANCE: i64 = 2_147_483_647;
pub const MAX_CONFIG_BYTES: usize = 262_144;
pub const MAX_RECEIPT_BYTES: usize = 1_048_576;
pub const MAX_DRAW_COUNT: i64 = 10;
pub const AUTHORITATIVE_LEVEL: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsError {
    pub code: &'static str,
    pub message: String,
}

impl EventsError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for EventsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for EventsError {}

pub fn fail<T>(code: &'static str, message: impl Into<String>) -> Result<T, EventsError> {
    Err(EventsError::new(code, message))
}

pub fn canonical(value: &Value, limit: usize) -> Result<String, EventsError> {
    match nz_tdr::canonical::canonical_json(value) {
        Ok(raw) => {
            if raw.len() > limit {
                return fail("size_limit", "JSON byte budget exceeded");
            }
            Ok(raw)
        }
        Err(_) => fail("invalid_json", "Expected finite, bounded JSON data"),
    }
}

pub fn config_digest(document: &Value) -> Result<String, EventsError> {
    let raw = canonical(document, MAX_CONFIG_BYTES)?;
    let digest = Sha256::digest(raw.as_bytes());
    Ok(crate::hex::hex_lower(&digest))
}

pub fn stackable(item: &Item) -> bool {
    item.stack_max > 0 && (item.res1 >> 28) == 5 && item.location == -1
}

/// 可信物品库 sha256（对齐 `catalog_sha256()`：上限 16MiB）。
pub fn catalog_sha256(catalog: &Catalog) -> Result<String, EventsError> {
    let raw = std::fs::read(catalog.item_source_path()).map_err(|e| EventsError::new("catalog_error", e.to_string()))?;
    if raw.len() > 16_777_216 {
        return fail("size_limit", "Trusted item catalog exceeds byte budget");
    }
    Ok(crate::hex::hex_lower(&Sha256::digest(&raw)))
}

pub fn strict_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn integer(value: &Value, label: &str, low: i64, high: i64) -> Result<i64, EventsError> {
    match strict_int(value) {
        Some(v) if low <= v && v <= high => Ok(v),
        _ => fail("invalid_config", format!("{label}: expected integer {low}..{high}")),
    }
}

fn get_int(obj: &Map<String, Value>, key: &str, default: i64, label: &str, low: i64, high: i64) -> Result<i64, EventsError> {
    match obj.get(key) {
        Some(v) => integer(v, label, low, high),
        None => integer(&Value::from(default), label, low, high),
    }
}

pub fn is_logical_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.' || *b == b'-')
}

pub fn logical_id(value: &Value, label: &str) -> Result<String, EventsError> {
    match value.as_str() {
        Some(s) if is_logical_id(s) => Ok(s.to_string()),
        _ => fail("invalid_request", format!("{label}: expected 1..64 ASCII identifier")),
    }
}

pub fn text(value: &Value, label: &str, maximum: usize) -> Result<String, EventsError> {
    match value.as_str() {
        Some(s) => {
            let n = s.chars().count();
            if !(1..=maximum).contains(&n) || s.chars().any(|c| (c as u32) < 32) {
                return fail("invalid_config", format!("{label}: expected bounded printable text"));
            }
            Ok(s.to_string())
        }
        None => fail("invalid_config", format!("{label}: expected bounded printable text")),
    }
}

pub fn obj<'a>(value: &'a Value, allowed: &[&str], required: &[&str], label: &str) -> Result<&'a Map<String, Value>, EventsError> {
    let map = match value.as_object() {
        Some(m) => m,
        None => return fail("invalid_config", format!("{label}: missing or unknown fields")),
    };
    if map.keys().any(|k| !allowed.contains(&k.as_str())) || required.iter().any(|r| !map.contains_key(*r)) {
        return fail("invalid_config", format!("{label}: missing or unknown fields"));
    }
    Ok(map)
}

pub fn array<'a>(value: &'a Value, label: &str, maximum: usize, minimum: usize) -> Result<&'a Vec<Value>, EventsError> {
    match value.as_array() {
        Some(a) if minimum <= a.len() && a.len() <= maximum => Ok(a),
        _ => fail("invalid_config", format!("{label}: expected {minimum}..{maximum} entries")),
    }
}

fn empty_obj() -> Value {
    Value::Object(Map::new())
}

fn get_or_empty<'a>(map: &'a Map<String, Value>, key: &str) -> &'a Value {
    static EMPTY: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    map.get(key).unwrap_or_else(|| EMPTY.get_or_init(empty_obj))
}

// ---------------- parse_config（重复键 / 非有限数严格拒绝）
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
        match serde_json::Number::from_f64(v) {
            Some(n) => Ok(Strict(Value::Number(n))),
            None => Err(E::custom("__NONFINITE__")),
        }
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_string())))
    }
    fn visit_string<E>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_none<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut items = Vec::new();
        while let Some(v) = seq.next_element::<Strict>()? {
            items.push(v.0);
        }
        Ok(Strict(Value::Array(items)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("__DUP__{}__END__", crate::hex::hex_lower(k.as_bytes()))));
            }
            let v: Strict = map.next_value()?;
            out.insert(k, v.0);
        }
        Ok(Strict(Value::Object(out)))
    }
}

pub fn parse_config(raw: &[u8]) -> Result<Value, EventsError> {
    if raw.len() > MAX_CONFIG_BYTES {
        return fail("size_limit", "Configuration exceeds JSON byte budget");
    }
    let mut de = serde_json::Deserializer::from_slice(raw);
    match Strict::deserialize(&mut de) {
        Ok(v) => Ok(v.0),
        Err(err) => {
            let msg = err.to_string();
            if let Some(rest) = msg.split("__DUP__").nth(1) {
                let hexpart = rest.split("__END__").next().unwrap_or("");
                let key = crate::hex::hex_decode(hexpart)
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                return fail("invalid_json", format!("Duplicate JSON key: {key}"));
            }
            if msg.contains("__NONFINITE__") || contains_nonfinite_token(raw) {
                return fail("invalid_json", "Non-finite number");
            }
            fail("invalid_json", "Invalid configuration JSON")
        }
    }
}

fn contains_nonfinite_token(raw: &[u8]) -> bool {
    // 仅在字符串外部粗略检测 NaN / Infinity / -Infinity 常量。
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    let mut token = Vec::new();
    while i < raw.len() {
        let b = raw[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            if !token.is_empty() {
                if is_nonfinite_tok(&token) {
                    return true;
                }
                token.clear();
            }
            in_str = true;
        } else if b.is_ascii_alphabetic() {
            token.push(b);
        } else {
            if !token.is_empty() {
                if is_nonfinite_tok(&token) {
                    return true;
                }
                token.clear();
            }
        }
        i += 1;
    }
    !token.is_empty() && is_nonfinite_tok(&token)
}

fn is_nonfinite_tok(tok: &[u8]) -> bool {
    tok == b"NaN" || tok == b"Infinity" || tok == b"inf" || tok == b"Inf"
}

// ---------------- validate_config
fn catalog_item<'a>(value: &Value, label: &str, catalog: &'a Catalog) -> Result<&'a Item, EventsError> {
    let id = integer(value, label, 1, MAX_BALANCE)?;
    let items = catalog.items().map_err(|e| EventsError::new("catalog_error", e))?;
    let item = match items.get(id) {
        Some(i) => i,
        None => return fail("unknown_item", format!("{label}: item {id} absent from trusted catalog")),
    };
    if !(0..=4_294_967_295).contains(&item.res1) || !(0..=4_294_967_295).contains(&item.res2) {
        return fail("catalog_error", "Invalid catalog resource fields");
    }
    integer(&Value::from(item.durable_max), "catalog durability", 0, MAX_BALANCE)?;
    Ok(item)
}

fn fragment_amounts(values: &Value, fragments: &HashSet<i64>, label: &str) -> Result<Vec<Value>, EventsError> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for value in array(values, label, 32, 0)? {
        obj(value, &["item_id", "quantity"], &["item_id", "quantity"], label)?;
        let item_id = integer(&value["item_id"], &format!("{label}.item_id"), 1, MAX_BALANCE)?;
        if !fragments.contains(&item_id) || seen.contains(&item_id) {
            return fail("invalid_config", format!("{label}: unknown or duplicate fragment"));
        }
        seen.insert(item_id);
        let mut m = Map::new();
        m.insert("item_id".into(), Value::from(item_id));
        m.insert("quantity".into(), Value::from(integer(&value["quantity"], &format!("{label}.quantity"), 1, MAX_BALANCE)?));
        result.push(Value::Object(m));
    }
    Ok(result)
}

fn reward(value: &Value, fragments: &HashSet<i64>, catalog: &Catalog) -> Result<Value, EventsError> {
    let m = obj(value, &["kind", "item_id", "quantity", "period_hours"], &["kind", "item_id", "quantity"], "reward")?;
    let kind = m["kind"].as_str().unwrap_or("");
    let item = catalog_item(&m["item_id"], "reward.item_id", catalog)?;
    let quantity = integer(&m["quantity"], "reward.quantity", 1, MAX_BALANCE)?;
    if kind == "fragment" {
        if !fragments.contains(&item.id) || m.contains_key("period_hours") {
            return fail("invalid_config", "Fragment reward requires configured fragment and no period");
        }
        let mut out = Map::new();
        out.insert("kind".into(), Value::from("fragment"));
        out.insert("item_id".into(), Value::from(item.id));
        out.insert("quantity".into(), Value::from(quantity));
        return Ok(Value::Object(out));
    }
    if kind != "item" || fragments.contains(&item.id) {
        return fail("invalid_config", "Reward kind or fragment accounting domain mismatch");
    }
    let period = match m.get("period_hours") {
        Some(v) => integer(v, "reward.period_hours", -1, MAX_BALANCE)?,
        None => integer(&Value::from(-1), "reward.period_hours", -1, MAX_BALANCE)?,
    };
    if period == 0 {
        return fail("invalid_config", "Reward item duration must be permanent (-1) or positive hours");
    }
    if stackable(item) {
        if period != -1 {
            return fail("invalid_config", "Stack rewards require permanent quantity accounting");
        }
    } else if quantity != 1 {
        return fail("invalid_config", "Non-stack item quantity must equal one");
    }
    let mut out = Map::new();
    out.insert("kind".into(), Value::from("item"));
    out.insert("item_id".into(), Value::from(item.id));
    out.insert("quantity".into(), Value::from(quantity));
    out.insert("period_hours".into(), Value::from(period));
    Ok(Value::Object(out))
}

fn conditions(value: &Value, fragments: &HashSet<i64>, catalog: &Catalog) -> Result<Value, EventsError> {
    let m = obj(value, &["min_level", "required_items", "required_fragments"], &[], "conditions")?;
    let mut required = Vec::new();
    let mut seen: HashSet<i64> = HashSet::new();
    let empty_arr = Value::Array(Vec::new());
    let req_items = m.get("required_items").unwrap_or(&empty_arr);
    for item_id in array(req_items, "required_items", 32, 0)? {
        let item = catalog_item(item_id, "required_items", catalog)?;
        if seen.contains(&item.id) || fragments.contains(&item.id) {
            return fail("invalid_config", "Duplicate condition item or virtual fragment in inventory condition");
        }
        seen.insert(item.id);
        required.push(Value::from(item.id));
    }
    let req_frags = match m.get("required_fragments") {
        Some(v) => v.clone(),
        None => Value::Array(Vec::new()),
    };
    let min_level = get_int(m, "min_level", 0, "min_level", 0, 100000)?;
    let mut out = Map::new();
    out.insert("min_level".into(), Value::from(min_level));
    out.insert("required_items".into(), Value::Array(required));
    out.insert(
        "required_fragments".into(),
        Value::Array(fragment_amounts(&req_frags, fragments, "required_fragments")?),
    );
    Ok(Value::Object(out))
}

pub fn validate_config(document: &Value, catalog: &Catalog) -> Result<Value, EventsError> {
    canonical(document, MAX_CONFIG_BYTES)?;
    obj(
        document,
        &["schema_version", "events", "catalog_sha256", "fragments"],
        &["schema_version", "events", "fragments"],
        "configuration",
    )?;
    let doc = document.as_object().unwrap();
    match strict_int(&doc["schema_version"]) {
        Some(1) => {}
        _ => return fail("invalid_config", "Supported events schema_version is 1"),
    }
    let fingerprint = catalog_sha256(catalog)?;
    if let Some(sha) = doc.get("catalog_sha256") {
        if sha.as_str() != Some(fingerprint.as_str()) {
            return fail("catalog_mismatch", "Configuration catalog fingerprint differs from server");
        }
    }
    let mut fragments: Vec<(i64, Value)> = Vec::new();
    let mut fragment_ids: HashSet<i64> = HashSet::new();
    for value in array(&doc["fragments"], "fragments", 64, 0)? {
        obj(value, &["item_id", "label"], &["item_id", "label"], "fragment")?;
        let item = catalog_item(&value["item_id"], "fragment.item_id", catalog)?;
        let combined = format!("{}{}", item.name, item.chinese);
        if fragment_ids.contains(&item.id) || !combined.contains("碎片") || !stackable(item) {
            return fail("invalid_config", "Fragment requires a unique real catalog fragment counter");
        }
        fragment_ids.insert(item.id);
        let mut f = Map::new();
        f.insert("item_id".into(), Value::from(item.id));
        f.insert("label".into(), Value::from(text(&value["label"], "fragment.label", 160)?));
        fragments.push((item.id, Value::Object(f)));
    }

    let mut events: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut native_fragments: HashSet<i64> = HashSet::new();
    for value in array(&doc["events"], "events", 64, 0)? {
        let em = obj(
            value,
            &["id", "title", "button", "enabled", "starts_at", "ends_at", "conditions", "actions"],
            &["id", "title", "button", "enabled", "actions"],
            "event",
        )?;
        let eid = logical_id(&em["id"], "event.id")?;
        if seen.contains(&eid) || !em["enabled"].is_boolean() {
            return fail("invalid_config", "Duplicate event id or non-boolean enabled");
        }
        seen.insert(eid.clone());
        let start = get_int(em, "starts_at", 0, "starts_at", 0, 253402300799)?;
        let end = get_int(em, "ends_at", 0, "ends_at", 0, 253402300799)?;
        if end != 0 && end <= start {
            return fail("invalid_config", "Event end must be strictly after start");
        }
        let mut actions: Vec<Value> = Vec::new();
        let mut seen_actions: HashSet<String> = HashSet::new();
        for action in array(&em["actions"], "actions", 32, 1)? {
            let am = obj(
                action,
                &["id", "label", "kind", "enabled", "conditions", "cost", "limits", "rewards", "pool", "native_fragment_id"],
                &["id", "label", "kind", "enabled"],
                "action",
            )?;
            let aid = logical_id(&am["id"], "action.id")?;
            let kind = am["kind"].as_str().unwrap_or("");
            if seen_actions.contains(&aid) || !(kind == "claim" || kind == "lottery") || !am["enabled"].is_boolean() {
                return fail("invalid_config", "Duplicate action or invalid kind/enabled");
            }
            seen_actions.insert(aid.clone());
            // cost
            let cost = get_or_empty(am, "cost");
            let cm = obj(cost, &["wallet", "fragments"], &[], "cost")?;
            let wallet_v = get_or_empty(cm, "wallet");
            let wm = obj(wallet_v, &["nzx", "gp", "mp"], &[], "cost.wallet")?;
            let mut wallet = Map::new();
            for k in ["nzx", "gp", "mp"] {
                let v = get_int(wm, k, 0, &format!("cost.{k}"), 0, MAX_BALANCE)?;
                wallet.insert(k.to_string(), Value::from(v));
            }
            let cost_fragments = match cm.get("fragments") {
                Some(v) => fragment_amounts(v, &fragment_ids, "cost.fragments")?,
                None => Vec::new(),
            };
            let mut costs = Map::new();
            costs.insert("wallet".into(), Value::Object(wallet));
            costs.insert("fragments".into(), Value::Array(cost_fragments.clone()));
            // limits
            let limits_v = get_or_empty(am, "limits");
            let lm = obj(limits_v, &["total", "daily", "cooldown_seconds"], &[], "limits")?;
            let mut limits = Map::new();
            for k in ["total", "daily", "cooldown_seconds"] {
                let v = get_int(lm, k, 0, &format!("limits.{k}"), 0, MAX_BALANCE)?;
                limits.insert(k.to_string(), Value::from(v));
            }
            let action_conditions = match am.get("conditions") {
                Some(v) => conditions(v, &fragment_ids, catalog)?,
                None => conditions(&empty_obj(), &fragment_ids, catalog)?,
            };
            let mut clean = Map::new();
            clean.insert("id".into(), Value::from(aid.clone()));
            clean.insert("label".into(), Value::from(text(&am["label"], "action.label", 160)?));
            clean.insert("kind".into(), Value::from(kind));
            clean.insert("enabled".into(), Value::from(am["enabled"].as_bool().unwrap()));
            clean.insert("conditions".into(), action_conditions);
            clean.insert("cost".into(), Value::Object(costs));
            clean.insert("limits".into(), Value::Object(limits));
            if kind == "claim" {
                if am.contains_key("pool") {
                    return fail("invalid_config", "Claim action requires rewards instead of pool");
                }
                let rewards_v = am.get("rewards").cloned().unwrap_or_else(|| Value::Array(Vec::new()));
                let mut rewards = Vec::new();
                for r in array(&rewards_v, "rewards", 16, 1)? {
                    rewards.push(reward(r, &fragment_ids, catalog)?);
                }
                clean.insert("rewards".into(), Value::Array(rewards));
            } else {
                if am.contains_key("rewards") {
                    return fail("invalid_config", "Lottery action requires server-weighted pool instead of rewards");
                }
                let pool_v = am.get("pool").cloned().unwrap_or_else(|| Value::Array(Vec::new()));
                let mut pool = Vec::new();
                let mut entries: HashSet<String> = HashSet::new();
                let mut weight_sum: i64 = 0;
                for entry in array(&pool_v, "pool", 128, 1)? {
                    let em2 = obj(entry, &["id", "weight", "rewards"], &["id", "weight", "rewards"], "pool entry")?;
                    let pid = logical_id(&em2["id"], "pool.id")?;
                    if entries.contains(&pid) {
                        return fail("invalid_config", "Duplicate lottery pool entry");
                    }
                    entries.insert(pid.clone());
                    let weight = integer(&em2["weight"], "pool.weight", 1, MAX_BALANCE)?;
                    weight_sum += weight;
                    if weight_sum > MAX_BALANCE {
                        return fail("invalid_config", "Lottery total weight exceeds signed-i32 budget");
                    }
                    let mut pr = Vec::new();
                    for r in array(&em2["rewards"], "pool.rewards", 16, 1)? {
                        pr.push(reward(r, &fragment_ids, catalog)?);
                    }
                    let mut pm = Map::new();
                    pm.insert("id".into(), Value::from(pid));
                    pm.insert("weight".into(), Value::from(weight));
                    pm.insert("rewards".into(), Value::Array(pr));
                    pool.push(Value::Object(pm));
                }
                clean.insert("pool".into(), Value::Array(pool));
            }
            if am.contains_key("native_fragment_id") {
                let native_id = integer(&am["native_fragment_id"], "native_fragment_id", 1, MAX_BALANCE)?;
                if !fragment_ids.contains(&native_id) || native_fragments.contains(&native_id) || kind != "lottery" {
                    return fail("invalid_config", "Native fragment mapping requires one distinct configured lottery");
                }
                let cost_match = cost_fragments.len() == 1
                    && cost_fragments[0]["item_id"].as_i64() == Some(native_id);
                if !cost_match {
                    return fail("invalid_config", "Native lottery consumes exactly its mapped fragment type");
                }
                let pool_arr = clean["pool"].as_array().unwrap();
                if pool_arr.len() > 9 {
                    return fail("invalid_config", "Original fragment UI supports at most nine pool props");
                }
                let mut native_rewards = Vec::new();
                let mut all_single = true;
                for entry in pool_arr {
                    let rewards = entry["rewards"].as_array().unwrap();
                    if rewards.len() == 1 {
                        native_rewards.push(&rewards[0]);
                    } else {
                        all_single = false;
                    }
                }
                if !all_single || native_rewards.len() != pool_arr.len() || native_rewards.iter().any(|r| r["kind"].as_str() != Some("item")) {
                    return fail("invalid_config", "Original fragment result requires one real inventory reward per entry");
                }
                let mut reward_ids = HashSet::new();
                for r in &native_rewards {
                    reward_ids.insert(r["item_id"].as_i64());
                }
                if reward_ids.len() != native_rewards.len() {
                    return fail("invalid_config", "Original UI indexes by unique reward ItemId");
                }
                native_fragments.insert(native_id);
                clean.insert("native_fragment_id".into(), Value::from(native_id));
            }
            actions.push(Value::Object(clean));
        }
        let ev_conditions = match em.get("conditions") {
            Some(v) => conditions(v, &fragment_ids, catalog)?,
            None => conditions(&empty_obj(), &fragment_ids, catalog)?,
        };
        let mut ev = Map::new();
        ev.insert("id".into(), Value::from(eid));
        ev.insert("title".into(), Value::from(text(&em["title"], "event.title", 160)?));
        ev.insert("button".into(), Value::from(text(&em["button"], "event.button", 80)?));
        ev.insert("enabled".into(), Value::from(em["enabled"].as_bool().unwrap()));
        ev.insert("starts_at".into(), Value::from(start));
        ev.insert("ends_at".into(), Value::from(end));
        ev.insert("conditions".into(), ev_conditions);
        ev.insert("actions".into(), Value::Array(actions));
        events.push(Value::Object(ev));
    }

    let mut result = Map::new();
    result.insert("schema_version".into(), Value::from(1));
    result.insert("catalog_sha256".into(), Value::from(fingerprint));
    result.insert("fragments".into(), Value::Array(fragments.into_iter().map(|(_, v)| v).collect()));
    result.insert("events".into(), Value::Array(events));
    Ok(Value::Object(result))
}

/// 对齐 `find_action(document, event_id, action_id)`；返回 (event, action) 副本。
pub fn find_action(document: &Value, event_id: &str, action_id: &str) -> Result<(Value, Value), EventsError> {
    if !is_logical_id(event_id) {
        return fail("invalid_request", "event_id: expected 1..64 ASCII identifier");
    }
    if !is_logical_id(action_id) {
        return fail("invalid_request", "action_id: expected 1..64 ASCII identifier");
    }
    let events = document["events"].as_array().cloned().unwrap_or_default();
    let event = events.into_iter().find(|e| e["id"].as_str() == Some(event_id));
    let event = match event {
        Some(e) => e,
        None => return fail("unknown_action", "Configured event/action was not found"),
    };
    let action = event["actions"]
        .as_array()
        .and_then(|list| list.iter().find(|a| a["id"].as_str() == Some(action_id)).cloned());
    match action {
        Some(a) => Ok((event, a)),
        None => fail("unknown_action", "Configured event/action was not found"),
    }
}
