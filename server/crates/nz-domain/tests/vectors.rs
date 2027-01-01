//! P2 域规则差分门禁：回放 Python oracle 导出的 domain.json。

use nz_catalog::Catalog;
use nz_domain::events_rules as er;
use nz_domain::inventory::{self, InventoryItem};
use nz_domain::warehouse_rules as wr;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

fn data_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/domain.json");
    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn item_from_json(v: &Value) -> InventoryItem {
    let g = |k: &str, d: i64| v.get(k).and_then(Value::as_i64).unwrap_or(d);
    let durable = g("durable", 0);
    InventoryItem {
        gid: g("gid", 0),
        item_id: g("item_id", 0),
        res1: g("res1", 0),
        res2: g("res2", 0),
        owner: g("owner", 0),
        location: g("location", 0),
        durable,
        durable_max: g("durable_max", durable),
        quantity: g("quantity", 1),
        expire_time: g("expire_time", -1),
        availability_hours: g("availability_hours", 0),
        obtained_at: g("obtained_at", 0),
        validity: g("validity", -1),
    }
}

#[test]
fn inventory_vectors() {
    let v = vectors();
    let inv = &v["inventory"];
    let now = inv["now"].as_i64().unwrap();
    for case in inv["notify"].as_array().unwrap() {
        let uin = case["uin"].as_i64().unwrap();
        let items: Option<Vec<InventoryItem>> = match case["items"].as_array() {
            Some(list) => Some(list.iter().map(item_from_json).collect()),
            None => None,
        };
        let res = inventory::notifications(uin, items.as_deref(), now);
        match (res, case["ok"].as_bool().unwrap()) {
            (Ok(packets), true) => {
                let got: Vec<String> = packets.iter().map(|p| hex(&p.encode().unwrap())).collect();
                let want: Vec<String> = case["value"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
                assert_eq!(got, want, "notify {}", case["label"]);
            }
            (Err(e), false) => assert_eq!(e.0, case["message"].as_str().unwrap(), "notify {}", case["label"]),
            (r, ok) => panic!("notify {} 结果不符: {:?} ok={ok}", case["label"], r),
        }
    }
    for case in inv["validate_errors"].as_array().unwrap() {
        let item = item_from_json(&case["item"]);
        match item.validate() {
            Err(e) => assert_eq!(e, case["message"].as_str().unwrap(), "validate {}", case["label"]),
            Ok(()) => panic!("validate {} 应当报错", case["label"]),
        }
    }
    let ok_item = item_from_json(&inv["normalize_ok"]["item"]);
    assert!(ok_item.validate().is_ok(), "normalize_ok 应通过校验");
}

#[test]
fn events_vectors() {
    let v = vectors();
    let ev = &v["events"];
    let catalog = Catalog::new(data_root());
    let raw = fs::read(data_root().join("events_config.json")).unwrap();
    let doc = er::parse_config(&raw).unwrap();
    let clean = er::validate_config(&doc, &catalog).unwrap();
    assert_eq!(clean, ev["template_clean"], "模板清理结果不一致");
    assert_eq!(er::config_digest(&clean).unwrap(), ev["template_digest"].as_str().unwrap());
    for case in ev["parse_errors"].as_array().unwrap() {
        let bytes = unhex(case["raw_hex"].as_str().unwrap());
        match er::parse_config(&bytes) {
            Err(e) => {
                assert_eq!(e.code, case["code"].as_str().unwrap(), "parse {}", case["label"]);
                assert_eq!(e.message, case["message"].as_str().unwrap(), "parse {}", case["label"]);
            }
            Ok(_) => panic!("parse {} 应当失败", case["label"]),
        }
    }
    for case in ev["validate_errors"].as_array().unwrap() {
        let document = &case["document"];
        match er::validate_config(document, &catalog) {
            Err(e) => {
                assert_eq!(e.code, case["code"].as_str().unwrap(), "validate {}", case["label"]);
                assert_eq!(e.message, case["message"].as_str().unwrap(), "validate {}", case["label"]);
            }
            Ok(_) => panic!("validate {} 应当失败", case["label"]),
        }
    }
    for case in ev["find_action"].as_array().unwrap() {
        let eid = case["event_id"].as_str().unwrap();
        let aid = case["action_id"].as_str().unwrap();
        let res = er::find_action(&clean, eid, aid);
        match (res, case["ok"].as_bool().unwrap()) {
            (Ok((event, action)), true) => {
                let want = case["value"].as_array().unwrap();
                assert_eq!(&event, &want[0], "find_action {} event", case["label"]);
                assert_eq!(&action, &want[1], "find_action {} action", case["label"]);
            }
            (Err(e), false) => {
                assert_eq!(e.code, case["code"].as_str().unwrap(), "find_action {}", case["label"]);
                assert_eq!(e.message, case["message"].as_str().unwrap(), "find_action {}", case["label"]);
            }
            (r, ok) => panic!("find_action {} 结果不符: {:?} ok={ok}", case["label"], r),
        }
    }
}

#[test]
fn warehouse_vectors() {
    let v = vectors();
    let wh = &v["warehouse"];
    let root = data_root();
    let catalog = Catalog::new(&root);
    let items = catalog.items().unwrap();
    let text = fs::read_to_string(catalog.item_source_path()).unwrap();
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let el = wr::eligibility_from_text(text);
    let mut keys: Vec<i64> = el.keys().copied().collect();
    keys.sort();
    let mut lines = Vec::new();
    for k in &keys {
        let e = el[k];
        lines.push(format!("{}:{}:{}", k, e.decompose_type, if e.disassemble { 1 } else { 0 }));
    }
    let sha = hex(&Sha256::digest(lines.join("\n").as_bytes()));
    assert_eq!(sha, wh["eligibility_sha256"].as_str().unwrap(), "eligibility 摘要");
    let counts = wh["eligibility_counts"].as_array().unwrap();
    assert_eq!(el.len() as i64, counts[0].as_i64().unwrap());
    assert_eq!(el.values().filter(|e| e.decompose_type != 0).count() as i64, counts[1].as_i64().unwrap());
    assert_eq!(el.values().filter(|e| e.disassemble).count() as i64, counts[2].as_i64().unwrap());
    let cat_sha = wh["catalog_sha256"].as_str().unwrap();
    let empty = wr::empty_rules(cat_sha);
    assert_eq!(wr::canonical(&empty).unwrap(), wh["empty_rules_sha256"].as_str().unwrap());
    assert_eq!(wr::digest(&empty).unwrap(), wh["empty_rules_digest"].as_str().unwrap());
    let ctx = wr::RulesContext { items, eligibility: &el, catalog_sha256: cat_sha };
    let cleaned = wr::validate_rules(&wh["valid_rules"], &ctx).unwrap();
    assert_eq!(cleaned, wh["valid_clean"], "valid_rules 清理结果不一致");
    assert_eq!(wr::digest(&cleaned).unwrap(), wh["valid_digest"].as_str().unwrap());
    assert_eq!(wr::canonical(&cleaned).unwrap(), wh["valid_canonical"].as_str().unwrap());
    for case in wh["validate_errors"].as_array().unwrap() {
        match wr::validate_rules(&case["rules"], &ctx) {
            Err(e) => {
                assert_eq!(e.code, case["code"].as_str().unwrap(), "warehouse {}", case["label"]);
                assert_eq!(e.message, case["message"].as_str().unwrap(), "warehouse {}", case["label"]);
                assert_eq!(e.result, case["result"].as_i64(), "warehouse {} result", case["label"]);
            }
            Ok(_) => panic!("warehouse {} 应当失败", case["label"]),
        }
    }
}
