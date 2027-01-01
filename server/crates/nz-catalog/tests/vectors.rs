//! P1 catalog 差分门禁：回放 Python oracle 导出的 catalog.json。

use nz_catalog::equipment_catalog::{self, BAG_ITEM_IDS};
use nz_catalog::weapon_catalog;
use nz_catalog::Catalog;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/catalog.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("读取 {} 失败: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn data_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

#[test]
fn items_and_commodities_match() {
    let v = vectors();
    let cat = Catalog::new(data_root());
    let items = cat.items().unwrap();
    assert_eq!(items.to_json_list(), v["items"], "items 全量行不一致");
    let commodities = cat.commodities().unwrap();
    assert_eq!(commodities.to_json_list(), v["commodities"], "commodities 全量行不一致");
    assert_eq!(cat.provenance().unwrap().to_json(), v["provenance"]);
}

#[test]
fn weapons_catalog_matches() {
    let v = vectors();
    let cat = Catalog::new(data_root());
    let weapons = cat.weapons().unwrap();
    assert_eq!(weapons.counts(), v["weapon"]["counts"]);
    assert_eq!(weapons.to_json_rows(), v["weapon"]["rows"]);
    for q in v["weapon"]["searches"].as_array().unwrap() {
        let query = q["query"].as_str().unwrap();
        let include_hidden = q["include_hidden"].as_bool().unwrap();
        let category = q["category"].as_str();
        let location = q["location"].as_i64();
        let got: Vec<i64> = weapons.search(query, include_hidden, category, location).iter().map(|r| r.id).collect();
        let want: Vec<i64> = q["ids"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
        assert_eq!(got, want, "search query={query:?} hidden={include_hidden} cat={category:?} loc={location:?}");
    }
    for g in v["weapon"]["gets"].as_array().unwrap() {
        let id = g["id"].as_i64().unwrap();
        match weapons.get(id) {
            Some(row) => assert_eq!(row.to_json(), g["row"], "get({id})"),
            None => assert!(g["row"].is_null(), "get({id}) 期望 Some"),
        }
    }
}

#[test]
fn weapon_extract_matches_shipped_catalog() {
    let root = data_root();
    let sources = root.join("resource_audit").join("TItemLibrary.ini.txt");
    let extracted = weapon_catalog::extract_catalog(&sources, &root).unwrap();
    let shipped: Value = serde_json::from_str(&fs::read_to_string(root.join("weapon_catalog.json")).unwrap()).unwrap();
    assert_eq!(extracted, shipped, "extract_catalog 与 shipped weapon_catalog.json 不一致");
}

#[test]
fn equipment_rules_match() {
    let v = vectors();
    let cat = Catalog::new(data_root());
    let want_groups = v["equipment"]["mutation_groups"].as_array().unwrap();
    assert_eq!(&cat.mutation_groups().unwrap(), want_groups);
    // BAG_ITEM_IDS 一致（与 oracle nz_bags 对比）
    let want_bags: Vec<i64> = v["equipment"]["bag_item_ids"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
    assert_eq!(BAG_ITEM_IDS.to_vec(), want_bags);
    let oracle_profiles: HashMap<i64, Value> = v["equipment"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| (pair[0].as_i64().unwrap(), pair[1].clone()))
        .collect();
    let oracle_groups: HashMap<i64, i64> = v["equipment"]["groups_by_item"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| (pair[0].as_i64().unwrap(), pair[1].as_i64().unwrap()))
        .collect();
    let items = cat.items().unwrap();
    let rules = cat.rules().unwrap();
    let mut profiled = 0usize;
    for item in items.values() {
        let got = equipment_catalog::profile(item, &rules.group_of);
        match &got {
            Some(p) => {
                profiled += 1;
                let want = oracle_profiles.get(&item.id).unwrap_or_else(|| panic!("item {} 多出 profile {p}", item.id));
                assert_eq!(p, want, "profile item {}", item.id);
            }
            None => assert!(!oracle_profiles.contains_key(&item.id), "item {} 缺少 profile", item.id),
        }
        let group = cat.mutation_group(item.id).unwrap();
        match group {
            Some(g) => {
                let n_index = g["nIndex"].as_i64().unwrap();
                assert_eq!(Some(&n_index), oracle_groups.get(&item.id), "mutation_group item {}", item.id);
            }
            None => assert!(!oracle_groups.contains_key(&item.id), "item {} 缺少 mutation_group", item.id),
        }
    }
    assert_eq!(profiled, oracle_profiles.len());
    // matching_item：双资源字完全匹配
    let first = items.values().next().unwrap();
    assert!(equipment_catalog::matching_item(items, first.id, first.res1, first.res2).is_some());
    assert!(equipment_catalog::matching_item(items, first.id, first.res1.wrapping_add(1), first.res2).is_none());
}

#[test]
fn catalog_cold_start_reports() {
    let t0 = Instant::now();
    let cat = Catalog::new(data_root());
    let items = cat.items().unwrap();
    let t_items = t0.elapsed();
    let commodities = cat.commodities().unwrap();
    let t_all = t0.elapsed();
    let weapons = cat.weapons().unwrap();
    let _ = cat.rules().unwrap();
    let t_total = t0.elapsed();
    println!(
        "cold-start: items({}) {:?}, +commodities({}) {:?}, +weapons({}) +rules {:?}",
        items.len(),
        t_items,
        commodities.len(),
        t_all,
        weapons.rows.len(),
        t_total
    );
}
