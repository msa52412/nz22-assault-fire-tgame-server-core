//! 只读目录（Catalog）：`resource_audit` 解析、武器/装备/商城目录与校验缓存。
//!
//! 对齐 Python oracle：`nz_store_catalog` / `nz_weapon_catalog` / `nz_equipment_catalog`。
//! 数据根目录由调用方注入（`next_server_rs/data` 或部署目录 `server/data`）；本 crate 不写 DB、不访问网络。
//! 解析错误文案与 Python `ValueError` 逐字一致；结果按 `Catalog` 实例缓存（对应 Python `lru_cache`）。

pub mod equipment_catalog;
pub mod store_catalog;
pub mod text;
pub mod weapon_catalog;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// 数据根目录布局（与 Python oracle 的 `ROOT` 一致）。
#[derive(Debug, Clone)]
pub struct Catalog {
    root: PathBuf,
    items: OnceLock<Result<Arc<store_catalog::ItemIndex>, String>>,
    commodities: OnceLock<Result<Arc<store_catalog::CommodityIndex>, String>>,
    rules: OnceLock<Result<Arc<equipment_catalog::RulesIndex>, String>>,
    weapons: OnceLock<Result<Arc<weapon_catalog::WeaponCatalog>, String>>,
}

impl Catalog {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            items: OnceLock::new(),
            commodities: OnceLock::new(),
            rules: OnceLock::new(),
            weapons: OnceLock::new(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn item_source_path(&self) -> PathBuf {
        self.root.join("resource_audit").join("TItemLibrary.ini.txt")
    }

    pub fn commodity_source_path(&self) -> PathBuf {
        self.root.join("resource_audit").join("TCommodityLibrary.ini.txt")
    }

    pub fn items(&self) -> Result<&Arc<store_catalog::ItemIndex>, String> {
        match self
            .items
            .get_or_init(|| store_catalog::parse_items(&self.item_source_path()).map(Arc::new))
        {
            Ok(v) => Ok(v),
            Err(e) => Err(e.clone()),
        }
    }

    pub fn commodities(&self) -> Result<&Arc<store_catalog::CommodityIndex>, String> {
        match self
            .commodities
            .get_or_init(|| store_catalog::parse_commodities(&self.commodity_source_path()).map(Arc::new))
        {
            Ok(v) => Ok(v),
            Err(e) => Err(e.clone()),
        }
    }

    pub fn rules(&self) -> Result<&Arc<equipment_catalog::RulesIndex>, String> {
        match self.rules.get_or_init(|| {
            let items = self.items()?;
            equipment_catalog::load_rules(
                &self.root.join("equipment_rules.json"),
                &self.item_source_path(),
                items,
            )
            .map(Arc::new)
        }) {
            Ok(v) => Ok(v),
            Err(e) => Err(e.clone()),
        }
    }

    pub fn weapons(&self) -> Result<&Arc<weapon_catalog::WeaponCatalog>, String> {
        match self
            .weapons
            .get_or_init(|| weapon_catalog::WeaponCatalog::load(&self.root.join("weapon_catalog.json")).map(Arc::new))
        {
            Ok(v) => Ok(v),
            Err(e) => Err(e.clone()),
        }
    }

    pub fn provenance(&self) -> Result<store_catalog::Provenance, String> {
        let items = self.items()?;
        let commodities = self.commodities()?;
        store_catalog::provenance(&self.item_source_path(), &self.commodity_source_path(), items, commodities)
    }

    /// `nz_equipment_catalog.profile(item)`。
    pub fn profile(&self, item: &store_catalog::Item) -> Result<Option<Value>, String> {
        let rules = self.rules()?;
        Ok(equipment_catalog::profile(item, &rules.group_of))
    }

    /// `nz_equipment_catalog.mutation_groups()`（返回副本）。
    pub fn mutation_groups(&self) -> Result<Vec<Value>, String> {
        Ok(self.rules()?.groups.clone())
    }

    /// `nz_equipment_catalog.mutation_group(item_id)`。
    pub fn mutation_group(&self, item_id: i64) -> Result<Option<Value>, String> {
        let rules = self.rules()?;
        Ok(rules.group_of.get(&item_id).map(|gi| rules.groups[*gi].clone()))
    }
}
