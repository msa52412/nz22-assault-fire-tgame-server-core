//! 纯业务规则层（无 I/O、无 SQL、无网络、无时钟读取）。
//!
//! 时间、随机数由调用方注入；目录与物品库通过 `nz-catalog` 只读类型传入。
//! 对齐 Python oracle：`nz_inventory` / `nz_bags` / `nz_roles` / `nz_equipment` /
//! `nz_events` 规则校验 / `nz_warehouse_rules` 规则校验。

pub mod bags;
pub mod equipment;
pub mod events_rules;
pub mod hex;
pub mod inventory;
pub mod roles;
pub mod warehouse_rules;
