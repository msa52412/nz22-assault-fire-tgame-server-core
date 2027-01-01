//! 对齐 Python `nz_bags` 的纯规则部分（六背包索引、有效性与目录校验）。

use crate::inventory::InventoryItem;
use nz_catalog::store_catalog::ItemIndex;

pub const BAG_ITEM_IDS: [i64; 6] = [100026, 100063, 100035, 100036, 100037, 100933];

/// `(res1 >> 20) & 255`（资源类 4 才是背包）。
pub fn bag_index(res1: i64) -> Option<i64> {
    if (res1 >> 28) & 15 == 4 {
        Some((res1 >> 20) & 255)
    } else {
        None
    }
}

/// 对齐 `nz_bags.valid_bag(row)`：索引在 0..6、物品 ID 对应、资源双字与目录一致。
pub fn valid_bag(item: &InventoryItem, items: &ItemIndex) -> bool {
    valid_bag_fields(item.item_id, item.res1, item.res2, items)
}

/// 只依赖 `(item_id,res1,res2)` 的背包校验（摘要/裁剪查询用）。
pub fn valid_bag_fields(item_id: i64, res1: i64, res2: i64, items: &ItemIndex) -> bool {
    let index = match bag_index(res1) {
        Some(i) => i,
        None => return false,
    };
    if !(0..6).contains(&index) || item_id != BAG_ITEM_IDS[index as usize] {
        return false;
    }
    match items.get(item_id) {
        Some(entry) => (res1, res2) == (entry.res1, entry.res2),
        None => false,
    }
}

/// 道具目录项作为背包的有效性（`ensure_six` 校验用）。
pub fn valid_bag_catalog_entry(item: &nz_catalog::store_catalog::Item) -> bool {
    let index = match bag_index(item.res1) {
        Some(i) => i,
        None => return false,
    };
    (0..6).contains(&index) && item.id == BAG_ITEM_IDS[index as usize]
}
