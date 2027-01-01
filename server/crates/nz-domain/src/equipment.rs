//! 装备协议常量与结构化 profile 规则（对齐 `nz_equipment` 与 `equipment_catalog.profile`）。

use serde_json::Value;

pub const REQ_PROP_OPERATION: u16 = 40968;
pub const RES_PROP_OPERATION: u16 = 40969;
pub const NTF_PROP_OPERATION: u16 = 40971;
pub const EQUIP_SUCCESS: i64 = 33024;
pub const BAD_GID: i64 = 264;
pub const TYPE_MISMATCH: i64 = 265;
pub const BAD_PARAM: i64 = 352;
pub const EQUIP: i64 = 0;
pub const TAKE_OFF: i64 = 1;
pub const DROP: i64 = 2;
pub const NO_GRID: i64 = 353;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquipmentError {
    pub result: i64,
    pub message: String,
}

impl EquipmentError {
    pub fn new(result: i64, message: impl Into<String>) -> Self {
        Self { result, message: message.into() }
    }
}

impl std::fmt::Display for EquipmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EquipmentError {}

/// `nz_equipment_catalog.profile` 返回字典的强类型视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRule {
    pub kind: String,
    pub owner: String,
    pub slot: i64,
    pub throwable: bool,
}

impl ProfileRule {
    pub fn from_json(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            kind: obj.get("kind")?.as_str()?.to_string(),
            owner: obj.get("owner")?.as_str()?.to_string(),
            slot: obj.get("slot")?.as_i64()?,
            throwable: obj.get("throwable").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    pub fn is(&self, kind: &str) -> bool {
        self.kind == kind
    }
}

/// 对齐 `nz_roles._role`：`(res1 >> 28) & 15 == 7`。
pub fn is_role_resource(res1: i64) -> bool {
    (res1 >> 28) & 15 == 7
}

/// 对齐 `nz_equipment._alive(row)`：数量 > 0 且未过期。
pub fn alive(quantity: i64, expire_time: i64, now: i64) -> bool {
    quantity > 0 && (expire_time == -1 || expire_time > now)
}
