//! 域服务层：协议 → 领域对象 → 仓储事务 → 回包编码。
//!
//! 对齐：`nz_shop.ShopService`、`nz_warehouse.WarehouseService`、
//! `nz_events_native.EventsNativeService`、`nz_equipment.EquipmentService`。
//! 事务闭包下沉到 `nz-store`，服务层不持有 store 本体；回执幂等键 = request_id。

pub mod equipment;
pub mod events_native;
pub mod packets;
pub mod shop;
pub mod warehouse;

use nz_store::StoreError;
use nz_wire::ProtocolError;

#[derive(Debug)]
pub enum ServiceError {
    Protocol(ProtocolError),
    Store(StoreError),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Protocol(e) => write!(f, "ProtocolError: {e}"),
            ServiceError::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<ProtocolError> for ServiceError {
    fn from(e: ProtocolError) -> Self {
        ServiceError::Protocol(e)
    }
}

impl From<StoreError> for ServiceError {
    fn from(e: StoreError) -> Self {
        if let StoreError::Db(msg) = &e {
            if let Some(rest) = msg.strip_prefix("protocol:") {
                return ServiceError::Protocol(ProtocolError::new(rest.to_string()));
            }
        }
        ServiceError::Store(e)
    }
}

/// 把事务闭包内的协议编码错误封装为可还原的 `StoreError::Db("protocol:...")`。
pub fn proto_err(e: ProtocolError) -> StoreError {
    StoreError::Db(format!("protocol:{e}"))
}
