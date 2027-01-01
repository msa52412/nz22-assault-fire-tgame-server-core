//! TDR / GBK / canonical JSON 编解码地基（对齐 Python oracle `dev/server_src/src/nz`）。
//!
//! 模块：
//! - [`gbk`]：Python 3.13 `gbk` codec 全量映射与逐字错误文案
//! - [`canonical`]：Python `json.dumps(..., ensure_ascii=False, sort_keys=True, separators=(",", ":"))`
//! - [`room`] / [`shop`] / [`events`] / [`player`]：schema 驱动 TDR 编解码
//! - [`warehouse`]：仓库 TDR v11 静态结构表
//! - [`prop`]：库存道具通知 70 字节编码
//!
//! 依赖约束：只依赖 `nz-wire` 的 `ProtocolError` 与编码基础，不依赖 Tokio/SQLite/业务模块。

pub mod canonical;
pub mod events;
pub mod gbk;
pub mod player;
pub mod prop;
pub mod room;
pub mod shop;
pub mod val;
pub mod warehouse;

pub use nz_wire::ProtocolError;

/// 对齐 Python `struct.pack(">II", value & 0xffffffff, value >> 32 & 0xffffffff)`。
pub fn tdr64(value: u64) -> [u8; 8] {
    val::tdr64(value)
}
