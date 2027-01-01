//! 22 在线服务端网关：单端口 TLS（默认 24443）+ 首包 JSON 头分流。
//!
//! 分流：
//! - `account_api`：`{ok:true}` 后 JSON 行协议（login/register/guard_begin/guard_pulse…）
//! - `geo|zone|city`：准入（校验 invite_id/secret）后原样中继到内部 TPDU 后端
//! - `battle`：准入后 `{"action":"poll"}` → `pending` / `ready(credentials, server_udp, local_udp_port=17779)`
//! - `update`：回 `unsupported_service`（自建服不走 TUF）

pub mod db;
pub mod gateway;
pub mod header;
pub mod tls;

pub use db::AccountDb;
pub use gateway::{GatewayConfig, GatewayState};
