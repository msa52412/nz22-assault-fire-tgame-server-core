//! 账号服务：注册/登录/会话签发/consume/限速/票据 + 本机回环 HTTP API。
//!
//! 对齐：`nz_accounts.AccountStore`（仓储在 `nz-store`）、`nz_account_api`（HTTP 契约逐字保留）、
//! `nz_permissions`。PBKDF2-HMAC-SHA256 240,000 次在既非 Tokio worker 又非数据库锁内的
//! blocking 路径执行（`spawn_blocking` + `Store` 内部锁外计算）。

pub mod api;
pub mod http;
pub mod json_ascii;

pub use api::{AccountApi, ApiError, LOGIN_LIFETIME};
pub use http::{ready_line, AccountHttp};
