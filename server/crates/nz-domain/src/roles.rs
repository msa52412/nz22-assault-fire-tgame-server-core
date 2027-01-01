//! 角色选择表 DDL 与纯规则（对齐 Python `nz_roles`）。

/// `nz_roles.SCHEMA`（`role_selection` 表 + 唯一活动角色索引）。
pub const ROLE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS role_selection(
 account TEXT NOT NULL,camp INTEGER NOT NULL CHECK(camp BETWEEN 0 AND 3),
 gid INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
 PRIMARY KEY(account,camp),FOREIGN KEY(account) REFERENCES accounts(account),
 FOREIGN KEY(account,gid) REFERENCES inventory(account,gid) ON DELETE CASCADE);
 CREATE UNIQUE INDEX IF NOT EXISTS role_selection_one_active
 ON role_selection(account) WHERE active=1;";
