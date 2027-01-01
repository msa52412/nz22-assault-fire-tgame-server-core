//! 由 oracle 基准库 `tests/fixtures/accounts.base.sqlite` 的 sqlite_master 导出的 DDL（26 对象：25 表 + 1 唯一索引）。
//! 与 Python 侧 `initialize()` 建表语句等价；Rust 启动时逐条 `execute_batch` 保证幂等。

pub const DDL: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS accounts(account TEXT PRIMARY KEY, uin INTEGER UNIQUE NOT NULL,
                    salt BLOB NOT NULL, password_hash BLOB NOT NULL, iterations INTEGER NOT NULL)"#,
    r#"CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, account TEXT NOT NULL,
                    login_key BLOB NOT NULL, expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS player_settings(account TEXT PRIMARY KEY, data BLOB NOT NULL,
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS currency(account TEXT PRIMARY KEY, nzx INTEGER NOT NULL DEFAULT 0,
                    gp INTEGER NOT NULL DEFAULT 0, FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS inventory(account TEXT NOT NULL,gid INTEGER NOT NULL,
                    item_id INTEGER NOT NULL,res1 INTEGER NOT NULL,res2 INTEGER NOT NULL,
                    owner INTEGER NOT NULL,location INTEGER NOT NULL,durable INTEGER NOT NULL,
                    durable_max INTEGER NOT NULL,quantity INTEGER NOT NULL DEFAULT 1, expire_time INTEGER NOT NULL DEFAULT -1, availability_hours INTEGER NOT NULL DEFAULT 0, obtained_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(account,gid),UNIQUE(account,item_id),
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS gm_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at REAL NOT NULL,account TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL)"#,
    r#"CREATE TABLE IF NOT EXISTS inventory_state(account TEXT PRIMARY KEY,
                    seeded INTEGER NOT NULL DEFAULT 0,next_gid INTEGER NOT NULL DEFAULT 1000,
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS extra_wallet(account TEXT PRIMARY KEY,mp INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS role_selection(
 account TEXT NOT NULL,camp INTEGER NOT NULL CHECK(camp BETWEEN 0 AND 3),
 gid INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
 PRIMARY KEY(account,camp),FOREIGN KEY(account) REFERENCES accounts(account),
 FOREIGN KEY(account,gid) REFERENCES inventory(account,gid) ON DELETE CASCADE)"#,
    r#"CREATE TABLE IF NOT EXISTS commerce_receipts(
                    account TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL,
                    response TEXT NOT NULL, at INTEGER NOT NULL,
                    PRIMARY KEY(account,request_id),
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS commodity_purchases(
                    account TEXT NOT NULL,commodity_id INTEGER NOT NULL,count INTEGER NOT NULL,
                    PRIMARY KEY(account,commodity_id),
                    FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS events_configuration(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 digest TEXT NOT NULL, document TEXT NOT NULL, at INTEGER NOT NULL,
 actor TEXT NOT NULL REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS events_fragment_types(
 item_id INTEGER PRIMARY KEY CHECK(typeof(item_id)='integer' AND item_id>0),
 label TEXT NOT NULL, catalog_sha256 TEXT NOT NULL)"#,
    r#"CREATE TABLE IF NOT EXISTS events_fragments(
 account TEXT NOT NULL REFERENCES accounts(account),
 item_id INTEGER NOT NULL REFERENCES events_fragment_types(item_id),
 balance INTEGER NOT NULL CHECK(typeof(balance)='integer' AND balance BETWEEN 0 AND 2147483647),
 PRIMARY KEY(account,item_id))"#,
    r#"CREATE TABLE IF NOT EXISTS events_receipts(
 account TEXT NOT NULL REFERENCES accounts(account), request_id TEXT NOT NULL,
 digest TEXT NOT NULL, response TEXT NOT NULL,
 revision INTEGER NOT NULL, at INTEGER NOT NULL,
 PRIMARY KEY(account,request_id))"#,
    r#"CREATE TABLE IF NOT EXISTS events_action_usage(
 account TEXT NOT NULL REFERENCES accounts(account), event_id TEXT NOT NULL, action_id TEXT NOT NULL,
 total INTEGER NOT NULL CHECK(typeof(total)='integer' AND total BETWEEN 0 AND 2147483647),
 day INTEGER NOT NULL, daily INTEGER NOT NULL CHECK(typeof(daily)='integer' AND daily BETWEEN 0 AND 2147483647),
 last_at INTEGER NOT NULL, PRIMARY KEY(account,event_id,action_id))"#,
    r#"CREATE TABLE IF NOT EXISTS events_fragment_props(
 account TEXT NOT NULL REFERENCES accounts(account),
 item_id INTEGER NOT NULL REFERENCES events_fragment_types(item_id),
 gid INTEGER NOT NULL CHECK(typeof(gid)='integer' AND gid BETWEEN 1000 AND 9223372036854775806),
 at INTEGER NOT NULL, PRIMARY KEY(account,item_id), UNIQUE(account,gid))"#,
    r#"CREATE TABLE IF NOT EXISTS events_native_pools(
 revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
 item_id INTEGER NOT NULL REFERENCES events_fragment_types(item_id),
 exchange_id INTEGER NOT NULL CHECK(typeof(exchange_id)='integer' AND exchange_id BETWEEN 1 AND 2147483647),
 digest TEXT NOT NULL, PRIMARY KEY(revision,item_id))"#,
    r#"CREATE TABLE IF NOT EXISTS events_fragment_ledger(
 id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT NOT NULL REFERENCES accounts(account),
 item_id INTEGER NOT NULL REFERENCES events_fragment_types(item_id),
 delta INTEGER NOT NULL CHECK(typeof(delta)='integer' AND delta BETWEEN -2147483647 AND 2147483647),
 balance INTEGER NOT NULL CHECK(typeof(balance)='integer' AND balance BETWEEN 0 AND 2147483647),
 request_id TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL)"#,
    r#"CREATE TABLE IF NOT EXISTS warehouse_configuration(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL CHECK(revision>0),
 digest TEXT NOT NULL,document TEXT NOT NULL,at INTEGER NOT NULL,
 actor TEXT NOT NULL REFERENCES accounts(account))"#,
    r#"CREATE TABLE IF NOT EXISTS warehouse_receipts(
 account TEXT NOT NULL REFERENCES accounts(account),request_id TEXT NOT NULL,
 digest TEXT NOT NULL,response TEXT NOT NULL,revision INTEGER NOT NULL,at INTEGER NOT NULL,
 PRIMARY KEY(account,request_id))"#,
    r#"CREATE TABLE IF NOT EXISTS warehouse_gm_receipts(
 actor TEXT NOT NULL REFERENCES accounts(account),request_id TEXT NOT NULL,
 digest TEXT NOT NULL,response TEXT NOT NULL,at INTEGER NOT NULL,
 PRIMARY KEY(actor,request_id))"#,
    r#"CREATE TABLE IF NOT EXISTS warehouse_factory_state(
 account TEXT NOT NULL REFERENCES accounts(account),prop_index INTEGER NOT NULL,
 proficiency INTEGER NOT NULL CHECK(proficiency BETWEEN 0 AND 65535),
 next_direct INTEGER NOT NULL CHECK(next_direct>=0),next_paid INTEGER NOT NULL CHECK(next_paid>=0),
 total INTEGER NOT NULL CHECK(total>=0),PRIMARY KEY(account,prop_index))"#,
    r#"CREATE TABLE IF NOT EXISTS warehouse_capacity(
 account TEXT PRIMARY KEY REFERENCES accounts(account),extra INTEGER NOT NULL CHECK(extra>=0))"#,
    r#"CREATE TABLE IF NOT EXISTS account_roles(
 account TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('gm','player')),
 granted_at INTEGER NOT NULL,PRIMARY KEY(account,role),
 FOREIGN KEY(account) REFERENCES accounts(account))"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS role_selection_one_active
 ON role_selection(account) WHERE active=1"#,
];

pub fn execute(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for stmt in DDL {
        conn.execute_batch(stmt)?;
    }
    Ok(())
}
