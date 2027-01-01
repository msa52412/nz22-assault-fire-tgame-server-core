//! 本地 SQLite 存储层：单写者串行连接 + 组合式仓储（无继承）。
//!
//! 对齐 Python oracle 的 `AccountStore` / `GMStore` / `ShopStore` / `EventsStore` / `WarehouseStore`，
//! DDL 快照见 `schema_sql.rs`（25 表 + 1 唯一索引，由基准库 sqlite_master 导出）。
//! 所有时间读取集中在 `now()` / `int_time()`；密码 PBKDF2 在锁外计算。

pub mod accounts;
pub mod equipment_tx;
pub mod events;
pub mod gm;
pub mod schema_sql;
pub mod shop;
pub mod warehouse;

use nz_catalog::Catalog;
use nz_domain::equipment::EquipmentError;
use nz_domain::events_rules::{self, EventsError};
use nz_domain::warehouse_rules::{self, Eligibility, WarehouseError};
use rusqlite::{Connection, OptionalExtension};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_ACCOUNT: &str = "123456789";
pub const DEFAULT_PASSWORD: &str = "123456789";
pub const DEFAULT_UIN: i64 = 123456789;
pub const ITERATIONS: u32 = 240_000;
pub const DEFAULT_BALANCE_POINT: i64 = 99_999_999;
pub const DEFAULT_BALANCE_GP: i64 = 0;
pub const MAX_BALANCE: i64 = 2_147_483_647;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginError(pub String);

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for LoginError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShopError {
    pub result: i64,
    pub message: String,
}

impl fmt::Display for ShopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for ShopError {}

#[derive(Debug, Clone)]
pub enum StoreError {
    Login(String),
    Equipment(EquipmentError),
    Shop(ShopError),
    Events(EventsError),
    Warehouse(WarehouseError),
    Catalog(String),
    Db(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Login(m) => write!(f, "LoginError: {m}"),
            StoreError::Equipment(e) => write!(f, "EquipmentError({}): {}", e.result, e.message),
            StoreError::Shop(e) => write!(f, "ShopError({}): {}", e.result, e.message),
            StoreError::Events(e) => write!(f, "EventsError({}): {}", e.code, e.message),
            StoreError::Warehouse(e) => write!(f, "WarehouseError({}): {}", e.code, e.message),
            StoreError::Catalog(m) => write!(f, "CatalogError: {m}"),
            StoreError::Db(m) => write!(f, "SqliteError: {m}"),
        }
    }
}
impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Db(e.to_string())
    }
}
impl From<LoginError> for StoreError {
    fn from(e: LoginError) -> Self {
        StoreError::Login(e.0)
    }
}
impl From<EquipmentError> for StoreError {
    fn from(e: EquipmentError) -> Self {
        StoreError::Equipment(e)
    }
}
impl From<ShopError> for StoreError {
    fn from(e: ShopError) -> Self {
        StoreError::Shop(e)
    }
}
impl From<EventsError> for StoreError {
    fn from(e: EventsError) -> Self {
        StoreError::Events(e)
    }
}
impl From<WarehouseError> for StoreError {
    fn from(e: WarehouseError) -> Self {
        StoreError::Warehouse(e)
    }
}

pub fn login_err<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Login(msg.into()))
}

/// 当前时间（秒，浮点，对齐 `time.time()`）。
pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// 当前整数时间（对齐 `int(time.time())`）。
pub fn int_time() -> i64 {
    now() as i64
}

/// 库存整行（`SELECT *` 映射；account 列 + 13 个字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbItem {
    pub account: String,
    pub item: nz_domain::inventory::InventoryItem,
}

impl DbItem {
    pub fn to_json(&self) -> Value {
        self.item.to_db_json(&self.account)
    }
}

/// `SELECT * FROM inventory` 行映射（列顺序：account,gid,item_id,res1,res2,owner,location,durable,
/// durable_max,quantity,expire_time,availability_hours,obtained_at）。
pub fn row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<DbItem> {
    let obtained_at: i64 = row.get(12)?;
    let item = nz_domain::inventory::InventoryItem {
        gid: row.get(1)?,
        item_id: row.get(2)?,
        res1: row.get(3)?,
        res2: row.get(4)?,
        owner: row.get(5)?,
        location: row.get(6)?,
        durable: row.get(7)?,
        durable_max: row.get(8)?,
        quantity: row.get(9)?,
        expire_time: row.get(10)?,
        availability_hours: row.get(11)?,
        obtained_at,
        // 对齐 `nz_inventory.normalize_item`：validity = 1 if obtained_at else -1
        validity: if obtained_at != 0 { 1 } else { -1 },
    };
    Ok(DbItem { account: row.get(0)?, item })
}

pub struct WarehouseCtx {
    pub eligibility: HashMap<i64, Eligibility>,
    pub sha: String,
}

pub struct Store {
    pub(crate) conn: Mutex<Connection>,
    pub(crate) path: PathBuf,
    pub(crate) catalog: Arc<Catalog>,
    pub(crate) template: Value,
    warehouse_ctx: OnceLock<Result<Arc<WarehouseCtx>, String>>,
}

impl Store {
    /// 打开/初始化数据库：执行 26 对象 DDL、默认账号、默认货币、背包 GID 水位、读取模板配置。
    pub fn open(path: &Path, catalog: Arc<Catalog>) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| StoreError::Db(e.to_string()))?;
            }
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        schema_sql::execute(&conn)?;
        // 默认账号（仅当缺失）与默认货币
        let has_default: bool = conn
            .query_row("SELECT 1 FROM accounts WHERE account=?", [DEFAULT_ACCOUNT], |_| Ok(()))
            .optional()?
            .is_some();
        if !has_default {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|e| StoreError::Db(e.to_string()))?;
            let hashed = accounts::pbkdf2(DEFAULT_PASSWORD.as_bytes(), &salt, ITERATIONS);
            conn.execute(
                "INSERT INTO accounts VALUES(?,?,?,?,?)",
                rusqlite::params![DEFAULT_ACCOUNT, DEFAULT_UIN, salt.as_slice(), hashed.as_slice(), ITERATIONS],
            )?;
        }
        conn.execute(
            "INSERT OR IGNORE INTO currency(account,nzx,gp) SELECT account,?,? FROM accounts",
            rusqlite::params![DEFAULT_BALANCE_POINT, DEFAULT_BALANCE_GP],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO inventory_state(account,seeded,next_gid) SELECT account,1,MAX(1000,MAX(gid)+1) FROM inventory GROUP BY account",
            [],
        )?;
        drop(conn);
        // 模板配置：与 EventsStore.__init__ 的 read_config(DEFAULT_CONFIG) 一致
        let template_raw = read_template(&catalog.root().join("events_config.json"))?;
        let doc = events_rules::parse_config(&template_raw)?;
        let template = events_rules::validate_config(&doc, &catalog)?;
        Ok(Self {
            conn: Mutex::new(Connection::open(path)?),
            path: path.to_path_buf(),
            catalog,
            template,
            warehouse_ctx: OnceLock::new(),
        })
    }

    /// 打开已存在的库（同样执行幂等 DDL 与模板读取）。
    pub fn open_existing(path: &Path, catalog: Arc<Catalog>) -> Result<Self, StoreError> {
        Self::open(path, catalog)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn catalog(&self) -> &Arc<Catalog> {
        &self.catalog
    }

    pub fn template(&self) -> &Value {
        &self.template
    }

    pub fn warehouse_ctx(&self) -> Result<&Arc<WarehouseCtx>, String> {
        match self.warehouse_ctx.get_or_init(|| {
            let sha = warehouse_rules_catalog_sha(&self.catalog)?;
            let text = std::fs::read_to_string(self.catalog.item_source_path()).map_err(|e| e.to_string())?;
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            Ok(Arc::new(WarehouseCtx { eligibility: warehouse_rules::eligibility_from_text(text), sha }))
        }) {
            Ok(v) => Ok(v),
            Err(e) => Err(e.clone()),
        }
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) fn read_template(path: &Path) -> Result<Vec<u8>, StoreError> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| StoreError::Db(e.to_string()))?;
    let mut raw = Vec::new();
    file.by_ref()
        .take((events_rules::MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| StoreError::Db(e.to_string()))?;
    Ok(raw)
}

fn warehouse_rules_catalog_sha(catalog: &Catalog) -> Result<String, String> {
    use sha2::Digest;
    let raw = std::fs::read(catalog.item_source_path()).map_err(|e| e.to_string())?;
    if raw.len() > 16_777_216 {
        return Err("Trusted item catalog exceeds byte budget".to_string());
    }
    Ok(nz_domain::hex::hex_lower(&sha2::Sha256::digest(&raw)))
}
