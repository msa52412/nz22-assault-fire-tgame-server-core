//! 账号 / 会话 / 玩家配置 / 货币 / 本地 GM 权限（对齐 `nz_accounts`、`nz_permissions`）。

use crate::{
    login_err, now, DbItem, Store, StoreError, DEFAULT_BALANCE_GP, DEFAULT_BALANCE_POINT, ITERATIONS, MAX_BALANCE,
};
use rusqlite::{params, OptionalExtension};
use serde_json::{Map, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// PBKDF2-HMAC-SHA256（`hashlib.pbkdf2_hmac("sha256", ...)` 默认 32 字节输出）。
pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
    out
}

pub fn random_bytes(n: usize) -> Result<Vec<u8>, StoreError> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| StoreError::Db(e.to_string()))?;
    Ok(buf)
}

pub fn hex_lower(data: &[u8]) -> String {
    nz_domain::hex::hex_lower(data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    pub account: String,
    pub uin: i64,
    pub login_key: String,
}

fn valid_account(account: &str) -> bool {
    let b = account.as_bytes();
    if !(6..=20).contains(&b.len()) {
        return false;
    }
    if !(b'1'..=b'9').contains(&b[0]) {
        return false;
    }
    b.iter().all(|c| c.is_ascii_digit())
}

fn valid_password(password: &str) -> bool {
    let n = password.chars().count();
    if !(8..=128).contains(&n) {
        return false;
    }
    !password
        .chars()
        .any(|c| (c as u32) < 32 || (127..=159).contains(&(c as u32)) || (0xD800..=0xDFFF).contains(&(c as u32)))
}

impl Store {
    pub fn account_exists(&self, account: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        let row: Option<i64> = conn
            .query_row("SELECT 1 FROM accounts WHERE account=?", params![account], |r| r.get(0))
            .optional()?;
        Ok(row.is_some())
    }

    /// 服务端原子注册：数字 UIN、不授予管理员；返回 `{"account","uin"}`。
    pub fn register(&self, account: &str, password: &str) -> Result<Value, StoreError> {
        if !valid_account(account) {
            return login_err("账号应为6到20位数字，首位为1到9");
        }
        let uin: i64 = match account.parse::<i64>() {
            Ok(v) if v <= MAX_BALANCE => v,
            _ => return login_err("账号数值应在100000到2147483647之间"),
        };
        if !valid_password(password) {
            return login_err("密码应为8到128字符，且没有控制字符");
        }
        let salt = random_bytes(16)?;
        let digest = pbkdf2(password.as_bytes(), &salt, ITERATIONS);
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result: Result<(), StoreError> = (|| {
            let exists: Option<i64> = conn
                .query_row("SELECT 1 FROM accounts WHERE account=? OR uin=?", params![account, uin], |r| r.get(0))
                .optional()?;
            if exists.is_some() {
                return Err(StoreError::Login("账号已注册".into()));
            }
            conn.execute(
                "INSERT INTO accounts(account,uin,salt,password_hash,iterations) VALUES(?,?,?,?,?)",
                params![account, uin, salt.as_slice(), digest.as_slice(), ITERATIONS],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::ConstraintViolation => {
                    StoreError::Login("账号已注册".into())
                }
                other => StoreError::Db(other.to_string()),
            })?;
            conn.execute(
                "INSERT INTO currency(account,nzx,gp) VALUES(?,?,?)",
                params![account, DEFAULT_BALANCE_POINT, DEFAULT_BALANCE_GP],
            )?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                conn.execute_batch("COMMIT")?;
                let mut m = Map::new();
                m.insert("account".into(), Value::from(account));
                m.insert("uin".into(), Value::from(uin));
                Ok(Value::Object(m))
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// 校验密码并写入可撤销会话；PBKDF2 在数据库锁外执行。
    pub fn login(&self, account: &str, password: &str, lifetime: f64) -> Result<Value, StoreError> {
        if password.chars().count() > 1024 {
            return login_err("账号或密码错误");
        }
        let row: Option<(i64, Vec<u8>, Vec<u8>, i64)> = {
            let conn = self.lock();
            conn.query_row(
                "SELECT uin,salt,password_hash,iterations FROM accounts WHERE account=?",
                params![account],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        };
        let found = row.is_some();
        let (uin, salt, expected, iterations) = match row {
            Some((uin, salt, hash, iters)) => (uin, salt, hash, iters as u32),
            None => (0, vec![0u8; 16], vec![0u8; 32], ITERATIONS),
        };
        let actual = pbkdf2(password.as_bytes(), &salt, iterations);
        let matched = actual.len() == expected.len() && bool::from(actual.ct_eq(expected.as_slice()));
        if !found || !matched {
            return login_err("账号或密码错误");
        }
        let sid = hex_lower(&random_bytes(24)?);
        let key = random_bytes(16)?;
        let expires = now() + lifetime;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO sessions(id,account,login_key,expires) VALUES(?,?,?,?)",
            params![sid, account, key.as_slice(), expires],
        )?;
        let mut m = Map::new();
        m.insert("id".into(), Value::from(sid));
        m.insert("account".into(), Value::from(account));
        m.insert("uin".into(), Value::from(uin));
        m.insert("login_key".into(), Value::from(hex_lower(&key)));
        Ok(Value::Object(m))
    }

    /// 校验会话有效（未撤销且未过期）。
    pub fn session(&self, sid: &str) -> Result<SessionInfo, StoreError> {
        let conn = self.lock();
        let row: Option<(String, i64, Vec<u8>, f64, i64)> = conn
            .query_row(
                "SELECT s.account,a.uin,s.login_key,s.expires,s.revoked FROM sessions s JOIN accounts a ON a.account=s.account WHERE s.id=?",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        match row {
            Some((account, uin, key, expires, revoked)) if revoked == 0 && expires > now() => Ok(SessionInfo {
                id: sid.to_string(),
                account,
                uin,
                login_key: hex_lower(&key),
            }),
            _ => login_err("本地登录会话已过期或已退出"),
        }
    }

    /// 分离部署多用户模式：按客户端 AUTH UIN 解析该账号最新有效会话。
    pub fn latest_session_by_uin(&self, uin: i64) -> Result<SessionInfo, StoreError> {
        let conn = self.lock();
        let row: Option<(String, String, i64, Vec<u8>, f64, i64)> = conn
            .query_row(
                "SELECT s.id,s.account,a.uin,s.login_key,s.expires,s.revoked FROM sessions s \
                 JOIN accounts a ON a.account=s.account WHERE a.uin=? \
                 ORDER BY s.expires DESC, s.rowid DESC LIMIT 1",
                params![uin],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        match row {
            Some((id, account, uin, key, expires, revoked)) if revoked == 0 && expires > now() => Ok(SessionInfo {
                id,
                account,
                uin,
                login_key: hex_lower(&key),
            }),
            _ => login_err("本地登录会话已过期或已退出"),
        }
    }

    /// 22 网关预置凭据路径：为已存在账号直接签发会话（不校验密码，仅服务端内部调用）。
    pub fn issue_session(&self, account: &str, lifetime: f64) -> Result<SessionInfo, StoreError> {
        let conn = self.lock();
        let uin: i64 = conn
            .query_row("SELECT uin FROM accounts WHERE account=?", params![account], |r| r.get(0))
            .optional()?
            .ok_or_else(|| StoreError::Login("账号不存在".into()))?;
        let sid = hex_lower(&random_bytes(24)?);
        let key = random_bytes(16)?;
        let expires = now() + lifetime;
        conn.execute(
            "INSERT INTO sessions(id,account,login_key,expires) VALUES(?,?,?,?)",
            params![sid, account, key.as_slice(), expires],
        )?;
        Ok(SessionInfo { id: sid, account: account.to_string(), uin, login_key: hex_lower(&key) })
    }

    pub fn revoke(&self, sid: &str) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute("UPDATE sessions SET revoked=1 WHERE id=?", params![sid])?;
        Ok(())
    }

    pub fn load_settings(&self, account: &str) -> Result<Vec<u8>, StoreError> {
        let conn = self.lock();
        let row: Option<Vec<u8>> = conn
            .query_row("SELECT data FROM player_settings WHERE account=?", params![account], |r| r.get(0))
            .optional()?;
        Ok(row.unwrap_or_default())
    }

    pub fn save_settings(&self, account: &str, data: &[u8]) -> Result<(), StoreError> {
        if data.len() > 3200 {
            return login_err("玩家配置超过TDR容量");
        }
        let conn = self.lock();
        conn.execute(
            "INSERT INTO player_settings VALUES(?,?) ON CONFLICT(account) DO UPDATE SET data=excluded.data",
            params![account, data],
        )?;
        Ok(())
    }

    pub fn load_currency(&self, account: &str, default_nzx: i64, default_gp: i64) -> Result<(i64, i64), StoreError> {
        let conn = self.lock();
        let row: Option<(i64, i64)> = conn
            .query_row("SELECT nzx,gp FROM currency WHERE account=?", params![account], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        Ok(row.unwrap_or((default_nzx, default_gp)))
    }

    pub fn set_currency(&self, account: &str, nzx: Option<i64>, gp: Option<i64>) -> Result<(i64, i64), StoreError> {
        for (name, value) in [("nzx", nzx), ("gp", gp)] {
            if let Some(v) = value {
                if !(0..=MAX_BALANCE).contains(&v) {
                    return login_err(format!("{name}余额应为0到{MAX_BALANCE}之间的整数"));
                }
            }
        }
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result: Result<(i64, i64), StoreError> = (|| {
            let exists: Option<i64> = conn
                .query_row("SELECT 1 FROM accounts WHERE account=?", params![account], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::Login("本地账号不存在".into()));
            }
            let row: Option<(i64, i64)> = conn
                .query_row("SELECT nzx,gp FROM currency WHERE account=?", params![account], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let (cur_n, cur_g) = row.unwrap_or((DEFAULT_BALANCE_POINT, DEFAULT_BALANCE_GP));
            let n = nzx.unwrap_or(cur_n);
            let g = gp.unwrap_or(cur_g);
            conn.execute(
                "INSERT INTO currency(account,nzx,gp) VALUES(?,?,?) ON CONFLICT(account) DO UPDATE SET nzx=excluded.nzx,gp=excluded.gp",
                params![account, n, g],
            )?;
            Ok((n, g))
        })();
        match result {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub(crate) fn session_tx(&self, conn: &rusqlite::Connection, session_id: &str, gm: bool) -> Result<(String, i64), StoreError> {
        if !(1..=256).contains(&session_id.chars().count()) {
            return login_err("本地登录会话标识无效");
        }
        let row: Option<(String, i64, f64, i64)> = conn
            .query_row(
                "SELECT s.account,a.uin,s.expires,s.revoked FROM sessions s JOIN accounts a ON a.account=s.account WHERE s.id=?",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (account, uin, expires, revoked) = match row {
            Some(r) => r,
            None => return login_err("本地登录会话已过期或已退出"),
        };
        if revoked != 0 || expires <= now() {
            return login_err("本地登录会话已过期或已退出");
        }
        if gm {
            let is_gm: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM account_roles WHERE account=? AND role='gm'",
                    params![account],
                    |r| r.get(0),
                )
                .optional()?;
            if is_gm.is_none() {
                return login_err("当前账号需要GM角色");
            }
        }
        Ok((account, uin))
    }

    /// 对齐 `nz_permissions.ensure_admin(path, account)`：仅当无管理员时授予。
    pub fn ensure_admin(&self, account: &str) -> Result<Value, StoreError> {
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let result: Result<(Vec<String>, bool), StoreError> = (|| {
            let exists: Option<i64> = conn
                .query_row("SELECT 1 FROM accounts WHERE account=?", params![account], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::Login("GM账号应为已有本地账号".into()));
            }
            let mut admins: Vec<String> = Vec::new();
            {
                let mut stmt = conn.prepare("SELECT account FROM account_roles WHERE role='gm'")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    admins.push(r?);
                }
            }
            let mut created = false;
            if admins.is_empty() {
                conn.execute("INSERT INTO account_roles VALUES(?,'gm',?)", params![account, crate::int_time()])?;
                created = true;
                admins = vec![account.to_string()];
            }
            Ok((admins, created))
        })();
        let (admins, created) = match result {
            Ok(v) => {
                conn.execute_batch("COMMIT")?;
                v
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        };
        let mut m = Map::new();
        m.insert(
            "admin_accounts".into(),
            Value::Array(admins.into_iter().map(Value::from).collect()),
        );
        m.insert("created".into(), Value::from(created));
        m.insert("wallet_inventory_reset".into(), Value::from(false));
        m.insert("role".into(), Value::from("gm"));
        Ok(Value::Object(m))
    }

    /// 对齐 `nz_permissions.require_gm(store, session_id)`。
    pub fn require_gm(&self, session_id: &str) -> Result<SessionInfo, StoreError> {
        let session = self.session(session_id)?;
        let conn = self.lock();
        let table: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='account_roles'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if table.is_none() {
            return login_err("请先运行一键部署，初始化本地GM权限");
        }
        let is_gm: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM account_roles WHERE account=? AND role='gm'",
                params![session.account],
                |r| r.get(0),
            )
            .optional()?;
        if is_gm.is_none() {
            return login_err("当前账号需要GM角色");
        }
        Ok(session)
    }
}

/// `DbItem` 便捷构造（测试用）。
pub fn _db_item_json(item: &DbItem) -> Value {
    item.to_json()
}
