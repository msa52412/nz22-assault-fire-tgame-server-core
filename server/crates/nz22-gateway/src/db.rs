//! 22 `account_api` 账号库（SQLite）：注册/登录。与 21 `accounts.sqlite` 独立。

use rusqlite::{params, Connection, OptionalExtension};
use sha2::Sha256;
use std::path::Path;
use std::sync::Mutex;

const PBKDF2_ROUNDS: u32 = 60_000;
const UIN_BASE: i64 = 100_001;

#[derive(Debug, Clone)]
pub struct Account {
    pub uin: i64,
    pub username: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidUsername,
    InvalidPassword,
    UsernameTaken,
    InvalidCredentials,
    Internal(String),
}

impl AuthError {
    pub fn code(&self) -> &'static str {
        match self {
            AuthError::InvalidUsername => "invalid_username",
            AuthError::InvalidPassword => "invalid_password",
            AuthError::UsernameTaken => "username_taken",
            AuthError::InvalidCredentials => "invalid_credentials",
            AuthError::Internal(_) => "server_busy",
        }
    }
}

const DDL: &str = "CREATE TABLE IF NOT EXISTS nz22_accounts (
    username TEXT PRIMARY KEY NOT NULL,
    uin INTEGER UNIQUE NOT NULL,
    salt BLOB NOT NULL,
    hash BLOB NOT NULL,
    created_at INTEGER NOT NULL
);";

pub struct AccountDb {
    conn: Mutex<Connection>,
}

fn normalize(username: &str) -> String {
    username.trim().to_lowercase()
}

fn validate_username(username: &str) -> Result<(), AuthError> {
    let trimmed = username.trim();
    let len = trimmed.chars().count();
    if !(3..=32).contains(&len) || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AuthError::InvalidUsername);
    }
    Ok(())
}

fn validate_password(password: &str) -> Result<(), AuthError> {
    let len = password.chars().count();
    if !(4..=128).contains(&len) {
        return Err(AuthError::InvalidPassword);
    }
    Ok(())
}

fn hash_password(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ROUNDS, &mut out);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl AccountDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| AuthError::Internal(e.to_string()))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| AuthError::Internal(e.to_string()))?;
        conn.execute_batch(DDL).map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn open_in_memory() -> Result<Self, AuthError> {
        let conn = Connection::open_in_memory().map_err(|e| AuthError::Internal(e.to_string()))?;
        conn.execute_batch(DDL).map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn register(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        validate_username(username)?;
        validate_password(password)?;
        let key = normalize(username);
        let conn = self.conn.lock().map_err(|_| AuthError::Internal("db lock".into()))?;
        let exists: Option<i64> = conn
            .query_row("SELECT uin FROM nz22_accounts WHERE username = ?1", params![key], |r| r.get(0))
            .optional()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if exists.is_some() {
            return Err(AuthError::UsernameTaken);
        }
        let max_uin: Option<i64> = conn
            .query_row("SELECT MAX(uin) FROM nz22_accounts", [], |r| r.get(0))
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        let uin = max_uin.unwrap_or(UIN_BASE - 1) + 1;
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| AuthError::Internal(e.to_string()))?;
        let hash = hash_password(password, &salt);
        conn.execute(
            "INSERT INTO nz22_accounts (username, uin, salt, hash, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, uin, &salt[..], &hash[..], now_unix()],
        )
        .map_err(|e| AuthError::Internal(e.to_string()))?;
        Ok(Account { uin, username: key })
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        let key = normalize(username);
        let conn = self.conn.lock().map_err(|_| AuthError::Internal("db lock".into()))?;
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT uin, salt, hash FROM nz22_accounts WHERE username = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        let Some((uin, salt, hash)) = row else {
            return Err(AuthError::InvalidCredentials);
        };
        let candidate = hash_password(password, &salt);
        if !constant_time_eq(&candidate, &hash) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(Account { uin, username: key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_login_flow() {
        let db = AccountDb::open_in_memory().unwrap();
        let a = db.register("PlayerOne", "secret1").unwrap();
        assert_eq!(a.uin, 100_001);
        assert_eq!(a.username, "playerone");
        assert_eq!(db.register("playerone", "x1234").unwrap_err(), AuthError::UsernameTaken);
        let b = db.authenticate("PLAYERONE", "secret1").unwrap();
        assert_eq!(b.uin, a.uin);
        assert_eq!(db.authenticate("playerone", "wrong").unwrap_err(), AuthError::InvalidCredentials);
        let c = db.register("second", "pass22").unwrap();
        assert_eq!(c.uin, 100_002);
    }
}
