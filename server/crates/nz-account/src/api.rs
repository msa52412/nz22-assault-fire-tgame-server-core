//! 对齐 `nz_account_api.AccountAPI`：票据、限速、注册/登录/消费与字段校验。

use nz_store::{Store, StoreError};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const MAX_JSON_BYTES: usize = 4096;
pub const MAX_WORKERS: usize = 4;
pub const MAX_PENDING_TICKETS: usize = 8;
pub const TICKET_LIFETIME: f64 = 60.0;
pub const LOGIN_LIFETIME: f64 = 86400.0;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);
const MAX_ATTEMPTS: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: &'static str,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        Self { status, code, message }
    }
    pub fn body(&self) -> Value {
        json!({"ok": false, "error": self.code, "message": self.message})
    }
}

impl From<&ApiError> for Value {
    fn from(e: &ApiError) -> Self {
        e.body()
    }
}

fn is_hex_lower_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_ticket(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_account(s: &str) -> bool {
    let b = s.as_bytes();
    (6..=20).contains(&b.len()) && b.iter().all(|c| c.is_ascii_digit())
}

pub fn validate_credentials(data: &Value) -> Result<(String, String), ApiError> {
    let obj = match data.as_object() {
        Some(o) if o.len() == 2 && o.contains_key("account") && o.contains_key("password") => o,
        _ => return Err(ApiError::new(400, "invalid_fields", "仅接受账户和密码字段")),
    };
    let account = obj.get("account").and_then(Value::as_str);
    let password = obj.get("password").and_then(Value::as_str);
    let account = match account {
        Some(a) if is_account(a) && !a.starts_with('0') => {
            let ok_uin = a.parse::<i64>().map(|v| (10000..=2_147_483_647).contains(&v)).unwrap_or(false);
            if ok_uin {
                a.to_string()
            } else {
                return Err(ApiError::new(
                    400,
                    "invalid_account",
                    "账户应为6到20位数字且在有效UIN范围内，首位为1到9",
                ));
            }
        }
        _ => {
            return Err(ApiError::new(
                400,
                "invalid_account",
                "账户应为6到20位数字且在有效UIN范围内，首位为1到9",
            ))
        }
    };
    let password = match password {
        Some(p) => {
            let n = p.chars().count();
            let bad = p
                .chars()
                .any(|c| (c as u32) < 32 || (127..=159).contains(&(c as u32)) || (0xD800..=0xDFFF).contains(&(c as u32)));
            if (8..=128).contains(&n) && !bad {
                p.to_string()
            } else {
                return Err(ApiError::new(400, "invalid_password", "密码应为8到128字符且为单行可见内容"));
            }
        }
        None => return Err(ApiError::new(400, "invalid_password", "密码应为8到128字符且为单行可见内容")),
    };
    Ok((account, password))
}

struct State {
    tickets: HashMap<String, (String, Instant)>,
    attempts: VecDeque<Instant>,
    closed: bool,
}

pub struct AccountApi {
    store: Arc<Store>,
    capability: String,
    state: Mutex<State>,
    ticket_lifetime: f64,
}

fn token_urlsafe32() -> Result<String, ApiError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|_| ApiError::new(500, "service_error", "账户服务处理失败"))?;
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(43);
    let mut i = 0;
    while i + 3 <= buf.len() {
        let n = ((buf[i] as u32) << 16) | ((buf[i + 1] as u32) << 8) | buf[i + 2] as u32;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    // 32 字节 = 10*3 + 2
    let rest = &buf[30..];
    let n = ((rest[0] as u32) << 16) | ((rest[1] as u32) << 8);
    out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
    out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
    out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
    debug_assert_eq!(out.len(), 43);
    Ok(out)
}

fn internal_error() -> ApiError {
    ApiError::new(500, "service_error", "账户服务处理失败")
}

impl AccountApi {
    pub fn new(store: Arc<Store>, launcher_token: &str) -> Result<Self, String> {
        if !is_hex_lower_64(launcher_token) {
            return Err("invalid launcher capability".to_string());
        }
        Ok(Self {
            store,
            capability: launcher_token.to_string(),
            state: Mutex::new(State {
                tickets: HashMap::new(),
                attempts: VecDeque::new(),
                closed: false,
            }),
            ticket_lifetime: TICKET_LIFETIME,
        })
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn authorized(&self, value: Option<&str>) -> bool {
        match value {
            Some(v) if is_hex_lower_64(v) => bool::from(v.as_bytes().ct_eq(self.capability.as_bytes())),
            _ => false,
        }
    }

    fn limit_attempts(&self) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(front) = st.attempts.front() {
            if now.duration_since(*front) >= ATTEMPT_WINDOW {
                st.attempts.pop_front();
            } else {
                break;
            }
        }
        if st.attempts.len() >= MAX_ATTEMPTS {
            return Err(ApiError::new(429, "rate_limit", "操作频繁，请稍后重试"));
        }
        st.attempts.push_back(now);
        Ok(())
    }

    pub fn prune(&self) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let expired: Vec<String> = st
            .tickets
            .iter()
            .filter(|(_, (_, at))| *at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for ticket in expired {
            if let Some((sid, _)) = st.tickets.remove(&ticket) {
                self.store.revoke(&sid).map_err(|_| internal_error())?;
            }
        }
        Ok(())
    }

    pub fn register(&self, data: &Value) -> Result<(u16, Value), ApiError> {
        let (account, password) = validate_credentials(data)?;
        self.limit_attempts()?;
        match self.store.register(&account, &password) {
            Ok(result) => {
                let uin = result.get("uin").and_then(Value::as_i64).unwrap_or_else(|| account.parse().unwrap_or(0));
                let acc = result
                    .get("account")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| account.clone());
                let mut m = Map::new();
                m.insert("ok".into(), Value::Bool(true));
                m.insert("account".into(), Value::from(acc));
                m.insert("uin".into(), Value::from(uin));
                m.insert("message".into(), Value::from("注册成功，请登录"));
                Ok((201, Value::Object(m)))
            }
            Err(StoreError::Login(_)) => {
                let exists = self.store.account_exists(&account).unwrap_or(false);
                if exists {
                    Err(ApiError::new(409, "account_exists", "该账户已存在，请直接登录"))
                } else {
                    Err(ApiError::new(400, "registration_failed", "账户注册失败，请核对输入"))
                }
            }
            Err(_) => Err(internal_error()),
        }
    }

    pub fn login(&self, data: &Value) -> Result<(u16, Value), ApiError> {
        let (account, password) = validate_credentials(data)?;
        self.limit_attempts()?;
        self.prune()?;
        {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return Err(ApiError::new(503, "closing", "账户服务正在关闭"));
            }
            if st.tickets.len() >= MAX_PENDING_TICKETS {
                return Err(ApiError::new(429, "ticket_limit", "待使用登录票据较多，请稍后重试"));
            }
        }
        let session = match self.store.login(&account, &password, LOGIN_LIFETIME) {
            Ok(s) => s,
            Err(StoreError::Login(_)) => return Err(ApiError::new(401, "invalid_credentials", "账号或密码错误")),
            Err(_) => return Err(internal_error()),
        };
        let sid = session["id"].as_str().unwrap_or("").to_string();
        let ticket = token_urlsafe32()?;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return Err(ApiError::new(503, "closing", "账户服务正在关闭"));
            }
            st.tickets.insert(ticket.clone(), (sid, Instant::now() + Duration::from_secs_f64(self.ticket_lifetime)));
        }
        let mut m = Map::new();
        m.insert("ok".into(), Value::Bool(true));
        m.insert("account".into(), session["account"].clone());
        m.insert("uin".into(), session["uin"].clone());
        m.insert("launch_ticket".into(), Value::from(ticket));
        m.insert("expires_in".into(), Value::from(self.ticket_lifetime as i64));
        Ok((200, Value::Object(m)))
    }

    fn path_matches(&self, value: &str) -> bool {
        let (Ok(a), Ok(b)) = (std::fs::canonicalize(Path::new(value)), std::fs::canonicalize(self.store.path())) else {
            return false;
        };
        let norm = |p: &Path| -> String {
            let s = p.to_string_lossy().replace('/', "\\");
            let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            s.to_lowercase()
        };
        norm(&a) == norm(&b)
    }

    pub fn consume(&self, data: &Value) -> Result<(u16, Value), ApiError> {
        let obj = match data.as_object() {
            Some(o) => o,
            None => return Err(ApiError::new(400, "invalid_ticket", "登录票据格式错误")),
        };
        let keys_ok = (obj.len() == 1 && obj.contains_key("ticket"))
            || (obj.len() == 2 && obj.contains_key("ticket") && obj.contains_key("database_path"));
        let ticket = obj.get("ticket").and_then(Value::as_str);
        let ticket = match ticket {
            Some(t) if keys_ok && is_ticket(t) => t.to_string(),
            _ => return Err(ApiError::new(400, "invalid_ticket", "登录票据格式错误")),
        };
        if let Some(v) = obj.get("database_path") {
            let valid = match v.as_str() {
                Some(s) => {
                    let n = s.chars().count();
                    (1..=2048).contains(&n) && !s.chars().any(|c| (c as u32) < 32)
                }
                None => false,
            };
            if !valid {
                return Err(ApiError::new(400, "invalid_database", "账户数据库标识错误"));
            }
            // 分离部署：客户端本地会话不再持有账号库，可由服务端显式放宽该绑定。
            let relaxed = std::env::var_os("NZ_ACCOUNT_API_RELAX_DB").is_some();
            if !relaxed && !self.path_matches(v.as_str().unwrap_or("")) {
                return Err(ApiError::new(409, "database_mismatch", "本地账户数据库配置应与登录器一致"));
            }
        }
        self.prune()?;
        // consume 的 prune/pop 在 Python 中处于同一把锁内；这里保持顺序。
        let entry = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = st.tickets.remove(&ticket);
            match (entry, st.closed) {
                (Some(e), false) => e,
                _ => return Err(ApiError::new(401, "expired_ticket", "登录票据已使用或已过期，请重新登录")),
            }
        };
        let session = match self.store.session(&entry.0) {
            Ok(s) => s,
            Err(StoreError::Login(_)) => {
                return Err(ApiError::new(401, "expired_session", "登录会话已过期，请重新登录"))
            }
            Err(_) => return Err(internal_error()),
        };
        let mut sm = Map::new();
        sm.insert("id".into(), Value::from(session.id));
        sm.insert("account".into(), Value::from(session.account));
        sm.insert("uin".into(), Value::from(session.uin));
        sm.insert("login_key".into(), Value::from(session.login_key));
        let mut m = Map::new();
        m.insert("ok".into(), Value::Bool(true));
        m.insert("session".into(), Value::Object(sm));
        Ok((200, Value::Object(m)))
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        let tickets: Vec<String> = st.tickets.keys().cloned().collect();
        for ticket in tickets {
            if let Some((sid, _)) = st.tickets.remove(&ticket) {
                let _ = self.store.revoke(&sid);
            }
        }
    }
}
