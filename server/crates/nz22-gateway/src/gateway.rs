//! 22 单端口网关（24443）：TLS 终止 → 首包 JSON 头分流
//! `account_api / geo / zone / city / battle`。

use crate::db::AccountDb;
use crate::header::{err_object, ok_object, read_header, write_header, CLIENT_HEADER_LIMIT};
use serde_json::{json, Value};
use std::collections::HashMap;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

pub const LOCAL_UDP_PORT: u16 = 17779;

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// 内部 TPDU 后端（21/22 lobby 服务）：GEO 端口。
    pub geo_port: u16,
    /// 内部 TPDU 后端：Zone 端口。
    pub zone_port: u16,
    /// 内部 TPDU 后端：City 端口（None=只回 admission ok 后断开）。
    pub city_port: Option<u16>,
    pub backend_host: String,
    /// 下发给客户端的 `server_udp`（DS / UDP 前端）。
    pub server_udp_host: String,
    pub server_udp_port: u16,
    /// account_api 签发凭据的 TTL（秒）。
    pub credential_ttl_secs: u64,
    /// battle poll 在 ready 前返回几次 pending。
    pub battle_ready_after_polls: u32,
    /// battle 凭据 TTL（秒）。
    pub battle_ttl_secs: u64,
    /// 内部 UE3 DS/主机 UDP 端点（网关解密 NZBT+DSKey 后转发；None=只记录不转发）。
    pub ds_udp: Option<std::net::SocketAddr>,
    /// D4：DS 端使用内置 DSKey（`7467616d…`）——网关在转发给 DS 前用内置密钥重加密、
    /// 收到 DS 回包先用内置密钥解密，再用大厅随机 DSKey 加密回客户端（DSKey↔内置密钥翻译）。
    pub ds_builtin_dskey: bool,
    /// battle UDP 日志里每个包打印的 UE3 hex 前缀字节数（默认 96；排查握手时可设 512）。
    pub battle_log_bytes: usize,
    /// battle UDP 客户端→DS 方向（rx）日志是否全量打印（默认只打前 30 条或每 100 条）。
    pub battle_rx_all: bool,
    /// 与 `nz-lobby` 共享的对局 DS 登记表（按 uin 查每局随机 DSKey）；None=用本机占位固定 DSKey。
    pub match_registry: Option<std::path::PathBuf>,
    /// battle ready 模式：false=按 `battle_ready_after_polls` 次数就 ready（旧行为）；
    /// true=官方近似：该 uin 在登记表出现对局后才推进 `entry_progress` 并 ready（未开局长期 pending）。
    pub battle_ready_on_match: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            geo_port: 10170,
            zone_port: 10171,
            city_port: None,
            backend_host: "127.0.0.1".into(),
            server_udp_host: "127.0.0.1".into(),
            server_udp_port: 17779,
            credential_ttl_secs: 3600,
            battle_ready_after_polls: 2,
            battle_ttl_secs: 600,
            ds_udp: "127.0.0.1:17780".parse().ok(),
            ds_builtin_dskey: false,
            battle_log_bytes: 96,
            battle_rx_all: false,
            match_registry: None,
            battle_ready_on_match: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub uin: i64,
    pub username: String,
    pub invite_id: String,
    pub secret: String,
    pub expires_at: f64,
}

#[derive(Debug, Clone)]
pub struct BattleCreds {
    session_id: String,
    secret: String,
    uin: i64,
    generation: u64,
    match_id: String,
    expires_at: f64,
}

struct BattleInner {
    next_generation: u64,
    /// 已退役的 session_id（只保留最近 256 个）。
    retired: Vec<String>,
}

pub struct GatewayState {
    pub cfg: GatewayConfig,
    pub db: AccountDb,
    sessions: Mutex<HashMap<String, Session>>,
    battle: Mutex<BattleInner>,
    /// 当前有效 battle 凭据（按 session_id 索引），供 UDP 数据面解密 NZBT 用。
    battle_creds: Mutex<HashMap<String, BattleCreds>>,
}

pub fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn random_hex(n_bytes: usize) -> String {
    let mut bytes = vec![0u8; n_bytes];
    if getrandom::fill(&mut bytes).is_err() {
        let t = now_secs().to_bits();
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ((t >> ((i % 8) * 8)) & 0xff) as u8 ^ (i as u8);
        }
    }
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn header_str<'a>(h: &'a Value, key: &str) -> Option<&'a str> {
    h.get(key).and_then(Value::as_str)
}

impl GatewayState {
    pub fn new(cfg: GatewayConfig, db: AccountDb) -> Self {
        Self {
            cfg,
            db,
            sessions: Mutex::new(HashMap::new()),
            battle: Mutex::new(BattleInner { next_generation: 1, retired: Vec::new() }),
            battle_creds: Mutex::new(HashMap::new()),
        }
    }

    fn issue_session(&self, account: &crate::db::Account) -> Session {
        let now = now_secs();
        let session = Session {
            uin: account.uin,
            username: account.username.clone(),
            invite_id: random_hex(16),
            secret: random_hex(32),
            expires_at: now + self.cfg.credential_ttl_secs as f64,
        };
        if let Ok(mut map) = self.sessions.lock() {
            map.retain(|_, s| s.expires_at > now);
            map.insert(session.invite_id.clone(), session.clone());
        }
        session
    }

    /// 校验 `invite_id`/`secret` 是否对应未过期会话。
    pub fn admit(&self, invite_id: &str, secret: &str) -> Option<Session> {
        if !is_lower_hex(invite_id, 32) || !is_lower_hex(secret, 64) {
            return None;
        }
        let map = self.sessions.lock().ok()?;
        let s = map.get(invite_id)?;
        if s.expires_at <= now_secs() || !constant_time_eq(&s.secret, secret) {
            return None;
        }
        Some(s.clone())
    }

    fn new_battle_creds(&self, uin: i64) -> BattleCreds {
        self.new_battle_creds_with_match(uin, None)
    }

    /// 签发一局 battle 凭据；`match_id` 传 `Some` 时与大厅对局登记表保持一致（`r{room}-m{seq}`）。
    fn new_battle_creds_with_match(&self, uin: i64, match_id: Option<&str>) -> BattleCreds {
        let mut b = self.battle.lock().unwrap_or_else(|e| e.into_inner());
        let generation = b.next_generation;
        b.next_generation += 1;
        let session_id = random_hex(16);
        let creds = BattleCreds {
            session_id: session_id.clone(),
            secret: random_hex(32),
            uin,
            generation,
            match_id: match_id.map(str::to_string).unwrap_or_else(|| format!("nz22-m{generation}")),
            expires_at: now_secs() + self.cfg.battle_ttl_secs as f64,
        };
        b.retired.push(session_id);
        if b.retired.len() > 256 {
            let drop_n = b.retired.len() - 256;
            b.retired.drain(0..drop_n);
        }
        if let Ok(mut map) = self.battle_creds.lock() {
            let now = now_secs();
            map.retain(|_, c| c.expires_at > now);
            map.insert(creds.session_id.clone(), creds.clone());
        }
        creds
    }
}

pub fn ready_response(cfg: &GatewayConfig, uin: i64, creds: &BattleCreds) -> Value {
    json!({
        "status": "ready",
        "credentials": {
            "version": 1,
            "session_id": creds.session_id,
            "uin": uin,
            "match_id": creds.match_id,
            "generation": creds.generation,
            "secret": creds.secret,
            "expires_at": creds.expires_at,
        },
        "server_udp": {"host": cfg.server_udp_host, "port": cfg.server_udp_port},
        "local_udp_port": LOCAL_UDP_PORT,
    })
}

/// 官方 `cloud_entry_progress2022` 的 schema 与范围约束（客户端带官方校验器）。
pub const ENTRY_PROGRESS_SCHEMA: &str = "nz2022.entry_progress.v1";
/// `start` 进场固定 4 步（完成 1..4 时 `phase` 对应 preparing/freezing/admitting/loading）。
pub const ENTRY_PROGRESS_TOTAL_START: u32 = 4;

pub fn entry_phase(completed: u32) -> &'static str {
    match completed {
        0 | 1 => "preparing",
        2 => "freezing",
        3 => "admitting",
        4 => "loading",
        _ => "battle",
    }
}

/// 构造 battle `pending` 里的 `entry_progress`（字段/范围对齐官方 `cloud_entry_progress2022.validate`）。
pub fn entry_progress_json(scope: &str, sequence: u64, completed: u32, rec: &nz_match::registry::MatchRecord, elapsed_secs: u64) -> Value {
    let completed = completed.clamp(1, ENTRY_PROGRESS_TOTAL_START);
    json!({
        "schema": ENTRY_PROGRESS_SCHEMA,
        "scope": scope,
        "kind": "start",
        "phase": entry_phase(completed),
        "sequence": sequence,
        "map_id": rec.map_id.clamp(1, 65535),
        "mode_id": rec.mode_id.clamp(1, i32::MAX as i64),
        "elapsed_seconds": elapsed_secs.min(7200),
        "native_expected": rec.members.clamp(1, 16),
        "native_loaded": 0,
        "completed": completed,
        "total": ENTRY_PROGRESS_TOTAL_START,
        "handoff": false,
    })
}

/// 处理 `account_api` 的业务 JSON 请求（已通过 `{ok:true}` 确认）。
pub fn handle_account_request(state: &GatewayState, req: &Value) -> Value {
    let action = req.get("action").and_then(Value::as_str).unwrap_or("");
    match action {
        "login" => {
            let username = req.get("username").and_then(Value::as_str).unwrap_or("");
            let password = req.get("password").and_then(Value::as_str).unwrap_or("");
            match state.db.authenticate(username, password) {
                Ok(account) => {
                    let session = state.issue_session(&account);
                    json!({
                        "ok": true,
                        "account": {"uin": account.uin, "username": account.username},
                        "credential": {"uin": account.uin, "invite_id": session.invite_id, "secret": session.secret},
                        "expires_in": state.cfg.credential_ttl_secs,
                        "expires_at": session.expires_at,
                    })
                }
                Err(e) => err_object(e.code()),
            }
        }
        "register" => {
            let username = req.get("username").and_then(Value::as_str).unwrap_or("");
            let password = req.get("password").and_then(Value::as_str).unwrap_or("");
            match state.db.register(username, password) {
                Ok(account) => json!({"ok": true, "account": {"uin": account.uin, "username": account.username}}),
                Err(e) => err_object(e.code()),
            }
        }
        "guard_begin" => {
            let invite_id = req.get("invite_id").and_then(Value::as_str).unwrap_or("");
            let secret = req.get("secret").and_then(Value::as_str).unwrap_or("");
            if state.admit(invite_id, secret).is_none() {
                return err_object("invalid_credentials");
            }
            json!({
                "ok": true,
                "guard": {
                    "lease": random_hex(16),
                    "nonce": random_hex(16),
                    "seq": 0,
                    "heartbeat_seconds": 5,
                    "expiry_seconds": 25,
                }
            })
        }
        "guard_pulse" => {
            let seq = req.get("seq").and_then(Value::as_i64).unwrap_or(0);
            let nonce = req.get("nonce").and_then(Value::as_str).unwrap_or("");
            let nonce = if is_lower_hex(nonce, 32) { nonce.to_string() } else { random_hex(16) };
            let status = req.get("status").and_then(Value::as_str).unwrap_or("running");
            let state_name = if status == "stopped" || status == "blocked" { "stopped" } else { "running" };
            json!({"ok": true, "guard": {"accepted": true, "seq": seq, "nonce": nonce, "state": state_name}})
        }
        other if other.starts_with("guard_") => {
            // guard 生命周期收尾等未定义动作：宽容返回 ok，避免误触客户端 trip。
            json!({"ok": true, "guard": {"accepted": true, "state": "stopped"}})
        }
        _ => err_object("invalid_request"),
    }
}

// ---------------------------------------------------------------------------
// 连接处理
// ---------------------------------------------------------------------------

pub type TlsStreamAlias = tokio_rustls::server::TlsStream<TcpStream>;

fn log(msg: impl AsRef<str>) {
    eprintln!("[nz22-gateway] {}", msg.as_ref());
}

/// 读取首个网关头；校验 version/service 基本字段。
pub async fn admit_header<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<(String, Value), String> {
    let header = read_header(stream, CLIENT_HEADER_LIMIT).await.map_err(|e| format!("read header: {e}"))?;
    let version = header.get("version").and_then(Value::as_u64).unwrap_or(0);
    let service = header.get("service").and_then(Value::as_str).unwrap_or("").to_string();
    if version != 1 || service.is_empty() {
        let _ = write_header(stream, &err_object("invalid_gateway_header")).await;
        return Err(format!("bad header version={version} service={service:?}"));
    }
    Ok((service, header))
}

async fn check_admission<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, state: &GatewayState, header: &Value) -> Result<Session, String> {
    let invite = header_str(header, "invite_id").unwrap_or("");
    let secret = header_str(header, "secret").unwrap_or("");
    match state.admit(invite, secret) {
        Some(session) => Ok(session),
        None => {
            let _ = write_header(stream, &err_object("gateway_admission_rejected")).await;
            Err("admission rejected".into())
        }
    }
}

pub async fn handle_connection(mut stream: TlsStreamAlias, state: std::sync::Arc<GatewayState>) {
    let peer = stream.get_ref().0.peer_addr().ok();
    let (service, header) = match admit_header(&mut stream).await {
        Ok(v) => v,
        Err(e) => {
            log(format!("reject ({peer:?}): {e}"));
            return;
        }
    };
    let initial_key_hex = header.get("initial_key").and_then(Value::as_str).unwrap_or("");
    let initial_key_ok = is_lower_hex(initial_key_hex, 32);
    let initial_key = parse_hex16(initial_key_hex);
    match service.as_str() {
        "account_api" => {
            if write_header(&mut stream, &ok_object(&[("service", Value::from("account_api"))])).await.is_err() {
                return;
            }
            log(format!("account_api admitted ({peer:?})"));
            loop {
                let req = match read_header(&mut stream, CLIENT_HEADER_LIMIT).await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let resp = handle_account_request(&state, &req);
                let action = req.get("action").and_then(Value::as_str).unwrap_or("");
                let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                log(format!("account_api action={action:?} ok={ok}"));
                if write_header(&mut stream, &resp).await.is_err() {
                    break;
                }
            }
        }
        "battle" => {
            let session = match check_admission(&mut stream, &state, &header).await {
                Ok(s) => s,
                Err(e) => {
                    log(format!("battle reject ({peer:?}): {e}"));
                    return;
                }
            };
            if write_header(&mut stream, &ok_object(&[("service", Value::from("battle"))])).await.is_err() {
                return;
            }
            log(format!("battle admitted uin={} initial_key_ok={initial_key_ok} ({peer:?})", session.uin));
            let mut polls: u32 = 0;
            let mut creds: Option<BattleCreds> = None;
            // 官方近似：对局出现后才推进 entry_progress 并 ready。
            let mut entry_match: Option<String> = None;
            let mut entry_scope = random_hex(16);
            let mut entry_seq: u64 = 0;
            let mut entry_step: u32 = 0;
            let mut entry_started = std::time::Instant::now();
            const ENTRY_PENDING_STEPS: u32 = 3; // 1 preparing / 2 freezing / 3 admitting，下一步 ready(=4 loading)
            loop {
                let req = match read_header(&mut stream, CLIENT_HEADER_LIMIT).await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let action = req.get("action").and_then(Value::as_str).unwrap_or("");
                if action != "poll" {
                    let _ = write_header(&mut stream, &err_object("invalid_battle_action")).await;
                    continue;
                }
                let now = now_secs();
                let resp = if state.cfg.battle_ready_on_match {
                    let rec = state.cfg.match_registry.as_deref().and_then(|p| nz_match::registry::lookup(p, session.uin));
                    let active = creds.as_ref().filter(|c| c.expires_at > now);
                    let same_match = match (active, &rec) {
                        (Some(c), Some(r)) => c.match_id == r.match_id,
                        (Some(_), None) => true,
                        _ => false,
                    };
                    if active.is_some() && same_match {
                        ready_response(&state.cfg, session.uin, active.unwrap())
                    } else if let Some(rec) = rec {
                        if entry_match.as_deref() != Some(rec.match_id.as_str()) {
                            entry_match = Some(rec.match_id.clone());
                            entry_scope = random_hex(16);
                            entry_seq = 0;
                            entry_step = 0;
                            entry_started = std::time::Instant::now();
                        }
                        if entry_step < ENTRY_PENDING_STEPS {
                            entry_step += 1;
                            entry_seq += 1;
                            let ep = entry_progress_json(
                                &entry_scope,
                                entry_seq,
                                entry_step,
                                &rec,
                                entry_started.elapsed().as_secs(),
                            );
                            log(format!(
                                "battle entry_progress uin={} match_id={} {}/{} phase={} seq={}",
                                session.uin, rec.match_id, entry_step, ENTRY_PROGRESS_TOTAL_START, ep["phase"], entry_seq
                            ));
                            json!({"status": "pending", "entry_progress": ep})
                        } else {
                            let fresh = state.new_battle_creds_with_match(session.uin, Some(&rec.match_id));
                            let resp = ready_response(&state.cfg, session.uin, &fresh);
                            log(format!(
                                "battle ready uin={} match_id={} session_id={} generation={} udp={}:{}",
                                session.uin, fresh.match_id, fresh.session_id, fresh.generation,
                                state.cfg.server_udp_host, state.cfg.server_udp_port
                            ));
                            creds = Some(fresh);
                            resp
                        }
                    } else {
                        // 尚未开局：官方在未开局时长期 pending（不带 entry_progress）。
                        json!({"status": "pending"})
                    }
                } else {
                    match &creds {
                        Some(c) if c.expires_at > now => ready_response(&state.cfg, session.uin, c),
                        _ => {
                            if polls < state.cfg.battle_ready_after_polls {
                                polls += 1;
                                json!({"status": "pending"})
                            } else {
                                let fresh = state.new_battle_creds(session.uin);
                                let resp = ready_response(&state.cfg, session.uin, &fresh);
                                log(format!(
                                    "battle ready uin={} session_id={} generation={} udp={}:{}",
                                    session.uin, fresh.session_id, fresh.generation, state.cfg.server_udp_host, state.cfg.server_udp_port
                                ));
                                creds = Some(fresh);
                                resp
                            }
                        }
                    }
                };
                if write_header(&mut stream, &resp).await.is_err() {
                    break;
                }
            }
        }
        "geo" | "zone" | "city" => {
            let session = match check_admission(&mut stream, &state, &header).await {
                Ok(s) => s,
                Err(e) => {
                    log(format!("{service} reject ({peer:?}): {e}"));
                    return;
                }
            };
            if write_header(&mut stream, &ok_object(&[("service", Value::from(service.clone()))])).await.is_err() {
                return;
            }
            let backend_port = match service.as_str() {
                "geo" => Some(state.cfg.geo_port),
                "zone" => Some(state.cfg.zone_port),
                _ => state.cfg.city_port,
            };
            log(format!("{service} admitted uin={} initial_key_ok={initial_key_ok} ({peer:?})", session.uin));
            match backend_port {
                Some(port) => {
                    // 22 TPDU 握手预置：magic + login_key(=initial_key) + uin(BE)
                    let mut prelude = Vec::with_capacity(28);
                    prelude.extend_from_slice(b"NZ22KEY1");
                    prelude.extend_from_slice(&initial_key.unwrap_or([0u8; 16]));
                    prelude.extend_from_slice(&(session.uin as u32).to_be_bytes());
                    relay_to_backend(stream, &state.cfg.backend_host, port, &service, &prelude).await
                }
                None => log(format!("{service}: no backend configured, closing")),
            }
        }
        other => {
            let _ = write_header(&mut stream, &err_object("unsupported_service")).await;
            log(format!("unsupported service {other:?} ({peer:?})"));
        }
    }
}

fn parse_hex16(hex: &str) -> Option<[u8; 16]> {
    if !is_lower_hex(hex, 32) {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

async fn relay_to_backend(stream: TlsStreamAlias, host: &str, port: u16, label: &str, prelude: &[u8]) {
    let backend = match TcpStream::connect((host, port)).await {
        Ok(s) => s,
        Err(e) => {
            log(format!("{label}: backend {host}:{port} connect failed: {e}"));
            return;
        }
    };
    let mut client = stream;
    let mut backend = backend;
    if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut backend, prelude).await {
        log(format!("{label}: backend prelude write failed: {e}"));
        return;
    }
    match tokio::io::copy_bidirectional(&mut client, &mut backend).await {
        Ok((c2b, b2c)) => log(format!("{label}: relay closed c2b={c2b} b2c={b2c}")),
        Err(e) => log(format!("{label}: relay error: {e}")),
    }
}


// ---------------------------------------------------------------- battle UDP（NZBT 解封 + DSKey 解包，观测/后续 DS 代理）

/// 旧占位 DSKey：登记表未启用/查不到该 uin 对局时回退。
const LOCAL_DS_KEY: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
/// 22 TGame 内置 DSKey（`TGame.exe` 明文 `7467616d651fe92c9a971a0cd1f610fb`）：
/// `GIsServer=1` 的零售主机（改 DS）UdpNetDriver 走 DSKey 层时使用该密钥。
pub(crate) const BUILTIN_DS_KEY: [u8; 16] = [
    0x74, 0x67, 0x61, 0x6d, 0x65, 0x1f, 0xe9, 0x2c, 0x9a, 0x97, 0x1a, 0x0c, 0xd1, 0xf6, 0x10, 0xfb,
];
const NZBT_INFO: &[u8] = b"NZ-online2022-battle-v1\x00";
const NZBT_HEADER_LEN: usize = 30;

/// 取该 auth 凭据所属 uin 当前对局的 DSKey：优先登记表（`nz-lobby` 开局时写入的每局随机 16B），
/// 找不到则回退占位固定值（保持旧测试/单机调试兼容）。
fn battle_dskey(state: &GatewayState, creds: &BattleCreds) -> ([u8; 16], &'static str) {
    if let Some(path) = state.cfg.match_registry.as_deref() {
        if let Some(rec) = nz_match::registry::lookup(path, creds.uin) {
            return (rec.ds_key, "match");
        }
    }
    (LOCAL_DS_KEY, "legacy")
}

fn hex_lower_local(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

fn hex_prefix(bytes: &[u8], max: usize) -> String {
    bytes.iter().take(max).map(|b| format!("{b:02x}")).collect()
}

/// 派生 NZBT 会话密钥材料（64B：c2s 前 32、s2c 后 32）与 AAD 上下文。
fn nzbt_material(creds: &BattleCreds) -> Result<([u8; 64], Vec<u8>, Vec<u8>), String> {
    let sid = hex_to_bytes(&creds.session_id).ok_or("bad_session_hex")?;
    let secret = hex_to_bytes(&creds.secret).ok_or("bad_secret_hex")?;
    if sid.len() != 16 || secret.len() != 32 {
        return Err("bad_key_material_len".into());
    }
    let mut context = Vec::with_capacity(14 + creds.match_id.len());
    context.extend_from_slice(&(creds.uin as u32).to_be_bytes());
    context.extend_from_slice(&creds.generation.to_be_bytes());
    context.extend_from_slice(&(creds.match_id.len() as u16).to_be_bytes());
    context.extend_from_slice(creds.match_id.as_bytes());
    let mut info = Vec::with_capacity(NZBT_INFO.len() + context.len());
    info.extend_from_slice(NZBT_INFO);
    info.extend_from_slice(&context);
    let hk = Hkdf::<Sha256>::new(Some(&sid), &secret);
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm).map_err(|_| "hkdf_expand_failed".to_string())?;
    Ok((okm, sid, context))
}

/// 解密一条 NZBT 客户端数据报：返回 (direction, sequence, inner payload)。
pub(crate) fn nzbt_open_client(creds: &BattleCreds, datagram: &[u8]) -> Result<(u8, u64, Vec<u8>), String> {
    if datagram.len() < NZBT_HEADER_LEN + 16 {
        return Err(format!("short_datagram len={}", datagram.len()));
    }
    if &datagram[0..4] != b"NZBT" {
        return Err("bad_magic".into());
    }
    if datagram[4] != 1 {
        return Err(format!("bad_version {}", datagram[4]));
    }
    let direction = datagram[5];
    if direction != 1 {
        return Err(format!("bad_direction {direction}"));
    }
    let sid = &datagram[6..22];
    if hex_lower_local(sid) != creds.session_id {
        return Err("session_mismatch".into());
    }
    let seq = u64::from_be_bytes(datagram[22..30].try_into().unwrap());
    let (okm, _sid, context) = nzbt_material(creds)?;
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| "cipher_init_failed".to_string())?;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = &datagram[NZBT_HEADER_LEN..datagram.len() - 16];
    let tag = &datagram[datagram.len() - 16..];
    let mut msg = Vec::with_capacity(ciphertext.len() + 16);
    msg.extend_from_slice(ciphertext);
    msg.extend_from_slice(tag);
    let mut aad = Vec::with_capacity(NZBT_HEADER_LEN + context.len());
    aad.extend_from_slice(&datagram[..NZBT_HEADER_LEN]);
    aad.extend_from_slice(&context);
    let plain = cipher
        .decrypt(nonce, Payload { msg: &msg, aad: &aad })
        .map_err(|_| "authentication_failed".to_string())?;
    Ok((direction, seq, plain))
}

/// 封装一条服务端→客户端 NZBT 数据报（direction=2，s2c key=okm[32..64]）。
pub(crate) fn nzbt_seal_server(creds: &BattleCreds, seq: u64, payload: &[u8]) -> Result<Vec<u8>, String> {
    let (okm, sid, context) = nzbt_material(creds)?;
    let cipher = Aes256Gcm::new_from_slice(&okm[32..64]).map_err(|_| "cipher_init_failed".to_string())?;
    let mut header = Vec::with_capacity(NZBT_HEADER_LEN);
    header.extend_from_slice(b"NZBT");
    header.push(1);
    header.push(2);
    header.extend_from_slice(&sid);
    header.extend_from_slice(&seq.to_be_bytes());
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..].copy_from_slice(&seq.to_be_bytes());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut aad = Vec::with_capacity(header.len() + context.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(&context);
    let sealed = cipher
        .encrypt(nonce, Payload { msg: payload, aad: &aad })
        .map_err(|_| "encrypt_failed".to_string())?;
    let mut out = header;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// 尝试用指定 DSKey 解 `aes_encrypt_wire` 包：`u32le len + AES-128-ECB(plain||zero pad)`。
fn dskey_decrypt_wire(inner: &[u8], dskey: &[u8; 16]) -> Option<Vec<u8>> {
    if inner.len() < 20 {
        return None;
    }
    let plen = u32::from_le_bytes(inner[0..4].try_into().ok()?) as usize;
    let body = &inner[4..];
    if body.is_empty() || body.len() % 16 != 0 || plen == 0 || plen > body.len() {
        return None;
    }
    let cipher = aes::Aes128::new_from_slice(dskey).ok()?;
    let mut buf = body.to_vec();
    for chunk in buf.chunks_mut(16) {
        cipher.decrypt_block(chunk.into());
    }
    buf.truncate(plen);
    Some(buf)
}

/// `aes_encrypt_wire`：`u32le len + AES-128-ECB(plain || zero pad to 16)`。
fn dskey_encrypt_wire(plain: &[u8], dskey: &[u8; 16]) -> Option<Vec<u8>> {
    if plain.is_empty() || plain.len() > 60000 {
        return None;
    }
    let pad_len = (plain.len() + 15) / 16 * 16;
    let mut buf = vec![0u8; pad_len];
    buf[..plain.len()].copy_from_slice(plain);
    let cipher = aes::Aes128::new_from_slice(dskey).ok()?;
    for chunk in buf.chunks_mut(16) {
        cipher.encrypt_block(chunk.into());
    }
    let mut out = Vec::with_capacity(4 + buf.len());
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    out.extend_from_slice(&buf);
    Some(out)
}

/// 启动 battle UDP 入口（`server_udp`）：解 NZBT + DSKey → 纯 UE3 转发给内部 DS；DS 回包重新加密封装。
pub async fn run_battle_udp(state: Arc<GatewayState>) {
    let bind = (state.cfg.server_udp_host.as_str(), state.cfg.server_udp_port);
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log(format!("battle udp bind {:?} failed: {e}", bind));
            return;
        }
    };
    log(format!("battle udp listening {}:{}", state.cfg.server_udp_host, state.cfg.server_udp_port));
    let ds_addr = state.cfg.ds_udp;
    let ds_sock = match ds_addr {
        Some(_) => match UdpSocket::bind(("127.0.0.1", 0)).await {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                log(format!("battle udp ds socket bind failed: {e}"));
                None
            }
        },
        None => None,
    };
    if let Some(addr) = ds_addr {
        log(format!("battle udp ds backend {addr}"));
    }
    let mut buf = vec![0u8; 65535];
    let mut ds_buf = vec![0u8; 65535];
    let mut total: u64 = 0;
    let mut opened: u64 = 0;
    let mut last_err: Option<String> = None;
    // 单本机客户端：记录最近会话的客户端隧道地址与 s2c 序列号（按 session_id）。
    let mut active: Option<(String, std::net::SocketAddr)> = None;
    let mut tx_seq: HashMap<String, u64> = HashMap::new();
    loop {
        let ds_fut = async {
            match ds_sock.as_ref() {
                Some(ds) => ds.recv_from(&mut ds_buf).await,
                None => std::future::pending::<std::io::Result<(usize, std::net::SocketAddr)>>().await,
            }
        };
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                match r {
                    Ok((n, peer)) => {
                        total += 1;
                        let dg = &buf[..n];
                        if dg.len() < NZBT_HEADER_LEN {
                            if total <= 20 {
                                log(format!("battle udp rx short len={n} peer={peer}"));
                            }
                            continue;
                        }
                        let sid_hex = hex_lower_local(&dg[6..22]);
                        let creds = state.battle_creds.lock().ok().and_then(|m| m.get(&sid_hex).cloned());
                        let Some(creds) = creds else {
                            if total <= 20 || total % 100 == 0 {
                                log(format!("battle udp rx unknown_session len={n} peer={peer} sid={sid_hex}"));
                            }
                            continue;
                        };
                        match nzbt_open_client(&creds, dg) {
                            Ok((_dir, seq, inner)) => {
                                opened += 1;
                                let (dskey, dskey_src) = battle_dskey(&state, &creds);
                                if let Some(plain) = dskey_decrypt_wire(&inner, &dskey) {
                                    // D4：DS 端（零售改 DS）使用内置 DSKey；转发前重加密为内置密钥层。
                                    let to_ds = if state.cfg.ds_builtin_dskey {
                                        match dskey_encrypt_wire(&plain, &BUILTIN_DS_KEY) {
                                            Some(enc) => enc,
                                            None => {
                                                log(format!("battle udp rx->ds: builtin dskey encrypt failed ue3_len={}", plain.len()));
                                                continue;
                                            }
                                        }
                                    } else {
                                        plain.clone()
                                    };
                                    if let (Some(ds), Some(ds_to)) = (ds_sock.as_ref(), ds_addr) {
                                        active = Some((sid_hex.clone(), peer));
                                        match ds.send_to(&to_ds, ds_to).await {
                                            Ok(_) => {
                                                if total <= 30 || total % 100 == 0 || state.cfg.battle_rx_all {
                                                    log(format!(
                                                        "battle udp rx->ds seq={seq} inner_len={} ue3_len={} dskey_src={dskey_src} ue3={} total={total} opened={opened}",
                                                        inner.len(), plain.len(), hex_prefix(&plain, state.cfg.battle_log_bytes)
                                                    ));
                                                }
                                            }
                                            Err(e) => log(format!("battle udp ds send error: {e}")),
                                        }
                                    } else if total <= 30 || total % 100 == 0 || state.cfg.battle_rx_all {
                                        log(format!(
                                            "battle udp rx seq={seq} len={n} inner_len={} ue3_len={} dskey_src={dskey_src} ue3={} ds=disabled total={total} opened={opened}",
                                            inner.len(), plain.len(), hex_prefix(&plain, state.cfg.battle_log_bytes)
                                        ));
                                    }
                                } else if total <= 30 {
                                    log(format!(
                                        "battle udp rx seq={seq} inner_len={} dskey=null dskey_src={dskey_src} inner={} total={total}",
                                        inner.len(), hex_prefix(&inner, 48)
                                    ));
                                }
                            }
                            Err(e) => {
                                if last_err.as_deref() != Some(e.as_str()) || total % 100 == 0 {
                                    log(format!("battle udp decrypt_fail len={n} peer={peer} err={e} total={total}"));
                                    last_err = Some(e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        log(format!("battle udp recv error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
            r = ds_fut => {
                match r {
                    Ok((n, from)) => {
                        let raw = &ds_buf[..n];
                        let Some((sid_hex, peer)) = active.clone() else {
                            log(format!("battle udp ds_tx drop: no active client (len={n} from={from})"));
                            continue;
                        };
                        let Some(creds) = state.battle_creds.lock().ok().and_then(|m| m.get(&sid_hex).cloned()) else {
                            log(format!("battle udp ds_tx drop: session expired len={n}"));
                            continue;
                        };
                        let (dskey, _dskey_src) = battle_dskey(&state, &creds);
                        // D4：DS 回包是内置 DSKey 加密层 → 先用内置密钥解出纯 UE3 包。
                        let plain_owned: Vec<u8>;
                        let plain: &[u8] = if state.cfg.ds_builtin_dskey {
                            match dskey_decrypt_wire(raw, &BUILTIN_DS_KEY) {
                                Some(p) => {
                                    plain_owned = p;
                                    &plain_owned
                                }
                                None => {
                                    log(format!("battle udp ds_tx drop: builtin dskey decrypt failed len={n} raw={}", hex_prefix(raw, 48)));
                                    continue;
                                }
                            }
                        } else {
                            raw
                        };
                        let Some(inner) = dskey_encrypt_wire(plain, &dskey) else {
                            log(format!("battle udp ds_tx drop: dskey encrypt failed len={}", plain.len()));
                            continue;
                        };
                        let seq = *tx_seq.get(&sid_hex).unwrap_or(&0);
                        match nzbt_seal_server(&creds, seq, &inner) {
                            Ok(wire) => {
                                match sock.send_to(&wire, peer).await {
                                    Ok(_) => {
                                        tx_seq.insert(sid_hex.clone(), seq + 1);
                                        log(format!(
                                            "battle udp ds_tx->client seq={seq} ue3_len={} ue3={} wire_len={} peer={peer}",
                                            plain.len(), hex_prefix(plain, state.cfg.battle_log_bytes), wire.len()
                                        ));
                                    }
                                    Err(e) => log(format!("battle udp client send error: {e}")),
                                }
                            }
                            Err(e) => log(format!("battle udp seal error: {e}")),
                        }
                    }
                    Err(e) => {
                        log(format!("battle udp ds recv error: {e}"));
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> GatewayState {
        GatewayState::new(GatewayConfig::default(), AccountDb::open_in_memory().unwrap())
    }

    #[test]
    fn account_register_login_guard_flow() {
        let st = state();
        let reg = handle_account_request(&st, &json!({"action":"register","username":"Tester","password":"pass1234"}));
        assert_eq!(reg["ok"], json!(true));
        assert_eq!(reg["account"]["username"], json!("tester"));
        let dup = handle_account_request(&st, &json!({"action":"register","username":"tester","password":"pass1234"}));
        assert_eq!(dup, json!({"ok": false, "error": "username_taken"}));

        let login = handle_account_request(&st, &json!({"action":"login","username":"TESTER","password":"pass1234"}));
        assert_eq!(login["ok"], json!(true));
        let invite = login["credential"]["invite_id"].as_str().unwrap();
        let secret = login["credential"]["secret"].as_str().unwrap();
        assert_eq!(invite.len(), 32);
        assert_eq!(secret.len(), 64);
        let bad = handle_account_request(&st, &json!({"action":"login","username":"tester","password":"wrong"}));
        assert_eq!(bad, json!({"ok": false, "error": "invalid_credentials"}));

        let gb = handle_account_request(&st, &json!({"action":"guard_begin","invite_id":invite,"secret":secret,"build":"a","launcher_sha256":"b"}));
        assert_eq!(gb["ok"], json!(true));
        let guard = gb["guard"].as_object().unwrap();
        assert_eq!(guard.len(), 5);
        assert_eq!(gb["guard"]["seq"], json!(0));
        assert_eq!(gb["guard"]["heartbeat_seconds"], json!(5));
        assert_eq!(gb["guard"]["expiry_seconds"], json!(25));
        let nonce = gb["guard"]["nonce"].as_str().unwrap().to_string();
        let pulse = handle_account_request(&st, &json!({"action":"guard_pulse","lease":gb["guard"]["lease"],"nonce":nonce,"seq":1,"status":"running","signals":[]}));
        assert_eq!(pulse["ok"], json!(true));
        assert_eq!(pulse["guard"]["accepted"], json!(true));
        assert_eq!(pulse["guard"]["seq"], json!(1));
        assert_eq!(pulse["guard"]["state"], json!("running"));
    }

    #[test]
    fn battle_credentials_shape_and_generation() {
        let st = state();
        let c1 = st.new_battle_creds(100001);
        let c2 = st.new_battle_creds(100001);
        assert_eq!(c1.generation, 1);
        assert_eq!(c2.generation, 2);
        assert_ne!(c1.session_id, c2.session_id);
        let resp = ready_response(&st.cfg, 100001, &c1);
        assert_eq!(resp["status"], json!("ready"));
        assert_eq!(resp["local_udp_port"], json!(17779));
        assert_eq!(resp["credentials"]["uin"], json!(100001));
        assert_eq!(resp["credentials"]["session_id"].as_str().unwrap().len(), 32);
        assert_eq!(resp["credentials"]["secret"].as_str().unwrap().len(), 64);
        assert!(resp["credentials"]["expires_at"].as_f64().unwrap() > now_secs());
    }

    #[test]
    fn battle_udp_decrypts_nzbt_and_dskey_vector() {
        // Python 参考向量：sid=00..ff(16), secret=00..1f(32), uin=100001, generation=1, match_id="nz22-m1"
        // inner = aes_encrypt_wire(hello_payload(), key=01..10) (20B)
        let creds = BattleCreds {
            session_id: "00112233445566778899aabbccddeeff".into(),
            secret: (0u8..32).map(|b| format!("{b:02x}")).collect(),
            uin: 100001,
            generation: 1,
            match_id: "nz22-m1".into(),
            expires_at: now_secs() + 600.0,
        };
        let wire = hex_to_bytes("4e5a4254010100112233445566778899aabbccddeeff00000000000000000c3eea1c1497f417e9d778e14867b999f005a99eecd4a6a5440d98676df383eb6dd03db3").unwrap();
        let (_dir, seq, inner) = nzbt_open_client(&creds, &wire).unwrap();
        assert_eq!(seq, 0);
        assert_eq!(hex_lower_local(&inner), "0a000000e73d9faa20bdaa21b5b686a3ba9366f8");
        let plain = dskey_decrypt_wire(&inner, &LOCAL_DS_KEY).unwrap();
        assert_eq!(hex_lower_local(&plain), "000190190000721b0000");
    }

    #[test]
    fn battle_dskey_uses_match_registry_and_roundtrips_random_key() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("nz22-gw-registry-{}.json", std::process::id()));
        let key = [0x42u8; 16];
        let rec = nz_match::registry::MatchRecord {
            uin: 100001,
            room_id: 1,
            match_id: "r1-m1".into(),
            ds_key: key,
            ds_host: "127.0.0.3".into(),
            ds_port: 17779,
            map_id: 412,
            mode_id: 1001,
            members: 1,
            created_at_secs: nz_match::registry::now_secs() as i64,
            expires_at_secs: nz_match::registry::now_secs() as i64 + 600,
        };
        nz_match::registry::publish(&path, &rec).unwrap();
        let mut cfg = GatewayConfig::default();
        cfg.match_registry = Some(path.clone());
        let st = GatewayState::new(cfg, AccountDb::open_in_memory().unwrap());
        let creds = BattleCreds {
            session_id: "00112233445566778899aabbccddeeff".into(),
            secret: "00".repeat(32),
            uin: 100001,
            generation: 1,
            match_id: "r1-m1".into(),
            expires_at: now_secs() + 600.0,
        };
        let (resolved, src) = battle_dskey(&st, &creds);
        assert_eq!(src, "match");
        assert_eq!(resolved, key);
        let sealed = dskey_encrypt_wire(b"hello", &resolved).unwrap();
        assert_eq!(dskey_decrypt_wire(&sealed, &key).unwrap(), b"hello");
        assert_ne!(dskey_decrypt_wire(&sealed, &LOCAL_DS_KEY).unwrap_or_default(), b"hello");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn entry_progress_matches_official_schema() {
        let rec = nz_match::registry::MatchRecord {
            uin: 100001,
            room_id: 1,
            match_id: "r1-m1".into(),
            ds_key: [0u8; 16],
            ds_host: "127.0.0.3".into(),
            ds_port: 17779,
            map_id: 412,
            mode_id: 1001,
            members: 1,
            created_at_secs: 0,
            expires_at_secs: i64::MAX,
        };
        let scope = "0123456789abcdef0123456789abcdef";
        let phases = ["preparing", "freezing", "admitting", "loading"];
        for step in 1..=4u32 {
            let ep = entry_progress_json(scope, step as u64, step, &rec, 12);
            let obj = ep.as_object().unwrap();
            assert_eq!(obj.len(), 13, "official validator requires exact key set");
            assert_eq!(ep["schema"], json!(ENTRY_PROGRESS_SCHEMA));
            assert_eq!(ep["scope"], json!(scope));
            assert_eq!(ep["kind"], json!("start"));
            assert_eq!(ep["phase"], json!(phases[(step - 1) as usize]));
            assert_eq!(ep["sequence"], json!(step));
            assert_eq!(ep["map_id"], json!(412));
            assert_eq!(ep["mode_id"], json!(1001));
            assert_eq!(ep["completed"], json!(step));
            assert_eq!(ep["total"], json!(4));
            assert_eq!(ep["native_expected"], json!(1));
            assert_eq!(ep["native_loaded"], json!(0));
            assert_eq!(ep["handoff"], json!(false));
            assert!(ep["elapsed_seconds"].as_u64().unwrap() <= 7200);
        }
    }
}
