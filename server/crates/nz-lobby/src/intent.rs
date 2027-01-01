//! 远端开局意图控制通道。
//!
//! 大厅受理 `StartMatch(41235)` 后，除保留本地 `start-local.json` 证据文件外，
//! 还把开图意图按 `uin` 暂存；客户端原生会话工作进程（启动器 `--session-worker`）
//! 用会话 `login_key` 通过本机/局域网 HTTP 一次性领取，从而去掉跨机文件桥。

use nz_evidence::Evidence;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const READ_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_HEADER_BYTES: usize = 16384;

struct PendingIntent {
    login_key: String,
    intent: Value,
}

/// 待领取的本地开局意图（按 uin 存储，领取时校验会话 login_key）。
#[derive(Default)]
pub struct TravelIntents {
    pending: Mutex<HashMap<i64, PendingIntent>>,
}

impl TravelIntents {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { pending: Mutex::new(HashMap::new()) })
    }

    pub fn store(&self, uin: i64, login_key: &str, intent: Value) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.insert(uin, PendingIntent { login_key: login_key.to_string(), intent });
        }
    }

    /// 一次性领取：仅当 uin 与 login_key 同时匹配时移除并返回意图。
    pub fn take(&self, uin: i64, login_key: &str) -> Option<Value> {
        let mut guard = self.pending.lock().ok()?;
        let matched = matches!(guard.get(&uin), Some(p) if p.login_key.eq_ignore_ascii_case(login_key));
        if !matched {
            return None;
        }
        guard.remove(&uin).map(|p| p.intent)
    }
}

fn valid_login_key(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn reply(status: u16, reason: &str, body: &Value) -> Vec<u8> {
    let raw = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let mut out = Vec::with_capacity(192 + raw.len());
    out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
    out.extend_from_slice(b"Server: NZLocalLobby\r\n");
    out.extend_from_slice(b"Content-Type: application/json; charset=utf-8\r\n");
    out.extend_from_slice(format!("Content-Length: {}\r\n", raw.len()).as_bytes());
    out.extend_from_slice(b"Cache-Control: no-store\r\n");
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(raw.as_bytes());
    out
}

async fn handle(
    mut stream: TcpStream,
    addr: SocketAddr,
    port: u16,
    intents: Arc<TravelIntents>,
    evidence: Arc<Evidence>,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            let _ = stream.write_all(&reply(400, "Bad Request", &json!({"ok": false, "error": "invalid_request"}))).await;
            return;
        }
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut words = request_line.split_whitespace();
    let method = words.next().unwrap_or("");
    let path = words.next().unwrap_or("");
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let response = if method == "GET" && path == "/v1/health" {
        (200, "OK", json!({"ok": true, "protocol": 1, "port": port}))
    } else if method == "GET" && path == "/v1/travel-intent" {
        let uin = headers.get("x-nz-uin").and_then(|v| v.parse::<i64>().ok()).filter(|v| *v > 0);
        let key = headers.get("x-nz-login-key").map(|v| v.to_ascii_lowercase()).filter(|v| valid_login_key(v));
        match (uin, key) {
            (Some(uin), Some(key)) => match intents.take(uin, &key) {
                Some(intent) => {
                    let mut fields = Map::new();
                    fields.insert("uin".into(), Value::from(uin));
                    fields.insert("peer".into(), Value::from(addr.ip().to_string()));
                    fields.insert("control_port".into(), Value::from(port));
                    evidence.emit("local_match_start_intent_served", fields);
                    (200, "OK", json!({"ok": true, "pending": true, "intent": intent}))
                }
                None => (200, "OK", json!({"ok": true, "pending": false})),
            },
            _ => (400, "Bad Request", json!({"ok": false, "error": "invalid_request"})),
        }
    } else {
        (404, "Not Found", json!({"ok": false, "error": "unknown_route"}))
    };
    let _ = stream.write_all(&reply(response.0, response.1, &response.2)).await;
    let _ = stream.shutdown().await;
}

/// 运行控制 HTTP 服务直到 `stop` 置真（随大厅一起停止）。
pub async fn serve(
    listener: TcpListener,
    port: u16,
    intents: Arc<TravelIntents>,
    evidence: Arc<Evidence>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = async {
                while !*stop.borrow_and_update() {
                    if stop.changed().await.is_err() {
                        break;
                    }
                }
            } => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, addr)) => {
                        let intents = intents.clone();
                        let evidence = evidence.clone();
                        tokio::spawn(async move {
                            let _ = stream.set_nodelay(true);
                            handle(stream, addr, port, intents, evidence).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
    }
}
