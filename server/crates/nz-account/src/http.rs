//! 对齐 `nz_account_api` 的本机回环账号 HTTP 服务（Tokio）：
//! 严格 HTTP/1.0 单请求、4 秒读超时、最多 4 个并发工作、1 秒票据清理。

use crate::api::{AccountApi, ApiError, MAX_JSON_BYTES, MAX_WORKERS};
use crate::json_ascii::{dumps_ascii, parse_strict};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const READ_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_HEADER_BYTES: usize = 65536;

const GUARD_HEADERS: [&str; 9] = [
    "Host",
    "Origin",
    "X-NZ-Launcher-Token",
    "Content-Type",
    "Content-Length",
    "Transfer-Encoding",
    "Content-Encoding",
    "Sec-Fetch-Site",
    "Expect",
];

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not found",
        405 => "Method not allowed",
        408 => "Request timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Request entity too large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn http_date() -> String {
    chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

fn response_bytes(status: u16, body: &Value, head_only: bool) -> Vec<u8> {
    let raw = dumps_ascii(body);
    let mut out = Vec::with_capacity(256 + raw.len());
    out.extend_from_slice(format!("HTTP/1.0 {status} {}\r\n", reason(status)).as_bytes());
    out.extend_from_slice(b"Server: NZLocalAccount \r\n");
    out.extend_from_slice(format!("Date: {}\r\n", http_date()).as_bytes());
    out.extend_from_slice(b"Content-Type: application/json; charset=utf-8\r\n");
    out.extend_from_slice(format!("Content-Length: {}\r\n", raw.len()).as_bytes());
    out.extend_from_slice(b"Cache-Control: no-store\r\n");
    out.extend_from_slice(b"Pragma: no-cache\r\n");
    out.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
    out.extend_from_slice(b"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n");
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if !head_only {
        out.extend_from_slice(raw.as_bytes());
    }
    out
}

struct Headers(Vec<(String, String)>);

impl Headers {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn count(&self, name: &str) -> usize {
        self.0.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).count()
    }
}

struct ParsedHead {
    method: String,
    path: String,
    headers: Headers,
    leftover: Vec<u8>,
}

fn invalid_request() -> ApiError {
    ApiError::new(400, "invalid_request", "请求格式错误")
}

fn parse_head(raw: &[u8]) -> Result<ParsedHead, ApiError> {
    let text = std::str::from_utf8(raw).map_err(|_| invalid_request())?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or_else(invalid_request)?;
    let mut words = request_line.split_whitespace();
    let method = words.next().ok_or_else(invalid_request)?.to_string();
    let path = words.next().ok_or_else(invalid_request)?.to_string();
    let version = words.next().ok_or_else(invalid_request)?;
    if words.next().is_some() || !version.starts_with("HTTP/") {
        return Err(invalid_request());
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid_request)?;
        if name.is_empty() || name.bytes().any(|b| b == b' ' || b == b'\t') {
            return Err(invalid_request());
        }
        headers.push((name.to_string(), value.trim_start_matches([' ', '\t']).to_string()));
    }
    Ok(ParsedHead { method, path, headers: Headers(headers), leftover: Vec::new() })
}

fn guard(head: &ParsedHead, api: &AccountApi, port: u16, peer_ok: bool, allow_remote: bool) -> Result<(), ApiError> {
    if !peer_ok {
        return Err(ApiError::new(403, "loopback_required", "仅限本机登录器"));
    }
    for name in GUARD_HEADERS {
        if head.headers.count(name) > 1 {
            return Err(ApiError::new(400, "duplicate_header", "请求头重复"));
        }
    }
    let own_host = format!("127.0.0.1:{port}");
    let host_header = head.headers.get("Host").unwrap_or("");
    if allow_remote {
        // 远程/反代模式：Host 由部署域名或 IP 决定，仍要求存在且为合法可见字符。
        if host_header.is_empty() || host_header.len() > 255 || host_header.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(ApiError::new(403, "invalid_host", "请求主机错误"));
        }
        if let Some(origin) = head.headers.get("Origin") {
            if origin != format!("http://{host_header}") && origin != format!("https://{host_header}") {
                return Err(ApiError::new(403, "invalid_origin", "请求来源错误"));
            }
        }
    } else {
        if head.headers.get("Host") != Some(own_host.as_str()) {
            return Err(ApiError::new(403, "invalid_host", "请求主机错误"));
        }
        if let Some(origin) = head.headers.get("Origin") {
            if origin != format!("http://{own_host}") {
                return Err(ApiError::new(403, "invalid_origin", "请求来源错误"));
            }
        }
    }
    let sfs = head.headers.get("Sec-Fetch-Site").unwrap_or("none");
    if sfs != "none" && sfs != "same-origin" {
        return Err(ApiError::new(403, "invalid_origin", "请求来源错误"));
    }
    if !api.authorized(head.headers.get("X-NZ-Launcher-Token")) {
        return Err(ApiError::new(401, "launcher_required", "登录器身份验证失败"));
    }
    if head.headers.get("Transfer-Encoding").is_some() || head.headers.get("Content-Encoding").is_some() {
        return Err(ApiError::new(400, "invalid_encoding", "请求传输编码错误"));
    }
    if head.headers.get("Expect").is_some() {
        return Err(ApiError::new(417, "invalid_expect", "请直接发送完整请求"));
    }
    if head.path.contains('?') || head.path.contains('#') || !head.path.starts_with("/v1/") {
        return Err(ApiError::new(404, "unknown_route", "请求接口不存在"));
    }
    Ok(())
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>, timeout: Duration) -> Result<usize, ()> {
    let mut chunk = [0u8; 4096];
    match tokio::time::timeout(timeout, stream.read(&mut chunk)).await {
        Ok(Ok(n)) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(n)
        }
        _ => Err(()),
    }
}

async fn read_body(stream: &mut TcpStream, head: &ParsedHead, mut buf: Vec<u8>) -> Result<Value, ApiError> {
    let ct = head
        .headers
        .get("Content-Type")
        .unwrap_or("")
        .to_lowercase()
        .replace(' ', "");
    if ct != "application/json" && ct != "application/json;charset=utf-8" {
        return Err(ApiError::new(415, "json_required", "仅接受UTF-8 JSON请求"));
    }
    let length = match head.headers.get("Content-Length") {
        Some(v) => v.to_string(),
        None => return Err(ApiError::new(411, "length_required", "请求需要明确长度")),
    };
    if !(1..=10).contains(&length.len()) || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::new(400, "invalid_length", "请求长度错误"));
    }
    let count: usize = length.parse().map_err(|_| ApiError::new(400, "invalid_length", "请求长度错误"))?;
    if !(1..=MAX_JSON_BYTES).contains(&count) {
        return Err(ApiError::new(413, "body_limit", "请求内容超出长度范围"));
    }
    while buf.len() < count {
        match read_more(stream, &mut buf, READ_TIMEOUT).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(()) => return Err(ApiError::new(408, "request_timeout", "请求已超时")),
        }
    }
    if buf.len() < count {
        return Err(ApiError::new(400, "short_body", "请求内容长度错误"));
    }
    let raw = &buf[..count];
    parse_strict(raw).map_err(|_| ApiError::new(400, "invalid_json", "请求应为有效UTF-8 JSON对象"))
}

async fn send_reply(stream: &mut TcpStream, status: u16, body: &Value, head_only: bool) {
    let bytes = response_bytes(status, body, head_only);
    let _ = stream.write_all(&bytes).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_conn(mut stream: TcpStream, peer_ok: bool, allow_remote: bool, api: Arc<AccountApi>, port: u16) {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let head_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            send_reply(&mut stream, 400, &invalid_request().body(), false).await;
            return;
        }
        match read_more(&mut stream, &mut buf, READ_TIMEOUT).await {
            Ok(0) => {
                if buf.is_empty() {
                    return;
                }
                send_reply(&mut stream, 400, &invalid_request().body(), false).await;
                return;
            }
            Ok(_) => {}
            Err(()) => {
                send_reply(&mut stream, 408, &ApiError::new(408, "request_timeout", "请求已超时").body(), false).await;
                return;
            }
        }
    }
    let mut parsed = match parse_head(&buf[..head_end]) {
        Ok(p) => p,
        Err(e) => {
            send_reply(&mut stream, e.status, &e.body(), false).await;
            return;
        }
    };
    parsed.leftover = buf[head_end + 4..].to_vec();
    let head_only = parsed.method == "HEAD";
    let outcome: Result<(u16, Value), ApiError> = async {
        guard(&parsed, &api, port, peer_ok, allow_remote)?;
        if parsed.method == "GET" && parsed.path == "/v1/health" {
            if let Some(cl) = parsed.headers.get("Content-Length") {
                if cl != "0" {
                    return Err(ApiError::new(400, "unexpected_body", "该接口无需请求内容"));
                }
            }
            return Ok((200, json!({"ok": true, "protocol": 1})));
        }
        if parsed.method != "POST" {
            return Err(ApiError::new(405, "method_required", "该接口需要POST请求"));
        }
        let status = match parsed.path.as_str() {
            "/v1/register" => 201u16,
            "/v1/login" => 200,
            "/v1/consume" => 200,
            _ => return Err(ApiError::new(404, "unknown_route", "请求接口不存在")),
        };
        let leftover = std::mem::take(&mut parsed.leftover);
        let body = read_body(&mut stream, &parsed, leftover).await?;
        let path = parsed.path.clone();
        let api2 = api.clone();
        let result = tokio::task::spawn_blocking(move || match path.as_str() {
            "/v1/register" => api2.register(&body),
            "/v1/login" => api2.login(&body),
            _ => api2.consume(&body),
        })
        .await;
        let (code, value) = result.map_err(|_| ApiError::new(500, "service_error", "账户服务处理失败"))??;
        let _ = status;
        Ok((code, value))
    }
    .await;
    match outcome {
        Ok((status, value)) => send_reply(&mut stream, status, &value, head_only).await,
        Err(e) => send_reply(&mut stream, e.status, &e.body(), head_only).await,
    }
}

pub struct AccountHttp {
    listener: TcpListener,
    port: u16,
    api: Arc<AccountApi>,
    allow_remote: bool,
}

impl AccountHttp {
    /// 仅绑定回环（登录器子进程/同机模式，与 oracle 行为一致）。
    pub async fn bind(port: u16, api: Arc<AccountApi>) -> std::io::Result<Self> {
        Self::bind_on("127.0.0.1", port, false, api).await
    }

    /// 指定绑定地址；`allow_remote` 为真时接受非回环请求（仍需 X-NZ-Launcher-Token）。
    pub async fn bind_on(host: &str, port: u16, allow_remote: bool, api: Arc<AccountApi>) -> std::io::Result<Self> {
        let bind_host = if host.is_empty() { "127.0.0.1" } else { host };
        let listener = TcpListener::bind((bind_host, port)).await?;
        let local = listener.local_addr()?;
        Ok(Self { listener, port: local.port(), api, allow_remote })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// 运行至 `stop` 置真；退出时关闭票据并撤销其会话（对齐 `AccountAPI.close`）。
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        let permits = Arc::new(tokio::sync::Semaphore::new(MAX_WORKERS));
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = async {
                    while !*stop.borrow_and_update() {
                        if stop.changed().await.is_err() {
                            break;
                        }
                    }
                } => break,
                _ = ticker.tick() => {
                    let api = self.api.clone();
                    let _ = tokio::task::spawn_blocking(move || api.prune()).await;
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, addr)) => {
                            let permit = match permits.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => {
                                    drop(stream);
                                    continue;
                                }
                            };
                            let api = self.api.clone();
                            let port = self.port;
                            let allow_remote = self.allow_remote;
                            let peer_ok = allow_remote || is_loopback(&addr);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = stream.set_nodelay(true);
                                handle_conn(stream, peer_ok, allow_remote, api, port).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
        let api = self.api.clone();
        let _ = tokio::task::spawn_blocking(move || api.close()).await;
    }
}

fn is_loopback(addr: &SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(v4) => *v4.ip() == std::net::Ipv4Addr::LOCALHOST,
        SocketAddr::V6(v6) => v6.ip().is_loopback(),
    }
}

/// 对齐 `main()` 的启动引导：stdin 一行（≤2048 字节，必须以 `\n` 结尾，可带 UTF-8 BOM），
/// 严格 JSON `{"launcher_token":"<64 hex>"}`。
pub fn parse_bootstrap(raw: &[u8]) -> Result<String, String> {
    if raw.len() > 2048 || !raw.ends_with(b"\n") {
        return Err("invalid bootstrap".into());
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let doc = parse_strict(body).map_err(|_| "invalid bootstrap".to_string())?;
    let obj = doc.as_object().ok_or("invalid bootstrap")?;
    if obj.len() != 1 || !obj.contains_key("launcher_token") {
        return Err("invalid bootstrap".into());
    }
    let token = obj.get("launcher_token").and_then(Value::as_str).ok_or("invalid bootstrap")?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid capability".into());
    }
    Ok(token.to_string())
}

pub fn ready_line(port: u16) -> String {
    dumps_ascii(&json!({"event": "NZ_ACCOUNT_API_READY", "port": port, "protocol": 1}))
}
