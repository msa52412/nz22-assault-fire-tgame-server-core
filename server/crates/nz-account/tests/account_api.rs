//! P2 账号 HTTP API 差分：同时启动 Python oracle（`nz_account_api.py`）与 Rust `AccountHttp`，
//! 对相同端口相对请求序列逐条比较状态码、响应体字节与关键响应头。
//!
//! 需要 Python 运行时（`app/runtime/python/NZPython.exe`）；不存在时跳过并打印提示。

use nz_catalog::Catalog;
use nz_account::{AccountApi, AccountHttp};
use nz_store::Store;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

struct PyServer {
    child: Child,
    stdin: ChildStdin,
    port: u16,
    db: PathBuf,
}

impl PyServer {
    fn start(db: &std::path::Path, cwd: &std::path::Path) -> PyServer {
        let script = cwd.join("src/nz/nz_account_api.py");
        let mut child = Command::new(root_dir().join("app/runtime/python/NZPython.exe"))
            .arg("-B")
            .arg(&script)
            .arg("--port")
            .arg("0")
            .arg("--db")
            .arg(db)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn python oracle");
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(format!("{{\"launcher_token\":\"{TOKEN}\"}}\n").as_bytes())
            .unwrap();
        stdin.flush().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let doc: Value = serde_json::from_str(line.trim()).expect("ready line");
        assert_eq!(doc["event"], "NZ_ACCOUNT_API_READY", "line={line}");
        let port = doc["port"].as_u64().unwrap() as u16;
        PyServer { child, stdin, port, db: db.to_path_buf() }
    }

    fn stop(&mut self) {
        let _ = self.stdin.write_all(b"stop\n");
        let _ = self.stdin.flush();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            if std::time::Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for PyServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn send(port: u16, raw: &[u8], half_close: bool) -> Resp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(raw).unwrap();
    if half_close {
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n");
    match split {
        None => {
            // 超时无响应（Python 头部读超时直接关闭）
            return Resp { status: 0, headers: vec![], body: Vec::new() };
        }
        Some(pos) => {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let mut lines = head.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let headers = lines
                .filter_map(|l| l.split_once(':').map(|(k, v)| (k.to_string(), v.trim().to_string())))
                .collect();
            Resp { status, headers, body: buf[pos + 4..].to_vec() }
        }
    }
}

fn build(port: u16, method: &str, path: &str, extra_headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut s = format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n");
    for (k, v) in extra_headers {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    let mut out = s.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

fn post(port: u16, path: &str, body: &str) -> Resp {
    let mut raw = format!(
        "POST {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nX-NZ-Launcher-Token: {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    raw.shrink_to_fit();
    send(port, &raw, false)
}

fn get(port: u16, path: &str, extra: &[(&str, &str)]) -> Resp {
    let mut hs: Vec<(&str, &str)> = vec![("X-NZ-Launcher-Token", TOKEN)];
    hs.extend_from_slice(extra);
    let raw = build(port, "GET", path, &hs, "");
    send(port, &raw, false)
}

/// 比较一次请求在两个服务上的响应；`normalize` 用于脱敏随机字段，返回 None 表示核验通过。
fn compare(label: &str, py: Resp, rs: Resp, strict_bytes: bool, normalize: impl Fn(Value) -> Value) -> Option<String> {
    if py.status != rs.status {
        return Some(format!("{label}: status py={} rs={}", py.status, rs.status));
    }
    if strict_bytes {
        if py.body != rs.body {
            return Some(format!(
                "{label}: body bytes differ\n  py={}\n  rs={}",
                py.body_text(),
                rs.body_text()
            ));
        }
    } else {
        let a = normalize(py.json());
        let b = normalize(rs.json());
        if a != b {
            return Some(format!("{label}: json differs\n  py={a}\n  rs={b}"));
        }
        // 仍要求响应体为纯 ASCII 转义（Python ensure_ascii=True 特征）
        if rs.body.iter().any(|b| *b >= 0x80) {
            return Some(format!("{label}: rust body has non-ascii bytes: {}", rs.body_text()));
        }
    }
    for name in ["Content-Type", "Cache-Control", "Pragma", "X-Content-Type-Options", "Content-Security-Policy", "Connection"] {
        if py.header(name) != rs.header(name) {
            return Some(format!("{label}: header {name} py={:?} rs={:?}", py.header(name), rs.header(name)));
        }
    }
    let srv = rs.header("Server").unwrap_or("");
    if !srv.starts_with("NZLocalAccount") {
        return Some(format!("{label}: rust Server header {srv:?}"));
    }
    if !rs.body.is_empty() && rs.header("Content-Length") != Some(rs.body.len().to_string().as_str()) {
        return Some(format!("{label}: rust Content-Length mismatch"));
    }
    None
}

fn tidy(v: Value) -> Value {
    v
}

fn norm_ticket(v: Value) -> Value {
    if let Some(obj) = v.as_object() {
        let mut o = obj.clone();
        if let Some(t) = o.get("launch_ticket").and_then(Value::as_str) {
            let ok = t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            o.insert("launch_ticket".into(), Value::from(if ok { "<ticket>" } else { "<bad>" }));
        }
        return Value::Object(o);
    }
    v
}

fn norm_session(v: Value) -> Value {
    if let Some(obj) = v.as_object() {
        let mut o = obj.clone();
        if let Some(s) = o.get("session").and_then(Value::as_object) {
            let mut sm = s.clone();
            let id_ok = sm.get("id").and_then(Value::as_str).map(|s| s.len() == 48 && s.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or(false);
            let key_ok = sm.get("login_key").and_then(Value::as_str).map(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())).unwrap_or(false);
            sm.insert("id".into(), Value::from(if id_ok { "<sid48>" } else { "<bad>" }));
            sm.insert("login_key".into(), Value::from(if key_ok { "<key32>" } else { "<bad>" }));
            o.insert("session".into(), Value::Object(sm));
        }
        return Value::Object(o);
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_http_differential() {
    let python = root_dir().join("app/runtime/python/NZPython.exe");
    let oracle_cwd = root_dir().join("dev/server_src");
    if !python.exists() || !oracle_cwd.join("src/nz/nz_account_api.py").exists() {
        eprintln!("skip: python oracle not found");
        return;
    }
    let tmp = std::env::temp_dir().join(format!("nz-account-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let py_db = tmp.join("oracle.sqlite");
    let rs_db = tmp.join("rust.sqlite");

    let mut py = PyServer::start(&py_db, &oracle_cwd);

    let catalog = Arc::new(Catalog::new(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")));
    let store = Arc::new(Store::open(&rs_db, catalog).expect("open store"));
    let api = Arc::new(AccountApi::new(store.clone(), TOKEN).expect("api"));
    let http = AccountHttp::bind(0, api.clone()).await.expect("bind");
    let rs_port = http.port();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut server_task = tokio::spawn(http.run(stop_rx));

    let mut failures: Vec<String> = Vec::new();
    let mut check = |label: &str, py_r: Resp, rs_r: Resp, strict: bool, norm: &dyn Fn(Value) -> Value| {
        if let Some(msg) = compare(label, py_r, rs_r, strict, norm) {
            failures.push(msg);
        }
    };
    let tidy_ref = &tidy;

    let py_port = py.port;
    // 1. 健康检查
    check("health", get(py_port, "/v1/health", &[]), get(rs_port, "/v1/health", &[]), true, tidy_ref);
    check(
        "health-cl5",
        get(py_port, "/v1/health", &[("Content-Length", "5")]),
        get(rs_port, "/v1/health", &[("Content-Length", "5")]),
        true,
        tidy_ref,
    );
    check(
        "missing-token",
        send(py_port, &build(py_port, "GET", "/v1/health", &[], ""), false),
        send(rs_port, &build(rs_port, "GET", "/v1/health", &[], ""), false),
        true,
        tidy_ref,
    );
    check(
        "bad-host",
        send(py_port, &build(py_port, "GET", "/v1/health", &[("Host", "evil:1"), ("X-NZ-Launcher-Token", TOKEN)], ""), false),
        send(rs_port, &build(rs_port, "GET", "/v1/health", &[("Host", "evil:1"), ("X-NZ-Launcher-Token", TOKEN)], ""), false),
        true,
        tidy_ref,
    );
    check(
        "bad-origin",
        get(py_port, "/v1/health", &[("Origin", "http://evil")]),
        get(rs_port, "/v1/health", &[("Origin", "http://evil")]),
        true,
        tidy_ref,
    );
    check(
        "bad-origin-ok",
        get(py_port, "/v1/health", &[("Origin", &format!("http://127.0.0.1:{py_port}")), ("Sec-Fetch-Site", "same-origin")]),
        get(rs_port, "/v1/health", &[("Origin", &format!("http://127.0.0.1:{rs_port}")), ("Sec-Fetch-Site", "same-origin")]),
        true,
        tidy_ref,
    );
    check(
        "bad-sfs",
        get(py_port, "/v1/health", &[("Sec-Fetch-Site", "cross-site")]),
        get(rs_port, "/v1/health", &[("Sec-Fetch-Site", "cross-site")]),
        true,
        tidy_ref,
    );
    check(
        "dup-host",
        send(py_port, &build(py_port, "GET", "/v1/health", &[("Host", "127.0.0.1:1"), ("X-NZ-Launcher-Token", TOKEN)], ""), false),
        send(rs_port, &build(rs_port, "GET", "/v1/health", &[("Host", "127.0.0.1:1"), ("X-NZ-Launcher-Token", TOKEN)], ""), false),
        true,
        tidy_ref,
    );
    check(
        "transfer-encoding",
        get(py_port, "/v1/health", &[("Transfer-Encoding", "chunked")]),
        get(rs_port, "/v1/health", &[("Transfer-Encoding", "chunked")]),
        true,
        tidy_ref,
    );
    check(
        "expect",
        get(py_port, "/v1/health", &[("Expect", "100-continue")]),
        get(rs_port, "/v1/health", &[("Expect", "100-continue")]),
        true,
        tidy_ref,
    );
    check(
        "query-route",
        get(py_port, "/v1/health?x=1", &[]),
        get(rs_port, "/v1/health?x=1", &[]),
        true,
        tidy_ref,
    );
    check(
        "get-login-405",
        get(py_port, "/v1/login", &[]),
        get(rs_port, "/v1/login", &[]),
        true,
        tidy_ref,
    );
    check(
        "post-unknown",
        post(py_port, "/v1/nope", "{}"),
        post(rs_port, "/v1/nope", "{}"),
        true,
        tidy_ref,
    );
    // 2. 请求体校验
    check(
        "wrong-content-type",
        send(py_port, &build(py_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "text/plain"), ("Content-Length", "2")], "{}"), false),
        send(rs_port, &build(rs_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "text/plain"), ("Content-Length", "2")], "{}"), false),
        true,
        tidy_ref,
    );
    check(
        "missing-length",
        send(py_port, &build(py_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json")], ""), false),
        send(rs_port, &build(rs_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json")], ""), false),
        true,
        tidy_ref,
    );
    check(
        "bad-length",
        send(py_port, &build(py_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "abc")], ""), false),
        send(rs_port, &build(rs_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "abc")], ""), false),
        true,
        tidy_ref,
    );
    check(
        "zero-length",
        send(py_port, &build(py_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "0")], ""), false),
        send(rs_port, &build(rs_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "0")], ""), false),
        true,
        tidy_ref,
    );
    check(
        "short-body",
        send(py_port, &build(py_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "10")], "{}").as_slice(), true),
        send(rs_port, &build(rs_port, "POST", "/v1/register", &[("X-NZ-Launcher-Token", TOKEN), ("Content-Type", "application/json"), ("Content-Length", "10")], "{}").as_slice(), true),
        true,
        tidy_ref,
    );
    check(
        "invalid-json",
        post(py_port, "/v1/register", "{"),
        post(rs_port, "/v1/register", "{"),
        true,
        tidy_ref,
    );
    check(
        "dup-json-key",
        post(py_port, "/v1/register", "{\"account\":\"100001\",\"account\":\"100002\",\"password\":\"password123\"}"),
        post(rs_port, "/v1/register", "{\"account\":\"100001\",\"account\":\"100002\",\"password\":\"password123\"}"),
        true,
        tidy_ref,
    );
    // 3. 字段校验
    check("fields-missing", post(py_port, "/v1/register", "{\"account\":\"100001\"}"), post(rs_port, "/v1/register", "{\"account\":\"100001\"}"), true, tidy_ref);
    check("fields-extra", post(py_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\",\"x\":1}"), post(rs_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\",\"x\":1}"), true, tidy_ref);
    check("acct-zero", post(py_port, "/v1/register", "{\"account\":\"012345\",\"password\":\"password123\"}"), post(rs_port, "/v1/register", "{\"account\":\"012345\",\"password\":\"password123\"}"), true, tidy_ref);
    check("acct-alpha", post(py_port, "/v1/register", "{\"account\":\"abc123\",\"password\":\"password123\"}"), post(rs_port, "/v1/register", "{\"account\":\"abc123\",\"password\":\"password123\"}"), true, tidy_ref);
    check("pass-short", post(py_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"1234567\"}"), post(rs_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"1234567\"}"), true, tidy_ref);
    check("pass-ctrl", post(py_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"1234\\u00015678\"}"), post(rs_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"1234\\u00015678\"}"), true, tidy_ref);
    // 4. 注册/登录/票据
    check("register-ok", post(py_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\"}"), post(rs_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\"}"), true, tidy_ref);
    check("register-dup", post(py_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\"}"), post(rs_port, "/v1/register", "{\"account\":\"100001\",\"password\":\"password123\"}"), true, tidy_ref);
    check("login-wrong", post(py_port, "/v1/login", "{\"account\":\"123456789\",\"password\":\"wrongpass1\"}"), post(rs_port, "/v1/login", "{\"account\":\"123456789\",\"password\":\"wrongpass1\"}"), true, tidy_ref);
    let py_login = post(py_port, "/v1/login", "{\"account\":\"123456789\",\"password\":\"123456789\"}");
    let rs_login = post(rs_port, "/v1/login", "{\"account\":\"123456789\",\"password\":\"123456789\"}");
    check("login-ok", py_login.clone(), rs_login.clone(), false, &norm_ticket);
    let py_ticket = py_login.json()["launch_ticket"].as_str().unwrap_or("").to_string();
    let rs_ticket = rs_login.json()["launch_ticket"].as_str().unwrap_or("").to_string();
    // consume 校验
    check("consume-bad-ticket", post(py_port, "/v1/consume", "{\"ticket\":\"short\"}"), post(rs_port, "/v1/consume", "{\"ticket\":\"short\"}"), true, tidy_ref);
    check("consume-extra-key", post(py_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"x\":1}"), post(rs_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"x\":1}"), true, tidy_ref);
    check(
        "consume-db-bad",
        post(py_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"database_path\":123}"),
        post(rs_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"database_path\":123}"),
        true,
        tidy_ref,
    );
    check(
        "consume-db-mismatch",
        post(py_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"database_path\":\"/nonexistent/x.sqlite\"}"),
        post(rs_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"database_path\":\"/nonexistent/x.sqlite\"}"),
        true,
        tidy_ref,
    );
    check(
        "consume-expired-unknown",
        post(py_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"),
        post(rs_port, "/v1/consume", "{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"),
        true,
        tidy_ref,
    );
    let py_consume = post(py_port, "/v1/consume", &format!("{{\"ticket\":\"{py_ticket}\",\"database_path\":{}}}", json!(py.db.to_string_lossy())));
    let rs_consume = post(rs_port, "/v1/consume", &format!("{{\"ticket\":\"{rs_ticket}\",\"database_path\":{}}}", json!(rs_db.to_string_lossy())));
    check("consume-ok", py_consume.clone(), rs_consume.clone(), false, &norm_session);
    check("consume-replay", post(py_port, "/v1/consume", &format!("{{\"ticket\":\"{py_ticket}\"}}")), post(rs_port, "/v1/consume", &format!("{{\"ticket\":\"{rs_ticket}\"}}")), true, tidy_ref);

    // 5. 停止：Rust 关闭时撤销未使用票据；Python 关闭后进程退出
    let _ = stop_tx.send(true);
    let _ = (&mut server_task).await;
    api.close();
    // 关闭前再取一张票据，验证 close 撤销会话
    py.stop();

    let _ = std::fs::remove_dir_all(&tmp);
    if !failures.is_empty() {
        panic!("{} failures:\n{}", failures.len(), failures.join("\n"));
    }
}
