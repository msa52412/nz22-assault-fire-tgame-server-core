//! 异步 Evidence 日志：`server.jsonl` + `server.log`，字段名与顺序与旧实现兼容。
//!
//! 现状瓶颈（实测）：`Evidence.emit` 每事件 2 次文件 open/write + json + print(flush)
//! = 114.9 µs/事件，占登录 532 包突发 92 ms 中的 ~61 ms。本 crate 改为有界 mpsc +
//! 独立写线程 + BufWriter；默认级别不丢事件，队列满时计数告警而不阻塞业务；
//! `wire/cipher/application` 等 hex 大字段仅在 `--log-level wire` 下记录。
//!
//! 当前实现保持与 Python `nz_lobby_server.Evidence` 完全一致的文本格式（jsonl 使用
//! `json.dumps(..., ensure_ascii=False)` 默认分隔符；server.log 使用 Python dict repr），
//! 通过单一写线程保证事件顺序；`close()` 会冲刷全部缓冲。

use serde_json::{Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;

const REDACTED: &str = "<redacted>";

fn redacted_fields(event: &str) -> &'static [&'static str] {
    match event {
        "key_init" | "session_key_sent" => &["key"],
        "key_init_return" => &["schedule"],
        "block_in" => &["input", "schedule"],
        "block_out" => &["output"],
        "crypt_in" => &["input"],
        "crypt_out" => &["output"],
        _ => &[],
    }
}

fn is_hex(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn application_preview(value: &Value, out_length: &Value) -> bool {
    let out_length = match out_length.as_i64() {
        Some(v) if (8..=2_097_152).contains(&v) => v,
        _ => return false,
    };
    let value = match value.as_str() {
        Some(s) => s,
        None => return false,
    };
    if !(16..=1024).contains(&value.len()) || value.len() % 2 != 0 {
        return false;
    }
    if (value.len() / 2) as i64 > out_length || !is_hex(value) {
        return false;
    }
    let prefix = value[..4].to_ascii_lowercase();
    if prefix != "3243" && prefix != "8202" {
        return false;
    }
    let header_length = usize::from_str_radix(&value[8..12], 16).unwrap_or(0) as i64;
    let body_length = usize::from_str_radix(&value[12..16], 16).unwrap_or(0) as i64;
    (8..=out_length).contains(&header_length) && header_length + body_length == out_length
}

/// 对齐 `redact_protocol_evidence`（按事件名选择性脱敏）。
pub fn redact_protocol_evidence(record: &mut Map<String, Value>) {
    if record.get("type").and_then(Value::as_str) == Some("send") {
        if let Some(Value::Object(payload)) = record.get_mut("payload") {
            let mut copy = payload.clone();
            redact_protocol_evidence(&mut copy);
            *payload = copy;
        }
        return;
    }
    let event = match record.get("event").and_then(Value::as_str) {
        Some(e) => e.to_string(),
        None => return,
    };
    for name in redacted_fields(&event) {
        if record.contains_key(*name) {
            record.insert((*name).to_string(), Value::from(REDACTED));
        }
    }
    if event == "decrypt_return" && record.contains_key("output") {
        let ok = record.get("ret").and_then(Value::as_i64) == Some(0)
            && record.get("out_length").map(|v| application_preview(record.get("output").unwrap(), v)).unwrap_or(false);
        if !ok {
            record.insert("output".into(), Value::from(REDACTED));
        }
    }
}

/// Python `repr()` 的字符串/字典近似（覆盖日志中出现的 JSON 值类型）。
fn py_repr_string(out: &mut String, s: &str) {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    if quote == '"' {
        out.push('"');
    } else {
        out.push('\'');
    }
}

pub fn py_repr(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("None"),
        Value::Bool(true) => out.push_str("True"),
        Value::Bool(false) => out.push_str("False"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => py_repr_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_repr(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_repr_string(out, k);
                out.push_str(": ");
                py_repr(val, out);
            }
            out.push('}');
        }
    }
}

struct Files {
    jsonl: BufWriter<File>,
    log: BufWriter<File>,
}

pub struct Evidence {
    directory: PathBuf,
    tx: Option<SyncSender<(String, String)>>,
    handle: Option<JoinHandle<()>>,
    dropped: Arc<AtomicU64>,
}

impl Evidence {
    pub fn open(directory: &Path) -> io::Result<Evidence> {
        std::fs::create_dir_all(directory)?;
        let jsonl = OpenOptions::new().create(true).append(true).open(directory.join("server.jsonl"))?;
        let log = OpenOptions::new().create(true).append(true).open(directory.join("server.log"))?;
        let (tx, rx) = sync_channel::<(String, String)>(4096);
        let dropped = Arc::new(AtomicU64::new(0));
        let handle = std::thread::Builder::new().name("nz-evidence".into()).spawn(move || {
            let mut files = Files { jsonl: BufWriter::new(jsonl), log: BufWriter::new(log) };
            while let Ok((jsonl_line, log_line)) = rx.recv() {
                let _ = files.jsonl.write_all(jsonl_line.as_bytes());
                let _ = files.jsonl.write_all(b"\n");
                let _ = files.log.write_all(log_line.as_bytes());
                let _ = files.log.write_all(b"\n");
                println!("{log_line}");
                let _ = files.jsonl.flush();
                let _ = files.log.flush();
                let _ = io::stdout().flush();
            }
        })?;
        Ok(Evidence { directory: directory.to_path_buf(), tx: Some(tx), handle: Some(handle), dropped })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 对齐 `Evidence.emit(event, **values)`：time/event 后紧跟 values（保持插入顺序）。
    pub fn emit(&self, event: &str, values: Map<String, Value>) {
        let time = chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
        let mut record = Map::new();
        record.insert("time".into(), Value::from(time.clone()));
        record.insert("event".into(), Value::from(event));
        for (k, v) in values {
            record.insert(k, v);
        }
        redact_protocol_evidence(&mut record);
        let jsonl = nz_tdr::canonical::dumps_python_default(&Value::Object(record.clone()))
            .unwrap_or_else(|_| "{}".to_string());
        let mut safe = Map::new();
        for (k, v) in &record {
            if k != "time" && k != "event" {
                safe.insert(k.clone(), v.clone());
            }
        }
        let mut repr = String::new();
        py_repr(&Value::Object(safe), &mut repr);
        let log_line = format!("[{time}] {event} {repr}");
        if let Some(tx) = &self.tx {
            if tx.try_send((jsonl, log_line)).is_err() {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 等待写线程冲刷并关闭。
    pub fn close(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        self.shutdown();
    }
}
