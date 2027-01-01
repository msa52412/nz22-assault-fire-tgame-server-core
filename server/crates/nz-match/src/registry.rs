//! 本机对局 DS 登记表（`nz-lobby` 写、`nz22-gateway` 读）。
//!
//! 文件格式（`logs/run22/match_registry.json`）：
//! ```json
//! {"version":1,"matches":{"100001":{"uin":100001,"room_id":1,"match_id":"m-1-...",
//!   "ds_key":"<32hex>","ds_host":"127.0.0.3","ds_port":17779,
//!   "created_at":123.0,"expires_at":456.0}}}
//! ```
//! 所有写入都用「临时文件 + rename」原子替换。

use serde_json::{Map, Value};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// 相对工作目录（`nz22_ctl.py` 以仓库根为 cwd 启动 nl-server / 网关）的默认登记表路径。
pub const DEFAULT_REGISTRY_REL: &str = "logs/run22/match_registry.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRecord {
    pub uin: i64,
    pub room_id: i64,
    pub match_id: String,
    pub ds_key: [u8; 16],
    pub ds_host: String,
    pub ds_port: u16,
    /// 房间 `MatchSettings.MapId` / `ModeId`（battle `entry_progress` 的 map_id/mode_id 来源；缺省 1）。
    pub map_id: i64,
    pub mode_id: i64,
    /// 该局成员数（battle `entry_progress.native_expected` 来源；缺省 1）。
    pub members: i64,
    pub created_at_secs: i64,
    pub expires_at_secs: i64,
}

pub fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hex_key(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

impl MatchRecord {
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("uin".into(), Value::from(self.uin));
        m.insert("room_id".into(), Value::from(self.room_id));
        m.insert("match_id".into(), Value::from(self.match_id.clone()));
        m.insert("ds_key".into(), Value::from(hex_lower(&self.ds_key)));
        m.insert("ds_host".into(), Value::from(self.ds_host.clone()));
        m.insert("ds_port".into(), Value::from(self.ds_port));
        m.insert("map_id".into(), Value::from(self.map_id));
        m.insert("mode_id".into(), Value::from(self.mode_id));
        m.insert("members".into(), Value::from(self.members));
        m.insert("created_at".into(), Value::from(self.created_at_secs));
        m.insert("expires_at".into(), Value::from(self.expires_at_secs));
        Value::Object(m)
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let uin = v.get("uin")?.as_i64()?;
        let key = hex_key(v.get("ds_key")?.as_str()?)?;
        Some(Self {
            uin,
            room_id: v.get("room_id").and_then(Value::as_i64).unwrap_or(0),
            match_id: v.get("match_id").and_then(Value::as_str).unwrap_or("").to_string(),
            ds_key: key,
            ds_host: v.get("ds_host").and_then(Value::as_str).unwrap_or("127.0.0.3").to_string(),
            ds_port: v.get("ds_port").and_then(Value::as_u64).unwrap_or(17779) as u16,
            map_id: v.get("map_id").and_then(Value::as_i64).unwrap_or(1),
            mode_id: v.get("mode_id").and_then(Value::as_i64).unwrap_or(1),
            members: v.get("members").and_then(Value::as_i64).unwrap_or(1),
            created_at_secs: v.get("created_at").and_then(Value::as_i64).unwrap_or(0),
            expires_at_secs: v.get("expires_at").and_then(Value::as_i64).unwrap_or(i64::MAX),
        })
    }
}

fn read_matches(path: &Path) -> Map<String, Value> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Map::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return Map::new();
    };
    doc.get("matches").and_then(Value::as_object).cloned().unwrap_or_default()
}

fn write_matches(path: &Path, matches: Map<String, Value>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut doc = Map::new();
    doc.insert("version".into(), Value::from(1));
    doc.insert("matches".into(), Value::Object(matches));
    let text = serde_json::to_string_pretty(&Value::Object(doc)).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, path)
}

/// 写入/覆盖该 uin 的对局记录（顺带清理已过期条目）。
pub fn publish(path: &Path, rec: &MatchRecord) -> io::Result<()> {
    let now = now_secs() as i64;
    let mut matches = read_matches(path);
    matches.retain(|_, v| v.get("expires_at").and_then(Value::as_i64).unwrap_or(i64::MAX) > now);
    matches.insert(rec.uin.to_string(), rec.to_json());
    write_matches(path, matches)
}

/// 删除该 uin 的对局记录（对局结束/退出时调用）。
pub fn remove(path: &Path, uin: i64) -> io::Result<()> {
    let mut matches = read_matches(path);
    if matches.remove(&uin.to_string()).is_none() {
        return Ok(());
    }
    write_matches(path, matches)
}

/// 按 uin 查当前有效对局记录（过期视为不存在）。
pub fn lookup(path: &Path, uin: i64) -> Option<MatchRecord> {
    let matches = read_matches(path);
    let rec = MatchRecord::from_json(matches.get(&uin.to_string())?)?;
    if rec.expires_at_secs <= now_secs() as i64 {
        return None;
    }
    Some(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("nz-match-registry-{}-{}-{tag}.json", std::process::id(), now_secs() as u64))
    }

    #[test]
    fn publish_lookup_remove_roundtrip() {
        let path = tmp_path("roundtrip");
        let rec = MatchRecord {
            uin: 100001,
            room_id: 7,
            match_id: "m-7-1".into(),
            ds_key: [0xab; 16],
            ds_host: "127.0.0.3".into(),
            ds_port: 17779,
            map_id: 412,
            mode_id: 1001,
            members: 1,
            created_at_secs: 100,
            expires_at_secs: now_secs() as i64 + 3600,
        };
        publish(&path, &rec).unwrap();
        assert_eq!(lookup(&path, 100001), Some(rec));
        assert_eq!(lookup(&path, 100002), None);
        remove(&path, 100001).unwrap();
        assert_eq!(lookup(&path, 100001), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn expired_record_is_ignored() {
        let path = tmp_path("expired");
        let rec = MatchRecord {
            uin: 5,
            room_id: 1,
            match_id: "m".into(),
            ds_key: [1; 16],
            ds_host: "127.0.0.3".into(),
            ds_port: 17779,
            map_id: 412,
            mode_id: 1001,
            members: 1,
            created_at_secs: 1,
            expires_at_secs: now_secs() as i64 - 1,
        };
        publish(&path, &rec).unwrap();
        assert_eq!(lookup(&path, 5), None);
        let _ = std::fs::remove_file(&path);
    }
}
