//! 大厅双端口监听（GEO/Zone）与连接任务管理，对齐 `nz_lobby_server.main` 与 `serve_connection`。

use crate::{connection::LobbyConnection, connection::LobbyOptions};
use nz_evidence::Evidence;
use nz_store::Store;
use serde_json::{Map, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub struct LobbyServer {
    pub geo_port: u16,
    pub zone_port: u16,
    pub control_port: Option<u16>,
    stop_tx: watch::Sender<bool>,
    join: tokio::task::JoinHandle<Value>,
}

impl LobbyServer {
    /// 请求停止并等待 accept 循环结束；返回 `workers_total`/`workers_alive`。
    pub async fn shutdown(self) -> Value {
        let _ = self.stop_tx.send(true);
        self.join.await.unwrap_or(Value::Null)
    }

    pub fn stop_handle(&self) -> watch::Sender<bool> {
        self.stop_tx.clone()
    }
}

pub struct LobbyStart {
    pub evidence: Arc<Evidence>,
    pub store: Option<Arc<Store>>,
    pub session_id: Option<String>,
    pub geo_port: u16,
    pub zone_port: u16,
    pub bind_host: String,
    pub advertise_host: String,
    /// 第二实例（主机账号）专用 GEO 通告：`(uin, host)`。
    pub host_advertise: Option<(i64, String)>,
    pub room_probe: bool,
    pub emit_role_type: bool,
    pub client_root: Option<std::path::PathBuf>,
    /// 远端开局意图控制通道端口（`Some(0)` 取临时端口；`None` 关闭）。
    pub control_port: Option<u16>,
    /// 房间编解码器：21 用 `RoomCodec::embedded_21()`，22 用 `RoomCodec::embedded_22()`。
    pub room_codec: &'static nz_tdr::room::RoomCodec,
    /// 22 TPDU 握手：连接起始读取网关预置登录密钥 `NZ22KEY1 + key16 + uin4`。
    pub proto22: bool,
    /// 对局 DS 登记表路径（`nz-lobby` 写、`nz22-gateway` 读）；`None`=不启用。
    pub match_registry: Option<std::path::PathBuf>,
    /// 主机地图加载器（StartMatch 前调用；由 Rust 主机监督器提供）。
    pub host_map_loader: Option<crate::rooms::HostMapLoader>,
}

pub async fn start(start: LobbyStart) -> std::io::Result<LobbyServer> {
    let bind_host = if start.bind_host.is_empty() { "127.0.0.1".to_string() } else { start.bind_host.clone() };
    let advertise_host = if start.advertise_host.is_empty() { "127.0.0.1".to_string() } else { start.advertise_host.clone() };
    let geo = TcpListener::bind((bind_host.as_str(), start.geo_port)).await?;
    let zone = TcpListener::bind((bind_host.as_str(), start.zone_port)).await?;
    let geo_port = geo.local_addr()?.port();
    let zone_port = zone.local_addr()?.port();
    let evidence = start.evidence.clone();
    let intents = crate::intent::TravelIntents::new();
    let control = match start.control_port {
        Some(port) => Some(TcpListener::bind((bind_host.as_str(), port)).await?),
        None => None,
    };
    let control_port = match &control {
        Some(listener) => Some(listener.local_addr()?.port()),
        None => None,
    };
    let mut ready = Map::new();
    ready.insert("geo_port".into(), Value::from(geo_port));
    ready.insert("zone_port".into(), Value::from(zone_port));
    if let Some(port) = control_port {
        ready.insert("control_port".into(), Value::from(port));
    }
    evidence.emit("ready", ready.clone());
    let ready_text = nz_tdr::canonical::dumps_python_default(&Value::Object(ready)).unwrap_or_default();
    let _ = std::fs::write(evidence.directory().join("server-ready.json"), ready_text);
    let options = Arc::new(LobbyOptions {
        evidence: evidence.clone(),
        store: start.store,
        zone_port,
        advertise_host,
        host_advertise: start.host_advertise,
        client_root: start.client_root,
        intents: intents.clone(),
        room_codec: start.room_codec,
        proto22: start.proto22,
        match_registry: start.match_registry,
        host_map_loader: start.host_map_loader,
        relay_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        rooms: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    if let (Some(listener), Some(port)) = (control, control_port) {
        let control_intents = intents.clone();
        let control_evidence = evidence.clone();
        let control_stop = stop_rx.clone();
        tokio::spawn(async move {
            crate::intent::serve(listener, port, control_intents, control_evidence, control_stop).await;
        });
    }
    let task_stop_tx = stop_tx.clone();
    let workers_total = Arc::new(AtomicU64::new(0));
    let workers_alive = Arc::new(AtomicU64::new(0));
    let session_id = start.session_id;
    let room_probe = start.room_probe;
    let emit_role_type = start.emit_role_type;
    let join = tokio::spawn(async move {
        let mut stop = stop_rx.clone();
        let mut tasks = Vec::new();
        loop {
            let (stream, addr) = {
                let accept_geo = geo.accept();
                let accept_zone = zone.accept();
                tokio::select! {
                    _ = async {
                        while !*stop.borrow_and_update() {
                            if stop.changed().await.is_err() {
                                break;
                            }
                        }
                    } => break,
                    r = accept_geo => match r {
                        Ok((s, a)) => (s, (a, "geo")),
                        Err(_) => { tokio::time::sleep(Duration::from_millis(10)).await; continue; }
                    },
                    r = accept_zone => match r {
                        Ok((s, a)) => (s, (a, "zone")),
                        Err(_) => { tokio::time::sleep(Duration::from_millis(10)).await; continue; }
                    },
                }
            };
            let (addr, kind) = addr;
            let label = format!("{}:{}", kind, addr.port());
            let evidence = options.evidence.clone();
            let options = options.clone();
            let session_id = session_id.clone();
            let stop_rx = task_stop_tx.subscribe();
            let total = workers_total.clone();
            let alive = workers_alive.clone();
            total.fetch_add(1, Ordering::Relaxed);
            alive.fetch_add(1, Ordering::Relaxed);
            let handle = tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let mut conn = match LobbyConnection::new(stream, label.clone(), session_id, room_probe, emit_role_type, options).await {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = match &e {
                            crate::connection::ConnError::Login(m) => m.clone(),
                            other => other.label_error(),
                        };
                        let mut fields = Map::new();
                        fields.insert("connection".into(), Value::from(label));
                        fields.insert("error".into(), Value::from(msg));
                        evidence.emit("local_session_rejected", fields);
                        alive.fetch_sub(1, Ordering::Relaxed);
                        return;
                    }
                };
                match conn.run(stop_rx).await {
                    Ok(()) => {}
                    Err(e) => {
                        conn.emit(
                            "connection_error",
                            vec![("error", Value::from(e.label_error()))],
                        );
                    }
                }
                alive.fetch_sub(1, Ordering::Relaxed);
            });
            tasks.push(handle);
        }
        drop(geo);
        drop(zone);
        // 等待连接任务在停止信号后自行收尾（最多 3 秒，对齐 Python join(timeout=3)）。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while workers_alive.load(Ordering::Relaxed) > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let alive_now = workers_alive.load(Ordering::Relaxed);
        let _ = tasks;
        let mut end = Map::new();
        end.insert("workers_total".into(), Value::from(workers_total.load(Ordering::Relaxed)));
        end.insert("workers_alive".into(), Value::from(alive_now));
        let value = Value::Object(end);
        evidence.emit("server_end", value.as_object().cloned().unwrap_or_default());
        value
    });
    Ok(LobbyServer { geo_port, zone_port, control_port, stop_tx, join })
}

/// 解析 `--session-auth-stdin` 私有会话认证数据（对齐 `nz_private_auth.read_session_auth`）。
pub fn read_session_auth(line: &str) -> Result<String, String> {
    let value: Value = serde_json::from_str(line).map_err(|_| "私有会话认证数据无效".to_string())?;
    let obj = value.as_object().ok_or("私有会话认证数据无效")?;
    let sid = obj.get("session_id").and_then(Value::as_str).ok_or("私有会话认证数据无效")?;
    if sid.is_empty() || sid.len() > 256 {
        return Err("私有会话认证数据无效".into());
    }
    Ok(sid.to_string())
}

#[allow(dead_code)]
fn _addr(_: SocketAddr) {}
