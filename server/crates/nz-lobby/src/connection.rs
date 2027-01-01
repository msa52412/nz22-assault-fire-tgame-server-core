//! 对齐 `nz_lobby_server.Connection`：TPDU 握手、AES 信封、应用分派与登录后快照。
//! Tokio 任务内运行；所有证据事件交给 `nz-evidence::Evidence`。

use crate::local_match::build_start_intent;
use crate::packets::{
    atd_grow_sync_info, balance_notification, channel_respond_host, client_quit_response, currency_respond, geo_respond_host,
    hunting_talent_notification, level_info_response, player_notification, player_prop_attrib_empty_response,
    pvm_skill_info_response, parse_login_request,
    role_type_notification, zone_heartbeat_notification, zone_heartbeat_response, zone_login_response, zone_packet,
    DEFAULT_BALANCE_GP, DEFAULT_BALANCE_POINT, ZONE_MAGIC,
};
use crate::rooms::{RoomSession, COMMANDS as ROOM_COMMANDS};
use nz_domain::inventory::{InventoryItem, ITEMS, ROLE_PARTS};
use nz_evidence::Evidence;
use nz_services::equipment::EquipmentCodec;
use nz_services::events_native;
use nz_services::shop;
use nz_services::warehouse::WarehouseService;
use nz_store::shop::row_json_to_item;
use nz_store::{Store, StoreError};
use nz_tdr::room::RoomCodec;
use nz_wire::{open_envelope, seal, AppPacket, Frame, FrameBuffer, ProtocolError, LOGIN_KEY};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sha2::Digest;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

const REQ_LOGIN: u16 = 40960;
const REQ_HEARTBEAT: u16 = 40964;
const REQ_TP_BALANCE: u16 = 42254;
const REQ_DEFINE: u16 = 41476;
const REQ_SET_DEFINE: u16 = 41474;
const REQ_EQUIP: u16 = 40968;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// 22 客户端上行的纯通知（无应答语义）：静默忽略并单独记事件，不再报 unimplemented。
/// 4688 NTF_NETBARKEY、44961 OCPXLOGIN_REPORTNTF、65282 NTF_ANTIBOTMSG、65283 NTF_CLIENTSTAT、
/// 65284 NTF_CLIENTSETTING、65285 NTF_ANTIBOTCLIVER、65312 NTF_UI_PANEL。
const SILENT_CLIENT_NOTIFICATIONS: [u16; 7] = [4688, 44961, 65282, 65283, 65284, 65285, 65312];
/// 22 独有的预约类查询：C2ZN_GetPreProp(44979)->ZN2C_GetPreProp(44980)、
/// C2ZN_GetPreRecord(44993)->ZN2C_GetPreRecord(44994)；请求体 = Uin u64(BE) + ModeType i32，
/// 空数据响应 = Uin u64(BE) + Count i32(0)（TDR 结构确认，见 docs/22登录后请求与结构静态分析.md）。
const REQ_GET_PRE_PROP: u16 = 44979;
/// 22 独有的年度信息类查询（请求为若干 i32 / Uin+ModeType，无副作用；空响应按 TDR 结构 Count=0）：
/// 44544 ReqYearTalent -> 44545 ResYearTalent（Result i32=33024 + 3 个 i32 计数 + 空列表，共 16B）
/// 44560 ReqYearSEPart -> 44561 ResYearSEPart（Result=33024 + 2 个计数 + 空列表，共 12B）
/// 44996 ReqMissionInfo -> 44997 ResMissionInfo（SeasonMissionCount i32=0，共 4B）
const REQ_YEAR_TALENT: u16 = 44544;
const RES_YEAR_TALENT: u16 = 44545;
const REQ_YEAR_SEPART: u16 = 44560;
const RES_YEAR_SEPART: u16 = 44561;
const REQ_MISSION_INFO: u16 = 44996;
const RES_MISSION_INFO: u16 = 44997;
const RES_GET_PRE_PROP: u16 = 44980;
const REQ_GET_PRE_RECORD: u16 = 44993;
const RES_GET_PRE_RECORD: u16 = 44994;
/// 塔防陷阱成长/研发（TDR proto_c2zn.tdr）：
/// 12800 ReqATDInfo -> 12801 SyncATDInfo；12802 ReqUpgradeATDTrap / 12803 CancelUpgradeATDTrap -> 12801 刷状态。
const REQ_LEVEL_INFO: u16 = 13572;
const REQ_PVM_SKILL_INFO: u16 = 13570;
const REQ_PLAYER_PROP_ATTRIB: u16 = 40993;
const PLAYER_MAX_LEVEL: u32 = 100;
const PLAYER_SKILL_POINT: u32 = 99_999_999;

const REQ_ATD_INFO: u16 = 12800;
const REQ_UPGRADE_ATD_TRAP: u16 = 12802;
const REQ_CANCEL_UPGRADE_ATD_TRAP: u16 = 12803;
const ATD_TECH_POINT: u32 = 99_999_999;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

#[derive(Debug)]
pub enum ConnError {
    Protocol(String),
    ProtocolErr(ProtocolError),
    Login(String),
    Io(String),
    Timeout,
}

impl ConnError {
    pub fn label_error(&self) -> String {
        match self {
            ConnError::Protocol(m) => format!("ProtocolError: {m}"),
            ConnError::ProtocolErr(e) => format!("ProtocolError: {e}"),
            ConnError::Login(m) => format!("LoginError: {m}"),
            ConnError::Io(m) => format!("ConnectionError: {m}"),
            ConnError::Timeout => "TimeoutError: ".to_string(),
        }
    }
}

impl From<ProtocolError> for ConnError {
    fn from(e: ProtocolError) -> Self {
        ConnError::ProtocolErr(e)
    }
}

impl From<StoreError> for ConnError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Login(m) => ConnError::Login(m),
            StoreError::Equipment(eq) => ConnError::Protocol(format!("EquipmentError: {}", eq.message)),
            StoreError::Shop(s) => ConnError::Protocol(format!("ShopError: {}", s.message)),
            StoreError::Events(ev) => ConnError::Protocol(format!("EventsError: {}", ev.message)),
            StoreError::Warehouse(w) => ConnError::Protocol(format!("WarehouseError: {}", w.message)),
            other => ConnError::Protocol(format!("{other}")),
        }
    }
}

fn proto(message: impl Into<String>) -> ConnError {
    ConnError::Protocol(message.into())
}

/// 22 TPDU RELAY（`cmd=6`）续接会话：登录握手完成（CHGSKEY 之后）登记，供客户端对局内
/// `CreateRelayConnnection` 新建的 TCP 连接复用同一会话密钥/ident/账号。
/// 客户端 RELAY 帧：`ext = [method u32][relay_type u32][ident_pos u32][len u32][cipher]`，
/// `cipher = seal(TQQUserIdent{uin u32, ident_pos u32, ident16[16]}, session_key)`；
/// 服务端回 `IDENT(cmd=4)`：`ext = [len i32][seal(1i32 + ident16, session_key)]`。
#[derive(Debug, Clone)]
pub struct RelaySession {
    pub key: [u8; 16],
    pub ident: [u8; 16],
    pub account: Option<String>,
    pub session_id: Option<String>,
    pub updated: Instant,
}

pub struct LobbyOptions {
    pub evidence: Arc<Evidence>,
    pub store: Option<Arc<Store>>,
    pub zone_port: u16,
    pub advertise_host: String,
    /// 第二实例（主机账号）专用 GEO 通告：`(uin, host)`，该 uin 的 GEO 响应通告此地址。
    pub host_advertise: Option<(i64, String)>,
    pub client_root: Option<PathBuf>,
    pub intents: Arc<crate::intent::TravelIntents>,
    /// 房间编解码器：21 用 `RoomCodec::embedded_21()`，22 用 `RoomCodec::embedded_22()`。
    pub room_codec: &'static RoomCodec,
    /// 22 TPDU 握手：连接起始读取网关预置登录密钥 `NZ22KEY1 + key16 + uin4`。
    pub proto22: bool,
    /// 对局 DS 登记表路径（`nz-lobby` 写、`nz22-gateway` 读）；`None`=不启用。
    pub match_registry: Option<PathBuf>,
    /// 主机地图加载器（StartMatch 前调用；由 Rust 主机监督器提供）。
    pub host_map_loader: Option<crate::rooms::HostMapLoader>,
    /// 按 uin 登记的 22 TPDU RELAY 会话（登录连接写入、relay 连接读取）。
    pub relay_sessions: Arc<Mutex<HashMap<i64, RelaySession>>>,
    /// 按 uin 共享的房间/对局会话：同一账号的登录连接与 relay 连接看到同一份房间状态。
    pub rooms: Arc<Mutex<HashMap<i64, Arc<Mutex<RoomSession>>>>>,
}

fn random_bytes(n: usize) -> Result<Vec<u8>, ConnError> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).map_err(|e| ConnError::Io(e.to_string()))?;
    Ok(buf)
}

pub struct LobbyConnection {
    stream: TcpStream,
    buffer: FrameBuffer,
    label: String,
    options: Arc<LobbyOptions>,
    account: Option<String>,
    uin: i64,
    session_id: Option<String>,
    key: [u8; 16],
    /// 当前会话 login_key 十六进制（多用户模式在握手解析会话后更新），供控制通道暂存意图使用。
    login_key_hex: Arc<Mutex<String>>,
    player_define: Vec<u8>,
    tx_sequence: u32,
    receipt_namespace: String,
    room: Arc<Mutex<RoomSession>>,
    shared_attached: bool,
    heartbeat_next: Option<Instant>,
    room_probe_pending: bool,
    room_probe_due: Option<Instant>,
    emit_role_type: bool,
    is_geo: bool,
}

impl LobbyConnection {
    pub fn emit(&self, event: &str, fields: Vec<(&str, Value)>) {
        let mut map = Map::new();
        map.insert("connection".into(), Value::from(self.label.clone()));
        for (k, v) in fields {
            map.insert(k.to_string(), v);
        }
        self.options.evidence.emit(event, map);
    }

    pub async fn new(
        stream: TcpStream,
        label: String,
        session_id: Option<String>,
        room_probe: bool,
        emit_role_type: bool,
        options: Arc<LobbyOptions>,
    ) -> Result<LobbyConnection, ConnError> {
        let mut account: Option<String> = None;
        let mut uin: i64 = 10134;
        let mut key = LOGIN_KEY;
        let mut player_define: Vec<u8> = Vec::new();
        if let Some(store) = &options.store {
            // 固定 --session-id：单会话/兼容模式；缺省：多用户模式，握手 AUTH 的 UIN 解析最新有效会话。
            if let Some(sid) = session_id.as_deref() {
                let session = store.session(sid).map_err(|e| match e {
                    StoreError::Login(m) => ConnError::Login(m),
                    other => ConnError::Login(other.to_string()),
                })?;
                account = Some(session.account.clone());
                uin = session.uin;
                let decoded = nz_domain::hex::hex_decode(&session.login_key)
                    .ok_or_else(|| ConnError::Login("本地登录会话密钥格式错误".into()))?;
                if decoded.len() != 16 {
                    return Err(ConnError::Login("本地登录会话密钥格式错误".into()));
                }
                key.copy_from_slice(&decoded);
                player_define = store
                    .load_settings(&session.account)
                    .map_err(|e| ConnError::Login(e.to_string()))?;
            }
        }
        let mut ns_input = Vec::new();
        ns_input.extend_from_slice(session_id.as_deref().unwrap_or("diagnostic").as_bytes());
        ns_input.push(b':');
        ns_input.extend_from_slice(&random_bytes(16)?);
        let receipt_namespace = nz_domain::hex::hex_lower(&sha2::Sha256::digest(&ns_input));
        let tx = random_bytes(2)?;
        let tx_sequence = u16::from_le_bytes([tx[0], tx[1]]) as u32;
        let login_key_hex = Arc::new(Mutex::new(nz_domain::hex::hex_lower(&key)));
        let start_local: Option<crate::rooms::StartLocal> = match options.client_root.clone() {
            Some(client_root) => {
                let evidence = options.evidence.clone();
                let conn_label = label.clone();
                let intents = options.intents.clone();
                let login_key_hex = login_key_hex.clone();
                Some(Box::new(move |settings: &Value, uin: i64, room_id: i64| {
                    let root = evidence.directory().to_path_buf();
                    let intent = build_start_intent(settings, uin, room_id, &client_root)?;
                    let temp = root.join("start-local.tmp");
                    let target = root.join("start-local.json");
                    let text = nz_tdr::canonical::dumps_python_default(&intent).map_err(|e| format!("{e:?}"))?;
                    std::fs::write(&temp, text.as_bytes()).map_err(|e| e.to_string())?;
                    std::fs::rename(&temp, &target).map_err(|e| e.to_string())?;
                    // 同时暂存供控制通道一次性领取（跨机客户端无需读取服务端目录）。
                    let key_hex = login_key_hex.lock().map(|g| g.clone()).unwrap_or_default();
                    intents.store(uin, &key_hex, intent.clone());
                    let mut map = Map::new();
                    map.insert("connection".into(), Value::from(conn_label.clone()));
                    map.insert("intent".into(), intent);
                    evidence.emit("local_match_start_intent", map);
                    Ok(true)
                }))
            }
            None => None,
        };
        let mut room = RoomSession::new(uin, "OfflinePlayer", start_local);
        room.set_match_registry(options.match_registry.clone());
        if let Some(loader) = options.host_map_loader.clone() {
            room.set_host_map_loader(loader);
        }
        let room = Arc::new(Mutex::new(room));
        let is_geo = label.starts_with("geo:");
        Ok(LobbyConnection {
            stream,
            buffer: FrameBuffer::new(),
            label,
            is_geo,
            options,
            account,
            uin,
            session_id,
            key,
            login_key_hex,
            player_define,
            tx_sequence,
            receipt_namespace,
            room,
            shared_attached: false,
            heartbeat_next: None,
            room_probe_pending: room_probe,
            room_probe_due: None,
            emit_role_type,
        })
    }

    async fn read_chunk(&mut self, timeout: Duration) -> Result<Option<usize>, ConnError> {
        let mut chunk = [0u8; 65536];
        match tokio::time::timeout(timeout, self.stream.read(&mut chunk)).await {
            Err(_) => Ok(None),
            Ok(Err(e)) => Err(ConnError::Io(e.to_string())),
            Ok(Ok(0)) => Ok(Some(0)),
            Ok(Ok(n)) => {
                self.buffer.feed(&chunk[..n])?;
                Ok(Some(n))
            }
        }
    }

    async fn emit_room_packets(&mut self, packets: Vec<AppPacket>) -> Result<(), ConnError> {
        for packet in packets {
            self.send_application(&packet).await?;
        }
        Ok(())
    }

    async fn receive(&mut self, mut stop: watch::Receiver<bool>) -> Result<Option<Frame>, ConnError> {
        let idle_deadline = Instant::now() + IDLE_TIMEOUT;
        loop {
            if *stop.borrow() {
                return Ok(None);
            }
            if let Some(frame) = self.buffer.pop()? {
                self.emit(
                    "receive",
                    vec![
                        ("cmd", Value::from(frame.cmd)),
                        ("enc_head_length", Value::from(frame.enc_head_length)),
                        ("ext", Value::from(nz_domain::hex::hex_lower(&frame.ext))),
                        ("cipher", Value::from(nz_domain::hex::hex_lower(&frame.cipher))),
                    ],
                );
                return Ok(Some(frame));
            }
            match self.read_chunk(POLL_INTERVAL).await? {
                None => {
                    let now = Instant::now();
                    if let Some(due) = self.room_probe_due {
                        if now >= due {
                            self.room_probe_due = None;
                            let values = serde_json::json!({
                                "Name": "LocalPVE Probe",
                                "FighterCapacity": 1,
                                "MatchSettings": {"ModeId": 1, "MapId": 113, "MapString": "AD-Capital_20_Main"},
                                "GameServerInfo": {"DSKey": vec![0i64; 16]},
                            });
                            let body = self.options.room_codec.encode("C2ZN_ReqCreateMatchRoom", &values)?;
                            let synthetic = zone_packet(41226, body);
                            self.emit("diagnostic_server_room_push", vec![("actual_client_request", Value::Bool(false))]);
                            let options = self.options.clone();
                            let label = self.label.clone();
                            let mut emit = |event: &str, fields: Map<String, Value>| {
                                let mut map = Map::new();
                                map.insert("connection".into(), Value::from(label.clone()));
                                for (k, v) in fields {
                                    map.insert(k, v);
                                }
                                options.evidence.emit(event, map);
                            };
                            let responses = {
                                let mut room = self.room.lock().map_err(|_| proto("room session poisoned"))?;
                                room.handle(&synthetic, &mut emit, self.options.room_codec).map_err(ConnError::ProtocolErr)?
                            };
                            self.emit_room_packets(responses).await?;
                        }
                    }
                    if let Some(due) = self.heartbeat_next {
                        if now >= due {
                            let p = zone_heartbeat_notification(nz_store::now() as i64);
                            self.send_application(&p).await?;
                            self.emit("heartbeat_notification", Vec::new());
                            self.heartbeat_next = Some(now + Duration::from_secs(15));
                        }
                    }
                    // 本地调试钩子：`<evidence>/push_test.bin` 存在时，按文件内容向本连接推送测试包
                    // （格式：u8 mode；mode 0 = u16 cmd BE + body 走 zone AppPacket，mode 1 = 原始 app 字节，
                    //  mode 2 = 原始 TPDU 帧字节直写流）。读后即删。仅用于协议验证（结算 41243 等）。
                    if !self.is_geo && self.key != [0u8; 16] {
                        let push_path = self.options.evidence.directory().join("push_test.bin");
                        if let Ok(raw) = std::fs::read(&push_path) {
                            let _ = std::fs::remove_file(&push_path);
                            if !raw.is_empty() {
                                let mode = raw[0];
                                let payload = &raw[1..];
                                match mode {
                                    0 if payload.len() >= 2 => {
                                        let cmd = u16::from_be_bytes([payload[0], payload[1]]);
                                        let packet = zone_packet(cmd, payload[2..].to_vec());
                                        self.emit(
                                            "debug_push_test",
                                            vec![("mode", Value::from(0u64)), ("command", Value::from(cmd)), ("body_len", Value::from((payload.len() - 2) as u64))],
                                        );
                                        self.send_application(&packet).await?;
                                    }
                                    1 if !payload.is_empty() => {
                                        let cipher = seal(payload, &self.key)?;
                                        let frame = Frame { cmd: 0, enc_head_length: 0, ext: Vec::new(), cipher };
                                        let wire = frame.encode()?;
                                        self.stream.write_all(&wire).await.map_err(|e| ConnError::Io(e.to_string()))?;
                                        self.emit("debug_push_test", vec![("mode", Value::from(1u64)), ("raw_len", Value::from(payload.len() as u64))]);
                                    }
                                    2 if !payload.is_empty() => {
                                        self.stream.write_all(payload).await.map_err(|e| ConnError::Io(e.to_string()))?;
                                        self.emit("debug_push_test", vec![("mode", Value::from(2u64)), ("frame_len", Value::from(payload.len() as u64))]);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if now >= idle_deadline {
                        return Err(ConnError::Timeout);
                    }
                    continue;
                }
                Some(0) => {
                    if self.buffer.buffered() > 0 {
                        return Err(proto("Connection closed before complete TPDU frame"));
                    }
                    return Err(ConnError::Io("Client closed connection".into()));
                }
                Some(_) => continue,
            }
        }
    }

    async fn send_control(&mut self, cmd: u8, ext: Vec<u8>) -> Result<(), ConnError> {
        let cipher = seal(&self.tx_sequence.to_be_bytes(), &self.key)?;
        let frame = Frame { cmd, enc_head_length: 4, ext, cipher };
        let wire = frame.encode()?;
        self.tx_sequence = self.tx_sequence.wrapping_add(1);
        self.stream.write_all(&wire).await.map_err(|e| ConnError::Io(e.to_string()))?;
        self.emit(
            "send_control",
            vec![("cmd", Value::from(cmd)), ("wire", Value::from(nz_domain::hex::hex_lower(&wire)))],
        );
        Ok(())
    }

    async fn send_application(&mut self, packet: &AppPacket) -> Result<(), ConnError> {
        let outgoing_bytes = packet.encode()?;
        let cipher = seal(&outgoing_bytes, &self.key)?;
        let outgoing = Frame { cmd: 0, enc_head_length: 0, ext: Vec::new(), cipher };
        let wire = outgoing.encode()?;
        self.stream.write_all(&wire).await.map_err(|e| ConnError::Io(e.to_string()))?;
        self.emit(
            "send_application",
            vec![("command", Value::from(packet.command)), ("wire", Value::from(nz_domain::hex::hex_lower(&wire)))],
        );
        Ok(())
    }

    async fn handshake(&mut self, mut stop: watch::Receiver<bool>) -> Result<(), ConnError> {
        if self.options.proto22 {
            // 网关内部预置：magic(8) + login_key(16) + uin(4 BE)
            let mut prelude = [0u8; 28];
            self.stream.read_exact(&mut prelude).await.map_err(|e| ConnError::Io(e.to_string()))?;
            if &prelude[0..8] != b"NZ22KEY1" {
                return Err(proto("22 prelude magic mismatch"));
            }
            self.key.copy_from_slice(&prelude[8..24]);
            self.uin = u32::from_be_bytes([prelude[24], prelude[25], prelude[26], prelude[27]]) as i64;
            // 房间会话的 uin 与网关预置 uin 对齐（否则 41242 成员表/DS 登记表会用构造期默认 10134）。
            self.attach_shared_room();
            if let Ok(mut hex) = self.login_key_hex.lock() {
                *hex = nz_domain::hex::hex_lower(&self.key);
            }
            self.emit(
                "tpdu22_prelude",
                vec![("uin", Value::from(self.uin)), ("login_key", Value::from(nz_domain::hex::hex_lower(&self.key)))],
            );
            // 22 网关的 uin 即账号标识：有本地账号存储时，按 uin 绑定/自动建号并签发服务端会话，
            // 使装备/仓库/商店/活动与背包持久化链路可用。
            if let Some(store) = self.options.store.as_ref() {
                let account = self.uin.to_string();
                let bind = (|| -> Result<(String, String), StoreError> {
                    if !store.account_exists(&account)? {
                        let pw = nz_domain::hex::hex_lower(&nz_store::accounts::random_bytes(16)?);
                        store.register(&account, &pw)?;
                    }
                    let session = store.issue_session(&account, 3600.0)?;
                    Ok((session.account, session.id))
                })();
                match bind {
                    Ok((acc, sid)) => {
                        self.player_define = store.load_settings(&acc).unwrap_or_default();
                        self.account = Some(acc.clone());
                        self.session_id = Some(sid.clone());
                        self.emit(
                            "proto22_store_bound",
                            vec![
                                ("account", Value::from(acc)),
                                ("session_id", Value::from(sid)),
                                ("uin", Value::from(self.uin)),
                            ],
                        );
                    }
                    Err(e) => {
                        self.emit("proto22_store_bind_failed", vec![("error", Value::from(e.to_string()))]);
                    }
                }
            }
        }
        let auth = match self.receive(stop.clone()).await? {
            Some(f) => f,
            None => return Err(ConnError::Timeout),
        };
        if auth.cmd == 6 {
            // 22 TPDU RELAY：对局内 `CreateRelayConnnection` 的续接握手（复用登录会话密钥）。
            return self.handshake_relay(auth).await;
        }
        if auth.cmd != 3 || auth.ext.len() < 12 {
            return Err(proto("Expected TPDU AUTH with EncMethod/ServiceID/AuthType"));
        }
        let method = i32::from_be_bytes([auth.ext[0], auth.ext[1], auth.ext[2], auth.ext[3]]);
        let service = i32::from_be_bytes([auth.ext[4], auth.ext[5], auth.ext[6], auth.ext[7]]);
        let auth_type = i32::from_be_bytes([auth.ext[8], auth.ext[9], auth.ext[10], auth.ext[11]]);
        if method != 3 {
            return Err(proto(format!("Client requested unimplemented encryption method {method}")));
        }
        self.emit(
            "auth",
            vec![
                ("encryption", Value::from(method)),
                ("service", Value::from(service)),
                ("auth_type", Value::from(auth_type)),
            ],
        );
        if self.options.proto22 {
            if auth.ext.len() < 16 {
                return Err(proto("Client AUTH UIN does not match local account session"));
            }
            let auth_uin = u32::from_be_bytes([auth.ext[12], auth.ext[13], auth.ext[14], auth.ext[15]]) as i64;
            if auth_uin != self.uin {
                return Err(proto("Client AUTH UIN does not match 22 prelude uin"));
            }
        }
        if !self.options.proto22 && self.options.store.is_some() {
            if self.account.is_none() {
                // 多用户模式：AUTH UIN → 该账号最新有效会话，并以该会话 login_key 作为握手密钥。
                if auth.ext.len() < 16 {
                    return Err(proto("Client AUTH UIN does not match local account session"));
                }
                let uin = u32::from_be_bytes([auth.ext[12], auth.ext[13], auth.ext[14], auth.ext[15]]) as i64;
                if uin <= 0 {
                    return Err(proto("Client AUTH UIN does not match local account session"));
                }
                let store = self.options.store.as_ref().unwrap();
                let session = store.latest_session_by_uin(uin).map_err(|e| match e {
                    StoreError::Login(m) => ConnError::Login(m),
                    other => ConnError::Login(other.to_string()),
                })?;
                let decoded = nz_domain::hex::hex_decode(&session.login_key)
                    .ok_or_else(|| ConnError::Login("本地登录会话密钥格式错误".into()))?;
                if decoded.len() != 16 {
                    return Err(ConnError::Login("本地登录会话密钥格式错误".into()));
                }
                self.key.copy_from_slice(&decoded);
                if let Ok(mut hex) = self.login_key_hex.lock() {
                    *hex = session.login_key.clone();
                }
                self.account = Some(session.account.clone());
                self.uin = session.uin;
                self.session_id = Some(session.id.clone());
                self.player_define = store
                    .load_settings(&session.account)
                    .map_err(|e| ConnError::Login(e.to_string()))?;
                let mut ns_input = session.id.as_bytes().to_vec();
                ns_input.push(b':');
                ns_input.extend_from_slice(&random_bytes(16)?);
                self.receipt_namespace = nz_domain::hex::hex_lower(&sha2::Sha256::digest(&ns_input));
                self.attach_shared_room();
            } else {
                let (_, _, _) = self.verify_session()?;
                if auth.ext.len() < 16 {
                    return Err(proto("Client AUTH UIN does not match local account session"));
                }
                let uin = u32::from_be_bytes([auth.ext[12], auth.ext[13], auth.ext[14], auth.ext[15]]);
                if uin as i64 != self.uin {
                    return Err(proto("Client AUTH UIN does not match local account session"));
                }
            }
            self.emit(
                "local_session_validated",
                vec![
                    ("account", Value::from(self.account.clone().unwrap_or_default())),
                    ("uin", Value::from(self.uin)),
                ],
            );
        }
        let challenge = random_bytes(16)?;
        let encrypted = seal(&challenge, &self.key)?;
        let mut syn_ext = vec![encrypted.len() as u8];
        syn_ext.extend_from_slice(&encrypted);
        self.send_control(8, syn_ext).await?;
        let ack = match self.receive(stop.clone()).await? {
            Some(f) => f,
            None => return Err(ConnError::Timeout),
        };
        if ack.cmd != 9 || ack.ext.is_empty() {
            return Err(proto("Expected SYNACK"));
        }
        if ack.ext[0] as usize != ack.ext.len() - 1 {
            return Err(proto("SYNACK encrypted challenge length mismatch"));
        }
        let proof = open_envelope(&ack.ext[1..], &self.key)?;
        if proof.len() != challenge.len() || !bool::from(proof.as_slice().ct_eq(&challenge)) {
            return Err(proto("SYNACK challenge mismatch"));
        }
        self.emit("synack_verified", vec![("challenge", Value::from(nz_domain::hex::hex_lower(&challenge)))]);
        let ident16 = random_bytes(16)?;
        let mut ident_plain = 1i32.to_be_bytes().to_vec();
        ident_plain.extend_from_slice(&ident16);
        let ident = seal(&ident_plain, &self.key)?;
        let mut ident_ext = (ident.len() as i32).to_be_bytes().to_vec();
        ident_ext.extend_from_slice(&ident);
        self.send_control(4, ident_ext).await?;
        let mut transport = Vec::with_capacity(12);
        for _ in 0..3 {
            transport.extend_from_slice(&0i32.to_be_bytes());
        }
        self.send_control(2, transport).await?;
        let mut new_key = [0u8; 16];
        new_key.copy_from_slice(&random_bytes(16)?);
        let encrypted_key = seal(&new_key, &self.key)?;
        let mut key_ext = Vec::with_capacity(4 + encrypted_key.len());
        key_ext.extend_from_slice(&3i16.to_be_bytes());
        key_ext.extend_from_slice(&(encrypted_key.len() as i16).to_be_bytes());
        key_ext.extend_from_slice(&encrypted_key);
        self.send_control(1, key_ext).await?;
        self.key = new_key;
        self.emit("session_key_sent", vec![("key", Value::from(nz_domain::hex::hex_lower(&self.key)))]);
        // 登记 22 RELAY 续接会话：客户端对局内 CreateRelayConnnection 用该 session_key 加密 RELAY 帧。
        if self.options.proto22 {
            let mut ident_arr = [0u8; 16];
            ident_arr.copy_from_slice(&ident16[..16]);
            if let Ok(mut sessions) = self.options.relay_sessions.lock() {
                sessions.insert(
                    self.uin,
                    RelaySession {
                        key: new_key,
                        ident: ident_arr,
                        account: self.account.clone(),
                        session_id: self.session_id.clone(),
                        updated: Instant::now(),
                    },
                );
            }
            self.emit(
                "relay_session_registered",
                vec![("uin", Value::from(self.uin)), ("ident", Value::from(nz_domain::hex::hex_lower(&ident_arr)))],
            );
        }
        Ok(())
    }

    /// 把当前连接的房间会话切换为按 uin 共享的 `RoomSession`（首个连接创建并登记，后续连接复用）。
    /// 复用前若旧连接已全部断开且无进行中对局，清掉上次遗留的房间（防止再建房 413）。
    fn attach_shared_room(&mut self) {
        if self.shared_attached {
            return;
        }
        if let Ok(mut guard) = self.room.lock() {
            guard.set_uin(self.uin);
        }
        let own = self.room.clone();
        let shared = {
            let mut rooms = match self.options.rooms.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            match rooms.get(&self.uin) {
                Some(existing) => {
                    let entry = existing.clone();
                    if let Ok(mut s) = entry.lock() {
                        s.reset_if_stale();
                        s.attach_holder();
                    }
                    entry
                }
                None => {
                    let entry = own;
                    if let Ok(mut s) = entry.lock() {
                        s.attach_holder();
                    }
                    rooms.insert(self.uin, entry.clone());
                    entry
                }
            }
        };
        self.room = shared;
        self.shared_attached = true;
    }

    fn detach_shared_room(&mut self) {
        if !self.shared_attached {
            return;
        }
        self.shared_attached = false;
        if let Ok(rooms) = self.options.rooms.lock() {
            if let Some(entry) = rooms.get(&self.uin) {
                if Arc::ptr_eq(entry, &self.room) {
                    if let Ok(mut s) = entry.lock() {
                        s.detach_holder();
                    }
                }
            }
        }
    }

    /// 22 TPDU RELAY（`cmd=6`）续接握手：客户端进图后关闭大厅连接，对局期间用新 TCP 连接 +
    /// 原会话密钥发 RELAY，等待服务端直接回 `IDENT(cmd=4)`（无 SYN/SYNACK/CHGSKEY）。
    async fn handshake_relay(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.ext.len() < 16 {
            return Err(proto("TPDU RELAY head truncated"));
        }
        let method = i32::from_be_bytes([frame.ext[0], frame.ext[1], frame.ext[2], frame.ext[3]]);
        let relay_type = i32::from_be_bytes([frame.ext[4], frame.ext[5], frame.ext[6], frame.ext[7]]);
        let ident_pos = i32::from_be_bytes([frame.ext[8], frame.ext[9], frame.ext[10], frame.ext[11]]);
        let cipher_len = u32::from_be_bytes([frame.ext[12], frame.ext[13], frame.ext[14], frame.ext[15]]) as usize;
        if method != 3 {
            return Err(proto(format!("Client requested unimplemented relay encryption method {method}")));
        }
        if cipher_len == 0 || frame.ext.len() < 16 + cipher_len {
            return Err(proto("TPDU RELAY cipher length mismatch"));
        }
        let cipher = &frame.ext[16..16 + cipher_len];
        let session = {
            let sessions = self.options.relay_sessions.lock().map_err(|_| proto("relay session registry poisoned"))?;
            sessions.get(&self.uin).cloned()
        };
        let session = session.ok_or_else(|| proto("TPDU RELAY has no established session for uin"))?;
        let plain = open_envelope(cipher, &session.key)?;
        if plain.len() < 24 {
            return Err(proto("TPDU RELAY user ident truncated"));
        }
        let uin = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as i64;
        let pos = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
        if uin != self.uin {
            return Err(proto("TPDU RELAY uin mismatch"));
        }
        if !bool::from(plain[8..24].ct_eq(&session.ident)) {
            return Err(proto("TPDU RELAY ident mismatch"));
        }
        // 复用登录会话：密钥、账号/会话 id 与设置；房间状态通过 attach_shared_room 已共享。
        self.key = session.key;
        if session.account.is_some() {
            self.account = session.account.clone();
        }
        if session.session_id.is_some() {
            self.session_id = session.session_id.clone();
        }
        if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            self.player_define = store.load_settings(account).unwrap_or_default();
        }
        self.emit(
            "relay_auth",
            vec![
                ("relay_type", Value::from(relay_type)),
                ("ident_pos", Value::from(ident_pos)),
                ("client_ident_pos", Value::from(pos)),
                ("uin", Value::from(self.uin)),
                ("ident", Value::from(nz_domain::hex::hex_lower(&session.ident))),
            ],
        );
        // 回 IDENT(cmd=4)：ext=[len i32][seal(1i32 + ident16, session_key)]，回显同一 ident16。
        let mut ident_plain = 1i32.to_be_bytes().to_vec();
        ident_plain.extend_from_slice(&session.ident);
        let ident = seal(&ident_plain, &self.key)?;
        let mut ident_ext = (ident.len() as i32).to_be_bytes().to_vec();
        ident_ext.extend_from_slice(&ident);
        self.send_control(4, ident_ext).await?;
        self.heartbeat_next = Some(Instant::now() + Duration::from_secs(15));
        Ok(())
    }

    fn verify_session(&self) -> Result<(String, String, i64), ConnError> {
        let store = self.options.store.as_ref().ok_or_else(|| ConnError::Login("缺少账号存储".into()))?;
        let sid = self.session_id.clone().unwrap_or_default();
        let session = store.session(&sid).map_err(|e| match e {
            StoreError::Login(m) => ConnError::Login(m),
            other => ConnError::Login(other.to_string()),
        })?;
        Ok((session.account, session.id, session.uin))
    }

    /// 结算：读取主机 DS 战绩桥文件（`<evidence>/game_report.json`，由 `scripts/bridge_game_report22.py`
    /// 从主机 `Launch.log` 的 `TGOnlineDS::SendGameOverReport` 块解析），向客户端下发
    /// `ZN2C_NtfDropOut(41283)`（24B：ExpWin u32、CurExp u32、GPWin u32、CurGP u32、TimesKill u16、
    /// TimesBeKilled u16、Score u32，均大端）。GP 奖励入账到账号钱包。
    async fn push_dropout_settlement(&mut self) -> Result<(), ConnError> {
        let path = self.options.evidence.directory().join("game_report.json");
        // 主机 UE3 日志是带缓冲落盘的：SendGameOverReport 在 DS 踢人前 ~5s 产生，但战绩块可能要到
        // 踢人瞬间才刷到磁盘（桥再写 game_report.json）。QuitMatch 到达后最多等 6s。
        let mut text = std::fs::read_to_string(&path).ok();
        if text.is_none() {
            for _ in 0..60 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if let Ok(t) = std::fs::read_to_string(&path) {
                    text = Some(t);
                    break;
                }
            }
        }
        let text = match text {
            Some(t) => t,
            None => {
                self.emit("settlement_no_report", vec![("path", Value::from(path.display().to_string()))]);
                return Ok(());
            }
        };
        let report: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                self.emit("settlement_report_invalid", Vec::new());
                return Ok(());
            }
        };
        let now = nz_store::now() as i64;
        let ts = report.get("ts").and_then(Value::as_i64).unwrap_or(0);
        if ts > 0 && (now - ts).abs() > 600 {
            self.emit(
                "settlement_report_stale",
                vec![("report_ts", Value::from(ts)), ("now", Value::from(now))],
            );
            return Ok(());
        }
        let players = report.get("players").and_then(Value::as_array).cloned().unwrap_or_default();
        let Some(p) = players.iter().find(|p| p.get("uin").and_then(Value::as_i64) == Some(self.uin)) else {
            self.emit(
                "settlement_player_missing",
                vec![("uin", Value::from(self.uin)), ("players", Value::from(players.len() as u64))],
            );
            return Ok(());
        };
        let score = p.get("score").and_then(Value::as_i64).unwrap_or(0).max(0).min(u32::MAX as i64) as u32;
        let kills = p.get("kills").and_then(Value::as_i64).unwrap_or(0).clamp(0, 65535) as u16;
        let be_killed = p.get("be_killed").and_then(Value::as_i64).unwrap_or(0).clamp(0, 65535) as u16;
        // 本地近似：经验 = 分数×10，GP = 分数（官方表由云端配置，这里给可观察的结算数据）。
        let exp_win = score.saturating_mul(10);
        let gp_win = score;
        let mut cur_gp = 0i64;
        if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            if let Ok(w) = store.load_wallet(account) {
                cur_gp = w.gp;
            }
            if gp_win > 0 {
                if let Ok((_, g)) = store.set_currency(account, None, Some(cur_gp + gp_win as i64)) {
                    cur_gp = g;
                }
            }
        }
        let cur_exp = exp_win as i64;
        let mut body = Vec::with_capacity(24);
        body.extend_from_slice(&exp_win.to_be_bytes());
        body.extend_from_slice(&(cur_exp.clamp(0, u32::MAX as i64) as u32).to_be_bytes());
        body.extend_from_slice(&gp_win.to_be_bytes());
        body.extend_from_slice(&(cur_gp.clamp(0, u32::MAX as i64) as u32).to_be_bytes());
        body.extend_from_slice(&kills.to_be_bytes());
        body.extend_from_slice(&be_killed.to_be_bytes());
        body.extend_from_slice(&score.to_be_bytes());
        let packet = zone_packet(41283, body);
        self.emit(
            "settlement_dropout_sent",
            vec![
                ("uin", Value::from(self.uin)),
                ("score", Value::from(score)),
                ("exp_win", Value::from(exp_win)),
                ("cur_exp", Value::from(cur_exp)),
                ("gp_win", Value::from(gp_win)),
                ("cur_gp", Value::from(cur_gp)),
                ("times_kill", Value::from(kills)),
                ("times_be_killed", Value::from(be_killed)),
                ("body", Value::from(nz_domain::hex::hex_lower(&packet.body))),
            ],
        );
        self.send_application(&packet).await?;
        Ok(())
    }

    async fn send_application_response(&mut self, request_cmd: u16, response: &AppPacket) -> Result<(), ConnError> {
        self.emit(
            "application_response",
            vec![
                ("request_cmd", Value::from(request_cmd)),
                ("response_cmd", Value::from(response.command)),
                ("body", Value::from(nz_domain::hex::hex_lower(&response.body))),
            ],
        );
        self.send_application(response).await
    }

    fn proto_err_to_conn(e: nz_services::ServiceError) -> ConnError {
        match e {
            nz_services::ServiceError::Protocol(p) => ConnError::ProtocolErr(p),
            nz_services::ServiceError::Store(StoreError::Login(m)) => ConnError::Login(m),
            nz_services::ServiceError::Store(e) => ConnError::Protocol(format!("{e}")),
        }
    }

    async fn finish_login(&mut self, request_cmd: u16, response: &AppPacket) -> Result<(), ConnError> {
        self.send_application_response(request_cmd, response).await?;
        let mut role_type = 1i64;
        let (nzx_point, gold_point) = if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            let w = store.load_wallet(account)?;
            (w.nzx, w.gp)
        } else {
            (DEFAULT_BALANCE_POINT, DEFAULT_BALANCE_GP)
        };
        let (role_gid, role_type_final) = if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            store.load_current_role(account)?
        } else {
            (10, role_type)
        };
        role_type = role_type_final;
        let month_point = if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            store.load_wallet(account)?.mp
        } else {
            0
        };
        let (extra_capacity, capacity) = if let (Some(store), Some(sid)) = (&self.options.store, &self.session_id) {
            let snap = store.warehouse_capacity_snapshot(sid)?;
            (
                snap["extra_capacity"].as_i64().unwrap_or(0),
                snap["capacity"].as_i64().unwrap_or(1800),
            )
        } else {
            (0, 1800)
        };
        let player_codec = if self.options.proto22 {
            nz_tdr::player::PlayerCodec::embedded_22()
        } else {
            nz_tdr::player::PlayerCodec::embedded()
        };
        let player_packet = player_notification(
            player_codec,
            self.uin,
            role_gid,
            role_type,
            nzx_point,
            gold_point,
            month_point,
            0,
            extra_capacity,
        )?;
        self.send_application(&player_packet).await?;
        self.emit(
            "local_warehouse_capacity_sent",
            vec![
                ("extra_capacity", Value::from(extra_capacity)),
                ("capacity", Value::from(capacity)),
                ("source", Value::from("authenticated_player_info_A005")),
            ],
        );
        self.emit(
            "local_player_money_sent",
            vec![
                ("tgame_point", Value::from(nzx_point)),
                ("gold_point", Value::from(gold_point)),
                ("source", Value::from("account_currency")),
            ],
        );
        let balance = balance_notification(nzx_point, gold_point, month_point)?;
        self.send_application(&balance).await?;
        self.emit(
            "local_currency_snapshot",
            vec![
                ("account", self.account.clone().map(Value::from).unwrap_or(Value::Null)),
                ("uin", Value::from(self.uin)),
                ("nzx", Value::from(nzx_point)),
                ("gp", Value::from(gold_point)),
                ("command", Value::from(40970)),
                ("reason", Value::from(42)),
                ("source", Value::from("post_player_info_login")),
            ],
        );
        if self.emit_role_type {
            let p = role_type_notification(role_type)?;
            self.send_application(&p).await?;
            self.emit(
                "local_player_role_type_sent",
                vec![
                    ("role_type", Value::from(role_type)),
                    ("role_gid", Value::from(role_gid)),
                    ("source", Value::from("audited_ECamp_Regular")),
                    ("enabled_by", Value::from("--emit-role-type")),
                ],
            );
        }
        let now = nz_store::now() as i64;
        if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
            let bag_migration = store.enable_bags(account)?;
            self.emit(
                "local_six_bags_ready",
                vec![
                    ("added_gids", bag_migration["added_gids"].clone()),
                    ("bag_gids", bag_migration["bag_gids"].clone()),
                    ("selected_gid", bag_migration["selected_gid"].clone()),
                ],
            );
        }
        let (item_count, packets) = if let (Some(store), Some(sid)) = (&self.options.store, &self.session_id) {
            let snapshot = store.native_inventory_snapshot(sid)?;
            let rows = snapshot["items"].as_array().cloned().unwrap_or_default();
            let mut items: Vec<_> = rows.iter().filter_map(row_json_to_item).collect();
            // 角色外观部件（gid 13/14：BossWomen 手部/上身）：库里没有时随登录库存补发 40966，
            // 让客户端 avatar_items 带上它们，避免 `Can't find first arms ... FamilyID:0` 卡加载门。
            for part in ROLE_PARTS {
                if !items.iter().any(|it| it.gid == part.0) {
                    items.push(InventoryItem::from_tuple(*part));
                }
            }
            let count = items.len();
            let items_index = store.catalog().items().ok();
            let stack_of = |it: &InventoryItem| -> i64 {
                // 22 客户端新增塔防陷阱本体道具（不在旧 TItemLibrary.ini.txt 中）：
                // 线格式 StackNum 发 0，避免仓库显示 "(1个)"。
                if matches!(it.item_id, 106880 | 106881 | 106882) {
                    return 0;
                }
                if let Some(idx) = &items_index {
                    if let Some(meta) = idx.get(it.item_id) {
                        // 22 版不可叠加的功能道具/陷阱（ResID1 kind=5、TItemLibrary StackNum==0、
                        // MainShowType 1|2）：线格式 PropInfo.StackNum 发 0，避免客户端道具页在名称后显示 "(1个)"。
                        let kind = (meta.res1 >> 28) & 15;
                        if kind == 5 && meta.stack_max == 0 && matches!(meta.main_show, 1 | 2) {
                            return 0;
                        }
                    }
                }
                it.quantity
            };
            let packets = nz_domain::inventory::notifications_with_stack(self.uin, &items, now, &stack_of)
                .map_err(|e| ConnError::Protocol(e.to_string()))?;
            (count, packets)
        } else {
            let packets = nz_domain::inventory::notifications(self.uin, None, now)
                .map_err(|e| ConnError::Protocol(e.to_string()))?;
            (ITEMS.len(), packets)
        };
        self.emit(
            "local_inventory_loaded",
            vec![
                ("item_count", Value::from(item_count as u64)),
                ("packet_count", Value::from(packets.len() as u64)),
            ],
        );
        for packet in &packets {
            self.send_application(packet).await?;
        }
        self.emit(
            "local_inventory_sent",
            vec![
                ("item_count", Value::from(item_count as u64)),
                ("packet_count", Value::from(packets.len() as u64)),
            ],
        );
        // 猎场天赋（40972）：满级 30 级 + 路线 2 2 2 3 2 2 选中的 6 个天赋技能满级（UPDATEFULL）。
        let talent_packet = hunting_talent_notification(self.uin as u64);
        self.send_application(&talent_packet).await?;
        self.emit(
            "local_hunting_talent_notification_sent",
            vec![
                ("command", Value::from(40972)),
                ("talent_level", Value::from(30)),
                ("skill_count", Value::from(6)),
            ],
        );
        if self.room_probe_pending {
            self.room_probe_due = Some(Instant::now() + Duration::from_secs(10));
        }
        self.heartbeat_next = Some(Instant::now() + Duration::from_secs(15));
        Ok(())
    }

    async fn process(&mut self, frame: Frame) -> Result<(), ConnError> {
        if frame.cipher.is_empty() {
            return Ok(());
        }
        let plain = if frame.cmd == 5 { frame.cipher.clone() } else { open_envelope(&frame.cipher, &self.key)? };
        if frame.enc_head_length as usize > plain.len() {
            return Err(proto("EncHeadLen exceeds decrypted body"));
        }
        let split = frame.enc_head_length as usize;
        let transport = plain[..split].to_vec();
        let app = plain[split..].to_vec();
        self.emit(
            "decrypted",
            vec![
                ("transport", Value::from(nz_domain::hex::hex_lower(&transport))),
                ("application", Value::from(nz_domain::hex::hex_lower(&app))),
            ],
        );
        if app.is_empty() {
            return Ok(());
        }
        let packet = AppPacket::decode(&app)?;
        let command = packet.command;
        if self.is_geo {
            let advertise = match &self.options.host_advertise {
                Some((uin, host)) if *uin == self.uin => host.as_str(),
                _ => self.options.advertise_host.as_str(),
            };
            let response = geo_respond_host(&packet, self.options.zone_port, advertise)?;
            return self.send_application_response(command, &response).await;
        }
        if packet.magic != ZONE_MAGIC {
            return Err(proto("Zone packet magic must be 0x3243"));
        }
        if command == 65318 {
            let response = client_quit_response(&packet)?;
            self.emit(
                "local_client_quit_acknowledged",
                vec![("flag_wire", Value::from(nz_domain::hex::hex_lower(&packet.body)))],
            );
            return self.send_application_response(command, &response).await;
        }
        if nz_services::warehouse::COMMANDS.contains(&command) {
            if self.account.is_none() {
                return Err(proto("Warehouse requires persistent local account"));
            }
            if transport.len() != 4 {
                return Err(proto("Warehouse requires authenticated transport sequence"));
            }
            let _ = self.verify_session()?;
            let account = self.account.clone().unwrap_or_default();
            let sid = self.session_id.clone().unwrap_or_default();
            let store = self.options.store.as_ref().unwrap().clone();
            let service = WarehouseService::new(store, sid).map_err(|e| ConnError::Login(e.to_string()))?;
            let request_id = format!("{}:{}", self.receipt_namespace, nz_domain::hex::hex_lower(&transport));
            let responses = service
                .handle(&packet, &account, self.uin, Some(&request_id))
                .map_err(Self::proto_err_to_conn)?
                .unwrap_or_default();
            for response in responses {
                self.emit(
                    "local_warehouse_response",
                    vec![
                        ("request_cmd", Value::from(command)),
                        ("response_cmd", Value::from(response.command)),
                        ("body", Value::from(nz_domain::hex::hex_lower(&response.body))),
                    ],
                );
                self.send_application(&response).await?;
            }
            return Ok(());
        }
        if events_native::COMMANDS.contains(&command) {
            if self.account.is_none() {
                return Err(proto("Events require persistent local account"));
            }
            if transport.len() != 4 {
                return Err(proto("Events requires authenticated transport sequence"));
            }
            let sid = self.session_id.clone().unwrap_or_default();
            let request_id = format!("{}:{}", self.receipt_namespace, nz_domain::hex::hex_lower(&transport));
            let store = self.options.store.as_ref().unwrap().as_ref();
            let responses = events_native::handle(store, &packet, &sid, &request_id)
                .map_err(Self::proto_err_to_conn)?
                .unwrap_or_default();
            for response in responses {
                self.emit(
                    "local_events_response",
                    vec![
                        ("request_cmd", Value::from(command)),
                        ("response_cmd", Value::from(response.command)),
                        ("body", Value::from(nz_domain::hex::hex_lower(&response.body))),
                    ],
                );
                self.send_application(&response).await?;
            }
            return Ok(());
        }
        if shop::COMMANDS.contains(&command) {
            if self.account.is_none() {
                return Err(proto("Shop requires persistent local account"));
            }
            let _ = self.verify_session()?;
            if transport.len() != 4 {
                return Err(proto("Shop requires authenticated transport sequence"));
            }
            let account = self.account.clone().unwrap_or_default();
            let request_id = format!("{}:{}", self.receipt_namespace, nz_domain::hex::hex_lower(&transport));
            let store = self.options.store.as_ref().unwrap().as_ref();
            let responses = shop::handle(store, &account, self.uin, &packet, Some(&request_id))
                .map_err(Self::proto_err_to_conn)?
                .unwrap_or_default();
            for response in responses {
                self.emit(
                    "local_shop_response",
                    vec![
                        ("request_cmd", Value::from(command)),
                        ("response_cmd", Value::from(response.command)),
                        ("body", Value::from(nz_domain::hex::hex_lower(&response.body))),
                    ],
                );
                self.send_application(&response).await?;
            }
            return Ok(());
        }
        if command == REQ_EQUIP {
            if self.account.is_none() {
                return Err(proto("Equipment requires persistent local account"));
            }
            let _ = self.verify_session()?;
            let account = self.account.clone().unwrap_or_default();
            let store = self.options.store.as_ref().unwrap().as_ref();
            let codec = EquipmentCodec::embedded();
            let responses = codec
                .handle(store, &account, &packet)
                .map_err(Self::proto_err_to_conn)?
                .unwrap_or_default();
            let request_values = codec.decode("C2ZN_ReqPropOperation", &packet.body).unwrap_or(Value::Null);
            for response in responses {
                let name = if response.command == 40969 { "ZN2C_ResPropOperation" } else { "ZN2C_NtfPropOperation" };
                let response_values = codec.decode(name, &response.body).unwrap_or(Value::Null);
                self.emit(
                    "local_equipment_operation",
                    vec![
                        ("request", request_values.clone()),
                        ("response_command", Value::from(response.command)),
                        ("response", response_values),
                    ],
                );
                self.send_application(&response).await?;
            }
            return Ok(());
        }
        if ROOM_COMMANDS.contains(&command) {
            let options = self.options.clone();
            let label = self.label.clone();
            let responses = if command == 41235 {
                // StartMatch 可能触发同步等待主机加载地图；放到 blocking 线程，避免阻塞 Tokio worker。
                let room_arc = self.room.clone();
                let evidence = self.options.evidence.clone();
                let label_bg = self.label.clone();
                let codec = self.options.room_codec;
                let pkt = AppPacket {
                    command: packet.command,
                    body: packet.body.clone(),
                    extra_header: packet.extra_header.clone(),
                    magic: packet.magic,
                };
                let joined = tokio::task::spawn_blocking(move || -> Result<Vec<AppPacket>, String> {
                    let mut emit = |event: &str, fields: Map<String, Value>| {
                        let mut map = Map::new();
                        map.insert("connection".into(), Value::from(label_bg.clone()));
                        for (k, v) in fields {
                            map.insert(k, v);
                        }
                        evidence.emit(event, map);
                    };
                    let mut room = room_arc
                        .lock()
                        .map_err(|_| "room session poisoned".to_string())?;
                    room.handle(&pkt, &mut emit, codec)
                        .map_err(|e| format!("{e:?}"))
                })
                .await;
                match joined {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => return Err(proto(e)),
                    Err(e) => return Err(proto(format!("room start task failed: {e}"))),
                }
            } else {
                let mut emit = |event: &str, fields: Map<String, Value>| {
                    let mut map = Map::new();
                    map.insert("connection".into(), Value::from(label.clone()));
                    for (k, v) in fields {
                        map.insert(k, v);
                    }
                    options.evidence.emit(event, map);
                };
                let mut room = self.room.lock().map_err(|_| proto("room session poisoned"))?;
                room.handle(&packet, &mut emit, self.options.room_codec)?
            };
            for response in responses {
                self.send_application_response(command, &response).await?;
            }
            if command == 41239 {
                // 22 对局结束：客户端在 DS 踢人后发 `41239 QuitMatch`；随后下发结算 `ZN2C_NtfDropOut(41283)`。
                self.push_dropout_settlement().await?;
            }
            return Ok(());
        }
        if command == 41813 || command == 41266 {
            let response = channel_respond_host(&packet, self.options.zone_port, &self.options.advertise_host)?;
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_HEARTBEAT {
            let response = zone_heartbeat_response(&packet)?;
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_TP_BALANCE {
            let (nzx_point, gold_point, month_point) =
                if let (Some(store), Some(account)) = (&self.options.store, &self.account) {
                    let w = store.load_wallet(account)?;
                    (w.nzx, w.gp, w.mp)
                } else {
                    (DEFAULT_BALANCE_POINT, DEFAULT_BALANCE_GP, 0)
                };
            let response = currency_respond(&packet, self.uin, nzx_point, gold_point, month_point)?;
            self.emit(
                "local_currency_query",
                vec![
                    ("account", self.account.clone().map(Value::from).unwrap_or(Value::Null)),
                    ("uin", Value::from(self.uin)),
                    ("nzx", Value::from(nzx_point)),
                    ("gp", Value::from(gold_point)),
                    ("response_command", Value::from(response.command)),
                    ("reason", Value::from(42)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_LOGIN {
            if let Ok(req) = parse_login_request(&packet.body) {
                if let Some(version) = req.version.clone() {
                    self.emit(
                        "client_login_protocol_22",
                        vec![
                            ("is64_bit", Value::from(req.is64_bit.unwrap_or(0))),
                            ("version", Value::from(version)),
                            ("is_new_ui", Value::from(req.is_new_ui.unwrap_or(0))),
                        ],
                    );
                }
            }
            let mut point = DEFAULT_BALANCE_POINT;
            let mut gp = DEFAULT_BALANCE_GP;
            if let Some(account) = self.account.clone() {
                let _ = self.verify_session()?;
                self.emit(
                    "local_game_login_verified",
                    vec![("account", Value::from(account.clone())), ("uin", Value::from(self.uin))],
                );
                let store = self.options.store.as_ref().unwrap();
                let w = store.load_wallet(&account)?;
                point = w.nzx;
                gp = w.gp;
            }
            let response = zone_login_response(&packet, point, gp, nz_store::now() as i64, self.options.proto22)?;
            return self.finish_login(command, &response).await;
        }
        if command == REQ_DEFINE {
            if !packet.body.is_empty() {
                return Err(proto("ReqGetPlayerDefineInfo has empty body"));
            }
            let mut body = Vec::with_capacity(6 + self.player_define.len());
            body.extend_from_slice(&33024u16.to_be_bytes());
            body.extend_from_slice(&(self.player_define.len() as u32).to_be_bytes());
            body.extend_from_slice(&self.player_define);
            let response = zone_packet(41477, body);
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_SET_DEFINE {
            if packet.body.len() < 4 {
                return Err(proto("SetPlayerDefineInfo DataLen mismatch"));
            }
            let declared = u32::from_be_bytes([packet.body[0], packet.body[1], packet.body[2], packet.body[3]]) as usize;
            if declared != packet.body.len() - 4 || declared > 3200 {
                return Err(proto("SetPlayerDefineInfo DataLen mismatch"));
            }
            self.player_define = packet.body[4..].to_vec();
            if let Some(account) = self.account.clone() {
                let _ = self.verify_session()?;
                let store = self.options.store.as_ref().unwrap();
                store.save_settings(&account, &self.player_define)?;
            }
            self.emit(
                "player_define_saved_in_session",
                vec![("size", Value::from(self.player_define.len() as u64))],
            );
            let response = zone_packet(41475, 33024u16.to_be_bytes().to_vec());
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_YEAR_TALENT || command == REQ_YEAR_SEPART || command == REQ_MISSION_INFO {
            let (min_len, response_cmd, body): (usize, u16, Vec<u8>) = match command {
                REQ_YEAR_TALENT => {
                    // Result i32=ZONE_ERR_SUCC, TalentTreeNum i32=0, CurTalentGunId i32=0, [空列表],
                    // TalentStorageNum i32=0, [空列表]
                    let mut b = Vec::with_capacity(16);
                    b.extend_from_slice(&33024i32.to_be_bytes());
                    b.extend_from_slice(&0i32.to_be_bytes());
                    b.extend_from_slice(&0i32.to_be_bytes());
                    b.extend_from_slice(&0i32.to_be_bytes());
                    (16, RES_YEAR_TALENT, b)
                }
                REQ_YEAR_SEPART => {
                    // Result i32=ZONE_ERR_SUCC, SEPartSlotNum i32=0, [空列表], SEPartStorageNum i32=0, [空列表]
                    let mut b = Vec::with_capacity(12);
                    b.extend_from_slice(&33024i32.to_be_bytes());
                    b.extend_from_slice(&0i32.to_be_bytes());
                    b.extend_from_slice(&0i32.to_be_bytes());
                    (12, RES_YEAR_SEPART, b)
                }
                _ => {
                    // ZN2C_ResMissionInfo 只有 SeasonMissionCount i32（列表由该计数约束）
                    (12, RES_MISSION_INFO, 0i32.to_be_bytes().to_vec())
                }
            };
            if packet.body.len() < min_len {
                return Err(proto("22-only info query body truncated"));
            }
            let response = zone_packet(response_cmd, body);
            self.emit(
                "local_info_query_empty_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response_cmd)),
                    ("count", Value::from(0u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_GET_PRE_PROP || command == REQ_GET_PRE_RECORD {
            if packet.body.len() < 12 {
                return Err(proto("GetPreProp/GetPreRecord requires Uin u64 and ModeType i32"));
            }
            let uin = u64::from_be_bytes([
                packet.body[0], packet.body[1], packet.body[2], packet.body[3],
                packet.body[4], packet.body[5], packet.body[6], packet.body[7],
            ]);
            let response_cmd = if command == REQ_GET_PRE_PROP { RES_GET_PRE_PROP } else { RES_GET_PRE_RECORD };
            let mut body = Vec::with_capacity(12);
            body.extend_from_slice(&uin.to_be_bytes());
            body.extend_from_slice(&0i32.to_be_bytes());
            let response = zone_packet(response_cmd, body);
            self.emit(
                "local_pre_query_empty_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response_cmd)),
                    ("uin", Value::from(uin)),
                    ("count", Value::from(0u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_LEVEL_INFO {
            let mut uin = self.uin as u64;
            let mut upgrade_id: i16 = 0;
            if packet.body.len() >= 10 {
                uin = u64::from_be_bytes([
                    packet.body[0], packet.body[1], packet.body[2], packet.body[3],
                    packet.body[4], packet.body[5], packet.body[6], packet.body[7],
                ]);
                if uin == 0 {
                    uin = self.uin as u64;
                }
                upgrade_id = i16::from_be_bytes([packet.body[8], packet.body[9]]);
            }
            // 钢铁战士（UpgradeId=0）等级直接作为天赋点数分配（6 个技能 × 5 级 = 30），满级 30；
            // 发 100 会导致客户端 TestInitUpInfo 按 100 遍历 30 项 ListIndexArray 越界。
            let level = if upgrade_id == 0 { 30 } else { PLAYER_MAX_LEVEL };
            let response = level_info_response(uin, upgrade_id, level, PLAYER_SKILL_POINT, 1, 0);
            self.emit(
                "local_upgrade_skill_info_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response.command)),
                    ("upgrade_id", Value::from(upgrade_id)),
                    ("level", Value::from(level)),
                    ("point", Value::from(PLAYER_SKILL_POINT)),
                    ("flag", Value::from(1u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_PVM_SKILL_INFO {
            let mut uin = self.uin as u64;
            if packet.body.len() >= 8 {
                let parsed = u64::from_be_bytes([
                    packet.body[0], packet.body[1], packet.body[2], packet.body[3],
                    packet.body[4], packet.body[5], packet.body[6], packet.body[7],
                ]);
                if parsed != 0 {
                    uin = parsed;
                }
            }
            let response = pvm_skill_info_response(uin, PLAYER_SKILL_POINT, PLAYER_MAX_LEVEL, 0xFFFF);
            self.emit(
                "local_pvm_skill_info_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response.command)),
                    ("pvm_level", Value::from(PLAYER_MAX_LEVEL)),
                    ("pvm_point", Value::from(PLAYER_SKILL_POINT)),
                    ("pvm_flag", Value::from(0xFFFFu64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_PLAYER_PROP_ATTRIB {
            let response = player_prop_attrib_empty_response();
            self.emit(
                "local_player_prop_attrib_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response.command)),
                    ("body_len", Value::from(response.body.len() as u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_ATD_INFO {
            let uin = self.uin as u64;
            let response = atd_grow_sync_info(uin, ATD_TECH_POINT);
            self.emit(
                "local_atd_grow_info_response",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response.command)),
                    ("uin", Value::from(uin)),
                    ("main_level", Value::from(4u64)),
                    ("trap_types", Value::from("main30+ex26")),
                    ("branch_level", Value::from(4u64)),
                    ("body_len", Value::from(response.body.len() as u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if command == REQ_UPGRADE_ATD_TRAP || command == REQ_CANCEL_UPGRADE_ATD_TRAP {
            // 本体 0..39 已是满级 4；分支前置需要唯一解锁卡，先只回当前状态。
            let trap_type = if packet.body.len() >= 4 {
                u32::from_be_bytes([packet.body[0], packet.body[1], packet.body[2], packet.body[3]])
            } else {
                0
            };
            let response = atd_grow_sync_info(self.uin as u64, ATD_TECH_POINT);
            self.emit(
                "local_atd_grow_upgrade_ignored",
                vec![
                    ("request_cmd", Value::from(command)),
                    ("response_cmd", Value::from(response.command)),
                    ("trap_type", Value::from(trap_type)),
                    ("main_level", Value::from(4u64)),
                    ("branch_level", Value::from(0u64)),
                ],
            );
            return self.send_application_response(command, &response).await;
        }
        if SILENT_CLIENT_NOTIFICATIONS.contains(&command) {
            self.emit(
                "zone_client_notification_ignored",
                vec![
                    ("command", Value::from(command)),
                    ("body_len", Value::from(packet.body.len() as u64)),
                ],
            );
            return Ok(());
        }
        self.emit(
            "zone_application_unimplemented",
            vec![
                ("command", Value::from(command)),
                ("application", Value::from(nz_domain::hex::hex_lower(&app))),
                ("body_len", Value::from(packet.body.len() as u64)),
                ("body_preview", Value::from(nz_domain::hex::hex_lower(&packet.body[..packet.body.len().min(32)]))),
            ],
        );
        Ok(())
    }

    pub async fn run(&mut self, stop: watch::Receiver<bool>) -> Result<(), ConnError> {
        self.handshake(stop.clone()).await?;
        loop {
            let frame = match self.receive(stop.clone()).await? {
                Some(f) => f,
                None => break,
            };
            self.process(frame).await?;
        }
        self.emit("closed", Vec::new());
        Ok(())
    }
}

impl Drop for LobbyConnection {
    fn drop(&mut self) {
        self.detach_shared_room();
    }
}
