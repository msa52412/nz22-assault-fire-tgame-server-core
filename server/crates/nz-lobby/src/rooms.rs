//! 对齐 `nz_rooms.RoomSession`：大厅房间列表/创建/进入/离开/设置/准备/开始/退出。

use crate::packets::{quit_match_responses, zone_packet, ZONE_MAGIC};
use nz_match::registry::{hex_lower, now_secs, MatchRecord};
use nz_tdr::room::RoomCodec;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{Map, Value};
use std::path::PathBuf;

pub const SUCCESS: i64 = 33024;
/// 入站并交给 `RoomSession::handle` 的房间/对局命令：
/// 列表 41216、进入 41219、离开 41223、建房 41226、准备 41232、开始 41235、加入对局 41237、
/// 退出对局 41239、进图状态 41244、改设置 41246、PM 重连上报 61740。
pub const COMMANDS: [u16; 11] = [41216, 41219, 41223, 41226, 41232, 41235, 41237, 41239, 41244, 41246, 61740];
const PLAYER_UNREADY: i64 = 8;
const PLAYER_READY_TO_MATCH: i64 = 9;
const PLAYER_ROOM_OWNER: i64 = 4;
/// 对局记录在登记表里的有效期（秒）；`nz22-gateway` 只在该有效期内使用该局的 DSKey。
const MATCH_TTL_SECS: i64 = 6 * 3600;

/// 22 本地占位 DS 端点：客户端收到 NtfStartMatch 后直连启动器回环中继 `127.0.0.3:17779/udp`。
/// `Ip` 字段是 `inet_addr` 语义（host u32）：`127.0.0.3` = `0x0300_007F`，TDR 大端上线后字节为 `03 00 00 7F`
/// （与 `cloud_native_ping2022.handoff_key` 校验的 `>HIH = (0x8100, 0x0300007F, 17779)` 一致）。
pub const LOCAL_DS_IP: u32 = 0x0300_007F;
pub const LOCAL_DS_PORT: u16 = 17779;
/// 22 DS 线格式的 AES-128-ECB 整包密钥（占位固定值；后续 DS/隧道侧实现需共用）。
pub const LOCAL_DS_KEY: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

fn short_result(command: u16, code: i64) -> AppPacket {
    zone_packet(command, (code as u16).to_be_bytes().to_vec())
}

#[derive(Debug, Clone)]
struct Room {
    id: i64,
    name: String,
    settings: Value,
    capacity: i64,
    observers: i64,
}

pub type Emit<'a> = &'a mut dyn FnMut(&str, Map<String, Value>);
pub type StartLocal = Box<dyn FnMut(&Value, i64, i64) -> Result<bool, String> + Send>;
/// 由 Rust 主机监督器加载目标地图（StartMatch 前调用；同步阻塞直到地图就绪/失败）。
pub type HostMapLoader = std::sync::Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;

/// 一局已保留的 DS 状态：`41242(NtfStartMatch)`、`41238(ResJoinMatch)`、`61739(PMReconnectInfo)`
/// 三条路径共用同一份 `match_id / DSKey / 成员表`（对应官方“按对局保留并回复 DS”）。
#[derive(Debug, Clone)]
struct MatchState {
    match_id: String,
    room_id: i64,
    ds_key: [u8; 16],
    /// `PersonMatch_LodingMember` 列表（当前单连接实现只含本玩家）。
    members: Vec<Value>,
    seat_index: u16,
    /// 客户端最近一次 `41244 ReqSetInMatch(IsInMatch)` 上报的值。
    in_match: bool,
}

pub struct RoomSession {
    uin: i64,
    nickname: String,
    room: Option<Room>,
    password: String,
    counter: i64,
    player_state: i64,
    start_local: Option<StartLocal>,
    host_map_loader: Option<HostMapLoader>,
    match_state: Option<MatchState>,
    match_seq: u64,
    /// 与 `nz22-gateway` 共享的对局 DS 登记表路径（`None`=不写，保持纯内存/测试行为）。
    match_registry: Option<PathBuf>,
    /// 当前挂接在该共享会话上的存活连接数（登录/geo/relay 等）。归零后若无进行中对局，
    /// 下个新连接复用时会清理遗留房间，避免上一轮客户端退出未发 41223 导致再建房 413。
    holders: usize,
}

fn random_ds_key() -> [u8; 16] {
    let mut key = [0u8; 16];
    if getrandom::fill(&mut key).is_err() {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((t >> ((i % 16) * 8)) as u8) ^ (0x5a_u8.wrapping_add(i as u8 * 37));
        }
    }
    key
}

impl RoomSession {
    pub fn new(uin: i64, nickname: impl Into<String>, start_local: Option<StartLocal>) -> Self {
        Self {
            uin,
            nickname: nickname.into(),
            room: None,
            password: String::new(),
            counter: 0,
            player_state: PLAYER_UNREADY,
            start_local,
            host_map_loader: None,
            match_state: None,
            match_seq: 0,
            match_registry: None,
            holders: 0,
        }
    }

    /// 连接挂接到共享房间会话时计数 +1（`attach_shared_room` 调用）。
    pub fn attach_holder(&mut self) {
        self.holders = self.holders.saturating_add(1);
    }

    /// 连接关闭时计数 -1（`LobbyConnection::drop` 调用）。
    pub fn detach_holder(&mut self) {
        self.holders = self.holders.saturating_sub(1);
    }

    /// 复用一个已登记的共享会话前调用：若旧连接已全部断开且没有进行中的对局，
    /// 说明上次客户端退出时未走 41223 离开房间，清掉残留房间，避免建房返回 413。
    pub fn reset_if_stale(&mut self) -> bool {
        if self.holders == 0 && self.match_state.is_none() && self.room.is_some() {
            self.room = None;
            self.password.clear();
            self.player_state = PLAYER_UNREADY;
            true
        } else {
            false
        }
    }

    /// 配置对局 DS 登记表（22 本地服务端由 CLI `--match-registry` 传入）。
    pub fn set_match_registry(&mut self, path: Option<PathBuf>) {
        self.match_registry = path;
    }

    pub fn in_room(&self) -> bool {
        self.room.is_some()
    }

    pub fn set_host_map_loader(&mut self, loader: HostMapLoader) {
        self.host_map_loader = Some(loader);
    }

    /// 多用户模式握手解析出账号后同步房主 UIN（建房前调用）。
    pub fn set_uin(&mut self, uin: i64) {
        self.uin = uin;
    }

    /// `GameServerInfo`：固定本机交接点 `127.0.0.3:17779` + 本局随机 DSKey + 空 Domain。
    fn ds_info_json(ds_key: &[u8; 16]) -> Value {
        let mut ds = Map::new();
        ds.insert("Ip".into(), Value::from(LOCAL_DS_IP));
        ds.insert("Port".into(), Value::from(LOCAL_DS_PORT));
        ds.insert("DSKey".into(), Value::Array(ds_key.iter().map(|b| Value::from(*b)).collect()));
        ds.insert("Domain".into(), Value::from(""));
        ds.insert("IsUseDomain".into(), Value::from(0));
        Value::Object(ds)
    }

    /// 单个 `PersonMatch_LodingMember`：字段对应客户端 `LoadPlayerProp(Uin,Exp,RoleID,WeaponId)` 与
    /// `UpdateLoadingPlayerPropInfo(Uin,MatchLevel,Flag)` 的读取来源。
    ///
    /// 角色/武器必须填 22 版 `DefaultItemLibrary.ini` 里的有效 nItemID（已解密核对）：
    /// 填 0 时客户端 `LoadPlayerProp(RoleID=0,WeaponId=0)` → 角色组件解析不到 Family/arms →
    /// 每帧 `FatalError Can't find first arms ... FamilyID:0` → 卡加载门（见 `docs/22加载卡点对照25版DS逻辑.md`）。
    /// - RolePropId：`BaseArmy`（金战云，Location=10 角色槽默认角色）nItemID=100061
    /// - MainWeaponPropId：`M4A1` nItemID=100001
    const DEFAULT_ROLE_PROP_ID: i64 = 100061;
    const DEFAULT_MAIN_WEAPON_PROP_ID: i64 = 100001;

    fn member_json(&self) -> Value {
        let mut member = Map::new();
        member.insert("Uin".into(), Value::from(self.uin));
        member.insert("Alias".into(), Value::from(""));
        member.insert("Nickname".into(), Value::from(self.nickname.clone()));
        member.insert("PMTitleName".into(), Value::from(""));
        member.insert("Camp".into(), Value::from(1));
        member.insert("LestChampion".into(), Value::from(0));
        member.insert("Experience".into(), Value::from(0));
        member.insert("MainWeaponPropId".into(), Value::from(Self::DEFAULT_MAIN_WEAPON_PROP_ID));
        member.insert("MainWeaponSkinItemId".into(), Value::from(0));
        member.insert("RolePropId".into(), Value::from(Self::DEFAULT_ROLE_PROP_ID));
        member.insert("ReLiveFlag".into(), Value::from(0));
        member.insert("Level".into(), Value::from(100));
        member.insert("Flag".into(), Value::from(0));
        Value::Object(member)
    }

    /// 把当前对局写入登记表（`nz22-gateway` 的 battle UDP 按 uin 查 DSKey）。
    fn publish_registry(&self, emit: Emit<'_>) -> bool {
        let Some(path) = &self.match_registry else {
            return true;
        };
        let Some(st) = &self.match_state else {
            return false;
        };
        let now = now_secs() as i64;
        let (map_id, mode_id) = self
            .room
            .as_ref()
            .map(|r| {
                (
                    r.settings["MapId"].as_i64().unwrap_or(1).max(1),
                    r.settings["ModeId"].as_i64().unwrap_or(1).max(1),
                )
            })
            .unwrap_or((1, 1));
        let rec = MatchRecord {
            uin: self.uin,
            room_id: st.room_id,
            match_id: st.match_id.clone(),
            ds_key: st.ds_key,
            ds_host: "127.0.0.3".into(),
            ds_port: LOCAL_DS_PORT,
            map_id,
            mode_id,
            members: st.members.len().max(1) as i64,
            created_at_secs: now,
            expires_at_secs: now + MATCH_TTL_SECS,
        };
        match nz_match::registry::publish(path, &rec) {
            Ok(()) => {
                let mut fields = Map::new();
                fields.insert("uin".into(), Value::from(self.uin));
                fields.insert("room_id".into(), Value::from(st.room_id));
                fields.insert("match_id".into(), Value::from(st.match_id.clone()));
                fields.insert("ds_key".into(), Value::from(hex_lower(&st.ds_key)));
                fields.insert("path".into(), Value::from(path.to_string_lossy().to_string()));
                emit("local_match_ds_reserved", fields);
                true
            }
            Err(e) => {
                let mut fields = Map::new();
                fields.insert("uin".into(), Value::from(self.uin));
                fields.insert("error".into(), Value::from(e.to_string()));
                emit("local_match_registry_failed", fields);
                false
            }
        }
    }

    /// 释放当前对局（退出/离开时）：删除登记表记录并清状态，返回被释放的对局（若有）。
    fn release_match(&mut self, emit: Emit<'_>) -> Option<MatchState> {
        let st = self.match_state.take()?;
        if let Some(path) = &self.match_registry {
            let _ = nz_match::registry::remove(path, self.uin);
        }
        let mut fields = Map::new();
        fields.insert("uin".into(), Value::from(self.uin));
        fields.insert("room_id".into(), Value::from(st.room_id));
        fields.insert("match_id".into(), Value::from(st.match_id.clone()));
        emit("local_match_ds_released", fields);
        Some(st)
    }

    fn info(&self) -> Value {
        let room = self.room.as_ref().expect("room");
        let mut player = Map::new();
        player.insert("Uin".into(), Value::from(self.uin));
        player.insert("NickName".into(), Value::from(self.nickname.clone()));
        player.insert("State".into(), Value::from(self.player_state));
        player.insert("Flags".into(), Value::from(PLAYER_ROOM_OWNER));
        player.insert("SeatIndex".into(), Value::from(0));
        player.insert("SpecEquipFlags".into(), Value::from(0));
        player.insert("PMTitleName".into(), Value::from(""));
        player.insert("CardId".into(), Value::from(0));
        player.insert("KZFightPower".into(), Value::from(0));
        let mut m = Map::new();
        m.insert("RoomId".into(), Value::from(room.id));
        m.insert("DisplayeId".into(), Value::from(1));
        m.insert("QQTalkRoomId".into(), Value::from(0));
        m.insert("SubChannelId".into(), Value::from(1));
        m.insert("Name".into(), Value::from(room.name.clone()));
        m.insert("MatchSettings".into(), room.settings.clone());
        m.insert("FighterCapacity".into(), Value::from(room.capacity));
        m.insert("ObserverCapacity".into(), Value::from(room.observers));
        m.insert("FighterCount".into(), Value::from(1));
        m.insert("ObserverCount".into(), Value::from(0));
        m.insert("PlayerCount".into(), Value::from(1));
        m.insert("PlayerInfos".into(), Value::Array(vec![Value::Object(player)]));
        m.insert("ClanName".into(), Value::from(""));
        Value::Object(m)
    }

    fn entered(&self, codec: &RoomCodec) -> Result<AppPacket, ProtocolError> {
        let mut m = Map::new();
        m.insert("Result".into(), Value::from(SUCCESS));
        m.insert("RoomInfo".into(), self.info());
        let body = codec.encode("ZN2C_ResEnterMatchRoom", &Value::Object(m))?;
        Ok(zone_packet(41221, body))
    }

    fn enter_error(codec: &RoomCodec, code: i64) -> Result<AppPacket, ProtocolError> {
        let mut m = Map::new();
        m.insert("Result".into(), Value::from(code));
        m.insert("RoomInfo".into(), Value::Object(Map::new()));
        let body = codec.encode("ZN2C_ResEnterMatchRoom", &Value::Object(m))?;
        Ok(zone_packet(41221, body))
    }

    /// `codec` 由调用方按协议版本传入（21 用 `RoomCodec::embedded_21()`，22 用 `RoomCodec::embedded_22()`）。
    pub fn handle(&mut self, request: &AppPacket, emit: Emit<'_>, codec: &RoomCodec) -> Result<Vec<AppPacket>, ProtocolError> {
        if request.magic != ZONE_MAGIC {
            return Err(proto("Room messages require zone magic"));
        }
        match request.command {
            41216 => {
                let query = codec.decode("C2ZN_ReqMatchRoomList", &request.body)?;
                let filter = &query["FilterInfo"];
                let mode_id = filter["ModeId"].as_i64().unwrap_or(0);
                let map_id = filter["MapId"].as_i64().unwrap_or(0);
                let mut rooms = Vec::new();
                if let Some(room) = &self.room {
                    let s = &room.settings;
                    let matches = (mode_id == 0 || s["ModeId"].as_i64() == Some(mode_id))
                        && (map_id == 0 || s["MapId"].as_i64() == Some(map_id));
                    let start_index = query.get("StartIndex").and_then(Value::as_i64).unwrap_or(0);
                    let room_count = query.get("RoomCount").and_then(Value::as_i64).unwrap_or(0);
                    if matches && start_index == 0 && room_count > 0 {
                        let mut rm = Map::new();
                        rm.insert("Id".into(), Value::from(room.id));
                        rm.insert("DisplayeId".into(), Value::from(1));
                        rm.insert("QQTalkRoomId".into(), Value::from(0));
                        rm.insert("Name".into(), Value::from(room.name.clone()));
                        rm.insert("OwnerName".into(), Value::from(self.nickname.clone()));
                        rm.insert("MatchSettings".into(), room.settings.clone());
                        rm.insert("FighterCapacity".into(), Value::from(room.capacity));
                        rm.insert("FighterCount".into(), Value::from(1));
                        rm.insert("ObserverCapacity".into(), Value::from(room.observers));
                        rm.insert("ObserverCount".into(), Value::from(0));
                        rm.insert("ClanName".into(), Value::from(""));
                        rooms.push(Value::Object(rm));
                    }
                }
                let count = rooms.len();
                let mut m = Map::new();
                m.insert("Result".into(), Value::from(SUCCESS));
                m.insert("TotalRoomNum".into(), Value::from(count as u64));
                m.insert("RoomCount".into(), Value::from(count as u64));
                m.insert("RoomInfos".into(), Value::Array(rooms));
                let body = codec.encode("ZN2C_ResMatchRoomList", &Value::Object(m))?;
                let mut fields = Map::new();
                fields.insert("count".into(), Value::from(count as u64));
                emit("local_room_list", fields);
                Ok(vec![zone_packet(41218, body)])
            }
            41226 => {
                let values = codec.decode("C2ZN_ReqCreateMatchRoom", &request.body)?;
                if self.room.is_some() {
                    return Ok(vec![short_result(41227, 413)]);
                }
                let fighters = values["FighterCapacity"].as_i64().unwrap_or(0);
                let observers = values["ObserverCapacity"].as_i64().unwrap_or(0);
                let name = values["Name"].as_str().unwrap_or("").to_string();
                let name_len = nz_tdr::gbk::encode(&name).map(|v| v.len()).unwrap_or(usize::MAX);
                if !(1..=32).contains(&fighters)
                    || !(0..=32).contains(&observers)
                    || fighters + observers > 32
                    || name.is_empty()
                    || name_len > 64
                {
                    return Ok(vec![short_result(41227, 352)]);
                }
                self.counter += 1;
                let settings = values["MatchSettings"].clone();
                self.room = Some(Room {
                    id: self.counter,
                    name: name.clone(),
                    settings: settings.clone(),
                    capacity: fighters,
                    observers,
                });
                self.password = values["Password"].as_str().unwrap_or("").to_string();
                self.player_state = PLAYER_UNREADY;
                let mut fields = Map::new();
                fields.insert("room_id".into(), Value::from(self.counter));
                fields.insert("name".into(), Value::from(name));
                fields.insert("settings".into(), settings);
                emit("local_room_created", fields);
                Ok(vec![
                    short_result(41227, SUCCESS),
                    self.entered(codec)?,
                    zone_packet(41250, 0u32.to_be_bytes().to_vec()),
                ])
            }
            41219 => {
                let values = codec.decode("C2ZN_ReqEnterMatchRoomById", &request.body)?;
                let room_id = values["RoomId"].as_i64().unwrap_or(0);
                let invalid = self.room.as_ref().map(|r| r.id != room_id).unwrap_or(true);
                if invalid {
                    return Ok(vec![Self::enter_error(codec, 352)?]);
                }
                if values["Password"].as_str().unwrap_or("") != self.password {
                    return Ok(vec![Self::enter_error(codec, 401)?]);
                }
                Ok(vec![self.entered(codec)?])
            }
            41223 => {
                let values = codec.decode("C2ZN_ReqLeaveMatchRoom", &request.body)?;
                let code = if self.room.is_some() { SUCCESS } else { 405 };
                self.release_match(emit);
                self.room = None;
                self.password = String::new();
                self.player_state = PLAYER_UNREADY;
                let mut fields = Map::new();
                fields.insert("reason".into(), values["Reason"].clone());
                emit("local_room_left", fields);
                let mut m = Map::new();
                m.insert("Result".into(), Value::from(code));
                m.insert("Reason".into(), values["Reason"].clone());
                let body = codec.encode("ZN2C_ResLeaveMatchRoom", &Value::Object(m))?;
                Ok(vec![zone_packet(41224, body)])
            }
            41246 => {
                let values = codec.decode("C2ZN_ReqSetMatchSettings", &request.body)?;
                if self.room.is_none() {
                    let mut m = Map::new();
                    m.insert("Result".into(), Value::from(405));
                    m.insert("MatchSettings".into(), Value::Object(Map::new()));
                    let body = codec.encode("ZN2C_ResSetMatchSettings", &Value::Object(m))?;
                    return Ok(vec![zone_packet(41776, body)]);
                }
                let settings = values["MatchSettings"].clone();
                if let Some(room) = &mut self.room {
                    room.settings = settings.clone();
                }
                let mut m = Map::new();
                m.insert("Result".into(), Value::from(SUCCESS));
                m.insert("MatchSettings".into(), settings);
                let res_body = codec.encode("ZN2C_ResSetMatchSettings", &Value::Object(m))?;
                let ntf_body = codec.encode("ZN2C_NtfSetMatchSettings", &values)?;
                Ok(vec![zone_packet(41776, res_body), zone_packet(41247, ntf_body)])
            }
            41239 => {
                let mut replies = quit_match_responses(request, 0)?;
                let released = self.release_match(emit).is_some();
                if released {
                    // DS 退出通知：`ZN2C_NtfDSExit(Result u16)`。
                    replies.push(zone_packet(41261, (SUCCESS as u16).to_be_bytes().to_vec()));
                }
                let mut fields = Map::new();
                fields.insert(
                    "room_id".into(),
                    self.room.as_ref().map(|r| Value::from(r.id)).unwrap_or(Value::Null),
                );
                fields.insert("client_kept_alive".into(), Value::Bool(true));
                fields.insert("match_authority_allocated".into(), Value::Bool(false));
                fields.insert("ds_exit_notified".into(), Value::Bool(released));
                emit("local_match_quit_acknowledged", fields);
                Ok(replies)
            }
            41235 => {
                if request.body != [0u8] {
                    return Err(proto("StartMatch requires zero padding"));
                }
                if self.room.is_some() && self.start_local.is_some() {
                    let (settings, room_id) = {
                        let room = self.room.as_ref().unwrap();
                        (room.settings.clone(), room.id)
                    };
                    let result = (self.start_local.as_mut().unwrap())(&settings, self.uin, room_id);
                    let mut accepted = false;
                    match result {
                        Ok(v) => accepted = v,
                        Err(error) => {
                            let mut fields = Map::new();
                            fields.insert("room_id".into(), Value::from(room_id));
                            fields.insert("error".into(), Value::from(error));
                            fields.insert("distinct_from_real_ds".into(), Value::Bool(true));
                            fields.insert("match_authority_allocated".into(), Value::Bool(false));
                            emit("local_match_local_travel_rejected", fields);
                        }
                    }
                    if accepted {
                        let mut fields = Map::new();
                        fields.insert("room_id".into(), Value::from(room_id));
                        fields.insert("uin".into(), Value::from(self.uin));
                        fields.insert("distinct_from_real_ds".into(), Value::Bool(true));
                        fields.insert("match_authority_allocated".into(), Value::Bool(false));
                        fields.insert("authority_kind".into(), Value::from("ue3_local_authority_candidate"));
                        fields.insert("travel_verified".into(), Value::Bool(false));
                        emit("local_match_local_travel_requested", fields);
                        return Ok(Vec::new());
                    }
                }
                // 22：按正式 DS 流程应答 `ZN2C_ResStartMatch(SUCCESS)` 并下发 `ZN2C_NtfStartMatch`（DSInfo + 成员）。
                // 同一房间内重复 StartMatch 复用已保留的对局（match_id / DSKey / 成员表），保证
                // `41242`、`41238(ResJoinMatch)`、`61739(PMReconnectInfo)` 三处 DSInfo 一致。
                if codec.has_structure("ZN2C_NtfStartMatch") {
                    let Some(room) = self.room.as_ref() else {
                        emit("local_match_start_no_room", Map::new());
                        return Ok(vec![short_result(41236, 405)]);
                    };
                    let room_id = room.id;
                    if self.match_state.is_none() {
                        let settings_snapshot = self
                            .room
                            .as_ref()
                            .map(|r| r.settings.clone())
                            .unwrap_or_else(|| Value::Object(Map::new()));
                        if let Some(loader) = self.host_map_loader.clone() {
                            match loader(&settings_snapshot) {
                                Ok(()) => {
                                    let mut fields = Map::new();
                                    fields.insert("room_id".into(), Value::from(room_id));
                                    fields.insert("uin".into(), Value::from(self.uin));
                                    fields.insert("settings".into(), settings_snapshot.clone());
                                    emit("local_match_host_map_ready", fields);
                                }
                                Err(error) => {
                                    let mut fields = Map::new();
                                    fields.insert("room_id".into(), Value::from(room_id));
                                    fields.insert("uin".into(), Value::from(self.uin));
                                    fields.insert("error".into(), Value::from(error));
                                    emit("local_match_host_map_failed", fields);
                                    return Ok(vec![short_result(41236, 412)]);
                                }
                            }
                        }
                        self.match_seq += 1;
                        let match_id = format!("r{}-m{}", room_id, self.match_seq);
                        let state = MatchState {
                            match_id,
                            room_id,
                            ds_key: random_ds_key(),
                            members: vec![self.member_json()],
                            seat_index: 0,
                            in_match: false,
                        };
                        self.match_state = Some(state);
                        self.publish_registry(emit);
                    }
                    let st = self.match_state.as_ref().expect("match state allocated");
                    let (ds_key, match_id, count) = (st.ds_key, st.match_id.clone(), st.members.len());
                    let mut ntf = Map::new();
                    ntf.insert("Result".into(), Value::from(SUCCESS));
                    ntf.insert("DSInfo".into(), Self::ds_info_json(&ds_key));
                    ntf.insert("Count".into(), Value::from(count));
                    ntf.insert(
                        "Members".into(),
                        Value::Array(self.match_state.as_ref().unwrap().members.clone()),
                    );
                    let body = codec.encode("ZN2C_NtfStartMatch", &Value::Object(ntf))?;
                    let mut fields = Map::new();
                    fields.insert("room_id".into(), Value::from(room_id));
                    fields.insert("uin".into(), Value::from(self.uin));
                    fields.insert("match_id".into(), Value::from(match_id));
                    fields.insert("ds_ip".into(), Value::from("127.0.0.3"));
                    fields.insert("ds_port".into(), Value::from(LOCAL_DS_PORT));
                    fields.insert("ds_key".into(), Value::from(hex_lower(&ds_key)));
                    fields.insert("members".into(), Value::from(count));
                    emit("local_match_start_ds_issued", fields);
                    return Ok(vec![short_result(41236, SUCCESS), zone_packet(41242, body)]);
                }
                let code = if self.room.is_none() { 405 } else { 412 };
                let mut fields = Map::new();
                fields.insert(
                    "room_id".into(),
                    self.room.as_ref().map(|r| Value::from(r.id)).unwrap_or(Value::Null),
                );
                emit("local_match_start_pending_ds", fields);
                Ok(vec![short_result(41236, code)])
            }
            41232 => {
                if request.body != [0u8] {
                    return Err(proto("Ready request requires zero padding byte"));
                }
                let mut fields = Map::new();
                fields.insert("in_room".into(), Value::Bool(self.room.is_some()));
                emit("local_room_ready", fields);
                if self.room.is_none() {
                    return Ok(Vec::new());
                }
                self.player_state = PLAYER_READY_TO_MATCH;
                let mut m = Map::new();
                m.insert("SeatIndex".into(), Value::from(0));
                m.insert("ReadyState".into(), Value::from(self.player_state));
                let body = codec.encode("ZN2C_NtfSetReady", &Value::Object(m))?;
                Ok(vec![zone_packet(41234, body)])
            }
            41237 => {
                // 加入对局/断线重进：官方 `ZN2C_ResJoinMatch` 与 `41242` 同形（Result + DSInfo + Members）。
                let values = codec.decode("C2ZN_ReqJoinMatch", &request.body)?;
                let play_mode = values["PlayMode"].as_i64().unwrap_or(0);
                let Some(st) = self.match_state.as_ref() else {
                    let mut m = Map::new();
                    m.insert("Result".into(), Value::from(405));
                    m.insert("DSInfo".into(), Value::Object(Map::new()));
                    m.insert("Count".into(), Value::from(0));
                    m.insert("Members".into(), Value::Array(Vec::new()));
                    let body = codec.encode("ZN2C_ResJoinMatch", &Value::Object(m))?;
                    let mut fields = Map::new();
                    fields.insert("play_mode".into(), Value::from(play_mode));
                    fields.insert("result".into(), Value::from(405));
                    emit("local_match_join_ds_rejected", fields);
                    return Ok(vec![zone_packet(41238, body)]);
                };
                let (ds_key, match_id, count) = (st.ds_key, st.match_id.clone(), st.members.len());
                let members = st.members.clone();
                // 重进时确保网关侧登记仍然有效（登记表可能被清理/对局记录过期前补写）。
                self.publish_registry(emit);
                let mut m = Map::new();
                m.insert("Result".into(), Value::from(SUCCESS));
                m.insert("DSInfo".into(), Self::ds_info_json(&ds_key));
                m.insert("Count".into(), Value::from(count));
                m.insert("Members".into(), Value::Array(members));
                let body = codec.encode("ZN2C_ResJoinMatch", &Value::Object(m))?;
                let mut fields = Map::new();
                fields.insert("play_mode".into(), Value::from(play_mode));
                fields.insert("match_id".into(), Value::from(match_id));
                fields.insert("ds_key".into(), Value::from(hex_lower(&ds_key)));
                fields.insert("members".into(), Value::from(count));
                emit("local_match_join_ds_issued", fields);
                Ok(vec![zone_packet(41238, body)])
            }
            41244 => {
                // 进图状态上报（客户端加载成功时 IsInMatch=1）：回 `41245 NtfSetInMatch(SeatIndex)`，
                // 并把该成员在 `41333 NtfLoadingPlayer` 里的 `Flag` 置 1（已加载）；否则客户端加载屏
                // “加载完成 x / 房间总人数 n”会一直停在 0，加载流程不结束。
                let values = codec.decode("C2ZN_ReqSetInMatch", &request.body)?;
                let is_in_match = values["IsInMatch"].as_i64().unwrap_or(0) != 0;
                let my_uin = self.uin;
                let seat = if let Some(st) = self.match_state.as_mut() {
                    st.in_match = is_in_match;
                    for m in st.members.iter_mut() {
                        if m.get("Uin").and_then(Value::as_i64) == Some(my_uin) {
                            if let Some(obj) = m.as_object_mut() {
                                obj.insert(
                                    "Flag".into(),
                                    Value::from(if is_in_match { 1 } else { 0 }),
                                );
                            }
                        }
                    }
                    st.seat_index
                } else {
                    0
                };
                let mut out = Vec::new();
                let mut m = Map::new();
                m.insert("SeatIndex".into(), Value::from(seat));
                let body = codec.encode("ZN2C_NtfSetInMatch", &Value::Object(m))?;
                out.push(zone_packet(41245, body));
                if let Some(st) = self.match_state.as_ref() {
                    if codec.has_structure("ZN2C_NtfLoadingPlayer") {
                        let mut lp = Map::new();
                        lp.insert("Count".into(), Value::from(st.members.len()));
                        lp.insert("Members".into(), Value::Array(st.members.clone()));
                        let body = codec.encode("ZN2C_NtfLoadingPlayer", &Value::Object(lp))?;
                        out.push(zone_packet(41333, body));
                    }
                }
                let mut fields = Map::new();
                fields.insert("in_match".into(), Value::Bool(is_in_match));
                fields.insert("seat".into(), Value::from(seat));
                emit("local_match_set_in_match", fields);
                Ok(out)
            }
            61740 => {
                // PM 重连上报：`C2ZN_NtfPMReconnect(IsReconnect u16)` → `61739 ZN2C_NtfPMReconnectInfo(Result, DSInfo, ModeId, SubModeId, MapId, OnlineMatchType)`。
                let values = codec.decode("C2ZN_NtfPMReconnect", &request.body)?;
                let is_reconnect = values["IsReconnect"].as_i64().unwrap_or(0);
                let settings = self
                    .room
                    .as_ref()
                    .map(|r| r.settings.clone())
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let mode_id = settings["ModeId"].as_i64().unwrap_or(0);
                let sub_mode_id = settings["SubModeId"].as_i64().unwrap_or(0);
                let map_id = settings["MapId"].as_i64().unwrap_or(0);
                let online_match_type = settings["Type"].as_i64().unwrap_or(0);
                let st = self.match_state.as_ref().map(|s| (s.ds_key, s.match_id.clone()));
                let mut m = Map::new();
                if let Some((ds_key, _)) = &st {
                    m.insert("Result".into(), Value::from(SUCCESS));
                    m.insert("DSInfo".into(), Self::ds_info_json(ds_key));
                } else {
                    m.insert("Result".into(), Value::from(405));
                    m.insert("DSInfo".into(), Value::Object(Map::new()));
                }
                m.insert("ModeId".into(), Value::from(mode_id));
                m.insert("SubModeId".into(), Value::from(sub_mode_id));
                m.insert("MapId".into(), Value::from(map_id));
                m.insert("OnlineMatchType".into(), Value::from(online_match_type));
                let body = codec.encode("ZN2C_NtfPMReconnectInfo", &Value::Object(m))?;
                if st.is_some() {
                    self.publish_registry(emit);
                }
                let mut fields = Map::new();
                fields.insert("is_reconnect".into(), Value::from(is_reconnect));
                fields.insert("has_match".into(), Value::Bool(st.is_some()));
                fields.insert(
                    "match_id".into(),
                    st.as_ref().map(|(_, m)| Value::from(m.clone())).unwrap_or(Value::Null),
                );
                emit("local_match_pm_reconnect_info", fields);
                Ok(vec![zone_packet(61739, body)])
            }
            _ => Err(proto("Unsupported room command")),
        }
    }
}
