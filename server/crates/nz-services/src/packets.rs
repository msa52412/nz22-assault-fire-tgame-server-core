//! 原生应用包构建器（对齐 `nz_currency`、`nz_shop.prop_updates`、`nz_player`、
//! `nz_geo`、`nz_zone`、`nz_channels`、`nz_exit_protocol`）。

use nz_store::shop::row_json_to_item;
use nz_store::StoreError;
use nz_tdr::player::PlayerCodec;
use nz_tdr::prop::encode_prop;
use nz_wire::{AppPacket, ProtocolError};
use serde_json::{json, Map, Value};

pub const ZONE_MAGIC: u16 = 12867;
pub const GEO_MAGIC: u16 = 33282;
pub const DEFAULT_BALANCE_POINT: i64 = 99999999;
pub const DEFAULT_BALANCE_GP: i64 = 0;
pub const MAX_BALANCE: i64 = 2_147_483_647;

pub fn zone_packet(command: u16, body: Vec<u8>) -> AppPacket {
    AppPacket { command, body, extra_header: Vec::new(), magic: ZONE_MAGIC }
}

pub fn geo_packet(command: u16, body: Vec<u8>) -> AppPacket {
    AppPacket { command, body, extra_header: Vec::new(), magic: GEO_MAGIC }
}

fn proto(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(message)
}

// ---------------- 货币/钱包（A00A）

const PROPERTY_PREFIX_LEN: usize = 4 + 2 + 4 * 7 + 4 + 2; // flags i32, reason u16, 8×i32, count i16

fn property_prefix(flags: i32, reason: u16, a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32, h: i32, count: i16) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROPERTY_PREFIX_LEN);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&reason.to_be_bytes());
    for v in [a, b, c, d, e, f, g, h] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&count.to_be_bytes());
    out
}

const EMPTY_PROPERTY_TAIL: [u8; 22] = [0u8; 22];

fn balance(name: &str, value: i64) -> Result<i64, ProtocolError> {
    if !(0..=MAX_BALANCE).contains(&value) {
        return Err(proto(format!("{name} must be a nonnegative signed i32 balance")));
    }
    Ok(value)
}

pub fn balance_notification(nzx: i64, gp: i64, month: i64) -> Result<AppPacket, ProtocolError> {
    let nzx = balance("NZ", nzx)?;
    let gp = balance("GP", gp)?;
    let month = balance("Month", month)?;
    let mut body = property_prefix(19, 42, nzx as i32, 0, gp as i32, month as i32, 0, 0, 0, 0, 0);
    body.extend_from_slice(&EMPTY_PROPERTY_TAIL);
    Ok(zone_packet(40970, body))
}

/// 对齐 `nz_shop.prop_updates`：每包最多 100 条，OpType u16 + 70 字节 PropInfo。
pub fn prop_updates(uin: i64, updates: &[(i64, Value)], reason: i64, now: i64) -> Result<Vec<AppPacket>, StoreError> {
    let mut packets = Vec::new();
    for batch in updates.chunks(100) {
        let mut body = property_prefix(8, reason as u16, 0, 0, 0, 0, 0, 0, 0, 0, batch.len() as i16);
        for (op, row) in batch {
            body.extend_from_slice(&(*op as u16).to_be_bytes());
            let item = row_json_to_item(row)
                .ok_or_else(|| StoreError::Db("prop update row invalid".into()))?;
            body.extend_from_slice(&encode_prop(uin as u64, &item.wire_item(), now));
        }
        body.extend_from_slice(&EMPTY_PROPERTY_TAIL);
        packets.push(zone_packet(40970, body));
    }
    Ok(packets)
}

// ---------------- 玩家信息（A005/A00D）

pub const ROLE_TYPE_REGULAR: i64 = 1;

pub fn player_notification(
    codec: &PlayerCodec,
    uin: i64,
    role_gid: i64,
    role_type: i64,
    tgame_point: i64,
    gold_point: i64,
    month_point: i64,
    happy_point: i64,
    deposit_expansion_capacity: i64,
) -> Result<AppPacket, ProtocolError> {
    if !(0..=1000).contains(&deposit_expansion_capacity) {
        return Err(proto("DepositExpansionCapacity must be an integer in 0..1000"));
    }
    let values = json!({
        "Uin": uin,
        "NickName": "OfflinePlayer",
        "Level": 100,
        // 客户端账号等级/军衔由 Experience 查 LocalRankData.RankDatas 表计算：
        // 1 级阈值 0，100 级（大统帅）阈值 9,574,910。
        "Experience": 9_574_910,
        // 猎场天赋进化等级（PlayerEvolutionLevel）由 EvolutionPoint 查 EVRankDatas（0..30）计算：
        // 30 级（满级）阈值 25,600。
        "EvolutionPoint": 25_600,
        "TalentLevel": 1,
        "CreditScore": 100,
        "CurRoleGID": role_gid,
        "RoleType": role_type,
        "TGamePoint": tgame_point,
        "GoldPoint": gold_point,
        "MonthPoint": month_point,
        "HappyPoint": happy_point,
        "DepositExpansionCapacity": deposit_expansion_capacity,
    });
    let player = codec.encode_structure("PlayerInfo", &values)?;
    let mut body = 33024u16.to_be_bytes().to_vec();
    body.extend_from_slice(&player);
    Ok(zone_packet(40965, body))
}

pub fn role_type_notification(role_type: i64) -> Result<AppPacket, ProtocolError> {
    if role_type < 0 {
        return Err(proto("RoleType must be an unsigned 64-bit integer"));
    }
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&((role_type as u64) & 0xFFFF_FFFF).to_be_bytes()[4..]);
    body.extend_from_slice(&(((role_type as u64) >> 32) & 0xFFFF_FFFF).to_be_bytes()[4..]);
    Ok(zone_packet(40973, body))
}

// ---------------- 区域登录/心跳/定义（A000/A004/A0044/A002）

pub const DEFAULT_ZONE_PORT: u16 = 10170;

// ---------------- 塔防陷阱成长（ATD Grow / 研发，命令 12800~12804）

pub const ATD_TRAP_ARRAY_CAP: usize = 64;
/// `ATDTrapInfo.HasLearned` 在客户端原生处理里只取最低位（bool）：
/// `movzx eax,byte [rdi+4]; ... and eax,1`，所以“已研发完成/4 级解锁”必须发 1（奇数），发 4 会被当 false。
pub const ATD_TRAP_LEARNED: u8 = 1;
/// 22 客户端 `TGATDGrowSystemData` 的主陷阱工具表（`TGATDGrowSystemDataArray`，共 30 项）：
/// 第二字段 `ToolId` 按 E_TRAP 枚举值排列（实测自客户端内存）。
pub const ATD_MAIN_TOOL_IDS: [u32; 30] = [
    2, 5, 3, 17, 15, 8, 19, 18, 13, 1, 21, 22, 28, 12, 27, 35, 6, 9, 14, 4, 10, 11, 16, 24, 33, 36,
    37, 38, 39, 40,
];
/// 22 客户端 `TGATDGrowSystemDataArrayEx` 的 26 个分支/扩展工具 ToolId（`200 + E_Trap_Branch`）。
pub const ATD_EX_TOOL_IDS: [u32; 26] = [
    203, 204, 209, 210, 205, 206, 233, 234, 229, 230, 215, 216, 237, 235, 225, 202, 241, 201, 243,
    255, 223, 253, 254, 269, 238, 236,
];

/// `ZN2C_SyncATDInfo`（TDR 593B：Result u16 + Flag u8 + Uin u64 + TechPoint u32 +
/// ATDTrapCount u16 + ATDTrapInfo[64]，每项 TrapType u32 + HasLearned u8 + TimeRemaining u32）。
/// `Result=0(ATDTRAP_ERROR_OK)`；`HasLearned` 是 bool 位（最低位），1=已研发/升级完成；
/// 返回 30 个主陷阱 ToolId + 26 个分支 Ex ToolId（共 56 项，<=64），全部标记完成。
pub fn atd_grow_sync_info(uin: u64, tech_point: u32) -> AppPacket {
    let all_ids = ATD_MAIN_TOOL_IDS
        .iter()
        .chain(ATD_EX_TOOL_IDS.iter())
        .copied()
        .collect::<Vec<u32>>();
    let mut body = Vec::with_capacity(593);
    body.extend_from_slice(&0u16.to_be_bytes()); // Result = ATDTRAP_ERROR_OK
    body.push(0); // Flag
    body.extend_from_slice(&uin.to_be_bytes());
    body.extend_from_slice(&tech_point.to_be_bytes());
    body.extend_from_slice(&(all_ids.len() as u16).to_be_bytes());
    for i in 0..ATD_TRAP_ARRAY_CAP {
        let trap_type = all_ids.get(i).copied().unwrap_or(0);
        let learned = if i < all_ids.len() { ATD_TRAP_LEARNED } else { 0 };
        body.extend_from_slice(&trap_type.to_be_bytes());
        body.push(learned);
        body.extend_from_slice(&0u32.to_be_bytes()); // TimeRemaining
    }
    debug_assert_eq!(body.len(), 593);
    zone_packet(12801, body)
}

// ---------------- 角色/技能成长（UpgradeSkillInfo / PvmSkillInfo / PlayerPropAttrib）

/// `ZN2C_ResLevelInfo`（13573，TDR 26B）：
/// Result u16 + Uin u64 + UpgradeId i16 + Point u32 + Level u32 + Flag u16 + Extra u32。
/// 原生处理函数 `0x141b42d00`：`Result == 0x8100(33024)` 成功；`UpgradeId` at +0xa，
/// `Point` at +0xc，`Level` at +0x10，`Flag` at +0x14（==1 时状态字节=1，否则=2），`Extra` at +0x16。
pub fn level_info_response(uin: u64, upgrade_id: i16, level: u32, point: u32, flag: u16, extra: u32) -> AppPacket {
    let mut body = Vec::with_capacity(26);
    body.extend_from_slice(&33024u16.to_be_bytes());
    body.extend_from_slice(&uin.to_be_bytes());
    body.extend_from_slice(&upgrade_id.to_be_bytes());
    body.extend_from_slice(&point.to_be_bytes());
    body.extend_from_slice(&level.to_be_bytes());
    body.extend_from_slice(&flag.to_be_bytes());
    body.extend_from_slice(&extra.to_be_bytes());
    debug_assert_eq!(body.len(), 26);
    zone_packet(13573, body)
}

/// `ZN2C_ResPvmSkillInfo`（13571，TDR 20B）：
/// Result u16 + Uin u64 + PvmPoint u32 + PvmLevel u32 + PvmFlag u16。
pub fn pvm_skill_info_response(uin: u64, pvm_point: u32, pvm_level: u32, pvm_flag: u16) -> AppPacket {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&33024u16.to_be_bytes());
    body.extend_from_slice(&uin.to_be_bytes());
    body.extend_from_slice(&pvm_point.to_be_bytes());
    body.extend_from_slice(&pvm_level.to_be_bytes());
    body.extend_from_slice(&pvm_flag.to_be_bytes());
    debug_assert_eq!(body.len(), 20);
    zone_packet(13571, body)
}

/// `ZN2C_ResPlayerPropAttrib`（40994，TDR 2193B）：
/// Result u16 + PlayerPropAttribInfo(Version u8 + MaterialCount u16 + AttribMaterial[20]*8 +
/// Count u16 + PropAttrib[30]*12 + MarkCnt u16 + PropMark[128]*13)。
/// 原生处理 `0x141c67480` 只接受 `Result == 0x8100(33024)`；这里先回空属性结构（各 count=0）。
pub fn player_prop_attrib_empty_response() -> AppPacket {
    let mut body = Vec::with_capacity(2193);
    body.extend_from_slice(&33024u16.to_be_bytes());
    body.push(1); // Version
    body.extend_from_slice(&0u16.to_be_bytes()); // MaterialCount
    body.extend_from_slice(&vec![0u8; 20 * 8]);
    body.extend_from_slice(&0u16.to_be_bytes()); // Count
    body.extend_from_slice(&vec![0u8; 30 * 12]);
    body.extend_from_slice(&0u16.to_be_bytes()); // MarkCnt
    body.extend_from_slice(&vec![0u8; 128 * 13]);
    debug_assert_eq!(body.len(), 2193);
    zone_packet(40994, body)
}

/// 猎场天赋（PVE 天赋技能，命令 40972 `ZN2C_NtfPlayerTalentSkill`）。
/// TDR 定长 1561B：Result u16 + TalentSkillInfoEx(1559B)：
/// Version u8 + Uin u64 + TalentLevel u8 + TalentSuiteSel u16 + TalentSuiteCnt u16 +
/// TalentSuites[5]，每个 TalentSkillSuite 309B：
/// RestSkillPoint u8 + LearnedCount u16 + LearnedSkill[10] i32 + UpdatableCount u16 +
/// UpdatableSkill[32] { ItemID i32, IsLearned i32 } + LearnedGroup u64。
///
/// 客户端原生处理 `0x141daa9c0` / `0x141da4180`：
/// - `TalentSuiteSel >= TalentSuiteCnt - 1` 才合法，故发 Cnt=1、Sel=0；
/// - UpdatableSkill 按 ItemID 匹配客户端 `TGDefNaturalSkillList`（18 个技能 = 6 组 × 3 个 × 5 级，共 90 条）；
/// - IsLearned=3 时解析为满级状态：等级取匹配条目的 TalentLevel（1..5），状态=3（UPDATEFULL）。
/// 每组 3 选 1：路线 `2 2 2 3 2 2`，选中 6 个技能各 5 级 = 30 点（满级 30 级点数用尽）。
/// 技能组顺序（TGDefNaturalSkillList PositionIn）：
/// - 组1：1 大弹夹(100650)、2 坚不可摧(100655)、3 快速换弹(100660) → 选 2
/// - 组2：4 急速杀戮(100665)、5 急速狂热(100670)、6 不竭狂热(100675) → 选 2
/// - 组3：7 经验达人(100892)、8 穿透提升(100738)、9 赏金达人(100897) → 选 2
/// - 组4：10 强力狂热(100748)、11 强力弹药(100753)、12 伤害提升(100758) → 选 3
/// - 组5：13 生存至上(100877)、14 极限攻击(100882)、15 快速晋升(100887) → 选 2
/// - 组6：16 团队之友(101070)、17 敏捷身法(101075)、18 天生我才(101080) → 选 2
pub const HUNTING_TALENT_MAX_LEVEL: u8 = 30;
pub const HUNTING_TALENT_ROUTE: [usize; 6] = [2, 2, 2, 3, 2, 2];
/// 按路线 `2 2 2 3 2 2` 选中的 6 个技能家族基础 ItemID（每组只选 1 个）。
pub const HUNTING_TALENT_SKILL_BASE_IDS: [u32; 6] = [
    100655, // 组1-2 坚不可摧
    100670, // 组2-2 急速狂热
    100738, // 组3-2 穿透提升
    100758, // 组4-3 伤害提升
    100882, // 组5-2 极限攻击
    101075, // 组6-2 敏捷身法
];

fn push_talent_suite(body: &mut Vec<u8>, rest_skill_point: u8, updatable: &[(u32, i32)]) {
    body.push(rest_skill_point);
    body.extend_from_slice(&0u16.to_be_bytes()); // LearnedCount = 0（客户端解析器不读 LearnedSkill）
    // 动态数组按 TDR 规则只写 count 个元素（LearnedSkill[0] 为空）
    body.extend_from_slice(&(updatable.len() as u16).to_be_bytes());
    for (item_id, is_learned) in updatable {
        body.extend_from_slice(&item_id.to_be_bytes());
        body.extend_from_slice(&is_learned.to_be_bytes());
    }
    body.extend_from_slice(&0u64.to_be_bytes()); // LearnedGroup
}

pub fn hunting_talent_notification(uin: u64) -> AppPacket {
    let skills: Vec<(u32, i32)> = HUNTING_TALENT_SKILL_BASE_IDS
        .iter()
        .map(|base| (base + 4, 3))
        .collect();
    let mut body = Vec::with_capacity(77);
    body.extend_from_slice(&33024u16.to_be_bytes()); // Result = ZONE success (0x8100)
    body.push(1); // Version
    body.extend_from_slice(&uin.to_be_bytes());
    body.push(HUNTING_TALENT_MAX_LEVEL);
    body.extend_from_slice(&0u16.to_be_bytes()); // TalentSuiteSel = 0
    body.extend_from_slice(&1u16.to_be_bytes()); // TalentSuiteCnt = 1
    // 动态数组 TalentSuites 只写 TalentSuiteCnt=1 个套件；
    // Suite 0：路线 2 2 2 3 2 2 选中的 6 个技能（5 级条目 base+4）状态 3（UPDATEFULL）；
    // 6×5=30 点正好用完 30 级总天赋点，剩余 0。
    push_talent_suite(&mut body, 0, &skills);
    debug_assert_eq!(body.len(), 77);
    zone_packet(40972, body)
}

pub fn zone_heartbeat_notification(now: i64) -> AppPacket {
    zone_packet(65297, (now as i32).to_be_bytes().to_vec())
}

pub fn zone_heartbeat_response(packet: &AppPacket) -> Result<AppPacket, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != 40964 || packet.body.len() != 1 {
        return Err(proto("ReqHeartbeat must have one Padding byte"));
    }
    Ok(zone_packet(65296, vec![0]))
}

pub fn zone_define_response(packet: &AppPacket) -> Result<AppPacket, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != 41476 || !packet.body.is_empty() {
        return Err(proto("ReqGetPlayerDefineInfo has empty body"));
    }
    let mut body = Vec::with_capacity(6);
    body.extend_from_slice(&33024u16.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    Ok(zone_packet(41477, body))
}

/// `C2ZN_ReqLogin` 解析结果。
/// 21 版 body 为 22 字节；22 版末尾追加 `Is64Bit(u16)` + `Version(string: u32 长度 + GBK 字节含 NUL)` + `IsNewUI(u16)`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequest {
    pub requested_channel: u32,
    /// 22 版扩展字段：是否 64 位（21 版为 None）。
    pub is64_bit: Option<u16>,
    /// 22 版扩展字段：客户端版本字符串，如 `1.0.0.1`（21 版为 None）。
    pub version: Option<String>,
    /// 22 版扩展字段：是否新 UI（21 版为 None）。
    pub is_new_ui: Option<u16>,
}

pub fn parse_login_request(body: &[u8]) -> Result<LoginRequest, ProtocolError> {
    if body.len() < 22 {
        return Err(proto("C2ZN_ReqLogin requires magic 0x3243, command 0xA000 and 22-byte body"));
    }
    let requested_channel = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if body.len() == 22 {
        return Ok(LoginRequest { requested_channel, is64_bit: None, version: None, is_new_ui: None });
    }
    // 22 版扩展：2 + (4 + len) + 2
    if body.len() < 22 + 2 + 4 + 1 + 2 {
        return Err(proto("C2ZN_ReqLogin 22 extension truncated"));
    }
    let is64_bit = u16::from_be_bytes([body[22], body[23]]);
    let mut pos = 24usize;
    let slen = u32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
    pos += 4;
    if !(1..=512).contains(&slen) || pos + slen + 2 != body.len() {
        return Err(proto("C2ZN_ReqLogin 22 Version length invalid"));
    }
    let raw = &body[pos..pos + slen];
    if raw.last() != Some(&0) {
        return Err(proto("C2ZN_ReqLogin 22 Version missing NUL"));
    }
    let version = nz_tdr::gbk::decode(&raw[..slen - 1]).map_err(ProtocolError::new)?;
    pos += slen;
    let is_new_ui = u16::from_be_bytes([body[pos], body[pos + 1]]);
    Ok(LoginRequest { requested_channel, is64_bit: Some(is64_bit), version: Some(version), is_new_ui: Some(is_new_ui) })
}

/// ZN2C_ResLogin（TDR 结构，非手写猜测）：
/// `Result u16, MainChannelId u32, SubChannelId u32, ServerTime u64, TGamePoint i32, GoldPoint i32,
///   FreePropCount i16, FreeProps[FreePropCount] PropInfo, IsNewbie u8, AreaId i32[, IsCloseCharge i16]`
/// 22 在末尾新增 `IsCloseCharge i16`（TDR `proto_c2zn.tdr` 确认），故 22 必须比 21 多 2 字节。
pub fn zone_login_response(
    packet: &AppPacket,
    point: i64,
    gp: i64,
    now: i64,
    proto22: bool,
) -> Result<AppPacket, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != 40960 {
        return Err(proto("C2ZN_ReqLogin requires magic 0x3243, command 0xA000 and 22-byte body"));
    }
    let req = parse_login_request(&packet.body)?;
    let requested = req.requested_channel;
    let channel: u32 = if requested == 0xFFFF_FFFF { 1 } else { requested };
    let mut body = Vec::with_capacity(36);
    body.extend_from_slice(&33024u16.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&channel.to_be_bytes());
    body.extend_from_slice(&(now as u64).to_be_bytes());
    body.extend_from_slice(&(point as i32).to_be_bytes());
    body.extend_from_slice(&(gp as i32).to_be_bytes());
    body.extend_from_slice(&0i16.to_be_bytes()); // FreePropCount
    body.push(0u8); // IsNewbie
    body.extend_from_slice(&1i32.to_be_bytes()); // AreaId
    if proto22 {
        body.extend_from_slice(&0i16.to_be_bytes()); // IsCloseCharge（22 新增）
    }
    debug_assert_eq!(body.len(), if proto22 { 35 } else { 33 });
    Ok(zone_packet(40961, body))
}

// ---------------- GEO（Ping/Zone）

fn parse_advertise_host(host: &str) -> Result<[u8; 4], ProtocolError> {
    let h = if host.eq_ignore_ascii_case("localhost") { "127.0.0.1" } else { host };
    h.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.octets())
        .map_err(|_| proto("Advertise host must be an IPv4 address"))
}

pub fn geo_ping_list() -> AppPacket {
    geo_ping_list_octets([127, 0, 0, 1])
}

fn geo_ping_list_octets(ip: [u8; 4]) -> AppPacket {
    let mut body = Vec::new();
    body.extend_from_slice(&35584u16.to_be_bytes());
    body.extend_from_slice(&1i16.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&ip);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&1000u32.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&1i32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    geo_packet(8193, body)
}

pub fn geo_zone_list(port: u16) -> AppPacket {
    geo_zone_list_octets(port, [127, 0, 0, 1])
}

fn geo_zone_list_octets(port: u16, ip: [u8; 4]) -> AppPacket {
    let mut body = Vec::new();
    body.extend_from_slice(&35584u16.to_be_bytes());
    body.extend_from_slice(&1i16.to_be_bytes());
    body.extend_from_slice(&[ip[3], ip[2], ip[1], ip[0]]); // IPv4 反序（线上为小端序）
    body.extend_from_slice(&1u32.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&1i32.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes());
    for _ in 0..6 {
        body.extend_from_slice(&0i32.to_be_bytes());
    }
    body.extend_from_slice(&1i16.to_be_bytes());
    geo_packet(8192, body)
}

pub fn geo_respond(packet: &AppPacket, zone_port: u16) -> Result<AppPacket, ProtocolError> {
    geo_respond_host(packet, zone_port, "127.0.0.1")
}

/// `advertise_host` 控制 GEO 通告的区服/Ping 地址（分离部署对外地址配置）。
pub fn geo_respond_host(packet: &AppPacket, zone_port: u16, advertise_host: &str) -> Result<AppPacket, ProtocolError> {
    if packet.magic != GEO_MAGIC {
        return Err(proto("GEO packet magic must be 0x8202"));
    }
    let ip = parse_advertise_host(advertise_host)?;
    if packet.command == 4097 {
        if packet.body.len() != 1 {
            return Err(proto("ReqPingList must have one IsForceLogin byte"));
        }
        return Ok(geo_ping_list_octets(ip));
    }
    if packet.command == 4096 {
        if packet.body.len() < 6 {
            return Err(proto("ReqZoneList is shorter than count + MaxDelayInMs"));
        }
        return Ok(geo_zone_list_octets(zone_port, ip));
    }
    Err(proto(format!("Unsupported C2GEO command {:#06x}", packet.command)))
}

// ---------------- 频道（A385/A392）

fn gbk_text(value: &str) -> Result<Vec<u8>, ProtocolError> {
    let raw = nz_tdr::gbk::encode_nul(value).map_err(proto)?;
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(&raw);
    Ok(out)
}

pub fn channel_respond(packet: &AppPacket, zone_port: u16) -> Result<AppPacket, ProtocolError> {
    channel_respond_host(packet, zone_port, "127.0.0.1")
}

/// `advertise_host` 控制频道/区服列表下发的服务器地址。
pub fn channel_respond_host(packet: &AppPacket, zone_port: u16, advertise_host: &str) -> Result<AppPacket, ProtocolError> {
    if packet.magic != ZONE_MAGIC {
        return Err(proto("Channel requests require zone magic"));
    }
    let ip = parse_advertise_host(advertise_host)?;
    if packet.command == 41813 {
        if packet.body.len() != 4 {
            return Err(proto("ReqMainChnlList.Padding requires u32"));
        }
        // 按 Python 顺序：Result u16=33024, count i16=1, channel(HH,name,II,3×addr)
        // MainChnlType：客户端 MainChannelTypeEnum（None=0, New=1, Normal=2, Master=3, Clan=4, EXPERT=5, ...）。
        // 客户端 CheckPlayerEnterMainChannel 按 TGMainChannelRankMappings.RankSection 校验军衔：
        // New(1)=0-14（新手营）、Master(3)=50-200（高手营）、EXPERT(5)=20-200（高级营）。
        // 账号军衔已改为 100 级，发 New(1) 会被客户端提示“新手营0-14不可进入”，故改发 EXPERT(5)。
        let mut out = Vec::new();
        out.extend_from_slice(&33024u16.to_be_bytes());
        out.extend_from_slice(&1i16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&5u16.to_be_bytes());
        out.extend_from_slice(&gbk_text("Local PVE")?);
        out.extend_from_slice(&100u32.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes());
        for _ in 0..3 {
            out.extend_from_slice(&ip);
        }
        return Ok(zone_packet(41814, out));
    }
    if packet.command == 41266 {
        if packet.body.len() != 4 {
            return Err(proto("ReqZoneChannelList.MainChannelId requires i32"));
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[1u8, 1, 0, 1]); // BBh 中 h=1 → [1,1,0,1]
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&[ip[3], ip[2], ip[1], ip[0]]);
        body.extend_from_slice(&gbk_text("")?);
        body.extend_from_slice(&zone_port.to_be_bytes());
        body.extend_from_slice(&1i32.to_be_bytes());
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&gbk_text("Local Room")?);
        for v in [100u32, 1, 0, 0, 0, 0] {
            body.extend_from_slice(&v.to_be_bytes());
        }
        body.extend_from_slice(&0i32.to_be_bytes());
        return Ok(zone_packet(41267, body));
    }
    Err(proto("Unsupported channel request"))
}

// ---------------- 货币查询（A50E）

pub const REQ_TP_BALANCE: u16 = 42254;

pub fn currency_request_uin(packet: &AppPacket) -> Result<u64, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != REQ_TP_BALANCE || packet.body.len() != 8 {
        return Err(proto("ReqTPBalance requires zone magic and an 8-byte Uin"));
    }
    Ok(u64::from_be_bytes([
        packet.body[0], packet.body[1], packet.body[2], packet.body[3], packet.body[4], packet.body[5],
        packet.body[6], packet.body[7],
    ]))
}

pub fn currency_respond(packet: &AppPacket, expected_uin: i64, nzx: i64, gp: i64, month: i64) -> Result<AppPacket, ProtocolError> {
    if currency_request_uin(packet)? as i64 != expected_uin {
        return Err(proto("ReqTPBalance Uin differs from the authenticated account"));
    }
    balance_notification(nzx, gp, month)
}

// ---------------- 退出（A3A6/C2ZN_ReqQuitMatch）

pub const REQ_CLIENT_QUIT: u16 = 65318;
pub const RSP_CLIENT_QUIT: u16 = 65319;
pub const REQ_QUIT_MATCH: u16 = 41239;
pub const RES_QUIT_MATCH: u16 = 41240;
pub const NTF_QUIT_MATCH: u16 = 41241;

pub fn client_quit_response(packet: &AppPacket) -> Result<AppPacket, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != REQ_CLIENT_QUIT {
        return Err(proto("Expected C2ZN_ReqClientQuit"));
    }
    if packet.body.len() != 8 {
        return Err(proto("ClientQuit Flag must be u64 (8 bytes)"));
    }
    Ok(zone_packet(RSP_CLIENT_QUIT, packet.body.clone()))
}

pub fn quit_match_responses(packet: &AppPacket, seat_index: i16) -> Result<Vec<AppPacket>, ProtocolError> {
    if packet.magic != ZONE_MAGIC || packet.command != REQ_QUIT_MATCH {
        return Err(proto("Expected C2ZN_ReqQuitMatch"));
    }
    if packet.body != [0u8] {
        return Err(proto("QuitMatch requires one zero Padding byte"));
    }
    Ok(vec![
        zone_packet(RES_QUIT_MATCH, 33024u16.to_be_bytes().to_vec()),
        zone_packet(NTF_QUIT_MATCH, seat_index.to_be_bytes().to_vec()),
    ])
}

#[allow(dead_code)]
fn _touch(_: Map<String, Value>) {}
