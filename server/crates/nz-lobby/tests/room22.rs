//! 22 房间流程：22 编解码器建房/列表保留 MatchSettings.ClientVersion；21 编解码器回归不变。

use nz_lobby::rooms::RoomSession;
use nz_services::packets::zone_packet;
use nz_tdr::room::RoomCodec;
use serde_json::{json, Map, Value};

fn settings(with_version: bool) -> Value {
    let mut v = json!({
        "ModeId": 1001, "MapId": 3, "MapString": "pve_1", "SubModeId": 0, "Flags": 1,
        "Type": 2, "Value": 0, "RespawnTime": 5, "RecodeType": 0, "LiveDelaySec": 0, "InitialMoney": 1000
    });
    if with_version {
        v["ClientVersion"] = json!("1.0.0.1");
    }
    v
}

fn create_body(codec: &RoomCodec, with_version: bool) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("Name".into(), json!("Test Room"));
    m.insert("FighterCapacity".into(), json!(4));
    m.insert("ObserverCapacity".into(), json!(0));
    m.insert("Password".into(), json!(""));
    m.insert("MatchSettings".into(), settings(with_version));
    m.insert("GameServerInfo".into(), json!({}));
    codec.encode("C2ZN_ReqCreateMatchRoom", &Value::Object(m)).unwrap()
}

fn list_body(codec: &RoomCodec) -> Vec<u8> {
    let q = json!({
        "FilterInfo": {"ModeId": 0, "MapId": 0, "Flags": 0, "AtLeastCount": 0},
        "StartIndex": 0, "RoomCount": 32
    });
    codec.encode("C2ZN_ReqMatchRoomList", &q).unwrap()
}

#[test]
fn room_create_and_list_22_keeps_client_version() {
    let c22 = RoomCodec::embedded_22();
    let mut session = RoomSession::new(10001, "PlayerA", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};

    let replies = session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();
    let cmds: Vec<u16> = replies.iter().map(|p| p.command).collect();
    assert_eq!(cmds, vec![41227, 41221, 41250]);
    assert_eq!(replies[0].body, 33024u16.to_be_bytes());

    let entered = c22.decode("ZN2C_ResEnterMatchRoom", &replies[1].body).unwrap();
    assert_eq!(entered["RoomInfo"]["MatchSettings"]["ClientVersion"], json!("1.0.0.1"));
    assert_eq!(entered["RoomInfo"]["MatchSettings"]["ModeId"], json!(1001));
    assert_eq!(entered["RoomInfo"]["Name"], json!("Test Room"));

    let listed = session.handle(&zone_packet(41216, list_body(c22)), &mut emit, c22).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].command, 41218);
    let decoded = c22.decode("ZN2C_ResMatchRoomList", &listed[0].body).unwrap();
    assert_eq!(decoded["RoomCount"], json!(1));
    assert_eq!(decoded["RoomInfos"][0]["MatchSettings"]["ClientVersion"], json!("1.0.0.1"));
}

#[test]
fn room_create_21_unchanged() {
    let c21 = RoomCodec::embedded_21();
    let mut session = RoomSession::new(10001, "PlayerA", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};

    let replies = session.handle(&zone_packet(41226, create_body(c21, false)), &mut emit, c21).unwrap();
    assert_eq!(replies[0].command, 41227);
    let entered = c21.decode("ZN2C_ResEnterMatchRoom", &replies[1].body).unwrap();
    assert!(entered["RoomInfo"]["MatchSettings"].get("ClientVersion").is_none());

    // 21 编解码器读 22 的 MatchSettings 字节应失败（尾部多出 ClientVersion）
    let body22 = create_body(RoomCodec::embedded_22(), true);
    assert!(c21.decode("C2ZN_ReqCreateMatchRoom", &body22).is_err());
}

#[test]
fn start_match_22_sends_res_and_ntf_with_dsinfo() {
    let c22 = RoomCodec::embedded_22();
    let mut session = RoomSession::new(10001, "PlayerA", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};
    session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();

    let replies = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    let cmds: Vec<u16> = replies.iter().map(|p| p.command).collect();
    assert_eq!(cmds, vec![41236, 41242]);
    assert_eq!(replies[0].body, 33024u16.to_be_bytes());
    assert_eq!(&replies[1].body[..8], &[0x81, 0x00, 0x03, 0x00, 0x00, 0x7f, 0x45, 0x73]);
    let ntf = c22.decode("ZN2C_NtfStartMatch", &replies[1].body).unwrap();
    assert_eq!(ntf["Result"], json!(33024));
    assert_eq!(ntf["DSInfo"]["Ip"], json!(0x0300_007Fu32));
    assert_eq!(ntf["DSInfo"]["Port"], json!(17779));
    assert_eq!(ntf["DSInfo"]["DSKey"].as_array().unwrap().len(), 16);
    assert_eq!(ntf["DSInfo"]["Domain"], json!(""));
    assert_eq!(ntf["DSInfo"]["IsUseDomain"], json!(0));
    assert_eq!(ntf["Count"], json!(1));
    assert_eq!(ntf["Members"][0]["Uin"], json!(10001));
    assert_eq!(ntf["Members"][0]["Nickname"], json!("PlayerA"));
}

#[test]
fn start_match_21_unchanged_pending_ds() {
    let c21 = RoomCodec::embedded_21();
    let mut session = RoomSession::new(10001, "PlayerA", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};
    session.handle(&zone_packet(41226, create_body(c21, false)), &mut emit, c21).unwrap();
    let replies = session.handle(&zone_packet(41235, vec![0]), &mut emit, c21).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].command, 41236);
    assert_eq!(replies[0].body, 412u16.to_be_bytes());
}

fn temp_registry(tag: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("nz-lobby-room22-{tag}-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn start_match_allocates_random_dskey_and_registry() {
    let c22 = RoomCodec::embedded_22();
    let path = temp_registry("reg");
    let mut session = RoomSession::new(10001, "PlayerA", None);
    session.set_match_registry(Some(path.clone()));
    let mut emit = |_: &str, _: Map<String, Value>| {};
    session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();

    let replies = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    let ntf = c22.decode("ZN2C_NtfStartMatch", &replies[1].body).unwrap();
    let key: Vec<u8> = ntf["DSInfo"]["DSKey"].as_array().unwrap().iter().map(|v| v.as_i64().unwrap() as u8).collect();
    assert_eq!(key.len(), 16);
    assert_ne!(key, vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], "DSKey must not be fixed 01..10");

    let rec = nz_match::registry::lookup(&path, 10001).expect("registry record written");
    assert_eq!(rec.ds_key.to_vec(), key);
    assert_eq!(rec.ds_host, "127.0.0.3");
    assert_eq!(rec.ds_port, 17779);

    // 重复 StartMatch 复用同一局：同一 DSKey / match_id
    let again = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    let ntf2 = c22.decode("ZN2C_NtfStartMatch", &again[1].body).unwrap();
    assert_eq!(ntf2["DSInfo"]["DSKey"], ntf["DSInfo"]["DSKey"]);
    assert_eq!(nz_match::registry::lookup(&path, 10001).unwrap().match_id, rec.match_id);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn join_match_set_in_match_reconnect_and_quit_share_ds_state() {
    let c22 = RoomCodec::embedded_22();
    let path = temp_registry("reg2");
    let mut session = RoomSession::new(10002, "PlayerB", None);
    session.set_match_registry(Some(path.clone()));
    let mut emit = |_: &str, _: Map<String, Value>| {};
    session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();

    // 开局前 41237 应回 Result 非成功
    let req_join = c22.encode("C2ZN_ReqJoinMatch", &json!({"PlayMode": 0})).unwrap();
    let pre = session.handle(&zone_packet(41237, req_join.clone()), &mut emit, c22).unwrap();
    assert_eq!(pre[0].command, 41238);
    assert_eq!(c22.decode("ZN2C_ResJoinMatch", &pre[0].body).unwrap()["Result"], json!(405));

    // StartMatch 41242 与 JoinMatch 41238 / PMReconnect 61739 三处 DSInfo 一致
    let start = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    let ntf = c22.decode("ZN2C_NtfStartMatch", &start[1].body).unwrap();
    let join = session.handle(&zone_packet(41237, req_join), &mut emit, c22).unwrap();
    assert_eq!(join[0].command, 41238);
    let joined = c22.decode("ZN2C_ResJoinMatch", &join[0].body).unwrap();
    assert_eq!(joined["Result"], json!(33024));
    assert_eq!(joined["DSInfo"], ntf["DSInfo"]);
    assert_eq!(joined["Count"], json!(1));
    assert_eq!(joined["Members"][0]["Uin"], json!(10002));

    // 41244 ReqSetInMatch(IsInMatch=1) → 41245 NtfSetInMatch(SeatIndex) + 41333 NtfLoadingPlayer
    let setin = c22.encode("C2ZN_ReqSetInMatch", &json!({"IsInMatch": 1})).unwrap();
    let replies = session.handle(&zone_packet(41244, setin), &mut emit, c22).unwrap();
    let cmds: Vec<u16> = replies.iter().map(|p| p.command).collect();
    assert_eq!(cmds, vec![41245, 41333]);
    assert_eq!(c22.decode("ZN2C_NtfSetInMatch", &replies[0].body).unwrap()["SeatIndex"], json!(0));
    let lp = c22.decode("ZN2C_NtfLoadingPlayer", &replies[1].body).unwrap();
    assert_eq!(lp["Count"], json!(1));
    assert_eq!(lp["Members"][0]["Uin"], json!(10002));
    // IsInMatch=1 后该成员在 LoadingPlayer 列表里的 Flag 应置 1（已加载）
    assert_eq!(lp["Members"][0]["Flag"], json!(1));

    // 61740 C2ZN_NtfPMReconnect → 61739 ZN2C_NtfPMReconnectInfo：DSInfo 仍为同一局
    let recon = c22.encode("C2ZN_NtfPMReconnect", &json!({"IsReconnect": 1})).unwrap();
    let replies = session.handle(&zone_packet(61740, recon), &mut emit, c22).unwrap();
    assert_eq!(replies[0].command, 61739);
    let info = c22.decode("ZN2C_NtfPMReconnectInfo", &replies[0].body).unwrap();
    assert_eq!(info["Result"], json!(33024));
    assert_eq!(info["DSInfo"], ntf["DSInfo"]);
    assert_eq!(info["ModeId"], json!(1001));
    assert_eq!(info["MapId"], json!(3));

    // 41239 QuitMatch → 41240 + 41241 + 41261 NtfDSExit，并释放登记表
    let quit = session.handle(&zone_packet(41239, vec![0]), &mut emit, c22).unwrap();
    let cmds: Vec<u16> = quit.iter().map(|p| p.command).collect();
    assert_eq!(cmds, vec![41240, 41241, 41261]);
    assert_eq!(c22.decode("ZN2C_NtfDSExit", &quit[2].body).unwrap()["Result"], json!(33024));
    assert!(nz_match::registry::lookup(&path, 10002).is_none());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn room_session_uin_sync_used_in_members() {
    let c22 = RoomCodec::embedded_22();
    let mut session = RoomSession::new(10134, "OfflinePlayer", None);
    session.set_uin(100001);
    let mut emit = |_: &str, _: Map<String, Value>| {};
    session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();
    let replies = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    let ntf = c22.decode("ZN2C_NtfStartMatch", &replies[1].body).unwrap();
    assert_eq!(ntf["Members"][0]["Uin"], json!(100001));
}

#[test]
fn shared_room_reset_when_all_holders_gone_without_match() {
    let c22 = RoomCodec::embedded_22();
    let mut session = RoomSession::new(10001, "OfflinePlayer", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};

    session.attach_holder();
    let replies = session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();
    assert_eq!(replies[0].body, 33024u16.to_be_bytes());
    // 旧连接仍挂着时，另一个连接复用不得清房
    assert!(!session.reset_if_stale());

    // 旧连接全部断开、没有进行中对局：复用前清掉残留房间，重建房不再 413
    session.detach_holder();
    assert!(session.reset_if_stale());
    session.attach_holder();
    let replies2 = session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();
    assert_eq!(replies2[0].body, 33024u16.to_be_bytes());
    assert_eq!(replies2.iter().map(|p| p.command).collect::<Vec<u16>>(), vec![41227, 41221, 41250]);
}

#[test]
fn shared_room_kept_while_match_state_present() {
    let c22 = RoomCodec::embedded_22();
    let mut session = RoomSession::new(10001, "OfflinePlayer", None);
    let mut emit = |_: &str, _: Map<String, Value>| {};

    session.attach_holder();
    session.handle(&zone_packet(41226, create_body(c22, true)), &mut emit, c22).unwrap();
    let started = session.handle(&zone_packet(41235, vec![0]), &mut emit, c22).unwrap();
    assert_eq!(started[0].body, 33024u16.to_be_bytes());

    // 进图期间大厅连接断开（holders 归零）但 match_state 仍在：保留房间给 relay 重连
    session.detach_holder();
    assert!(!session.reset_if_stale());
    // 另一连接仍能按原房间继续（列表里还能看到这间房）
    session.attach_holder();
    let listed = session.handle(&zone_packet(41216, list_body(c22)), &mut emit, c22).unwrap();
    let decoded = c22.decode("ZN2C_ResMatchRoomList", &listed[0].body).unwrap();
    assert_eq!(decoded["RoomCount"], json!(1));
}
