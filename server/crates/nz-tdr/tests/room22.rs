//! 22 schema 回归：MatchSettings 追加 ClientVersion、ZN2C_NtfStartMatch 字节级向量、全结构可编解码。

use nz_tdr::room::RoomCodec;
use serde_json::{json, Value};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "十六进制长度异常: {s}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn match_settings() -> Value {
    json!({
        "ModeId": 1001, "MapId": 3, "MapString": "pve_1", "SubModeId": 0, "Flags": 1,
        "Type": 2, "Value": 0, "RespawnTime": 5, "RecodeType": 0, "LiveDelaySec": 0, "InitialMoney": 1000
    })
}

const MS21_HEX: &str = "000003e90003000000067076655f310000000000000000010002000000050000000003e8";
const MS22_HEX: &str = "000003e90003000000067076655f310000000000000000010002000000050000000003e800000008312e302e302e3100";

#[test]
fn match_settings_22_appends_client_version() {
    let c21 = RoomCodec::embedded_21();
    let c22 = RoomCodec::embedded_22();
    assert_eq!(hex(&c21.encode("MatchSettings", &match_settings()).unwrap()), MS21_HEX);

    // 22 编解码器缺省 ClientVersion（空串）时 = 21 字节 + 00000001 00（长度前缀 + NUL）
    let b_empty = c22.encode("MatchSettings", &match_settings()).unwrap();
    assert_eq!(hex(&b_empty), format!("{MS21_HEX}0000000100"));

    let mut with_ver = match_settings();
    with_ver["ClientVersion"] = json!("1.0.0.1");
    let b22 = c22.encode("MatchSettings", &with_ver).unwrap();
    assert_eq!(hex(&b22), MS22_HEX);
    assert_eq!(c22.decode("MatchSettings", &b22).unwrap(), with_ver);

    // 21 编解码器遇到多的尾部字节应报 trailing bytes（证明 21 读不了 22 字节）
    assert!(c21.decode("MatchSettings", &b22).is_err());
}

const START_MATCH_HEX: &str = "81007f00000345730102030405060708090a0b0c0d0e0f100000000100000002000000000000271100000007616c696173300000000007cde6bcd2bcd7000000000100010000003039000027110000000000004e210000001e00000007000000000000271200000007616c696173310000000008506c6179657242000000000100010000003039000027110000000000004e210000001e00000007";

fn start_match() -> Value {
    let member = |uin: u64, nick: &str, alias: &str| {
        json!({
            "Uin": uin, "Alias": alias, "Nickname": nick, "PMTitleName": "", "Camp": 1,
            "LestChampion": 0, "Experience": 12345, "MainWeaponPropId": 10001,
            "MainWeaponSkinItemId": 0, "RolePropId": 20001, "ReLiveFlag": 0, "Level": 30, "Flag": 7
        })
    };
    json!({
        "Result": 33024,
        "DSInfo": {"Ip": 0x7f00_0003, "Port": 17779, "DSKey": (1..=16).collect::<Vec<u8>>(),
                   "Domain": "", "IsUseDomain": 0},
        "Count": 2,
        "Members": [member(10001, "玩家甲", "alias0"), member(10002, "PlayerB", "alias1")]
    })
}

#[test]
fn start_match_22_byte_exact() {
    let c22 = RoomCodec::embedded_22();
    let v = start_match();
    let bytes = c22.encode("ZN2C_NtfStartMatch", &v).unwrap();
    assert_eq!(bytes.len(), 155);
    assert_eq!(hex(&bytes), START_MATCH_HEX);
    assert_eq!(c22.decode("ZN2C_NtfStartMatch", &bytes).unwrap(), v);
}

#[test]
fn all_22_room_structures_roundtrip_empty() {
    let c22 = RoomCodec::embedded_22();
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../data22/room_schema.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let names: Vec<String> = doc["structures"].as_object().unwrap().keys().cloned().collect();
    // 21 个房间结构 + ZN2C_NtfStartMatch + 10 个 DS 生命周期结构（JoinMatch/SetInMatch/LoadingPlayer/DSExit/PMReconnect/QuitMatch）
    assert_eq!(names.len(), 32, "22 room schema 结构数");
    for name in names {
        let bytes = c22.encode(&name, &json!({})).unwrap_or_else(|e| panic!("{name} 空对象编码失败: {e}"));
        c22.decode(&name, &bytes).unwrap_or_else(|e| panic!("{name} 空对象解码失败: {e}"));
    }
}
