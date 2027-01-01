//! 22 版 C2ZN_ReqLogin 兼容：21 的 22 字节 body 与 22 的追加扩展 body 都应被接受。

use nz_services::packets::{parse_login_request, zone_login_response, ZONE_MAGIC};
use nz_wire::AppPacket;

fn body_21() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // SubChannelId
    b.extend_from_slice(&[0u8; 18]); // PreferenceCrc/SystemSettingCrc/CurrentZoneHostIp/LoginPlatform/ClientType/DeviceType
    b
}

fn body_22(version: &str) -> Vec<u8> {
    let mut b = body_21();
    b.extend_from_slice(&1u16.to_be_bytes()); // Is64Bit
    let mut raw = version.as_bytes().to_vec();
    raw.push(0);
    b.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    b.extend_from_slice(&raw);
    b.extend_from_slice(&1u16.to_be_bytes()); // IsNewUI
    b
}

fn login_packet(body: Vec<u8>) -> AppPacket {
    AppPacket { command: 40960, body, extra_header: Vec::new(), magic: ZONE_MAGIC }
}

#[test]
fn login_21_body_still_parses() {
    let req = parse_login_request(&body_21()).unwrap();
    assert_eq!(req.requested_channel, 0xFFFF_FFFF);
    assert_eq!(req.version, None);
    let resp = zone_login_response(&login_packet(body_21()), 100, 200, 1_700_000_000, false).unwrap();
    assert_eq!(resp.command, 40961);
    assert_eq!(resp.body.len(), 33, "2+4+4+8+4+4+2+1+4");
    assert_eq!(&resp.body[0..2], &33024u16.to_be_bytes());
    assert_eq!(&resp.body[6..10], &1u32.to_be_bytes());
}

#[test]
fn login_22_body_parses_and_answers_like_21() {
    let req = parse_login_request(&body_22("1.0.0.1")).unwrap();
    assert_eq!(req.requested_channel, 0xFFFF_FFFF);
    assert_eq!(req.is64_bit, Some(1));
    assert_eq!(req.version.as_deref(), Some("1.0.0.1"));
    assert_eq!(req.is_new_ui, Some(1));

    let r22 = zone_login_response(&login_packet(body_22("1.0.0.1")), 100, 200, 1_700_000_000, true).unwrap();
    let r21 = zone_login_response(&login_packet(body_21()), 100, 200, 1_700_000_000, false).unwrap();
    assert_eq!(r22.command, 40961);
    // 22 的 ZN2C_ResLogin 末尾多 IsCloseCharge i16（TDR 结构化核对）
    assert_eq!(r22.body.len(), 35, "22 ResLogin = 33 + IsCloseCharge(2)");
    assert_eq!(&r22.body[..33], &r21.body[..], "前缀与 21 完全一致");
    assert_eq!(&r22.body[33..35], &[0u8, 0u8], "IsCloseCharge=0");
}

#[test]
fn login_22_malformed_rejected() {
    let b = body_22("1.0.0.1");
    // 截断
    assert!(parse_login_request(&b[..b.len() - 1]).is_err());
    // Version 长度越界
    let mut bad = body_21();
    bad.extend_from_slice(&1u16.to_be_bytes());
    bad.extend_from_slice(&999u32.to_be_bytes());
    bad.extend_from_slice(&[0u8; 8]);
    assert!(parse_login_request(&bad).is_err());
    // Version 缺 NUL
    let mut bad2 = body_21();
    bad2.extend_from_slice(&1u16.to_be_bytes());
    bad2.extend_from_slice(&5u32.to_be_bytes());
    bad2.extend_from_slice(b"1.0.0");
    bad2.extend_from_slice(&1u16.to_be_bytes());
    assert!(parse_login_request(&bad2).is_err());
}
