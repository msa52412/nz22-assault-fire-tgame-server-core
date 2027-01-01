use nz_tdr::player::PlayerCodec;
use serde_json::json;

#[test]
fn player_info_22_appends_four_fields_to_21() {
    let v = json!({
        "Uin": 100001u64,
        "NickName": "Player",
        "Level": 1,
        "TGamePoint": 99999999,
        "GoldPoint": 0,
        "CurRoleGID": 10,
        "RoleType": 1,
        "CreditScore": 100,
    });
    let b21 = PlayerCodec::embedded().encode_structure("PlayerInfo", &v).unwrap();
    let b22 = PlayerCodec::embedded_22().encode_structure("PlayerInfo", &v).unwrap();
    assert_eq!(b22.len(), b21.len() + 20, "4 new fields: 3*u32 + u64");
    assert_eq!(&b22[..b21.len()], &b21[..], "prefix must match 21 layout");
    assert!(b22[b21.len()..].iter().all(|b| *b == 0), "new 22 fields default to zero");
}

#[test]
fn player_info_22_explicit_new_fields_tail() {
    let v = json!({
        "KillTotal98K": 7u64,
        "KillTotalTigerAK": 8u64,
        "KillTotalSSQXT": 9u64,
        "Th5TreasureResetTime": 123456789u64,
    });
    let b22 = PlayerCodec::embedded_22().encode_structure("PlayerInfo", &v).unwrap();
    let n = b22.len();
    let tail = &b22[n - 20..];
    assert_eq!(&tail[0..4], &7u32.to_be_bytes());
    assert_eq!(&tail[4..8], &8u32.to_be_bytes());
    assert_eq!(&tail[8..12], &9u32.to_be_bytes());
    // type15 为低 32 位在前、高 32 位在后（各大端）
    assert_eq!(&tail[12..16], &123456789u32.to_be_bytes());
    assert_eq!(&tail[16..20], &[0u8; 4]);
    // 21 codec ignores unknown keys and has no tail
    let b21 = PlayerCodec::embedded().encode_structure("PlayerInfo", &v).unwrap();
    assert_eq!(b22.len(), b21.len() + 20);
}
