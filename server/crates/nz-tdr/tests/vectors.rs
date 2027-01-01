//! P1 差分门禁：回放 Python oracle 导出的 gbk.json / canonical.json / tdr.json。

use nz_tdr::canonical::canonical_json;
use nz_tdr::events::EventsCodec;
use nz_tdr::player::PlayerCodec;
use nz_tdr::room::RoomCodec;
use nz_tdr::shop::ShopCodec;
use nz_tdr::{gbk, warehouse, ProtocolError};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("读取 {} 失败: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("解析 {} 失败: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "十六进制长度异常: {s}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("缺少字符串字段 {key}"))
}

fn expect_err<T: std::fmt::Debug>(res: Result<T, ProtocolError>, want: &str, ctx: &str) {
    match res {
        Ok(v) => panic!("{ctx}: 期望错误 {want:?}，却得到 Ok({v:?})"),
        Err(e) => assert_eq!(e.message, want, "{ctx}"),
    }
}

#[test]
fn gbk_vectors() {
    let v = load("gbk.json");
    for pair in v["decode_ok"].as_array().unwrap() {
        let bytes = unhex(pair[0].as_str().unwrap());
        let text = pair[1].as_str().unwrap();
        assert_eq!(gbk::decode(&bytes).unwrap(), text, "decode {}", pair[0]);
    }
    for pair in v["encode_ok"].as_array().unwrap() {
        let cp = pair[0].as_u64().unwrap() as u32;
        let ch = char::from_u32(cp).unwrap();
        let bytes = unhex(pair[1].as_str().unwrap());
        assert_eq!(gbk::encode(&ch.to_string()).unwrap(), bytes, "encode {cp:#x}");
    }
    for bad in v["decode_bad"].as_array().unwrap() {
        let bytes = unhex(bad.as_str().unwrap());
        assert!(gbk::decode(&bytes).is_err(), "decode_bad {bad}");
    }
    for case in v["decode_error_samples"].as_array().unwrap() {
        let bytes = unhex(s(case, "bytes"));
        assert_eq!(gbk::decode(&bytes).unwrap_err(), s(case, "error"));
    }
    for case in v["encode_error_samples"].as_array().unwrap() {
        let text = s(case, "text");
        assert_eq!(gbk::encode(text).unwrap_err(), s(case, "error"), "text {text:?}");
    }
}

#[test]
fn canonical_vectors() {
    let v = load("canonical.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10_000, "canonical 向量不足 10000 组");
    for (i, case) in cases.iter().enumerate() {
        let got = canonical_json(&case["v"]).unwrap_or_else(|e| panic!("case {i} 失败: {e:?}"));
        assert_eq!(got, case["c"].as_str().unwrap(), "case {i} value={}", case["v"]);
    }
}

fn modes_of(case: &Value) -> Option<HashMap<String, String>> {
    match case.get("u64_modes") {
        Some(Value::Object(m)) => Some(
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                .collect(),
        ),
        _ => None,
    }
}

#[test]
fn room_vectors() {
    let v = load("tdr.json");
    let sec = &v["room"];
    let codec = RoomCodec::embedded();
    for case in sec["encode_ok"].as_array().unwrap() {
        let got = codec.encode(s(case, "name"), &case["values"]).unwrap();
        assert_eq!(hex(&got), s(case, "wire"), "room encode {}", s(case, "name"));
    }
    for case in sec["decode_ok"].as_array().unwrap() {
        let got = codec.decode(s(case, "name"), &unhex(s(case, "wire"))).unwrap();
        assert_eq!(got, case["values"], "room decode {}", s(case, "name"));
    }
    for case in sec["errors"].as_array().unwrap() {
        let name = s(case, "name");
        let want = s(case, "error");
        let ctx = format!("room {} {name}", s(case, "op"));
        match s(case, "op") {
            "encode" => expect_err(codec.encode(name, &case["values"]), want, &ctx),
            "decode" => expect_err(codec.decode(name, &unhex(s(case, "wire"))), want, &ctx),
            op => panic!("未知 op {op}"),
        }
    }
}

#[test]
fn shop_vectors() {
    let v = load("tdr.json");
    let sec = &v["shop"];
    let codec = ShopCodec::embedded();
    for case in sec["encode_ok"].as_array().unwrap() {
        let got = codec.encode(s(case, "name"), &case["values"]).unwrap();
        assert_eq!(hex(&got), s(case, "wire"), "shop encode {}", s(case, "name"));
    }
    for case in sec["decode_ok"].as_array().unwrap() {
        let got = codec.decode(s(case, "name"), &unhex(s(case, "wire"))).unwrap();
        assert_eq!(got, case["values"], "shop decode {}", s(case, "name"));
    }
    for case in sec["errors"].as_array().unwrap() {
        let name = s(case, "name");
        let want = s(case, "error");
        let ctx = format!("shop {} {name}", s(case, "op"));
        match s(case, "op") {
            "encode" => expect_err(codec.encode(name, &case["values"]), want, &ctx),
            "decode" => expect_err(codec.decode(name, &unhex(s(case, "wire"))), want, &ctx),
            op => panic!("未知 op {op}"),
        }
    }
}

#[test]
fn warehouse_vectors() {
    let v = load("tdr.json");
    let sec = &v["warehouse"];
    for case in sec["encode_ok"].as_array().unwrap() {
        let got = warehouse::encode(s(case, "name"), &case["values"]).unwrap();
        assert_eq!(hex(&got), s(case, "wire"), "warehouse encode {}", s(case, "name"));
    }
    for case in sec["decode_ok"].as_array().unwrap() {
        let got = warehouse::decode(s(case, "name"), &unhex(s(case, "wire"))).unwrap();
        assert_eq!(got, case["values"], "warehouse decode {}", s(case, "name"));
    }
    for case in sec["errors"].as_array().unwrap() {
        let name = s(case, "name");
        let want = s(case, "error");
        let ctx = format!("warehouse {} {name}", s(case, "op"));
        match s(case, "op") {
            "encode" => expect_err(warehouse::encode(name, &case["values"]), want, &ctx),
            "decode" => expect_err(warehouse::decode(name, &unhex(s(case, "wire"))), want, &ctx),
            op => panic!("未知 op {op}"),
        }
    }
}

#[test]
fn events_vectors() {
    let v = load("tdr.json");
    let sec = &v["events"];
    let schema = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data/events_audit/events_wire_schema.json"),
    )
    .unwrap();
    let codec = EventsCodec::from_schema_json(&schema).unwrap();
    for case in sec["encode_ok"].as_array().unwrap() {
        let modes = modes_of(case);
        let got = codec.encode(s(case, "name"), &case["values"], modes.as_ref()).unwrap();
        assert_eq!(hex(&got), s(case, "wire"), "events encode {}", s(case, "name"));
    }
    for case in sec["decode_ok"].as_array().unwrap() {
        let modes = modes_of(case);
        let got = codec.decode(s(case, "name"), &unhex(s(case, "wire")), modes.as_ref()).unwrap();
        assert_eq!(got, case["values"], "events decode {}", s(case, "name"));
    }
    for case in sec["errors"].as_array().unwrap() {
        let name = s(case, "name");
        let want = s(case, "error");
        let modes = modes_of(case);
        let ctx = format!("events {} {name}", s(case, "op"));
        match s(case, "op") {
            "encode" => expect_err(codec.encode(name, &case["values"], modes.as_ref()), want, &ctx),
            "decode" => expect_err(codec.decode(name, &unhex(s(case, "wire")), modes.as_ref()), want, &ctx),
            op => panic!("未知 op {op}"),
        }
    }
}

#[test]
fn player_vectors() {
    let v = load("tdr.json");
    let sec = &v["player"];
    let codec = PlayerCodec::embedded();
    for case in sec["encode_ok"].as_array().unwrap() {
        let got = codec.encode_structure(s(case, "name"), &case["values"]).unwrap();
        assert_eq!(hex(&got), s(case, "wire"), "player encode {}", s(case, "name"));
    }
    for case in sec["errors"].as_array().unwrap() {
        let name = s(case, "name");
        let want = s(case, "error");
        let ctx = format!("player encode {name}");
        expect_err(codec.encode_structure(name, &case["values"]), want, &ctx);
    }
}

#[test]
fn embedded_schemas_cover_vectors() {
    let v = load("tdr.json");
    for case in v["room"]["encode_ok"].as_array().unwrap() {
        assert!(RoomCodec::embedded().encode(s(case, "name"), &case["values"]).is_ok());
    }
}
