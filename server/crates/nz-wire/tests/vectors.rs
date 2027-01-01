//! 用 Python oracle 导出的 `tests/vectors/wire.json` 逐字节回放校验。

use nz_wire::*;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/wire.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("读取 {} 失败: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "十六进制长度异常");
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

fn u<'a>(v: &'a Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or_else(|| panic!("缺少整数字段 {key}"))
}

fn expect_err<T: std::fmt::Debug>(res: Result<T, ProtocolError>, want: &str) {
    match res {
        Ok(v) => panic!("期望错误 {want:?}，却得到 Ok({v:?})"),
        Err(e) => assert_eq!(e.message, want),
    }
}

#[test]
fn constants_match() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(hex(&LOGIN_KEY), s(c, "login_key"));
    assert_eq!(hex(&IV), s(c, "iv"));
    assert_eq!(std::str::from_utf8(MAGIC).unwrap(), s(c, "magic"));
    assert_eq!(MAX_FRAME as u64, u(c, "max_frame"));
    assert_eq!(APP_MAGIC as u64, u(c, "app_magic_default"));
    assert_eq!(APP_MAGIC_ZONE as u64, u(c, "app_magic_alt"));
}

#[test]
fn cbc_vectors() {
    let v = vectors();
    for case in v["cbc_ok"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let plain = unhex(s(case, "plain"));
        let cipher = unhex(s(case, "cipher"));
        assert_eq!(cbc_encrypt(&plain, &key).unwrap(), cipher);
        assert_eq!(cbc_decrypt(&cipher, &key).unwrap(), plain);
    }
    for case in v["cbc_errors"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let data = unhex(s(case, "data"));
        let want = s(case, "error");
        match s(case, "op") {
            "encrypt" => expect_err(cbc_encrypt(&data, &key), want),
            "decrypt" => expect_err(cbc_decrypt(&data, &key), want),
            other => panic!("未知 op {other}"),
        }
    }
}

#[test]
fn seal_and_open_vectors() {
    let v = vectors();
    for case in v["seal_ok"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let data = unhex(s(case, "data"));
        let want = unhex(s(case, "cipher"));
        let got = seal(&data, &key).unwrap();
        assert_eq!(got, want, "seal 长度 {} 不一致", data.len());
        // 复用会话密钥与复用缓冲路径必须逐字节一致
        let sess = SessionCipher::new(&key).unwrap();
        let mut buf = Vec::new();
        sess.seal_into(&data, &mut buf).unwrap();
        assert_eq!(buf, want);
    }
    for case in v["open_ok"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let cipher = unhex(s(case, "cipher"));
        let plain = unhex(s(case, "plain"));
        assert_eq!(open_envelope(&cipher, &key).unwrap(), plain);
        let sess = SessionCipher::new(&key).unwrap();
        let mut buf = Vec::new();
        sess.open_envelope_into(&cipher, &mut buf).unwrap();
        assert_eq!(buf, plain);
    }
    for case in v["seal_errors"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let data = unhex(s(case, "data"));
        expect_err(seal(&data, &key), s(case, "error"));
    }
    for case in v["open_errors"].as_array().unwrap() {
        let key = unhex(s(case, "key"));
        let cipher = unhex(s(case, "cipher"));
        expect_err(open_envelope(&cipher, &key), s(case, "error"));
    }
}

#[test]
fn frame_encode_vectors() {
    let v = vectors();
    for case in v["frame_encode_ok"].as_array().unwrap() {
        let f = Frame::new(
            u(case, "cmd") as u8,
            u(case, "enc_head_length") as u8,
            unhex(s(case, "ext")),
            unhex(s(case, "cipher")),
        );
        assert_eq!(hex(&f.encode().unwrap()), s(case, "wire"));
    }
    for case in v["frame_encode_errors"].as_array().unwrap() {
        let cmd = u(case, "cmd");
        let enc = u(case, "enc_head_length");
        let want = s(case, "error");
        if cmd > 255 || enc > 255 {
            assert_eq!(want, "Cmd and EncHeadLen are individual bytes");
            continue;
        }
        let ext = unhex(s(case, "ext"));
        let cipher_len = u(case, "cipher_len") as usize;
        let f = Frame::new(cmd as u8, enc as u8, ext, vec![0u8; cipher_len]);
        expect_err(f.encode(), want);
    }
}

#[test]
fn frame_buffer_vectors() {
    let v = vectors();
    for case in v["frame_buffer_roundtrip"].as_array().unwrap() {
        let stream = unhex(s(case, "stream"));
        let cuts: Vec<usize> = case["cuts"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
        let mut fb = FrameBuffer::new();
        let mut got: Vec<Frame> = Vec::new();
        let mut pos = 0usize;
        for cut in cuts {
            if pos >= stream.len() {
                break;
            }
            let end = (pos + cut).min(stream.len());
            fb.feed(&stream[pos..end]).unwrap();
            pos = end;
            while let Some(frame) = fb.pop().unwrap() {
                got.push(frame);
            }
        }
        while pos < stream.len() {
            fb.feed(&stream[pos..]).unwrap();
            pos = stream.len();
            while let Some(frame) = fb.pop().unwrap() {
                got.push(frame);
            }
        }
        fb.finish().unwrap();
        let want = case["frames"].as_array().unwrap();
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(want) {
            assert_eq!(g.cmd as u64, u(w, "cmd"));
            assert_eq!(g.enc_head_length as u64, u(w, "enc_head_length"));
            assert_eq!(hex(&g.ext), s(w, "ext"));
            assert_eq!(hex(&g.cipher), s(w, "cipher"));
        }
    }
    for case in v["frame_buffer_errors"].as_array().unwrap() {
        let want = s(case, "error");
        if let Some(feed_len) = case.get("feed_len").and_then(Value::as_u64) {
            let mut fb = FrameBuffer::new();
            expect_err(fb.feed(&vec![0u8; feed_len as usize]), want);
        } else {
            let data = unhex(s(case, "data"));
            let mut fb = FrameBuffer::new();
            fb.feed(&data).unwrap();
            expect_err(fb.pop(), want);
        }
    }
    for case in v["frame_buffer_finish_errors"].as_array().unwrap() {
        let data = unhex(s(case, "data"));
        let mut fb = FrameBuffer::new();
        fb.feed(&data).unwrap();
        while fb.pop().unwrap().is_some() {}
        expect_err(fb.finish(), s(case, "error"));
    }
}

#[test]
fn app_packet_vectors() {
    let v = vectors();
    for case in v["app_encode_ok"].as_array().unwrap() {
        let pkt = AppPacket {
            command: u(case, "command") as u16,
            body: unhex(s(case, "body")),
            extra_header: unhex(s(case, "extra_header")),
            magic: u(case, "magic") as u16,
        };
        assert_eq!(hex(&pkt.encode().unwrap()), s(case, "encoded"));
    }
    for case in v["app_decode_ok"].as_array().unwrap() {
        let pkt = AppPacket::decode(&unhex(s(case, "data"))).unwrap();
        assert_eq!(pkt.magic as u64, u(case, "magic"));
        assert_eq!(pkt.command as u64, u(case, "command"));
        assert_eq!(hex(&pkt.extra_header), s(case, "extra_header"));
        assert_eq!(hex(&pkt.body), s(case, "body"));
    }
    for case in v["app_encode_errors"].as_array().unwrap() {
        let magic = u(case, "magic");
        let command = u(case, "command");
        let want = s(case, "error");
        if magic > 65535 || command > 65535 {
            assert_eq!(want, "Application magic or command is outside supported bounds");
            continue;
        }
        let extra_len = u(case, "extra_header_len") as usize;
        let body_len = u(case, "body_len") as usize;
        let pkt = AppPacket {
            command: command as u16,
            body: vec![0u8; body_len],
            extra_header: vec![0u8; extra_len],
            magic: magic as u16,
        };
        expect_err(pkt.encode(), want);
    }
    for case in v["app_decode_errors"].as_array().unwrap() {
        let data = unhex(s(case, "data"));
        expect_err(AppPacket::decode(&data), s(case, "error"));
    }
}
