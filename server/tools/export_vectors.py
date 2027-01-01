# -*- coding: utf-8 -*-
"""从 Python oracle（dev/server_src/src/nz）导出 Rust 侧逐字节对齐向量。

用法（项目内置 Python，避免 __pycache__）：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/export_vectors.py

当前输出：next_server_rs/tests/vectors/wire.json（P1 地基：AES/TSF4G/TPDU/AppPacket）。
向量只做只读调用，不修改任何项目文件；输入全部固定（无随机、无时钟）。
"""
from __future__ import annotations

import json
import os
import sys

PROJECT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(PROJECT, "dev", "server_src", "src", "nz")
OUT = os.path.join(PROJECT, "next_server_rs", "tests", "vectors", "wire.json")
sys.path.insert(0, ORACLE)

import nz_protocol as P  # noqa: E402


def hx(b: bytes) -> str:
    return b.hex()


def attempt(fn):
    try:
        return {"ok": True, "value": fn()}
    except Exception as exc:  # 记录 Python 端错误文案，Rust 侧逐字对齐
        return {"ok": False, "error": str(exc)}


def main() -> int:
    key2 = bytes((i * 7 + 3) & 0xFF for i in range(16))
    key3 = bytes((i * 11 + 5) & 0xFF for i in range(16))
    keys = [P.LOGIN_KEY, key2, key3]

    doc = {
        "constants": {
            "login_key": hx(P.LOGIN_KEY),
            "iv": hx(P.IV),
            "magic": P.MAGIC.decode("ascii"),
            "max_frame": P.MAX_FRAME,
            "app_magic_default": 33282,
            "app_magic_alt": 12867,
            "app_magic_zone": 12867,
        },
        "cbc_ok": [],
        "cbc_errors": [],
        "seal_ok": [],
        "seal_errors": [],
        "open_ok": [],
        "open_errors": [],
        "frame_encode_ok": [],
        "frame_encode_errors": [],
        "frame_buffer_roundtrip": [],
        "frame_buffer_errors": [],
        "frame_buffer_finish_errors": [],
        "app_encode_ok": [],
        "app_encode_errors": [],
        "app_decode_ok": [],
        "app_decode_errors": [],
    }

    # 1) CBC 纯块原语（对齐数据）
    for ki, key in enumerate(keys):
        for size in (16, 32, 48, 256):
            plain = bytes((i * 13 + ki * 17 + size) & 0xFF for i in range(size))
            doc["cbc_ok"].append({"key": hx(key), "plain": hx(plain), "cipher": hx(P.cbc_encrypt(plain, key))})
    doc["cbc_errors"].append({"op": "encrypt", "key": hx(P.LOGIN_KEY), "data": "", "error": attempt(lambda: P.cbc_encrypt(b"", P.LOGIN_KEY))["error"]})
    doc["cbc_errors"].append({"op": "encrypt", "key": hx(P.LOGIN_KEY), "data": hx(b"x" * 15), "error": attempt(lambda: P.cbc_encrypt(b"x" * 15, P.LOGIN_KEY))["error"]})
    doc["cbc_errors"].append({"op": "decrypt", "key": hx(P.LOGIN_KEY), "data": hx(b"x" * 17), "error": attempt(lambda: P.cbc_decrypt(b"x" * 17, P.LOGIN_KEY))["error"]})
    doc["cbc_errors"].append({"op": "encrypt", "key": hx(b"short"), "data": hx(b"x" * 16), "error": attempt(lambda: P.cbc_encrypt(b"x" * 16, b"short"))["error"]})

    # 2) seal / open_envelope：长度 1..80 全量 + 若干大长度
    sizes = list(range(1, 81)) + [95, 96, 111, 255, 256, 300, 1024, 4096]
    for ki, key in enumerate(keys):
        for size in sizes:
            data = bytes((i * 31 + ki * 7 + size * 3) & 0xFF for i in range(size))
            cipher = P.seal(data, key)
            doc["seal_ok"].append({"key": hx(key), "data": hx(data), "cipher": hx(cipher)})
            doc["open_ok"].append({"key": hx(key), "cipher": hx(cipher), "plain": hx(data)})
    doc["seal_errors"].append({"key": hx(P.LOGIN_KEY), "data": "", "error": attempt(lambda: P.seal(b"", P.LOGIN_KEY))["error"]})

    # open 错误：篡改尾字节 / 构造错误 tail / 非对齐密文 / 空密文
    good = P.seal(b"hello world" * 3, P.LOGIN_KEY)
    bad = bytearray(good)
    bad[-1] ^= 0x01
    doc["open_errors"].append({"key": hx(P.LOGIN_KEY), "cipher": hx(bytes(bad)), "error": attempt(lambda: P.open_envelope(bytes(bad), P.LOGIN_KEY))["error"]})
    for wrong_tail in (0, 5, 6, 7, 15, 255):
        # 保持密文 32 字节对齐、尾部 6 字节为 "tsf4g"，只有 tail 字节异常
        pad = 32 - (16 + len(P.MAGIC) + 1)
        craft = b"A" * 16 + b"\x00" * pad + P.MAGIC + bytes([wrong_tail])
        cipher = P.cbc_encrypt(craft, P.LOGIN_KEY)
        res = attempt(lambda c=cipher: P.open_envelope(c, P.LOGIN_KEY))
        if not res["ok"]:
            doc["open_errors"].append({"key": hx(P.LOGIN_KEY), "cipher": hx(cipher), "error": res["error"]})
    doc["open_errors"].append({"key": hx(P.LOGIN_KEY), "cipher": "", "error": attempt(lambda: P.open_envelope(b"", P.LOGIN_KEY))["error"]})
    doc["open_errors"].append({"key": hx(P.LOGIN_KEY), "cipher": hx(b"short"), "error": attempt(lambda: P.open_envelope(b"short", P.LOGIN_KEY))["error"]})

    # 3) Frame 编解码
    frame_cases = [
        (0, 0, b"", P.seal(b"payload", P.LOGIN_KEY)),
        (5, 4, bytes.fromhex("000000ce"), P.seal(b"G" * 200, P.LOGIN_KEY)),
        (255, 255, bytes(range(20)), P.seal(bytes(range(80)), P.LOGIN_KEY)),
        (3, 0, bytes.fromhex("000000030000000000000003075bcd150100"), b""),
    ]
    for cmd, eh, ext, cipher in frame_cases:
        f = P.Frame(cmd, eh, ext, cipher)
        doc["frame_encode_ok"].append({"cmd": cmd, "enc_head_length": eh, "ext": hx(ext), "cipher": hx(cipher), "wire": hx(f.encode())})
    for cmd, eh, ext, cipher in [
        (256, 0, b"", b""),
        (0, 256, b"", b""),
        (0, 0, b"", b"\x00" * (P.MAX_FRAME - 11)),
        (0, 0, b"\x00" * 16, b"\x00" * P.MAX_FRAME),
    ]:
        doc["frame_encode_errors"].append({
            "cmd": cmd, "enc_head_length": eh, "ext": hx(ext), "cipher_len": len(cipher),
            "error": attempt(lambda c=cmd, e=eh, x=ext, b=cipher: P.Frame(c, e, x, b).encode())["error"],
        })

    # FrameBuffer：分块 feed 多帧、粘包、逐步 pop
    f1 = P.Frame(0, 0, b"", P.seal(b"one", P.LOGIN_KEY)).encode()
    f2 = P.Frame(5, 4, b"\x00\x00\x00\x01", P.seal(b"two" * 20, P.LOGIN_KEY)).encode()
    f3 = P.Frame(9, 0, b"", b"").encode()
    stream = f1 + f2 + f3
    for cuts in ([len(stream)], [3, 7, 15, 16, len(stream)], [1] * 12 + [len(stream) - 12]):
        buf = P.FrameBuffer()
        pos = 0
        popped = []
        for cut in cuts:
            if pos >= len(stream):
                break
            chunk = stream[pos:pos + cut]
            pos += cut
            buf.feed(chunk)
            while True:
                fr = buf.pop()
                if fr is None:
                    break
                popped.append({"cmd": fr.cmd, "enc_head_length": fr.enc_head_length, "ext": hx(fr.ext), "cipher": hx(fr.cipher)})
        while True:
            fr = buf.pop()
            if fr is None:
                break
            popped.append({"cmd": fr.cmd, "enc_head_length": fr.enc_head_length, "ext": hx(fr.ext), "cipher": hx(fr.cipher)})
        doc["frame_buffer_roundtrip"].append({"cuts": cuts, "stream": hx(stream), "frames": popped})

    # FrameBuffer 错误
    for bad_data in [
        b"\x00" * 12,
        b"\x55\x0d" + b"\x00" * 10,
        b"\x55\x0e\x00\x00\x00\x00\x00\x05" + b"\x00" * 8,
        b"\x55\x0e\x00\x00\x00\x00\x00\x0c\xff\xff\xff\xff",
    ]:
        buf = P.FrameBuffer()
        buf.feed(bad_data)
        doc["frame_buffer_errors"].append({"data": hx(bad_data), "error": attempt(lambda b=buf: b.pop())["error"]})
    big = P.FrameBuffer()
    doc["frame_buffer_errors"].append({"feed_len": P.MAX_FRAME * 2 + 1, "error": attempt(lambda: big.feed(b"\x00" * (P.MAX_FRAME * 2 + 1)))["error"]})
    buf2 = P.FrameBuffer()
    buf2.feed(f1[:10])
    doc["frame_buffer_finish_errors"].append({"data": hx(f1[:10]), "error": attempt(lambda: buf2.finish())["error"]})
    buf3 = P.FrameBuffer()
    buf3.feed(f1 + f2[:7])
    buf3.pop()
    doc["frame_buffer_finish_errors"].append({"data": hx(f1 + f2[:7]), "error": attempt(lambda: buf3.finish())["error"]})

    # 4) AppPacket 编解码
    for magic, cmd, extra, body in [
        (33282, 4097, b"", b"\x8b\x00\x00\x01"),
        (12867, 40966, b"", bytes(range(30))),
        (12867, 65535, b"\xaa\xbb", b"body"),
        (33282, 0, b"", b""),
    ]:
        pkt = P.AppPacket(cmd, body, extra, magic)
        enc = pkt.encode()
        doc["app_encode_ok"].append({"magic": magic, "command": cmd, "extra_header": hx(extra), "body": hx(body), "encoded": hx(enc)})
        dec = P.AppPacket.decode(enc)
        doc["app_decode_ok"].append({"data": hx(enc), "magic": dec.magic, "command": dec.command, "extra_header": hx(dec.extra_header), "body": hx(dec.body)})
    for magic, cmd, extra, body in [
        (1, 1, b"", b""),
        (33282, 70000, b"", b""),
        (33282, 1, b"", b"\x00" * 65536),
        (33282, 1, b"\x00" * 65536, b""),
    ]:
        doc["app_encode_errors"].append({
            "magic": magic, "command": cmd, "extra_header_len": len(extra), "body_len": len(body),
            "error": attempt(lambda m=magic, c=cmd, e=extra, b=body: P.AppPacket(c, b, e, m).encode())["error"],
        })
    for data in [
        b"\x00" * 7,
        b"\x00\x01\x00\x01\x00\x08\x00\x00",
        b"\x82\x02\x10\x01\x00\x07\x00\x01\x00",
        b"\x82\x02\x10\x01\x00\x08\x00\x02\xaa\xbb\xcc\xdd",
    ]:
        doc["app_decode_errors"].append({"data": hx(data), "error": attempt(lambda d=data: P.AppPacket.decode(d))["error"]})

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=0)
        fh.write("\n")
    counts = {k: len(v) for k, v in doc.items() if isinstance(v, list)}
    print("wrote %s" % OUT)
    print(json.dumps(counts, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
