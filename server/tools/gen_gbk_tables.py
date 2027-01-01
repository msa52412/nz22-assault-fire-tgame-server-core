# -*- coding: utf-8 -*-
"""从 Python oracle（NZPython 3.13 内置 gbk 编解码器）导出 nz-tdr 的 GBK 映射表。

用法：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/gen_gbk_tables.py
输出：
    crates/nz-tdr/data/gbk_decode.bin   双字节 -> Unicode（按字节对排序）
    crates/nz-tdr/data/gbk_encode.bin   Unicode -> 双字节（按码点排序）
表格式（全部小端）：
    u32 count
    decode: count * (u16 key=(b1<<8)|b2, u32 codepoint)
    encode: count * (u32 codepoint, u16 key)
ASCII 0x00..0x7F 直接按字节处理，不入表；0x80..0xFF 仅双字节合法组合入表。
"""
from __future__ import annotations

import os
import struct

OUT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "crates", "nz-tdr", "data"))


def main() -> int:
    decode = []
    for b1 in range(0x80, 0x100):
        for b2 in range(0x100):
            raw = bytes([b1, b2])
            try:
                text = raw.decode("gbk")
            except UnicodeDecodeError:
                continue
            if len(text) != 1:
                raise SystemExit("unexpected multi-char decode: %s" % raw.hex())
            decode.append(((b1 << 8) | b2, ord(text)))
    decode.sort()
    encode = []
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        try:
            raw = chr(cp).encode("gbk")
        except UnicodeEncodeError:
            continue
        if len(raw) == 1:
            if cp >= 0x80:
                raise SystemExit("unexpected single-byte mapping for %#x" % cp)
            continue
        if len(raw) != 2:
            raise SystemExit("unexpected multi-byte mapping for %#x" % cp)
        encode.append((cp, (raw[0] << 8) | raw[1]))
    encode.sort()

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "gbk_decode.bin"), "wb") as fh:
        fh.write(struct.pack("<I", len(decode)))
        for key, cp in decode:
            fh.write(struct.pack("<HI", key, cp))
    with open(os.path.join(OUT_DIR, "gbk_encode.bin"), "wb") as fh:
        fh.write(struct.pack("<I", len(encode)))
        for cp, key in encode:
            fh.write(struct.pack("<IH", cp, key))
    print("decode=%d encode=%d -> %s" % (len(decode), len(encode), OUT_DIR))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
