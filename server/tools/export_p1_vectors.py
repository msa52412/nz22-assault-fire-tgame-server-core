# -*- coding: utf-8 -*-
"""导出 P1（nz-tdr）差分向量：gbk.json / canonical.json / tdr.json。

用法：
    app/runtime/python/NZPython.exe -B next_server_rs/tools/export_p1_vectors.py

只读调用 Python oracle（dev/server_src/src/nz），固定随机种子；输出到 tests/vectors/。
"""
from __future__ import annotations

import json
import math
import os
import random
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(ROOT, "dev", "server_src", "src", "nz")
OUT = os.path.join(ROOT, "next_server_rs", "tests", "vectors")
DATA = os.path.join(ROOT, "next_server_rs", "data")
sys.path.insert(0, ORACLE)

import nz_events_codec as EC  # noqa: E402
import nz_player as PL  # noqa: E402
import nz_room_codec as RC  # noqa: E402
import nz_shop_codec as SC  # noqa: E402
import nz_warehouse_codec as WC  # noqa: E402

ROOM = json.load(open(os.path.join(DATA, "room_schema.json"), encoding="utf-8"))["structures"]
SHOP = json.load(open(os.path.join(DATA, "shop_schema.json"), encoding="utf-8"))["structures"]
EVENTS = json.load(open(os.path.join(DATA, "events_audit", "events_wire_schema.json"), encoding="utf-8"))["structures"]
PLAYER = json.load(open(os.path.join(DATA, "player_schema.json"), encoding="utf-8"))

FORMATS_RANGE = {
    2: (-128, 127), 3: (0, 255), 5: (-32768, 32767), 6: (0, 65535),
    7: (-(2**31), 2**31 - 1), 8: (0, 2**32 - 1), 11: (-(2**63), 2**63 - 1),
    12: (0, 2**64 - 1), 15: (0, 2**64 - 1), 19: (0, 2**32 - 1),
}


def attempt(fn):
    try:
        return {"ok": True, "value": fn()}
    except Exception as exc:  # 记录 Python 文案
        return {"ok": False, "error": str(exc)}


def write_json(name, doc):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    print("wrote %s (%d bytes)" % (path, os.path.getsize(path)))


# ---------------------------------------------------------------- gbk
def export_gbk():
    decode_ok = []
    decode_bad = []
    for b1 in range(0x80, 0x100):
        for b2 in range(0x100):
            raw = bytes([b1, b2])
            try:
                text = raw.decode("gbk")
            except UnicodeDecodeError:
                decode_bad.append(raw.hex())
                continue
            decode_ok.append([raw.hex(), text])
    encode_ok = []
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        try:
            raw = chr(cp).encode("gbk")
        except UnicodeEncodeError:
            continue
        if len(raw) == 2:
            encode_ok.append([cp, raw.hex()])
    rng = random.Random(20261227)
    decode_err_samples = []
    for b1 in range(0x80, 0x100):
        raw = bytes([b1])
        decode_err_samples.append({"bytes": raw.hex(), "error": attempt(lambda r=raw: r.decode("gbk"))["error"]})
    for _ in range(120):
        b1 = rng.randrange(0x80, 0x100)
        b2 = rng.randrange(0x100)
        raw = bytes([b1, b2])
        try:
            raw.decode("gbk")
        except UnicodeDecodeError as exc:
            for prefix in (b"", b"A", b"\x81\x40"):
                data = prefix + raw
                decode_err_samples.append({"bytes": data.hex(), "error": attempt(lambda d=data: d.decode("gbk"))["error"]})
    encode_err_samples = []
    chars = ["\u20ac", "\uffff", "\U0001f600", "\u00a5", "\u00a9", "\u2603"]
    for _ in range(300):
        cp = rng.randrange(0x80, 0x10000)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        ch = chr(cp)
        try:
            ch.encode("gbk")
        except UnicodeEncodeError:
            chars.append(ch)
    for ch in chars:
        for prefix in ("", "ab", "中文"):
            text = prefix + ch + "z"
            encode_err_samples.append({"text": text, "error": attempt(lambda t=text: t.encode("gbk"))["error"]})
    doc = {
        "decode_ok": decode_ok,
        "decode_bad": decode_bad,
        "decode_error_samples": decode_err_samples[:200],
        "encode_ok": encode_ok,
        "encode_error_samples": encode_err_samples[:300],
    }
    write_json("gbk.json", doc)


# ---------------------------------------------------------------- canonical
FLOAT_SPECIALS = [0.0, -0.0, 1.0, -1.0, 0.1, 0.2, 0.3, 1e15, 1e16, 1e-4, 1e-5,
                  9999999999999998.0, 1.7976931348623157e308, 5e-324, 2.2250738585072014e-308,
                  123456.789, -987654.321, 3.141592653589793]
INT_SPECIALS = [0, 1, -1, 2, 127, 128, 255, 256, 32767, 32768, 65535, 65536,
                2**31 - 1, -(2**31), 2**32 - 1, 2**32, 2**53, 2**53 + 1,
                2**63 - 1, -(2**63), 2**64 - 1]
STR_POOL = ["", "a", "A", "hello", "中文", "混合Abc123", "😀", "\u2028", "\x00", "\x01\x1f",
            "\b\f\n\r\t", 'quote"and\\slash', "\u007f", "\u00a0", "e\u0301", "\u000b"]
KEY_POOL = ["a", "b", "A", "z", "中文", "", "k1", "k_2", "K", "é", "😀"]


def rand_str(rng):
    if rng.random() < 0.5:
        return rng.choice(STR_POOL)
    n = rng.randrange(0, 12)
    return "".join(rng.choice(STR_POOL) or "x" for _ in range(n))


def rand_float(rng):
    r = rng.random()
    if r < 0.3:
        return rng.choice(FLOAT_SPECIALS)
    if r < 0.6:
        return rng.uniform(-1e6, 1e6)
    if r < 0.8:
        return rng.uniform(-1.0, 1.0) * (10.0 ** rng.randrange(-12, 18))
    while True:
        x = struct.unpack(">d", rng.getrandbits(64).to_bytes(8, "big"))[0]
        if math.isfinite(x):
            return x


def rand_int(rng):
    r = rng.random()
    if r < 0.15:
        return rng.choice(INT_SPECIALS)
    if r < 0.45:
        return rng.randint(-1000, 1000)
    if r < 0.7:
        return rng.randint(-(2**31), 2**31 - 1)
    return rng.randint(-(2**63), 2**64 - 1)


def rand_value(rng, depth=0):
    choices = ["null", "bool", "int", "float", "str"]
    if depth < 4:
        choices += ["list", "dict", "dict"]
    kind = rng.choice(choices)
    if kind == "null":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        return rand_int(rng)
    if kind == "float":
        return rand_float(rng)
    if kind == "str":
        return rand_str(rng)
    if kind == "list":
        return [rand_value(rng, depth + 1) for _ in range(rng.randrange(0, 6))]
    out = {}
    for _ in range(rng.randrange(0, 6)):
        out[rng.choice(KEY_POOL)] = rand_value(rng, depth + 1)
    return out


def export_canonical():
    rng = random.Random(20261227)
    cases = []
    for _ in range(10000):
        v = rand_value(rng)
        c = json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        cases.append({"v": v, "c": c})
    write_json("canonical.json", {"cases": cases})


# ---------------------------------------------------------------- TDR value generators
def rand_scalar(rng, ty):
    lo, hi = FORMATS_RANGE[ty]
    choices = [lo, hi, 0, 1]
    if lo < 0:
        choices.append(-1)
    if hi >= 2**32 - 1:
        choices += [2**31, 2**32 - 1, 2**32, 0x123456789ABCDEF0, hi]
    if rng.random() < 0.35:
        v = rng.choice(choices)
        if v > hi:
            v = rng.randint(lo, hi)
        return int(v)
    return rng.randint(lo, hi)


def pick_string(rng, limit=None):
    pool = ["", "a", "A", "中文", "RoomTest", "测试Abc123", "x" * 7]
    if limit is not None:
        pool = [s for s in pool if len(s.encode("gbk")) <= limit - 1]
    return rng.choice(pool)


def gen_struct(name, structures, rng, kind, depth=0):
    fields = structures[name]["fields"]
    forced = {}
    for f in fields:
        cref = f.get("count_ref")
        if cref:
            cap = f["capacity"]
            forced[cref] = rng.choice([0, 1, min(2, cap), min(3, cap)])
    values = {}
    for f in fields:
        fname, ty, cap, cref, nested = f["name"], f["type"], f["capacity"], f.get("count_ref"), f.get("nested")
        if nested:
            count = forced[cref] if cref else cap
            if cref or cap != 1:
                values[fname] = [gen_struct(nested, structures, rng, kind, depth + 1) for _ in range(count)]
            else:
                values[fname] = gen_struct(nested, structures, rng, kind, depth + 1)
        elif ty == 21:
            values[fname] = pick_string(rng, f.get("string_limit") if kind in ("shop", "events") else None)
        elif cref:
            values[fname] = [rand_scalar(rng, ty) for _ in range(forced[cref])]
        elif fname in forced:
            values[fname] = forced[fname]
        else:
            if cap != 1:
                values[fname] = [rand_scalar(rng, ty) for _ in range(cap)]
            else:
                values[fname] = rand_scalar(rng, ty)
    return values


def events_modes(name, structures, rng, out=None):
    """为一个结构（含嵌套）的每个 u64 字段挑选 network/mirrored。"""
    if out is None:
        out = {}
    for f in structures[name]["fields"]:
        if f["type"] in (12, 15):
            out[name + "." + f["name"]] = rng.choice(["network", "mirrored"])
        if f.get("nested"):
            events_modes(f["nested"], structures, rng, out)
    return out


def gen_player(name, rng):
    fields = PLAYER[name]["fields"]
    values = {}
    for f in fields:
        fname, ty, cap, nested = f["name"], f["type"], f["capacity"], f["nested"]
        if nested:
            if cap > 1:
                values[fname] = gen_player(nested, rng)
            else:
                values[fname] = gen_player(nested, rng)
        elif ty == 21:
            values[fname] = pick_string(rng)
        elif ty in (11, 12, 15) and fname != "Uin":
            # 负值也会被 & 0xffffffffffffffff 掩码
            v = rng.choice([0, 1, 2**32, 0x123456789ABCDEF0, 2**64 - 1])
            if rng.random() < 0.1:
                v = -1
            values[fname] = int(v)
        else:
            values[fname] = rand_scalar(rng, ty)
    return values


def pack_scalar(fmt, value):
    return struct.pack(">" + fmt, value)


def room_prefix(struct_name, overrides, stop_field):
    """手工打包 stop_field 之前的字段（用于构造解码错误样本）。"""
    out = b""
    for f in ROOM[struct_name]["fields"]:
        if f["name"] == stop_field:
            break
        if f["nested"]:
            out += RC.encode(f["nested"], {})
        elif f["type"] == 21:
            raw = (overrides.get(f["name"], "")).encode("gbk") + b"\x00"
            out += struct.pack(">I", len(raw)) + raw
        else:
            out += SC_pack(f["type"], overrides.get(f["name"], 0))
    return out


SC_FORMATS = {2: "b", 3: "B", 5: "h", 6: "H", 7: "i", 8: "I", 11: "q", 12: "Q", 15: "Q", 19: "I"}


def SC_pack(ty, value):
    if ty in (12, 15):
        return struct.pack(">Q", value & (2**64 - 1))
    return struct.pack(">" + SC_FORMATS[ty], value)


def export_tdr():
    rng = random.Random(20261227)
    doc = {"room": {"encode_ok": [], "decode_ok": [], "errors": []},
           "shop": {"encode_ok": [], "decode_ok": [], "errors": []},
           "warehouse": {"encode_ok": [], "decode_ok": [], "errors": []},
           "events": {"encode_ok": [], "decode_ok": [], "errors": []},
           "player": {"encode_ok": [], "errors": []}}

    # ---- room
    for name in ROOM:
        for _ in range(2):
            values = gen_struct(name, ROOM, rng, "room")
            wire = RC.encode(name, values)
            doc["room"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
            doc["room"]["decode_ok"].append({"name": name, "wire": wire.hex(), "values": RC.decode(name, wire)})
        values = {}
        wire = RC.encode(name, values)
        doc["room"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
        doc["room"]["decode_ok"].append({"name": name, "wire": wire.hex(), "values": RC.decode(name, wire)})
    # 边界：满容量数组（MatchRoomInfo.PlayerInfos = 32）
    full = gen_struct("MatchRoomInfo", ROOM, rng, "room")
    full["PlayerCount"] = 32
    full["PlayerInfos"] = [gen_struct("MatchRoomPlayerInfo", ROOM, rng, "room") for _ in range(32)]
    wire = RC.encode("MatchRoomInfo", full)
    doc["room"]["encode_ok"].append({"name": "MatchRoomInfo", "values": full, "wire": wire.hex()})
    doc["room"]["decode_ok"].append({"name": "MatchRoomInfo", "wire": wire.hex(), "values": RC.decode("MatchRoomInfo", wire)})

    # room 错误样本
    ms_wire = RC.encode("MatchSettings", gen_struct("MatchSettings", ROOM, rng, "room"))
    err = lambda op, payload, fn: doc["room"]["errors"].append(dict({"op": op}, **payload, error=attempt(fn)["error"]))
    err("decode", {"name": "MatchSettings", "wire": ms_wire[:-1].hex()}, lambda: RC.decode("MatchSettings", ms_wire[:-1]))
    err("decode", {"name": "MatchSettings", "wire": (ms_wire + b"\x00").hex()}, lambda: RC.decode("MatchSettings", ms_wire + b"\x00"))
    bad = struct.pack(">ihI", 0, 0, 1) + b"A"
    err("decode", {"name": "MatchSettings", "wire": bad.hex()}, lambda: RC.decode("MatchSettings", bad))
    bad = struct.pack(">ihI", 0, 0, 0)
    err("decode", {"name": "MatchSettings", "wire": bad.hex()}, lambda: RC.decode("MatchSettings", bad))
    bad = struct.pack(">ihI", 0, 0, 3) + b"\x81\x20\x00"
    err("decode", {"name": "MatchSettings", "wire": bad.hex()}, lambda: RC.decode("MatchSettings", bad))
    bad = struct.pack(">ihI", 0, 0, 4097) + b"a" * 4097
    err("decode", {"name": "MatchSettings", "wire": bad.hex()}, lambda: RC.decode("MatchSettings", bad))
    count_wire = room_prefix("MatchRoomInfo", {"PlayerCount": 33}, "PlayerInfos")
    err("decode", {"name": "MatchRoomInfo", "wire": count_wire.hex()}, lambda: RC.decode("MatchRoomInfo", count_wire))
    v = gen_struct("MatchRoomInfo", ROOM, rng, "room")
    v["PlayerCount"] = 33
    v["PlayerInfos"] = []
    err("encode", {"name": "MatchRoomInfo", "values": v}, lambda: RC.encode("MatchRoomInfo", v))
    v = gen_struct("MatchRoomInfo", ROOM, rng, "room")
    v["PlayerCount"] = -1
    err("encode", {"name": "MatchRoomInfo", "values": v}, lambda: RC.encode("MatchRoomInfo", v))
    v = gen_struct("MatchRoomInfo", ROOM, rng, "room")
    v["PlayerCount"] = 1
    v["PlayerInfos"] = []
    err("encode", {"name": "MatchRoomInfo", "values": v}, lambda: RC.encode("MatchRoomInfo", v))
    v = gen_struct("C2ZN_ReqCreateMatchRoom", ROOM, rng, "room")
    v["Name"] = "a" * 4096
    err("encode", {"name": "C2ZN_ReqCreateMatchRoom", "values": v}, lambda: RC.encode("C2ZN_ReqCreateMatchRoom", v))
    v = gen_struct("C2ZN_ReqCreateMatchRoom", ROOM, rng, "room")
    v["Name"] = "€"
    err("encode", {"name": "C2ZN_ReqCreateMatchRoom", "values": v}, lambda: RC.encode("C2ZN_ReqCreateMatchRoom", v))

    # ---- shop
    for name in SHOP:
        for _ in range(2):
            values = gen_struct(name, SHOP, rng, "shop")
            wire = SC.encode(name, values)
            doc["shop"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
            doc["shop"]["decode_ok"].append({"name": name, "wire": wire.hex(), "values": SC.decode(name, wire)})
        values = {}
        wire = SC.encode(name, values)
        doc["shop"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
        doc["shop"]["decode_ok"].append({"name": name, "wire": wire.hex(), "values": SC.decode(name, wire)})
    # 边界：GID 超过 2^32、OwnerGID 类特殊值
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop")
    v["PropGid"] = 0x123456789ABCDEF0
    wire = SC.encode("ZN2C_ResDelDepotProp", v)
    doc["shop"]["encode_ok"].append({"name": "ZN2C_ResDelDepotProp", "values": v, "wire": wire.hex()})
    doc["shop"]["decode_ok"].append({"name": "ZN2C_ResDelDepotProp", "wire": wire.hex(), "values": SC.decode("ZN2C_ResDelDepotProp", wire)})
    v = gen_struct("ZN2C_ResBuyCommodity", SHOP, rng, "shop")
    v["Count"] = 20
    v["CommodityList"] = [gen_struct("ShopResBuyCommodity", SHOP, rng, "shop") for _ in range(20)]
    wire = SC.encode("ZN2C_ResBuyCommodity", v)
    doc["shop"]["encode_ok"].append({"name": "ZN2C_ResBuyCommodity", "values": v, "wire": wire.hex()})
    doc["shop"]["decode_ok"].append({"name": "ZN2C_ResBuyCommodity", "wire": wire.hex(), "values": SC.decode("ZN2C_ResBuyCommodity", wire)})

    serr = lambda op, payload, fn: doc["shop"]["errors"].append(dict({"op": op}, **payload, error=attempt(fn)["error"]))
    good = SC.encode("ZN2C_ResDelDepotProp", gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"))
    serr("decode", {"name": "ZN2C_ResDelDepotProp", "wire": good[:-1].hex()}, lambda: SC.decode("ZN2C_ResDelDepotProp", good[:-1]))
    serr("decode", {"name": "ZN2C_ResDelDepotProp", "wire": (good + b"\x01").hex()}, lambda: SC.decode("ZN2C_ResDelDepotProp", good + b"\x01"))
    prefix = struct.pack(">HhH", 1, 0, 0)
    for raw in (struct.pack(">I", 0), struct.pack(">I", 33), struct.pack(">I", 2) + b"\x00\x00",
                struct.pack(">I", 2) + b"ab", struct.pack(">I", 3) + b"\x81\x20\x00"):
        serr("decode", {"name": "ZN2C_ResBuyCommodity", "wire": (prefix + raw).hex()}, lambda r=raw: SC.decode("ZN2C_ResBuyCommodity", prefix + r))
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"); v["PropGid"] = -1
    serr("encode", {"name": "ZN2C_ResDelDepotProp", "values": v}, lambda: SC.encode("ZN2C_ResDelDepotProp", v))
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"); v["Result"] = True
    serr("encode", {"name": "ZN2C_ResDelDepotProp", "values": v}, lambda: SC.encode("ZN2C_ResDelDepotProp", v))
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"); v["ItemId"] = 1.5
    serr("encode", {"name": "ZN2C_ResDelDepotProp", "values": v}, lambda: SC.encode("ZN2C_ResDelDepotProp", v))
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"); v["Result"] = 70000
    serr("encode", {"name": "ZN2C_ResDelDepotProp", "values": v}, lambda: SC.encode("ZN2C_ResDelDepotProp", v))
    v = gen_struct("ZN2C_ResDelDepotProp", SHOP, rng, "shop"); v["ItemId"] = 2**31
    serr("encode", {"name": "ZN2C_ResDelDepotProp", "values": v}, lambda: SC.encode("ZN2C_ResDelDepotProp", v))
    v = gen_struct("ZN2C_ResPropRenew", SHOP, rng, "shop"); v["Count"] = 101; v["PropGidLst"] = [1] * 101
    serr("encode", {"name": "ZN2C_ResPropRenew", "values": v}, lambda: SC.encode("ZN2C_ResPropRenew", v))
    v = gen_struct("ZN2C_ResPropRenew", SHOP, rng, "shop"); v["Count"] = -1; v["PropGidLst"] = []
    serr("encode", {"name": "ZN2C_ResPropRenew", "values": v}, lambda: SC.encode("ZN2C_ResPropRenew", v))
    v = gen_struct("ZN2C_ResPropRenew", SHOP, rng, "shop"); v["Count"] = 2; v["PropGidLst"] = [1]
    serr("encode", {"name": "ZN2C_ResPropRenew", "values": v}, lambda: SC.encode("ZN2C_ResPropRenew", v))
    v = gen_struct("ZN2C_ResBuyCommodity", SHOP, rng, "shop"); v["ConsignneNickName"] = "€"
    serr("encode", {"name": "ZN2C_ResBuyCommodity", "values": v}, lambda: SC.encode("ZN2C_ResBuyCommodity", v))
    v = gen_struct("ZN2C_ResBuyCommodity", SHOP, rng, "shop"); v["ConsignneNickName"] = "a" * 32
    serr("encode", {"name": "ZN2C_ResBuyCommodity", "values": v}, lambda: SC.encode("ZN2C_ResBuyCommodity", v))
    v = gen_struct("ZN2C_ResBuyCommodity", SHOP, rng, "shop"); v["ConsignneNickName"] = "a\x00b"
    serr("encode", {"name": "ZN2C_ResBuyCommodity", "values": v}, lambda: SC.encode("ZN2C_ResBuyCommodity", v))
    v = gen_struct("ZN2C_ResBuyCommodity", SHOP, rng, "shop"); v["ConsignneNickName"] = 5
    serr("encode", {"name": "ZN2C_ResBuyCommodity", "values": v}, lambda: SC.encode("ZN2C_ResBuyCommodity", v))

    # ---- warehouse
    for name in WC.FIELDS:
        for _ in range(3):
            values = {}
            for key, kind, cap, cref in WC.FIELDS[name]:
                if kind in WC.FIELDS:
                    if cref:
                        count = rng.choice([0, 1, min(2, cap)])
                        values[cref] = count
                        values[key] = [wgen(kind, rng) for _ in range(count)]
                    else:
                        values[key] = wgen(kind, rng)
                elif cref:
                    count = rng.choice([0, 1, min(2, cap)])
                    values[cref] = count
                    values[key] = [rand_scalar(rng, 12) if key.endswith(("GID", "Gid", "GIDList", "GidLst")) or key in ("Uin", "ResFlag", "OwnerGID") else rand_scalar(rng, wfmt_type(kind)) for _ in range(count)]
                else:
                    if (name, key) in WC.MIRRORED:
                        values[key] = rng.choice([1, 2, 2**32 + 5, 2**64 - 1]) if not (name == "PropInfo" and key == "OwnerGID") else rng.choice([1, 2, 2**32 + 5, 2**64 - 1])
                    else:
                        values[key] = rand_scalar(rng, wfmt_type(kind))
            # OwnerGID 特殊值 1
            if name == "PropInfo" and rng.random() < 0.5:
                values["OwnerGID"] = 1
            wire = WC.encode(name, values)
            doc["warehouse"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
            doc["warehouse"]["decode_ok"].append({"name": name, "wire": wire.hex(), "values": WC.decode(name, wire)})
    werr = lambda op, payload, fn: doc["warehouse"]["errors"].append(dict({"op": op}, **payload, error=attempt(fn)["error"]))
    werr("encode", {"name": "NoSuch", "values": {}}, lambda: WC.encode("NoSuch", {}))
    werr("encode", {"name": "ZN2C_ResPropExchange", "values": []}, lambda: WC.encode("ZN2C_ResPropExchange", []))
    werr("decode", {"name": "NoSuch", "wire": ""}, lambda: WC.decode("NoSuch", b""))
    werr("encode", {"name": "ZN2C_ResPropExchange", "values": {"Result": 0, "Extra": 1}}, lambda: WC.encode("ZN2C_ResPropExchange", {"Result": 0, "Extra": 1}))
    werr("encode", {"name": "C2ZN_ReqPropDecompose", "values": {"Uin": 1, "PropCount": 61, "PropGIDList": [1] * 61}}, lambda: WC.encode("C2ZN_ReqPropDecompose", {"Uin": 1, "PropCount": 61, "PropGIDList": [1] * 61}))
    werr("encode", {"name": "C2ZN_ReqPropDecompose", "values": {"Uin": 1, "PropCount": -1}}, lambda: WC.encode("C2ZN_ReqPropDecompose", {"Uin": 1, "PropCount": -1}))
    werr("encode", {"name": "C2ZN_ReqPropDecompose", "values": {"Uin": 1, "PropCount": 2, "PropGIDList": [1]}}, lambda: WC.encode("C2ZN_ReqPropDecompose", {"Uin": 1, "PropCount": 2, "PropGIDList": [1]}))
    werr("encode", {"name": "ZN2C_ResPropExchange", "values": {"Result": "x"}}, lambda: WC.encode("ZN2C_ResPropExchange", {"Result": "x"}))
    werr("encode", {"name": "ZN2C_ResPropExchange", "values": {"Result": True}}, lambda: WC.encode("ZN2C_ResPropExchange", {"Result": True}))
    werr("encode", {"name": "C2ZN_ReqPropDecompose", "values": {"Uin": -1, "PropCount": 0, "PropGIDList": []}}, lambda: WC.encode("C2ZN_ReqPropDecompose", {"Uin": -1, "PropCount": 0, "PropGIDList": []}))
    werr("encode", {"name": "ZN2C_ResPropExchange", "values": {"Result": 70000}}, lambda: WC.encode("ZN2C_ResPropExchange", {"Result": 70000}))
    wgood = WC.encode("ZN2C_ResPropExchange", {"Result": 1})
    werr("decode", {"name": "ZN2C_ResPropExchange", "wire": wgood[:-1].hex()}, lambda: WC.decode("ZN2C_ResPropExchange", wgood[:-1]))
    werr("decode", {"name": "ZN2C_ResPropExchange", "wire": (wgood + b"\x00").hex()}, lambda: WC.decode("ZN2C_ResPropExchange", wgood + b"\x00"))
    wprop = {"Uin": 1, "GID": 2**40 + 7, "ItemId": 3, "ResFlag": 2**33, "StackNum": 1, "ObtainTime": 100, "Validity": 1, "Durability": 5, "DurabilityMax": 10, "OwnerGID": 1, "Location": -1, "AvailbilityHour": 24, "UseHour": 0, "GainType": 1}
    wwire = WC.encode("PropInfo", wprop)
    doc["warehouse"]["encode_ok"].append({"name": "PropInfo", "values": wprop, "wire": wwire.hex()})
    doc["warehouse"]["decode_ok"].append({"name": "PropInfo", "wire": wwire.hex(), "values": WC.decode("PropInfo", wwire)})

    # ---- events
    for name in EVENTS:
        has_u64 = any(f["type"] in (12, 15) for f in EVENTS[name]["fields"]) or any(f.get("nested") and struct_has_u64(f["nested"]) for f in EVENTS[name]["fields"])
        for _ in range(2):
            values = gen_struct(name, EVENTS, rng, "events")
            modes = events_modes(name, EVENTS, rng) if has_u64 else None
            wire = EC.encode(name, values, u64_modes=modes)
            doc["events"]["encode_ok"].append({"name": name, "values": values, "u64_modes": modes, "wire": wire.hex()})
            doc["events"]["decode_ok"].append({"name": name, "wire": wire.hex(), "u64_modes": modes, "values": EC.decode(name, wire, u64_modes=modes)})
    # 满容量样本：PropIds 12、PropInfos 9、Records 100
    for name, array_field, count_field in (("ZN2C_ResLotteryExchangePropIds", "PropIds", "PropCount"),
                                           ("ZN2C_NtfFragmentFlow", "Records", "Count")):
        values = gen_struct(name, EVENTS, rng, "events")
        cap = [f for f in EVENTS[name]["fields"] if f["name"] == array_field][0]["capacity"]
        values[count_field] = min(cap, 12)
        nested = [f for f in EVENTS[name]["fields"] if f["name"] == array_field][0]["nested"]
        if nested:
            values[array_field] = [gen_struct(nested, EVENTS, rng, "events") for _ in range(values[count_field])]
        else:
            values[array_field] = [rand_scalar(rng, 7) for _ in range(values[count_field])]
        modes = events_modes(name, EVENTS, rng) if struct_has_u64(name) else None
        wire = EC.encode(name, values, u64_modes=modes)
        doc["events"]["encode_ok"].append({"name": name, "values": values, "u64_modes": modes, "wire": wire.hex()})
        doc["events"]["decode_ok"].append({"name": name, "wire": wire.hex(), "u64_modes": modes, "values": EC.decode(name, wire, u64_modes=modes)})
    eerr = lambda op, payload, fn: doc["events"]["errors"].append(dict({"op": op}, **payload, error=attempt(fn)["error"]))
    eerr("encode", {"name": "NoSuch", "values": {}, "u64_modes": None}, lambda: EC.encode("NoSuch", {}))
    eerr("encode", {"name": "C2ZN_ReqActivityRedPointInfo", "values": [], "u64_modes": {"C2ZN_ReqActivityRedPointInfo.Uin": "network"}}, lambda: EC.encode("C2ZN_ReqActivityRedPointInfo", []))
    eerr("encode", {"name": "C2ZN_NtfFragmentPageOperate", "values": {}, "u64_modes": None}, lambda: EC.encode("C2ZN_NtfFragmentPageOperate", {}))
    eerr("encode", {"name": "C2ZN_NtfFragmentPageOperate", "values": {"Operate": 1, "Extra": 2}, "u64_modes": None}, lambda: EC.encode("C2ZN_NtfFragmentPageOperate", {"Operate": 1, "Extra": 2}))
    eerr("encode", {"name": "C2ZN_NtfFragmentPageOperate", "values": {"Operate": True}, "u64_modes": None}, lambda: EC.encode("C2ZN_NtfFragmentPageOperate", {"Operate": True}))
    eerr("encode", {"name": "C2ZN_NtfFragmentPageOperate", "values": {"Operate": 70000}, "u64_modes": None}, lambda: EC.encode("C2ZN_NtfFragmentPageOperate", {"Operate": 70000}))
    base_ex = {"Result": 0, "FragmentId": 0, "PropCount": 0, "PropIds": [], "VoucherCount": 0, "ResetTime": ""}
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, PropCount=13, PropIds=[1] * 13)}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, PropCount=13, PropIds=[1] * 13)))
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, PropCount=2, PropIds=[1])}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, PropCount=2, PropIds=[1])))
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, ResetTime=5)}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, ResetTime=5)))
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, ResetTime="€")}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, ResetTime="€")))
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, ResetTime="a\x00b")}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, ResetTime="a\x00b")))
    eerr("encode", {"name": "ZN2C_ResLotteryExchangePropIds", "values": dict(base_ex, ResetTime="x" * 20)}, lambda: EC.encode("ZN2C_ResLotteryExchangePropIds", dict(base_ex, ResetTime="x" * 20)))
    eerr("encode", {"name": "C2ZN_ReqActivityRedPointInfo", "values": {"Uin": 1}, "u64_modes": None}, lambda: EC.encode("C2ZN_ReqActivityRedPointInfo", {"Uin": 1}))
    eerr("encode", {"name": "C2ZN_ReqActivityRedPointInfo", "values": {"Uin": 1}, "u64_modes": {"C2ZN_ReqActivityRedPointInfo.Uin": "bogus"}}, lambda: EC.encode("C2ZN_ReqActivityRedPointInfo", {"Uin": 1}, u64_modes={"C2ZN_ReqActivityRedPointInfo.Uin": "bogus"}))
    eerr("encode", {"name": "C2ZN_ReqActivityRedPointInfo", "values": {"Uin": -1}, "u64_modes": {"C2ZN_ReqActivityRedPointInfo.Uin": "mirrored"}}, lambda: EC.encode("C2ZN_ReqActivityRedPointInfo", {"Uin": -1}, u64_modes={"C2ZN_ReqActivityRedPointInfo.Uin": "mirrored"}))
    eerr("encode", {"name": "C2ZN_ReqActivityRedPointInfo", "values": {"Uin": -1}, "u64_modes": {"C2ZN_ReqActivityRedPointInfo.Uin": "network"}}, lambda: EC.encode("C2ZN_ReqActivityRedPointInfo", {"Uin": -1}, u64_modes={"C2ZN_ReqActivityRedPointInfo.Uin": "network"}))
    modes_uin = {"C2ZN_ReqActivityRedPointInfo.Uin": "network"}
    uin_wire = EC.encode("C2ZN_ReqActivityRedPointInfo", {"Uin": 0x123456789ABCDEF0}, u64_modes={"C2ZN_ReqActivityRedPointInfo.Uin": "mirrored"})
    eerr("decode", {"name": "C2ZN_ReqActivityRedPointInfo", "wire": uin_wire.hex(), "u64_modes": None}, lambda: EC.decode("C2ZN_ReqActivityRedPointInfo", uin_wire))
    eerr("decode", {"name": "C2ZN_ReqActivityRedPointInfo", "wire": "00", "u64_modes": modes_uin}, lambda: EC.decode("C2ZN_ReqActivityRedPointInfo", b"\x00", u64_modes=modes_uin))
    eerr("decode", {"name": "C2ZN_ReqActivityRedPointInfo", "wire": (uin_wire + b"\x00").hex(), "u64_modes": {"C2ZN_ReqActivityRedPointInfo.Uin": "mirrored"}}, lambda: EC.decode("C2ZN_ReqActivityRedPointInfo", uin_wire + b"\x00", u64_modes={"C2ZN_ReqActivityRedPointInfo.Uin": "mirrored"}))
    eerr("decode", {"name": "C2ZN_NtfFragmentPageOperate", "wire": "00" * 65536, "u64_modes": None}, lambda: EC.decode("C2ZN_NtfFragmentPageOperate", b"\x00" * 65536))
    # 嵌套字符串错误：ExchangePropPoolInfo.ResetTime（位于第三个字段后）
    modes_pool = {}
    events_modes("ZN2C_ResLotteryExchangePropPool", EVENTS, rng, modes_pool)
    pool_prefix = struct.pack(">H", 0) + struct.pack(">iii", 7, 0, 42)
    for raw in (struct.pack(">I", 0), struct.pack(">I", 21), struct.pack(">I", 2) + b"\x00\x00",
                struct.pack(">I", 2) + b"ab", struct.pack(">I", 3) + b"\x81\x20\x00"):
        payload = pool_prefix + raw
        eerr("decode", {"name": "ZN2C_ResLotteryExchangePropPool", "wire": payload.hex(), "u64_modes": modes_pool}, lambda p=payload: EC.decode("ZN2C_ResLotteryExchangePropPool", p, u64_modes=modes_pool))

    # ---- player
    for name in ("PlayerInfo", "PlayerGeniusFlagDb", "PlayerGeniusFlagGroup"):
        for _ in range(3):
            values = gen_player(name, rng)
            wire = PL.encode_structure(name, values)
            doc["player"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
        values = {}
        wire = PL.encode_structure(name, values)
        doc["player"]["encode_ok"].append({"name": name, "values": values, "wire": wire.hex()})
    # 负值掩码 + 标量重复填充
    values = {"Uin": 123456789, "NickName": "OfflinePlayer", "CurRoleGID": 10, "RoleType": 1,
              "TGamePoint": 1000, "GoldPoint": 2000, "MonthPoint": 0, "HappyPoint": 0,
              "DepositExpansionCapacity": 5, "CreditScore": 100, "LastLoginTime": -1,
              "PlayerGeniusFlag": {"groups": {"datas": 7}}}
    wire = PL.encode_structure("PlayerInfo", values)
    doc["player"]["encode_ok"].append({"name": "PlayerInfo", "values": values, "wire": wire.hex()})
    perr = lambda op, payload, fn: doc["player"]["errors"].append(dict({"op": op}, **payload, error=attempt(fn)["error"]))
    perr("encode", {"name": "PlayerInfo", "values": {"NickName": "€"}}, lambda: PL.encode_structure("PlayerInfo", {"NickName": "€"}))
    perr("encode", {"name": "PlayerInfo", "values": {"Level": -1}}, lambda: PL.encode_structure("PlayerInfo", {"Level": -1}))
    perr("encode", {"name": "PlayerInfo", "values": {"Level": 1.5}}, lambda: PL.encode_structure("PlayerInfo", {"Level": 1.5}))

    write_json("tdr.json", doc)


def struct_has_u64(name):
    for f in EVENTS[name]["fields"]:
        if f["type"] in (12, 15):
            return True
        if f.get("nested") and struct_has_u64(f["nested"]):
            return True
    return False


def wfmt_type(kind):
    return {"b": 2, "B": 3, "h": 5, "H": 6, "i": 7, "I": 8, "q": 11, "Q": 12}[kind]


def wgen(name, rng):
    values = {}
    for key, kind, cap, cref in WC.FIELDS[name]:
        if kind in WC.FIELDS:
            if cref:
                count = rng.choice([0, 1, min(2, cap)])
                values[cref] = count
                values[key] = [wgen(kind, rng) for _ in range(count)]
            else:
                values[key] = wgen(kind, rng)
        elif cref:
            count = rng.choice([0, 1, min(2, cap)])
            values[cref] = count
            values[key] = [rng.getrandbits(64) if (name, key) in WC.MIRRORED else rand_scalar(rng, wfmt_type(kind)) for _ in range(count)]
        else:
            if (name, key) in WC.MIRRORED:
                values[key] = rng.getrandbits(64)
            else:
                values[key] = rand_scalar(rng, wfmt_type(kind))
    return values


if __name__ == "__main__":
    export_gbk()
    export_canonical()
    export_tdr()
