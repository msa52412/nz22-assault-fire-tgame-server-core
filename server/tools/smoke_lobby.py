# -*- coding: utf-8 -*-
"""Rust nz-server 大厅冒烟：真实 TPDU 握手 + 登录快照 + 货币/房间/装备/心跳。

使用 Python oracle 的 nz_protocol / nz_room_codec / nz_equipment 作为客户端线协议实现，
验证 Rust 服务端与客户端协议字节兼容。
用法：app/runtime/python/NZPython.exe -B next_server_rs/tools/smoke_lobby.py [nz-server.exe]
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ORACLE = os.path.join(ROOT, "dev", "server_src", "src", "nz")
sys.path.insert(0, ORACLE)
import nz_accounts  # noqa: E402
import nz_equipment  # noqa: E402
import nz_protocol as P  # noqa: E402
import nz_room_codec  # noqa: E402

GEO_PORT = 23170
ZONE_PORT = 23171


class Client:
    def __init__(self, port, uin, session_key):
        import socket
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.key = session_key
        self.tx = 1
        self.uin = uin
        # AUTH
        ext = struct.pack(">iii", 3, 0, 0) + struct.pack(">I", uin)
        self.send_frame(3, 4, ext, P.seal(struct.pack(">I", 0), self.key))
        f = self.recv_frame()
        assert f.cmd == 8, f.cmd
        enc = f.ext[1:]
        assert f.ext[0] == len(enc)
        challenge = P.open_envelope(enc, self.key)
        proof = P.seal(challenge, self.key)
        self.send_frame(9, 4, bytes([len(proof)]) + proof, P.seal(struct.pack(">I", 1), self.key))
        ident = self.recv_frame()
        assert ident.cmd == 4, ident.cmd
        assert self.recv_frame().cmd == 2
        keyf = self.recv_frame()
        assert keyf.cmd == 1 and keyf.ext[:4] == struct.pack(">hh", 3, len(keyf.ext) - 4)
        self.key = P.open_envelope(keyf.ext[4:], self.key)

    def send_frame(self, cmd, enc_head, ext, cipher):
        frame = P.Frame(cmd, enc_head, ext, cipher)
        self.sock.sendall(frame.encode())

    def recv_frame(self):
        while True:
            if len(self.buf) >= 12:
                magic, ver, cmd, enc_len, head_len, body_len = struct.unpack_from(">BBBBII", self.buf)
                total = head_len + body_len
                if len(self.buf) >= total:
                    raw = self.buf[:total]
                    self.buf = self.buf[total:]
                    ext = raw[12:head_len]
                    cipher = raw[head_len:total]
                    return P.Frame(cmd, enc_len, ext, cipher)
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("closed")
            self.buf += chunk

    def send_app(self, command, body, magic=12867):
        transport = struct.pack(">I", self.tx)
        self.tx += 1
        app = P.AppPacket(command, body, magic=magic).encode()
        self.send_frame(0, 4, b"", P.seal(transport + app, self.key))

    def recv_app(self):
        f = self.recv_frame()
        plain = P.open_envelope(f.cipher, self.key)
        app = plain[f.enc_head_length:]
        return P.AppPacket.decode(app)


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else r"C:\bin\rust\cache\target\debug\nz-server.exe"
    if not os.path.exists(exe):
        print("FAIL: nz-server.exe not found:", exe)
        return 2
    tmp = tempfile.mkdtemp(prefix="nz_smoke_")
    db = os.path.join(tmp, "accounts.sqlite")
    out = os.path.join(tmp, "run")
    stop_file = os.path.join(tmp, "stop.flag")
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail and not cond else ""))

    try:
        store = nz_accounts.AccountStore(db)
        session = store.login("123456789", "123456789")
        sid = session["id"]
        uin = session["uin"]
        env = os.environ.copy()
        env["PATH"] = r"C:\bin\mingw64\bin;" + env.get("PATH", "")
        multi = "--multi" in sys.argv[2:]
        args = [exe, "--data-dir", os.path.join(ROOT, "next_server_rs", "data"), "--account-db", db,
                "--geo-port", str(GEO_PORT), "--zone-port", str(ZONE_PORT),
                "--output-dir", out, "--seconds", "30", "--stop-file", stop_file, "--no-account-api"]
        if not multi:
            args[5:5] = ["--session-id", sid]
        log_out = open(os.path.join(tmp, "stdout.txt"), "wb")
        log_err = open(os.path.join(tmp, "stderr.txt"), "wb")
        proc = subprocess.Popen(args, stdout=log_out, stderr=log_err, env=env)
        ready = os.path.join(out, "server-ready.json")
        for _ in range(100):
            if os.path.exists(ready):
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        if not os.path.exists(ready):
            try:
                log_err.flush()
                print("server stderr:", open(os.path.join(tmp, "stderr.txt"), encoding="utf-8", errors="replace").read()[-800:])
            except OSError:
                pass
        check("server-ready", os.path.exists(ready))
        if not os.path.exists(ready):
            return 1
        info = json.loads(open(ready, encoding="utf-8").read())
        check("ready-ports", info == {"geo_port": GEO_PORT, "zone_port": ZONE_PORT}, info)

        c = Client(ZONE_PORT, uin, bytes.fromhex(session["login_key"]))
        # 1. zone login
        login_body = struct.pack(">IIIIHH", 1, 0, 0, 0, 0, 0) + b"\x00\x00"
        check("login-body-len", len(login_body) == 22)
        c.send_app(40960, login_body)
        pkts = []
        # 期望：40961 登录响应 + 40965 玩家信息 + 40970 余额 + 若干 40970 背包包
        deadline = time.time() + 6
        while time.time() < deadline:
            p = c.recv_app()
            pkts.append(p)
            if p.command == 40966 and len(pkts) >= 6:
                # 40961 登录响应 + 40965 玩家信息 + 40970 余额 + 3 个 40966 背包通知
                break
        # 注：服务器 stdout 写入文件避免证据写线程阻塞导致 try_send 丢弃事件。
        cmds = [p.command for p in pkts]
        login_resp = [p for p in pkts if p.command == 40961]
        check("login-response", len(login_resp) == 1 and len(login_resp[0].body) == 33 and login_resp[0].body[:2] == struct.pack(">H", 33024), cmds)
        player = [p for p in pkts if p.command == 40965]
        check("player-notification", len(player) == 1 and player[0].body[:2] == struct.pack(">H", 33024) and b"OfflinePlayer" in player[0].body)
        inv_pkts = [p for p in pkts if p.command == 40966]
        check("inventory-packets", len(inv_pkts) == 3 and [len(x.body) for x in inv_pkts] == [355, 355, 145], [(x.command, len(x.body)) for x in pkts])
        # 2. 货币查询
        c.send_app(42254, struct.pack(">Q", uin))
        bal = c.recv_app()
        check("currency-query", bal.command == 40970 and len(bal.body) == 62 and bal.body[:6] == struct.pack(">iH", 19, 42), bal.body.hex())
        # 3. 心跳
        c.send_app(40964, b"\x00")
        hb = c.recv_app()
        check("heartbeat", hb.command == 65296 and hb.body == b"\x00", (hb.command, hb.body))
        # 4. 房间列表
        room_req = nz_room_codec.encode("C2ZN_ReqMatchRoomList", {"StartIndex": 0, "RoomCount": 10, "FilterInfo": {"ModeId": 0, "MapId": 0}})
        c.send_app(41216, room_req)
        rl = c.recv_app()
        vals = nz_room_codec.decode("ZN2C_ResMatchRoomList", rl.body)
        check("room-list", rl.command == 41218 and vals["Result"] == 33024 and vals["RoomCount"] == 0, vals)
        # 5. 装备操作（取消防具：主体默认物品 1，操作类型 1）
        eq_req = nz_equipment.encode("C2ZN_ReqPropOperation", {"Operation": 1, "SubjectGID": 1, "TargetGID": 0, "Location": -1})
        c.send_app(40968, eq_req)
        ep = c.recv_app()
        ev = nz_equipment.decode("ZN2C_ResPropOperation", ep.body)
        check("equipment-takeoff", ep.command == 40969 and "Result" in ev, ev)
        # 7. 未知命令 → 无响应且连接仍存活（心跳仍可用）
        c.send_app(9999, b"")
        c.send_app(40964, b"\x00")
        hb2 = c.recv_app()
        check("unknown-command-keeps-alive", hb2.command == 65296, hb2.command)
        c.sock.close()

        open(stop_file, "w").close()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        ev_path = os.path.join(out, "server.jsonl")
        events = []
        if os.path.exists(ev_path):
            events = [json.loads(l) for l in open(ev_path, encoding="utf-8") if l.strip()]
        names = [e["event"] for e in events]
        for needed in ["ready", "receive", "auth", "local_session_validated", "synack_verified", "session_key_sent",
                       "decrypted", "local_game_login_verified", "local_inventory_loaded", "local_inventory_sent",
                       "local_equipment_operation", "server_end"]:
            check("evidence:" + needed, needed in names)
        check("evidence-redaction", all(e.get("key") == "<redacted>" for e in events if e["event"] in ("key_init", "session_key_sent", "key")))
        received = [e for e in events if e["event"] == "receive"]
        check("evidence-receive-count", len(received) >= 7, len(received))
    finally:
        if sys.exc_info()[0] is not None:
            for name in ("server.log", "server.jsonl"):
                p = os.path.join(out, name)
                if os.path.exists(p):
                    txt = open(p, encoding="utf-8", errors="replace").read()
                    if name.endswith(".jsonl"):
                        print("EVENTS:", [json.loads(l)["event"] for l in txt.splitlines() if l.strip()][-15:])
                    else:
                        print("---- " + name + " ----")
                        print(txt[-1500:])
            if "proc" in locals() and proc.poll() is None:
                proc.kill()
                proc.wait()
                log_err.flush()
                log_out.flush()
                print("---- stderr ----")
                print(open(os.path.join(tmp, "stderr.txt"), encoding="utf-8", errors="replace").read()[-2000:])
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [r for r in results if not r[1]]
    print("SMOKE_RESULT: %d/%d passed" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
