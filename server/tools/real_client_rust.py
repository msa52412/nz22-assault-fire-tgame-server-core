# -*- coding: utf-8 -*-
"""真实客户端联调：本地模式启动启动器，在客户端连入前把本地 Python 大厅替换为 Rust nz-server。

流程：
1. 启动 app\\nz_launcher\\NZLocalLogin.exe --launch（本地模式，默认端点 10170/10171）；
2. 等待账号 API 消费票据生成新会话（读取 app\\data\\accounts.sqlite 的 sessions 表）；
3. 杀掉会话脚本拉起的本地 Python 大厅（监听 10170/10171），立即用 Rust nz-server 接管 10170/10171，
   使用同一账号库与新会话 id（login_key 一致，握手可通）；
4. 等待 TGame 连接并检查 Rust 证据事件；成功后保留进程供人工试玩。

用法：app/runtime/python/NZPython.exe -B next_server_rs/tools/real_client_rust.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import psutil

ROOT = r"D:\21"
APP = os.path.join(ROOT, "app")
DB = os.path.join(ROOT, "archive", "app_legacy", "data", "accounts.sqlite")
WORK = os.path.join(APP, "server", "work", "client_test")
RUN = os.path.join(WORK, "run3")
STOP = os.path.join(WORK, "stop_client_test.flag")
RUST_EXE = r"C:\bin\rust\cache\target\debug\nz-server.exe"
DATA_DIR = os.path.join(APP, "server", "src", "data")
ACCOUNT = "123456789"
PASSWORD = "12345678"
GEO, ZONE = 10170, 10171


def existing_sessions():
    conn = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    try:
        return {r[0] for r in conn.execute("SELECT id FROM sessions")}
    finally:
        conn.close()


def latest_new_session(old_ids):
    conn = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    try:
        rows = conn.execute(
            "SELECT id, account, expires, revoked FROM sessions ORDER BY expires DESC"
        ).fetchall()
    finally:
        conn.close()
    for sid, account, expires, revoked in rows:
        if sid not in old_ids and account == ACCOUNT and not revoked and float(expires) > time.time():
            return sid
    return None


def listener_pids(port):
    out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, errors="replace").stdout
    pids = set()
    for line in out.splitlines():
        if f"127.0.0.1:{port} " in line and "LISTENING" in line:
            m = re.search(r"\s(\d+)\s*$", line)
            if m:
                pids.add(int(m.group(1)))
    return pids


def established_on(port):
    out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, errors="replace").stdout
    rows = []
    for line in out.splitlines():
        if f"127.0.0.1:{port} " in line and "ESTABLISHED" in line:
            parts = line.split()
            rows.append((parts[1], parts[2], parts[4]))
    return rows


def main():
    os.makedirs(WORK, exist_ok=True)
    shutil.rmtree(RUN, ignore_errors=True)
    if os.path.exists(STOP):
        os.remove(STOP)
    old_ids = existing_sessions()
    launcher_log = open(os.path.join(WORK, "launcher_client.log"), "wb")
    print("启动启动器（本地模式）...")
    proc = subprocess.Popen(
        [os.path.join(APP, "nz_launcher", "NZLocalLogin.exe"), "--launch",
         "--account", ACCOUNT, "--password", PASSWORD, "--quiet"],
        cwd=APP, stdout=launcher_log, stderr=subprocess.STDOUT,
        creationflags=0x00000200,
    )
    sid = None
    deadline = time.time() + 20
    while time.time() < deadline:
        sid = latest_new_session(old_ids)
        if sid:
            break
        time.sleep(0.05)
    if not sid:
        print("FAIL: 未观察到新会话（账号 API 消费票据失败）")
        return 1
    print("新会话:", sid)
    # 等待本地 Python 大厅监听 10170，并等待 TGame 启动后再替换，确保 run_lobby_test 已完成注入。
    deadline = time.time() + 15
    lobby_pids = set()
    game_pid = None
    while time.time() < deadline:
        lobby_pids = listener_pids(GEO)
        for p in psutil.process_iter(["pid", "name"]):
            if (p.info.get("name") or "").lower() == "tgame.exe":
                game_pid = p.info["pid"]
        if lobby_pids and game_pid:
            break
        time.sleep(0.05)
    if not lobby_pids:
        print("FAIL: 本地 Python 大厅未监听 10170")
        return 1
    if not game_pid:
        print("FAIL: TGame.exe 未启动")
        return 1
    time.sleep(1.5)  # 等 Frida 注入完成，客户端尚未连接
    # 挂起 run_lobby_test（它监控本地大厅子进程，直接杀大厅会触发它清理游戏）。
    suspended = []
    for p in psutil.process_iter(["pid", "cmdline"]):
        cmd = " ".join(p.info.get("cmdline") or [])
        if "run_lobby_test" in cmd:
            try:
                p.suspend()
                suspended.append(p.info["pid"])
            except psutil.Error:
                pass
    print("已挂起 run_lobby_test PID:", suspended, "TGame PID:", game_pid)
    print("替换本地 Python 大厅 PID:", sorted(lobby_pids))
    for pid in lobby_pids:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    # 立即启动 Rust 大厅接管 10170/10171
    srv_out = open(os.path.join(WORK, "server_stdout.txt"), "wb")
    srv_err = open(os.path.join(WORK, "server_stderr.txt"), "wb")
    server = subprocess.Popen(
        [RUST_EXE, "--data-dir", DATA_DIR, "--account-db", DB, "--session-id", sid,
         "--geo-port", str(GEO), "--zone-port", str(ZONE), "--output-dir", RUN,
         "--seconds", "1800", "--stop-file", STOP, "--no-account-api",
         "--local-match-root", os.path.join(APP, "client")],
        cwd=ROOT, stdout=srv_out, stderr=srv_err,
        creationflags=0x00000200,
    )
    deadline = time.time() + 8
    while time.time() < deadline and not os.path.exists(os.path.join(RUN, "server-ready.json")):
        if server.poll() is not None:
            break
        time.sleep(0.05)
    if not os.path.exists(os.path.join(RUN, "server-ready.json")):
        srv_err.flush()
        print("FAIL: Rust 服务端未就绪，stderr:")
        print(open(os.path.join(WORK, "server_stderr.txt"), encoding="utf-8", errors="replace").read()[-800:])
        return 1
    print("Rust 服务端已接管 10170/10171，PID:", server.pid)
    # 等待客户端连接（TGame 约启动后 10~15 秒连入）
    connected = False
    deadline = time.time() + 30
    while time.time() < deadline:
        est = established_on(ZONE)
        if est:
            connected = True
            print("客户端已连接:", est)
            break
        time.sleep(0.2)
    time.sleep(3)
    ev_path = os.path.join(RUN, "server.jsonl")
    events = []
    if os.path.exists(ev_path):
        events = [json.loads(l) for l in open(ev_path, encoding="utf-8", errors="replace") if l.strip()]
    names = [e.get("event") for e in events]
    print("Rust 事件:", names[:40])
    print("Rust 事件总数:", len(events), "已连接:", connected)
    if not connected or "auth" not in names:
        print("FAIL: 客户端未连入 Rust 服务端")
        print(open(os.path.join(WORK, "server_stderr.txt"), encoding="utf-8", errors="replace").read()[-800:])
        return 1
    print("PASS: 真实客户端已接入 Rust 服务端（保持运行；关闭游戏或创建 %s 结束）" % STOP, flush=True)
    # 保持脚本存活以维持进程树；关闭游戏后自动退出。
    while True:
        if os.path.exists(STOP):
            break
        if proc.poll() is not None:
            break
        if not psutil.pid_exists(game_pid):
            print("TGame 已退出，收尾中...", flush=True)
            break
        time.sleep(1)
    # 收尾：关闭服务端并等待退出
    try:
        open(STOP, "w").close()
    except OSError:
        pass
    deadline = time.time() + 5
    while server.poll() is None and time.time() < deadline:
        time.sleep(0.2)
    if server.poll() is None:
        server.kill()
    # 恢复挂起的 run_lobby_test 让其正常清理（若仍存在）
    for pid in suspended:
        try:
            psutil.Process(pid).resume()
        except psutil.Error:
            pass
    ev_path = os.path.join(RUN, "server.jsonl")
    if os.path.exists(ev_path):
        evs = [json.loads(l) for l in open(ev_path, encoding="utf-8", errors="replace") if l.strip()]
        names = {}
        for e in evs:
            names[e.get("event")] = names.get(e.get("event"), 0) + 1
        print("最终 Rust 事件统计:", json.dumps(names, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
