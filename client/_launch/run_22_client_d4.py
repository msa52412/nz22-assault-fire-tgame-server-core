"""D4 普通客户端（与已在运行的 D3 主机 13156 共存）：loopback 127.0.0.3、跳过 game_already_running、改互斥体名。

用法：python client/_launch/run_22_client_d4.py [--seconds 900]
"""
from __future__ import annotations
import argparse, json, os, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "client" / "_launch" / "import_tree"))
sys.path.insert(0, str(ROOT / "client" / "_launch"))

from online2022.account_client import AccountClient, AccountError
from own_game_bootstrap import OwnGameRuntime
import psutil

SERVER_JSONL = ROOT / "logs" / "run22" / "server_out" / "server.jsonl"
CA = ROOT / "logs" / "certs" / "server_cert.pem"


def login_or_register(user: str, pwd: str):
    c = AccountClient("127.0.0.1", 24443, "nz2022.private", str(CA), timeout=10, sni_enabled=False)
    try:
        return c.login(user, pwd)
    except AccountError as e:
        if str(e) != "invalid_credentials":
            raise
        c.register(user, pwd, "LOCAL-DEV-D4")
        return c.login(user, pwd)


def latest_login_after(ts: str, account: str):
    if not SERVER_JSONL.is_file():
        return None
    last = None
    for line in SERVER_JSONL.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if ev.get("event") == "local_game_login_verified" and str(ev.get("account")) == str(account):
            if str(ev.get("time", "")) >= ts:
                last = ev
    return last


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default="LocalPlayer")
    ap.add_argument("--pass", dest="pwd", default="pass1234")
    ap.add_argument("--seconds", type=int, default=7200, help="TGame 存活期间保持 relay 的秒数（默认 2 小时；<=0 表示不限时）")
    args = ap.parse_args()
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    session = login_or_register(args.user, args.pwd)
    print(f"[d4-client] login {args.user} uin={session.uin}", flush=True)
    config = {
        "runtime_dir": str(ROOT / "client" / "TGame"),
        "host": "127.0.0.1",
        "account_port": 24443,
        "gateway_port": 24443,
        "server_name": "nz2022.private",
        "sni_enabled": False,
        "ca_path": str(CA),
        "server_host": "127.0.0.1",
        "loopback_host": "127.0.0.3",
        "geo_port": 10001,
        "zone_port": 10000,
        "allow_existing": True,
        "rename_mutex": True,
        "hook_role": "client",
    }
    rt = OwnGameRuntime(session.as_runtime_session(), config)
    info = rt.start()
    print(f"[d4-client] started pid={info['pid']}", flush=True)
    deadline = time.time() + 40
    while time.time() < deadline and latest_login_after(started, session.uin) is None:
        time.sleep(0.5)
    print(f"[d4-client] login event: {latest_login_after(started, session.uin)}", flush=True)
    end = time.time() + args.seconds if args.seconds > 0 else float("inf")
    while time.time() < end and rt.is_running():
        alive = [(p.pid, round((p.info["memory_info"].rss if p.info["memory_info"] else 0) / 1048576))
                 for p in psutil.process_iter(["pid", "name", "memory_info"])
                 if (p.info["name"] or "").lower() == "tgame.exe"]
        print(f"[d4-client] tgame={alive} running={rt.is_running()} stats={rt.stats.get('zone_connections')}/{rt.stats.get('geo_connections')}", flush=True)
        time.sleep(5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
