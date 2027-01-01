"""D3 实验：解包后早期补丁 GIs 最终写入 (GIsClient=0, GIsServer=1)，看 TGDsDsmNetHandler 是否出现。

用法：python client/_launch/run_22_d3.py [--seconds 15]
前提：无 TGame 进程、服务端/网关在跑。
"""
from __future__ import annotations
import argparse, json, os, struct, sys, time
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
        c.register(user, pwd, "LOCAL-DEV-D3")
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
    ap.add_argument("--seconds", type=int, default=15)
    ap.add_argument("--login-wait", type=int, default=40)
    ap.add_argument("--keep", action="store_true", help="结束后保留 TGame 进程（供后续 OPEN 实验）")
    ap.add_argument("--loopback", default="127.0.0.4", help="主机 relay 绑定回环地址（与网关 host-advertise-host 一致，避免占用客户端的 127.0.0.3）")
    args = ap.parse_args()
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    session = login_or_register(args.user, args.pwd)
    print(f"[d3] login {args.user} uin={session.uin}", flush=True)
    config = {
        "runtime_dir": str(ROOT / "client" / "TGame"),
        "host": "127.0.0.1",
        "account_port": 24443,
        "gateway_port": 24443,
        "server_name": "nz2022.private",
        "sni_enabled": False,
        "ca_path": str(CA),
        "server_host": "127.0.0.1",
        "loopback_host": args.loopback,
        "geo_port": 10001,
        "zone_port": 10000,
        "d3_patch_gi": True,
        "hook_role": "host",
    }
    rt = OwnGameRuntime(session.as_runtime_session(), config)
    try:
        info = rt.start()
        print(f"[d3] started pid={info['pid']}", flush=True)
        deadline = time.time() + args.login_wait
        while time.time() < deadline and latest_login_after(started, session.uin) is None:
            time.sleep(0.5)
        print(f"[d3] login event: {latest_login_after(started, session.uin)}", flush=True)
        print(f"[d3] patch state: {rt.d3}", flush=True)
        # find real TGame pid (owned, high mem)
        pid = None
        for p in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                if (p.info["name"] or "").lower() == "tgame.exe" and p.info["memory_info"] and p.info["memory_info"].rss > 300 * 1048576:
                    pid = p.pid
            except psutil.Error:
                pass
        print(f"[d3] real tgame pid={pid}", flush=True)
        end = time.time() + args.seconds
        while time.time() < end:
            alive = [(p.pid, round((p.info["memory_info"].rss if p.info["memory_info"] else 0) / 1048576))
                     for p in psutil.process_iter(["pid", "name", "memory_info"])
                     if (p.info["name"] or "").lower() == "tgame.exe"]
            print(f"[d3] t={int(time.time()-(end-args.seconds))}s tgame={alive} running={rt.is_running()}", flush=True)
            time.sleep(3)
        return 0
    finally:
        try:
            rt.close()
        except Exception:
            pass
        proc = getattr(rt, "process", None)
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        if not args.keep:
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    if (p.info["name"] or "").lower() == "tgame.exe":
                        p.kill()
                except psutil.Error:
                    pass


if __name__ == "__main__":
    raise SystemExit(main())
