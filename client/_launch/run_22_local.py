"""22 自建轻量启动器（P1-A2）：起网关 → 账号登录拿凭据 → 借用原版 own_game_bootstrap.OwnGameRuntime
（回环中继 + TCLS 共享内存 IPC + -q/-NZOnlineToken 拉起 TGame）→ 观察连接日志。

不修改 client/ 里任何原文件：证书放 logs/，会话/凭据只在内存；启动参数与原启动器一致。

用法：
    python client/_launch/run_22_local.py --skip-game        # 只起网关+账号验证
    python client/_launch/run_22_local.py --seconds 30       # 真正拉起 Win64 TGame.exe 30 秒后关闭
    python client/_launch/run_22_local.py --attach --seconds 0   # 连接已运行的服务端网关，客户端运行到退出/停止
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / "client"
BOOTSTRAP_DIR = CLIENT / "_launch"
RUNTIME_TREE = ROOT / "client" / "_launch" / "import_tree"
sys.path.insert(0, str(RUNTIME_TREE))
sys.path.insert(0, str(BOOTSTRAP_DIR))

DEFAULT_BIN = ROOT / "server" / "dist" / "nz22-gateway.exe"


def free_port(preferred: int) -> int:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", preferred))
        s.close()
        return preferred
    except OSError:
        s.close()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        return port


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway-bin", default=str(DEFAULT_BIN) if DEFAULT_BIN.is_file() else None)
    ap.add_argument("--port", type=int, default=24443)
    ap.add_argument("--geo-port", type=int, default=10170)
    ap.add_argument("--zone-port", type=int, default=10171)
    ap.add_argument("--username", default="LocalPlayer")
    ap.add_argument("--password", default="pass1234")
    ap.add_argument("--skip-game", action="store_true")
    ap.add_argument("--seconds", type=int, default=30, help="客户端运行秒数；<=0 表示一直运行到客户端退出或被停止脚本结束")
    ap.add_argument("--attach", action="store_true", help="不启动网关，连接已运行的 127.0.0.1:--port 网关")
    args = ap.parse_args()

    logs_dir = ROOT / "logs"
    logs_dir.mkdir(exist_ok=True)
    ca = logs_dir / "certs" / "server_cert.pem"
    gw_lines: list[str] = []
    gw = None
    if args.attach:
        port = args.port
        if not ca.is_file():
            print(f"[launcher] ERROR attach: 缺少证书 {ca}，请先用 22_start_server.cmd 启动服务端")
            return 2
        probe = socket.socket()
        probe.settimeout(1.5)
        rc = probe.connect_ex(("127.0.0.1", port))
        probe.close()
        if rc != 0:
            print(f"[launcher] ERROR attach: 网关 127.0.0.1:{port} 未监听，请先用 22_start_server.cmd 启动服务端")
            return 2
        print(f"[launcher] attach to running gateway 127.0.0.1:{port}")
    else:
        port = free_port(args.port)
        if not args.gateway_bin:
            print("[launcher] ERROR: 找不到网关二进制（server/dist/nz22-gateway.exe），可用 --gateway-bin 指定")
            return 2
        cmd = [args.gateway_bin] + [
            "--bind", f"127.0.0.1:{port}",
            "--cert-out", str(logs_dir / "certs"),
            "--db", str(logs_dir / "nz22_accounts.sqlite"),
            "--geo-port", str(args.geo_port),
            "--zone-port", str(args.zone_port),
            "--battle-ready-after-polls", "2",
            "--match-registry", str(ROOT / "logs" / "run22" / "match_registry.json"),
        ]
        gw = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=lambda: [gw_lines.append(line.rstrip()) for line in gw.stdout], daemon=True).start()
        deadline = time.time() + 20
        while time.time() < deadline and not any("listening tls://" in line for line in gw_lines):
            if gw.poll() is not None:
                break
            time.sleep(0.05)
        if not any("listening tls://" in line for line in gw_lines):
            print("gateway failed to start:", "\n".join(gw_lines))
            return 2

    runtime = None
    try:
        from online2022.account_client import AccountClient, AccountError

        client = AccountClient("127.0.0.1", port, "nz2022.private", str(ca), timeout=10, sni_enabled=False)
        try:
            session = client.login(args.username, args.password)
        except AccountError as exc:
            if str(exc) != "invalid_credentials":
                raise
            reg = client.register(args.username, args.password, "LOCAL-DEV-0001")
            print(f"[launcher] registered {reg}")
            session = client.login(args.username, args.password)
        runtime_session = session.as_runtime_session()
        print(f"[launcher] session uin={session.uin} invite_id={session.credential['invite_id'][:8]}... expires_at={session.expires_at}")
        assert runtime_session["credential"]["uin"] == session.uin

        if args.skip_game:
            print("[launcher] --skip-game: gateway+account verified")
            return 0

        from own_game_bootstrap import OwnGameRuntime

        config = {
            "runtime_dir": str(CLIENT / "TGame"),
            "host": "127.0.0.1",
            "account_port": port,
            "gateway_port": port,
            "server_name": "nz2022.private",
            "sni_enabled": False,
            "ca_path": str(ca),
            "server_host": "127.0.0.1",
        }
        runtime = OwnGameRuntime(runtime_session, config)
        info = runtime.start()
        print(f"[launcher] game started: {info} key={runtime.key.hex()}")
        import struct as _s
        ipc = bytes(getattr(runtime, "ipc", b""))
        for off in range(0, len(ipc) - 40):
            v, ts, el = _s.unpack_from(">HIH", ipc, off)
            if v == 1 and el == 32 and abs(ts - int(time.time())) < 600:
                pt = ipc[off:off + 8 + el]
                print(f"[launcher] ipc project_ticket@{off} time={ts} ticket={pt.hex()}")
                break
        started = time.time()
        if args.seconds <= 0:
            while runtime.is_running():
                time.sleep(0.5)
        else:
            while time.time() - started < args.seconds and runtime.is_running():
                time.sleep(0.5)
        print(f"[launcher] after {int(time.time() - started)}s: running={runtime.is_running()} stats={runtime.stats}")
        # 打印网关侧观察到的连接/动作
        print("[launcher] ---- gateway log ----")
        for line in gw_lines[-60:]:
            print("  " + line)
        return 0
    except Exception as exc:
        print(f"[launcher] ERROR {type(exc).__name__}: {exc}")
        print("[launcher] ---- gateway log ----")
        for line in gw_lines[-60:]:
            print("  " + line)
        return 1
    finally:
        if runtime is not None:
            try:
                runtime.close()
            except Exception:
                pass
            proc = getattr(runtime, "process", None)
            if proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except Exception:
                    pass
            # own_game_bootstrap 会跟踪它拉起的子进程（TGame 可能有二次子进程）
            try:
                import psutil

                for pid, started in list(getattr(runtime, "owned", {}).items()):
                    try:
                        p = psutil.Process(pid)
                        if abs(p.create_time() - started) < 0.05 and (p.name() or "").lower() == "tgame.exe":
                            p.kill()
                    except Exception:
                        pass
            except Exception:
                pass
        if gw is not None:
            gw.terminate()
            try:
                gw.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gw.kill()


if __name__ == "__main__":
    raise SystemExit(main())
