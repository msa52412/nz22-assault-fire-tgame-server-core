"""22 本地环境控制脚本：启停服务端（nz-server --proto 22 + nz22-gateway）与客户端（run_22_local.py --attach）。

用法（一般通过根目录的 22_*.cmd 双击/调用）：
    python client/_launch/nz22_ctl.py start-all | stop-all | start-server | stop-server | start-client | stop-client | status

产物/日志：
    logs/run22/server.log             nz-server 标准输出/错误
    logs/run22/server_out/server.jsonl nz-server 证据事件
    logs/run22/gateway.log            nz22-gateway 输出
    logs/run22/client.log             轻量启动器（含 TGame 拉起）输出
    logs/run22/pids/*.pid             进程 PID 记录
    logs/certs/server_cert.pem        网关自签证书（客户端信任锚）
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BIN_DIR = ROOT / "server" / "dist"
LOGS = ROOT / "logs" / "run22"
PIDS = LOGS / "pids"
CERTS = ROOT / "logs" / "certs"
GW_ACCOUNT_DB = ROOT / "logs" / "nz22_accounts.sqlite"
SERVER_ACCOUNT_DB = LOGS / "accounts.sqlite"
SERVER_EVIDENCE = LOGS / "server_out"
# nz-lobby 写、nz22-gateway 读的对局 DS 登记表（每局随机 DSKey 按 uin 共享）
MATCH_REGISTRY = LOGS / "match_registry.json"

# 主机 DS（run_22_d3.py）进图命令：漏做这一步时客户端点“开始”必报“连接服务器失败”
# 注意：22 引擎不解析 OPEN URL 的 ?Difficulty=，主机难度需在进图后写 GRI.Difficulty（见 set_host_difficulty）
HOST_OPEN_CMD = "OPEN ATD18-SteamPunk_1_Main?Game=TGATD18Game.TGATD18Game?listen?MaxPlayers=4"
HOST_DIFFICULTY_HELL = 3  # EGameDifficulty: Easy=0, Normal=1, Hard=2, Hell=3, Standalone=4, SpecialLevel=5
HOST_LOG = LOGS / "host.log"
HOST_CONTROL_PORT = int(os.environ.get("NZ22_HOST_CONTROL_PORT", "10088") or "0")
CLIENT_LOG = LOGS / "client.log"
BRIDGE_LOG = LOGS / "report_bridge.log"
HOST_UE_LOG = Path(r"C:/Users/Administrator/Documents/逆战/TGame/Logs/Launch.log")
BRIDGE_SCRIPT = ROOT / "analysis" / "scripts" / "bridge_game_report22.py"
LEAF_EXEC = ROOT / "analysis" / "launcher_build" / "leaf_exec_test22.py"
REAL_TGAME_RSS_MB = 300

GATEWAY_PORT = 24443
GEO_PORT = 10170
ZONE_PORT = 10000  # 必须与 own_game_bootstrap 回环中继 127.0.0.3:10000 对应
ADVERTISE_HOST = "127.0.0.3"
# D1：第二实例（主机账号）专用 GEO 通告；一键启动默认启用（HostPlayer uin=100003 → 通告 127.0.0.4）
# 这些默认值与 链路文档.md §1 一致；缺 DS_UDP/DS_BUILTIN_DSKEY 时客户端会卡加载（网关发 17780 ICMP 10054）
HOST_UIN = int(os.environ.get("NZ22_HOST_UIN", "100003") or "0")
HOST_ADVERTISE_HOST = os.environ.get("NZ22_HOST_ADVERTISE_HOST", "127.0.0.4")
DS_UDP = os.environ.get("NZ22_DS_UDP", "127.0.0.1:7777")
DS_BUILTIN_DSKEY = os.environ.get("NZ22_DS_BUILTIN_DSKEY", "1")
BATTLE_LOG_BYTES = os.environ.get("NZ22_BATTLE_LOG_BYTES", "512")
BATTLE_RX_ALL = os.environ.get("NZ22_BATTLE_RX_ALL", "1")

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DETACHED_FLAGS = (
    getattr(subprocess, "DETACHED_PROCESS", 0)
    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
)


# ---------------------------------------------------------------- 进程/端口工具

def _win_kernel32():
    import ctypes

    return ctypes.windll.kernel32


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        k32 = _win_kernel32()
        handle = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = None
        try:
            import ctypes

            code = ctypes.c_ulong()
            ok = k32.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return False


def image_pids(image: str) -> list[int]:
    try:
        r = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            errors="ignore",
            creationflags=NO_WINDOW,
        )
    except Exception:
        return []
    out: list[int] = []
    for row in csv.reader(io.StringIO(r.stdout or "")):
        if len(row) >= 2 and row[0].strip().lower() == image.lower():
            try:
                out.append(int(row[1].strip()))
            except ValueError:
                pass
    return out


def tgame_procs() -> list[tuple[int, float]]:
    """返回 [(pid, rss_mb)]（psutil 优先，回退 tasklist）。"""
    try:
        import psutil

        out = []
        for p in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                if (p.info["name"] or "").lower() == "tgame.exe":
                    mi = p.info.get("memory_info")
                    out.append((p.info["pid"], round((mi.rss if mi else 0) / 1048576)))
            except psutil.Error:
                pass
        return out
    except Exception:
        out = []
        try:
            r = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq TGame.exe", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, errors="ignore", creationflags=NO_WINDOW,
            )
            for row in csv.reader(io.StringIO(r.stdout or "")):
                if len(row) >= 5 and row[0].strip().lower() == "tgame.exe":
                    mem = row[4].replace(",", "").replace(" K", "").strip()
                    try:
                        out.append((int(row[1]), round(int(mem) / 1024)))
                    except ValueError:
                        pass
        except Exception:
            pass
        return out


def real_tgame_pids() -> list[int]:
    return [pid for pid, rss in tgame_procs() if rss >= REAL_TGAME_RSS_MB]


def udp_port_owner(port: int) -> int | None:
    try:
        import psutil

        for c in psutil.net_connections(kind="udp"):
            if c.laddr and c.laddr.port == port and c.pid:
                return c.pid
    except Exception:
        pass
    return None


def decode_ue_log(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return bytes(b ^ 0x73 for b in raw).decode("utf-8", "replace")


def host_log_text() -> str:
    """主机 UE3 日志（XOR 0x73）：主机先起写 Launch.log，客户端写 Launch_2.log。"""
    return decode_ue_log(HOST_UE_LOG)


def host_in_map() -> bool:
    return "Game class is 'TGATD18Game'" in host_log_text()


def proc_read_ptr(pid: int, rva: int) -> int | None:
    """读进程内 0x140000000+rva 处的 8 字节指针（用于判断 GEngine/GWorld 是否就绪）。"""
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x410, False, int(pid))
        if not h:
            return None
        try:
            buf = ctypes.create_string_buffer(8)
            got = ctypes.c_size_t(0)
            ok = k32.ReadProcessMemory(h, ctypes.c_void_p(0x140000000 + rva), buf, 8, ctypes.byref(got))
            if not ok or got.value != 8:
                return None
            return int.from_bytes(buf.raw, "little")
        finally:
            k32.CloseHandle(h)
    except Exception:
        return None


RVA_GENGINE = 0x327B6F0
RVA_GWORLD = 0x327F810
RVA_GNAMES = 0x3261F98
RVA_GOBJECTS = 0x3262010
OFF_FNAME = 0x48
OFF_CLASS = 0x50
OFF_FNAME_STR = 0x14
GRI_DIFFICULTY_OFFSET = 0x3AC  # TGGameReplicationInfo.Difficulty (ByteProperty, CPF_Net)
HOST_MAPINFO_CLASS = "TGATDBaseMapInfo"
HOST_MAPINFO_CASH_MONEY_OFFSET = 0x580  # TGATDBaseMapInfo.StartMoneyWithCashCard (IntProperty)
HOST_START_MONEY_CASHCARD = 30000


def host_engine_ready(pid: int) -> bool:
    ge = proc_read_ptr(pid, RVA_GENGINE)
    gw = proc_read_ptr(pid, RVA_GWORLD)
    return bool(ge) and bool(gw)


def set_host_difficulty(pid: int, difficulty: int) -> bool:
    """写主机进图后运行期补丁：GRI.Difficulty + TGATDBaseMapInfo.StartMoneyWithCashCard=30000。"""
    try:
        import ctypes
        from ctypes import wintypes
        import struct

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.ReadProcessMemory.restype = wintypes.BOOL
        k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k32.WriteProcessMemory.restype = wintypes.BOOL
        k32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x438, False, int(pid))  # QUERY_INFORMATION|VM_READ|VM_WRITE|VM_OPERATION
        if not h:
            return False
        got = ctypes.c_size_t(0)

        def rd(addr: int, n: int) -> bytes:
            buf = ctypes.create_string_buffer(n)
            if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)) or got.value != n:
                raise OSError("read")
            return buf.raw

        def q(addr: int) -> int:
            return struct.unpack("<Q", rd(addr, 8))[0]

        def fname(idx: int) -> str:
            if idx < 0:
                return ""
            ep = q(base_names + idx * 8)
            if ep < 0x10000:
                return ""
            raw = rd(ep + OFF_FNAME_STR, 80)
            return raw.split(b"\0", 1)[0].decode("ascii", "replace")

        try:
            base_names, name_count = struct.unpack("<Qi", rd(0x140000000 + RVA_GNAMES, 12))
            obj_ptr, obj_count = struct.unpack("<Qi", rd(0x140000000 + RVA_GOBJECTS, 12))
            if not base_names or not obj_ptr or obj_count <= 0 or obj_count > 10_000_000:
                return False
            targets = []
            mapinfos = []
            for i in range(obj_count):
                o = struct.unpack("<Q", rd(obj_ptr + i * 8, 8))[0]
                if o < 0x10000 or o > 0x7FFFFFFFFFF0 or (o & 7):
                    continue
                head = rd(o, OFF_CLASS + 8)
                ni = struct.unpack_from("<i", head, OFF_FNAME)[0]
                cls = struct.unpack_from("<Q", head, OFF_CLASS)[0]
                if not cls:
                    continue
                cn = fname(struct.unpack_from("<i", rd(cls + OFF_FNAME, 4))[0])
                if cn == "TGATD18GameReplicationInfo":
                    nm = fname(ni)
                    if nm and not nm.startswith("Default__"):
                        targets.append(o)
                elif cn == HOST_MAPINFO_CLASS:
                    nm = fname(ni)
                    if nm and not nm.startswith("Default__"):
                        mapinfos.append(o)
            if not targets or not mapinfos:
                return False
            buf = ctypes.create_string_buffer(bytes([difficulty & 0xFF]), 1)
            for o in targets:
                if not k32.WriteProcessMemory(h, ctypes.c_void_p(o + GRI_DIFFICULTY_OFFSET), buf, 1, ctypes.byref(got)):
                    return False
            mbuf = ctypes.create_string_buffer(struct.pack("<i", HOST_START_MONEY_CASHCARD), 4)
            for o in mapinfos:
                if not k32.WriteProcessMemory(h, ctypes.c_void_p(o + HOST_MAPINFO_CASH_MONEY_OFFSET), mbuf, 4, ctypes.byref(got)):
                    return False
            return True
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def apply_host_difficulty(host_pid: int, difficulty: int) -> bool:
    """等待主机 GRI 初始化完成后写入难度；规避 Game class 日志早于 GRI 实例化的时序问题。"""
    t0 = time.time()
    while time.time() - t0 < 20:
        if "InitGameReplicationInfo called" in host_log_text():
            break
        if not pid_alive(host_pid):
            return False
        time.sleep(0.3)
    for _ in range(5):
        if set_host_difficulty(host_pid, difficulty):
            return True
        time.sleep(1.0)
    return False


def host_uin_from_log() -> str | None:
    try:
        txt = HOST_LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"\[d3\] login \S+ uin=(\d+)", txt)
    return m.group(1) if m else None


def find_host_tgame_pid() -> int | None:
    """主机 TGame pid：按主机日志里的 uin 匹配 TGame 命令行 `-q <uin>`；否则用记录的 host_tgame.pid / 非客户端 TGame。"""
    uin = host_uin_from_log()
    client_tg = read_pid("client_tgame")
    cands: list[tuple[int, str]] = []
    try:
        import psutil

        for p in psutil.process_iter(["pid", "name", "cmdline", "memory_info"]):
            try:
                if (p.info["name"] or "").lower() != "tgame.exe":
                    continue
                mi = p.info.get("memory_info")
                if ((mi.rss if mi else 0) / 1048576) < REAL_TGAME_RSS_MB:
                    continue
                cands.append((p.info["pid"], " ".join(p.info.get("cmdline") or [])))
            except psutil.Error:
                pass
    except Exception:
        cands = [(pid_, "") for pid_ in real_tgame_pids()]
    if uin:
        for pid_, cmd in cands:
            if re.search(r"-q\s+" + re.escape(uin) + r"(\s|$)", cmd):
                return pid_
    hp = read_pid("host_tgame")
    if hp and any(pid_ == hp for pid_, _ in cands):
        return hp
    others = [pid_ for pid_, _ in cands if pid_ != client_tg]
    return min(others) if others else None


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    s = socket.socket()
    s.settimeout(0.4)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def wait_ports(ports: list[int], timeout: float, pid: int | None = None) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if all(port_open(p) for p in ports):
            return True
        if pid is not None and not pid_alive(pid):
            return False
        time.sleep(0.15)
    return all(port_open(p) for p in ports)


def taskkill(pid: int, tree: bool = True) -> None:
    args = ["taskkill", "/F"] + (["/T"] if tree else []) + ["/PID", str(pid)]
    subprocess.run(args, capture_output=True, text=True, errors="ignore", creationflags=NO_WINDOW)


def taskkill_image(image: str) -> None:
    subprocess.run(
        ["taskkill", "/F", "/T", "/IM", image],
        capture_output=True,
        text=True,
        errors="ignore",
        creationflags=NO_WINDOW,
    )


def read_pid(name: str) -> int | None:
    p = PIDS / f"{name}.pid"
    if not p.is_file():
        return None
    try:
        return int(p.read_text(encoding="ascii").strip())
    except Exception:
        return None


def write_pid(name: str, pid: int) -> None:
    PIDS.mkdir(parents=True, exist_ok=True)
    (PIDS / f"{name}.pid").write_text(str(pid), encoding="ascii")


def clear_pid(name: str) -> None:
    try:
        (PIDS / f"{name}.pid").unlink()
    except FileNotFoundError:
        pass


def tail(path: Path, lines: int = 20) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return f"(无日志 {path})"
    except Exception as exc:
        return f"(读取日志失败 {path}: {exc})"
    return "\n".join(text.splitlines()[-lines:])


def find_bin(name: str, env_key: str) -> Path | None:
    cands: list[Path] = []
    env = os.environ.get(env_key)
    if env:
        cands.append(Path(env))
    cands += [
        BIN_DIR / name,
        Path("C:/bin/rust/cache/target/debug") / name,
        ROOT / "server" / "target" / "debug" / name,
    ]
    for c in cands:
        if c.is_file():
            return c
    return None


def ensure_dirs() -> None:
    for d in (LOGS, PIDS, CERTS, SERVER_EVIDENCE):
        d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------- 启动/停止动作

def read_rust_host_status() -> dict:
    try:
        return json.loads((LOGS / "host_rust_status.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def host_control(method: str, path: str) -> dict:
    """调用 Rust nz-server 内置主机控制 HTTP（127.0.0.1:10088）。"""
    if not HOST_CONTROL_PORT:
        return {"ok": False, "error": "control_disabled"}
    try:
        with socket.create_connection(("127.0.0.1", HOST_CONTROL_PORT), timeout=3) as s:
            s.settimeout(12)
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Connection: close\r\n"
                "Content-Length: 0\r\n\r\n"
            )
            s.sendall(req.encode("ascii"))
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        _, _, body = data.partition(b"\r\n\r\n")
        if not body:
            return {"ok": False, "error": "empty_response"}
        return json.loads(body.decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def start_server(args: argparse.Namespace) -> int:
    ensure_dirs()
    ok = True

    # 后端 nz-server
    srv_pid = read_pid("server")
    if pid_alive(srv_pid):
        print(f"[server] 后端已在运行 (pid={srv_pid})，跳过")
    else:
        clear_pid("server")
        try:
            MATCH_REGISTRY.unlink()
        except FileNotFoundError:
            pass
        if port_open(GEO_PORT):
            print(f"[server] 端口 {GEO_PORT} 已被占用（可能残留旧后端），请先运行 22_stop_all.cmd 清理")
            return 1
        # 若存在待切换的新后端（复制到 server/dist），启动前先替换 nz-server.exe
        pending = BIN_DIR / "nz-server.exe.new"
        target = BIN_DIR / "nz-server.exe"
        if pending.is_file():
            try:
                os.replace(pending, target)
                print(f"[server] 已切换新后端二进制 -> {target}")
            except OSError as exc:
                print(f"[server] 无法替换 {target}（请确认旧后端已停止）: {exc}")
                return 1
        srv_bin = find_bin("nz-server.exe", "NZ22_SERVER_BIN")
        if not srv_bin:
            print("[server] 找不到 nz-server.exe（可用环境变量 NZ22_SERVER_BIN 指定）")
            return 1
        stop_file = LOGS / "server.stop"
        try:
            stop_file.unlink()
        except FileNotFoundError:
            pass
        cmd = [
            str(srv_bin),
            "--data-dir", str(ROOT / "server" / "data"),
            "--proto", "22",
            "--account-db", str(SERVER_ACCOUNT_DB),
            "--no-account-api",
            "--bind-host", "127.0.0.1",
            "--advertise-host", ADVERTISE_HOST,
            "--geo-port", str(GEO_PORT),
            "--zone-port", str(ZONE_PORT),
            "--output-dir", str(SERVER_EVIDENCE),
            "--match-registry", str(MATCH_REGISTRY),
            "--seconds", "86400",
            "--stop-file", str(stop_file),
            "--host-supervisor",
            "--host-root", str(ROOT),
            "--host-user", getattr(args, "host_user", "HostPlayer"),
            "--host-password", getattr(args, "password", "pass1234"),
            "--host-loopback", HOST_ADVERTISE_HOST,
            "--host-gateway-host", "127.0.0.1",
            "--host-gateway-port", str(GATEWAY_PORT),
            "--host-geo-proxy-port", "10001",
            "--host-zone-proxy-port", "10000",
            "--host-server-name", "nz2022.private",
            "--host-ca", str(CERTS / "server_cert.pem"),
            "--host-open-cmd", HOST_OPEN_CMD,
            "--host-control-port", str(HOST_CONTROL_PORT),
        ]
        if HOST_UIN:
            cmd += ["--host-uin", str(HOST_UIN), "--host-advertise-host", HOST_ADVERTISE_HOST]
        with open(LOGS / "server.log", "wb") as out:
            proc = subprocess.Popen(
                cmd,
                stdout=out,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                cwd=str(ROOT),
                creationflags=DETACHED_FLAGS,
            )
        write_pid("server", proc.pid)
        if not wait_ports([GEO_PORT, ZONE_PORT], 20, pid=proc.pid):
            print(f"[server] 后端启动失败 (pid={proc.pid})，日志尾部：\n{tail(LOGS / 'server.log')}")
            if pid_alive(proc.pid):
                taskkill(proc.pid)
            clear_pid("server")
            ok = False
        else:
            print(f"[server] 后端已启动 pid={proc.pid}  geo=127.0.0.1:{GEO_PORT}  zone=127.0.0.1:{ZONE_PORT} (geo 通告 zone={ADVERTISE_HOST}:{ZONE_PORT})")

    # 网关 nz22-gateway
    gw_pid = read_pid("gateway")
    if pid_alive(gw_pid):
        print(f"[server] 网关已在运行 (pid={gw_pid})，跳过")
        return 0 if ok else 1
    clear_pid("gateway")
    if not ok:
        return 1
    if port_open(GATEWAY_PORT):
        print(f"[server] 端口 {GATEWAY_PORT} 已被占用（可能残留旧网关），请先运行 22_stop_all.cmd 清理")
        return 1
    pending_gw = BIN_DIR / "nz22-gateway.exe.new"
    target_gw = BIN_DIR / "nz22-gateway.exe"
    if pending_gw.is_file():
        try:
            os.replace(pending_gw, target_gw)
            print(f"[server] 已切换新网关二进制 -> {target_gw}")
        except OSError as exc:
            print(f"[server] 无法替换 {target_gw}（请确认旧网关已停止）: {exc}")
            return 1
    gw_bin = find_bin("nz22-gateway.exe", "NZ22_GATEWAY_BIN")
    if not gw_bin:
        print("[server] 找不到 nz22-gateway.exe（可用环境变量 NZ22_GATEWAY_BIN 指定）")
        return 1
    gw_cmd = [
        str(gw_bin),
        "--bind", f"127.0.0.1:{GATEWAY_PORT}",
        "--cert-out", str(CERTS),
        "--db", str(GW_ACCOUNT_DB),
        "--geo-port", str(GEO_PORT),
        "--zone-port", str(ZONE_PORT),
        "--battle-ready-after-polls", "2",
        "--battle-ready-on-match",
        "--match-registry", str(MATCH_REGISTRY),
    ]
    # D4：DS 主机（零售改 DS，GIsServer=1）走内置 DSKey 层；网关做随机 DSKey ↔ 内置密钥翻译
    if DS_UDP:
        gw_cmd += ["--ds-udp", DS_UDP]
    if DS_BUILTIN_DSKEY == "1":
        gw_cmd += ["--ds-builtin-dskey"]
    if BATTLE_LOG_BYTES:
        gw_cmd += ["--battle-log-bytes", BATTLE_LOG_BYTES]
    if BATTLE_RX_ALL == "1":
        gw_cmd += ["--battle-rx-all"]
    with open(LOGS / "gateway.log", "wb") as out:
        gw = subprocess.Popen(
            gw_cmd,
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=str(ROOT),
            creationflags=DETACHED_FLAGS,
        )
    write_pid("gateway", gw.pid)
    if not wait_ports([GATEWAY_PORT], 15, pid=gw.pid):
        print(f"[server] 网关启动失败 (pid={gw.pid})，日志尾部：\n{tail(LOGS / 'gateway.log')}")
        if pid_alive(gw.pid):
            taskkill(gw.pid)
        clear_pid("gateway")
        return 1
    print(f"[server] 网关已启动 pid={gw.pid}  tls://127.0.0.1:{GATEWAY_PORT}  证书={CERTS / 'server_cert.pem'}")
    print("[server] 日志: " + str(LOGS / "server.log") + " ; " + str(LOGS / "gateway.log") + " ; 事件: " + str(SERVER_EVIDENCE / "server.jsonl"))
    return 0


def stop_server(_args: argparse.Namespace) -> int:
    # 后端：优先 stop-file 优雅退出，再兜底强杀
    pid = read_pid("server")
    stop_file = LOGS / "server.stop"
    if pid_alive(pid):
        try:
            ensure_dirs()
            stop_file.write_text("stop", encoding="ascii")
        except Exception:
            pass
        end = time.time() + 6
        while time.time() < end and pid_alive(pid):
            time.sleep(0.2)
        if pid_alive(pid):
            taskkill(pid)
        print(f"[server] 后端已停止 (pid={pid})")
    else:
        print("[server] 后端未在运行（按记录 PID）")
    clear_pid("server")
    try:
        stop_file.unlink()
    except FileNotFoundError:
        pass
    # 清理未记录的残留后端（同映像名）
    for p in image_pids("nz-server.exe"):
        taskkill(p)
        print(f"[server] 已清理残留 nz-server.exe pid={p}")

    # 网关
    pid = read_pid("gateway")
    if pid_alive(pid):
        taskkill(pid)
        print(f"[server] 网关已停止 (pid={pid})")
    else:
        print("[server] 网关未在运行（按记录 PID）")
    clear_pid("gateway")
    for p in image_pids("nz22-gateway.exe"):
        taskkill(p)
        print(f"[server] 已清理残留 nz22-gateway.exe pid={p}")
    return 0


def start_client(args: argparse.Namespace) -> int:
    ensure_dirs()
    if not port_open(GATEWAY_PORT):
        print(f"[client] 网关 127.0.0.1:{GATEWAY_PORT} 未运行，请先运行 22_start_server.cmd（或 22_start_all.cmd）")
        return 1
    pid = read_pid("client")
    if pid_alive(pid):
        print(f"[client] 客户端启动器已在运行 (pid={pid})，跳过")
        return 0
    clear_pid("client")
    before = set(image_pids("TGame.exe"))
    cmd = [
        sys.executable,
        "-u",
        str(ROOT / "client" / "_launch" / "run_22_client_d4.py"),
        "--user", args.username,
        "--pass", args.password,
        "--seconds", "86400",
    ]
    log_path = CLIENT_LOG
    with open(log_path, "wb") as out:
        proc = subprocess.Popen(
            cmd,
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=str(ROOT),
            creationflags=DETACHED_FLAGS,
        )
    write_pid("client", proc.pid)
    print(f"[client] 启动器已启动 pid={proc.pid}，等待登录（最多 60 秒）...")
    t0 = time.time()
    login_line = None
    new_pid = None
    while time.time() - t0 < 60:
        if not pid_alive(proc.pid):
            break
        txt = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        for ln in txt.splitlines():
            if ln.startswith("[d4-client] login event:"):
                login_line = ln.strip()
        cur = set(image_pids("TGame.exe")) - before
        if cur:
            new_pid = max(cur)
        if login_line:
            break
        time.sleep(0.5)
    if not pid_alive(proc.pid):
        print(f"[client] 启动器提前退出，日志尾部：\n{tail(log_path)}")
        clear_pid("client")
        return 1
    if new_pid:
        write_pid("client_tgame", new_pid)
    if not login_line:
        print("[client] 60 秒内未等到登录事件；日志尾部：\n" + tail(log_path, 12))
        return 1
    print(f"[client] TGame pid={new_pid}  {login_line}")
    if login_line.rstrip().endswith("None"):
        print("[client] 未收到登录事件（检查服务端/网关日志）")
        return 1
    print(f"[client] 客户端已登录并在后台运行，日志: {log_path}")
    return 0


def stop_client(_args: argparse.Namespace) -> int:
    pid = read_pid("client")
    if pid_alive(pid):
        taskkill(pid, tree=True)
        print(f"[client] 启动器已停止 (pid={pid})")
    else:
        print("[client] 启动器未在运行（按记录 PID）")
    clear_pid("client")
    clear_pid("client_tgame")
    time.sleep(0.3)
    host_pid = read_pid("host_tgame")
    left = [p for p in image_pids("TGame.exe") if p != host_pid]
    for p in left:
        taskkill(p, tree=True)
        print(f"[client] 已结束 TGame.exe pid={p}")
    if not left:
        print("[client] TGame.exe 未在运行（或仅剩主机 TGame）")
    return 0


def start_host(args: argparse.Namespace) -> int:
    """主机由 Rust nz-server 内置监督器启动；此处只等待其就绪。"""
    ensure_dirs()
    if not port_open(GATEWAY_PORT):
        print(f"[host] 网关 127.0.0.1:{GATEWAY_PORT} 未运行，请先启动服务端")
        return 1
    if not pid_alive(read_pid("server")):
        print("[host] nz-server 未运行；主机由 Rust 服务端启动，请先运行 start-server")
        return 1
    ctrl = host_control("POST", "/v1/host/start")
    if ctrl.get("ok"):
        print("[host] 已请求 Rust 主机管理器启动/确保主机运行")
    end = time.time() + 90
    last = None
    while time.time() < end:
        st = read_rust_host_status()
        if st and st != last:
            last = st
            print(f"[host] Rust 主机状态: {st.get('state')} host_pid={st.get('host_pid')} err={st.get('error')}")
        state = st.get("state")
        host_pid = st.get("host_pid") or read_pid("host_tgame")
        if state == "failed":
            print(f"[host] Rust 主机监督器失败：{st.get('error')}")
            return 1
        if state in ("idle", "ready") and pid_alive(host_pid):
            write_pid("host_tgame", int(host_pid))
            if state == "ready":
                print(f"[host] 主机已进图：{st.get('map')}，UDP 0.0.0.0:7777 (pid={host_pid})")
                print(f"[host] 主机 GRI.Difficulty 已设为 GameDifficulty_Hell({HOST_DIFFICULTY_HELL})，StartMoneyWithCashCard 已设为 {HOST_START_MONEY_CASHCARD}")
            else:
                print(f"[host] Rust 主机已就绪（待机，等待客户端开始游戏时加载地图），TGame pid={host_pid}")
            return 0
        if not pid_alive(read_pid("server")):
            print("[host] nz-server 提前退出，主机监督器未完成")
            return 1
        time.sleep(0.5)
    print(f"[host] 等待 Rust 内置主机就绪超时，当前状态：{read_rust_host_status()}；日志尾部：\n{tail(HOST_LOG)}")
    return 1


def stop_host(_args: argparse.Namespace) -> int:
    if pid_alive(read_pid("server")):
        ctrl = host_control("POST", "/v1/host/stop")
        if ctrl.get("ok"):
            print("[host] Rust 主机管理器已停止主机（含主机 TGame 进程树）")
            clear_pid("host")
            clear_pid("host_tgame")
            return 0
    pid = read_pid("host")
    if pid_alive(pid):
        taskkill(pid, tree=True)
        print(f"[host] 主机启动器已停止 (pid={pid})")
    clear_pid("host")
    hp = read_pid("host_tgame")
    if pid_alive(hp):
        taskkill(hp, tree=True)
        print(f"[host] 已结束主机 TGame.exe pid={hp}")
    clear_pid("host_tgame")
    return 0


def start_bridge(_args: argparse.Namespace) -> int:
    ensure_dirs()
    pid = read_pid("bridge")
    if pid_alive(pid):
        print(f"[bridge] 战绩桥已在运行 (pid={pid})，跳过")
        return 0
    clear_pid("bridge")
    if not BRIDGE_SCRIPT.is_file():
        print(f"[bridge] 找不到 {BRIDGE_SCRIPT}")
        return 1
    with open(BRIDGE_LOG, "wb") as out:
        proc = subprocess.Popen(
            [sys.executable, "-u", str(BRIDGE_SCRIPT)],
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=str(ROOT),
            creationflags=DETACHED_FLAGS,
        )
    write_pid("bridge", proc.pid)
    time.sleep(1.0)
    if not pid_alive(proc.pid):
        print(f"[bridge] 战绩桥启动失败，日志尾部：\n{tail(BRIDGE_LOG)}")
        clear_pid("bridge")
        return 1
    print(f"[bridge] 战绩桥已启动 pid={proc.pid}，日志: {BRIDGE_LOG}")
    return 0


def stop_bridge(_args: argparse.Namespace) -> int:
    pid = read_pid("bridge")
    if pid_alive(pid):
        taskkill(pid, tree=True)
        print(f"[bridge] 战绩桥已停止 (pid={pid})")
    else:
        print("[bridge] 战绩桥未在运行（按记录 PID）")
    clear_pid("bridge")
    return 0


def start_all(args: argparse.Namespace) -> int:
    rc = start_server(args)
    if rc != 0:
        return rc
    rc = start_host(args)
    if rc != 0:
        return rc
    rc = start_client(args)
    if rc != 0:
        return rc
    rc = start_bridge(args)
    if rc == 0:
        print("[all] 一键启动完成：服务端/网关 + 主机(已 OPEN 进图) + 客户端(已登录) + 战绩桥")
    return rc


def stop_all(args: argparse.Namespace) -> int:
    stop_client(args)
    stop_host(args)
    stop_bridge(args)
    stop_server(args)
    return 0


def status(_args: argparse.Namespace) -> int:
    def fmt(pid: int | None) -> str:
        if not pid:
            return "无 PID 记录"
        return f"pid={pid} {'运行中' if pid_alive(pid) else '已退出'}"

    host_status = read_rust_host_status()
    if pid_alive(read_pid("server")):
        live = host_control("GET", "/v1/host/status")
        if live.get("state"):
            host_status = live
    host_state = host_status.get("state") or "-"
    host_tg = read_pid("host_tgame") or (host_status.get("host_pid") if host_state not in ("stopped", "failed") else None)
    rows = [
        ("后端 nz-server", read_pid("server"), f"geo:{GEO_PORT} {'开' if port_open(GEO_PORT) else '关'}  zone:{ZONE_PORT} {'开' if port_open(ZONE_PORT) else '关'} host={host_state}"),
        ("网关 nz22-gateway", read_pid("gateway"), f"tls:{GATEWAY_PORT} {'开' if port_open(GATEWAY_PORT) else '关'}"),
        ("主机(Rust内置)", read_pid("server"), f"主机TGame={host_tg} UDP7777={udp_port_owner(7777)}"),
        ("客户端启动器", read_pid("client"), f"客户端TGame={read_pid('client_tgame')}"),
        ("战绩桥", read_pid("bridge"), ""),
    ]
    for name, pid, extra in rows:
        print(f"{name:18s} {fmt(pid):22s} {extra}".rstrip())
    for img in ("TGame.exe", "nz-server.exe", "nz22-gateway.exe"):
        pids = image_pids(img)
        print(f"进程 {img:18s} {'运行中 pid=' + ','.join(map(str, pids)) if pids else '未运行'}")
    if host_state == "idle":
        print("主机进图(TGATD18Game) 待机（客户端点开始后由 Rust 加载地图）")
    elif host_state == "loading":
        print("主机进图(TGATD18Game) 加载中...")
    else:
        in_map = "Game class is 'TGATD18Game'" in decode_ue_log(HOST_UE_LOG)
        print(f"主机进图(TGATD18Game) {'是' if in_map else '否（客户端点开始会报连接服务器失败）'}")
    ca = CERTS / "server_cert.pem"
    print(f"证书 {ca} {'存在' if ca.is_file() else '缺失'}")
    print(f"日志目录 {LOGS}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="22 本地环境启停控制")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (
        ("start-all", start_all),
        ("stop-all", stop_all),
        ("start-server", start_server),
        ("stop-server", stop_server),
        ("start-host", start_host),
        ("stop-host", stop_host),
        ("start-client", start_client),
        ("stop-client", stop_client),
        ("start-bridge", start_bridge),
        ("stop-bridge", stop_bridge),
        ("status", status),
    ):
        p = sub.add_parser(name)
        p.add_argument("--username", default="LocalPlayer")
        p.add_argument("--host-user", default="HostPlayer")
        p.add_argument("--password", default="pass1234")
        p.add_argument("--pause", action="store_true", help="结束后等待回车再退出（VBS 一键脚本用）")
        p.set_defaults(func=fn)
    args = ap.parse_args()
    rc = args.func(args)
    if args.pause:
        try:
            input("\n按回车键关闭窗口...")
        except (EOFError, KeyboardInterrupt):
            pass
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
