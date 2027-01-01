"""本地 DS 战绩桥：从主机 TGame 的 Launch.log（XOR 0x73 编码）解析 `TGOnlineDS::SendGameOverReport`
块，写入 `<out>/game_report.json`，供 nz-lobby 在收到 `41239 QuitMatch` 时下发 `ZN2C_NtfDropOut(41283)`。

背景：主机是 listen 模式 TGame（未连 Zone/DSM），其 `UTGNetHandler::SendPackage CommandId:21` 无通道；
本地模拟用日志桥把战绩送给 Zone（真实部署应改为 DS→Zone 上报）。

用法：python scripts/bridge_game_report22.py [--log PATH] [--out PATH] [--once]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOG = Path(r"C:/Users/Administrator/Documents/逆战/TGame/Logs/Launch.log")
DEFAULT_OUT = ROOT / "logs" / "run22" / "server_out" / "game_report.json"
XOR_TABLE = bytes(b ^ 0x73 for b in range(256))

RE_GLOBAL = re.compile(
    r"stGameStatis\.wGameTime:\s*(\d+),\s*stGameStatis\.ullTotalTime:\s*(\d+),\s*"
    r"wPlayerCount:\s*(\d+),\s*bIsWin:\s*(\d+)"
)
RE_PLAYER = re.compile(
    r"Dst\.ullUin:\s*(\d+),\s*dwScore:\s*(\d+),\s*wRoundCount:\s*(\d+),\s*dwDamageValue:\s*(\d+),\s*"
    r"dwGameTime:\s*(\d+),\s*wSurvivalTime:\s*(\d+),\s*wTimesKill:\s*(\d+),\s*wTimesBeKilled:\s*(\d+),\s*"
    r"wTimesCyborgKiller:\s*(\d+)"
)
RE_CYBORG = re.compile(r"astKillCyborgList\[(\d+)\]\.bCyborgType:\s*(\d+),\s*dwKillCount:\s*(\d+),\s*dwHeadShotCount:\s*(\d+)")
RE_SPECIAL = re.compile(
    r"wMendWindowTimes:\s*(\d+),\s*wTimesAddBlood:\s*(\d+),\s*wTimesHeadshot:\s*(\d+),\s*wTimesSpecKill:\s*(\d+)"
)


def decode_log(raw: bytes) -> str:
    return raw.translate(XOR_TABLE).decode("utf-8", "replace")


def parse_latest_report(text: str):
    """返回最后一个完整的 SendGameOverReport 块解析结果；没有则 None。"""
    end_marker = "TGOnlineDS::SendGameOverReport Ended"
    start_marker = "TGOnlineDS::SendGameOverReport Started"
    end = text.rfind(end_marker)
    if end < 0:
        return None
    start = text.rfind(start_marker, 0, end)
    if start < 0:
        return None
    block = text[start:end]
    g = RE_GLOBAL.search(block)
    if not g:
        return None
    players = []
    for m in RE_PLAYER.finditer(block):
        uin, score, rnd, dmg, gtime, surv, kills, dead, cyb = (int(x) for x in m.groups())
        players.append(
            {
                "uin": uin,
                "score": score,
                "round_count": rnd,
                "damage": dmg,
                "game_time": gtime,
                "survival_time": surv,
                "kills": kills,
                "be_killed": dead,
                "cyborg_killer": cyb,
                "cyborg_kills": [],
            }
        )
    cyborgs = [
        {"index": int(i), "type": int(t), "count": int(c), "headshot": int(h)} for i, t, c, h in RE_CYBORG.findall(block)
    ]
    if players:
        players[0]["cyborg_kills"] = cyborgs
    sp = RE_SPECIAL.search(block)
    special = None
    if sp:
        special = {
            "mend_window_times": int(sp.group(1)),
            "add_blood_times": int(sp.group(2)),
            "headshot_times": int(sp.group(3)),
            "spec_kill_times": int(sp.group(4)),
        }
    return {
        "game_time": int(g.group(1)),
        "total_time": int(g.group(2)),
        "player_count": int(g.group(3)),
        "is_win": int(g.group(4)),
        "players": players,
        "special": special,
        "block_len": len(block),
    }


def write_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=str(DEFAULT_LOG))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--interval", type=float, default=0.2)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()
    log_path = Path(args.log)
    out_path = Path(args.out)
    last_sig = None
    print(f"[report-bridge] watching {log_path} -> {out_path}", flush=True)
    while True:
        try:
            raw = log_path.read_bytes()
            text = decode_log(raw)
            rep = parse_latest_report(text)
            if rep:
                sig = json.dumps(rep, sort_keys=True)
                if sig != last_sig:
                    payload = {"ts": int(time.time()), "source": "host Launch.log SendGameOverReport", **rep}
                    write_atomic(out_path, payload)
                    last_sig = sig
                    print(
                        f"[report-bridge] wrote report ts={payload['ts']} players={len(rep['players'])} "
                        f"score={rep['players'][0]['score'] if rep['players'] else '-'}",
                        flush=True,
                    )
            elif last_sig is not None or out_path.exists():
                # 当前主机日志里没有战绩块（主机刚重启/日志已轮转）：清掉旧报告，避免误用上一局数据。
                try:
                    out_path.unlink()
                except FileNotFoundError:
                    pass
                if last_sig is not None:
                    print("[report-bridge] cleared stale report (host log has no report)", flush=True)
                last_sig = None
        except FileNotFoundError:
            pass
        except Exception as exc:  # noqa: BLE001
            print(f"[report-bridge] error: {exc}", flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
