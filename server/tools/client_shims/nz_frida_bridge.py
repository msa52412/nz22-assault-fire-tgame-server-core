# -*- coding: utf-8 -*-
"""最小 Frida 注入桥（客户端过渡工具）。

只负责：attach 游戏进程 → 加载 runtime-source.js → 把脚本消息写入 trace.jsonl →
经 stdin/stdout 行协议暴露 queue_travel RPC。进程编排、窗口/日志/退出监控与
start-local.json 监听均在启动器 C#（--session-worker）内完成。
"""
import argparse
import json
import os
import sys
import threading

import frida

REDACTED = "<redacted>"
EVIDENCE_FIELDS = {
    "key_init": ("key",),
    "key_init_return": ("schedule",),
    "session_key_sent": ("key",),
    "block_in": ("input", "schedule"),
    "block_out": ("output",),
    "crypt_in": ("input",),
    "crypt_out": ("output",),
}
TRACE_MAX_MESSAGES = 120000
TRACE_MAX_BYTES = 33554432
FORWARD_EVENTS = ("hooks_ready", "module", "hook_error", "nz_r33_scan")


def redact(record):
    if not isinstance(record, dict):
        return record
    output = dict(record)
    if output.get("type") == "send" and isinstance(output.get("payload"), dict):
        output["payload"] = redact(output["payload"])
        return output
    event = output.get("event")
    if not isinstance(event, str):
        return output
    for name in EVIDENCE_FIELDS.get(event, ()):
        if name in output:
            output[name] = REDACTED
    if event == "decrypt_return" and "output" in output:
        output["output"] = REDACTED
    return output


def emit(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


class Bridge:
    def __init__(self, pid, source, trace_path):
        self.pid = pid
        self.source = source
        self.trace_path = trace_path
        self.trace = None
        self.lock = threading.Lock()
        self.messages = 0
        self.bytes = 0
        self.script = None
        self.session = None
        self.dead = False
        self.stop = threading.Event()
        self.pending = {}
        self.pending_lock = threading.Lock()

    def on_message(self, message, data):
        try:
            record = redact(message)
            encoded = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            size = len(encoded.encode("utf-8")) + 1
            with self.lock:
                if self.trace is not None and not self.trace.closed:
                    if self.messages < TRACE_MAX_MESSAGES and self.bytes + size <= TRACE_MAX_BYTES:
                        self.trace.write(encoded + "\n")
                        self.messages += 1
                        self.bytes += size
                        if self.messages % 64 == 0:
                            self.trace.flush()
            if record.get("type") == "send":
                payload = record.get("payload") or {}
                event = payload.get("event")
                if event in FORWARD_EVENTS:
                    emit("NZ_SEND " + json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
            elif record.get("type") == "error":
                emit("NZ_SEND " + json.dumps(record, ensure_ascii=False, separators=(",", ":")))
                if "script has been destroyed" in str(record.get("stack", "")) or "script has been destroyed" in str(record.get("description", "")):
                    self.dead = True
        except Exception:
            pass

    def on_detached(self, reason, *args):
        self.dead = True
        try:
            emit("NZ_DETACHED " + str(reason))
        except Exception:
            pass
        self.stop.set()

    def start(self):
        with open(self.source, "r", encoding="utf-8") as fh:
            source = fh.read()
        self.trace = open(self.trace_path, "w", encoding="utf-8", newline="\n")
        self.session = frida.attach(self.pid)
        self.session.on("detached", self.on_detached)
        self.script = self.session.create_script(source)
        self.script.on("message", self.on_message)
        self.script.load()
        emit("NZ_FRIDA_LOADED")

    def handle_command(self, line):
        try:
            command = json.loads(line)
        except Exception:
            return
        kind = command.get("cmd")
        if kind == "quit":
            self.stop.set()
            return
        if kind != "queue_travel":
            return
        ident = command.get("id")
        if self.dead or self.script is None:
            emit("NZ_RPC_ERR %s %s" % (ident, json.dumps({"error": "script has been destroyed", "dead": True}, ensure_ascii=False)))
            return
        try:
            result = self.script.exports_sync.queue_travel(command.get("command"), command.get("intent") or {})
            emit("NZ_RPC %s %s" % (ident, json.dumps(result, ensure_ascii=False)))
        except Exception as ex:
            text = "%s: %s" % (type(ex).__name__, ex)
            lowered = text.lower()
            if "script has been destroyed" in lowered or "session is detached" in lowered or "transport" in lowered:
                self.dead = True
            emit("NZ_RPC_ERR %s %s" % (ident, json.dumps({"error": text, "dead": self.dead}, ensure_ascii=False)))

    def run(self):
        def reader():
            try:
                for raw in sys.stdin:
                    self.handle_command(raw.strip())
                    if self.stop.is_set():
                        break
            except Exception:
                pass
            finally:
                self.stop.set()

        threading.Thread(target=reader, name="nz-bridge-stdin", daemon=True).start()
        while not self.stop.wait(0.2):
            pass
        try:
            with self.lock:
                if self.trace is not None and not self.trace.closed:
                    self.trace.flush()
                    self.trace.close()
        except Exception:
            pass
        try:
            if self.script is not None:
                self.script.unload()
        except Exception:
            pass
        try:
            if self.session is not None:
                self.session.detach()
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--trace", required=True)
    args, _unknown = parser.parse_known_args()
    bridge = Bridge(args.pid, args.source, args.trace)
    try:
        bridge.start()
    except Exception as ex:
        emit("NZ_BRIDGE_ERROR " + "%s: %s" % (type(ex).__name__, ex))
        return 1
    bridge.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
