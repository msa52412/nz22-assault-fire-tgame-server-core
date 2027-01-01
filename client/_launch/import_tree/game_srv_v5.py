"""Client transport only; server implementation deliberately excluded."""

import hashlib
import os
import psutil
import socket
import struct
import threading
import time
from Crypto.Cipher import AES

WORKDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "work")
LOG = os.path.join(WORKDIR, "game_srv5.log")
_lock = threading.Lock()
MODE3_IV = bytes(range(16))


def mode3_decrypt(ct, key):
    aes = AES.new(key, AES.MODE_ECB)
    prev = MODE3_IV
    out = bytearray()
    for off in range(0, len(ct), 16):
        c = bytes(ct[off:off + 16])
        out += bytes(a ^ b for a, b in zip(aes.decrypt(c), prev))
        prev = c
    return bytes(out)


def mode3_decrypt_payload(ct, key):
    if not ct or len(ct) % 16:
        raise ValueError("mode3 ciphertext must be a non-empty multiple of 16")
    framed = mode3_decrypt(ct, key)
    if len(framed) < 16 or framed[-6:-1] != b"tsf4g":
        raise ValueError("mode3 trailer mismatch")
    pad_len = framed[-1]
    if pad_len < 6 or pad_len > len(framed):
        raise ValueError("mode3 padding length invalid")
    payload_len = len(framed) - pad_len
    rem = payload_len & 15
    expected = (16 if rem <= 10 else 32) - rem
    if pad_len != expected:
        raise ValueError("mode3 padding length mismatch")
    return framed[:payload_len]


def parse_app_request(plain):
    if len(plain) < 12:
        raise ValueError("application plaintext too short")
    seq = struct.unpack_from(">I", plain, 0)[0]
    magic, cmd, head_len, body_len = struct.unpack_from(">HHHH", plain, 4)
    if head_len < 8 or 4 + head_len + body_len != len(plain):
        raise ValueError("application header/body length mismatch")
    return {
        "seq": seq,
        "magic": magic,
        "cmd": cmd,
        "head_len": head_len,
        "body_len": body_len,
        "body": plain[4 + head_len:],
    }


def log(msg, path=None):
    pass


class TpduStream:
    """Keep TCP bytes until one or more complete TPDU frames are available."""

    MAX_FRAME = 4194304

    def __init__(self):
        self.buffer = bytearray()
        self.frames = []

    def feed(self, chunk):
        self.buffer.extend(chunk)
        if len(self.buffer) >= 12:
            while True:
                if self.buffer[:2] != b"U\x0e":
                    raise ValueError("invalid TPDU magic at stream boundary")
                head_len, body_len = struct.unpack_from(">II", self.buffer, 4)
                total = head_len + body_len
                if head_len < 12 or total > self.MAX_FRAME:
                    raise ValueError(
                        "invalid TPDU lengths head=%d body=%d" % (head_len, body_len)
                    )
                if len(self.buffer) < total:
                    return None
                self.frames.append(bytes(self.buffer[:total]))
                del self.buffer[:total]
                if len(self.buffer) >= 12:
                    continue
                return None
        return None

    def pop(self):
        if self.frames:
            return self.frames.pop(0)
        return None


def recv_frame(c, timeout, stream):
    ready = stream.pop()
    if ready is not None:
        return ready
    c.settimeout(timeout)
    try:
        while True:
            chunk = c.recv(65536)
            if not chunk:
                return None
            stream.feed(chunk)
            ready = stream.pop()
            if ready is not None:
                return ready
    except socket.timeout:
        return b""
    except (OSError, ValueError) as exc:
        log(f"TPDU stream error: {exc}; pending={stream.buffer[:64].hex()}")
        return None


def peer_identity(c, addr):
    """Resolve the exact client socket to a TGame PID and loaded DLL."""
    server_port = c.getsockname()[1]
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        for item in psutil.net_connections(kind="tcp"):
            if not item.laddr or not item.raddr or not item.pid:
                continue
            if item.laddr.ip != addr[0]:
                continue
            if item.laddr.port != addr[1]:
                continue
            if item.raddr.port != server_port:
                continue
            try:
                proc = psutil.Process(item.pid)
                if proc.name().lower() != "tgame.exe":
                    return None, "peer is %s PID=%d" % (proc.name(), item.pid)
                try:
                    base = None
                    digest = None
                    maps = proc.memory_maps(grouped=False)
                    dll = [
                        m
                        for m in maps
                        if os.path.basename(m.path).lower() == "protocalhandler.dll"
                    ]
                    base = min(int(m.addr, 16) for m in dll) if dll else None
                except (psutil.AccessDenied, OSError, ValueError):
                    pass
                try:
                    dll_path = os.path.join(
                        os.path.dirname(proc.exe()), "ProtocalHandler.dll"
                    )
                    if os.path.isfile(dll_path):
                        with open(dll_path, "rb") as f:
                            digest = hashlib.file_digest(f, "sha256").hexdigest()
                except (psutil.Error, OSError, ValueError):
                    pass
                return {
                    "pid": item.pid,
                    "name": proc.name(),
                    "started": proc.create_time(),
                    "dll_base": base,
                    "dll_sha256": digest,
                }, None
            except (psutil.Error, OSError, ValueError) as exc:
                return None, "peer metadata error: %s" % exc
        time.sleep(0.05)
    return None, "peer socket owner not found"
