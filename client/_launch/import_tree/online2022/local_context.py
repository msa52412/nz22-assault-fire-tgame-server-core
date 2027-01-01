"""Process-bound, memory-only LoginKey cache for the compatibility helper."""
from pathlib import Path
import threading
import time
import psutil


class LocalKeyCache:
    def __init__(self, expected_exe, read_key, *, max_age=120):
        self.expected_exe = Path(expected_exe).resolve()
        self.read_key = read_key
        self.max_age = max_age
        self.lock = threading.Lock()
        self.keys = {}
        self.stopped = threading.Event()

    def poll(self, processes=None):
        now = time.monotonic()
        present = set()
        for process in (psutil.process_iter(["name"]) if processes is None else processes):
            try:
                if process.name().lower() != "tgame.exe":
                    continue
                if Path(process.exe()).resolve() != self.expected_exe:
                    continue
                if any(arg.startswith("-NZ2022ProbeToken=") for arg in process.cmdline()):
                    continue
                identity = (process.pid, process.create_time())
                present.add(identity)
                key, _ = self.read_key(process.pid)
                if isinstance(key, bytes) and len(key) == 16 and key.strip(b"\x00"):
                    with self.lock:
                        self.keys[identity] = (key, now)
            except (psutil.Error, OSError, ValueError):
                continue
        with self.lock:
            self.keys = {
                identity: row
                for identity, row in self.keys.items()
                if identity in present and now - row[1] <= self.max_age
            }

    def get(self, identity):
        with self.lock:
            row = self.keys.get((identity["pid"], identity["started"]))
            return row[0] if row and time.monotonic() - row[1] <= self.max_age else None

    def run(self):
        try:
            while not self.stopped.is_set():
                self.poll()
                self.stopped.wait(0.02)
        finally:
            with self.lock:
                self.keys.clear()

    def stop(self):
        self.stopped.set()
