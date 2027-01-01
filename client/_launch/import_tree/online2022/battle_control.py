"""Client transport only; server implementation deliberately excluded."""
import ssl
import time
from .remote import receive_header, send_header
from .battle_tunnel import BattleCredentials


class BattleController:
    """Own one local battle helper at a time; do not change unrelated listeners."""

    def __init__(self, connector, local_host="127.0.0.3", diagnostic_sink=None):
        self.connector = connector
        self.local_host = local_host
        self.stopped = __import__("threading").Event()
        self.connection = None
        self.bridge = None
        self.worker = None
        self.session_id = None
        self.credentials = None
        self.server_target = None
        self.retired_sessions = {}
        self.diagnostic_sink = diagnostic_sink

    def _diagnose(self, event, **fields):
        if self.diagnostic_sink is not None:
            try:
                self.diagnostic_sink(dict(event=event, **fields))
            except Exception:
                pass

    def _end_bridge(self):
        if self.credentials is not None:
            self.retired_sessions[self.credentials.session_id] = self.credentials.expires_at
        if self.bridge is not None:
            self.bridge.stop()
            if self.worker is not None:
                self.worker.join(timeout=3)
            self.bridge.close()
        self.bridge = self.worker = self.session_id = self.credentials = self.server_target = None

    def _bridge_is_live(self):
        return self.bridge is not None and self.worker is not None and self.worker.is_alive() and self.credentials is not None and self.credentials.expires_at > time.time()

    def apply(self, response):
        from cloud_entry_progress2022 import apply as show_entry_progress
        try:
            show_entry_progress(response.get("entry_progress"))
        except ValueError:
            show_entry_progress(None)
        if response.get("status") == "pending":
            self._diagnose("battle_pending", helper_live=self._bridge_is_live())
            self._end_bridge()
            return
        if response.get("status") != "ready":
            raise ValueError("invalid battle control response")
        credentials = BattleCredentials.from_tls_payload(response["credentials"])
        target = response["server_udp"]
        if response["local_udp_port"] != 17779:
            raise ValueError("unexpected local battle port")
        endpoint = (target["host"], target["port"])
        now = time.time()
        self.retired_sessions = {sid: expiry for sid, expiry in self.retired_sessions.items() if expiry > now}
        if credentials.expires_at <= now:
            raise ValueError("expired battle control session")
        if credentials.session_id == self.session_id:
            if credentials != self.credentials or endpoint != self.server_target:
                raise ValueError("battle session changed without fresh credentials")
            if not self._bridge_is_live():
                self._end_bridge()
                raise ValueError("stopped battle helper requires fresh credentials")
            return
        if credentials.session_id in self.retired_sessions:
            raise ValueError("retired battle session requires fresh credentials")
        self._end_bridge()
        from .battle_tunnel import BattleTunnelClient
        from threading import Thread
        self.bridge = BattleTunnelClient((self.local_host, 17779), endpoint, credentials)
        self.worker = Thread(target=self.bridge.serve, name="authenticated-battle-helper", daemon=True)
        self.credentials = credentials
        self.server_target = endpoint
        self.session_id = credentials.session_id
        self.worker.start()
        self._diagnose("battle_helper_started", helper_live=self._bridge_is_live())

    def run(self):
        try:
            while not self.stopped.is_set():
                try:
                    with self.connector() as connection:
                        self.connection = connection
                        self._diagnose("battle_tls_connected")
                        while not self.stopped.is_set():
                            send_header(connection, {"action": "poll"})
                            self.apply(receive_header(connection))
                            self.stopped.wait(0.25)
                except (ssl.SSLError, ValueError, KeyError, TypeError) as error:
                    self._diagnose("battle_control_rejected", error_type=type(error).__name__)
                    self._end_bridge()
                    self.stopped.wait(1)
                except (OSError, EOFError) as error:
                    self._diagnose("battle_connection_interrupted", error_type=type(error).__name__)
                    if not self._bridge_is_live():
                        self._end_bridge()
                    self.stopped.wait(1)
                finally:
                    self.connection = None
        finally:
            self._end_bridge()
            from cloud_entry_progress2022 import apply as show_entry_progress
            show_entry_progress(None)

    def stop(self):
        self.stopped.set()
        from cloud_entry_progress2022 import apply as show_entry_progress
        show_entry_progress(None)
        if self.connection is not None:
            import socket
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
