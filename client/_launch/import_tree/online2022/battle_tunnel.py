"""Client transport only; server implementation deliberately excluded."""
from __future__ import annotations
from dataclasses import dataclass, field
import ipaddress
import math
import select
import socket
import struct
from threading import Event, RLock
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
MAGIC = b"NZBT"
CLIENT_TO_SERVER = 1
SERVER_TO_CLIENT = 2
HEADER = struct.Struct("!4sBB16sQ")
MAX_NATIVE_DATAGRAM = 60000
MAX_WIRE_DATAGRAM = HEADER.size + MAX_NATIVE_DATAGRAM + 16
MAX_SEQUENCE = 18446744073709551615
MAX_DRAIN = 32
SOCKET_TURN_SECONDS = 0.002


class TunnelError(ValueError):
    """A rejection code only; never contains credentials or decrypted payloads."""


class ExpiredSession(TunnelError):
    pass


class ReplayRejected(TunnelError):
    pass


def _uint(value, name, maximum=4294967295):
    if type(value) is not int or not 1 <= value <= maximum:
        raise TunnelError("invalid_" + name)


def _endpoint(value, *, loopback=False, allow_zero=False):
    if not isinstance(value, tuple) or len(value) != 2:
        raise TunnelError("invalid_endpoint")
    host, port = value
    try:
        ip = ipaddress.IPv4Address(host)
    except (ValueError, TypeError, ipaddress.AddressValueError):
        raise TunnelError("IPv4_literal_required") from None
    if type(port) is not int or not int(not allow_zero) <= port <= 65535:
        raise TunnelError("invalid_port")
    if loopback and not ip.is_loopback:
        raise TunnelError("loopback_required")
    return (str(ip), port)


@dataclass(frozen=True)
class BattleCredentials:
    session_id: bytes
    uin: int
    match_id: str
    generation: int
    secret: bytes = field(repr=False)
    expires_at: float

    def __post_init__(self):
        if type(self.session_id) is not bytes or len(self.session_id) != 16:
            raise TunnelError("invalid_session_id")
        _uint(self.uin, "uin")
        _uint(self.generation, "generation", MAX_SEQUENCE)
        if type(self.match_id) is not str or not self.match_id or len(self.match_id.encode("utf8")) > 128 or any(ord(c) < 32 for c in self.match_id):
            raise TunnelError("invalid_match_id")
        if type(self.secret) is not bytes or len(self.secret) != 32:
            raise TunnelError("256_bit_secret_required")
        if type(self.expires_at) not in (int, float) or not math.isfinite(self.expires_at) or self.expires_at <= 0:
            raise TunnelError("invalid_expiry")

    def to_tls_payload(self):
        """Secret-bearing payload: deliver through authenticated TLS, never log."""
        return dict(
            version=VERSION,
            session_id=self.session_id.hex(),
            uin=self.uin,
            match_id=self.match_id,
            generation=self.generation,
            secret=self.secret.hex(),
            expires_at=self.expires_at,
        )

    @classmethod
    def from_tls_payload(cls, payload):
        try:
            if payload["version"] != VERSION:
                raise ValueError
            return cls(
                bytes.fromhex(payload["session_id"]),
                payload["uin"],
                payload["match_id"],
                payload["generation"],
                bytes.fromhex(payload["secret"]),
                payload["expires_at"],
            )
        except (KeyError, TypeError, ValueError):
            raise TunnelError("invalid_TLS_battle_credentials") from None

    def _context(self):
        match = self.match_id.encode("utf8")
        return struct.pack("!IQH", self.uin, self.generation, len(match)) + match


class ReplayWindow:
    """Bounded sliding bitmap; fresh reordered packets inside the window pass."""

    def __init__(self, size=128):
        if type(size) is not int or not 1 <= size <= 1024:
            raise TunnelError("invalid_replay_window")
        self.size = size
        self.highest = -1
        self.bitmap = 0

    def check(self, sequence):
        if type(sequence) is not int or not 0 <= sequence <= MAX_SEQUENCE:
            raise ReplayRejected("invalid_sequence")
        distance = self.highest - sequence
        if distance >= self.size or (distance >= 0 and self.bitmap & (1 << distance)):
            raise ReplayRejected("replayed_or_stale_sequence")

    def commit(self, sequence):
        self.check(sequence)
        if sequence > self.highest:
            shift = sequence - self.highest
            if shift >= self.size:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.size) - 1)
            self.highest = sequence
        else:
            self.bitmap |= 1 << (self.highest - sequence)


@dataclass(frozen=True)
class AuthenticatedDatagram:
    sequence: int
    payload: bytes = field(repr=False)


class BattleCodec:
    """One codec per endpoint/session. Never reset counters with the same key.

    Replacing a helper requires newly issued credentials, since counters start
    at zero. Directional keys and header/context authentication prevent session,
    account, match, generation and reflection substitutions.
    """

    def __init__(self, credentials, *, role, replay_window=128, clock=time.time):
        if not isinstance(credentials, BattleCredentials):
            raise TunnelError("credentials_required")
        if role not in ("client", "server"):
            raise TunnelError("invalid_codec_role")
        self.credentials = credentials
        self.clock = clock
        self._context = credentials._context()
        material = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=credentials.session_id,
            info=b"NZ-online2022-battle-v1\x00" + self._context,
        ).derive(credentials.secret)
        c2s = AESGCM(material[:32])
        s2c = AESGCM(material[32:])
        if role == "client":
            self._send, self._receive = c2s, s2c
            self.send_direction, self.receive_direction = CLIENT_TO_SERVER, SERVER_TO_CLIENT
        else:
            self._send, self._receive = s2c, c2s
            self.send_direction, self.receive_direction = SERVER_TO_CLIENT, CLIENT_TO_SERVER
        self._sequence = 0
        self._replay = ReplayWindow(replay_window)
        self._lock = RLock()

    def _check_expiry(self):
        if self.clock() >= self.credentials.expires_at:
            raise ExpiredSession("expired_session")

    def seal(self, payload):
        if not isinstance(payload, bytes) or not 1 <= len(payload) <= MAX_NATIVE_DATAGRAM:
            raise TunnelError("invalid_native_datagram_size")
        with self._lock:
            self._check_expiry()
            if self._sequence > MAX_SEQUENCE:
                raise TunnelError("sequence_exhausted_reissue_credentials")
            sequence = self._sequence
            header = HEADER.pack(MAGIC, VERSION, self.send_direction, self.credentials.session_id, sequence)
            result = header + self._send.encrypt(bytes(4) + struct.pack("!Q", sequence), payload, header + self._context)
            self._sequence += 1
            return result

    def open(self, datagram):
        if not isinstance(datagram, bytes) or not HEADER.size + 17 <= len(datagram) <= MAX_WIRE_DATAGRAM:
            raise TunnelError("invalid_tunnel_datagram_size")
        with self._lock:
            self._check_expiry()
            magic, version, direction, session_id, sequence = HEADER.unpack_from(datagram)
            if magic != MAGIC or version != VERSION or direction != self.receive_direction or session_id != self.credentials.session_id:
                raise TunnelError("invalid_tunnel_header")
            self._replay.check(sequence)
            try:
                payload = self._receive.decrypt(
                    bytes(4) + struct.pack("!Q", sequence),
                    datagram[HEADER.size:],
                    datagram[:HEADER.size] + self._context,
                )
            except InvalidTag:
                raise TunnelError("authentication_failed") from None
            self._replay.commit(sequence)
            return AuthenticatedDatagram(sequence, payload)


class BattleTunnelClient:
    """Loopback game-to-helper bridge; callers provide credentials via TLS.

    Pins one local game endpoint. The server can authenticate changes of the
    helper's public NAT source; this local listener never admits a second game.
    """

    def __init__(self, listen, server_address, credentials, *, clock=time.time):
        listen = _endpoint(listen, loopback=True, allow_zero=True)
        self.server_address = _endpoint(server_address)
        self.codec = BattleCodec(credentials, role="client", clock=clock)
        self._stop = Event()
        self._closed = False
        self._lock = RLock()
        self._serving = False
        self.local_source = None
        self.stats = dict(client_packets=0, native_packets=0, rejected=0, send_errors=0)
        self.local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.network = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.local.bind(listen)
            self.network.bind(("0.0.0.0", 0))
            self.local.setblocking(False)
            self.network.setblocking(False)
            self.address = self.local.getsockname()
        except BaseException:
            self.local.close()
            self.network.close()
            raise

    def serve(self):
        with self._lock:
            if self._serving or self._closed:
                raise TunnelError("bridge_already_running_or_closed")
            self._serving = True
        try:
            while not self._stop.is_set():
                try:
                    ready, _, _ = select.select([self.local, self.network], [], [], 0.05)
                except (OSError, ValueError):
                    if self._closed:
                        break
                    raise
                for sock in ready:
                    socket_started = time.perf_counter()
                    for packet_index in range(MAX_DRAIN):
                        if packet_index and time.perf_counter() - socket_started >= SOCKET_TURN_SECONDS:
                            break
                        try:
                            wire, source = sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            self.stats["send_errors"] += 1
                            break
                        try:
                            if sock is self.local:
                                if not ipaddress.ip_address(source[0]).is_loopback or (self.local_source is not None and source != self.local_source):
                                    raise TunnelError("unexpected_local_game_endpoint")
                                encrypted = self.codec.seal(wire)
                                self.local_source = source
                                self.network.sendto(encrypted, self.server_address)
                                self.stats["client_packets"] += 1
                            else:
                                if source != self.server_address or self.local_source is None:
                                    raise TunnelError("unexpected_tunnel_server_endpoint")
                                decoded = self.codec.open(wire)
                                self.local.sendto(decoded.payload, self.local_source)
                                self.stats["native_packets"] += 1
                        except ExpiredSession:
                            self.stats["rejected"] += 1
                            self.stop()
                            continue
                        except TunnelError:
                            self.stats["rejected"] += 1
                            continue
                        except OSError:
                            self.stats["send_errors"] += 1
                            continue
        finally:
            self.close()

    def stop(self):
        self._stop.set()

    def close(self):
        self._stop.set()
        with self._lock:
            if not self._closed:
                self._closed = True
                self.local.close()
                self.network.close()
