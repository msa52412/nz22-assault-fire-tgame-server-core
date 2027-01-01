"""Fresh project-only TCLS-compatible IPC fixture for controlled startup tests.

This builder never reads an old launcher, login capture, ticket or password.
Its structural layout is observed; full normal-client startup remains unverified.
Do not ship this experimental fixture as a verified public client bootstrap.
"""
import ipaddress
import secrets
import struct
import time

IPC_CAPACITY = 524288
HEADER_BYTES = 260
FIXTURE_BYTES = 4096
RUNTIME_VERIFIED = False
LAYOUT_VERSION = 1
_U32 = struct.Struct("<I")


def build_ipc(uin, login_key, geo_host="127.0.0.3", geo_port=10001, project_ticket=None):
    """Return a clean4096-byte mapping seed; caller retains a0x80000 mapping.

    UIN is header slot+8; LoginKey slot+0x14 is length-prefixed16bytes.
    Slot+0x50 contains an array of absolute server-table offsets.
    Unknown fields are explicitly empty/zero; no historical bytes are copied.
    A fresh project-only AUTH wrapper is version/time/u16-length/random bytes;
    it is NOT an official ticket. Project authentication belongs to gateway.
    """
    if type(uin) is not int or not 0 < uin < 4294967296:
        raise ValueError("project account UIN must be uint32")
    if type(login_key) is not bytes or len(login_key) != 16 or not any(login_key):
        raise ValueError("fresh project transport key must be16 nonzero bytes")
    if type(geo_port) is not int or not 0 < geo_port < 65536:
        raise ValueError("local GEO port must be uint16")
    if not isinstance(geo_host, str) or ipaddress.ip_address(geo_host).version != 4 or not ipaddress.ip_address(geo_host).is_loopback:
        raise ValueError("launcher IPC GEO route must be loopback")
    timestamp = int(time.time())
    if project_ticket is None:
        project_ticket = struct.pack(">HIH", 1, timestamp, 32) + secrets.token_bytes(32)
    if type(project_ticket) is not bytes or not 8 <= len(project_ticket) <= 128:
        raise ValueError("project-only AUTH wrapper must be bounded bytes")
    version, issued_at, encrypted_length = struct.unpack_from(">HIH", project_ticket)
    if version != 1 or encrypted_length == 0 or len(project_ticket) != 8 + encrypted_length:
        raise ValueError("project-only AUTH wrapper structure differs")
    data = bytearray(HEADER_BYTES)
    _U32.pack_into(data, 0, 64)

    def tlv(payload):
        at = len(data)
        data.extend(_U32.pack(len(payload)))
        data.extend(payload)
        return at

    def scalar(value):
        return tlv(_U32.pack(value))

    empty = tlv(b"")
    for slot in range(4, HEADER_BYTES, 4):
        _U32.pack_into(data, slot, empty)
    for slot, value in ((4, 0), (8, uin), (24, issued_at)):
        _U32.pack_into(data, slot, scalar(value))
    for slot, value in ((68, 1), (72, 1), (112, 0), (128, 2)):
        _U32.pack_into(data, slot, scalar(value))
    _U32.pack_into(data, 12, tlv(bytes([len(project_ticket)])))
    _U32.pack_into(data, 16, tlv(project_ticket))
    _U32.pack_into(data, 20, tlv(login_key))
    server_list = len(data)
    data.extend(bytes(4))
    nested = len(data)
    data.extend(bytes(64))
    _U32.pack_into(data, server_list, nested)
    _U32.pack_into(data, 80, server_list)
    for slot in range(0, 64, 4):
        _U32.pack_into(data, nested + slot, empty)
    fields = {
        0: bytes(32),
        4: (geo_host + "\x00").encode("utf-16le"),
        8: _U32.pack(geo_port),
        12: b"",
        16: _U32.pack(2),
        20: _U32.pack(1024),
        24: _U32.pack(1),
        28: b"\x00",
        32: b"\x00\x00",
    }
    for slot, payload in fields.items():
        _U32.pack_into(data, nested + slot, tlv(payload))
    if len(data) > FIXTURE_BYTES:
        raise ValueError("clean launcher IPC fixture exceeds bounded seed")
    data.extend(bytes(FIXTURE_BYTES - len(data)))
    return bytes(data)


def describe_ipc(data):
    """Redacted structural diagnostic; never returns account/key/ticket bytes."""
    if type(data) is not bytes or len(data) != FIXTURE_BYTES:
        raise ValueError("unexpected launcher IPC fixture size")

    def length(slot, origin=0):
        (offset,) = _U32.unpack_from(data, origin + slot)
        if not HEADER_BYTES <= offset <= len(data) - 4:
            raise ValueError("launcher IPC offset outside bounded seed")
        (size,) = _U32.unpack_from(data, offset)
        if offset + 4 + size > len(data):
            raise ValueError("launcher IPC field outside bounded seed")
        return offset, size

    (server_list,) = _U32.unpack_from(data, 80)
    if not HEADER_BYTES <= server_list <= len(data) - 4:
        raise ValueError("server list outside bounded seed")
    (nested,) = _U32.unpack_from(data, server_list)
    if not HEADER_BYTES <= nested <= len(data) - 64:
        raise ValueError("server table outside bounded seed")
    return dict(
        layout_version=LAYOUT_VERSION,
        fixture_bytes=len(data),
        mapping_capacity=IPC_CAPACITY,
        original_capture_used=False,
        runtime_verified=RUNTIME_VERIFIED,
        production_ready=False,
        uin_field_bytes=length(8)[1],
        login_key_field_bytes=length(20)[1],
        server_count=1,
        nested_table_bytes=64,
        route_host_field_bytes=length(4, nested)[1],
        route_port_field_bytes=length(8, nested)[1],
        project_only_auth_wrapper_bytes=length(16)[1],
        official_ticket_used=False,
    )
