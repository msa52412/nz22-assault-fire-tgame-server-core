"""Client transport only; server implementation deliberately excluded."""
import json
import struct


def receive_exact(socket, count):
    data = bytearray()
    while len(data) < count:
        chunk = socket.recv(count - len(data))
        if not chunk:
            raise EOFError("connection ended")
        data.extend(chunk)
    return bytes(data)


def send_header(socket, value):
    wire = json.dumps(value, separators=(",", ":")).encode("utf8")
    if not 0 < len(wire) <= 4096:
        raise ValueError("gateway header exceeds limit")
    socket.sendall(struct.pack("!I", len(wire)) + wire)


def receive_header(socket):
    (size,) = struct.unpack("!I", receive_exact(socket, 4))
    if not 0 < size <= 4096:
        raise ValueError("gateway header exceeds limit")
    value = json.loads(receive_exact(socket, size).decode("utf8"))
    if not isinstance(value, dict):
        raise ValueError("gateway header must be object")
    return value
