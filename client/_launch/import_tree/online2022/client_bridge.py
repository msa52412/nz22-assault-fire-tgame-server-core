"""Client transport only; server implementation deliberately excluded."""
import socket
import threading
from .remote import receive_header, send_header


def connect_gateway(endpoint, tls, server_name, service, credential, initial_key):
    raw = socket.create_connection(endpoint, timeout=15)
    connection = None
    try:
        connection = tls.wrap_socket(raw, server_hostname=server_name)
        send_header(
            connection,
            dict(
                version=1,
                service=service,
                invite_id=credential["invite_id"],
                secret=credential["secret"],
                initial_key=initial_key.hex(),
            ),
        )
        response = receive_header(connection)
        if response.get("ok") is not True:
            raise ValueError("gateway admission rejected")
        return connection
    except BaseException:
        (connection if connection else raw).close()
        raise


def pump(local, remote):
    def forward(source, target):
        try:
            while True:
                chunk = source.recv(65536)
                if not chunk:
                    break
                target.sendall(chunk)
        except OSError:
            pass
        finally:
            for connection in (local, remote):
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    remote.settimeout(None)
    worker = threading.Thread(target=forward, args=(remote, local), daemon=True)
    worker.start()
    forward(local, remote)
    worker.join(timeout=3)
