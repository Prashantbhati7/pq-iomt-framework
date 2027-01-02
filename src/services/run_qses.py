"""Runs SecureQSESNode as a network service between device and Medical Server.

Startup: connect to the server, get its public key, wait for the device.
Per device connection:
  1. QSES -> device: QSES public key, QSES nonce
  2. device -> QSES: client id, device public key (forwarded to the server once)
  3. QSES -> device: OK
  4. handshake: hello in, reply out
  5. then repeatedly: encrypted reading in, forwarded, server's status back

Environment: SERVER_HOST, SERVER_PORT, PORT.
"""
import os
import socket
import time

from src.entities.secure_qses import SecureQSESNode
from src.network.framing import (
    pack_enroll, pack_reply, pack_welcome, recv_msg, send_msg,
    unpack_device, unpack_hello,
)
from src.protocol.errors import ProtocolError


def connect_to_server(host: str, port: int) -> socket.socket:
    while True:
        try:
            return socket.create_connection((host, port))
        except OSError:
            print("waiting for medical server...", flush=True)
            time.sleep(2)


def ask_server(server, data: bytes) -> bytes:
    """Send one message and wait for the status. Losing the server is fatal."""
    try:
        send_msg(server, data)
        return recv_msg(server)
    except OSError as e:
        raise SystemExit(f"lost connection to medical server: {e}")


def serve_device(qses, server, conn, qses_nonce, enrolled):
    """`enrolled` holds the first device's enrollment; it cannot be replaced."""
    send_msg(conn, pack_welcome(qses.public_key, qses_nonce))
    data = recv_msg(conn)
    client_id, device_pk = unpack_device(data)
    if not enrolled:
        status = ask_server(server, pack_enroll(client_id, qses.public_key, device_pk, qses_nonce))
        if status != b"OK":
            raise SystemExit("medical server refused enrollment")
        qses.register_client(client_id, device_pk)
        enrolled.append(data)
        print(f"enrolled client {client_id}", flush=True)
    elif data != enrolled[0]:
        raise ProtocolError("enrollment differs from the first one")
    send_msg(conn, b"OK")

    send_msg(conn, pack_reply(*qses.accept_session(*unpack_hello(recv_msg(conn)))))
    print("session established", flush=True)

    while True:
        data = recv_msg(conn)
        try:
            edge = qses.receive_from_sensor(data)
        except (ProtocolError, ValueError) as e:
            print(f"REJECTED: {e}", flush=True)
            send_msg(conn, f"REJECT: {e}".encode())
            continue
        status = ask_server(server, edge.to_bytes())
        print(f"forwarded to server: {status.decode()}", flush=True)
        send_msg(conn, status)


def main():
    server_host = os.environ.get("SERVER_HOST", "localhost")
    server_port = int(os.environ.get("SERVER_PORT", "9000"))
    port = int(os.environ.get("PORT", "9001"))

    server = connect_to_server(server_host, server_port)
    qses = SecureQSESNode(recv_msg(server))
    qses_nonce = int.from_bytes(os.urandom(4), "big")
    enrolled = []

    with socket.create_server(("0.0.0.0", port)) as listener:
        print(f"QSES listening on port {port}", flush=True)
        while True:
            conn, addr = listener.accept()
            with conn:
                try:
                    serve_device(qses, server, conn, qses_nonce, enrolled)
                except (OSError, ProtocolError, ValueError) as e:
                    print(f"device {addr[0]} disconnected: {e}", flush=True)


if __name__ == "__main__":
    main()