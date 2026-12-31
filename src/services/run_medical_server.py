"""Runs MedicalServerNode as a network service.

On each QSES connection:
  1. server -> QSES: server public key
  2. QSES -> server: enrollment (client id, QSES key, device key, QSES nonce)
  3. server -> QSES: OK
  4. then repeatedly: edge packet in, OK / REJECT out

Environment: HMAC_KEY (64 hex characters, required), SERVER_ID, PORT.
Enrollment is assumed to happen on a trusted network.
"""
import os
import socket

from src.entities.server import MedicalServerNode
from src.network.framing import recv_msg, send_msg, unpack_enroll
from src.protocol.errors import ProtocolError


def enroll(server, data: bytes, hmac_key: bytes, enrolled):
    """Register once. Later connections must present the same enrollment,
    so reconnecting never resets the replay protection."""
    if enrolled is None:
        client_id, qses_pk, device_pk, qses_nonce = unpack_enroll(data)
        server.trust_qses(qses_pk)
        server.register_client(client_id, device_pk, hmac_key, qses_nonce)
        print(f"enrolled client {client_id}", flush=True)
        return data
    if data != enrolled:
        raise ProtocolError("enrollment differs from the first one")
    return enrolled


def handle_packets(server, conn):
    while True:
        data = recv_msg(conn)
        seen = len(server.anomalies)
        try:
            r = server.receive_and_verify(data)
            text = r.message.rstrip(b"\x00").decode(errors="replace")
            print(f"ACCEPTED client {r.client_id} seq {r.seq}: {text}", flush=True)
            status = "OK"
        except (ProtocolError, ValueError) as e:
            print(f"REJECTED: {e}", flush=True)
            status = f"REJECT: {e}"
        for line in server.anomalies[seen:]:
            print(f"ANOMALY: {line}", flush=True)
        send_msg(conn, status.encode())


def main():
    hmac_key = bytes.fromhex(os.environ["HMAC_KEY"])
    if len(hmac_key) != 32:
        raise SystemExit("HMAC_KEY must be 64 hex characters")
    server_id = int(os.environ.get("SERVER_ID", "1"))
    port = int(os.environ.get("PORT", "9000"))

    server = MedicalServerNode(server_id)
    enrolled = None
    with socket.create_server(("0.0.0.0", port)) as listener:
        print(f"medical server {server_id} listening on port {port}", flush=True)
        while True:
            conn, addr = listener.accept()
            with conn:
                try:
                    send_msg(conn, server.public_key)
                    enrolled = enroll(server, recv_msg(conn), hmac_key, enrolled)
                    send_msg(conn, b"OK")
                    handle_packets(server, conn)
                except (OSError, ProtocolError) as e:
                    print(f"connection from {addr[0]} closed: {e}", flush=True)


if __name__ == "__main__":
    main()