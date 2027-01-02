"""Runs SecureClientNode as an IoT device that sends a reading every few seconds.

Environment: HMAC_KEY (same as the server), QSES_HOST, QSES_PORT,
CLIENT_ID, SERVER_ID, INTERVAL (seconds).
"""
import os
import random
import socket
import time

from src.entities.secure_client import SecureClientNode
from src.network.framing import (
    pack_device, pack_hello, recv_msg, send_msg, unpack_reply, unpack_welcome,
)


def connect_to_qses(host: str, port: int) -> socket.socket:
    while True:
        try:
            return socket.create_connection((host, port))
        except OSError:
            print("waiting for QSES...", flush=True)
            time.sleep(2)


def main():
    hmac_key = bytes.fromhex(os.environ["HMAC_KEY"])
    if len(hmac_key) != 32:
        raise SystemExit("HMAC_KEY must be 64 hex characters")
    client_id = int(os.environ.get("CLIENT_ID", "7"))
    server_id = int(os.environ.get("SERVER_ID", "1"))
    host = os.environ.get("QSES_HOST", "localhost")
    port = int(os.environ.get("QSES_PORT", "9001"))
    interval = float(os.environ.get("INTERVAL", "5"))

    with connect_to_qses(host, port) as sock:
        # enrollment
        qses_pk, qses_nonce = unpack_welcome(recv_msg(sock))
        device = SecureClientNode(
            client_id, server_id, int.from_bytes(os.urandom(4), "big"),
            qses_nonce, hmac_key, qses_public_key=qses_pk)
        send_msg(sock, pack_device(client_id, device.public_key))
        if recv_msg(sock) != b"OK":
            raise SystemExit("enrollment refused")

        # handshake, once per session
        send_msg(sock, pack_hello(*device.begin_session()))
        device.complete_session(*unpack_reply(recv_msg(sock)))
        print("session established", flush=True)

        while True:
            reading = f"Heart rate: {random.randint(65, 95)}"
            send_msg(sock, device.create_encrypted_reading(reading.encode()).to_bytes())
            print(f"sent '{reading}' -> {recv_msg(sock).decode()}", flush=True)
            time.sleep(interval)


if __name__ == "__main__":
    main()