"""End-to-end network test. Run from the project root: python test.py

Each case starts a fresh Medical Server and QSES on test ports.
"""
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time

from src.entities.secure_client import SecureClientNode
from src.network.framing import (
    pack_device, pack_hello, recv_msg, send_msg, unpack_reply, unpack_welcome,
)

SERVER_PORT, QSES_PORT = 19000, 19001
KEY = os.urandom(32)
ENV = {**os.environ, "PYTHONUNBUFFERED": "1", "HMAC_KEY": KEY.hex(),
       "SERVER_PORT": str(SERVER_PORT), "QSES_PORT": str(QSES_PORT),
       "SERVER_HOST": "localhost", "QSES_HOST": "localhost",
       "SERVER_ID": "1", "CLIENT_ID": "7"}
PY = sys.executable
C_CLIENT = "./client/qses_client"


def wait_for(log, text, count=1, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        log.seek(0)
        if log.read().count(text) >= count:
            return
        time.sleep(0.2)
    log.seek(0)
    raise AssertionError(f"timed out waiting for '{text}'. Output:\n{log.read()}")


@contextlib.contextmanager
def running(command, **extra):
    with tempfile.TemporaryFile("w+") as log:
        # the child writes through its own append handle, so reading is safe
        with open(f"/proc/self/fd/{log.fileno()}", "a") as out:
            proc = subprocess.Popen(command, env={**ENV, **extra},
                                    stdout=out, stderr=subprocess.STDOUT)
        try:
            yield log
        finally:
            proc.kill()
            proc.wait()


@contextlib.contextmanager
def network():
    with running([PY, "-m", "src.services.run_medical_server"], PORT=str(SERVER_PORT)) as server:
        wait_for(server, "listening")
        with running([PY, "-m", "src.services.run_qses"], PORT=str(QSES_PORT)) as qses:
            wait_for(qses, "listening")
            yield


@contextlib.contextmanager
def session(hmac_key=KEY):
    """A client driven by the test, so it can send bad packets."""
    with socket.create_connection(("localhost", QSES_PORT), timeout=30) as sock:
        qses_pk, nonce = unpack_welcome(recv_msg(sock))
        client = SecureClientNode(7, 1, 1, nonce, hmac_key, qses_public_key=qses_pk)
        send_msg(sock, pack_device(7, client.public_key))
        assert recv_msg(sock) == b"OK", "enrollment refused"
        send_msg(sock, pack_hello(*client.begin_session()))
        client.complete_session(*unpack_reply(recv_msg(sock)))

        def send(data):
            send_msg(sock, data)
            return recv_msg(sock).decode()

        yield lambda: client.create_encrypted_reading(b"Heart rate: 78").to_bytes(), send


def check(status, expected):
    assert status.startswith(expected), f"expected {expected}, got {status}"


def test_python_client():
    with network(), running([PY, "-m", "src.services.run_client"], INTERVAL="0") as log:
        wait_for(log, "-> OK", count=3)


def test_c_client():
    with network(), running([C_CLIENT], INTERVAL="0", COUNT="3") as log:
        wait_for(log, "-> OK", count=3)


def test_replay_rejected():
    with network(), session() as (reading, send):
        packet = reading()
        check(send(packet), "OK")
        check(send(packet), "REJECT")


def test_tampering_rejected():
    with network(), session() as (reading, send):
        packet = reading()
        check(send(packet[:-1] + bytes([packet[-1] ^ 1])), "REJECT")
        check(send(reading()), "OK")


def test_wrong_hmac_key_rejected():
    with network(), session(hmac_key=os.urandom(32)) as (reading, send):
        check(send(reading()), "REJECT: HMAC")


if __name__ == "__main__":
    failed = 0
    for name, test in list(globals().items()):
        if not name.startswith("test_"):
            continue
        if test is test_c_client and not os.path.exists(C_CLIENT):
            print(f"SKIP {name} (binary not built)")
            continue
        try:
            test()
            print(f"PASS {name}")
        except Exception as e:
            failed += 1
            print(f"FAIL {name}: {e!r}")
    sys.exit(1 if failed else 0)
