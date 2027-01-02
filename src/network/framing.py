"""Network transport: whole messages over TCP, plus handshake <-> bytes.

No cryptography or protocol checks here, only delivery and layout.
"""
import socket
import struct

from src.protocol.errors import ProtocolError
from src.protocol.messages import KEM_CT_SIZE, SIG_SIZE
from src.protocol.secure_messages import NONCE_SIZE, SESSION_ID_SIZE

CLIENT_ID_SIZE = 4
KEM_PK_SIZE = 800            # ML-KEM-512 public key
MAX_MSG_SIZE = 16 * 1024     # the largest packet is 5832 bytes

HELLO_SIZE = CLIENT_ID_SIZE + NONCE_SIZE + KEM_PK_SIZE + SIG_SIZE        # 3240
REPLY_SIZE = NONCE_SIZE + SESSION_ID_SIZE + KEM_CT_SIZE + SIG_SIZE       # 3208

_HELLO = struct.Struct(f">I{NONCE_SIZE}s{KEM_PK_SIZE}s{SIG_SIZE}s")
_REPLY = struct.Struct(f">{NONCE_SIZE}sI{KEM_CT_SIZE}s{SIG_SIZE}s")


# ---- whole messages over TCP: 4-byte length, then the data ----------------

def send_msg(sock: socket.socket, data: bytes):
    if len(data) > MAX_MSG_SIZE:
        raise ProtocolError(f"message too large: {len(data)} bytes")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> bytes:
    (size,) = struct.unpack(">I", _recv_exact(sock, 4))
    if size > MAX_MSG_SIZE:
        raise ProtocolError(f"message too large: {size} bytes")
    return _recv_exact(sock, size)


# ---- handshake ------------------------------------------------------------

def pack_hello(client_id: int, n_i: bytes, pk_kem: bytes, sig_d: bytes) -> bytes:
    """Takes what begin_session() returns."""
    return _HELLO.pack(client_id, n_i, pk_kem, sig_d)


def unpack_hello(data: bytes):
    """Returns the arguments for accept_session()."""
    if len(data) != HELLO_SIZE:
        raise ProtocolError(f"hello must be {HELLO_SIZE} bytes, got {len(data)}")
    return _HELLO.unpack(data)


def pack_reply(n_q: bytes, session_id: int, ct: bytes, sig_q: bytes) -> bytes:
    """Takes what accept_session() returns."""
    return _REPLY.pack(n_q, session_id, ct, sig_q)


def unpack_reply(data: bytes):
    """Returns the arguments for complete_session()."""
    if len(data) != REPLY_SIZE:
        raise ProtocolError(f"reply must be {REPLY_SIZE} bytes, got {len(data)}")
    return _REPLY.unpack(data)


# ---- enrollment: QSES -> Medical Server ------------------------------------

SIG_PK_SIZE = 1312           # ML-DSA-44 public key
_ENROLL = struct.Struct(f">I{SIG_PK_SIZE}s{SIG_PK_SIZE}sI")


def pack_enroll(client_id: int, qses_pk: bytes, device_pk: bytes, qses_nonce: int) -> bytes:
    return _ENROLL.pack(client_id, qses_pk, device_pk, qses_nonce)


def unpack_enroll(data: bytes):
    """Returns (client_id, qses_pk, device_pk, qses_nonce)."""
    if len(data) != _ENROLL.size:
        raise ProtocolError(f"enrollment must be {_ENROLL.size} bytes, got {len(data)}")
    return _ENROLL.unpack(data)


# ---- enrollment: QSES <-> device -------------------------------------------

_WELCOME = struct.Struct(f">{SIG_PK_SIZE}sI")     # QSES key, QSES nonce
_DEVICE = struct.Struct(f">I{SIG_PK_SIZE}s")      # client id, device key


def pack_welcome(qses_pk: bytes, qses_nonce: int) -> bytes:
    return _WELCOME.pack(qses_pk, qses_nonce)


def unpack_welcome(data: bytes):
    if len(data) != _WELCOME.size:
        raise ProtocolError("malformed welcome")
    return _WELCOME.unpack(data)


def pack_device(client_id: int, device_pk: bytes) -> bytes:
    return _DEVICE.pack(client_id, device_pk)


def unpack_device(data: bytes):
    if len(data) != _DEVICE.size:
        raise ProtocolError("malformed device enrollment")
    return _DEVICE.unpack(data)