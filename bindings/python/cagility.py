"""TLS through the shared cagility policy (Rust, rustls), via ctypes over libcagility.

Set CAGILITY_LIB to the shared library path, or build it with `cargo build --release`.
Note: the policy is read once per process for clients; restart to pick up a profile switch.
"""
import ctypes
import os
import socket
import sys

_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
_EXT = "dylib" if sys.platform == "darwin" else "so"
_lib = ctypes.CDLL(os.environ.get("CAGILITY_LIB") or os.path.join(_ROOT, "target", "release", f"libcagility.{_EXT}"))

_p, _c, _s, _i, _l = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_long
for name, args, ret in [
    ("cagility_policy_json", [_c, _s], _i),
    ("cagility_last_error", [], _c),
    ("cagility_server_new", [_c, _c], _p),
    ("cagility_server_free", [_p], None),
    ("cagility_server_accept", [_p, _i], _p),
    ("cagility_client_connect", [_c, _i], _p),
    ("cagility_read", [_p, _p, _s], _l),
    ("cagility_write", [_p, _p, _s], _l),
    ("cagility_conn_info", [_p, _c, _s], _i),
    ("cagility_conn_free", [_p], None),
]:
    f = getattr(_lib, name)
    f.argtypes, f.restype = args, ret


class Error(Exception):
    pass


def _err():
    # ctypes calls run on the calling thread, so the thread-local last error is ours.
    return Error(_lib.cagility_last_error().decode(errors="replace"))


def policy_json():
    buf = ctypes.create_string_buffer(1024)
    if _lib.cagility_policy_json(buf, len(buf)) < 0:
        raise _err()
    return buf.value.decode()


def _take_fd(sock):
    """Hand the socket to the library (which closes it) as a blocking fd."""
    sock.setblocking(True)
    return sock.detach()


class Conn:
    def __init__(self, ptr):
        self._p = ptr

    def read(self, n=65536):
        buf = ctypes.create_string_buffer(n)
        got = _lib.cagility_read(self._p, buf, n)
        if got < 0:
            raise _err()
        return buf.raw[:got]  # b"" at EOF

    def write(self, data):
        data = bytes(data)
        if data and _lib.cagility_write(self._p, data, len(data)) < 0:
            raise _err()
        return len(data)

    def info(self):
        buf = ctypes.create_string_buffer(256)
        return buf.value.decode() if _lib.cagility_conn_info(self._p, buf, len(buf)) >= 0 else ""

    def close(self):
        if self._p:
            _lib.cagility_conn_free(self._p)
            self._p = None

    __del__ = close

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class Server:
    def __init__(self, cert_pem, key_pem):
        self._p = _lib.cagility_server_new(os.fsencode(cert_pem), os.fsencode(key_pem))
        if not self._p:
            raise _err()

    def accept(self, sock):
        """Run the server handshake on an accepted socket. The socket is consumed."""
        p = _lib.cagility_server_accept(self._p, _take_fd(sock))
        if not p:
            raise _err()
        return Conn(p)

    def close(self):
        if self._p:
            _lib.cagility_server_free(self._p)
            self._p = None

    __del__ = close


def client(sock, server_name):
    """Run the client handshake on a connected socket. The socket is consumed."""
    p = _lib.cagility_client_connect(server_name.encode(), _take_fd(sock))
    if not p:
        raise _err()
    return Conn(p)


def connect(host, port, server_name=None):
    return client(socket.create_connection((host, port)), server_name or host)
