"""A minimal RFC 6455 WebSocket client (standard library only): opening
handshake (directly or through an HTTP CONNECT proxy, ws:// or wss://), masked
text frames, fragmented messages, ping/pong and close. Enough for security
probing; not a general-purpose client."""

# WebSocket messages travel over a persistent connection. Closing the connection
# releases local resources but cannot undo a message.
import base64
import hashlib
import os
import socket
import ssl
import struct
from urllib.parse import unquote, urlsplit

# Fixed text from the standard: proves that the server understood the handshake.
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# Frame types
CONTINUE, TEXT, BINARY, CLOSE, PING, PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class WsError(Exception):
    """The other side broke the rules or refused."""


class WsClosed(WsError):
    """The connection is closed."""


# -- helpers --------------------------------------------------------------------------
def _read_head(sock, limit=65536):
    """(status line and headers, bytes that came after them)"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise WsError("connection closed during handshake")
        buf += chunk
        if len(buf) > limit:
            raise WsError("handshake response too large")
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def _mask(payload, key):
    """Clients must mask what they send: XOR with a repeated 4-byte key. As one
    big number this is much faster in Python than byte by byte."""
    n = len(payload)
    if not n:
        return b""
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big")


def _through_proxy(proxy, host, port, timeout):
    """A connection to host:port that an HTTP proxy opened for us."""
    pp = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    sock = socket.create_connection((pp.hostname or "", pp.port or 8080), timeout=timeout)
    try:
        login = ""
        if pp.username:
            cred = f"{unquote(pp.username)}:{unquote(pp.password or '')}".encode()
            login = f"Proxy-Authorization: Basic {base64.b64encode(cred).decode()}\r\n"
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{login}\r\n"
                     .encode("ascii"))
        head, _ = _read_head(sock)
        if head.split(" ", 2)[1:2] != ["200"]:
            raise WsError(f"proxy refused CONNECT: {head.splitlines()[0][:80]}")
    except BaseException:
        sock.close()
        raise
    return sock


class WebSocket:
    """An open connection. Create it with WebSocket.connect()."""

    def __init__(self, sock, leftover=b"", max_msg=1 << 20):
        self.sock = sock
        self.buf = bytearray(leftover)      # received, not yet used
        self.max_msg = max_msg

    # -- opening ---------------------------------------------------------------------
    @classmethod
    def connect(cls, url, headers=None, timeout=10.0, verify: bool | str = True, proxy=None,
                max_msg=1 << 20):
        """Returns (WebSocket or None, HTTP status, response headers).

        `verify` is True, False (accept any certificate) or the path of a CA file.
        """
        p = urlsplit(url)
        secure = p.scheme == "wss"
        host, port = p.hostname or "", p.port or (443 if secure else 80)
        sock = _through_proxy(proxy, host, port, timeout) if proxy else \
            socket.create_connection((host, port), timeout=timeout)
        try:
            # -- encryption
            if secure:
                ctx = ssl.create_default_context(cafile=verify if isinstance(verify, str)
                                                 else None)
                if verify is False:          # mirrors --insecure for the HTTP client
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            # -- the request
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            hdrs = {"Host": p.netloc.rsplit("@", 1)[-1], "Upgrade": "websocket",
                    "Connection": "Upgrade", "Sec-WebSocket-Key": key,
                    "Sec-WebSocket-Version": "13"}
            for k, v in (headers or {}).items():
                if v is not None and "\r" not in str(v) and "\n" not in str(v):
                    hdrs[k] = v
            path = (p.path or "/") + ("?" + p.query if p.query else "")
            lines = [f"GET {path} HTTP/1.1", *(f"{k}: {v}" for k, v in hdrs.items())]
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
            # -- the answer
            head, rest = _read_head(sock)
            lines = head.split("\r\n")
            try:
                status = int(lines[0].split(" ", 2)[1])
            except (IndexError, ValueError):
                raise WsError(f"bad handshake response: {lines[0][:80]!r}") from None
            given = {k.strip().lower(): v.strip() for k, sep, v in
                     (line.partition(":") for line in lines[1:]) if sep}
            if status != 101:
                sock.close()
                return None, status, given
            want = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
            if given.get("sec-websocket-accept") != want:
                raise WsError("server sent a wrong Sec-WebSocket-Accept")
        except BaseException:
            sock.close()
            raise
        return cls(sock, rest, max_msg), status, given

    # -- sending ----------------------------------------------------------------------
    def _send(self, opcode, payload):
        """One complete frame."""
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        key = os.urandom(4)
        self.sock.sendall(head + key + _mask(payload, key))

    def send_text(self, text):
        """Send one text message."""
        self._send(TEXT, text.encode("utf-8", "replace"))

    # -- receiving ----------------------------------------------------------------------
    def _exact(self, n):
        """The next n bytes."""
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise WsClosed("connection closed")
            self.buf += chunk
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv(self, timeout=2.0):
        """Next text/binary message; raises socket.timeout when none arrives."""
        self.sock.settimeout(timeout)
        message, first = bytearray(), None
        while True:
            # -- the frame header: type, length, mask
            b1, b2 = self._exact(2)
            fin, opcode = b1 & 0x80, b1 & 0x0F
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._exact(8))[0]
            if n + len(message) > self.max_msg:
                raise WsError("message larger than the cap")
            key = self._exact(4) if b2 & 0x80 else None
            data = self._exact(n)
            if key:
                data = _mask(data, key)
            # -- control frames may arrive in the middle of a message
            if opcode == PING:
                self._send(PONG, data)
                continue
            if opcode == PONG:
                continue
            if opcode == CLOSE:
                raise WsClosed("server closed the connection")
            # -- text or binary, possibly in several parts
            if opcode in (TEXT, BINARY):
                first = opcode
                message.clear()
            message += data
            if fin:
                return message.decode("utf-8", "replace") if first == TEXT else bytes(message)

    def close(self):
        """Say goodbye and close. Never raises."""
        try:
            self._send(CLOSE, struct.pack(">H", 1000))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
