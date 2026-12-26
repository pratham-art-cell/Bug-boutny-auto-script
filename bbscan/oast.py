"""Out-of-band detection (OAST): finds holes that only show when the target's
server contacts another computer (blind SSRF, blind XXE, blind command
injection, Log4Shell-style lookups).

Each probe gets a unique host name. When the target resolves or fetches it,
the interaction is matched back to the exact injection point and reported.

Two back ends:
* ``--oast interactsh`` - a public (or your own) interactsh server. Traffic to
  it is end-to-end encrypted: interactions are encrypted to an RSA key that
  never leaves this machine (RSA-OAEP-SHA256 + AES-256-CFB, the interactsh
  client protocol).
* ``--oast listen`` - a small HTTP (and optional DNS) listener you host;
  ``--oast-public`` says how the target reaches it.
"""

# This module involves external callbacks and may open a listener. It is separate from
# local report processing.
import base64
import json
import re
import secrets
import socket
import struct
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import urlsplit

from .localserver import LocalServer

_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
# Protocols that prove more than a name lookup: the target really connected.
STRONG_PROTOCOLS = ("http", "https", "smtp", "ldap", "ftp", "smb")


def _rand(n):
    """n random lower case letters and digits; host names do not know capital letters."""
    return "".join(secrets.choice(_ALNUM) for _ in range(n))


def split_host_port(text, default_port):
    """("10.0.0.5", 8099) from "10.0.0.5:8099"; understands [IPv6]:port."""
    m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text) or \
        re.fullmatch(r"([^:]*)(?::(\d+))?", text)
    if m is None:                               # several colons: a bare IPv6 address
        return text, default_port
    return m.group(1), int(m.group(2) or default_port)


# -- one probe -----------------------------------------------------------------------
class Probe:
    """What a check puts into its payload.

    url      complete address that identifies this probe
    host     host name only; identifies the probe when `dns` is True
    address  the shortest text without "http://" that identifies the probe
    dns      True when a mere name lookup reaches us as well
    """
    __slots__ = ("token", "host", "url", "address", "dns")

    def __init__(self, token, host, url, dns=True):
        """`address` is the short form: the host name, or host/token when only HTTP is seen."""
        self.token, self.host, self.url, self.dns = token, host, url, dns
        self.address = host if dns else url.split("://", 1)[-1]

    def __str__(self):
        """In a text the probe is simply its URL."""
        return self.url


# -- bookkeeping shared by both back ends -----------------------------------------------
class OastBase:
    name = "oast"
    poll_every = 5.0
    dns = True                  # do name lookups reach us? (False: HTTP listener only)

    def __init__(self, printer=print):
        self.printer = printer
        self.ctx: Any = None
        self.pending = {}               # token -> what to report when it calls back
        self.hits = 0
        self._lock = threading.Lock()
        self._reported = set()          # (token, protocol) already reported
        self._stop = threading.Event()
        self._thread = None

    # -- probes ---------------------------------------------------------------
    def payload(self, ftype, pt=None, url=None, note="", check=None, conf_http="high",
                conf_dns="medium", hold=False, **report_kw):
        """A unique host for one probe; any interaction with it is reported as
        `ftype` against `pt` (an injection point) or `url` (site-level).
        hold=True keeps interactions back until release() decides whether they
        count (a template that needs a callback AND an in-band match)."""
        token, host, purl = self._new()
        info = {"ftype": ftype, "pt": pt, "url": url, "note": note, "conf_http": conf_http,
                "conf_dns": conf_dns, "check": check or self._current_check(),
                "kw": report_kw, "time": time.time(), "payload": None,
                "held": {} if hold else None}
        with self._lock:
            self.pending[token] = info
        return Probe(token, host, purl, self.dns)

    def release(self, probe, keep):
        """Settle a held probe: report what arrived so far and anything later
        (keep=True), or forget the probe so no callback is ever reported."""
        with self._lock:
            info = self.pending.get(probe.token)
            if info is None or info["held"] is None:
                return
            held, info["held"] = info["held"], None
            if not keep:
                del self.pending[probe.token]
                return
        for args in held.values():
            self.handle(*args)

    def _current_check(self):
        """The name of the check that asks for a probe."""
        client = getattr(self.ctx, "client", None)
        return client.current_check() if client is not None else None

    def set_payload(self, probe, payload):
        """Remember the complete payload, so the report can show it."""
        with self._lock:
            if probe.token in self.pending:
                self.pending[probe.token]["payload"] = str(payload)[:500]

    def _new(self) -> tuple[str, str, str]:
        """(token, host, url) for a new probe; every back end has its own."""
        raise NotImplementedError

    def owns(self, url) -> bool:
        """True for URLs of the callback infrastructure itself. The scanner
        never requests them (not even by following a redirect), otherwise an
        open redirect would make the scanner trigger its own callback."""
        return False

    # -- lifecycle ------------------------------------------------------------------
    def attach(self, ctx):
        """Connect to a running scan and start looking for callbacks."""
        self.ctx = ctx
        client = getattr(ctx, "client", None)
        if client is not None:          # MiniRun adapters (agent tests) have no HTTP client
            client.oast_guard = self.owns
        self._thread = threading.Thread(target=self._loop, name="oast-poll", daemon=True)
        self._thread.start()

    def _loop(self):
        """The background thread: look for new callbacks until the scan ends."""
        while not self._stop.wait(self.poll_every):
            self._poll_safely()

    def _poll_safely(self):
        """Polling problems (a network hiccup) must never stop the scan."""
        try:
            self.poll()
        except Exception as exc:
            self.printer(f"[oast] poll failed: {exc}")

    def poll(self):
        """Fetch new interactions and report them."""

    def wait_and_collect(self, seconds):
        """Servers may process an input later: give late callbacks a chance."""
        if not self.pending:
            return
        self.printer(f"[oast] waiting {seconds:.0f}s for late out-of-band callbacks "
                     f"({len(self.pending)} probe(s) sent)")
        stopped = getattr(self.ctx, "stop_event", None)
        end = time.monotonic() + max(0.0, seconds)
        while True:
            self._poll_safely()
            left = end - time.monotonic()
            if left <= 0:
                break
            pause = min(2.0, max(0.1, left))
            if stopped is None:
                time.sleep(pause)
            elif stopped.wait(pause):           # Ctrl+C: do not wait to the end
                break

    def close(self):
        """End the background thread."""
        self._stop.set()

    # -- matching --------------------------------------------------------------------
    def handle(self, token, protocol, remote="", raw=""):
        """One interaction arrived. Returns False when it is not one of ours."""
        protocol = (protocol or "").lower()
        with self._lock:
            info = self.pending.get(token)
            if info is None:
                return False
            if info["held"] is not None:     # undecided: keep the first one per protocol
                info["held"].setdefault(protocol, (token, protocol, remote, raw))
                return True
            if (token, protocol) in self._reported:
                return True
            self._reported.add((token, protocol))
            self.hits += 1
        if self.ctx is None:
            return True
        strong = protocol in STRONG_PROTOCOLS
        delay = time.time() - info["time"]
        evidence = (f"out-of-band {protocol.upper()} interaction from {remote or 'the target'} "
                    f"{delay:.0f}s after the probe" + (f" ({info['note']})" if info["note"] else ""))
        proof = {"protocol": protocol, "remote": remote, "token": token,
                 "raw": (raw or "")[:2000], "probe_payload": info["payload"]}
        kw = dict(info["kw"])
        kw.setdefault("detail", f"oast:{protocol if strong else 'dns'}")
        self.ctx.report(info["ftype"], info["conf_http"] if strong else info["conf_dns"], evidence,
                        pt=info["pt"], url=info["url"], payload=info["payload"],
                        check=info["check"], proof=proof, **kw)
        return True


# -- interactsh ---------------------------------------------------------------------
def _xid():
    """A 20-character xid (what interactsh servers expect as correlation id)."""
    raw = struct.pack(">I", int(time.time())) + secrets.token_bytes(8)
    return base64.b32hexencode(raw).decode("ascii").lower().rstrip("=")


class Interactsh(OastBase):
    name = "interactsh"
    NONCE = 13                          # characters that follow the id in a host name

    def __init__(self, server="oast.pro", token=None, proxy=None, verify=True, printer=print):
        super().__init__(printer)
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError as exc:
            raise ValueError("--oast interactsh needs the 'cryptography' package "
                             "(pip install cryptography)") from exc
        from .http import _requests
        rq = _requests()
        server = server.strip().rstrip("/")
        if not server.startswith(("http://", "https://")):
            server = "https://" + server
        self.server = server
        self.domain = (urlsplit(server).hostname or "").lower()
        # -- an own session: these requests do not go to the scanned target
        self.session = rq.Session()
        self.session.trust_env = False
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.session.verify = verify
        if token:
            self.session.headers["Authorization"] = token
        # -- ephemeral per-scan key; the server encrypts each AES key to it (RSA-OAEP)
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        self._padding = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                     algorithm=hashes.SHA256(), label=None)
        pem = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        # the servers expect the older name of this PEM block
        pem = pem.replace(b"BEGIN PUBLIC KEY", b"BEGIN RSA PUBLIC KEY").replace(
            b"END PUBLIC KEY", b"END RSA PUBLIC KEY")
        # -- register: from now on the server collects interactions for our id
        self.cid = _xid()
        self.secret = str(uuid.uuid4())
        body = {"public-key": base64.b64encode(pem).decode("ascii"), "secret-key": self.secret,
                "correlation-id": self.cid}
        try:
            r = self.session.post(self.server + "/register", json=body, timeout=20)
        except rq.RequestException as exc:
            raise ValueError(f"could not reach interactsh server {self.server}: {exc}") from exc
        if r.status_code != 200:
            raise ValueError(f"interactsh registration failed ({r.status_code}): {r.text[:200]}")
        self.registered = True
        printer(f"[oast] registered with {self.server} (interactions are encrypted to a local key)")

    def owns(self, url) -> bool:
        """Is this an address of the callback server? The scanner itself must never open one."""
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        return host == self.domain or host.endswith("." + self.domain)

    def _new(self):
        """(token, host, URL) of a new probe. The server recognizes us by the first part of the
        host."""
        nonce = _rand(self.NONCE)
        host = f"{self.cid}{nonce}.{self.domain}"
        return nonce, host, f"http://{host}/"

    def _decrypt(self, aes_key_b64, item_b64):
        """RSA gives the AES key; the first 16 bytes of an item are its IV."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        key = self._key.decrypt(base64.b64decode(aes_key_b64), self._padding)
        blob = base64.b64decode(item_b64)
        iv, data = blob[:16], blob[16:]
        dec = Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor()
        return dec.update(data) + dec.finalize()

    def poll(self):
        if not getattr(self, "registered", False):
            return
        r = self.session.get(f"{self.server}/poll", params={"id": self.cid,
                                                            "secret": self.secret}, timeout=20)
        if r.status_code != 200:
            raise ValueError(f"poll HTTP {r.status_code}")
        data = r.json() or {}
        items = []
        # our own interactions are encrypted ...
        aes = data.get("aes_key")
        for item in data.get("data") or []:
            try:
                items.append(json.loads(self._decrypt(aes, item)))
            except (ValueError, TypeError) as exc:
                self.printer(f"[oast] could not decrypt an interaction: {exc}")
        # ... the server's general ones are plain JSON
        for extra in (data.get("extra") or []) + (data.get("tlddata") or []):
            try:
                items.append(json.loads(extra))
            except (ValueError, TypeError):
                pass
        for it in items:
            if not isinstance(it, dict):
                continue
            # the host name that was asked for contains our id and the probe's token
            ident = f"{it.get('full-id', '')}.{it.get('unique-id', '')}".lower()
            pos = ident.find(self.cid)
            if pos == -1:
                continue
            start = pos + len(self.cid)
            self.handle(ident[start:start + self.NONCE], it.get("protocol", ""),
                        it.get("remote-address", ""), it.get("raw-request", ""))

    def close(self):
        super().close()
        if getattr(self, "registered", False):
            try:
                self.session.post(self.server + "/deregister",
                                  json={"correlation-id": self.cid, "secret-key": self.secret},
                                  timeout=10)
            except Exception:
                pass                    # the server forgets us by itself after a while
            self.registered = False


# -- self-hosted listener --------------------------------------------------------------
TOKEN_RE = re.compile(r"bbx[a-z0-9]{13}")


def _bind_address(option, text, default_port):
    """Address for a listener, or a message that names the wrong option."""
    text = text.strip()
    if text.isdigit():                          # just a port number
        text = ":" + text
    host, port = split_host_port(text, default_port)
    if not 0 <= port <= 65535 or (":" in text and not re.search(r"\d$|\]$", text)):
        raise ValueError(f"{option}: {text!r} is not ADDRESS:PORT, e.g. 0.0.0.0:{default_port}")
    return host or "0.0.0.0", port


class Listener(OastBase):
    name = "listen"
    poll_every = 1.0

    def __init__(self, listen="0.0.0.0:8099", public=None, dns=None, domain=None, printer=print):
        super().__init__(printer)
        if not public:
            raise ValueError("--oast listen needs --oast-public host[:port] "
                             "(how the target reaches this machine)")
        self.public = re.sub(r"^https?://", "", public.strip(), flags=re.I).rstrip("/")
        self.public_host, self.public_port = split_host_port(self.public, 80)
        self.domain = domain.strip(".").lower() if domain else None
        # Without an own domain nobody asks us for names: only HTTP reaches us.
        self.dns = self.domain is not None
        self._events = []
        self._ev_lock = threading.Lock()
        # -- HTTP listener
        address = _bind_address("--oast-listen", listen, 8099)
        try:
            self.httpd = LocalServer(address, self._handler_class())
        except OSError as exc:
            raise ValueError(f"--oast-listen: cannot listen on {listen}: {exc}") from exc
        # -- optional DNS listener
        self.dns_sock = None
        if dns:
            dns_address = _bind_address("--oast-dns", dns, 53)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(dns_address)
            except OSError as exc:
                sock.close()
                self.httpd.server_close()
                raise ValueError(f"--oast-dns: cannot listen on {dns}: {exc}") from exc
            sock.settimeout(1.0)
            self.dns_sock = sock
            threading.Thread(target=self._dns_loop, args=(sock,), name="oast-dns",
                             daemon=True).start()
        threading.Thread(target=self.httpd.serve_forever, name="oast-http", daemon=True).start()
        printer(f"[oast] listening on {listen} (HTTP)" + (f" and {dns} (DNS)" if dns else "")
                + f"; targets reach it as {self.public}")

    def _handler_class(self):
        """Request handler that notes every request with one of our tokens."""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 30                # the port may be public: silent visitors are cut off

            def _any(self):
                """Every method gets the same answer; only our tokens are remembered."""
                text = f"{self.command} {self.path} {self.headers.get('Host', '')}".lower()
                for tok in set(TOKEN_RE.findall(text)):
                    head = f"{self.command} {self.path}\n" + "".join(
                        f"{k}: {v}\n" for k, v in list(self.headers.items())[:30])
                    outer._push(tok, "http", self.client_address[0], head)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "2")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"ok")

            do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = do_DELETE = do_PATCH = _any

            def log_message(self, format, *args):
                pass                    # no access log on the console

        return Handler

    def _push(self, token, protocol, remote, raw):
        """Called by the listener threads; poll() reports the events later."""
        with self._ev_lock:
            if len(self._events) < 10000:
                self._events.append((token, protocol, remote, raw))

    def owns(self, url) -> bool:
        try:
            u = urlsplit(url)
            port = u.port or (443 if u.scheme in ("https", "wss") else 80)
        except ValueError:
            return False
        host = (u.hostname or "").lower()
        if self.domain and (host == self.domain or host.endswith("." + self.domain)):
            return True
        # (the public address is parsed here again: tests use a bare object)
        phost, pport = split_host_port(self.public, 80)
        return host == phost.lower() and port == pport

    def _new(self):
        """(token, host, URL) of a new probe. Without an own domain the token is in the path."""
        token = "bbx" + _rand(13)
        host = f"{token}.{self.domain}" if self.domain else self.public_host
        return token, host, f"http://{self.public}/{token}"

    def poll(self):
        """Report the callbacks that arrived since the last look."""
        with self._ev_lock:
            events, self._events = self._events, []
        for tok, proto, remote, raw in events:
            self.handle(tok, proto, remote, raw)

    def _dns_loop(self, sock):
        """Answer every question with our public address (if it is an IPv4 one)."""
        try:
            socket.inet_aton(self.public_host)
            public_ip = self.public_host
        except OSError:
            public_ip = None
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(1500)
            except socket.timeout:
                continue
            except ConnectionResetError:        # Windows: an earlier answer bounced
                continue
            except OSError:
                return
            name, qend = _dns_qname(data)
            if name is None:
                continue
            for tok in set(TOKEN_RE.findall(name.lower())):
                self._push(tok, "dns", addr[0], f"query {name}")
            try:
                sock.sendto(_dns_answer(data, qend, public_ip), addr)
            except OSError:
                pass

    def close(self):
        super().close()
        self.poll()                     # do not lose what arrived a moment ago
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        if self.dns_sock is not None:
            try:
                self.dns_sock.close()
            except OSError:
                pass


# -- the little bit of DNS we need -------------------------------------------------------
def _dns_qname(data):
    """(name asked for, position after the question), or (None, 0) for junk."""
    if len(data) < 12:
        return None, 0
    pos, labels = 12, []
    while pos < len(data):
        n = data[pos]                           # each label starts with its length
        if n == 0:
            pos += 1
            break
        if n & 0xC0 or pos + 1 + n > len(data):
            return None, 0
        labels.append(data[pos + 1: pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    if pos + 4 > len(data):
        return None, 0
    return ".".join(labels), pos + 4          # + QTYPE + QCLASS


def _dns_answer(query, qend, ip):
    """A minimal answer: our address for "A" questions, nothing for others."""
    tid = query[:2]
    flags = b"\x84\x00"                        # response, authoritative, no error
    qd = query[12:qend]
    qtype = query[qend - 4: qend - 2]
    if ip and qtype == b"\x00\x01":
        answer = b"\xc0\x0c\x00\x01\x00\x01" + struct.pack(">IH", 60, 4) + socket.inet_aton(ip)
        return tid + flags + struct.pack(">HHHH", 1, 1, 0, 0) + qd + answer
    return tid + flags + struct.pack(">HHHH", 1, 0, 0, 0) + qd


# -- choosing the back end ---------------------------------------------------------------
def make_oast(opts, printer=print):
    """The back end selected with --oast, or None."""
    if opts.oast == "interactsh":
        verify = opts.ca_bundle or True
        return Interactsh(opts.oast_server, opts.oast_token, opts.proxy, verify, printer)
    if opts.oast == "listen":
        return Listener(opts.oast_listen, opts.oast_public, opts.oast_dns, opts.oast_domain,
                        printer)
    return None
