"""A deliberately VULNERABLE web application for testing mini_scanner.

It binds to 127.0.0.1 only and must never be exposed. Every vulnerability is
simulated in-process (no real commands run, no real files are read); the safe
twins (/item_safe, /search_safe) are there to measure false positives.

  python testapp/vulnapp.py --port 8899
  GET /__benchmark.json   ground-truth labels for scan_metrics (this base URL);
                          ?needs=auth,oast,browser,uploads adds the cases that
                          need a login, OAST, the browser or upload testing

Users: alice / alice123 (TOTP secret JBSWY3DPEHPK3PXP), bob / bob123.
"""

# This application deliberately omits protections for testing. Keep it isolated from
# public networks and never give it real credentials or personal data.
import argparse
import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import struct
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler
from typing import Any, cast
from urllib.parse import parse_qs, unquote, urlparse

from simulators import QuietServer, run_shell

# FAKE, publicly known test values (the scanner is supposed to find them): never real
# secrets. JBSWY3DPEHPK3PXP is the standard TOTP example, "secret" is a weak JWT key on
# purpose, and AKIAIOSFODNN7EXAMPLE (below) is AWS's documented example key id.
TOTP_SECRET = "JBSWY3DPEHPK3PXP"
JWT_SECRET = b"secret"
OAUTH_CLIENT = ("scanner", "s3cret")
USERS = {"alice": {"password": "alice123", "email": "alice@corp.example", "totp": True},
         "bob": {"password": "bob123", "email": "bob@corp.example", "totp": False}}
ORDERS = {"1": ("alice", "Order #1 for alice@corp.example: 2x laptop"),
          "2": ("bob", "Order #2 for bob@corp.example: 1x phone")}
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
METADATA = "ami-id\nami-launch-index\ninstance-id\nlocal-ipv4\nplacement/\n"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LOCAL_HOSTS = ("127.0.0.1", "localhost")


# -- small helpers: one-time codes, JSON Web Tokens, database ---------------------------
def totp(secret, t=None):
    """The 6-digit code an authenticator app would show (RFC 6238)."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if t is None else t) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


def b64u(data):
    """URL-safe base64 without padding, as used in tokens; b64u_dec reverses it."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_dec(s):
    """Base64 as tokens write it, without = at the end."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_jwt(sub):
    """A signed login token. VULNERABLE: weak secret and no expiry."""
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64u(json.dumps({"sub": sub, "iat": int(time.time())}).encode())   # no exp (on purpose)
    sig = b64u(hmac.new(JWT_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def check_jwt(token):
    """The user a token belongs to, or None."""
    try:
        h, p, s = token.split(".")
        header = json.loads(b64u_dec(h))
        claims = json.loads(b64u_dec(p))
    except (ValueError, TypeError):
        return None
    if str(header.get("alg", "")).lower() == "none":
        return claims.get("sub")                    # VULNERABLE: unsigned tokens accepted
    good = b64u(hmac.new(JWT_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return claims.get("sub") if hmac.compare_digest(good, s) else None


def db():
    """A fresh in-memory shop database. SLEEP() makes it act like MySQL."""
    con = sqlite3.connect(":memory:")
    con.create_function("SLEEP", 1, lambda n: time.sleep(min(float(n), 10)) or 0)
    con.executescript("CREATE TABLE items(id INTEGER, name TEXT, price REAL);"
                      "INSERT INTO items VALUES (1,'laptop',999.0),(2,'phone',599.0),"
                      "(3,'cable',9.5);")
    return con


def local_fetch(url):
    """Simulated server-side fetch: only real for localhost (OAST tests)."""
    if url.startswith("file:///etc/passwd") or url.startswith("file:/etc/passwd"):
        return PASSWD
    if url.startswith("http://169.254.169.254/latest/meta-data"):
        return METADATA
    if urlparse(url).hostname in LOCAL_HOSTS:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                return r.read(4096).decode("utf-8", "replace")
        except OSError as exc:
            return f"fetch failed: {exc}"
    return "(external fetch simulated)"


def simulate_shell(arg):
    """VULNERABLE: what a real `ping -c 1 <arg>` in a shell would do with an
    injected sleep / curl / nslookup (see simulators.py; nothing is started)."""
    run_shell(f"ping -c 1 {arg}",
              fetch=lambda url: local_fetch(url) if urlparse(url).hostname in LOCAL_HOSTS else "")
    return "PING 127.0.0.1: 3 packets transmitted, 3 received"


# -- state of the running app ---------------------------------------------------------------
class State:
    """Everything the app remembers between requests."""

    def __init__(self, block_after=0, session_ttl=0):
        self.session_ttl = session_ttl          # 0 = sessions never expire
        self.lock = threading.Lock()
        self.sessions: dict[str, dict[str, Any]] = {}   # sid -> {"user":..., "pending":bool}
        self.anon_counter = 1000                # VULNERABLE: guessable session numbers
        self.comments = []                      # (author, text)
        self.uploads = {}                       # file name -> content
        self.requests = 0
        self.block_after = block_after          # 0 = never play a blocking firewall
        self.display_names = {}
        self.oauth_tokens = {}


class VulnServer(QuietServer):
    """The web server together with the state of this app."""
    state: State


# The menu links every page, so a crawler finds all of them from "/".
PAGE = """<!doctype html><html><head><title>{title}</title></head><body>
<nav><a href="/">Home</a> | <a href="/item?id=1">Item</a> | <a href="/item_safe?id=2">Safe item</a>
| <a href="/search?q=test">Search</a> | <a href="/search_safe?q=test">Safe search</a>
| <a href="/hello?name=guest">Hello</a> | <a href="/greet?name=bob">Greet</a>
| <a href="/view?file=about.txt">About</a> | <a href="/go?next=/">Go</a>
| <a href="/setlang?lang=en">Lang</a> | <a href="/fetch?url=https://example.com/">Fetch</a>
| <a href="/ping?host=127.0.0.1">Ping</a> | <a href="/slow?id=1">Slow</a>
| <a href="/webhook?callback=https://example.com/hook">Webhook</a>
| <a href="/comments">Comments</a> | <a href="/upload">Upload</a> | <a href="/dom">DOM</a>
| <a href="/account">Account</a> | <a href="/profile/settings">Settings</a>
| <a href="/login">Login</a>{logout}</nav>
<script src="/js/app.js"></script>
{body}</body></html>"""


class Handler(BaseHTTPRequestHandler):
    """One request: do_GET / do_POST look the path up in the ROUTES tables."""
    server_version = "Apache/2.4.49"
    sys_version = "(Unix)"
    protocol_version = "HTTP/1.1"
    # headers and body are separate writes: without TCP_NODELAY, Nagle + delayed
    # ACK stall every keep-alive response by up to ~200 ms (Windows)
    disable_nagle_algorithm = True
    _body: bytes | None = None          # request body, once it was read

    # -- plumbing ------------------------------------------------------------------
    @property
    def st(self):
        return cast(VulnServer, self.server).state

    def log_message(self, format, *args):
        pass                                    # no access log on the console

    def _cookies(self):
        """The cookies of this request: {name: value}"""
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def session(self):
        """(sid, session) of a completely logged-in user, else (sid, None)."""
        sid = self._cookies().get("sid", "")
        s = self.st.sessions.get(sid)
        if s and not s.get("pending") and self.st.session_ttl:
            with self.st.lock:                    # sessions expire after N uses (re-login test)
                s["uses"] = s.get("uses", 0) + 1
                if s["uses"] > self.st.session_ttl:
                    self.st.sessions.pop(sid, None)
                    s = None
        return (sid, s) if s and not s.get("pending") else (sid, None)

    def user(self) -> str:
        """Name of the logged-in user, "" for visitors."""
        return (self.session()[1] or {}).get("user", "")

    def send(self, code=200, body: str | bytes = "", ctype="text/html; charset=utf-8",
             headers=(), cookies=()):
        """Write a whole response. Values are not checked: this is what makes
        the header-injection holes (/go, /setlang) work."""
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.6.40")
        for k, v in headers:
            self.send_header(k, v)
        cks = self._cookies()
        if "sessionid" not in cks:               # sequential anonymous session (weak)
            with self.st.lock:
                self.st.anon_counter += 1
                n = self.st.anon_counter
            self.send_header("Set-Cookie", f"sessionid={n}; Path=/")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def page(self, title, body, code=200, **kw):
        """An HTML page with the menu around `body`."""
        logout = ' | <a href="/logout">Logout</a>' if self.user() else ""
        who = f"<p>Logged in as {self.user()}</p>" if self.user() else ""
        self.send(code, PAGE.format(title=html.escape(title), body=who + body, logout=logout),
                  **kw)

    def body_bytes(self):
        """The request body, read once. Every POST reads it before answering
        (even a 'please log in' redirect), otherwise the unread bytes would be
        taken as the next request on the keep-alive connection."""
        if self._body is None:
            n = int(self.headers.get("Content-Length") or 0)
            self._body = self.rfile.read(n) if 0 < n <= 2 * 1024 * 1024 else b""
            if n > 2 * 1024 * 1024:
                self.close_connection = True
        return self._body

    def form(self):
        """(fields, raw body) of a posted form."""
        ct = self.headers.get("Content-Type", "")
        raw = self.body_bytes()
        if "multipart/form-data" in ct:
            return self._multipart(raw, ct), raw
        return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"),
                                             keep_blank_values=True).items()}, raw

    @staticmethod
    def _multipart(raw, ct):
        """Fields of an upload form; files become (name, data, type)."""
        m = re.search(r"boundary=\"?([^\";]+)", ct)
        out = {}
        if not m:
            return out
        for part in raw.split(b"--" + m.group(1).encode()):
            head, _, data = part.partition(b"\r\n\r\n")
            name = re.search(rb'name="([^"]*)"', head)
            if not name:
                continue
            fname = re.search(rb'filename="([^"]*)"', head)
            data = data[:-2] if data.endswith(b"\r\n") else data
            key = name.group(1).decode()
            if fname:
                ctype = re.search(rb"Content-Type:\s*([^\r\n]+)", head)
                out[key] = (fname.group(1).decode(), data,
                            ctype.group(1).decode() if ctype else "application/octet-stream")
            else:
                out[key] = data.decode("utf-8", "replace")
        return out

    def blocked(self):
        """Counts the request; acts as a blocking firewall after --block-after."""
        with self.st.lock:
            self.st.requests += 1
            n = self.st.requests
        if self.st.block_after and n > self.st.block_after:
            self.send(403, "<html><title>Attention Required! | Cloudflare</title>"
                           "<body>Sorry, you have been blocked. Cloudflare Ray ID: 1</body></html>")
            return True
        return False

    # -- verbs -----------------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        """VULNERABLE: offers PUT, DELETE and TRACE."""
        if self.blocked():
            return
        self.send(200, "", headers=[("Allow", "GET, POST, PUT, DELETE, TRACE, OPTIONS")])

    def do_TRACE(self):
        """VULNERABLE: repeats the request, including its cookies."""
        if self.blocked():
            return
        echo = f"TRACE {self.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n"
                                                         for k, v in self.headers.items())
        self.send(200, echo, ctype="message/http")

    def do_PUT(self):
        """Announced by OPTIONS, but refused."""
        self._body = None
        self.body_bytes()
        self.send(405, "method not allowed")

    do_DELETE = do_PATCH = do_PUT

    def do_GET(self):
        """Find the page: first the exact path, then the beginning of the path."""
        if self.blocked():
            return
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        route = ROUTES_GET.get(u.path)
        if route is None:
            for prefix, fn in PREFIX_GET:
                if u.path.startswith(prefix):
                    return fn(self, u, q)
            return self.send(404, "<h1>Not found</h1>")
        return route(self, u, q)

    def do_POST(self):
        self._body = None
        self.body_bytes()                  # drain first: see body_bytes
        if self.blocked():
            return
        u = urlparse(self.path)
        route = ROUTES_POST.get(u.path)
        if route is None:
            return self.send(404, "not found")
        return route(self, u)

    # -- pages (u = parsed URL, q = query parameters) ------------------------------------------
    def home(self, u, q):
        self.page("Home", "<h1>Vulnerable test shop</h1><p>For scanner testing only.</p>"
                          '<form action="/search"><input name="q"><button>Go</button></form>')

    def item(self, u, q, safe=False):
        """VULNERABLE: SQL built from the id, errors shown. safe=True is the
        correct twin with a bound parameter."""
        con = db()
        try:
            if safe:
                rows = con.execute("SELECT id, name, price FROM items WHERE id = ?",
                                   (q.get("id", ""),)).fetchall()
            else:
                rows = con.execute(f"SELECT id, name, price FROM items WHERE id = {q.get('id', '')}"
                                   ).fetchall()
        except sqlite3.Error as exc:
            return self.page("Error", f"<p>Database error: sqlite3.OperationalError: "
                                      f"{html.escape(str(exc))}</p>", 500)
        finally:
            con.close()
        body = "".join(f"<li>{r[1]} - ${r[2]}</li>" for r in rows) or "<p>No such item</p>"
        self.page("Item", f"<ul>{body}</ul>")

    def item_safe(self, u, q):
        """SAFE: the same page as /item, with a safe query."""
        self.item(u, q, safe=True)

    def slow(self, u, q):
        """VULNERABLE: the same mistake inside quotes, without error messages."""
        con = db()
        try:
            rows = con.execute(f"SELECT name FROM items WHERE id = '{q.get('id', '')}'").fetchall()
        except sqlite3.Error:
            rows = []
        finally:
            con.close()
        self.page("Lookup", "<p>found</p>" + "<p>" + "x" * 300 + "</p>" if rows
                  else "<p>not found</p>")

    def search(self, u, q):                       # VULNERABLE: printed without encoding
        self.page("Search", f"<p>Results for: {q.get('q', '')}</p>")

    def search_safe(self, u, q):
        """SAFE: repeats the text, but encodes it."""
        self.page("Search", f"<p>Results for: {html.escape(q.get('q', ''))}</p>")

    def hello(self, u, q):                        # VULNERABLE: the quote is not encoded
        v = q.get("name", "").replace("<", "&lt;").replace(">", "&gt;")
        self.page("Hello", f'<form><input name="name" value="{v}"></form>')

    def greet(self, u, q):
        """VULNERABLE: acts like a template engine that calculates {{7*7}}."""
        name = html.escape(q.get("name", ""))
        name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
                      lambda m: str(int(m.group(1)) * int(m.group(2))), name)
        self.page("Greet", f"<p>Hello {name}</p>")

    def view(self, u, q):                         # VULNERABLE: path traversal
        f = q.get("file", "")
        if "passwd" in f and (".." in f or f.startswith("/")):
            return self.send(200, PASSWD, ctype="text/plain")
        if f == "about.txt":
            return self.send(200, "We sell things.", ctype="text/plain")
        self.page("View", "<p>file not found</p>", 404)

    def go(self, u, q):                           # VULNERABLE: open redirect, line breaks
        self.send(302, "", headers=[("Location", q.get("next", "/"))])

    def setlang(self, u, q):                      # VULNERABLE: line breaks in a cookie
        self.send(200, "<p>language saved</p>", cookies=[f"lang={q.get('lang', 'en')}"])

    def fetch(self, u, q):                        # VULNERABLE: SSRF, result shown
        url = q.get("url", "")
        self.send(200, f"<pre>{html.escape(local_fetch(url))}</pre>")

    def webhook(self, u, q):
        url = q.get("callback", "")
        if url:                                   # BLIND SSRF: fetched later, result never shown
            threading.Thread(target=local_fetch, args=(url,), daemon=True).start()
        self.page("Webhook", "<p>queued</p>")

    def ping(self, u, q):                         # VULNERABLE: command injection
        self.page("Ping", f"<pre>{html.escape(simulate_shell(q.get('host', '')))}</pre>")

    def robots(self, u, q):
        """Names a hidden folder and the sitemap; the crawler reads both."""
        self.send(200, "User-agent: *\nDisallow: /admin/\nSitemap: /sitemap.xml\n",
                  ctype="text/plain")

    def sitemap(self, u, q):
        """A list of pages, as many sites offer it to search engines."""
        host = self.headers.get("Host")
        self.send(200, f'<?xml version="1.0"?><urlset><url><loc>http://{host}/item?id=2</loc>'
                       f'</url><url><loc>http://{host}/api/items</loc></url></urlset>',
                  ctype="application/xml")

    def admin(self, u, q):
        """Exists, but nobody may open it."""
        self.send(403, "<h1>Forbidden</h1>")

    def appjs(self, u, q):
        """A script with three addresses that appear in no link."""
        self.send(200, "fetch('/api/items?q=lap').then(r => r.json());\n"
                       "fetch('/api/me', {credentials: 'include'});\n"
                       "var ws = new WebSocket('ws://' + location.host + '/ws');\n",
                  ctype="application/javascript")

    # files that should not be on a web server
    def git_config(self, u, q):
        self.send(200, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
                       "[remote \"origin\"]\n\turl = https://example.invalid/shop.git\n",
                  ctype="text/plain")

    def dotenv(self, u, q):
        """VULNERABLE: a settings file with (invented) passwords that anybody can open."""
        self.send(200, "APP_ENV=production\nDB_PASSWORD=Sup3rS3cret!\n"
                       "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", ctype="text/plain")

    def dom(self, u, q):                          # VULNERABLE: only visible in a browser
        self.page("DOM", '<div id="out"></div><script>var h = decodeURIComponent('
                         'location.hash.slice(1)); document.getElementById("out").innerHTML = '
                         '"Section: " + h;</script>')

    # comments (stored XSS, no CSRF token)
    def comments(self, u, q):
        items = "".join(f"<li><b>{c[0]}</b>: {c[1]}</li>" for c in self.st.comments[-50:])
        self.page("Comments", f"<ul>{items}</ul><form method=POST action=/comments>"
                              f'<input name="author"><textarea name="text"></textarea>'
                              f"<button>Post</button></form>")

    def comments_post(self, u):
        """VULNERABLE: stores the comment as it is; /comments shows it."""
        f, _ = self.form()
        with self.st.lock:
            if len(self.st.comments) < 2000:
                self.st.comments.append((f.get("author", ""), f.get("text", "")))
        self.send(303, "", headers=[("Location", "/comments")])

    # login with CSRF token + TOTP second step
    def login(self, u, q):
        token = secrets.token_hex(16)
        with self.st.lock:
            self.st.sessions["csrf:" + token] = {"pending": True}
        self.page("Login", f'<form method="POST" action="/login"><input type="hidden" '
                           f'name="csrf_token" value="{token}"><input name="username">'
                           f'<input type="password" name="password"><button>Login</button></form>')

    def login_post(self, u):
        """User name and password, protected by a token. Alice also needs a one-time code."""
        f, _ = self.form()
        if ("csrf:" + f.get("csrf_token", "")) not in self.st.sessions:
            return self.page("Login", "<p>Invalid CSRF token</p>", 403)
        user = USERS.get(f.get("username", ""))
        if not user or user["password"] != f.get("password"):
            return self.page("Login", "<p>Bad credentials</p>", 401)
        sid = secrets.token_hex(16)
        pending = user["totp"]
        with self.st.lock:
            self.st.sessions[sid] = {"user": f["username"], "pending": pending}
        if pending:
            return self.send(303, "", headers=[("Location", "/login/otp")],
                             cookies=[f"sid={sid}; Path=/"])
        self.send(303, "", headers=[("Location", "/account")], cookies=[f"sid={sid}; Path=/"])

    def otp(self, u, q):
        """The form for the one-time code."""
        self.page("Two-step", '<form method="POST" action="/login/otp"><input name="otp_code">'
                              '<button>Verify</button></form>')

    def otp_post(self, u):
        """Accepts the current code and the one before it."""
        f, _ = self.form()
        sid = self._cookies().get("sid", "")
        s = self.st.sessions.get(sid)
        if not s or f.get("otp_code") not in (totp(TOTP_SECRET), totp(TOTP_SECRET,
                                                                       time.time() - 30)):
            return self.page("Two-step", "<p>Wrong code</p>", 401)
        s["pending"] = False
        self.send(303, "", headers=[("Location", "/account")])

    def logout(self, u, q):
        """Ends the session. The scanner must never open this page."""
        sid = self._cookies().get("sid", "")
        with self.st.lock:
            self.st.sessions.pop(sid, None)
        self.send(303, "", headers=[("Location", "/")], cookies=["sid=; Path=/; Max-Age=0"])

    def need_login(self):
        """Send visitors without a session to the login page. True when that happened."""
        if not self.user():
            self.send(302, "", headers=[("Location", "/login")])
            return True
        return False

    def account(self, u, q):
        """The start page of a user, with links to the user's own orders."""
        if self.need_login():
            return
        me = USERS[self.user()]
        mine = [k for k, (owner, _) in ORDERS.items() if owner == self.user()]
        links = "".join(f'<li><a href="/account/orders?order_id={k}">Order {k}</a></li>'
                        for k in mine)
        self.page("Account", f"<p>E-mail: {me['email']}</p><ul>{links}</ul>")

    def orders(self, u, q):
        if self.need_login():
            return
        order = ORDERS.get(q.get("order_id", ""))
        if not order:
            return self.page("Order", "<p>No such order</p>", 404)
        self.page("Order", f"<p>{order[1]}</p>")          # VULNERABLE: no owner check

    def settings(self, u, q):
        """A form without a token, showing the name that was saved before."""
        if self.need_login():
            return
        name = self.st.display_names.get(self.user(), self.user())
        self.page("Settings", f'<p>Display name: {html.escape(name)}</p><form method="POST" '
                              f'action="/profile/settings"><input name="display_name">'
                              f"<button>Save</button></form>")

    def settings_post(self, u):
        if self.need_login():
            return
        f, _ = self.form()
        self.st.display_names[self.user()] = f.get("display_name", "")[:100]
        self.page("Settings", "<p>Saved.</p>")             # VULNERABLE: no CSRF protection

    # uploads (stored, served inline; .php "executes")
    def upload(self, u, q):
        self.page("Upload", '<form method="POST" action="/upload" enctype="multipart/form-data">'
                            '<input type="file" name="file"><input name="title">'
                            '<button>Upload</button></form>')

    def upload_post(self, u):
        """VULNERABLE: accepts every type of file and keeps its name."""
        f, _ = self.form()
        item = f.get("file")
        if not isinstance(item, tuple):
            return self.page("Upload", "<p>no file</p>", 400)
        name = re.sub(r"[^A-Za-z0-9._-]", "_", item[0])[:80]
        with self.st.lock:
            if len(self.st.uploads) < 200:
                self.st.uploads[name] = item[1][:100000]
        self.page("Upload", f'<p>Uploaded: <a href="/uploads/{name}">{name}</a></p>')

    def uploads(self, u, q):
        """VULNERABLE: "runs" PHP files (it calculates 7*7) and shows HTML and SVG as pages."""
        name = u.path.rsplit("/", 1)[-1]
        data = self.st.uploads.get(name)
        if data is None:
            return self.send(404, "not found")
        if ".php" in name:
            m = re.search(rb"echo '(bbscan-\w+-)'\.\(7\*7\)", data)
            return self.send(200, (m.group(1).decode() + "49") if m else "", ctype="text/html")
        ctype = {"html": "text/html", "svg": "image/svg+xml"}.get(name.rsplit(".", 1)[-1],
                                                                 "application/octet-stream")
        self.send(200, data, ctype=ctype)

    # JSON API + OpenAPI
    def api_items(self, u, q):
        con = db()
        try:
            rows = con.execute("SELECT id, name FROM items WHERE name LIKE ?",
                               (f"%{q.get('q', '')}%",)).fetchall()
        finally:
            con.close()
        self.send(200, json.dumps([{"id": r[0], "name": r[1]} for r in rows]),
                  ctype="application/json")

    def api_item(self, u, q):                     # VULNERABLE: SQL in the path
        ident = unquote(u.path.rsplit("/", 1)[-1])
        con = db()
        try:
            rows = con.execute(f"SELECT id, name FROM items WHERE id = {ident}").fetchall()
        except sqlite3.Error as exc:
            return self.send(500, json.dumps({"error": f"sqlite3.OperationalError: {exc}"}),
                             ctype="application/json")
        finally:
            con.close()
        self.send(200 if rows else 404, json.dumps(rows), ctype="application/json")

    def api_items_post(self, u):
        """VULNERABLE: SQL in a JSON field; also accepts XML (content switch)."""
        ct = self.headers.get("Content-Type", "")
        raw = self.body_bytes().decode("utf-8", "replace")
        if "xml" in ct:
            return self.send(200, json.dumps({"received": xml_text(raw)}),
                             ctype="application/json")
        try:
            name = json.loads(raw).get("name", "")
        except (ValueError, AttributeError):
            return self.send(400, json.dumps({"error": "bad json"}), ctype="application/json")
        con = db()
        try:
            rows = con.execute(f"SELECT id FROM items WHERE name = '{name}'").fetchall()
        except sqlite3.Error as exc:
            return self.send(500, json.dumps({"error": f"sqlite3.OperationalError: {exc}"}),
                             ctype="application/json")
        finally:
            con.close()
        self.send(200, json.dumps({"matches": len(rows)}), ctype="application/json")

    def api_xml(self, u):                         # VULNERABLE: XML entities
        raw = self.body_bytes().decode("utf-8", "replace")
        self.send(200, f"<result>{html.escape(xml_text(raw))}</result>",
                  ctype="application/xml")

    def openapi(self, u, q):
        """API description that the scanner discovers by itself."""
        spec = {"openapi": "3.0.3", "info": {"title": "Shop API", "version": "1"},
                "servers": [{"url": "/"}], "paths": {
                    "/api/items": {"get": {"parameters": [{"name": "q", "in": "query",
                                                           "schema": {"type": "string"}}]},
                                   "post": {"requestBody": {"content": {"application/json": {
                                       "schema": {"type": "object", "properties": {
                                           "name": {"type": "string", "example": "laptop"}}}}}}}},
                    "/api/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path",
                                                                "required": True,
                                                                "schema": {"type": "integer"}}]}},
                    "/api/xml": {"post": {"requestBody": {"content": {"application/xml": {
                        "schema": {"type": "object", "properties": {
                            "note": {"type": "string", "example": "hello"}}}}}}}}}}
        self.send(200, json.dumps(spec), ctype="application/json")

    def api_me(self, u, q):                       # VULNERABLE: CORS for any origin
        origin = self.headers.get("Origin")
        hdrs = [("Access-Control-Allow-Origin", origin),
                ("Access-Control-Allow-Credentials", "true")] if origin else []
        self.send(200, json.dumps({"user": self.user() or None}), ctype="application/json", headers=hdrs)

    def jwt_login(self, u, q):
        """VULNERABLE: a token for whoever is named in the address."""
        self.send(200, json.dumps({"token": make_jwt(q.get("user", "alice"))}),
                  ctype="application/json")

    def jwt_me(self, u, q):
        """Private data for the owner of the token. VULNERABLE: accepts unsigned tokens."""
        auth = self.headers.get("Authorization", "")
        sub = check_jwt(auth[7:]) if auth.startswith("Bearer ") else None
        if not sub:
            return self.send(401, json.dumps({"error": "unauthorized"}), ctype="application/json")
        self.send(200, json.dumps({"user": sub, "email": USERS.get(sub, {}).get("email"),
                                   "orders": [k for k, v in ORDERS.items() if v[0] == sub]}),
                  ctype="application/json")

    def oauth_token(self, u):
        """OAuth2 client-credentials login for API clients."""
        f, _ = self.form()
        if (f.get("client_id"), f.get("client_secret")) != OAUTH_CLIENT:
            return self.send(401, json.dumps({"error": "invalid_client"}),
                             ctype="application/json")
        tok = secrets.token_hex(16)
        self.st.oauth_tokens[tok] = time.time() + 3600
        self.send(200, json.dumps({"access_token": tok, "token_type": "Bearer",
                                   "expires_in": 3600}), ctype="application/json")

    def api_secure(self, u, q):
        """Needs a token from the OAuth login (oauth_token)."""
        tok = self.headers.get("Authorization", "")[7:]
        if self.st.oauth_tokens.get(tok, 0) < time.time():
            return self.send(401, json.dumps({"error": "unauthorized"}), ctype="application/json")
        self.send(200, json.dumps({"secret_data": "only for API clients"}),
                  ctype="application/json")

    def benchmark(self, u, q):
        """The ground truth as a labels file for --benchmark."""
        needs = [n for n in q.get("needs", "").split(",") if n]
        self.send(200, json.dumps(benchmark_for(f"http://{self.headers.get('Host')}", needs)),
                  ctype="application/json")

    # WebSocket echo (needs the login cookie, accepts ANY Origin: CSWSH)
    def ws(self, u, q):
        if self.headers.get("Upgrade", "").lower() != "websocket":
            return self.send(400, "websocket only")
        if not self.user():
            return self.send(403, "login required")
        # -- handshake
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.connection.settimeout(15)
        # -- read frames (length, mask, data) and echo every text message
        try:
            while True:
                head = self.rfile.read(2)
                if len(head) < 2:
                    break
                opcode, n = head[0] & 0x0F, head[1] & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self.rfile.read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self.rfile.read(8))[0]
                mask = self.rfile.read(4) if head[1] & 0x80 else b"\0\0\0\0"
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n)))
                if opcode == 8:
                    self.wfile.write(b"\x88\x00")
                    break
                if opcode == 1:
                    msg = data.decode("utf-8", "replace")
                    reply = json.dumps({"echo": msg}, ensure_ascii=False).replace("\\\"", "\"")
                    out = reply.encode("utf-8")
                    hdr = bytes([0x81, len(out)]) if len(out) < 126 else \
                        bytes([0x81, 126]) + struct.pack(">H", len(out))
                    self.wfile.write(hdr + out)
                    self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True


def xml_text(raw):
    """A vulnerable 'XML parser': expands internal and external entities."""
    ents = dict(re.findall(r'<!ENTITY\s+(\w+)\s+"([^"]*)"\s*>', raw))
    for name, uri in re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', raw):
        ents[name] = local_fetch(uri)
    for name, uri in re.findall(r'<!ENTITY\s+%\s*(\w+)\s+SYSTEM\s+"([^"]+)"\s*>', raw):
        local_fetch(uri)                                  # parameter entity: fetched (OOB)
    body = re.sub(r"<!DOCTYPE[\s\S]*?\]>", "", raw)
    body = re.sub(r"&(\w+);", lambda m: ents.get(m.group(1), m.group(0)), body)
    texts = re.findall(r">([^<>]+)<", body)
    return " ".join(t.strip() for t in texts if t.strip())


# -- which path belongs to which page -----------------------------------------------------
ROUTES_GET = {
    "/": Handler.home, "/item": Handler.item, "/item_safe": Handler.item_safe,
    "/slow": Handler.slow, "/search": Handler.search, "/search_safe": Handler.search_safe,
    "/hello": Handler.hello, "/greet": Handler.greet, "/view": Handler.view, "/go": Handler.go,
    "/setlang": Handler.setlang, "/fetch": Handler.fetch, "/ping": Handler.ping,
    "/webhook": Handler.webhook,
    "/robots.txt": Handler.robots, "/sitemap.xml": Handler.sitemap, "/js/app.js": Handler.appjs,
    "/.git/config": Handler.git_config, "/.env": Handler.dotenv, "/dom": Handler.dom,
    "/comments": Handler.comments, "/login": Handler.login, "/login/otp": Handler.otp,
    "/logout": Handler.logout, "/account": Handler.account, "/account/orders": Handler.orders,
    "/profile/settings": Handler.settings, "/upload": Handler.upload,
    "/api/items": Handler.api_items, "/openapi.json": Handler.openapi, "/api/me": Handler.api_me,
    "/jwt/login": Handler.jwt_login, "/jwt/me": Handler.jwt_me, "/api/secure": Handler.api_secure,
    "/__benchmark.json": Handler.benchmark, "/ws": Handler.ws,
}
PREFIX_GET = [("/uploads/", Handler.uploads), ("/api/items/", Handler.api_item),
              ("/admin", Handler.admin)]
ROUTES_POST = {
    "/comments": Handler.comments_post, "/login": Handler.login_post,
    "/login/otp": Handler.otp_post, "/profile/settings": Handler.settings_post,
    "/upload": Handler.upload_post, "/api/items": Handler.api_items_post,
    "/api/xml": Handler.api_xml, "/oauth/token": Handler.oauth_token,
}
# Ground truth for scan_metrics: (location, method, path, param, type, vulnerable)
BENCH = [
    # vulnerable
    ("param", "GET", "/item", "id", "sqli", True),
    ("param", "GET", "/slow", "id", "sqli", True),
    ("path", "GET", "/api/items/1", "seg3", "sqli", True),
    ("json", "POST", "/api/items", "name", "sqli", True),
    ("param", "GET", "/search", "q", "xss", True),
    ("param", "GET", "/hello", "name", "xss", True),
    ("param", "POST", "/comments", "text", "xss-stored", True),
    ("param", "POST", "/comments", "author", "xss-stored", True),
    ("param", "GET", "/greet", "name", "ssti", True),
    ("param", "GET", "/view", "file", "lfi", True),
    ("param", "GET", "/go", "next", "open-redirect", True),
    ("param", "GET", "/go", "next", "crlf", True),
    ("param", "GET", "/setlang", "lang", "crlf", True),
    ("param", "GET", "/fetch", "url", "ssrf", True),
    ("param", "GET", "/ping", "host", "cmdi", True),
    ("param", "GET", "/webhook", "callback", "ssrf", True, "oast"),   # blind
    ("xml", "POST", "/api/xml", "node0", "xxe", True),
    ("json", "POST", "/api/items", "name", "xxe", True),
    ("site", "-", "/.env", "-", "exposure", True),
    ("site", "-", "/.git/config", "-", "exposure", True),
    ("site", "-", "/api/me", "-", "cors", True),
    ("site", "-", "/", "-", "weak-token", True),
    ("site", "-", "/", "-", "xst", True),
    ("site", "-", "/account/orders?order_id=1", "-", "idor", True, "auth"),
    ("site", "-", "/comments", "-", "csrf", True, "auth"),
    ("site", "-", "/profile/settings", "-", "csrf", True, "auth"),
    ("site", "-", "/upload", "-", "csrf", True, "auth"),
    ("site", "-", "/upload", "-", "upload", True, "uploads"),
    ("site", "-", "/dom", "-", "xss-dom", True, "browser"),
    # safe twins and safe parameters (false-positive traps)
    ("param", "GET", "/item_safe", "id", "sqli", False),
    ("param", "GET", "/item_safe", "id", "xss", False),
    ("param", "GET", "/search_safe", "q", "xss", False),
    ("param", "GET", "/search_safe", "q", "sqli", False),
    ("param", "GET", "/api/items", "q", "sqli", False),
    ("param", "GET", "/greet", "name", "xss", False),
    ("param", "GET", "/greet", "name", "sqli", False),
    ("param", "GET", "/hello", "name", "sqli", False),
    ("param", "GET", "/view", "file", "sqli", False),
    ("param", "GET", "/fetch", "url", "sqli", False),
    ("param", "GET", "/ping", "host", "sqli", False),
    ("param", "GET", "/setlang", "lang", "xss", False),
    ("site", "-", "/", "-", "cors", False),
    ("site", "-", "/", "-", "host-header", False),
    ("param", "GET", "/go", "next", "ssrf", False, "oast"),     # open redirect, not SSRF
    ("site", "-", "/login", "-", "session-fixation", False, "auth"),
    ("site", "-", "/login", "-", "csrf", False, "auth"),
]
# CWE and OWASP category expected for each type.
TAXONOMY = {"sqli": ("CWE-89", "A03"), "xss": ("CWE-79", "A03"), "xss-stored": ("CWE-79", "A03"),
            "ssti": ("CWE-1336", "A03"), "lfi": ("CWE-22", "A01"),
            "open-redirect": ("CWE-601", "A01"), "crlf": ("CWE-113", "A03"),
            "ssrf": ("CWE-918", "A10"), "cmdi": ("CWE-78", "A03"), "xxe": ("CWE-611", "A05"),
            "exposure": ("CWE-538", "A05"), "cors": ("CWE-942", "A05"),
            "weak-token": ("CWE-330", "A07"), "xst": ("CWE-693", "A05"),
            "idor": ("CWE-639", "A01"), "csrf": ("CWE-352", "A01"),
            "upload": ("CWE-434", "A04"), "xss-dom": ("CWE-79", "A03")}
# Every injection point a crawler should discover.
SURFACE = [("param", "GET", p, n) for p, n in (
    ("/item", "id"), ("/item_safe", "id"), ("/slow", "id"), ("/search", "q"),
    ("/search_safe", "q"), ("/hello", "name"), ("/greet", "name"), ("/view", "file"),
    ("/go", "next"), ("/setlang", "lang"), ("/fetch", "url"), ("/ping", "host"),
    ("/webhook", "callback"),
    ("/api/items", "q"))] + [
    ("param", "POST", "/comments", "author"), ("param", "POST", "/comments", "text"),
    ("json", "POST", "/api/items", "name"), ("path", "GET", "/api/items/1", "seg3"),
    ("xml", "POST", "/api/xml", "node0")]


def benchmark_for(base, needs=()):
    """Labels for a scan that has the capabilities in `needs` (auth, oast,
    browser, uploads): cases that need something else are left out."""
    cases = []
    for loc, method, path, param, ftype, vuln, *need in BENCH:
        if need and need[0] not in needs:
            continue
        case = {"location": loc, "method": method, "url": base + path, "param": param,
                "type": ftype, "vulnerable": vuln}
        if vuln:
            case["cwe"], case["owasp"] = TAXONOMY[ftype]
        cases.append(case)
    surface = [{"location": loc, "method": m, "url": base + p, "param": n}
               for loc, m, p, n in SURFACE]
    return {"cases": cases, "surface": surface,
            "auth": {"login": True, "session": True, "mfa": True, "multi_step": True}}


def serve(port=8899, block_after=0, host="127.0.0.1", session_ttl=0):
    """Create the server (port 0 = any free one); the caller runs serve_forever()."""
    httpd = VulnServer((host, port), Handler)
    httpd.state = State(block_after, session_ttl)
    return httpd


def main():
    """Run the site by itself: python testapp/vulnapp.py"""
    ap = argparse.ArgumentParser(description="Deliberately vulnerable app (localhost only)")
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--block-after", type=int, default=0,
                    help="Answer 403 (WAF page) to every request after N requests")
    ap.add_argument("--session-ttl", type=int, default=0,
                    help="Log users out after N requests per session (tests re-login)")
    a = ap.parse_args()
    httpd = serve(a.port, a.block_after, session_ttl=a.session_ttl)
    print(f"vulnapp on http://127.0.0.1:{a.port}/ (testing only)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
