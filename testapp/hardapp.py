"""A second deliberately VULNERABLE app: the hard cases, and traps that are safe.

vulnapp.py answers "does the scanner find textbook holes?". This one asks two
harder questions and has the correct answer for every page:

* /v/...  real holes that are easy to miss: no error message, an unusual place
          in the page, a filter that can be passed, a page that changes on
          every visit
* /s/...  safe pages that look suspicious: random delays, rotating content,
          "no results for ...", documentation that shows a password file

    python testapp/hardapp.py --port 8898      # then scan http://127.0.0.1:8898/

The scan is scored with score(): every labelled hole must be found, and any
other attack finding counts as a false alarm. Localhost only; nothing real is
executed (see simulators.py).
"""

# This application deliberately omits protections for testing. Keep it isolated from
# public networks and never give it real credentials or personal data.
import argparse
import base64
import html
import itertools
import json
import posixpath
import random
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler
from typing import cast
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

from simulators import QuietServer, run_shell, sql_delay

# Finding types that claim a real hole. Informational types are not scored.
ATTACK_TYPES = {"sqli", "xss", "xss-stored", "cmdi", "ssti", "lfi", "crlf", "open-redirect",
                "ssrf", "xxe", "rce", "secret", "misconfig", "host-header", "cors"}
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
TRACKING_ID = "x7KQ2mWz"
# Built from two halves so that secret scanners do not trip over this file.
FAKE_STRIPE_KEY = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"

PAGES = {}              # path -> (function, parameter name)
LINKS = []              # links of the start page
HOLES = {("/", "TrackingId", "sqli"), ("/js/bundle.js", "-", "secret"),
         ("/hidden/deep", "ref", "xss")}


def page(path, param, value, hole=None):
    """Decorator: the function serves `path`. `hole` is the finding type that
    is really there; without it the page is a trap and must stay silent."""
    def wrap(fn):
        """Note the page, the link to it and whether it has a hole."""
        PAGES[path] = (fn, param)
        LINKS.append((path, param, value))
        if hole:
            HOLES.add((path, param, hole))
        return fn
    return wrap


def esc(v):
    """Correct HTML encoding: safe in text and in quoted attributes."""
    return html.escape(v, quote=True)


# -- a tiny shop database --------------------------------------------------------------------------
SCHEMA = """CREATE TABLE goods(id INTEGER, name TEXT, category TEXT, price REAL, released INTEGER);
INSERT INTO goods VALUES (1,'laptop','Tech',999.0,1),(2,'phone','Tech',599.0,1),
(3,'mug','Gifts',9.5,1),(4,'balloon','Gifts',1.5,1),(5,'secret prototype','Gifts',0,0);
CREATE TABLE tracking(id TEXT); INSERT INTO tracking VALUES ('%s');""" % TRACKING_ID
DB_ERRORS = (sqlite3.Error, sqlite3.Warning, ValueError)


def query(sql, args=()):
    """Rows from a fresh database; raises DB_ERRORS like a real driver."""
    con = sqlite3.connect(":memory:")
    try:
        con.executescript(SCHEMA)
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def quiet_query(sql, args=()):
    """The usual production setup: errors are swallowed, the list is empty."""
    try:
        return query(sql, args)
    except DB_ERRORS:
        return []


def goods(rows):
    """The rows of a query as a list."""
    return "<ul>" + "".join(f"<li>{esc(str(r[0]))}</li>" for r in rows) + "</ul>" \
        if rows else "<p>Nothing here.</p>"


# -- HOLES: SQL injection --------------------------------------------------------------------------
@page("/v/sql-pg-error", "id", "2", "sqli")
def sql_pg_error(app, v):
    """The error text of PostgreSQL behind a JDBC pool, not of MySQL."""
    sql = f"SELECT name FROM goods WHERE id = {v}"
    try:
        return goods(query(sql))
    except DB_ERRORS:
        at = max(sql.find("'"), 0)
        return 500, (f"<h1>Internal Server Error</h1><p>Unterminated string literal started at "
                     f"position {at} in SQL {esc(sql)}. Expected  char</p>")


@page("/v/sql-blind", "category", "Gifts", "sqli")
def sql_blind(app, v):
    """Inside quotes and brackets, and no error is ever shown."""
    return goods(quiet_query(
        f"SELECT name FROM goods WHERE (category = '{v}') AND released = 1"))


@page("/v/sql-dynamic", "id", "3", "sqli")
def sql_dynamic(app, v):
    """The page changes on every visit; only one line depends on the query."""
    rows = quiet_query(f"SELECT name FROM goods WHERE id = {v}")
    return (f'<input type="hidden" name="csrf" value="{secrets.token_hex(16)}">'
            f"<p>Server time {time.time():.3f}</p><h2>Stock</h2>"
            f"<p>{'In stock' if rows else 'Sold out'}</p><p>Ask us anything.</p>")


@page("/v/sql-echo", "q", "phone", "sqli")
def sql_echo(app, v):
    """The page repeats the search text the way PHP encodes it."""
    rows = quiet_query(f"SELECT name FROM goods WHERE name = '{v}'")
    shown = esc(v).replace("&#x27;", "&#039;")
    return f"<h2>{len(rows)} results for &quot;{shown}&quot;</h2>{goods(rows)}"


@page("/v/sql-like", "name", "pho", "sqli")
def sql_like(app, v):
    """The value stands between two % signs."""
    return goods(quiet_query(f"SELECT name FROM goods WHERE name LIKE '%{v}%'"))


@page("/v/sql-order", "sort", "name", "sqli")
def sql_order(app, v):
    """ORDER BY cannot be a bound parameter, so it is often glued in."""
    return goods(quiet_query(f"SELECT name FROM goods WHERE released = 1 ORDER BY {v}"))


# Nothing on these pages ever changes: only the answer time gives them away.
@page("/v/time-mysql", "id", "7", "sqli")
def time_mysql(app, v):
    sql_delay(f"UPDATE stats SET hits = hits + 1 WHERE id = {v}", "mysql")
    return "<p>Thank you.</p>"


@page("/v/time-postgresql", "code", "abc", "sqli")
def time_postgresql(app, v):
    """Nothing is shown. The value stands in quotes."""
    sql_delay(f"INSERT INTO log(code) VALUES ('{v}')", "postgresql")
    return "<p>Thank you.</p>"


@page("/v/time-mssql", "id", "7", "sqli")
def time_mssql(app, v):
    """Nothing is shown. The value is a number."""
    sql_delay(f"SELECT * FROM visits WHERE id = {v}", "mssql")
    return "<p>Thank you.</p>"


@page("/v/time-oracle", "code", "abc", "sqli")
def time_oracle(app, v):
    """Nothing is shown. The value stands in quotes."""
    sql_delay(f"SELECT * FROM visits WHERE code = '{v}'", "oracle")
    return "<p>Thank you.</p>"


# -- HOLES: commands -------------------------------------------------------------------------------
@page("/v/cmd-single", "host", "127.0.0.1", "cmdi")
def cmd_single(app, v):
    run_shell(f"ping -c 1 '{v}'")
    return "<p>Host checked.</p>"


@page("/v/cmd-double", "host", "127.0.0.1", "cmdi")
def cmd_double(app, v):
    """The value stands between double quotes in the command line."""
    run_shell(f'ping -c 1 "{v}"')
    return "<p>Host checked.</p>"


@page("/v/cmd-filter", "ip", "127.0.0.1", "cmdi")
def cmd_filter(app, v):
    """Somebody removed ; and & and thought that was enough."""
    run_shell("ping -c 1 " + v.replace(";", "").replace("&", ""))
    return "<p>Host checked.</p>"


# -- HOLES: files ----------------------------------------------------------------------------------
ROOT = "/var/www/html"
FILES = {"/etc/passwd": PASSWD, f"{ROOT}/docs/readme.txt": "Read me first.",
         f"{ROOT}/home.txt": "Welcome to the shop.", f"{ROOT}/home.php":
         "<?php $db = new PDO($dsn, 'shop', getenv('DB_PASS')); echo render('home'); ?>"}


def read_file(path):
    """open(ROOT + path) on a make-believe disk."""
    text = FILES.get(posixpath.normpath(posixpath.join(ROOT, path)))
    return f"<pre>{esc(text)}</pre>" if text else (404, "<p>This document does not exist.</p>")


@page("/v/file-prefix", "file", "docs/readme.txt", "lfi")
def file_prefix(app, v):
    """Only the beginning of the path is checked."""
    return read_file(v) if v.startswith("docs/") else (400, "<p>Only documents.</p>")


@page("/v/file-ending", "page", "home.txt", "lfi")
def file_ending(app, v):
    """The ending is checked, but a NUL character cuts the name there."""
    return read_file(v.split("\0")[0]) if v.endswith(".txt") else (400, "<p>Only texts.</p>")


@page("/v/file-stripped", "file", "home.txt", "lfi")
def file_stripped(app, v):
    """../ is removed once: ....// becomes ../"""
    return read_file(v.replace("../", ""))


@page("/v/file-twice", "file", "home.txt", "lfi")
def file_twice(app, v):
    """Checked first, decoded a second time afterwards."""
    return (400, "<p>No.</p>") if "../" in v or v.startswith("/") else read_file(unquote(v))


@page("/v/file-include", "page", "home", "lfi")
def file_include(app, v):
    """include($_GET['page'] . '.php'): PHP can print its own source."""
    m = re.fullmatch(r"php://filter/convert\.base64-encode/resource=([\w./-]+)", v)
    source = FILES.get(posixpath.normpath(posixpath.join(ROOT, (m[1] if m else v) + ".php")))
    if source is None:
        return 500, "<p>Page is not available.</p>"
    return base64.b64encode(source.encode()).decode() if m else "<p>Welcome to the shop.</p>"


# -- HOLES: redirects ------------------------------------------------------------------------------
def redirect(where):
    return 302, "", {"Location": where}


@page("/v/redirect-slash", "next", "/home", "open-redirect")
def redirect_slash(app, v):
    """"Must start with one slash": browsers read /\\ like //."""
    return redirect(v if v.startswith("/") and not v.startswith("//") else "/home")


@page("/v/redirect-prefix", "to", "{base}/home", "open-redirect")
def redirect_prefix(app, v):
    """Our own host as a mere prefix also fits 127.0.0.1.evil.example."""
    return redirect(v if re.match(r"https?://127\.0\.0\.1", v) else "/home")


@page("/v/redirect-odd", "u", "/home", "open-redirect")
def redirect_odd(app, v):
    """The parameter name gives nothing away."""
    return redirect(v)


@page("/v/redirect-meta", "goto", "/home", "open-redirect")
def redirect_meta(app, v):
    """The redirect is a tag in the page, not a header."""
    return f'<meta http-equiv="refresh" content="0; url={esc(v)}"><p>One moment ...</p>'


# -- HOLES: script in the page ---------------------------------------------------------------------
@page("/v/xss-script", "name", "bob", "xss")
def xss_script(app, v):
    """< and > are encoded, but the text stands inside a script string."""
    return f"<script>var user = '{v.replace('<', '&lt;').replace('>', '&gt;')}';</script>"


@page("/v/xss-backslash", "name", "bob", "xss")
def xss_backslash(app, v):
    """Quotes get a backslash, backslashes do not: \\' ends the string."""
    v = v.replace("'", "\\'").replace("<", "\\x3c")
    return f"<script>var user = '{v}';</script>"


@page("/v/xss-attribute", "color", "red", "xss")
def xss_attribute(app, v):
    """< and > are removed, but a quote is enough to leave the attribute."""
    return f'<input name="color" value="{re.sub("[<>]", "", v)}">'


@page("/v/xss-link", "site", "/home", "xss")
def xss_link(app, v):
    """Perfectly encoded, but javascript: needs no special character."""
    return f'<a href="{esc(v)}">Visit the website</a>'


@page("/v/xss-script-src", "lib", "/js/app.js", "xss")
def xss_script_src(app, v):
    """Encoded correctly - but the visitor chooses which script is loaded."""
    return f'<p>Loading</p><script src="{esc(v)}"></script>'


@page("/v/xss-textarea", "text", "hello", "xss")
def xss_textarea(app, v):
    """A script only runs after </textarea>."""
    return f"<textarea name=text>{v}</textarea>"


@page("/v/xss-handler", "item", "5", "xss")
def xss_handler(app, v):
    """The browser undoes the HTML encoding before it runs a handler."""
    return (f"<script nonce=n0nce>function show(item) {{}}</script>"
            f"<button onclick=\"show('{esc(v)}')\">Show</button>")


@page("/v/xss-comment", "build", "7", "xss")
def xss_comment(app, v):
    """A script only runs after the end of the comment."""
    return f"<!-- build {v} --><p>All systems normal.</p>"


@page("/v/xss-unquoted", "width", "100", "xss")
def xss_unquoted(app, v):
    """An attribute without quotes ends at the first space."""
    return f"<img alt=photo width={esc(v)}>"


# -- HOLES: templates ------------------------------------------------------------------------------
# How four template engines write "multiply these two numbers".
DOLLAR = r"[$][{](\d+)[*](\d+)[}]"            # ${7*7}
ERB = r"<%= (\d+)[*](\d+) %>"                 # <%= 7*7 %>
SMARTY = r"(?<![$#])[{](\d+)[*](\d+)[}]"      # {7*7}
RAZOR = r"@[(](\d+)[*](\d+)[)]"               # @(7*7)


def calculate(pattern, v):
    """Replace a multiplication written in one engine's notation by its result."""
    return re.sub(pattern, lambda m: str(int(m[1]) * int(m[2])), v)


@page("/v/template-dollar", "name", "bob", "ssti")
def template_dollar(app, v):
    """${...} is calculated."""
    return f"<p>Hello {calculate(DOLLAR, esc(v))}</p>"


@page("/v/template-erb", "name", "bob", "ssti")
def template_erb(app, v):
    """<%= ... %> is calculated."""
    return f"<p>Hello {esc(calculate(ERB, v))}</p>"


@page("/v/template-smarty", "name", "bob", "ssti")
def template_smarty(app, v):
    """Smarty uses single braces and fails completely on {{ }}."""
    if "{{" in v:
        return 500, "<h1>SmartyCompilerException</h1><p>Syntax error in template</p>"
    return f"<p>Hello {esc(calculate(SMARTY, v))}</p>"


@page("/v/template-razor", "name", "bob", "ssti")
def template_razor(app, v):
    """@(...) is calculated."""
    return f"<p>Hello {esc(calculate(RAZOR, v))}</p>"


# -- HOLES: requests made by the server ------------------------------------------------------------
@page("/v/fetch-dns", "feed", "https://example.com/feed.xml", "ssrf")
def fetch_dns(app, v):
    """Internal addresses are blocked, but the server looks up any name."""
    host = urlparse(v).hostname or ""
    if host == "example.com":
        return "<p>3 articles imported.</p>"
    if not host or re.fullmatch(r"[\d.:]+", host):
        return "<p>Import failed: address not allowed</p>"
    return f"<p>Import failed: getaddrinfo ENOTFOUND {esc(host)}</p>"


# -- TRAPS: databases ------------------------------------------------------------------------------
@page("/s/number", "id", "2")
def safe_number(app, v):
    """intval(): everything after the number is ignored."""
    m = re.match(r"\s*(\d+)", v)
    return goods(query("SELECT name FROM goods WHERE id = ?", (int(m[1]) if m else 0,)))


@page("/s/type-error", "id", "2")
def safe_type_error(app, v):
    """A correct query that complains about the value - no injection."""
    if not v.isdigit():
        return 500, f"<p>ERROR: invalid input syntax for type integer: &quot;{esc(v)}&quot;</p>"
    return goods(query("SELECT name FROM goods WHERE id = ?", (int(v),)))


@page("/s/no-results", "q", "phone")
def safe_no_results(app, v):
    """Every other search text gives another page."""
    rows = query("SELECT name FROM goods WHERE name = ?", (v,))
    return f"<h2>{len(rows)} results for {esc(v)}</h2>" + (
        goods(rows) if rows else "<p>Try one of these: laptop, mug, balloon.</p>")


@page("/s/bad-quote", "q", "phone")
def safe_bad_quote(app, v):
    """Refuses quotes with an error page of its own."""
    if "'" in v or '"' in v:
        return 400, "<h1>400</h1><p>Your search contains characters that are not allowed.</p>"
    return goods(query("SELECT name FROM goods WHERE name = ?", (v,)))


@page("/s/rotating", "id", "2")
def safe_rotating(app, v):
    """A different advert on every visit."""
    advert = random.choice(("Fly to Rome", "New shoes", "Free coffee", "Learn piano", "Red car"))
    return f"<p>{advert}</p><p>{random.random()}</p>" + goods([("phone",), ("mug",)])


@page("/s/alternating", "id", "2")
def safe_alternating(app, v):
    """Two servers with different versions of the page take turns."""
    if next(app.counter) % 2:
        return goods([("phone",), ("mug",), ("laptop",)])
    return "<h2>New design!</h2><p>Come in and look around.</p>"


@page("/s/slow", "id", "2")
def safe_slow(app, v):
    """Every 7th answer is late, whatever was asked."""
    if next(app.counter) % 7 == 0:
        time.sleep(2.2)
    return "<p>Thank you.</p>"


# -- TRAPS: documentation and echoes ---------------------------------------------------------------
@page("/s/docs", "topic", "linux")
def safe_docs(app, v):
    """Explains exactly the things a scanner looks for."""
    return (f"<h2>The password file</h2><pre>{esc(PASSWD)}</pre><h2>Common errors</h2><p>You have "
            f"an error in your SQL syntax; check the manual that corresponds to your MySQL server "
            f"version</p><pre>Traceback (most recent call last):</pre>")


@page("/s/file", "file", "home.txt")
def safe_file(app, v):
    """Only one file name is allowed; the page repeats the others."""
    return read_file(v) if v == "home.txt" else (404, f"<p>{esc(v)} was not found.</p>")


@page("/s/template", "name", "bob")
def safe_template(app, v):
    """The text is repeated and never calculated."""
    return f"<p>Hello {esc(v)}, nice to see you.</p>"


@page("/s/preview", "url", "https://example.com/a")
def safe_preview(app, v):
    """Shows the address but never opens it."""
    return f"<p>The preview of {esc(v)} will be ready tomorrow.</p>"


@page("/s/json-in-script", "name", "bob")
def safe_json_in_script(app, v):
    """The text stands inside a script, but < and quotes are encoded."""
    return f"<script>var user = {json.dumps({'name': v}).replace('<', chr(92) + 'u003c')};</script>"


@page("/s/script-src", "lib", "app")
def safe_script_src(app, v):
    """The value can only be a file name in our own folder."""
    return f'<script src="/js/{quote(v, safe="")}.js"></script>'


@page("/s/image", "src", "/logo.png")
def safe_image(app, v):
    """An image address cannot run script."""
    return f'<img alt=photo src="{esc(v)}">'


@page("/s/no-tags", "q", "phone")
def safe_no_tags(app, v):
    """strip_tags() and encoded quotes."""
    return f"<p>You searched for {esc(re.sub(r'<[^>]*>?', '', v))}</p>"


@page("/s/api", "q", "phone")
def safe_api(app, v):
    """Raw characters, but browsers never show JSON as a page."""
    return 200, json.dumps({"q": v, "items": []}), {"Content-Type": "application/json"}


@page("/s/download", "name", "bob")
def safe_download(app, v):
    """Raw HTML in a file that is saved, not displayed."""
    return 200, f"<p>Report for {v}</p>", {"Content-Disposition": "attachment; filename=r.html"}


# -- TRAPS: redirects ------------------------------------------------------------------------------
@page("/s/redirect-query", "next", "/home")
def safe_redirect_query(app, v):
    """The payload is in the Location, but only as a parameter of our own page."""
    return redirect("/home?" + urlencode({"back": v}))


@page("/s/redirect-list", "url", "/home")
def safe_redirect_list(app, v):
    """Only known addresses are accepted."""
    return redirect(v if v in ("/home", "/") else "/home")


# -- the server ------------------------------------------------------------------------------------
TEMPLATE = """<!doctype html><html><head><title>Hard shop</title></head><body>
<header><h1>Hard shop</h1></header><main>{body}</main>
<footer><p>Opening hours: Monday to Friday</p><p>Call us at any time.</p></footer></body></html>"""


class Handler(BaseHTTPRequestHandler):
    """Finds the page function for a path and sends what it returns."""
    server_version = "nginx"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True          # see vulnapp.py

    def log_message(self, format, *args):
        pass                                # no access log on the console

    @property
    def app(self) -> "HardServer":
        """The server object, with the settings and the counters."""
        return cast("HardServer", self.server)

    def do_GET(self):
        """Find the page for the address and answer with it."""
        self.app.requests += 1
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        # TRAP: the address comes from the configuration, not from the Host header
        host, port = self.app.server_address[:2]
        base = f"http://{host}:{port}"
        cookies = {}
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            cookies[name] = value
        if u.path in PAGES:
            fn, param = PAGES[u.path]
            return self.answer(fn(self.app, q.get(param, "")))
        special = {
            "/": lambda: self.start_page(base, cookies),
            "/home": lambda: "<p>Welcome home.</p>",
            "/robots.txt": lambda: (200, "User-agent: *\nDisallow:\n",
                                    {"Content-Type": "text/plain"}),
            # a sitemap that points to another sitemap, which knows a page without links
            "/sitemap.xml": lambda: (200, f"<sitemapindex><sitemap><loc>{base}/map-1.xml</loc>"
                                          f"</sitemap></sitemapindex>",
                                     {"Content-Type": "application/xml"}),
            "/map-1.xml": lambda: (200, f"<urlset><url><loc>{base}/hidden/deep?ref=mail&amp;x=1"
                                        f"</loc></url></urlset>",
                                   {"Content-Type": "application/xml"}),
            "/hidden/deep": lambda: f"<p>You came from {q.get('ref', '')}.</p>",
            "/js/bundle.js": lambda: (200, f'const stripe = Stripe("{FAKE_STRIPE_KEY}");',
                                      {"Content-Type": "application/javascript"}),
        }
        self.answer(special[u.path]() if u.path in special else (404, "<p>Not found.</p>"))

    do_HEAD = do_GET

    def do_POST(self):
        """No page here accepts a form."""
        self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20))
        self.answer((405, "<p>Not allowed.</p>"))

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_POST

    def start_page(self, base, cookies):
        """Links to every page. The visitor counter reads the TrackingId cookie
        with a blind SQL injection (HOLE); a greeting is all that shows it."""
        visitor = quiet_query("SELECT id FROM tracking WHERE id = '%s'"
                              % cookies.get("TrackingId", ""))
        links = "".join(f'<li><a href="{path}?{urlencode({name: v.replace("{base}", base)})}">'
                        f"{path}</a></li>" for path, name, v in LINKS)
        body = (f"{'<p>Welcome back!</p>' if visitor else ''}<ul>{links}</ul>"
                f'<script nonce="n0nce" src="/js/bundle.js"></script>')
        headers = [("Set-Cookie", f"{name}={value}; Path=/; SameSite=Lax{flags}")
                   for name, value, flags in (
                       ("TrackingId", TRACKING_ID, "; HttpOnly"),
                       # TRAP: scripts must read this one, so it cannot be HttpOnly
                       ("csrftoken", secrets.token_hex(16), ""))
                   if name not in cookies]
        return 200, body, headers

    def answer(self, result):
        """`result` is a page body, or (status, body[, headers])."""
        status, body, extra = 200, result, []
        if isinstance(result, tuple):
            status, body = result[:2]
            extra = result[2] if len(result) > 2 else []
        extra = list(extra.items()) if isinstance(extra, dict) else list(extra)
        names = {k.lower() for k, _ in extra}
        if "content-type" not in names:
            body = TEMPLATE.format(body=body)
        data = body.encode("utf-8", "surrogateescape")
        self.send_response(status)
        # TRAP: a complete set of security headers, so nothing is "missing"
        for k, v in (("Content-Type", "text/html; charset=utf-8"),
                     ("Content-Security-Policy", self.app.csp),
                     ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                     ("Referrer-Policy", "same-origin"), ("X-Powered-By", "PHP/8.1.2")):
            if v and k.lower() not in names:
                self.send_header(k, v)
        for k, v in extra:
            # a correct framework: no line breaks in header values
            self.send_header(k, re.sub(r"[\r\n]+", " ", v))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


class HardServer(QuietServer):
    """The web server with its settings and counters."""

    def __init__(self, address, csp=True):
        super().__init__(address, Handler)
        # A strict policy: browsers do not run injected scripts at all, although
        # the holes are there. csp=False lets the browser checks prove them.
        self.csp = ("script-src 'nonce-n0nce' 'strict-dynamic' 'unsafe-inline' https:; "
                    "object-src 'none'; base-uri 'none'") if csp else ""
        self.requests = 0
        self.counter = itertools.count(1)   # for the pages that take turns


def serve(port=8898, host="127.0.0.1", csp=True):
    """Create the server (port 0 = any free one); the caller runs serve_forever()."""
    return HardServer((host, port), csp)


# -- scoring ---------------------------------------------------------------------------------------
def score(findings):
    """(found, missed, false alarms) as sorted lists of (path, parameter, type).

    Low confidence means "look at this by hand": it neither counts as found
    nor as a false alarm."""
    claimed = {(urlparse(f["url"]).path or "/", f.get("param") or "-", f["type"])
               for f in findings if f["type"] in ATTACK_TYPES and f["confidence"] != "low"}
    return sorted(claimed & HOLES), sorted(HOLES - claimed), sorted(claimed - HOLES)


def main():
    """Run the site by itself: python testapp/hardapp.py"""
    ap = argparse.ArgumentParser(description="Hard cases for the scanner (localhost only)")
    ap.add_argument("--port", type=int, default=8898)
    ap.add_argument("--no-csp", action="store_true",
                    help="Drop the Content-Security-Policy, so that injected scripts run")
    a = ap.parse_args()
    httpd = serve(a.port, csp=not a.no_csp)
    print(f"hardapp on http://127.0.0.1:{httpd.server_address[1]}/ (testing only), "
          f"{len(HOLES)} holes and {len(PAGES) + 3 - len(HOLES)} traps")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
