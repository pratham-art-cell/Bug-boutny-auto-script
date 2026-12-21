"""mini_scanner 6.0 - detection-only web vulnerability scanner (learning / authorized use).

Findings are candidates. Use --evaluate findings.json --benchmark labels.json
to measure accuracy offline against independently labeled cases.

Coverage: query params, form fields (CSRF/submit kept as unmutated siblings),
cookies, REST/MVC path-segment IDs, robots.txt + sitemap.xml seeds, optional
JS rendering (--render, needs Playwright).

Vuln classes: SQLi (error / boolean / time-blind), OS command injection,
SSTI, reflected XSS, open redirect (header + client-side), CRLF/header
injection, path traversal / LFI (+ php://filter), CORS reflection, host-header
reflection, exposed files (.git/.env/web.config/...), stack-trace & secret
disclosure, directory listing, dangerous HTTP methods, security-header /
weak-CSP / cookie-flag misconfig.

DETECT & REPORT only. Run only against targets you are authorized to test.

Measuring quality (implemented in scan_metrics.py; see METRICS.md):
  Accuracy    Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1, and the
              false-positive rate - scored only against an independently
              labeled --benchmark. Precision and recall trade off: tuned for
              recall a scanner floods you with false alarms, tuned for
              precision it misses things. This tool favors precision (confirm
              before reporting), so its recall is deliberately partial.
  Coverage    Attack-surface (inventory points/endpoints discovered vs tested),
              vuln-class breadth, and auth (login/session) coverage - usually
              the real limiter, not payload quality.
  Performance Throughput (req/s, pages/min), requests per finding and per
              confirmed true positive, CPU, peak RAM, worker concurrency.
  Ceiling     Automated checks find pattern-shaped bugs (SQLi/XSS/SSTI/LFI/
              misconfig). They do NOT establish access-control / IDOR,
              business-logic flaws, or chained multi-step exploits - a human
              must review those. Treat every finding as a candidate.

Score a saved run offline (makes no requests):
  python mini_scanner.py --evaluate findings.json --benchmark labels.json
or add --benchmark/--metrics-out to a live scan.
"""
import argparse
import base64
import copy
import json
import re
import sys
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse, urlunparse, urldefrag, parse_qsl

import scan_metrics as metrics

requests = BeautifulSoup = None


def _load_dependencies():
    global requests, BeautifulSoup
    try:
        import requests
        from bs4 import BeautifulSoup
    except ImportError:
        requests = BeautifulSoup = None


# Preserve the existing module API while keeping the offline CLI lightweight.
if __name__ != "__main__":
    _load_dependencies()

SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*\Wmysqli?_", r"valid MySQL result",
    r"MySqlException", r"check the manual that corresponds to your (MySQL|MariaDB)",
    r"MariaDB server version", r"com\.mysql\.jdbc",
    r"PostgreSQL.*ERROR", r"Warning.*\Wpg_", r"valid PostgreSQL result",
    r"org\.postgresql\.util\.PSQLException", r"PG::\w*Error",
    r"Unclosed quotation mark after the character string",
    r"Incorrect syntax near", r"Conversion failed when converting",
    r"Microsoft SQL (Server|Native Client)", r"ODBC SQL Server Driver",
    r"Microsoft OLE DB Provider for (ODBC Drivers|SQL Server)", r"\[SQL Server\]",
    r"System\.Data\.SqlClient\.SqlException", r"ORA-\d{5}", r"Oracle error",
    r"OracleException", r"Warning.*\Woci_",
    r"sqlite3?\.OperationalError", r"System\.Data\.SQLite\.SQLiteException",
    r"Warning.*\Wsqlite_", r"near \".*\": syntax error", r"SQLSTATE\[",
    r"quoted string not properly terminated",
    r"java\.sql\.SQL(Syntax)?Exception", r"DB2 SQL error", r"Dynamic SQL Error",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERRORS), re.IGNORECASE)

TRACE_RE = re.compile("|".join([
    r"Traceback \(most recent call last\):",
    r"Werkzeug Debugger",
    r"You're seeing this error because you have DEBUG = True",
    r"<b>(Fatal error|Parse error)</b>",
    r"<b>Warning</b>:\s+[a-z_]+\(\)",
    r"\bat [\w.$]+\([\w. ]+\.java:\d+\)",
    r"Server Error in '.*' Application",
    r"<title>Runtime Error</title>",
    r"goroutine \d+ \[running\]:",
    r"System\.(NullReference|InvalidOperation|IndexOutOfRange)Exception",
]), re.IGNORECASE)

# High-specificity secret signatures (fixed prefix + length -> near-zero FP)
SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Google OAuth secret", re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
]

CSRF_NAMES = re.compile(r"csrf|token|authenticity|verification|nonce", re.I)
REDIRECT_PARAMS = re.compile(r"(redirect|return|url|next|dest|continue|goto|target)", re.I)
ID_SEG = re.compile(r"^(?:\d{1,12}|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{32,})$")
XSS_SPECIALS = ["<", ">", '"', "'", "/", "`"]
SKIP_TYPES = {"submit", "button", "image", "file", "reset"}
SAFE_METHODS = {"GET", "POST", "HEAD", "OPTIONS", "TRACE"}  # never state-changing
RANK = {"low": 1, "medium": 2, "high": 3}
EVIL = "evil.example"
LFI_RE = re.compile(r"root:.*?:0:0:|\[boot loader\]|\[fonts\]|for 16-bit app support", re.I)
LFI_PROBES = [
    "../../../../../../../../etc/passwd",
    "....//....//....//....//....//etc/passwd",
    "/etc/passwd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
    "../../../../../../windows/win.ini",
]
# (path, content-signature) pairs for exposed-file recon - GET only, detection-only
SENSITIVE_FILES = [
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion", re.I)),
    ("/.git/HEAD", re.compile(r"^ref:\s+refs/", re.M)),
    ("/.svn/entries", re.compile(r"(?m)^\d+\s*$")),
    ("/.env", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=")),
    ("/web.config", re.compile(r"<configuration\b", re.I)),
    ("/phpinfo.php", re.compile(r"<title>phpinfo\(\)", re.I)),
    ("/info.php", re.compile(r"<title>phpinfo\(\)", re.I)),
    ("/server-status", re.compile(r"Apache Server Status", re.I)),
]


# Output labels, including informational types. These are not verified CWE coverage.
DETECTABLE = ["sqli", "cmdi", "ssti", "xss", "reflection", "lfi", "crlf",
              "open-redirect", "cors", "host-header", "methods", "xst",
              "exposure", "secret", "error-disclosure", "misconfig", "info", "anomaly"]

_LOCK = threading.Lock()          # guards the findings dict and the counters
_TIMING_LOCK = threading.Lock()   # serializes timing probes so concurrency can't skew them
_STATS = {"requests": 0, "html_pages": 0}


class Scope:
    def __init__(self, hosts):
        self.hosts = {h.lower() for h in hosts}

    def allows(self, url):
        p = urlparse(url)
        return (p.scheme in ("http", "https") and p.hostname
                and p.hostname.lower() in self.hosts)


def _send_once(session, method, url, params, data, cookies, headers, timeout):
    """One request, no redirect following. Bounded retry: idempotent methods
    retry once on a transient error; 429/503 is honored once. POST is never
    retried after it may have sent a body (no double-submit)."""
    idempotent = method in ("GET", "HEAD", "OPTIONS", "TRACE")
    resp = None
    for attempt in range(2):
        with _LOCK:
            _STATS["requests"] += 1
        try:
            resp = session.request(method, url, params=params, data=data,
                                   cookies=cookies, headers=headers,
                                   allow_redirects=False, timeout=timeout)
        except requests.RequestException as e:
            if attempt == 0 and idempotent:
                time.sleep(0.5)
                continue
            print(f"  [!] request failed ({method} {url}): {e}")
            return None
        if resp.status_code in (429, 503) and attempt == 0:
            ra = resp.headers.get("Retry-After", "")
            time.sleep(min(int(ra), 30) if ra.isdigit() else 1.0)
            continue
        return resp
    return resp


def do_request(session, method, url, scope, delay, params=None, data=None,
               cookies=None, headers=None, allow_redirects=True):
    """Scope-checked, rate-limited request with manual, scope-safe redirect
    following (requests' auto-follow would happily leave scope and poison the
    detectors with off-site response bodies)."""
    method = method.upper()
    if method not in SAFE_METHODS or not scope.allows(url):
        return None
    timeout = (12, getattr(session, "_read_to", 30))
    time.sleep(delay)
    resp = _send_once(session, method, url, params, data, cookies, headers, timeout)
    if resp is None:
        return None
    hops = 0
    while allow_redirects and resp.is_redirect and hops < 5:
        nxt = urljoin(resp.url, resp.headers.get("Location", ""))
        if not scope.allows(nxt):
            break  # stop at the scope boundary; hand back the redirect itself
        m = "GET" if resp.status_code in (301, 302, 303) and method == "POST" else method
        time.sleep(delay)
        resp = _send_once(session, m, nxt, None, data if m != "GET" else None,
                          cookies, headers, timeout)
        if resp is None:
            return None
        method, hops = m, hops + 1
    return resp


def normalize_page(url):
    p = urlparse(url)
    return (p.scheme, p.netloc, p.path)


def add_query_points(url, points):
    p = urlparse(url)
    qs = parse_qsl(p.query, keep_blank_values=True)
    if not qs:
        return
    action = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
    params = dict(qs)
    for target in params:
        key = ("param", "GET", action, target, tuple(sorted(params)))
        points.setdefault(key, {"loc": "param", "method": "GET", "action": action,
                                "params": params, "target": target})


def add_path_points(url, points):
    """REST/MVC IDs live in a path segment (/product/123), never in ?k=v."""
    p = urlparse(url)
    segs = p.path.split("/")
    action = urlunparse((p.scheme, p.netloc, p.path, "", "", ""))
    for i, seg in enumerate(segs):
        if seg and ID_SEG.match(seg):
            key = ("path", "GET", action, f"seg{i}")
            points.setdefault(key, {"loc": "path", "method": "GET", "action": action,
                                    "params": {}, "target": f"seg{i}",
                                    "parts": (p.scheme, p.netloc, segs, p.query), "idx": i})


def add_form_points(page_url, form, points):
    method = (form.get("method") or "get").strip().upper()
    if method not in ("GET", "POST"):
        method = "GET"
    action, _ = urldefrag(urljoin(page_url, form.get("action") or page_url))
    fields, targets = {}, []
    for inp in form.find_all(["input", "textarea", "select"]):
        name = inp.get("name")
        if not name:
            continue
        itype = (inp.get("type") or "text").lower()
        if inp.name == "select":
            opt = inp.find("option")
            val = (opt.get("value") if opt and opt.get("value") is not None
                   else (opt.get_text().strip() if opt else "")) or "1"
        else:
            val = inp.get("value") or "1"
        fields[name] = val                    # send every field, for a valid request
        if itype in SKIP_TYPES or CSRF_NAMES.search(name):
            continue                          # submit/token stay as unmutated siblings
        targets.append(name)
    for target in targets:
        key = ("param", method, action, target, tuple(sorted(fields)))
        points.setdefault(key, {"loc": "param", "method": method, "action": action,
                                "params": dict(fields), "target": target})


def add_cookie_points(session, base_url, points):
    for c in session.cookies:
        key = ("cookie", "GET", base_url, c.name)
        points.setdefault(key, {"loc": "cookie", "method": "GET", "action": base_url,
                                "params": {}, "target": c.name})


def login(session, args, scope, delay):
    """Pick the form that actually has a password field (not the first form on
    the page), submit, and verify a session was established."""
    r = do_request(session, "GET", args.login_url, scope, delay)
    data = {args.login_userfield: args.login_user, args.login_passfield: args.login_pass}
    action = args.login_url
    before = set(session.cookies.keys())
    if r is not None and "text/html" in r.headers.get("Content-Type", ""):
        soup = BeautifulSoup(r.text, "html.parser")
        form = next((f for f in soup.find_all("form") if f.find("input", {"type": "password"})),
                    soup.find("form"))
        if form:
            action = urljoin(args.login_url, form.get("action") or args.login_url)
            for inp in form.find_all("input"):
                name, val = inp.get("name"), inp.get("value")
                if name and val and (CSRF_NAMES.search(name) or (inp.get("type") or "").lower() == "hidden"):
                    data.setdefault(name, val)
    resp = do_request(session, "POST", action, scope, delay, data=data)
    gained = set(session.cookies.keys()) - before
    ok = bool(gained) or (resp is not None and resp.is_redirect)
    print(f"[login] POST {action} -> {resp.status_code if resp else 'ERR'}   "
          f"new cookies: {sorted(gained) or 'none'}")
    if not ok:
        print("[login] WARNING: no new session cookie and no redirect - login likely FAILED; "
              "coverage will be ANONYMOUS.")
    else:
        print("[login] looks authenticated - still VERIFY manually (logout link / your name on a page).")


def render_discover(start, session, scope):
    """OPTIONAL: Playwright renders JS and reveals links/forms AND the API
    (fetch/XHR) URLs the page itself calls - the real payoff of a headless run."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        print("[render] Playwright not installed - skipping JS rendering.")
        print("         Enable with:  pip install playwright && playwright install chromium")
        return {}
    pts, captured = {}, []
    cookies = [{"name": c.name, "value": c.value, "url": start} for c in session.cookies]
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context()
            if cookies:
                try:
                    ctx.add_cookies(cookies)
                except Exception:
                    pass
            page = ctx.new_page()
            page.on("request", lambda req: captured.append(req.url))
            page.goto(start, wait_until="networkidle", timeout=20000)
            soup = BeautifulSoup(page.content(), "html.parser")
            for a in soup.find_all("a", href=True):
                link, _ = urldefrag(urljoin(start, a["href"]))
                if scope.allows(link):
                    add_query_points(link, pts)
                    add_path_points(link, pts)
            for form in soup.find_all("form"):
                add_form_points(start, form, pts)
            browser.close()
    except Exception as e:
        print(f"[render] rendering failed: {e}")
    for u in captured:                        # API endpoints the JS actually hit
        if scope.allows(u):
            add_query_points(u, pts)
            add_path_points(u, pts)
    print(f"[render] JS rendering discovered {len(pts)} extra point(s).")
    return pts


def scan_body(findings, url, text):
    """Passive body checks reused on every fetched HTML page: stack-trace /
    debug-page disclosure and leaked high-signal secrets."""
    if TRACE_RE.search(text):
        record_site(findings, url, "error-disclosure", "medium",
                    "framework stack trace / debug page exposed")
    for label, rx in SECRET_PATTERNS:
        if rx.search(text):
            record_site(findings, url, "secret", "high", f"possible {label} in response body")
            break


def seed_from_robots(session, start, scope, delay, q):
    """Widen coverage by pulling URLs from robots.txt and sitemap.xml."""
    root = urlunparse(urlparse(start)._replace(path="", params="", query="", fragment=""))
    for path in ("/robots.txt", "/sitemap.xml"):
        r = do_request(session, "GET", urljoin(root, path), scope, delay)
        if r is None or r.status_code != 200:
            continue
        hits = re.findall(r"(?:Disallow|Allow|Sitemap)\s*:\s*(\S+)", r.text, re.I)
        hits += re.findall(r"<loc>\s*([^<]+?)\s*</loc>", r.text, re.I)
        for raw in hits:
            link = urljoin(root, raw.strip())
            if scope.allows(link):
                q.append(link)


def crawl(session, start, scope, delay, max_pages, findings):
    seen_pages, points, q = set(), {}, deque([start])
    add_cookie_points(session, start, points)
    seed_from_robots(session, start, scope, delay, q)
    while q and len(seen_pages) < max_pages:
        url = q.popleft()
        if normalize_page(url) in seen_pages or not scope.allows(url):
            continue
        r = do_request(session, "GET", url, scope, delay)
        seen_pages.add(normalize_page(url))
        if r is None:
            continue
        add_query_points(url, points)
        add_path_points(url, points)
        if "text/html" not in r.headers.get("Content-Type", ""):
            continue
        _STATS["html_pages"] += 1
        print(f"[crawl] {url}  ({r.status_code}, {len(r.content)} bytes)")
        scan_body(findings, url, r.text)
        if ("<title>Index of /" in r.text or "<h1>Index of /" in r.text
                or ">[To Parent Directory]<" in r.text):
            record_site(findings, url, "info", "medium", "directory listing enabled")
        soup = BeautifulSoup(r.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link, _ = urldefrag(urljoin(url, a["href"]))
            if scope.allows(link):
                add_query_points(link, points)
                add_path_points(link, points)
                if normalize_page(link) not in seen_pages:
                    q.append(link)
        for form in soup.find_all("form"):
            add_form_points(url, form, points)
    return list(points.values())


def send_point(session, pt, value, scope, delay, allow_redirects=True):
    if pt["loc"] == "cookie":
        jar = {c.name: c.value for c in session.cookies}
        jar[pt["target"]] = value
        return do_request(session, "GET", pt["action"], scope, delay,
                          cookies=jar, allow_redirects=allow_redirects)
    if pt["loc"] == "path":
        scheme, netloc, segs, query = pt["parts"]
        new = list(segs)
        new[pt["idx"]] = str(value)
        u = urlunparse((scheme, netloc, "/".join(new), "", query, ""))
        return do_request(session, "GET", u, scope, delay, allow_redirects=allow_redirects)
    params = dict(pt["params"])
    params[pt["target"]] = value
    if pt["method"] == "POST":
        return do_request(session, "POST", pt["action"], scope, delay,
                          data=params, allow_redirects=allow_redirects)
    return do_request(session, "GET", pt["action"], scope, delay,
                      params=params, allow_redirects=allow_redirects)


def fp(r):
    return (r.status_code, len(r.content))    # byte length - deterministic, no decode noise


def similar(a, b, tol):
    return a[0] == b[0] and abs(a[1] - b[1]) <= tol


def baseline(session, pt, scope, delay, samples):
    # Keep only scalars + the final response; never retain every sampled body.
    lens, min_time, last = [], None, None
    for _ in range(max(2, samples)):
        r = send_point(session, pt, "1", scope, delay)
        if r is None:
            return None
        lens.append(len(r.content))
        elapsed = r.elapsed.total_seconds()
        min_time = elapsed if min_time is None else min(min_time, elapsed)
        last = r
    spread = max(lens) - min(lens)
    soft = max(50, int(max(lens) * 0.05))
    return {"status": last.status_code, "len": lens[-1], "tol": soft + spread,
            "dynamic": spread > soft, "time": min_time,
            "sqlerror": bool(SQL_ERROR_RE.search(last.text)),
            "lfi": bool(LFI_RE.search(last.text))}


# ---- detectors (each returns evidence or None; all detection-only) --------
def error_sqli(session, pt, base, scope, delay):
    if base["sqlerror"]:
        return None
    # single / double quote, parenthesised, and backtick-identifier contexts
    for breaker, balancer in (("1'", "1'-- -"), ('1"', '1"-- -'),
                              ("1')", "1')-- -"), ('1")', '1")-- -'), ("1`", "1`-- -")):
        q = send_point(session, pt, breaker, scope, delay)
        if q is None:
            continue
        m = SQL_ERROR_RE.search(q.text)
        if not m:
            continue
        bal = send_point(session, pt, balancer, scope, delay)
        confirmed = bal is not None and not SQL_ERROR_RE.search(bal.text)
        return m.group(0), confirmed
    return None


def boolean_sqli(session, pt, base, scope, delay):
    bfp, tol = (base["status"], base["len"]), base["tol"]
    for t, f in [("1' AND 1=1-- -", "1' AND 1=2-- -"), ("1 AND 1=1", "1 AND 1=2"),
                 ('1" AND 1=1-- -', '1" AND 1=2-- -')]:
        rt, rf = send_point(session, pt, t, scope, delay), send_point(session, pt, f, scope, delay)
        if rt is None or rf is None:
            continue
        if (similar(fp(rt), bfp, tol) and not similar(fp(rf), bfp, tol)
                and not similar(fp(rf), fp(rt), tol)):
            return t
    return None


def _delay_confirmed(session, pt, base, scope, delay, tmpl, sleep):
    """Probe-first + control-keyed timing confirmation.
    1) send ONE SLEEP(N); if it is not slow, bail (1 request - the common case).
    2) a SLEEP(0) control must be fast.
    3) TWO SLEEP(N) probes must each exceed the control by >= 0.7*sleep.
    Keys off the control (cancels fixed per-payload overhead); linear jitter or
    a uniformly-slow endpoint cannot satisfy it. Serialized across threads so
    concurrent workers cannot inflate each other's measured timing."""
    margin = sleep * 0.7
    with _TIMING_LOCK:
        probe = send_point(session, pt, tmpl.format(n=sleep), scope, delay)
        if probe is None or probe.elapsed.total_seconds() < base["time"] + margin:
            return False
        ctrl = send_point(session, pt, tmpl.format(n=0), scope, delay)
        if ctrl is None or ctrl.elapsed.total_seconds() > base["time"] + sleep * 0.5:
            return False
        c = ctrl.elapsed.total_seconds()
        for _ in range(2):
            s = send_point(session, pt, tmpl.format(n=sleep), scope, delay)
            if s is None or s.elapsed.total_seconds() - c < margin:
                return False
        return True


def time_sqli(session, pt, base, scope, delay, sleep):
    engines = [
        ("MySQL",      "1' AND SLEEP({n})-- -"),
        ("MySQL/num",  "1 AND SLEEP({n})"),
        ("PostgreSQL", "1'||pg_sleep({n})-- -"),
        ("MSSQL",      "1';WAITFOR DELAY '0:0:{n}'-- -"),
    ]
    for engine, tmpl in engines:
        if _delay_confirmed(session, pt, base, scope, delay, tmpl, sleep):
            return engine
    return None


def cmdi(session, pt, base, scope, delay, sleep):
    for tmpl in ["1; sleep {n}", "1| sleep {n}", "1$(sleep {n})", "1`sleep {n}`", "1|| sleep {n}"]:
        if _delay_confirmed(session, pt, base, scope, delay, tmpl, sleep):
            return tmpl.format(n=sleep)
    return None


def lfi(session, pt, base, scope, delay):
    """Path traversal / local file read - OS-file signature, or php://filter
    returning base64 that decodes to PHP source."""
    if base["lfi"]:
        return None
    for probe in LFI_PROBES:
        r = send_point(session, pt, probe, scope, delay)
        if r is not None and LFI_RE.search(r.text):
            return probe
    for res in ("index.php", "../index.php", "config.php"):
        probe = f"php://filter/convert.base64-encode/resource={res}"
        r = send_point(session, pt, probe, scope, delay)
        if r is None:
            continue
        blob = (r.text or "").strip()
        if re.fullmatch(r"[A-Za-z0-9+/=\s]{40,}", blob):
            try:
                dec = base64.b64decode(blob[:8000] + "===", validate=False)
            except Exception:
                continue
            if b"<?php" in dec or b"<?=" in dec:
                return probe
    return None


def ssti(session, pt, scope, delay):
    marker = "zqx" + uuid.uuid4().hex[:6]
    probes = (
        f"{marker}{{{{7*7}}}}{marker}",    # Jinja2 / Twig / Angular
        f"{marker}${{7*7}}{marker}",       # FreeMarker / JSP EL / Thymeleaf
        f"{marker}<%= 7*7 %>{marker}",     # ERB / EJS / JSP scriptlet
        f"{marker}#{{7*7}}{marker}",       # Ruby / Slim / Pug
    )
    for probe in probes:
        r = send_point(session, pt, probe, scope, delay)
        if r is not None and f"{marker}49{marker}" in r.text:
            return probe
    return None


def open_redirect(session, pt, scope, delay):
    if not REDIRECT_PARAMS.search(pt["target"]):
        return None
    r = send_point(session, pt, f"https://{EVIL}/", scope, delay, allow_redirects=False)
    if r is None:
        return None
    loc = r.headers.get("Location", "")
    if r.is_redirect and EVIL in loc:
        return f"Location: {loc}"
    body = r.text
    if (re.search(r"(?i)<meta[^>]+http-equiv=['\"]?refresh[^>]+url=\s*https?://" + re.escape(EVIL), body)
            or re.search(r"(?i)(?:location\.href|location\.replace|window\.location|location)\s*=\s*"
                         r"['\"]https?://" + re.escape(EVIL), body)):
        return f"client-side redirect to {EVIL}"
    return None


def crlf(session, pt, scope, delay):
    """CRLF / response-header injection: a raw CR/LF in the value, percent-
    encoded on the wire, that a vulnerable server decodes and splits into a
    uniquely-named response header."""
    marker = "x" + uuid.uuid4().hex[:10]
    r = send_point(session, pt, f"1\r\nX-{marker}: 1", scope, delay, allow_redirects=False)
    if r is None:
        return None
    if f"x-{marker}" in {k.lower() for k in r.headers}:
        return f"X-{marker} header injected"
    return None


def reflect_xss(session, pt, scope, delay):
    marker = "zqx" + uuid.uuid4().hex[:8]
    probe = marker + "\"'<>/`"
    r1 = send_point(session, pt, probe, scope, delay)
    if r1 is None or marker not in r1.text:
        return None
    r2 = send_point(session, pt, probe, scope, delay)   # stability: must reflect twice
    if r2 is None or marker not in r2.text:
        return None
    idx = r1.text.find(marker)
    survived = [c for c in XSS_SPECIALS if c in r1.text[idx: idx + len(probe) + 8]]
    window = r1.text[max(0, idx - 50): idx].lower()
    ctx = ("script" if "<script" in window else "attribute" if ('="' in window or "='" in window)
           else "comment" if "<!--" in window else "text")
    return {"survived": survived, "ctx": ctx, "probe": probe}


# ---- passive / per-site checks -------------------------------------------
def passive_checks(session, base_url, scope, delay, findings):
    r = do_request(session, "GET", base_url, scope, delay)
    if r is None:
        return
    h, https = r.headers, urlparse(base_url).scheme == "https"
    scan_body(findings, base_url, r.text)
    csp = h.get("Content-Security-Policy", "")
    missing = []
    if not csp:
        missing.append("Content-Security-Policy")
    if "X-Frame-Options" not in h and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options / frame-ancestors (clickjacking)")
    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if https and "Strict-Transport-Security" not in h:
        missing.append("Strict-Transport-Security")
    if "Referrer-Policy" not in h:
        missing.append("Referrer-Policy")
    for m in missing:
        record_site(findings, base_url, "misconfig", "low", f"missing header: {m}")
    if csp:  # present-but-weak CSP is a silent XSS false-negative otherwise
        directive = ""
        for part in csp.split(";"):
            p = part.strip().lower()
            if p.startswith("script-src"):
                directive = p
                break
            if p.startswith("default-src"):
                directive = p
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'", "http:", "data:") if t in directive]
        if "*" in directive.split():
            weak.append("* wildcard")
        if "'unsafe-inline'" in weak and re.search(r"'(nonce-|sha(256|384|512)-)", directive):
            weak.remove("'unsafe-inline'")   # inert when a nonce/hash is present
        if weak:
            record_site(findings, base_url, "misconfig", "low",
                        f"weak CSP script policy: {', '.join(weak)}")
    if h.get("Server"):
        record_site(findings, base_url, "info", "low", f"Server banner: {h['Server']}")
    sc = h.get("Set-Cookie", "")
    if sc:
        if https and "secure" not in sc.lower():
            record_site(findings, base_url, "misconfig", "low", "a cookie is missing the Secure flag")
        if "httponly" not in sc.lower():
            record_site(findings, base_url, "misconfig", "low", "a cookie is missing the HttpOnly flag")
    # CORS: does the app reflect an arbitrary Origin?
    rc = do_request(session, "GET", base_url, scope, delay, headers={"Origin": f"https://{EVIL}"})
    if rc is not None:
        acao = rc.headers.get("Access-Control-Allow-Origin", "")
        acac = rc.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if acao == f"https://{EVIL}":
            record_site(findings, base_url, "cors", "high" if acac else "medium",
                        f"reflects arbitrary Origin (credentials={acac})")
    # Host-header reflection
    rh = do_request(session, "GET", base_url, scope, delay, headers={"X-Forwarded-Host": EVIL})
    if rh is not None and EVIL in rh.text:
        record_site(findings, base_url, "host-header", "medium",
                    f"reflects X-Forwarded-Host ({EVIL}) into the response")
    # Dangerous HTTP methods (read the server's own Allow list; never send them)
    ro = do_request(session, "OPTIONS", base_url, scope, delay)
    if ro is not None:
        allow = ro.headers.get("Allow", "") + "," + ro.headers.get("Access-Control-Allow-Methods", "")
        dangerous = [m for m in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT")
                     if re.search(rf"\b{m}\b", allow, re.I)]
        if dangerous:
            record_site(findings, base_url, "methods", "medium",
                        f"server advertises methods: {', '.join(dangerous)}")
    rt = do_request(session, "TRACE", base_url, scope, delay)
    if rt is not None and rt.status_code == 200 and "TRACE " in rt.text.upper()[:300]:
        record_site(findings, base_url, "xst", "medium", "HTTP TRACE enabled (Cross-Site Tracing)")
    # Exposed sensitive files (GET only, confirmed by a content signature)
    root = urlunparse(urlparse(base_url)._replace(path="", params="", query="", fragment=""))
    for path, sig in SENSITIVE_FILES:
        fr = do_request(session, "GET", urljoin(root, path), scope, delay)
        if fr is None or fr.status_code != 200:
            continue
        if "html" in fr.headers.get("Content-Type", "").lower():
            continue  # generic HTML page served for a missing file, not the raw file
        if sig.search(fr.text):
            record_site(findings, root + path, "exposure", "high",
                        f"sensitive file reachable: {path}")


def record_site(findings, url, vclass, conf, evidence):
    key = ("site", url, vclass, evidence[:50])
    with _LOCK:
        if key in findings:
            return
        findings[key] = {"type": vclass, "confidence": conf, "location": "site",
                         "method": "-", "url": url, "param": "-",
                         "evidence": evidence, "request": f"GET {url}"}
        print(f"  [+] {conf.upper():6} {vclass:16} site @ {url} - {evidence}")


def record(findings, pt, vclass, conf, evidence, value):
    key = (pt["loc"], pt["method"], pt["action"], pt["target"], vclass)
    with _LOCK:
        cur = findings.get(key)
        if cur and RANK[cur["confidence"]] >= RANK[conf]:
            return
        findings[key] = {"type": vclass, "confidence": conf, "location": pt["loc"],
                         "method": pt["method"], "url": pt["action"], "param": pt["target"],
                         "evidence": evidence,
                         "request": f'{pt["method"]} {pt["action"]} [{pt["loc"]}:{pt["target"]}={value}]'}
        print(f"  [+] {conf.upper():6} {vclass:16} {pt['loc']}:{pt['target']} @ {pt['action']} - {evidence}")


def test_point(session, pt, scope, delay, findings, o):
    base = baseline(session, pt, scope, delay, o["samples"])
    if base is None:
        return "no_baseline"
    sqli_hit = False

    er = error_sqli(session, pt, base, scope, delay)
    if er:
        sig, confirmed = er
        record(findings, pt, "sqli", "high" if confirmed else "medium",
               f"SQL error on break{'; balanced clean' if confirmed else ''}: {sig!r}", "1'")
        sqli_hit = True

    if not base["dynamic"] and not o["fast"]:
        if boolean_sqli(session, pt, base, scope, delay):
            record(findings, pt, "sqli", "high",
                   "boolean differential confirmed (1=1 ~ baseline, 1=2 differs)", "1' AND 1=1-- -")
            sqli_hit = True

    if o["time"] and not o["fast"] and not sqli_hit:
        eng = time_sqli(session, pt, base, scope, delay, o["sleep"])
        if eng:
            record(findings, pt, "sqli", "high",
                   f"blind SQLi: {eng} SLEEP(N) delay scales with N, fast on SLEEP(0)", "SLEEP")
            sqli_hit = True

    if o["time"] and not o["fast"]:
        c = cmdi(session, pt, base, scope, delay, o["sleep"])
        if c:
            record(findings, pt, "cmdi", "high", f"blind command injection: delay scales on {c!r}", c)

    if not o["fast"]:
        s = ssti(session, pt, scope, delay)
        if s:
            record(findings, pt, "ssti", "high", "template expression 7*7 evaluated to 49", s)

    if not o["fast"]:
        lf = lfi(session, pt, base, scope, delay)
        if lf:
            record(findings, pt, "lfi", "high",
                   "path traversal / file read signature returned", lf)

    if not o["fast"]:
        cr = crlf(session, pt, scope, delay)
        if cr:
            record(findings, pt, "crlf", "high", "CRLF/header injection confirmed", cr)

    orr = open_redirect(session, pt, scope, delay)
    if orr:
        record(findings, pt, "open-redirect", "high", f"off-site redirect: {orr}", f"https://{EVIL}/")

    rf = reflect_xss(session, pt, scope, delay)
    if rf:
        if rf["survived"]:
            conf = "high" if (rf["ctx"] == "script" or ("<" in rf["survived"] and ">" in rf["survived"])) else "medium"
            record(findings, pt, "xss", conf,
                   f"reflected in {rf['ctx']} context, unencoded {rf['survived']}", rf["probe"])
        else:
            record(findings, pt, "reflection", "low",
                   "reflected but special chars encoded - informational", rf["probe"])

    if not sqli_hit:
        q = send_point(session, pt, "1'", scope, delay)
        if q is not None:
            big = abs(len(q.content) - base["len"]) > max(base["tol"], base["len"] * 0.3)
            errst = q.status_code >= 500 and q.status_code != base["status"]
            if errst or (big and not base["dynamic"]):
                record(findings, pt, "anomaly", "low",
                       f"status {base['status']}->{q.status_code}, len {base['len']}->{len(q.content)}", "1'")
    return "completed"


def _new_worker_session(base):
    """A per-thread Session for parallel probing.

    requests.Session and its cookie jar are not thread-safe: concurrent
    workers sharing one jar can race on Set-Cookie/redirect handling, and
    iterating the jar (cookie points) while another thread mutates it can
    raise or read a torn state. Each worker gets its own jar, seeded once from
    `base`, while sharing base's urllib3 connection pools (which ARE
    thread-safe) so parallelism adds no extra sockets or memory.
    """
    s = requests.Session()
    s.headers.update(base.headers)
    s.verify = base.verify
    s._read_to = getattr(base, "_read_to", 30)
    s.adapters = base.adapters                 # shared, thread-safe pools
    for c in base.cookies:
        s.cookies.set_cookie(copy.copy(c))
    return s


def main():
    ap = argparse.ArgumentParser(description="mini_scanner 6.0 - detection-only web scanner (learning).")
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("target", nargs="?")
    source.add_argument("--evaluate", metavar="FINDINGS", help="Read saved findings offline without making requests")
    ap.add_argument("--benchmark", metavar="JSON", help="Local labeled cases, surface inventory and auth review")
    ap.add_argument("--metrics-out", metavar="JSON", help="Save a separate aggregate metrics report")
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--authorized", action="store_true",
                    help="Confirm you own the target or have written authorization to test it")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--max-pages", type=int, default=50)
    ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--samples", type=int, default=2)
    ap.add_argument("--sleep", type=int, default=3)
    ap.add_argument("--no-time", action="store_true", help="Skip time-based (blind SQLi + cmdi) probes")
    ap.add_argument("--fast", action="store_true", help="Error SQLi + reflection + redirect only")
    ap.add_argument("--render", action="store_true", help="Use Playwright to render JS and find more points")
    ap.add_argument("--insecure", action="store_true",
                    help="Skip TLS certificate verification (in-scope authorized targets only)")
    ap.add_argument("--login-url", default="")
    ap.add_argument("--login-user", default="")
    ap.add_argument("--login-pass", default="")
    ap.add_argument("--login-userfield", default="username")
    ap.add_argument("--login-passfield", default="password")
    ap.add_argument("--workers", type=int, default=1,
                    help="Parallel workers for point testing (default 1; each worker keeps its own "
                         "cookies; time-based probes stay serialized, so speedup is smaller with them on)")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args()
    try:
        metrics.check_paths(args.evaluate if args.evaluate is not None else args.out,
                            args.benchmark, args.metrics_out)
        benchmark = metrics.Benchmark.from_file(args.benchmark, retain_surface=args.evaluate is None)
        if args.evaluate is not None:
            report = metrics.evaluate_file(args.evaluate, benchmark, DETECTABLE)
            metrics.emit_report(report, args.metrics_out)
            return
    except (OSError, ValueError) as exc:
        ap.error(str(exc))

    if not args.authorized:
        ap.error("live scanning requires --authorized; use it only for targets you are permitted to test")

    if requests is None:
        _load_dependencies()
    if requests is None:
        ap.error("Missing dependencies. Activate your venv or install requests and beautifulsoup4")
    _STATS.update(requests=0, html_pages=0)
    start = time.perf_counter()
    cpu_start = time.process_time()

    host = urlparse(args.target).hostname
    if not host:
        sys.exit("Bad target URL - include scheme, e.g. https://host/")
    scope = Scope([host, *args.scope])

    session = requests.Session()
    session.headers["User-Agent"] = "mini-scanner/6.0 (authorized testing only)"
    session._read_to = max(30, args.sleep * 2 + 15)   # read timeout headroom for SLEEP(N) probes
    if args.insecure:
        session.verify = False
        requests.packages.urllib3.disable_warnings()
    for part in args.cookie.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            session.cookies.set(k.strip(), v.strip())

    print("=" * 78)
    print(" mini_scanner 6.0 - DETECT & REPORT only. Authorized / in-scope targets only.")
    print(f" Scope: {', '.join(sorted(scope.hosts))}   Delay: {args.delay}s"
          f"   Time-based: {'OFF' if (args.no_time or args.fast) else f'ON({args.sleep}s)'}"
          f"   Mode: {'fast' if args.fast else 'full'}   Render: {'ON' if args.render else 'OFF'}")
    print("=" * 78)

    if args.login_url and args.login_user:
        login(session, args, scope, args.delay)

    findings = {}
    passive_checks(session, args.target, scope, args.delay, findings)

    crawl_start = time.perf_counter()
    points = {(p["loc"], p["method"], p["action"], p["target"]): p
              for p in crawl(session, args.target, scope, args.delay, args.max_pages, findings)}
    crawl_seconds = time.perf_counter() - crawl_start
    if args.render:
        for p in render_discover(args.target, session, scope).values():
            points.setdefault((p["loc"], p["method"], p["action"], p["target"]), p)
    points = list(points.values())
    print(f"\n[*] {len(points)} injection point(s). Probing (high/medium/low = confidence)...\n")

    o = {"samples": args.samples, "fast": args.fast, "time": not args.no_time, "sleep": args.sleep}
    workers = max(1, args.workers)

    active_workers = peak_workers = 0
    worker_local = threading.local()

    def worker_session():
        s = getattr(worker_local, "s", None)
        if s is None:
            s = _new_worker_session(session)
            worker_local.s = s
        return s

    def run_pt(pt):
        nonlocal active_workers, peak_workers
        with _LOCK:
            active_workers += 1
            peak_workers = max(peak_workers, active_workers)
        try:
            # Single-worker runs reuse the one session unchanged; parallel runs
            # get a thread-local session so the cookie jar is never shared.
            sess = session if workers == 1 else worker_session()
            return test_point(sess, pt, scope, args.delay, findings, o)
        except Exception as e:
            print(f"  [!] error testing {pt.get('loc')}:{pt.get('target')}: {e}")
            return "failed"
        finally:
            with _LOCK:
                active_workers -= 1

    if workers == 1:
        outcomes = [run_pt(pt) for pt in points]
    else:
        print(f"[*] testing with {workers} parallel workers "
              f"(cookies isolated per worker; timing probes stay serialized)\n")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            outcomes = list(ex.map(run_pt, points))

    out = sorted(findings.values(), key=lambda f: -RANK[f["confidence"]])
    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)

    print(f"\n[*] Done. {len(out)} finding(s) -> {args.out}")
    run = metrics.run_summary(
        benchmark, points, outcomes, **_STATS, elapsed=time.perf_counter() - start,
        cpu_seconds=time.process_time() - cpu_start, crawl_seconds=crawl_seconds,
        workers=workers, peak_workers=peak_workers, max_pages=args.max_pages,
        login_requested=bool(args.login_url and args.login_user),
        cookie_supplied=bool(args.cookie), render_requested=args.render,
    )
    try:
        metrics.emit_report(metrics.build_report(out, benchmark, DETECTABLE, run), args.metrics_out)
    except (OSError, ValueError) as exc:
        ap.error(str(exc))


if __name__ == "__main__":
    main()
