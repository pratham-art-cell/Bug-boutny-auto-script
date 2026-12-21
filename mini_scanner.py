import argparse
import json
import re
import sys
import time
import uuid
from collections import deque
from urllib.parse import urljoin, urlparse, urlunparse, urldefrag, parse_qsl

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    sys.exit("Missing dependencies. Activate your venv, then:  "
             "pip install requests beautifulsoup4")

SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*\Wmysqli?_", r"valid MySQL result",
    r"MySqlException", r"PostgreSQL.*ERROR", r"Warning.*\Wpg_",
    r"valid PostgreSQL result", r"org\.postgresql\.util\.PSQLException",
    r"Unclosed quotation mark after the character string",
    r"Microsoft SQL (Server|Native Client)", r"ODBC SQL Server Driver",
    r"System\.Data\.SqlClient\.SqlException", r"ORA-\d{5}", r"Oracle error",
    r"sqlite3\.OperationalError", r"near \".*\": syntax error", r"SQLSTATE\[",
    r"quoted string not properly terminated",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERRORS), re.IGNORECASE)
CSRF_NAMES = re.compile(r"csrf|token|authenticity|verification|nonce", re.I)
REDIRECT_PARAMS = re.compile(r"(redirect|return|url|next|dest|continue|goto|target)", re.I)
XSS_SPECIALS = ["<", ">", '"', "'"]
SKIP_TYPES = {"submit", "button", "image", "file", "reset"}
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
    ("/.env", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}=")),
    ("/server-status", re.compile(r"Apache Server Status", re.I)),
]


class Scope:
    def __init__(self, hosts):
        self.hosts = {h.lower() for h in hosts}

    def allows(self, url):
        p = urlparse(url)
        return (p.scheme in ("http", "https") and p.hostname
                and p.hostname.lower() in self.hosts)


def do_request(session, method, url, scope, delay, params=None, data=None,
               cookies=None, headers=None, allow_redirects=True):
    if not scope.allows(url):
        return None
    time.sleep(delay)
    try:
        if method == "POST":
            return session.post(url, params=params, data=data, cookies=cookies,
                                headers=headers, allow_redirects=allow_redirects, timeout=30)
        return session.get(url, params=params, cookies=cookies, headers=headers,
                           allow_redirects=allow_redirects, timeout=30)
    except requests.RequestException as e:
        print(f"  [!] request failed ({method} {url}): {e}")
        return None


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


def add_form_points(page_url, form, points):
    method = (form.get("method") or "get").strip().upper()
    if method not in ("GET", "POST"):
        method = "GET"
    action, _ = urldefrag(urljoin(page_url, form.get("action") or page_url))
    fields = {}
    for inp in form.find_all(["input", "textarea", "select"]):
        name = inp.get("name")
        if not name or (inp.get("type") or "text").lower() in SKIP_TYPES:
            continue
        fields[name] = inp.get("value") or "1"
    for target in fields:
        key = ("param", method, action, target, tuple(sorted(fields)))
        points.setdefault(key, {"loc": "param", "method": method, "action": action,
                                "params": dict(fields), "target": target})


def add_cookie_points(session, base_url, points):
    for c in session.cookies:
        key = ("cookie", "GET", base_url, c.name)
        points.setdefault(key, {"loc": "cookie", "method": "GET", "action": base_url,
                                "params": {}, "target": c.name})


def login(session, args, scope, delay):
    r = do_request(session, "GET", args.login_url, scope, delay)
    data = {args.login_userfield: args.login_user, args.login_passfield: args.login_pass}
    action = args.login_url
    if r is not None and "text/html" in r.headers.get("Content-Type", ""):
        form = BeautifulSoup(r.text, "html.parser").find("form")
        if form:
            action = urljoin(args.login_url, form.get("action") or args.login_url)
            for inp in form.find_all("input"):
                name, val = inp.get("name"), inp.get("value")
                if name and val and (CSRF_NAMES.search(name) or (inp.get("type") or "").lower() == "hidden"):
                    data.setdefault(name, val)
    resp = do_request(session, "POST", action, scope, delay, data=data)
    print(f"[login] POST {action} -> {resp.status_code if resp else 'ERR'}   "
          f"cookies: {list(session.cookies.keys())}")
    print("[login] VERIFY you're actually logged in (logout link / your name on a page).")


def render_discover(start, session, scope):
    """OPTIONAL: use Playwright to render JS and discover extra links/forms."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        print("[render] Playwright not installed - skipping JS rendering.")
        print("         Enable with:  pip install playwright && playwright install chromium")
        return {}
    pts = {}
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
            page.goto(start, wait_until="networkidle", timeout=20000)
            soup = BeautifulSoup(page.content(), "html.parser")
            for a in soup.find_all("a", href=True):
                link, _ = urldefrag(urljoin(start, a["href"]))
                if scope.allows(link):
                    add_query_points(link, pts)
            for form in soup.find_all("form"):
                add_form_points(start, form, pts)
            browser.close()
    except Exception as e:
        print(f"[render] rendering failed: {e}")
    print(f"[render] JS rendering discovered {len(pts)} extra point(s).")
    return pts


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
        if r is None or "text/html" not in r.headers.get("Content-Type", ""):
            continue
        print(f"[crawl] {url}  ({r.status_code}, {len(r.text)} bytes)")
        if "<title>Index of /" in r.text or ">[To Parent Directory]<" in r.text:
            record_site(findings, url, "info", "medium", "directory listing enabled")
        add_query_points(url, points)
        soup = BeautifulSoup(r.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link, _ = urldefrag(urljoin(url, a["href"]))
            if scope.allows(link):
                add_query_points(link, points)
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
    params = dict(pt["params"])
    params[pt["target"]] = value
    if pt["method"] == "POST":
        return do_request(session, "POST", pt["action"], scope, delay,
                          data=params, allow_redirects=allow_redirects)
    return do_request(session, "GET", pt["action"], scope, delay,
                      params=params, allow_redirects=allow_redirects)


def fp(r):
    return (r.status_code, len(r.text))


def similar(a, b, tol):
    return a[0] == b[0] and abs(a[1] - b[1]) <= tol


def baseline(session, pt, scope, delay, samples):
    resps = []
    for _ in range(max(2, samples)):
        r = send_point(session, pt, "1", scope, delay)
        if r is None:
            return None
        resps.append(r)
    lens = [len(r.text) for r in resps]
    spread = max(lens) - min(lens)
    soft = max(50, int(max(lens) * 0.05))
    return {"status": resps[-1].status_code, "len": lens[-1], "tol": soft + spread,
            "dynamic": spread > soft, "time": min(r.elapsed.total_seconds() for r in resps),
            "sqlerror": bool(SQL_ERROR_RE.search(resps[-1].text)),
            "lfi": bool(LFI_RE.search(resps[-1].text))}


# ---- detectors (each returns evidence or None; all detection-only) --------
def error_sqli(session, pt, base, scope, delay):
    if base["sqlerror"]:
        return None
    # try both single- and double-quote string contexts
    for breaker, balancer in (("1'", "1'-- -"), ('1"', '1"-- -')):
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
    for t, f in [("1' AND 1=1-- -", "1' AND 1=2-- -"), ("1 AND 1=1", "1 AND 1=2")]:
        rt, rf = send_point(session, pt, t, scope, delay), send_point(session, pt, f, scope, delay)
        if rt is None or rf is None:
            continue
        if (similar(fp(rt), bfp, tol) and not similar(fp(rf), bfp, tol)
                and not similar(fp(rf), fp(rt), tol)):
            return t
    return None


def _delay_confirmed(session, pt, scope, delay, tmpl, sleep, hi, lo):
    """True only if a 0-second control stays fast AND two SLEEP(N) probes
    both exceed the high threshold - kills network-jitter false positives."""
    fast = send_point(session, pt, tmpl.format(n=0), scope, delay)
    if fast is None or fast.elapsed.total_seconds() >= lo:
        return False
    for _ in range(2):
        s = send_point(session, pt, tmpl.format(n=sleep), scope, delay)
        if s is None or s.elapsed.total_seconds() < hi:
            return False
    return True


def time_sqli(session, pt, base, scope, delay, sleep):
    hi, lo = base["time"] + sleep * 0.8, base["time"] + sleep * 0.5
    engines = [
        ("MySQL",      "1' AND SLEEP({n})-- -"),
        ("MySQL/num",  "1 AND SLEEP({n})"),
        ("PostgreSQL", "1'||pg_sleep({n})-- -"),
        ("MSSQL",      "1';WAITFOR DELAY '0:0:{n}'-- -"),
    ]
    for engine, tmpl in engines:
        if _delay_confirmed(session, pt, scope, delay, tmpl, sleep, hi, lo):
            return engine
    return None


def cmdi(session, pt, base, scope, delay, sleep):
    hi, lo = base["time"] + sleep * 0.8, base["time"] + sleep * 0.5
    for tmpl in ["1; sleep {n}", "1| sleep {n}", "1$(sleep {n})", "1`sleep {n}`", "1|| sleep {n}"]:
        if _delay_confirmed(session, pt, scope, delay, tmpl, sleep, hi, lo):
            return tmpl.format(n=sleep)
    return None


def lfi(session, pt, base, scope, delay):
    """Path traversal / local file read - detected by OS file signature only."""
    if base["lfi"]:
        return None
    for probe in LFI_PROBES:
        r = send_point(session, pt, probe, scope, delay)
        if r is not None and LFI_RE.search(r.text):
            return probe
    return None


def ssti(session, pt, scope, delay):
    marker = "zqx" + uuid.uuid4().hex[:6]
    probes = (
        f"{marker}{{{{7*7}}}}{marker}",    # Jinja2 / Twig / Angular
        f"{marker}${{7*7}}{marker}",       # FreeMarker / JSP EL / Thymeleaf
        f"{marker}<%= 7*7 %>{marker}",     # ERB / EJS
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
    if getattr(r, "is_redirect", False) and EVIL in loc:
        return loc
    return None


def reflect_xss(session, pt, scope, delay):
    marker = "zqx" + uuid.uuid4().hex[:8]
    probe = marker + "\"'<>"
    r1 = send_point(session, pt, probe, scope, delay)
    if r1 is None or marker not in r1.text:
        return None
    r2 = send_point(session, pt, probe, scope, delay)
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
            record_site(findings, base_url, "cors",
                        "high" if acac else "medium",
                        f"reflects arbitrary Origin (credentials={acac})")

    # Host-header reflection: does the app echo an attacker X-Forwarded-Host?
    rh = do_request(session, "GET", base_url, scope, delay, headers={"X-Forwarded-Host": EVIL})
    if rh is not None and EVIL in rh.text:
        record_site(findings, base_url, "host-header", "medium",
                    f"reflects X-Forwarded-Host ({EVIL}) into the response")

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
    if key in findings:
        return
    findings[key] = {"type": vclass, "confidence": conf, "location": "site",
                     "method": "-", "url": url, "param": "-",
                     "evidence": evidence, "request": f"GET {url}"}
    print(f"  [+] {conf.upper():6} {vclass:10} site @ {url} - {evidence}")


def record(findings, pt, vclass, conf, evidence, value):
    key = (pt["loc"], pt["method"], pt["action"], pt["target"], vclass)
    cur = findings.get(key)
    if cur and RANK[cur["confidence"]] >= RANK[conf]:
        return
    findings[key] = {"type": vclass, "confidence": conf, "location": pt["loc"],
                     "method": pt["method"], "url": pt["action"], "param": pt["target"],
                     "evidence": evidence,
                     "request": f'{pt["method"]} {pt["action"]} [{pt["loc"]}:{pt["target"]}={value}]'}
    print(f"  [+] {conf.upper():6} {vclass:10} {pt['loc']}:{pt['target']} @ {pt['action']} - {evidence}")


def test_point(session, pt, scope, delay, findings, o):
    base = baseline(session, pt, scope, delay, o["samples"])
    if base is None:
        return
    sqli_hit = False

    er = error_sqli(session, pt, base, scope, delay)
    if er:
        sig, confirmed = er
        record(findings, pt, "sqli", "high" if confirmed else "medium",
               f"SQL error on quote{'; balanced clean' if confirmed else ''}: {sig!r}", "1'")
        sqli_hit = True

    if not base["dynamic"] and not o["fast"]:
        if boolean_sqli(session, pt, base, scope, delay):
            record(findings, pt, "sqli", "high", "boolean differential confirmed (1=1 ~ baseline, 1=2 differs)", "1' AND 1=1-- -")
            sqli_hit = True

    if o["time"] and not o["fast"] and not sqli_hit:
        eng = time_sqli(session, pt, base, scope, delay, o["sleep"])
        if eng:
            record(findings, pt, "sqli", "high", f"blind SQLi: ~{o['sleep']}s delay on {eng} SLEEP(N), fast on SLEEP(0)", "SLEEP")
            sqli_hit = True

    if o["time"] and not o["fast"]:
        c = cmdi(session, pt, base, scope, delay, o["sleep"])
        if c:
            record(findings, pt, "cmdi", "high", f"blind command injection: ~{o['sleep']}s delay on {c!r}", c)

    if not o["fast"]:
        s = ssti(session, pt, scope, delay)
        if s:
            record(findings, pt, "ssti", "high", "template expression 7*7 evaluated to 49", s)

    if not o["fast"]:
        lf = lfi(session, pt, base, scope, delay)
        if lf:
            record(findings, pt, "lfi", "high",
                   "path traversal: OS file signature returned (/etc/passwd or win.ini)", lf)

    orr = open_redirect(session, pt, scope, delay)
    if orr:
        record(findings, pt, "open-redirect", "high", f"redirects off-site to {orr}", f"https://{EVIL}/")

    rf = reflect_xss(session, pt, scope, delay)
    if rf:
        if rf["survived"]:
            conf = "high" if (rf["ctx"] == "script" or ("<" in rf["survived"] and ">" in rf["survived"])) else "medium"
            record(findings, pt, "xss", conf, f"reflected in {rf['ctx']} context, unencoded {rf['survived']}", rf["probe"])
        else:
            record(findings, pt, "reflection", "low", "reflected but special chars encoded - informational", rf["probe"])

    if not sqli_hit:
        q = send_point(session, pt, "1'", scope, delay)
        if q is not None:
            big = abs(len(q.text) - base["len"]) > max(base["tol"], base["len"] * 0.3)
            errst = q.status_code >= 500 and q.status_code != base["status"]
            if errst or (big and not base["dynamic"]):
                record(findings, pt, "anomaly", "low",
                       f"status {base['status']}->{q.status_code}, len {base['len']}->{len(q.text)}", "1'")


def main():
    ap = argparse.ArgumentParser(description="Max-coverage, confirmation-first web scanner (learning).")
    ap.add_argument("target")
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--cookie", default="")
    ap.add_argument("--max-pages", type=int, default=50)
    ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--samples", type=int, default=2)
    ap.add_argument("--sleep", type=int, default=3)
    ap.add_argument("--no-time", action="store_true", help="Skip time-based (blind SQLi + cmdi) probes")
    ap.add_argument("--fast", action="store_true", help="Error SQLi + reflection + redirect only")
    ap.add_argument("--render", action="store_true", help="Use Playwright to render JS and find more points")
    ap.add_argument("--login-url", default="")
    ap.add_argument("--login-user", default="")
    ap.add_argument("--login-pass", default="")
    ap.add_argument("--login-userfield", default="username")
    ap.add_argument("--login-passfield", default="password")
    ap.add_argument("--out", default="findings.json")
    args = ap.parse_args()

    host = urlparse(args.target).hostname
    if not host:
        sys.exit("Bad target URL - include scheme, e.g. https://host/")
    scope = Scope([host, *args.scope])

    session = requests.Session()
    session.headers["User-Agent"] = "mini-scanner/5.0 (authorized testing only)"
    for part in args.cookie.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            session.cookies.set(k.strip(), v.strip())

    print("=" * 76)
    print(" mini_scanner 5.0 - DETECT & REPORT only. Authorized / in-scope targets only.")
    print(f" Scope: {', '.join(sorted(scope.hosts))}   Delay: {args.delay}s"
          f"   Time-based: {'OFF' if (args.no_time or args.fast) else f'ON({args.sleep}s)'}"
          f"   Mode: {'fast' if args.fast else 'full'}   Render: {'ON' if args.render else 'OFF'}")
    print("=" * 76)

    if args.login_url and args.login_user:
        login(session, args, scope, args.delay)

    findings = {}
    passive_checks(session, args.target, scope, args.delay, findings)

    points = {(p["loc"], p["method"], p["action"], p["target"]): p
              for p in crawl(session, args.target, scope, args.delay, args.max_pages, findings)}
    if args.render:
        for p in render_discover(args.target, session, scope).values():
            points.setdefault((p["loc"], p["method"], p["action"], p["target"]), p)
    points = list(points.values())
    print(f"\n[*] {len(points)} injection point(s). Probing (high/medium/low = confidence)...\n")

    o = {"samples": args.samples, "fast": args.fast, "time": not args.no_time, "sleep": args.sleep}
    for pt in points:
        test_point(session, pt, scope, args.delay, findings, o)

    out = sorted(findings.values(), key=lambda f: -RANK[f["confidence"]])
    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)

    highs = sum(1 for f in out if f["confidence"] == "high")
    print(f"\n[*] Done. {len(out)} finding(s) ({highs} high-confidence) -> {args.out}")
    if out:
        print("    Confirm every finding by hand in Burp before reporting. High-confidence first.")


if __name__ == "__main__":
    main()
