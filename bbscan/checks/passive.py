"""Site-level and passive per-page checks.

"Site" checks send a few special requests once per website: headers, CORS,
the Host header, HTTP methods, files that should not be public. "Page" checks
only read what the crawler downloaded anyway: stack traces, secrets, cookie
flags, outdated JavaScript libraries. They never cost an extra request.
"""

# Page content and response headers come from another system. They may contain private
# information even when the page is publicly readable.
import re
from urllib.parse import urlparse

from . import Check, register
from .xss import EVIL
from ..util import Prefiltered, origin_of, rand_token

# -- signatures ----------------------------------------------------------------------
# Texts of stack traces and debug pages, searched in every crawled page. Each pattern comes with
# the fixed words it needs (see util.Prefiltered): the result is the same, but a large page
# without these words is not searched for 25-35 ms. tests/test_detector_logic.py has a sample
# for each pattern.
TRACE_PATTERNS = [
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
    r"Whitelabel Error Page",
    r"PHP (Fatal|Parse) error:",
    r"Fatal error: Uncaught",
    r"django\.core\.exceptions\.",
    r"ActiveRecord::\w+Error",
    r"Exception in thread \"",
]
TRACE_RE = Prefiltered(re.compile("|".join(TRACE_PATTERNS), re.IGNORECASE), (
    "traceback (most recent call last)", "werkzeug debugger", "debug = true", "error</b>",
    "<b>warning</b>", ".java:", "server error in '", "<title>runtime error</title>", "goroutine ",
    "system.nullreferenceexception", "system.invalidoperationexception",
    "system.indexoutofrangeexception", "whitelabel error page", "php fatal error:",
    "php parse error:", "fatal error: uncaught", "django.core.exceptions.", "activerecord::",
    "exception in thread \""))


def _secret(rx, *words):
    """A pattern that is only tried on texts containing one of the `words` (much faster)."""
    return Prefiltered(re.compile(rx), words)


# Keys and tokens whose format is unmistakable. Vaguer patterns ("password =")
# are left out on purpose: they would mostly report harmless texts.
SECRET_PATTERNS = [
    # keys ending in EXAMPLE are the ones printed in Amazon's documentation
    ("AWS access key id", _secret(r"\b(?:AKIA|ASIA)(?![0-9A-Z]{9}EXAMPLE)[0-9A-Z]{16}\b",
                                  "AKIA", "ASIA")),
    ("Google API key", _secret(r"\bAIza[0-9A-Za-z_\-]{35}\b", "AIza")),
    ("Slack token", _secret(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b", "xox")),
    ("Slack webhook", _secret(r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/"
                              r"[0-9A-Za-z]{24}", "hooks.slack.com/services/")),
    ("Stripe live key", _secret(r"\b[sr]k_live_[0-9A-Za-z]{24,}\b", "k_live_")),
    ("GitHub token", _secret(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b|\bgithub_pat_[0-9A-Za-z_]{70,}",
                             "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
    ("Google OAuth secret", _secret(r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b", "GOCSPX-")),
    ("private key block", _secret(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?"
                                  r"PRIVATE KEY-----", "PRIVATE KEY-----")),
    ("SendGrid key", _secret(r"\bSG\.[\w-]{22}\.[\w-]{43}\b", "SG.")),
    ("Twilio API key", _secret(r"\bSK[0-9a-fA-F]{32}\b", "SK")),
    ("OpenAI key", _secret(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}",
                           "T3BlbkFJ")),
    ("Anthropic key", _secret(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}", "sk-ant-")),
    ("Azure storage key", _secret(r"AccountKey=[A-Za-z0-9+/=]{86,88}", "AccountKey=")),
    ("npm token", _secret(r"\bnpm_[A-Za-z0-9]{36}\b", "npm_")),
    ("Shopify token", _secret(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
                              "shpat_", "shpca_", "shppa_", "shpss_")),
]

# Files that end up on web servers by accident:
# (path, signature of the real file, html allowed, binary)
SENSITIVE_FILES = [
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion", re.I), False, False),
    ("/.git/HEAD", re.compile(r"^ref:\s+refs/", re.M), False, False),
    ("/.git/index", re.compile(rb"^DIRC"), False, True),
    ("/.svn/entries", re.compile(r"(?m)^\d+\s*$"), False, False),
    ("/.svn/wc.db", re.compile(rb"^SQLite format 3"), False, True),
    ("/.env", re.compile(r"(?m)^[A-Z][A-Z0-9_]{2,}="), False, False),
    ("/.DS_Store", re.compile(rb"^\x00\x00\x00\x01Bud1"), False, True),
    ("/.htpasswd", re.compile(r"(?m)^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\})"), False, False),
    ("/.npmrc", re.compile(r"_authToken\s*="), False, False),
    ("/.aws/credentials", re.compile(r"aws_access_key_id", re.I), False, False),
    ("/docker-compose.yml", re.compile(r"(?m)^services:\s*$"), False, False),
    ("/web.config", re.compile(r"<configuration\b", re.I), False, False),
    ("/config.php.bak", re.compile(r"<\?php"), False, False),
    ("/wp-config.php.bak", re.compile(r"DB_PASSWORD"), False, False),
    ("/id_rsa", re.compile(r"-----BEGIN (RSA|OPENSSH) PRIVATE KEY-----"), False, False),
    ("/backup.sql", re.compile(r"(?i)CREATE TABLE|INSERT INTO"), False, False),
    ("/dump.sql", re.compile(r"(?i)CREATE TABLE|INSERT INTO"), False, False),
    ("/storage/logs/laravel.log",
     re.compile(r"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \w+\.(ERROR|INFO)"), False, False),
    ("/wp-content/debug.log", re.compile(r"PHP (Notice|Warning|Fatal error)"), False, False),
    ("/actuator/env", re.compile(r"\"(activeProfiles|propertySources)\""), False, False),
    ("/.vscode/sftp.json", re.compile(r"\"(password|host)\"\s*:"), False, False),
    ("/.idea/workspace.xml", re.compile(r"<project version="), False, False),
    ("/phpinfo.php", re.compile(r"<title>phpinfo\(\)", re.I), True, False),
    ("/info.php", re.compile(r"<title>phpinfo\(\)", re.I), True, False),
    ("/server-status", re.compile(r"Apache Server Status", re.I), True, False),
    ("/server-info", re.compile(r"Apache Server Information", re.I), True, False),
    ("/elmah.axd", re.compile(r"Error Log for", re.I), True, False),
    ("/trace.axd", re.compile(r"Application Trace", re.I), True, False),
]


# -- cookies -----------------------------------------------------------------------------
# Scripts have to read these (they copy the value into a request header), so
# HttpOnly would break the CSRF protection they belong to.
SCRIPT_COOKIE = re.compile(r"(?i)csrf|xsrf")
# Cookies worth stealing: they identify the visitor. lang=en or theme=dark do not.
SESSION_COOKIE = re.compile(r"(?i)sess|^sid|sid$|auth|token|jwt|login|remember|user|account|"
                            r"ident|^id$")


def site_response(ctx, url):
    """One cached GET per origin for the passive header checks."""
    key = ("site_resp", url)
    with ctx.kb_lock:
        if key in ctx.kb:
            return ctx.kb[key]
    r = ctx.get(url, persist_cookies=True)
    with ctx.kb_lock:
        ctx.kb[key] = r
    return r


def parse_set_cookie(header):
    """("sid", "abc", {"path": "/", "httponly": ""}) from a Set-Cookie header."""
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name.strip(), value, attrs


def is_deletion(value, attrs):
    """Logout and cleanup answers delete a cookie: its flags do not matter."""
    return value.strip('" ') in ("", "deleted") or attrs.get("max-age", "").startswith(("0", "-")) \
        or bool(re.search(r"\b19[67]\d\b", attrs.get("expires", "")))


def _needs_httponly(name, value):
    """Is this a cookie that a script on the page should not be able to read?"""
    if SCRIPT_COOKIE.search(name):
        return False
    # a long mix of letters and digits is an identifier, whatever it is called
    is_id = len(value) >= 16 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value)
    return bool(SESSION_COOKIE.search(name) or is_id)


def check_set_cookies(ctx, url, resp):
    """Missing Secure, HttpOnly and SameSite settings of the cookies that an answer sets."""
    https = url.startswith("https:")
    for raw in resp.set_cookies:
        name, value, attrs = parse_set_cookie(raw)
        if not name or is_deletion(value, attrs):
            continue
        if https and "secure" not in attrs:
            ctx.report("misconfig", "high", f"cookie {name} is missing the Secure flag", url=url,
                       detail=f"cookie-secure:{name}", resp=resp, cwe="CWE-614")
        if "httponly" not in attrs and _needs_httponly(name, value):
            ctx.report("misconfig", "high", f"cookie {name} is missing the HttpOnly flag", url=url,
                       detail=f"cookie-httponly:{name}", resp=resp, cwe="CWE-1004")
        if attrs.get("samesite", "").lower() == "none" and "secure" not in attrs:
            ctx.report("misconfig", "high", f"cookie {name} is SameSite=None without Secure",
                       url=url, detail=f"cookie-samesite:{name}", resp=resp, cwe="CWE-1275")


# -- security headers ----------------------------------------------------------------------
_META_CSP = re.compile(r"(?i)<meta[^>]+http-equiv\s*=\s*[\"']?content-security-policy[\"'\s>]")


def csp_weaknesses(csp):
    """What makes a Content-Security-Policy useless against injected scripts.

    Follows the rules of browsers: script-src wins over default-src, a nonce
    or hash switches 'unsafe-inline' off, and 'strict-dynamic' makes them
    ignore host names and schemes as well."""
    directives = {}
    for part in csp.split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    sources = directives.get("script-src", directives.get("default-src"))
    if sources is None:
        return ["no script-src or default-src: scripts are not restricted"]
    trusted = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    weak = []
    if "'unsafe-inline'" in sources and not trusted:
        weak.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        weak.append("'unsafe-eval'")
    if not (trusted and "'strict-dynamic'" in sources):
        weak += [s for s in ("http:", "https:", "data:") if s in sources]
        if "*" in sources:
            weak.append("* wildcard")
    return weak


@register
class SecurityHeaders(Check):
    name = "headers"
    kind = "site"
    order = 10
    fast = True
    description = "Missing or weak security headers, version banners, cookie flags"

    def run(self, ctx, url):
        r = site_response(ctx, url)
        if r is None:
            return
        h, https = r.headers, url.startswith("https:")
        # -- headers that are not there
        csp = h.get("Content-Security-Policy", "")
        # JSON and files are never displayed as a page: no frames, no scripts
        is_page = r.is_html or not r.content_type
        missing = []
        if is_page and not csp and not _META_CSP.search(r.text[:20000] if r.body else ""):
            missing.append("Content-Security-Policy")
        if is_page and "X-Frame-Options" not in h and "frame-ancestors" not in csp.lower():
            missing.append("X-Frame-Options / frame-ancestors (clickjacking)")
        if h.get("X-Content-Type-Options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        if https and "Strict-Transport-Security" not in h:
            missing.append("Strict-Transport-Security")
        if is_page and "Referrer-Policy" not in h:
            missing.append("Referrer-Policy")
        for m in missing:
            ctx.report("misconfig", "high", f"missing header: {m}", url=url, detail=f"header:{m}",
                       resp=r, severity="low")
        # -- headers that are there but too weak
        if https and "Strict-Transport-Security" in h:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", h["Strict-Transport-Security"], re.I)
            if m and int(m.group(1)) < 15552000:
                ctx.report("misconfig", "high", f"HSTS max-age is short ({m.group(1)}s < 180 days)",
                           url=url, detail="hsts-short", resp=r, severity="low", cwe="CWE-319")
        weak = csp_weaknesses(csp) if csp and is_page else ()
        if weak:
            ctx.report("misconfig", "high", f"weak CSP script policy: {', '.join(weak)}",
                       url=url, detail="csp-weak", resp=r)
        # -- banners that tell attackers what is running
        if h.get("Server"):
            ctx.report("info", "high", f"Server banner: {h['Server']}", url=url,
                       detail="server-banner", resp=r)
        if h.get("X-Powered-By"):
            ctx.report("info", "high", f"X-Powered-By banner: {h['X-Powered-By']}", url=url,
                       detail="powered-by", resp=r)
        check_set_cookies(ctx, url, r)


@register
class CookieFlagsPage(Check):
    """Set-Cookie on every crawled response, not only the start page."""
    name = "cookie-flags"
    kind = "page"
    order = 10
    fast = True
    description = "Cookies without Secure / HttpOnly / SameSite"

    def run(self, ctx, resp, page):
        """Look at the cookies of every page that sets some."""
        if resp.set_cookies:
            check_set_cookies(ctx, origin_of(resp.url), resp)


# -- cross-origin access (CORS) ---------------------------------------------------------------
API_PATH = re.compile(r"(?i)/(api|rest|graphql|gql|v\d+|services?|ajax|rpc)(/|$|\.)")


def cors_candidates(ctx, url, limit=6):
    """The page itself plus up to `limit` API endpoints of the same origin:
    CORS is usually configured on API routes, not on the HTML front page."""
    origin = origin_of(url)
    out, seen = [url], {urlparse(url).path or "/"}
    crawl = ctx.crawl
    if crawl is None:
        return out
    pool = sorted(getattr(crawl, "api_urls", ()))
    pool += [pt.action for pt in crawl.points.values()
             if pt.method == "GET" and API_PATH.search(urlparse(pt.action).path)]
    for u in pool:
        path = urlparse(u).path or "/"
        if path in seen or origin_of(u) != origin:
            continue
        seen.add(path)
        out.append(u)
        if len(out) > limit:
            break
    return out


@register
class Cors(Check):
    name = "cors"
    kind = "site"
    order = 20
    fast = True
    after_crawl = True          # needs the crawl's API endpoints
    description = "May foreign websites read answers? (CORS)"

    def run(self, ctx, url):
        """Test the start page and a few API addresses."""
        for u in cors_candidates(ctx, url):
            self._test(ctx, u)

    @staticmethod
    def _test(ctx, url):
        host = urlparse(url).hostname or ""
        origins = [(f"https://{EVIL}", "arbitrary origin"), ("null", "the 'null' origin"),
                   (f"https://{host}.{EVIL}", "an attacker domain that starts with the site name"),
                   (f"https://evil{host}", "an attacker domain that ends with the site name")]
        for origin, label in origins:
            rc = ctx.get(url, headers={"Origin": origin})
            if rc is None:
                continue
            acao = rc.headers.get("Access-Control-Allow-Origin", "")
            acac = rc.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
            if acao == origin:
                vector = ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N" if acac
                          else "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N")
                ctx.report("cors", "high", f"reflects {label} ({origin}) (credentials={acac})",
                           url=url, detail=f"cors:{label}", resp=rc, vector=vector)
                if label == "arbitrary origin":
                    return   # the bypass variants add nothing once any origin is reflected


# -- questions to the server ------------------------------------------------------------------
@register
class HostHeader(Check):
    """Does the site build links from a host name the visitor can choose?
    A random name is used, so that nothing on the page matches by chance."""
    name = "host-header"
    kind = "site"
    order = 30
    fast = True
    description = "Host / X-Forwarded-Host copied into links and redirects"

    def run(self, ctx, url):
        """Two requests: a foreign X-Forwarded-Host, then a foreign Host. A page that uses such a
        name for its links can send visitors to somebody else's server."""
        fake = f"zq{rand_token(8)}.{EVIL}"
        rh = ctx.get(url, headers={"X-Forwarded-Host": fake}, allow_redirects=False)
        if rh is not None:
            loc = rh.headers.get("Location", "")
            if fake in loc:
                ctx.report("host-header", "high", f"X-Forwarded-Host ({fake}) used in the redirect "
                           f"Location: {loc}", url=url, detail="xfh-location", resp=rh)
            elif rh.body and fake in rh.text:
                ctx.report("host-header", "high", f"reflects X-Forwarded-Host ({fake}) into the "
                           f"response", url=url, detail="xfh-body", resp=rh)
        rh2 = ctx.get(url, headers={"Host": fake}, allow_redirects=False)
        if rh2 is not None and rh2.status < 400:
            loc = rh2.headers.get("Location", "")
            if fake in loc or (rh2.body and fake in rh2.text):
                ctx.report("host-header", "medium", f"Host header value ({fake}) is reflected - "
                           f"verify password-reset / cache poisoning", url=url, detail="host-body",
                           resp=rh2)


@register
class Methods(Check):
    name = "methods"
    kind = "site"
    order = 40
    description = "Dangerous HTTP methods, TRACE"

    def run(self, ctx, url):
        # OPTIONS only asks; none of the listed methods is tried out
        ro = ctx.request("OPTIONS", url)
        if ro is not None:
            allow = ro.headers.get("Allow", "") + "," + \
                ro.headers.get("Access-Control-Allow-Methods", "")
            dangerous = [m for m in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT")
                         if re.search(rf"\b{m}\b", allow, re.I)]
            if dangerous:
                ctx.report("methods", "high", f"server advertises methods: {', '.join(dangerous)}",
                           url=url, detail="methods", resp=ro)
        rt = ctx.request("TRACE", url, headers={"X-Probe": "zqtrace"})
        if rt is not None and rt.status == 200 and "TRACE " in rt.text.upper()[:300]:
            ctx.report("xst", "high", "HTTP TRACE enabled (Cross-Site Tracing)", url=url,
                       detail="trace", resp=rt)


@register
class ExposedFiles(Check):
    """Asks for well-known files and compares the content with a signature,
    because many servers answer 200 with a friendly page for missing files."""
    name = "exposed-files"
    kind = "site"
    order = 50
    description = "Configuration, backup and version-control files on the web server"
    # A database dump can be huge, but its first bytes are enough to recognize it.
    HEAD = {"Range": "bytes=0-65535"}

    def run(self, ctx, url):
        root = origin_of(url).rstrip("/")
        # what does this server say about a file that cannot exist?
        soft = ctx.get(root + f"/zq{rand_token(10)}.txt", text_only=True)
        soft_body = (soft.body or b"") if soft is not None and soft.status == 200 else b""

        def real_file(entry):
            """Ask for one file. The answer when it is the real file, else None."""
            path, sig, html_ok, binary = entry
            fr = ctx.get(root + path, allow_redirects=False, headers=self.HEAD)
            if fr is None or fr.status not in (200, 206) or not fr.body:
                return None
            if not html_ok and "html" in fr.content_type.lower():
                return None         # an ordinary page, shown for every missing file
            if not sig.search(fr.body if binary else fr.text):
                return None
            if soft_body and sig.search(soft_body if binary else
                                        soft_body.decode("utf-8", "replace")):
                return None         # the page for missing files looks the same
            return fr

        # The files do not depend on each other: several are requested at the same time.
        for (path, *_), found in zip(SENSITIVE_FILES, ctx.map(real_file, SENSITIVE_FILES)):
            if found is not None:
                ctx.report("exposure", "high", f"sensitive file reachable: {path}",
                           url=root + path, detail=f"file:{path}", resp=found)


# -- which technology runs there? ------------------------------------------------------------
# (where to look, header name, pattern, tag). The tags decide which payloads
# the injection checks send, e.g. Windows or Unix file names.
TECH_RULES = [
    ("header", "Server", r"(?i)nginx", "nginx"), ("header", "Server", r"(?i)apache", "apache"),
    ("header", "Server", r"(?i)microsoft-iis", "iis"), ("header", "Server", r"(?i)cloudflare",
                                                         "cloudflare"),
    ("header", "Server", r"(?i)gunicorn|werkzeug", "python"),
    ("header", "X-Powered-By", r"(?i)php", "php"), ("header", "X-Powered-By", r"(?i)asp\.net",
                                                    "aspnet"),
    ("header", "Server", r"(?i)\bwin(?:32|64|dows)?\b|microsoft", "windows"),
    ("header", "Server", r"(?i)unix|linux|ubuntu|debian|centos|red ?hat|fedora|alpine", "unix"),
    ("header", "X-Powered-By", r"(?i)ubuntu|debian|\+deb\d", "unix"),
    ("header", "X-Powered-By", r"(?i)express", "express"),
    ("header", "X-Powered-By", r"(?i)next\.js", "nextjs"),
    ("header", "X-AspNet-Version", r".", "aspnet"),
    ("header", "X-Generator", r"(?i)drupal", "drupal"),
    ("cookie", None, r"^PHPSESSID$", "php"), ("cookie", None, r"^JSESSIONID$", "java"),
    ("cookie", None, r"^ASP\.NET_SessionId$", "aspnet"),
    ("cookie", None, r"^laravel_session$", "laravel"),
    ("cookie", None, r"^connect\.sid$", "express"),
    # "sessionid" alone is used by many frameworks; Django's CSRF cookie is specific
    ("cookie", None, r"^csrftoken$", "django"), ("cookie", None, r"^ci_session$", "codeigniter"),
    ("cookie", None, r"^wordpress_", "wordpress"),
    ("body", None, r"(?i)<meta name=\"generator\" content=\"WordPress", "wordpress"),
    ("body", None, r"/wp-content/|/wp-includes/", "wordpress"),
    ("body", None, r"(?i)<meta name=\"generator\" content=\"Joomla", "joomla"),
    ("body", None, r"Drupal\.settings|drupal-settings-json", "drupal"),
    ("body", None, r"__NEXT_DATA__", "nextjs"), ("body", None, r"ng-version=", "angular"),
    ("body", None, r"data-reactroot|__REACT_DEVTOOLS", "react"),
    ("body", None, r"csrfmiddlewaretoken", "django"), ("body", None, r"__VIEWSTATE", "aspnet"),
    ("body", None, r"(?i)Whitelabel Error Page", "spring"),
    ("body", None, r"(?i)cdn\.shopify\.com", "shopify"),
    ("body", None, r"(?i)<meta name=\"generator\" content=\"Ghost", "ghost"),
    ("body", None, r"/_nuxt/", "nuxt"), ("body", None, r"(?i)jquery", "jquery"),
]


@register
class TechFingerprint(Check):
    """Later checks ask for the result: templates and command tests depend on it."""
    name = "tech"
    kind = "site"
    order = 5
    fast = True
    description = "Recognizes server software and frameworks"

    def run(self, ctx, url):
        """Compare headers, cookie names and the page with the list of known signs."""
        r = site_response(ctx, url)
        if r is None:
            return
        tags = set()
        text = r.text[:300000] if r.body else ""
        cookie_names = [c.split("=", 1)[0].strip() for c in r.set_cookies] + \
            [n for n, _ in (ctx.profile.cookies() if ctx.profile else [])]
        for where, header, rx, tag in TECH_RULES:
            if where == "header" and re.search(rx, r.headers.get(header, "")):
                tags.add(tag)
            elif where == "cookie" and any(re.search(rx, n) for n in cookie_names):
                tags.add(tag)
            elif where == "body" and text and re.search(rx, text):
                tags.add(tag)
        with ctx.kb_lock:
            ctx.kb.setdefault("tech", set()).update(tags)
        if tags:
            ctx.report("info", "high", f"technologies: {', '.join(sorted(tags))}", url=url,
                       detail="tech")


# -- passive page checks ---------------------------------------------------------
@register
class BodyDisclosure(Check):
    name = "disclosure"
    kind = "page"
    order = 20
    fast = True
    description = "Stack traces, keys / tokens and directory listings in answers"

    def run(self, ctx, resp, page):
        ct = resp.content_type.lower()
        is_script = "javascript" in ct or "ecmascript" in ct
        if not resp.body or not (is_script or any(
                t in ct for t in ("html", "json", "text/plain", "xml"))):
            return
        text = resp.text
        # Script bundles are where keys leak most often. Error texts in them
        # are only part of the program, so those are not looked for.
        for label, rx in SECRET_PATTERNS:
            if rx.search(text):
                ctx.report("secret", "medium", f"possible {label} in response body", url=resp.url,
                           detail=f"secret:{label}", resp=resp)
        if is_script:
            return
        if TRACE_RE.search(text):
            ctx.report("error-disclosure", "high", "framework stack trace / debug page exposed",
                       url=resp.url, detail="trace", resp=resp)
        if ("<title>Index of /" in text or "<h1>Index of /" in text
                or ">[To Parent Directory]<" in text):
            ctx.report("info", "high", "directory listing enabled", url=resp.url,
                       detail="dir-listing", resp=resp, severity="medium", cwe="CWE-548",
                       owasp="A01")


@register
class MixedContent(Check):
    name = "mixed-content"
    kind = "page"
    order = 30
    fast = True
    description = "HTTPS pages that load or submit something over plain HTTP"
    ACTIVE = ("script", "iframe", "frame", "link", "object", "embed")   # can change the page

    def run(self, ctx, resp, page):
        """Scripts and frames over HTTP are worse than pictures; a form is worst of all."""
        if page is None or not resp.url.startswith("https:"):
            return
        active = [u for t, u in page.http_resources if t in self.ACTIVE]
        passive = [u for t, u in page.http_resources if t not in self.ACTIVE]
        if active:
            ctx.report("mixed-content", "high", f"HTTPS page loads active content over HTTP: "
                       f"{active[0]}" + (f" (+{len(active) - 1} more)" if len(active) > 1 else ""),
                       url=resp.url, detail="active")
        elif passive:
            ctx.report("mixed-content", "high", f"HTTPS page loads images/media over HTTP: "
                       f"{passive[0]}", url=resp.url, detail="passive", severity="low")
        for form in page.forms:
            if form.action and form.action.startswith("http:"):
                ctx.report("mixed-content", "high", f"form on an HTTPS page submits over HTTP to "
                           f"{form.action}", url=resp.url, detail=f"form:{form.action}",
                           severity="medium", cwe="CWE-319")


# -- JavaScript libraries with known holes ---------------------------------------------------
# name, regexes that capture the version from a URL or banner,
# [(introduced, fixed, advisory)] - vulnerable when introduced <= version < fixed
JS_LIBS = [
    ("jquery", [r"jquery[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"/jquery/(\d+\.\d+\.\d+)/",
                r"jquery(?:\.min)?\.js\?ver=(\d+\.\d+\.\d+)", r"/\*!? jQuery v(\d+\.\d+\.\d+)"],
     [(None, (1, 9, 0), "CVE-2012-6708 XSS via selector"),
      ((1, 2, 0), (3, 0, 0), "CVE-2015-9251 XSS via cross-domain ajax"),
      (None, (3, 4, 0), "CVE-2019-11358 prototype pollution"),
      ((1, 2, 0), (3, 5, 0), "CVE-2020-11022 / CVE-2020-11023 XSS in htmlPrefilter")]),
    ("jquery-ui", [r"jquery-ui[.-](\d+\.\d+\.\d+)", r"/jqueryui/(\d+\.\d+\.\d+)/",
                   r"jQuery UI - v(\d+\.\d+\.\d+)"],
     [(None, (1, 13, 0), "CVE-2021-41182 / 41183 / 41184 XSS"),
      (None, (1, 13, 2), "CVE-2022-31160 XSS")]),
    ("angularjs", [r"angular(?:js)?[.-](1\.\d+\.\d+)", r"/angular(?:\.js)?/(1\.\d+\.\d+)/",
                   r"AngularJS v(1\.\d+\.\d+)"],
     [(None, (1, 8, 0), "CVE-2020-7676 XSS"),
      ((1, 0, 0), (2, 0, 0), "AngularJS 1.x is end-of-life (no security fixes)")]),
    ("bootstrap", [r"bootstrap[.-](\d+\.\d+\.\d+)", r"/bootstrap/(\d+\.\d+\.\d+)/",
                   r"Bootstrap v(\d+\.\d+\.\d+)"],
     [(None, (3, 4, 1), "CVE-2019-8331 XSS in tooltip/popover"),
      ((4, 0, 0), (4, 3, 1), "CVE-2019-8331 XSS in tooltip/popover")]),
    ("lodash", [r"lodash[.-](\d+\.\d+\.\d+)", r"/lodash(?:\.js)?/(\d+\.\d+\.\d+)/",
                r"lodash (\d+\.\d+\.\d+)"],
     [(None, (4, 17, 12), "CVE-2019-10744 prototype pollution"),
      (None, (4, 17, 21), "CVE-2021-23337 command injection in template")]),
    ("moment", [r"moment[.-](\d+\.\d+\.\d+)", r"/moment(?:\.js)?/(\d+\.\d+\.\d+)/",
                r"//! version : (\d+\.\d+\.\d+)"],
     [((1, 0, 1), (2, 29, 2), "CVE-2022-24785 path traversal"),
      ((2, 18, 0), (2, 29, 4), "CVE-2022-31129 ReDoS")]),
    ("handlebars", [r"handlebars[.-](\d+\.\d+\.\d+)", r"/handlebars(?:\.js)?/(\d+\.\d+\.\d+)/",
                    r"handlebars v(\d+\.\d+\.\d+)"],
     [(None, (4, 7, 7), "CVE-2021-23369 code execution with untrusted templates")]),
    ("dompurify", [r"purify[.-](\d+\.\d+\.\d+)", r"/dompurify/(\d+\.\d+\.\d+)/",
                   r"DOMPurify (\d+\.\d+\.\d+)"],
     [(None, (2, 2, 2), "CVE-2020-26870 mutation XSS")]),
    ("underscore", [r"underscore[.-](\d+\.\d+\.\d+)", r"/underscore(?:\.js)?/(\d+\.\d+\.\d+)/",
                    r"Underscore\.js (\d+\.\d+\.\d+)"],
     [((1, 3, 2), (1, 12, 1), "CVE-2021-23358 code execution in template")]),
    ("knockout", [r"knockout[.-](\d+\.\d+\.\d+)", r"/knockout/(\d+\.\d+\.\d+)/",
                  r"Knockout JavaScript library v(\d+\.\d+\.\d+)"],
     [(None, (3, 5, 0), "CVE-2019-14862 XSS")]),
]


def _ver(s):
    """"3.4.1" -> (3, 4, 1), which compares correctly."""
    return tuple(int(x) for x in s.split(".")[:3])


def vulnerable_versions(text):
    """[(library, version, [advisories])] found in script URLs / banners."""
    found = {}
    for lib, patterns, rules in JS_LIBS:
        for rx in patterns:
            for m in re.finditer(rx, text, re.I):
                found.setdefault((lib, m.group(1)), rules)
    out = []
    for (lib, version), rules in found.items():
        v = _ver(version)
        notes = [note for introduced, fixed, note in rules
                 if (introduced is None or v >= introduced) and v < fixed]
        if notes:
            out.append((lib, version, notes))
    return out


@register
class JsLibraries(Check):
    """Reads the version from file names and from the comment at the start of a script."""
    name = "js-libs"
    kind = "page"
    order = 40
    fast = True
    description = "Outdated JavaScript libraries with known vulnerabilities"

    def run(self, ctx, resp, page):
        """In a page: its script addresses and inline scripts. In a script file: its name and its
        beginning."""
        ct = resp.content_type.lower()
        if page is not None:
            hay = "\n".join(page.scripts) + "\n" + "\n".join(js[:5000] for js in page.inline_js)
        elif "javascript" in ct:
            hay = resp.url + "\n" + resp.text[:20000]
        else:
            return
        for lib, version, notes in vulnerable_versions(hay):
            ctx.report("vulnerable-component", "medium",
                       f"{lib} {version} has known issues: {'; '.join(notes)}", url=resp.url,
                       detail=f"{lib}@{version}")
