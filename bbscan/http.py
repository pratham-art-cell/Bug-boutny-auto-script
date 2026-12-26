"""The one place that talks HTTP. Every request of a scan goes through this file.

What it takes care of, so that no check has to:

* scope: only the allowed hosts, and never a "do-not-touch" URL (logout, delete...);
  redirects are checked again before they are followed;
* safe mode: refuses form submissions and non-read methods unless allowed;
* ONE speed limit for the whole scan, shared by all workers;
* request / time budgets that stop the scan cleanly;
* noticing when the target blocks the scanner (429 storms, firewall pages);
* memory: response bodies are read with a size cap, binary files are skipped
  when only text is wanted, and each body is decoded to text at most once;
* cookies: sent as one explicit header built from the login profile, so a
  tested cookie never duplicates the real one and a probe's response never
  overwrites the session;
* the request log: one line for every request sent or refused.
"""

# How the parts fit together:
#   Scope        decides WHERE a request may go.
#   Budget       decides HOW MANY requests may start, and until when.
#   RateLimiter  decides WHEN the next one may start.
#   BlockDetector watches the answers and stops or slows the scan.
#   HttpClient   uses all of them; checks only ever call HttpClient.request().
import gzip
import json
import math
import os
import posixpath
import re
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, unquote, unquote_plus, urljoin, urlparse, urlsplit

from . import USER_AGENT
from .util import now_iso, prepare_jsonl, redact_headers, redact_url


def _requests():
    """The `requests` library, imported on first use.

    Offline commands (--help, --list-checks, report) then start without
    loading it. Python remembers imported modules, so later calls are cheap.
    """
    import requests
    import requests.adapters
    import requests.cookies
    return requests


class ScanStopped(Exception):
    """Raised inside workers when the scan must stop (budget, block, Ctrl+C)."""


# Methods that only read, and the methods allowed without extra permission.
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "POST"})

# Links / actions that end a session or destroy data. Matched on path+query
# with a delimiter on both sides, e.g. /logout, /user/5/delete, ?action=remove
DEFAULT_AVOID = re.compile(
    r"(?i)(?:^|[/_.?&=;#\s+-])(?:(?:log|sign)[_\s-]?(?:out|off)|end[_\s-]?session|"
    r"delete|destroy|remove|deactivate|unsubscribe|(?:cancel|close)[_\s-]?account|purge|wipe|"
    r"drop|terminate|revoke)(?:$|[/_.?&=;#\s+-])")

# File extensions that are never text, used when the server names no type.
_BINARY_EXT = re.compile(
    r"(?i)\.(png|jpe?g|gif|webp|bmp|ico|svgz|tiff?|mp[34]|m4[av]|webm|ogg|wav|flac|avi|mov|"
    r"mkv|woff2?|ttf|otf|eot|zip|gz|tgz|bz2|xz|7z|rar|tar|pdf|docx?|xlsx?|pptx?|exe|dll|"
    r"so|dmg|iso|bin|apk|jar|war|class|wasm)$")
# Parts of a Content-Type that mean "this is text worth reading".
_TEXT_CT = ("text/", "json", "xml", "javascript", "ecmascript", "html", "x-www-form-urlencoded",
            "yaml", "graphql", "csv")


def looks_textual(content_type, url=""):
    """True when a response is text, judged by its type or else its extension."""
    ct = (content_type or "").lower()
    if ct:
        return any(t in ct for t in _TEXT_CT)
    return not _BINARY_EXT.search(urlparse(url).path or "")


# -- decoding and encoding ------------------------------------------------------
_CT_CHARSET = re.compile(r"charset=\s*[\"']?([A-Za-z0-9_.:\-]+)", re.I)
_META_CHARSET = re.compile(rb"<meta[^>]{0,200}?charset\s*=\s*[\"']?([A-Za-z0-9_.:\-]+)", re.I)


def decode_body(body, content_type):
    """Bytes -> text, using the charset the server or the page names."""
    if not body:
        return ""
    charset = None
    # 1. the charset in the Content-Type header wins
    m = _CT_CHARSET.search(content_type or "")
    if m:
        charset = m.group(1)
    # 2. an HTML page may name it in a <meta> tag near the top
    elif not content_type or "html" in content_type.lower():
        m = _META_CHARSET.search(body[:4096])
        if m:
            charset = m.group(1).decode("ascii", "ignore")
    if charset:
        try:
            return body.decode(charset, "replace")
        except (LookupError, UnicodeError, ValueError):
            # Unknown name, or a Python codec that is not a text encoding
            # ("hex", "idna"): the target must not be able to crash a check.
            pass
    # 3. UTF-8 is the default of the web
    return body.decode("utf-8", "replace")


def header_safe(value):
    """Make a value legal inside an HTTP header without losing the payload:
    CR, LF, NUL and other controls are percent-encoded (the raw bytes would
    crash the HTTP library), characters beyond Latin-1 are UTF-8 encoded."""
    out = []
    # The HTTP library refuses a header value that starts with a space.
    for ch in str(value).lstrip(" \t"):
        o = ord(ch)
        if o < 0x20 or o == 0x7F:
            out.append("%%%02X" % o)
        elif o > 0xFF:
            out.append(quote(ch, safe=""))
        else:
            out.append(ch)
    return "".join(out)


def cookie_safe(value):
    """Cookie values additionally cannot contain ';' (it splits the header)."""
    return header_safe(value).replace(";", "%3B")


def retry_after(headers):
    """Seconds the 'Retry-After' header asks to wait, or None without one.

    The header holds a number of seconds or a date; both forms are common.
    """
    value = next((str(v).strip() for k, v in (headers or {}).items()
                  if k.lower() == "retry-after"), "")
    if re.fullmatch(r"[0-9]{1,9}", value):
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None                     # missing or not readable
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


class Resp:
    """A response with a capped body that is decoded at most once."""

    # __slots__ stores the fields without a dict per object: thousands of
    # responses pass through a scan, so this keeps each one small.
    __slots__ = ("method", "url", "status", "reason", "headers", "body", "size", "elapsed",
                 "truncated", "skipped_body", "req_headers", "req_body", "req_truncated",
                 "set_cookies", "hops", "_text")

    def __init__(self, method, url, status, reason, headers, body, size, elapsed,
                 truncated=False, skipped_body=False, req_headers=None, req_body=None,
                 set_cookies=(), req_truncated=False):
        # what was asked and answered
        self.method, self.url, self.status, self.reason = method, url, status, reason
        self.headers, self.body, self.size, self.elapsed = headers, body, size, elapsed
        # whether the body was cut at the size cap, or not read at all
        self.truncated, self.skipped_body = truncated, skipped_body
        # the request as sent: the proof shown in the report
        self.req_headers, self.req_body = req_headers, req_body
        self.req_truncated = req_truncated
        self.set_cookies = tuple(set_cookies)
        # earlier redirect answers that led here (bodies dropped, headers kept)
        self.hops = ()
        self._text = None

    @property
    def text(self):
        """The body as text. Decoded on first use, then remembered."""
        if self._text is None:
            self._text = decode_body(self.body, self.content_type)
        return self._text

    @property
    def content_type(self):
        """The Content-Type header, "" when there is none."""
        return self.headers.get("Content-Type", "") if self.headers is not None else ""

    @property
    def is_html(self):
        """Will a browser show this answer as a page?"""
        return "html" in self.content_type.lower()

    @property
    def is_redirect(self):
        """Does this answer send the visitor to another address?"""
        return self.status in (301, 302, 303, 307, 308) and "Location" in self.headers

    @property
    def location(self):
        """Absolute redirect target, or None when it is missing or malformed."""
        loc = self.headers.get("Location")
        if not loc:
            return None
        try:
            # Python reads headers as Latin-1. A path sent as raw UTF-8 has
            # to be decoded again, or the scanner would ask for a wrong URL.
            loc = loc.encode("latin-1").decode("utf-8")
        except UnicodeError:
            pass
        try:
            return urljoin(self.url, loc)
        except ValueError:              # e.g. "http://[bad"
            return None

    # requests-compatible aliases used by older code and plugins
    @property
    def status_code(self):
        return self.status

    @property
    def content(self):
        """The body under the name that the requests library uses for it."""
        return self.body

    def json(self):
        """The body parsed as JSON (ValueError when it is not JSON)."""
        return json.loads(self.body or b"null")

    def drop_body(self):
        """Release the body early (keeps status/size/headers)."""
        self.body = b""
        self._text = None


# -- scope --------------------------------------------------------------------
_URL_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _targets(url):
    """Every spelling of a URL's path+query that a server might act on.

    Yields the raw, decoded and normalized forms, semicolon parameters
    included, so '/%6cogout' and '/x/../logout' are recognised as '/logout'.
    Control characters are not a reason to refuse a request (CRLF and NUL
    probes carry them on purpose); instead every form is ALSO checked with
    them removed, so '/log%0aout' still matches an exclusion for 'logout'.
    """
    p = urlsplit(url)
    path, query = p.path or "/", p.query
    for _ in range(4):                  # decode up to four layers of encoding
        forms = [(path, query)]
        bare = (_URL_CTRL.sub("", path) or "/", _URL_CTRL.sub("", query))
        if bare != (path, query):
            forms.append(bare)
        for pth, qry in forms:
            suffix = "?" + qry if qry else ""
            yield pth, suffix
            # resolve "..", "//" and backslashes the way servers do
            normalized = "/" + posixpath.normpath(pth.replace("\\", "/")).lstrip("/")
            if pth.endswith("/") and normalized != "/":
                normalized += "/"
            if normalized != pth:
                yield normalized, suffix
        decoded = unquote(path), unquote_plus(query)
        if decoded == (path, query):
            return                      # nothing left to decode
        path, query = decoded
    raise ValueError("excessively encoded URL")


def _patterns(values):
    """Compile user-given regular expressions, with a readable error."""
    try:
        return [re.compile(p) for p in values]
    except re.error as exc:
        raise ValueError(f"invalid safety expression: {exc}") from exc


class Scope:
    """Which hosts may be contacted, and which URLs must never be touched."""

    def __init__(self, hosts, excludes=(), default_excludes=True):
        # "*.example.com" becomes the suffix ".example.com"; others match exactly
        self.exact, self.suffixes = set(), []
        for h in hosts:
            h = (h or "").strip().lower()
            if not h:
                continue
            if h.startswith("*."):
                self.suffixes.append(h[1:])
            else:
                self.exact.add(h)
        self.hosts = self.exact  # backwards-compatible attribute
        self.patterns = _patterns(excludes)
        if default_excludes:
            self.patterns.append(DEFAULT_AVOID)

    def host_ok(self, host):
        """True when the host itself is in scope."""
        host = (host or "").lower().rstrip(".")
        return host in self.exact or any(host.endswith(s) for s in self.suffixes)

    def allows(self, url):
        """True for a well-formed http(s)/ws(s) URL on an in-scope host."""
        try:
            p = urlsplit(url)
            # user:password@host and backslashes can hide the real host
            if p.username is not None or "\\" in p.netloc or p.port == 0:
                return False
        except ValueError:
            return False
        return p.scheme in ("http", "https", "ws", "wss") and bool(p.hostname) and \
            self.host_ok(p.hostname)

    def excluded(self, url):
        """Return the pattern that marks `url` as do-not-touch, else None."""
        try:
            for path, suffix in _targets(url):
                for rx in self.patterns:
                    if rx.search(path) or (suffix and rx.search(path + suffix)):
                        return rx.pattern or "empty exclusion"
        except ValueError:
            return "unparseable URL"
        return None


# -- speed limit and budgets ----------------------------------------------------
class RateLimiter:
    """Whole-scan speed limit: request *starts* are spaced `interval` seconds
    apart no matter how many workers run. Can slow down and pause on blocks."""

    def __init__(self, interval, stop_event=None):
        if not math.isfinite(interval) or interval < 0:
            raise ValueError("Invalid request interval")
        self.base = max(0.0, float(interval))   # the speed the user asked for
        self.interval = self.base               # the current, maybe slower, speed
        self._next = 0.0                        # earliest start of the next request
        self._pause_until = 0.0
        self._lock = threading.Lock()
        self.stop_event = stop_event

    def wait(self, budget=None):
        """Block until this request may start, and take its budget slot."""
        # Reserve only at dispatch. Pending workers must see a new pause,
        # a changed interval, a stop signal or an expired deadline.
        while True:
            with self._lock:
                if self.stop_event is not None and self.stop_event.is_set():
                    raise ScanStopped("stopped")
                if budget is not None:
                    budget.check()
                now = time.monotonic()
                delay = max(self._next, self._pause_until) - now
                if delay <= 0:
                    # our turn: count the request and reserve the next slot
                    if budget is not None:
                        budget.take()
                    self._next = now + self.interval
                    return
                if budget is not None and budget.max_seconds:
                    delay = min(delay, budget.remaining_seconds())
                delay = min(delay, threading.TIMEOUT_MAX)
            # Sleep outside the lock so other workers are not held up.
            if self.stop_event is not None:
                if self.stop_event.wait(delay):
                    raise ScanStopped("stopped")
            else:
                time.sleep(delay)

    def slow_down(self, factor=2.0, ceiling=10.0):
        """Widen the gap between requests (never beyond `ceiling` seconds)."""
        with self._lock:
            new = max(self.interval, min(ceiling, max(self.interval * factor, 0.25)))
            self._next += new - self.interval
            self.interval = new

    def recover(self):
        """Drift back towards the normal speed after a healthy response."""
        with self._lock:
            if self.interval > self.base:
                self.interval = max(self.base, self.interval * 0.9)

    def pause(self, seconds):
        """Start nothing new for `seconds`; a longer pause already set wins."""
        with self._lock:
            self._pause_until = max(self._pause_until, time.monotonic() + seconds)


class Budget:
    """Share a single count and deadline across workers.

    A worker can check the time repeatedly without using a request. Only
    take() consumes a slot, while holding the lock that protects the count.
    """

    def __init__(self, max_requests=0, max_seconds=0.0):
        # 0 means "no limit" for both
        self.max_requests = int(max_requests or 0)
        self.max_seconds = float(max_seconds or 0)
        if self.max_requests < 0 or not math.isfinite(self.max_seconds) or self.max_seconds < 0:
            raise ValueError("Invalid request or time limit")
        self.started = time.monotonic()
        self.count = 0
        self._lock = threading.Lock()

    def check_time(self):
        """Stop the scan when the time limit has passed."""
        if self.max_seconds and self.remaining_seconds() <= 0:
            raise ScanStopped(f"time budget reached ({self.max_seconds:g}s)")

    def check(self):
        """Stop the scan when either limit is reached. Uses no slot."""
        with self._lock:
            self._check()

    def _check(self):
        """Stop the scan when the requests or the time are used up. The caller holds the lock."""
        if self.max_requests and self.count >= self.max_requests:
            raise ScanStopped(f"request budget reached ({self.max_requests} requests)")
        self.check_time()

    def take(self):
        """Use one request slot."""
        with self._lock:
            self._check()
            self.count += 1

    def remaining_seconds(self) -> float:
        """Seconds until the deadline; infinity without a time limit."""
        if not self.max_seconds:
            return math.inf
        return max(0.0, self.max_seconds - (time.monotonic() - self.started))


# -- noticing that the target blocks us ---------------------------------------------
# Text that firewalls and bot filters show on their block pages.
WAF_SIGNATURES = [
    ("Cloudflare", re.compile(r"(?i)attention required! \| cloudflare|cf-error-details|"
                              r"cloudflare ray id|/cdn-cgi/challenge-platform|cf-chl-")),
    ("Akamai", re.compile(r"(?i)access denied.{0,300}reference&#32;#\d|reference #\d+\.\w+\.\d+")),
    ("Imperva Incapsula", re.compile(r"(?i)incapsula incident id|_incapsula_resource")),
    ("AWS WAF / CloudFront", re.compile(r"(?i)request blocked\..{0,200}cloudfront|aws waf")),
    ("F5 BIG-IP ASM", re.compile(r"(?i)the requested url was rejected\. please consult with "
                                 r"your administrator")),
    ("Sucuri", re.compile(r"(?i)sucuri website firewall|access denied - sucuri")),
    ("ModSecurity", re.compile(r"(?i)mod_security|modsecurity|this error was generated by "
                               r"mod_security")),
    ("Wordfence", re.compile(r"(?i)generated by wordfence|your access to this site has been "
                             r"limited")),
    ("Barracuda", re.compile(r"(?i)barracuda.{0,40}web application firewall")),
    ("FortiWeb", re.compile(r"(?i)fortiweb|\.fgd_icon")),
    ("Captcha challenge", re.compile(r"(?i)g-recaptcha|hcaptcha\.com|cf-turnstile|"
                                     r"captcha-delivery\.com")),
]
# Headers that only appear on blocked requests.
_BLOCK_HEADERS = ("cf-mitigated", "x-sucuri-block", "x-datadome", "x-amzn-waf-action")
# Statuses that can mean "refused": forbidden, not acceptable, too many, unavailable.
REFUSAL_STATUS = frozenset({403, 406, 429, 503})
# The longest "Retry-After" worth waiting for inside a running scan (seconds).
MAX_RETRY_AFTER = 300.0


class BlockDetector:
    """Notices when the target starts blocking the scanner.

    What happens next is the user's choice (--on-block):
      stop    halt on a 429, a recognized block page or repeated refusals;
      pause   re-request a known-good page; if that fails too, back off;
      ignore  honour a 429's waiting time, otherwise carry on;
      off     do not watch at all.
    """

    def __init__(self, policy="stop", limiter=None, stop_event=None, window=30,
                 trigger_ratio=0.6, max_pauses=3, pause_seconds=30.0, printer=print, budget=None):
        self.policy = policy
        self.limiter = limiter
        self.stop_event = stop_event
        self.budget = budget
        # The last `window` answers, 1 = refused or failed. When at least
        # `trigger_ratio` of them are bad, the target is probably blocking.
        self.window = deque(maxlen=window)
        self._window_size = window
        self.trigger_ratio = trigger_ratio
        self.max_pauses = max_pauses
        self.pause_seconds = pause_seconds
        self.printer = printer
        # Set by the engine: a known-good page request, and a report callback.
        self.canary: Callable[[], bool] | None = None
        self.on_waf: Callable[[str], object] | None = None
        self.waf_seen = set()
        self.blocked_reason = None
        self.pauses = 0
        self.events = Counter()
        self._lock = threading.Lock()
        self._checking = False
        self._last_check = float("-inf")

    @staticmethod
    def _recognise(headers, body_head):
        """Name of the firewall that produced a refusal, or None."""
        for name, rx in WAF_SIGNATURES:
            if rx.search(body_head or ""):
                return name
        if {k.lower() for k in (headers or {})}.intersection(_BLOCK_HEADERS):
            return "WAF (block header)"
        return None

    def _stop(self, reason):
        """End the whole scan cleanly and remember why (the first reason counts)."""
        # Before the signal: a thread that sees it can then look up the reason.
        self.blocked_reason = self.blocked_reason or reason
        with self._lock:
            self.events["blocked"] += 1
        if self.stop_event is not None:
            self.stop_event.set()
        raise ScanStopped(reason)

    def observe(self, status=None, headers=None, body_head="", error=False):
        """Look at one answer (or a connection error) and react to a block."""
        if self.policy == "off":
            return
        refused = status in REFUSAL_STATUS
        bad = error or refused
        name = self._recognise(headers, body_head) if refused else None

        # Several workers report here at once: the shared counters need the lock.
        new_waf = False
        with self._lock:
            if status == 429:
                self.events["429"] += 1
            if error:
                self.events["error"] += 1
            if name and name not in self.waf_seen:
                self.waf_seen.add(name)
                new_waf = True
        if new_waf and self.on_waf is not None and name is not None:
            self.on_waf(name)

        # Policy "stop": the first clear block ends the scan.
        if self.policy == "stop" and (status == 429 or name):
            self._stop(f"HTTP {status} ({name or 'rate limit'})")

        # "Too many requests" / "unavailable": wait as long as the server asks.
        wait = retry_after(headers) if status in (429, 503) else None
        if status == 429 or wait:
            if self.policy == "pause" and wait is not None and wait > MAX_RETRY_AFTER:
                # Better to end now and --resume later than to sleep for hours.
                self._stop(f"HTTP {status}: the target asks for a {wait:.0f}s break "
                           f"(Retry-After)")
            if self.limiter is not None:
                self.limiter.slow_down(2.0)
                self.limiter.pause(min(wait if wait is not None else 2.0, MAX_RETRY_AFTER))

        # Many bad answers in a row: find out whether we are being blocked.
        with self._lock:
            self.window.append(1 if bad else 0)
            full = len(self.window) >= min(15, self._window_size)
            ratio = sum(self.window) / len(self.window)
            should_check = (bad and full and ratio >= self.trigger_ratio and not self._checking
                            and time.monotonic() - self._last_check > 20)
            if should_check:
                self._checking = True   # only one worker investigates
        if not bad and self.limiter is not None:
            self.limiter.recover()
        if should_check:
            try:
                self._investigate()
            finally:
                with self._lock:
                    self._checking = False
                    self._last_check = time.monotonic()
                    self.window.clear()

    def _investigate(self):
        """Decide between 'the payloads are filtered' and 'we are blocked'."""
        if self.policy == "stop":
            self._stop("repeated refusals or connection errors")
        # A known-good page that still answers means only payloads are refused.
        if self.canary is None or self.canary():
            with self._lock:
                self.events["payload_filtering"] += 1
            return
        if self.policy == "ignore":
            self.printer("[block] canary failed but --on-block ignore is set; continuing")
            return
        # Policy "pause": wait longer each time, then try the page again.
        while True:
            self.pauses += 1
            if self.pauses > self.max_pauses:
                self.printer("[block] target appears to be blocking the scanner; "
                             "stopping cleanly.")
                self._stop("target appears to be blocking the scanner "
                           "(a known-good page stopped answering)")
            with self._lock:
                self.events["blocked"] += 1
            pause = self.pause_seconds * self.pauses
            if self.budget is not None:
                pause = min(pause, self.budget.remaining_seconds())
            self.printer(f"[block] known-good page is failing - pausing {pause:.0f}s and "
                         f"slowing down (attempt {self.pauses}/{self.max_pauses})")
            if self.limiter is not None:
                self.limiter.slow_down(2.0)
                self.limiter.pause(pause)
            if self.stop_event is not None and self.stop_event.wait(pause):
                raise ScanStopped("stopped")
            if self.stop_event is None:
                time.sleep(pause)
            if self.budget is not None:
                self.budget.check()
            if self.canary():
                self.printer("[block] canary answers again - resuming at a slower rate")
                return


# -- request log --------------------------------------------------------------
class RequestLog:
    """Everything the scanner sends, one JSON line per request, with times.
    Streams to disk (optionally gzip) - nothing accumulates in memory."""

    # No entry waits longer than this to reach the file. Flushing a gzip stream
    # per entry under the lock serialised the workers on fast scans.
    FLUSH_WINDOW = 0.2

    def __init__(self, path, redact=True):
        """Open the log. A name that ends in .gz means a compressed file."""
        self.path = os.fspath(path)
        self.redact = redact
        self._lock = threading.Lock()
        self.seq = 0
        self._flushed = float("-inf")
        self._timer = None
        self._fh: Any = None
        if self.path.endswith(".gz"):
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self._fh = gzip.open(path, "at", encoding="utf-8", compresslevel=5)
        else:
            prepare_jsonl(path)
            self._fh = open(path, "a", encoding="utf-8", newline="\n")

    def write(self, rec: dict[str, Any]):
        """Append one entry. Secrets are masked unless redaction is off."""
        with self._lock:
            if self._fh is None:
                return                  # already closed
            self.seq += 1
            # Keep logging separate from the caller's request. Masking fields
            # in place could otherwise change the original object.
            rec = dict(rec, seq=self.seq)
            rec.setdefault("t", now_iso())
            if self.redact:
                if "url" in rec:
                    rec["url"] = redact_url(rec["url"])
                for field in ("req_headers", "headers"):
                    if field in rec:
                        rec[field] = redact_headers(rec[field])
                if "error" in rec:
                    # Error details can echo a URL, credentials or a raw body.
                    # Only preserve a short error category in the audit trail.
                    category, sep, _ = str(rec["error"]).partition(":")
                    rec["error"] = (category if sep and re.fullmatch(r"[A-Za-z ]{1,60}", category)
                                    else "request failed")
            self._fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
            now = time.monotonic()
            if now - self._flushed >= self.FLUSH_WINDOW:
                self._fh.flush()          # entries far apart (e.g. --delay 0.5): each one
                self._flushed = now
            elif self._timer is None:     # a burst: one flush when the window closes
                self._timer = threading.Timer(self.FLUSH_WINDOW, self._flush_pending)
                self._timer.daemon = True
                self._timer.start()

    def _flush_pending(self):
        """Timer callback: push the entries of the last burst to disk."""
        with self._lock:
            self._timer = None
            if self._fh is not None:
                self._fh.flush()
                self._flushed = time.monotonic()

    def close(self):
        """Flush and close the file. Safe to call twice."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if self._fh is not None:
                self._fh.close()
                self._fh = None


# -- the client ---------------------------------------------------------------
def _make_null_jar():
    """A cookie jar that never stores anything: profiles manage the cookies."""
    rq = _requests()

    class NullJar(rq.cookies.RequestsCookieJar):
        """A cookie store that forgets everything: each account has its own cookies (auth.py), so
        the shared connections must not keep any."""
        def set_cookie(self, cookie, *args, **kwargs):
            """Ignore the cookie."""
            return None

        def extract_cookies(self, response, request):
            """Ignore the cookies of an answer."""
            return None

    return NullJar()


def explain_error(exc):
    """A failed request in one sentence, with the option that may help."""
    rq = _requests()
    if isinstance(exc, rq.exceptions.SSLError):
        return ("the HTTPS certificate could not be verified (--ca-bundle FILE for a private "
                "CA, or --insecure to skip the check)")
    if isinstance(exc, rq.exceptions.ProxyError):
        return "the proxy did not answer (--proxy, or HTTPS_PROXY / HTTP_PROXY)"
    if isinstance(exc, rq.exceptions.ConnectTimeout):
        return "no connection: the host did not answer in time"
    if isinstance(exc, rq.exceptions.Timeout):
        return "connected, but no answer came in time"
    if isinstance(exc, rq.exceptions.ConnectionError):
        text = str(exc)
        if "getaddrinfo" in text or "NameResolution" in text or "Name or service" in text:
            return "the host name does not exist"
        if "refused" in text or "10061" in text:
            return "connection refused: nothing listens on that port"
        return "the connection was closed before an answer came"
    return f"{type(exc).__name__}: {str(exc)[:120]}"


def redirect_method(status, method):
    """The method a browser uses to follow a redirect.

    303 always means "now GET that page"; 301 and 302 turn a POST into a GET;
    307 and 308 repeat the same request.
    """
    if status == 303 and method != "HEAD":
        return "GET"
    if status in (301, 302) and method == "POST":
        return "GET"
    return method


class HttpClient:
    """Sends every request of the scan and applies all the rules above."""

    def __init__(self, *, scope, limiter=None, budget=None, stop_event=None, blockdet=None,
                 reqlog=None, safe_mode=False, allow_forms=(), allowed_methods=DEFAULT_METHODS,
                 proxy=None, verify=True, user_agent=USER_AGENT, max_body=5 * 1024 * 1024,
                 read_timeout=30, connect_timeout=12, extra_headers=None, printer=print,
                 pool_size=16, redact_log=True):
        rq = _requests()
        # -- the rules
        self.scope = scope
        self.stop_event = stop_event or threading.Event()
        self.limiter = limiter or RateLimiter(0, self.stop_event)
        self.budget = budget or Budget()
        self.blockdet = blockdet
        self.reqlog = reqlog
        self.safe_mode = safe_mode
        self.allow_forms = _patterns(allow_forms)
        if any(rx.search("") for rx in self.allow_forms):
            # a pattern that matches nothing-at-all would allow every form
            raise ValueError("A form permission must match a nonempty action")
        self.allowed_methods = frozenset(m.upper() for m in allowed_methods)
        # -- limits and output
        self.max_body = int(max_body)
        self.read_timeout = read_timeout
        self.connect_timeout = connect_timeout
        self.printer = printer
        self.redact_log = redact_log
        self.default_profile: Any = None
        # set by the OAST client: never request its hosts
        self.oast_guard: Callable[[str], bool] | None = None
        self.stats = Counter()
        self.last_error = ""              # why the newest failed request failed
        self._stats_lock = threading.Lock()
        self._local = threading.local()   # per-worker session and check name
        # -- the shared connection pool
        base = rq.Session()
        base.trust_env = False            # env proxies are resolved once by the CLI
        base.cookies = _make_null_jar()
        base.verify = verify
        base.headers["User-Agent"] = user_agent
        base.headers.update(extra_headers or {})
        if proxy:
            base.proxies = {"http": proxy, "https": proxy}
        adapter = rq.adapters.HTTPAdapter(pool_connections=8, pool_maxsize=max(10, pool_size))
        base.mount("http://", adapter)
        base.mount("https://", adapter)
        self._base = base
        if verify is False:
            # the user chose --insecure; one warning per request helps nobody
            import urllib3
            urllib3.disable_warnings()

    # -- plumbing -------------------------------------------------------
    @property
    def verify(self):
        return self._base.verify

    @property
    def proxies(self):
        """{scheme: proxy address}, empty when --proxy was not given."""
        return dict(self._base.proxies)

    def session(self):
        """Per-thread Session sharing the thread-safe connection pools."""
        s = getattr(self._local, "session", None)
        if s is None:
            rq = _requests()
            s = rq.Session()
            s.trust_env = False
            s.cookies = _make_null_jar()
            s.headers = self._base.headers.copy()
            s.verify = self._base.verify
            s.proxies = dict(self._base.proxies)
            s.adapters = self._base.adapters
            self._local.session = s
        return s

    def set_check(self, name):
        """Name the check that sends from this thread (shown in the log)."""
        self._local.check = name

    def current_check(self):
        """The name of the check that runs in this thread (for the log and the findings)."""
        return getattr(self._local, "check", None)

    def _count(self, key, n=1):
        """Add to a statistic; several workers count at the same time."""
        with self._stats_lock:
            self.stats[key] += n

    def form_allowed(self, url):
        """Safe mode: did the user allow submitting to this address?"""
        if not self.allow_forms:
            return False
        try:
            p = urlsplit(url)
            # A query parameter or fragment cannot grant permission.
            origin = f"{p.scheme}://{p.netloc}"
            paths = [path for path, _ in _targets(url)]
            return any(all(rx.search(origin + path) for path in paths)
                       for rx in self.allow_forms)
        except ValueError:
            return False

    def refusal(self, method, url, form_submission=False, unsafe_ok=False):
        """Why a request may not be sent, or None if it may."""
        if self.oast_guard is not None and self.oast_guard(url):
            return "OAST callback host (the scanner never contacts it)"
        if not self.scope.allows(url):
            return "out of scope"
        pat = self.scope.excluded(url)
        if pat:
            return f"do-not-touch ({pat[:40]})"
        if method not in self.allowed_methods and not unsafe_ok:
            return f"method {method} not allowed"
        if self.safe_mode:
            if form_submission and not self.form_allowed(url):
                return "safe mode: form submission not allowed"
            if method not in READ_METHODS and (method != "POST" or not self.form_allowed(url)):
                return f"safe mode: {method} not allowed"
        return None

    def account(self, kind, url, **info):
        """Budget, speed limit and request log for traffic that is not a plain
        HTTP request (TLS handshakes, WebSocket connections and frames)."""
        if self.stop_event.is_set():
            raise ScanStopped("stopped")
        self.limiter.wait(self.budget)
        self._count("requests")
        self._log(method=kind, url=url, **info)

    def _log(self, **rec):
        """One request-log entry with the time, the check and the worker."""
        if self.reqlog is not None:
            rec.setdefault("t", now_iso())
            rec.setdefault("check", self.current_check())
            rec.setdefault("thread", threading.current_thread().name)
            self.reqlog.write(rec)

    def _refuse(self, method, url, why):
        """Count and log a request that the rules did not allow."""
        self._count("refused")
        self._log(method=method, url=url, skipped=why)

    # -- the request ------------------------------------------------------
    def request(self, method, url, *, params=None, data=None, json_body=None, content=None,
                files=None, headers=None, profile=None, cookie_override=None, anonymous=False,
                allow_redirects=True, persist_cookies=False, text_only=False, timeout=None,
                form_submission=False, unsafe_ok=False, internal=False, retry_auth=True,
                trusted=False) -> Resp | None:
        """Send one request and follow its redirects. None = refused or failed.

        profile          whose cookies and tokens to send (default: the first user)
        anonymous        send neither cookies nor tokens
        cookie_override  (name, value) or {name: value, ...}: add or replace these
                         cookies for this request only
        persist_cookies  keep the cookies the answer sets (logging in, crawling)
        text_only        do not download images, archives and other binaries
        form_submission  this submits a form (safe mode may refuse it)
        unsafe_ok        allow a method outside the normal list
        internal         login traffic: not judged by the block detector
        trusted          a destination the user named; the safety rules still apply
        """
        method = method.upper()
        # Anything with a body changes state as far as safe mode is concerned.
        form_submission = (form_submission or files is not None or data is not None
                           or json_body is not None or content is not None
                           or (trusted and (unsafe_ok or params is not None)))
        why = self.refusal(method, url, form_submission, unsafe_ok)
        if not why:
            # Evaluate the same encoded query that the HTTP library would send.
            rq = _requests()
            try:
                prepared = rq.PreparedRequest()
                prepared.prepare_url(url, params)
                if prepared.url != url:     # unchanged: it was checked just above
                    why = self.refusal(method, prepared.url, form_submission, unsafe_ok)
            except (ValueError, UnicodeError, rq.RequestException):
                why = "invalid request URL"
        if why:
            self._refuse(method, url, why)
            return None

        # Log in again first when the session is known to have expired.
        profile = None if anonymous else (profile or self.default_profile)
        login_number = 0
        if profile is not None and not internal:
            profile.ensure_fresh(self)
            login_number = profile.generation
        # What stays the same for every hop of this request.
        same = (profile, cookie_override, persist_cookies, text_only, timeout, internal)
        body = (data, json_body, content, files)
        resp = self._send(method, url, params, *body, headers, *same)
        if resp is None:
            return None
        # The answer shows we were logged out: log in once and ask again.
        if retry_auth and profile is not None and not internal:
            sign = profile.looks_logged_out(resp)
            if sign and profile.relogin(self, sign, login_number):
                resp = self._send(method, url, params, *body, headers, *same)
                if resp is None:
                    return None
                profile.after_retry(resp)

        # Follow redirects ourselves: each one has to pass the rules again.
        hops = []
        while allow_redirects and resp.is_redirect and len(hops) < 5:
            nxt = resp.location
            if not nxt:
                break
            m = redirect_method(resp.status, method)
            why = self.refusal(m, nxt, form_submission and resp.status in (307, 308))
            if not why and urlsplit(resp.url)[:2] != urlsplit(nxt)[:2]:
                why = "cross-origin redirect"
            if why:
                self._refuse(m, nxt, why)
                break
            if m != method:
                # The body is not repeated, so a header describing it must go too.
                body = (None, None, None, None)
                headers = {k: v for k, v in (headers or {}).items()
                           if k.lower() not in ("content-type", "content-length")}
            earlier = resp
            resp = self._send(m, nxt, None, *body, headers, *same)
            if resp is None:
                return None
            # Remember the hop's headers (a payload may show up there), not its body.
            earlier.drop_body()
            hops.append(earlier)
            method = m
        resp.hops = tuple(hops)
        return resp

    def _headers_for(self, url, headers, profile, cookie_override):
        """Request headers: the profile's, then the caller's, then the cookies."""
        out = {}
        if profile is not None:
            out.update(profile.headers)
        for k, v in (headers or {}).items():
            out[k] = header_safe(v)
        # A Cookie header given by the caller replaces the profile's cookies.
        given = next((k for k in out if k.lower() == "cookie"), None)
        if given is not None:
            cookies = out.pop(given)
        else:
            cookies = profile.cookie_header(url) if profile is not None else None
        cookies = self._with_cookies(cookies, cookie_override)
        if cookies:
            out["Cookie"] = cookies
        return out

    def _send(self, method, url, params, data, json_body, content, files, headers, profile,
              cookie_override, persist_cookies, text_only, timeout, internal):
        """Send one request without following redirects. None when it failed."""
        rq = _requests()
        if self.stop_event.is_set():
            raise ScanStopped(self.blockdet.blocked_reason if self.blockdet and
                              self.blockdet.blocked_reason else "stopped")
        hdrs = self._headers_for(url, headers, profile, cookie_override)
        limits: Any = timeout or (self.connect_timeout, self.read_timeout)
        idempotent = method in ("GET", "HEAD", "OPTIONS", "TRACE")
        for attempt in range(2):
            # Wait for our turn. This also takes one slot of the budget.
            self.limiter.wait(self.budget)
            if self.stop_event.is_set():
                raise ScanStopped("stopped")
            # Never let a single slow answer run past the time budget.
            if self.budget.max_seconds:
                remaining = self.budget.remaining_seconds()
                self.budget.check_time()
                if isinstance(limits, tuple):
                    limits = tuple(min(t or remaining, remaining) for t in limits)
                else:
                    limits = min(limits, remaining)
            self._count("requests")
            t0 = time.perf_counter()
            try:
                r = self.session().request(
                    method, url, params=params, data=data if content is None else content,
                    json=json_body, files=files, headers=hdrs, allow_redirects=False,
                    timeout=limits, stream=True)
            except (rq.RequestException, ValueError, UnicodeError) as exc:
                # No answer: count it, tell the block detector, maybe try again.
                self._count("errors")
                self.last_error = explain_error(exc)
                self._log(method=method, url=url, error=type(exc).__name__ + ": " + str(exc)[:200],
                          ms=round((time.perf_counter() - t0) * 1000, 1))
                network = isinstance(exc, (rq.ConnectionError, rq.Timeout))
                if self.blockdet is not None and not internal and network:
                    self.blockdet.observe(error=True)
                # A dropped connection is worth one more try. A page that used
                # up the whole read timeout, or an invalid header, is not.
                if attempt == 0 and idempotent and isinstance(exc, rq.ConnectionError):
                    if self.stop_event.wait(min(0.5, self.budget.remaining_seconds())):
                        raise ScanStopped("stopped")
                    continue
                if not internal:
                    self.printer(f"  [!] request failed ({method} {url}): {exc}")
                return None
            try:
                if persist_cookies and profile is not None:
                    profile.absorb(r)
                resp = self._to_resp(method, url, r, text_only)
            except ScanStopped as exc:
                self._log(method=method, url=r.request.url, status=r.status_code,
                          error=str(exc), ms=round((time.perf_counter() - t0) * 1000, 1))
                raise
            except rq.RequestException as exc:
                # The headers arrived but the body broke off.
                self._count("errors")
                self._log(method=method, url=url, error=f"body read failed: {exc}"[:200])
                if self.blockdet is not None and not internal:
                    self.blockdet.observe(error=True)
                return None
            finally:
                r.close()               # back to the pool (or closed if unread)
            # Statistics, the request log and the block detector see every answer.
            self._count("bytes_in", resp.size)
            self._count(f"status_{resp.status // 100}xx")
            self._log(method=method, url=resp.url, status=resp.status, bytes=resp.size,
                      ms=round(resp.elapsed * 1000, 1),
                      req_bytes=len(resp.req_body) if resp.req_body else 0,
                      ctype=resp.content_type[:60] or None,
                      **({"req_headers": redact_headers(resp.req_headers, self.redact_log)}
                         if self.reqlog is not None and self.reqlog.redact is False else {}))
            if self.blockdet is not None and (not internal or self.blockdet.policy == "stop"):
                head = resp.text[:4096] if resp.status in REFUSAL_STATUS else ""
                self.blockdet.observe(resp.status, resp.headers, head)
            return resp
        return None

    def _to_resp(self, method, url, r, text_only):
        """Read the body and turn the library's response into our small Resp."""
        try:
            set_cookies = r.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            set_cookies = ()
        body, size, truncated, skipped = self._read_body(r, text_only)
        prepared = r.request
        req_body = prepared.body
        if isinstance(req_body, str):
            req_body = req_body.encode("utf-8", "replace")
        if req_body is not None and not isinstance(req_body, (bytes, bytearray)):
            req_body = b"<streamed body>"
        return Resp(method, prepared.url or url, r.status_code, r.reason, r.headers, body,
                    size, r.elapsed.total_seconds(), truncated, skipped,
                    dict(prepared.headers), bytes(req_body[:65536]) if req_body else None,
                    set_cookies, req_truncated=bool(req_body and len(req_body) > 65536))

    def _read_body(self, r, text_only):
        """Download the body with a cap: (body, size, truncated, skipped)."""
        ct = r.headers.get("Content-Type", "")
        if text_only and not looks_textual(ct, r.url):
            # Binary and not wanted. Read a small one anyway: it is cheap and
            # leaves the connection reusable; a large one is simply dropped.
            cl = r.headers.get("Content-Length", "")
            n = int(cl) if cl.isdigit() else -1
            if 0 <= n <= 65536:
                for _ in r.iter_content(65536):
                    self.budget.check_time()
            return b"", max(n, 0), False, True
        # Servers sometimes announce more bytes than they send. Browsers show
        # such a page; losing it here would lose everything on it.
        r.raw.enforce_content_length = False
        cap = self.max_body
        chunks, kept, total = [], 0, 0
        for chunk in r.iter_content(65536):
            self.budget.check_time()
            total += len(chunk)
            if kept < cap:
                part = chunk if len(chunk) <= cap - kept else chunk[:cap - kept]
                chunks.append(part)
                kept += len(part)
            if total > cap + 262144:
                break       # far beyond the cap: stop downloading, size is a lower bound
        # One chunk (most pages) needs no copy; several are joined exactly once.
        body = chunks[0] if len(chunks) == 1 else b"".join(chunks)
        return body, total, total > cap, False

    @staticmethod
    def _with_cookies(header, override):
        """A Cookie header with some cookies replaced (in place) or added."""
        if not override:
            return header
        new = dict(override if isinstance(override, dict) else [override])
        out, done = [], set()
        for part in (header or "").split(";"):
            part = part.strip()
            name = part.partition("=")[0]
            if name in new:
                if name not in done:          # drop duplicates of a replaced cookie
                    out.append(f"{name}={cookie_safe(new[name])}")
                    done.add(name)
            elif part:
                out.append(part)
        out += [f"{name}={cookie_safe(value)}" for name, value in new.items()
                if name not in done]
        return "; ".join(out)

    def close(self):
        """Close all pooled connections."""
        self._base.close()
