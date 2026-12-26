"""What every check receives: the HTTP client, the logged-in account, the
findings, the options and everything that is known about the site."""

# A context groups objects that belong to the same run. The current account is separate
# from shared report storage and safety limits.
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from .points import build_request

if TYPE_CHECKING:                   # for the editor only: a real import would go in circles
    from .crawler import CrawlResult

# The same check failing on every page is shown this often, then only counted.
SHOWN_FAILURES = 3


class TimingGate:
    """Keeps requests that make the server wait out of each other's way.

    Many servers work on one request of a session at a time (PHP does). There, a payload that
    waits two seconds also delays the answers to all other workers. So there are two kinds:

    * probe():   the first look, nearly always quick. Any number of workers at the same time.
    * measure(): the proof. It starts when no probe is under way and keeps new ones out.
    """

    def __init__(self):
        self._change = threading.Condition()
        self._probes = 0                # under way at this moment
        self._started = 0               # all probes so far
        self._waiting = 0               # workers that want to measure
        self._measuring = False

    @contextmanager
    def probe(self):
        """Use as `with gate.probe() as alone:`. Afterwards alone() tells whether no other
        probe was under way in the meantime."""
        with self._change:
            # A worker that wants to measure goes first; otherwise it might wait forever.
            self._change.wait_for(lambda: not self._measuring and not self._waiting)
            self._probes += 1
            self._started += 1
            others, mine = self._probes > 1, self._started
        try:
            yield lambda: not others and self._started == mine
        finally:
            with self._change:
                self._probes -= 1
                self._change.notify_all()

    @contextmanager
    def measure(self):
        """Nobody else makes the server wait inside this block."""
        with self._change:
            self._waiting += 1
            try:
                self._change.wait_for(lambda: not self._measuring and not self._probes)
                self._measuring = True
            finally:
                self._waiting -= 1
        try:
            yield
        finally:
            with self._change:
                self._measuring = False
                self._change.notify_all()


class ScanContext:
    """One object per scan. Checks use it to send requests and report findings."""

    def __init__(self, *, client, profile, findings, opts, printer=print, profiles=None,
                 oast=None, stored=None):
        self.client = client                    # sends every request (bbscan/http.py)
        self.profile = profile                  # the account the scan runs as
        self.profiles = profiles or {"user1": profile}
        self.findings = findings
        self.opts = opts                        # the command line options
        self.printer = printer
        self.oast: Any = oast                   # out-of-band listener, or None
        self.stored: Any = stored               # remembers markers for the stored XSS check
        self.crawl: "CrawlResult | None" = None     # set when discovery starts
        self.kb: dict[str, Any] = {}            # shared notes (technologies, cached answers)
        self.kb_lock = threading.Lock()
        self.timing = TimingGate()              # who may make the server wait
        self.uneven = False                     # True once an answer was slow without a reason
        self.stop_event = client.stop_event

    # -- sending ------------------------------------------------------------------
    def send(self, pt, value, allow_redirects=True, **extra):
        """Send the request of an injection point with `value` in its place."""
        kw = build_request(pt, value)
        kw.update(extra)
        method = kw.pop("method")
        url = kw.pop("url")
        # probing the session cookie / auth header itself must not trigger re-login
        retry_auth = pt.where not in ("cookie", "header")
        kw.setdefault("profile", self.profile)
        return self.client.request(method, url, allow_redirects=allow_redirects,
                                   retry_auth=retry_auth, **kw)

    def get(self, url, **kw):
        """GET a page as the scan's account (other options: HttpClient.request)."""
        return self.request("GET", url, **kw)

    def request(self, method, url, **kw):
        """Any request as the scan's account."""
        kw.setdefault("profile", self.profile)
        return self.client.request(method, url, **kw)

    def map(self, fn, items):
        """[fn(item) for item in items], up to --workers of them at the same time.

        For checks that send many independent requests. The speed limit and the
        request budget are shared, so this is only faster when the network is
        slower than the limit. The results keep the order of the items.
        """
        items = list(items)
        threads = min(len(items), max(1, self.opts.workers))
        if threads <= 1:
            return [fn(item) for item in items]
        check = self.client.current_check()

        def call(item):
            self.client.set_check(check)        # the name is kept per thread
            return fn(item)

        pool = ThreadPoolExecutor(threads, thread_name_prefix="sweep")
        try:
            return list(pool.map(call, items))
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

    # -- reporting -----------------------------------------------------------------
    def report(self, ftype, confidence, evidence, pt=None, url=None, payload=None, resp=None,
               **kw):
        """Add a finding: for an injection point (`pt`) or for a page (`url`)."""
        check = kw.pop("check", None) or self.client.current_check()
        if pt is not None:
            return self.findings.add(
                ftype=ftype, confidence=confidence, evidence=evidence, location=pt.loc,
                method=pt.method, url=pt.action, param=pt.target, payload=payload, resp=resp,
                check=check, where=pt.where, **kw)
        return self.findings.add(ftype=ftype, confidence=confidence, evidence=evidence,
                                 location="site", url=url or "", payload=payload, resp=resp,
                                 check=check, **kw)

    def check_failed(self, name, where, exc):
        """A check crashed. The scan goes on, but the report must not look
        complete: every failure is counted under kb["check_errors"]."""
        with self.kb_lock:
            errors = self.kb.setdefault("check_errors", Counter())
            errors[name] += 1
            seen = errors[name]
        if seen <= SHOWN_FAILURES:
            self.printer(f"  [!] {name} failed on {where}: {type(exc).__name__}: {exc}"
                         + (" (more failures are only counted)" if seen == SHOWN_FAILURES else ""))
