"""Discovery: crawl pages, collect injection points, forms, scripts,
WebSocket URLs and API description files.

Pages that differ only in their query string are not collapsed into one:
each (path, set of parameter names) may be fetched with up to `max_variants`
different values, so /list?cat=1 and /list?page=2 are both explored while
/item?id=1..100000 cannot run away. Pages that differ only in an id in the
path (/product/1, /product/2, ...) wait until every other page was visited.

Speed: with --workers N, up to N pages are downloaded at the same time. The
answers are still processed one by one in the order they were requested, so
the result does not depend on which download finished first.
"""

# Links and labels come from pages outside the program. A link's presence on a page does
# not grant permission to visit it.
import email
import html
import json
import re
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

from .htmlparse import js_endpoints, parse_page, ws_endpoints
from .http import ScanStopped
from .points import (PointSet, Req, points_from_cookies, points_from_form, points_from_headers,
                     points_from_request, points_from_url, route_of)
from .util import digest, origin_of

SPEC_HINT = re.compile(r"(?i)(swagger|openapi|api-docs)[^/]*\.(json|ya?ml)$|/v[23]/api-docs$")
_SPEC_BODY = re.compile(r"\"(openapi|swagger)\"\s*:|^(openapi|swagger)\s*:", re.M)
# A sitemap entry, with or without <![CDATA[ ... ]]> around the URL.
_LOC = re.compile(r"<loc>\s*(?:<!\[CDATA\[\s*)?([^<\]]+?)\s*(?:\]\]>\s*)?</loc>", re.I)
MAX_SITEMAPS = 10
# Pages of one route (/product/{id}) visited before all other pages get their turn.
ROUTE_EXAMPLES = 5


def page_key(url):
    """Pages with the same path and the same parameter NAMES share a key."""
    p = urlparse(url)
    names = tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
    return digest(p.scheme, p.netloc.lower(), p.path or "/", names)


def sitemap_urls(text):
    """The URLs in a sitemap; '&amp;' and friends are decoded."""
    return [html.unescape(loc) for loc in _LOC.findall(text)[:2000]]


class CrawlResult:
    """Everything discovery found. Saved as crawl.json for --resume."""

    def __init__(self):
        self.points = PointSet()
        self.pages = []           # HTML pages fetched successfully
        self.forms = []           # (page_url, Form) for POST / upload forms
        self.ws_urls = set()
        self.spec_urls = set()
        self.api_urls = set()     # in-scope URLs that answered JSON (capped)
        self.stats = Counter()

    def to_dict(self):
        """Plain data for crawl.json."""
        return {"points": [p.to_dict() for p in self.points.values()], "pages": self.pages,
                "forms": [{"page": pg, "action": f.action, "method": f.method,
                           "enctype": f.enctype, "fields": f.fields,
                           "has_password": f.has_password, "has_file": f.has_file}
                          for pg, f in self.forms],
                "ws_urls": sorted(self.ws_urls), "spec_urls": sorted(self.spec_urls),
                "api_urls": sorted(self.api_urls), "stats": dict(self.stats)}

    @classmethod
    def from_dict(cls, d):
        """Rebuild the result of an earlier crawl (--resume)."""
        from .htmlparse import Form
        from .points import Point
        res = cls()
        reqs = {}                 # points of one request share it again
        for pd in d.get("points", []):
            pt = Point.from_dict(pd, reqs)
            res.points[pt.key()] = pt
        res.pages = list(d.get("pages", []))
        for fd in d.get("forms", []):
            f = Form(fd["page"], fd["action"], fd["method"], fd.get("enctype", ""), None)
            f.fields = {k: list(v) for k, v in fd["fields"].items()}
            f.has_password, f.has_file = bool(fd.get("has_password")), bool(fd.get("has_file"))
            res.forms.append((fd["page"], f))
        res.ws_urls = set(d.get("ws_urls", []))
        res.spec_urls = set(d.get("spec_urls", []))
        res.api_urls = set(d.get("api_urls", []))
        res.stats = Counter(d.get("stats", {}))
        return res


class Crawler:
    """Walks the site breadth-first from the start page."""

    def __init__(self, ctx, page_checks=(), max_pages=50, max_variants=3, renderer=None,
                 render_max=None, js_max=40, printer=print, workers=1):
        self.ctx = ctx
        self.client = ctx.client
        self.scope = ctx.client.scope
        self.page_checks = list(page_checks)
        self.max_pages = max_pages
        self.max_variants = max(1, max_variants)
        self.renderer = renderer
        self.render_max = max_pages if render_max is None else render_max
        self.js_max = js_max
        self.printer = printer
        self.workers = max(1, workers)
        self.result = CrawlResult()
        # -- the queue: URLs to visit, and the ones that can wait
        self._q: deque[str] = deque()
        self._later: deque[str] = deque()
        self._queued = set()          # digests of every URL that was ever queued
        self._variants = Counter()    # page_key -> how many variants were queued
        self._routes = Counter()      # /product/{id} -> how many pages were queued
        self._links = set()           # digests of links already looked at
        self._form_keys = set()
        self._js_seen = 0
        # -- pages for the real browser (--render): it opens several of them at once
        self._to_render = []
        self._rendered = 0
        self._tabs = min(4, self.workers)

    # -- queue ------------------------------------------------------------------
    def enqueue(self, url, front=False):
        """Queue a URL once, if the scope and the variant limit allow it."""
        if url.startswith(("ws://", "wss://")):
            if self.scope.allows(url):
                self.result.ws_urls.add(url)
            return
        if not self.scope.allows(url) or self.scope.excluded(url):
            return
        self._enqueue_allowed(url, front)

    def _enqueue_allowed(self, url, front=False):
        """enqueue() for a URL that already passed the scope checks."""
        nd = digest(url)
        if nd in self._queued:
            return
        pk = page_key(url)
        if self._variants[pk] >= self.max_variants:
            return
        self._variants[pk] += 1
        self._queued.add(nd)
        if front:
            self._q.appendleft(url)
            return
        # The sixth /product/{id} page teaches less than a page of a new kind.
        route = route_of(url)
        if "{id}" in route:
            self._routes[route] += 1
            if self._routes[route] > ROUTE_EXAMPLES:
                self._later.append(url)
                return
        self._q.append(url)

    def _add_link(self, link):
        """A link found on a page: test its parameters and visit it.

        The navigation bar repeats the same links on every page. Each one is
        handled once; the set costs 16 bytes of digest per link.
        """
        nd = digest(link)
        if nd in self._links:
            return
        self._links.add(nd)
        if link.startswith(("ws://", "wss://")):
            self.enqueue(link)
        elif self.scope.allows(link) and not self.scope.excluded(link):
            points_from_url(link, self.result.points)
            self._enqueue_allowed(link)
            if SPEC_HINT.search(urlparse(link).path):
                self.result.spec_urls.add(link)

    def _next(self, idle):
        """The next URL to visit, or None. The waiting line is only used when
        nothing is being downloaded (`idle`): a running download may still add
        something more interesting, and the order stays predictable."""
        if self._q:
            return self._q.popleft()
        if idle and self._later:
            return self._later.popleft()
        return None

    # -- seeds ------------------------------------------------------------------
    def seed_robots(self, start):
        """Start URLs from robots.txt (also the disallowed ones) and sitemaps."""
        root = origin_of(start)
        sitemaps: deque[str] = deque([urljoin(root, "/sitemap.xml")])
        r = self.client.request("GET", urljoin(root, "/robots.txt"), profile=self.ctx.profile,
                                text_only=True)
        # An HTML answer is the site's "not found" page, not a robots.txt.
        if r is not None and r.status == 200 and r.body and not r.is_html:
            for raw in re.findall(r"(?im)^\s*(?:dis)?allow\s*:\s*(\S+)", r.text):
                if "*" not in raw and "$" not in raw:
                    self.enqueue(urljoin(root, raw.strip()))
            sitemaps.extend(re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", r.text))
        # A sitemap can list other sitemaps: keep going until none are left.
        seen = set()
        while sitemaps and len(seen) < MAX_SITEMAPS:
            sm = urljoin(root, sitemaps.popleft())
            if sm in seen:
                continue
            seen.add(sm)
            r = self.client.request("GET", sm, profile=self.ctx.profile, text_only=True)
            if r is None or r.status != 200 or not r.body:
                continue
            for loc in sitemap_urls(r.text):
                if urlparse(loc).path.lower().endswith(".xml"):
                    sitemaps.append(loc)
                else:
                    self.enqueue(urljoin(root, loc))

    # -- main loop ---------------------------------------------------------------
    def _fetch(self, url):
        """Download one page. Runs in a download thread."""
        self.client.set_check("crawl")
        return self.client.request("GET", url, profile=self.ctx.profile, text_only=True,
                                   persist_cookies=True)

    def run(self, start, seeds=(), robots=True):
        """Crawl from `start` until the queue is empty or the page limit is hit."""
        self.client.set_check("crawl")
        self.enqueue(start, front=True)
        for s in seeds:
            self.enqueue(s)
        if robots:
            self.seed_robots(start)

        started = 0
        running = deque()               # (url, download) in the order they were started
        pool = ThreadPoolExecutor(self.workers, thread_name_prefix="crawl")
        try:
            while True:
                if self.client.stop_event.is_set():
                    raise ScanStopped("stopped")
                # keep `workers` downloads going
                while len(running) < self.workers and started < self.max_pages:
                    url = self._next(idle=not running and not self._to_render)
                    if url is None:
                        break
                    started += 1
                    running.append((url, pool.submit(self._fetch, url)))
                # the browser is slow: use all its tabs, or wait until nothing else is left
                if len(self._to_render) >= self._tabs or (self._to_render and not running):
                    self._render_waiting()
                    continue                # its pages may have brought new links
                if not running:
                    break
                # take the oldest one and learn from it
                url, download = running.popleft()
                r = download.result()   # re-raises ScanStopped from the thread
                self.result.stats["fetched"] += 1
                if r is not None:
                    self._handle(url, r)
                    r.drop_body()
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

        # -- after the crawl: free the bookkeeping, add cookie and header points
        res = self.result
        self.client.set_check("crawl")
        res.stats["queue_left"] = len(self._q) + len(self._later)
        for box in (self._q, self._later, self._queued, self._variants, self._routes, self._links):
            box.clear()
        prof = self.ctx.profile
        if prof is not None and prof.cookies():
            points_from_cookies(prof.cookies(), start, res.points)
        if getattr(self.ctx.opts, "test_headers", False):
            points_from_headers(start, ["User-Agent", "Referer", "X-Forwarded-For"], res.points)
        return res

    def _handle(self, url, r):
        """Learn from one downloaded page: points, links, forms, findings."""
        res = self.result
        final = r.url
        points_from_url(url, res.points)
        # -- redirects
        if r.is_redirect and r.location:
            # Not followed because the origin changed (http -> https, or
            # example.com -> www.example.com). Without this the crawl would
            # end on the first page of many sites.
            self.enqueue(r.location)
        if final != url:
            fd = digest(final)
            if fd in self._queued:
                # redirected to a page that is (or will be) crawled under its own URL
                res.stats["redirect_duplicates"] += 1
                return
            self._queued.add(fd)
            if self.scope.allows(final):
                points_from_url(final, res.points)
        # -- what kind of document is it?
        ct = r.content_type.lower()
        page = None
        shown = final if final == url else f"{url} -> {final}"
        if r.skipped_body:
            res.stats["binary_skipped"] += 1
        elif "html" in ct or (not ct and r.body[:200].lstrip()[:1] == b"<"):
            res.stats["html_pages"] += 1
            self.printer(f"[crawl] {shown}  ({r.status}, {r.size} bytes)")
            page = parse_page(final, r.text)
            self._absorb_page(page, final)
            if r.status < 400:          # an error page is not worth a second visit
                res.pages.append(final)
                if self.renderer is not None and self._rendered < self.render_max:
                    self._rendered += 1
                    self._to_render.append(final)
        elif "javascript" in ct or "ecmascript" in ct:
            res.stats["js_files"] += 1
            self._absorb_js(r.text, final)
        elif "json" in ct or "yaml" in ct:
            if _SPEC_BODY.search(r.text[:2000]):
                res.spec_urls.add(final)
            elif "json" in ct and len(res.api_urls) < 200 and self.scope.allows(final):
                res.api_urls.add(final)
        elif "xml" in ct:
            for loc in sitemap_urls(r.text[:500000]):
                self.enqueue(urljoin(final, loc))
        # -- passive checks look at every response
        for chk in self.page_checks:
            self.client.set_check(chk.name)
            try:
                chk.run(self.ctx, r, page)
            except ScanStopped:
                raise
            except Exception as exc:    # one broken check must not end the crawl
                self.ctx.check_failed(chk.name, final, exc)

    # -- what a page teaches us -----------------------------------------------------
    def _absorb_page(self, page, url):
        """Links, forms and scripts of a parsed page."""
        res = self.result
        for link in page.links:
            self._add_link(link)
        for form in page.forms:
            if not form.action or not self.scope.allows(form.action) or \
                    self.scope.excluded(form.action):
                continue
            points_from_form(form, res.points)
            # POST and upload forms are kept for the CSRF and upload checks
            if form.method == "POST" or form.has_file:
                fk = (form.action, form.method, tuple(sorted(form.fields)))
                if fk not in self._form_keys:
                    self._form_keys.add(fk)
                    res.forms.append((url, form))
        for src in page.scripts:
            if self._js_seen < self.js_max and self.scope.allows(src):
                self._js_seen += 1
                self.enqueue(src)
        js = "\n".join(page.inline_js)
        if js:
            self._absorb_js(js, url)

    def _absorb_js(self, text, base):
        """URLs and WebSocket addresses named in JavaScript."""
        for u in js_endpoints(text, base):
            self._add_link(u)
        for w in ws_endpoints(text, base):
            if self.scope.allows(w):
                self.result.ws_urls.add(w)

    def _render_waiting(self):
        """Open the waiting pages in a real browser and learn from each of them."""
        assert self.renderer is not None
        urls, self._to_render = self._to_render, []
        try:
            results = self.renderer.render_many(urls)
        except ScanStopped:
            raise
        except Exception as exc:            # the scan goes on without the browser's view
            self.printer(f"[render] {', '.join(urls)}: {exc}")
            return
        for url, rendered in zip(urls, results):
            if rendered is not None:
                self._absorb_rendered(url, rendered)

    def _absorb_rendered(self, url, rr):
        """What a page looks like after its scripts ran, and what they asked the server for."""
        self.result.stats["rendered"] += 1
        page = parse_page(url, rr.html)
        self._absorb_page(page, url)
        for method, rurl, headers, body, ctype in rr.requests:
            if not self.scope.allows(rurl) or self.scope.excluded(rurl):
                continue
            req = request_from_capture(method, rurl, headers, body, ctype)
            if req is None:
                continue
            if req.method == "GET":
                self._add_link(rurl)
            else:
                points_from_request(req, self.result.points)
        for w in rr.websockets:
            if self.scope.allows(w):
                self.result.ws_urls.add(w)


# -- recorded requests --------------------------------------------------------------
# Headers the scanner sets itself, or that belong to the recorded session.
_DROP_HEADERS = {"cookie", "authorization", "content-length", "host", "connection",
                 "accept-encoding", "user-agent", "origin", "referer"}


def multipart_fields(body, content_type):
    """The parts of a recorded multipart body: ([(name, text)], [file field names])."""
    pairs, files = [], []
    message: Any = email.message_from_string(f"Content-Type: {content_type}\r\n\r\n{body}")
    if not message.is_multipart():
        return pairs, files
    for part in message.get_payload():
        name = part.get_param("name", header="content-disposition")
        if not isinstance(name, str) or not name:
            continue
        if part.get_filename() is not None:
            files.append(name)              # the recorded file itself is never sent again
        else:
            pairs.append((name, str(part.get_payload())))
    return pairs, files


def request_from_capture(method, url, headers, body, content_type, src="browser"):
    """Turn a captured request (browser, HAR, Burp, Postman) into a Req template.

    None when there is nothing in it that could be sent again.
    """
    p = urlparse(url)
    action = urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))
    query = parse_qsl(p.query, keep_blank_values=True)
    hdrs = [(k, v) for k, v in (headers or {}).items()
            if k.lower() not in _DROP_HEADERS and not k.startswith(":")]
    ct = (content_type or "").lower()
    method = (method or "GET").upper()

    def with_type():
        """The headers, with the recorded Content-Type added when missing."""
        if content_type and not any(k.lower() == "content-type" for k, _ in hdrs):
            return hdrs + [("Content-Type", content_type)]
        return hdrs

    if body in (None, "", b""):
        return Req(method, action, query, headers=hdrs, src=src)
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    # -- JSON
    if "json" in ct or (not ct and body.lstrip()[:1] in ("{", "[")):
        try:
            return Req(method, action, query, "json", json.loads(body), hdrs, src=src)
        except (ValueError, RecursionError):
            pass
    # -- an ordinary form
    if "x-www-form-urlencoded" in ct or (not ct and "=" in body and "\n" not in body):
        return Req(method, action, query, "form",
                   tuple(parse_qsl(body, keep_blank_values=True)), hdrs, src=src)
    if "xml" in ct:
        return Req(method, action, query, "xml", body, with_type(), src=src)
    # -- a form with files: the text fields are tested, a tiny dummy file is sent
    if "multipart" in ct:
        fields, files = multipart_fields(body, content_type)
        if not fields and not files:
            return None
        # The recorded Content-Type names a boundary that is not used any more.
        hdrs = [(k, v) for k, v in hdrs if k.lower() != "content-type"]
        return Req(method, action, query, "multipart", fields, hdrs, src=src, file_fields=files)
    # -- anything else is replayed as it was
    return Req(method, action, query, "raw", body, with_type(), src=src)
