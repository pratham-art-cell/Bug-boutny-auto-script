"""Stored XSS: every XSS probe marker that was submitted is remembered (marker ->
injection point). After active testing, the crawled pages are fetched again
and searched for any marker in ONE regex pass per page; a marker that shows up
on a fresh request that did not carry it was stored by the application. The
context and character handling are judged exactly like reflected XSS.
"""

# Stored content can outlive the session that created it. Keep any test records separate
# from information that other users rely on.
import re
import threading
from urllib.parse import urlparse

from . import Check, register
from .xss import PROBE_CHARS, PROBE_TAIL, best_reflection, html_capable

MARKER_RE = re.compile(r"zqx[0-9a-f]{8}")


class StoredTracker:
    """marker -> Point. Points are already held by the crawl result, so the
    tracker only adds one short string per probe."""

    def __init__(self, limit=200000):
        """`limit` keeps the memory small on very large sites."""
        self._map = {}
        self._lock = threading.Lock()
        self.limit = limit

    def register(self, marker, pt):
        """Remember where a marker was sent."""
        with self._lock:
            if len(self._map) < self.limit:
                self._map[marker] = pt

    def lookup(self, marker):
        """The point that received this marker, or None."""
        with self._lock:
            return self._map.get(marker)

    def __len__(self):
        """How many markers were sent."""
        with self._lock:
            return len(self._map)


def sweep_urls(ctx, limit):
    """Pages to re-check: crawled HTML pages, then the GET forms of POST
    targets (a comment form usually lists the comments on the same URL)."""
    out, seen = [], set()
    crawl = ctx.crawl
    for url in (crawl.pages if crawl else ()):
        if url not in seen:
            seen.add(url)
            out.append(url)
    for page, form in (crawl.forms if crawl else ()):
        for u in (page, form.action):
            if u and u not in seen and urlparse(u).scheme in ("http", "https"):
                seen.add(u)
                out.append(u)
    return out[:limit]


@register
class StoredXss(Check):
    name = "xss-stored"
    kind = "final"
    order = 10
    fast = True
    description = "Re-fetch pages and look for XSS markers submitted earlier"

    def run(self, ctx):
        if ctx.stored is None or not len(ctx.stored) or ctx.crawl is None:
            return
        urls = sweep_urls(ctx, max(20, ctx.opts.max_pages))
        # Several pages at the same time, in small groups: only pages with a marker stay in
        # memory, and only until their group is reported.
        group = 4 * max(1, ctx.opts.workers)
        for i in range(0, len(urls), group):
            for hits in ctx.map(lambda url: self._search(ctx, url), urls[i:i + group]):
                for hit in hits:
                    self._report(ctx, *hit)

    @staticmethod
    def _search(ctx, url):
        """Fetch one page and look for markers: [(page, answer, marker, point, confidence,
        place, fates of the characters)], at most one entry per injection point."""
        r = ctx.get(url, text_only=True)
        if r is None or not r.body:
            return []
        hits, seen = [], set()
        cap = html_capable(r)
        text = r.text if cap else ""            # not displayed as a page: nothing can run
        for marker in dict.fromkeys(MARKER_RE.findall(text)):
            pt = ctx.stored.lookup(marker)
            if pt is None or pt.key() in seen:
                continue
            if marker in url:
                continue            # the page URL itself carried the marker: reflected
            best = best_reflection(text, marker)
            if best is None or not best[0]:
                continue            # stored, but encoded
            conf, place, fates = best
            if cap == "medium" and conf == "high":
                conf = "medium"
            seen.add(pt.key())
            hits.append((url, r, marker, pt, conf, place, fates))
        if not hits:
            r.drop_body()
        return hits

    @staticmethod
    def _report(ctx, url, r, marker, pt, conf, place, fates):
        """Tell where the marker was sent, where it came back, and what survived."""
        raw = [c for c in PROBE_CHARS if fates.get(c) == "raw"]
        ctx.report("xss-stored", conf,
                   f"marker submitted via {pt.method} {pt.action} [{pt.loc}:{pt.target}] "
                   f"is stored and rendered on {url} in {place.context} context, "
                   f"unencoded {raw}",
                   pt=pt, payload=marker + PROBE_TAIL, resp=r, detail=f"shown-on:{url}",
                   proof={"rendered_on": url, "context": place.context, "tag": place.tag,
                          "fates": fates})
