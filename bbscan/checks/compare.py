"""How the injection checks decide "same page" and "really slower".

Two questions decide most findings:

* Is this answer the page we normally get?  PageModel learns the normal page
  first. It copes with pages that repeat the payload ("No results for ...")
  and with parts that change on every visit (one-time tokens, clocks, ads).
* Did the payload make the server wait?  delay_confirmed() repeats a slow
  answer with different waiting times before anybody believes it.

The Baseline check at the end runs first for every injection point and stores
what it learned in st["base"] for the other checks.
"""

# Everything here only compares answers. The payloads live in injection.py and xss.py.
import hashlib
import random
import re
from collections import Counter

from . import Check, register

# Statuses of firewalls and rate limits. Such an answer says nothing about a query.
REFUSED = frozenset({403, 406, 429, 503})
# Text beyond this many characters is not compared (speed and memory).
MAX_COMPARE = 1_000_000


# -- payload templates ------------------------------------------------------------
def fill(tmpl, v, n=None, a=None, b=None):
    """Put real values into a payload template.

    {v}      the parameter's own value, so the payload starts from a real record
    {n}      seconds to wait         {n1}  one more (ping -n 4 waits 3 seconds)
    {clock}  the same wait as SQL Server writes it (0:0:3), without quotes
    {a} {b}  the two numbers of a true (a = a) or false (a = b) condition
    """
    if n is not None:
        tmpl = (tmpl.replace("{n1}", str(n + 1)).replace("{n}", str(n))
                .replace("{clock}", "0x" + f"0:0:{n}".encode().hex()))
    if a is not None:
        tmpl = tmpl.replace("{a}", str(a)).replace("{b}", str(b))
    return tmpl.replace("{v}", v)       # last: the value may contain braces itself


def unused_number(text, digits=6):
    """A random number that does not occur in `text`. Wherever it shows up in
    an answer, the page is repeating our payload.

    Six digits, because the page may contain random text of its own: four digits turn up by
    chance in one of 200 tests of a page with a one-time token, and hide what we look for."""
    while True:
        n = random.randrange(10 ** (digits - 1), 10 ** digits - 10)
        if str(n) not in text:
            return n
        digits += 1                     # crowded page: a longer number


# -- comparing pages ----------------------------------------------------------------
def page_text(resp):
    return resp.text if resp.body else ""


def body_digest(resp):
    """16-byte fingerprint of the page: equal digests mean equal pages."""
    return hashlib.blake2b(resp.body or b"", digest_size=16).digest()


# Where a page can be cut into pieces: between tags and lines, or, for JSON,
# between values.
_CUT_HTML = re.compile(r"[\r\n<>]+")
_CUT_DATA = re.compile(r"[\r\n{}\[\],]+")


def pieces_of(resp):
    """The page as a list of its tags and texts, without layout spaces."""
    text = page_text(resp)[:MAX_COMPARE]
    is_data = "json" in resp.content_type.lower() or text[:200].lstrip()[:1] in ("{", "[")
    cut = _CUT_DATA if is_data else _CUT_HTML
    return [p for p in map(str.strip, cut.split(text)) if p]


def _count(pieces):
    """Multiset of hashed pieces: a few bytes per piece instead of its text."""
    return Counter(map(hash, pieces))


class PageModel:
    """What the page normally looks like, learned from a few samples."""

    __slots__ = ("status", "digest", "extra", "_sample", "_parts")

    def __init__(self, samples):
        last = samples[-1]
        self.status = last.status
        digests = {(r.status, body_digest(r)) for r in samples}
        # byte-identical samples: the page is stable
        self.digest = next(iter(digests))[1] if len(digests) == 1 else None
        self._sample = last
        self._parts = None              # counted when first needed
        self.extra = 0                  # how many pieces change per visit
        if self.digest is None:
            # Pieces that are in every sample are the page itself; the rest
            # (a token, the time, an advert) is noise that is expected again.
            counts = [_count(pieces_of(r)) for r in samples]
            stable = counts[0]
            for c in counts[1:]:
                stable = stable & c
            self._parts = stable
            self.extra = max(sum((c - stable).values()) for c in counts)

    @property
    def text(self):
        """The text of one normal page."""
        return page_text(self._sample)

    @property
    def parts(self):
        """How often each piece occurs in the part of the page that never changes."""
        if self._parts is None:
            self._parts = _count(pieces_of(self._sample))
        return self._parts

    @property
    def comparable(self):
        """False when so much changes per visit that nothing can be compared."""
        return self.digest is not None or sum(self.parts.values()) >= max(3, self.extra)

    def learn(self, resp):
        """Another answer to the unchanged request: whatever differs from what we know is
        noise, too. A clock, for example, can show the same time in the first samples."""
        parts = _count(pieces_of(resp))
        stable = self.parts & parts
        self.extra = max(self.extra + sum((self.parts - stable).values()),
                         sum((parts - stable).values()))
        self.digest, self._parts, self._sample = None, stable, resp

    def look(self, resp, numbers=()):
        """Compare an answer with the normal page.

        `numbers` are the random numbers in the payload: a piece that contains
        one of them is the page repeating our input, not a different page.
        Returns (normal, view): is it the normal page, and a value that is
        equal for two answers with the same content.
        """
        if self.digest is not None and resp.status == self.status and \
                body_digest(resp) == self.digest:
            return True, ("normal",)
        marks = [str(n) for n in numbers]
        same, echoed = [], []
        for piece in pieces_of(resp):
            (echoed if any(k in piece for k in marks) else same).append(piece)
        parts = _count(same)
        # In the echoed pieces only our numbers may differ between two probes.
        for k in marks:
            echoed = [p.replace(k, "#") for p in echoed]
        view = (resp.status, frozenset(parts.items()), frozenset(_count(echoed).items()))
        if resp.status != self.status:
            return False, view
        # Each piece that repeats the payload replaces one that showed the
        # normal value; besides that, nothing of the page may be missing ...
        if sum((self.parts - parts).values()) > len(echoed):
            return False, view
        # ... and nothing new may have appeared, apart from the usual noise.
        return sum((parts - self.parts).values()) <= self.extra, view


def page_changed(ctx, pt, base):
    """Ask for the normal page once more (one request). True when it changed by itself since
    we learned it: the model then knows about the change, and tests that failed because of
    it are worth a second try."""
    page = base["page"]
    r = ctx.send(pt, base["value"])
    if r is None or r.status != page.status or page.look(r)[0]:
        return False
    page.learn(r)
    return True


# -- response times --------------------------------------------------------------------
class Stopwatch:
    """Sends one payload with different waiting times and remembers the answers.

    One fact makes the decision safe: a server can answer later than we asked it to, but never
    sooner. A single answer that comes too early proves that the payload does nothing."""

    def __init__(self, ctx, pt, base, tmpl):
        self.ctx, self.pt, self.tmpl, self.value = ctx, pt, tmpl, base["value"]
        self.usual = base["time"]       # the quickest normal answer
        self.quick = []                 # response times without a wait
        self.slow = {}                  # seconds of waiting -> response times

    def ask(self, seconds):
        """Send the payload with this wait. Returns the answer, or None."""
        r = self.ctx.send(self.pt, fill(self.tmpl, self.value, seconds))
        if r is not None:
            (self.slow.setdefault(seconds, []) if seconds else self.quick).append(r.elapsed)
        return r

    def no_wait(self, limit):
        """Is the answer quick when we ask for no wait? None without an answer."""
        r = self.ask(0)
        return None if r is None else r.elapsed <= self.usual + limit

    def waited(self, seconds):
        """Did the server wait at least this long, on top of its quickest answer?"""
        r = self.ask(seconds)
        fastest = min([self.usual, *self.quick])
        return r is not None and r.elapsed >= max(seconds * 0.9, fastest + seconds * 0.8)


def delay_confirmed(ctx, pt, base, tmpl, sleep):
    """Does a "wait N seconds" payload really make the server wait N seconds?

    1) One probe with the full wait. If it is not slow, stop: this is the
       normal case and costs a single request.
    2) A slow answer can be bad luck. _exact_waits() asks for 1 and 2 seconds
       and wants answers that fit exactly, which takes 3 seconds.
    3) On a server with uneven response times that can fail for a real hole.
       _long_waits() then decides with longer waits and more tolerance.
    During steps 2 and 3 no other worker makes the server wait (see TimingGate).
    Returns the measurements, or None.

    A slow answer without a reason shows that this server is uneven. From then
    on (ctx.uneven) every proof needs twice as many measurements.
    """
    watch = Stopwatch(ctx, pt, base, tmpl)
    # -- step 1
    with ctx.timing.probe() as alone:
        first = watch.ask(sleep)
        undisturbed = alone()
    if first is None or first.elapsed < sleep * 0.9:
        return None
    if first.elapsed < watch.usual + sleep * 0.7 and not base.get("time_sure"):
        # Not slower than usual. But maybe another worker kept the server busy when "usual"
        # was measured: look again, once for each point.
        base["time_sure"] = True
        watch.ask(0)
        base["time"] = watch.usual = min([watch.usual, *watch.quick])
        watch.quick.clear()
    if first.elapsed < watch.usual + sleep * 0.7:
        return None
    # -- steps 2 and 3
    if not undisturbed:
        watch.slow.clear()              # the wait of another worker may be in this time
    with ctx.timing.measure():
        proved = _exact_waits(watch, repeat=2 if ctx.uneven else 1)
        if proved is None or (undisturbed and not proved):
            ctx.uneven = True
        if proved is None:
            proved = _long_waits(watch, sleep)
    if not proved:
        return None
    return {"payload": fill(tmpl, watch.value, sleep), "control": round(max(watch.quick), 3),
            "delays": {f"{n}s": [round(x, 3) for x in times]
                       for n, times in sorted(watch.slow.items())},
            "baseline": round(watch.usual, 3), "resp": first}


def _exact_waits(watch, repeat):
    """The fast proof: waits of 1 and 2 seconds, with quick answers in between. The answers must
    grow in step with the wait, together with the first slow answer. (A query that waits once
    for each row of a table takes a multiple of the time and fits as well.)

    True = proved, False = no hole, None = the server is too uneven to tell."""
    for seconds in (0,) + (1, 0, 2, 0) * repeat:
        if seconds and not watch.waited(seconds):
            return False
        if not seconds and not watch.no_wait(0.4):
            return None
    normal = sum(watch.quick) / len(watch.quick)
    step = min(watch.slow[1]) - normal  # what one second of waiting costs
    if step < 0.4:
        return None                     # too close to the quick answers for a comparison
    fits = all(abs((took - normal) / step - n) <= 0.15 * n
               for n, times in watch.slow.items() for took in times)
    return True if fits else None


def _long_waits(watch, sleep):
    """The patient proof: a LONGER wait and the first wait take turns, with a request without
    a wait before each of them. Every slow answer without a reason costs two more rounds."""
    longer = sleep + max(1, sleep // 2)
    needed = 4
    for n in range(1, 9):
        quick = watch.no_wait(sleep * 0.5)
        if quick is None or not watch.waited(longer if n % 2 else sleep):
            return False
        if not quick:
            needed += 2
        # Bad luck only makes answers slower. The quickest ones show the real difference.
        if n >= needed and min(watch.slow[longer]) - min(watch.slow[sleep]) \
                >= (longer - sleep) * 0.3:
            return True
    return False


# -- the first check of every point ---------------------------------------------------
@register
class Baseline(Check):
    """Not a detector: measures the point's normal response first."""
    name = "baseline"
    kind = "point"
    order = 0
    fast = True
    description = "Measures the normal response (needed by the other point checks)"

    def run(self, ctx, pt, st):
        # Imported here: injection.py itself imports this module.
        from .injection import LFI_RE, sql_error
        v = pt.base_value()
        first = ctx.send(pt, v)
        if first is None:
            st["base"] = None           # no answer: the point cannot be tested
            return
        samples = [first]
        quickest = first.elapsed
        # All fields of a form share the same unchanged request. When its
        # answer is known already and still the same, one sample is enough.
        unchanged = pt.orig is not None and v == str(pt.orig)
        known = pt.req.normal if unchanged else None
        if known is not None and known[0] == (first.status, body_digest(first)):
            quickest = min(quickest, known[1])
        else:
            for _ in range(max(2, ctx.opts.samples) - 1):
                r = ctx.send(pt, v)
                if r is None:
                    st["base"] = None
                    return
                samples.append(r)
                quickest = min(quickest, r.elapsed)
        page = PageModel(samples)
        if unchanged and page.digest is not None:
            pt.req.normal = ((page.status, page.digest), quickest)
        # sizes are used for a rough comparison by the anomaly check
        last = samples[-1]
        sizes = [r.size for r in samples]
        spread, soft = max(sizes) - min(sizes), max(50, int(max(sizes) * 0.05))
        text = page.text
        st["base"] = {
            "value": v, "status": last.status, "len": last.size, "tol": soft + spread,
            "dynamic": spread > soft, "time": quickest, "digest": page.digest, "page": page,
            "html": last.is_html, "ctype": last.content_type,
            "location": next((h.headers.get("Location", "") for h in (*last.hops, last)
                              if h.is_redirect), ""),
            # signatures the page shows anyway prove nothing later
            "sqlerror": sql_error(text) is not None, "lfi": bool(LFI_RE.search(text)),
        }
