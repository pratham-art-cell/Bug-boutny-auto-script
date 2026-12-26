"""Broken access control / IDOR: can user B - or nobody at all - open user A's
data?

During the crawl (as user A) every answer for an object-shaped URL (an ID in
the path or an id-like parameter) is fingerprinted: a 64-bit simhash of its
words plus its size, about 24 bytes per URL. After testing, each URL is
requested again as user B (--user2-*) and without any session:

* anonymous gets the same page            -> public, ignored
* user B gets user A's marker (--user1-marker, e.g. A's e-mail)   -> high
* anonymous gets user A's marker                                   -> high
* user B gets a near-identical page while anonymous is refused    -> medium
  (confirm the object really belongs to user A)

Many sites answer "not found" inside the usual page frame with status 200.
Before the last case is reported, an ID that does not exist is requested: the
answer shows the frame, and user B must see more than that.

Only GET requests are replayed.
"""

# An access decision depends on the application's permission rules. Account details and
# private records should stay out of shared examples.
import hashlib
import random
import re
import string
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import Check, register
from ..points import ID_SEG

ID_PARAM = re.compile(r"(?i)(^|[_\-.])(id|uid|guid|uuid|user|userid|account|acct|order|invoice|"
                      r"doc|document|file|profile|customer|client|member|ticket|msg|message|"
                      r"report|record|item|no|num|number)([_\-.]?id)?$|[a-z]id$")
ID_VALUE = re.compile(r"^(\d{1,12}|[0-9a-fA-F-]{32,36}|[0-9a-fA-F]{24})$")
_STRIP = re.compile(r"(?is)<(script|style)\b.*?</\1\s*>|<[^>]+>")
_WORD = re.compile(r"[A-Za-z0-9_@.\-]{2,}")
MAX_RECORDS = 400                       # object pages compared per scan


# -- object addresses -----------------------------------------------------------------------
def id_shaped(url):
    """Does the address name one object, like /order/17 or /view?doc=5?"""
    p = urlsplit(url)
    if any(seg and ID_SEG.match(seg) for seg in p.path.split("/")):
        return True
    return any(ID_PARAM.search(k) or ID_VALUE.match(v)
               for k, v in parse_qsl(p.query, keep_blank_values=True))


def with_unused_id(url):
    """The address of an object that does not exist: /order/17 -> /order/948213377"""
    def other(value):
        if value.isdigit():
            return str(random.randrange(10 ** 8, 10 ** 9))
        # the same shape with other characters, for a UUID or a file name
        return "".join(random.choice("0123456789abcdef") if c in string.hexdigits else c
                       for c in value)
    p = urlsplit(url)
    path = "/".join(other(seg) if seg and ID_SEG.match(seg) else seg for seg in p.path.split("/"))
    query = [(k, other(v) if ID_PARAM.search(k) or ID_VALUE.match(v) else v)
             for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunsplit((p.scheme, p.netloc, path, urlencode(query), ""))


# -- comparing pages ---------------------------------------------------------------------------
def words_of(text, cap=20000):
    """The different words a reader sees, in lower case."""
    words = set()
    for m in _WORD.finditer(_STRIP.sub(" ", text)):
        words.add(m.group(0).lower())
        if len(words) >= cap:
            break
    return words


# One table per bit: turns a byte into 1 when that bit is set, else 0.
_BIT = [bytes((value >> bit) & 1 for value in range(256)) for bit in range(8)]


def simhash(text, cap=3000):
    """64-bit fingerprint of the words; similar pages differ in few bits.

    Every word is hashed to 64 bits, and each bit of the result is the
    majority of that bit over all words. The votes are counted column by
    column with byte operations: about ten times faster than word by word.
    """
    digests = b"".join(hashlib.blake2b(w.encode("utf-8", "ignore"), digest_size=8).digest()
                       for w in words_of(text, cap))
    half = len(digests) // 8 / 2
    out = 0
    for i in range(8):
        column = digests[7 - i::8]          # byte i of every hash, the lowest first
        for bit, table in enumerate(_BIT):
            if column.translate(table).count(1) > half:
                out |= 1 << (i * 8 + bit)
    return out


def fingerprint(resp, marker=None):
    """(simhash, size, does it contain the marker) - all that is kept of a page."""
    text = resp.text
    return simhash(text), resp.size, bool(marker and marker in text)


def near(a, b):
    """Nearly the same page: at most 3 different bits and a similar size."""
    return (a[0] ^ b[0]).bit_count() <= 3 and \
        abs(a[1] - b[1]) <= max(100, int(max(a[1], b[1]) * 0.1))


def two_user_enabled(ctx):
    """The comparison needs a second account or a text that only user A may see."""
    return "user2" in ctx.profiles or bool(ctx.opts.user1_marker)


# -- the checks -------------------------------------------------------------------------------
@register
class AccessRecorder(Check):
    """Runs during the crawl and only remembers fingerprints."""
    name = "access-record"
    kind = "page"
    order = 90
    fast = True
    description = "Fingerprint user A's object pages for the two-user test"

    def run(self, ctx, resp, page):
        """Remember the fingerprint of one page of user A."""
        if not two_user_enabled(ctx) or resp.status != 200 or not resp.body or \
                not id_shaped(resp.url):
            return
        rec = fingerprint(resp, ctx.opts.user1_marker)
        with ctx.kb_lock:
            store = ctx.kb.setdefault("access", {})
            if len(store) < MAX_RECORDS:
                store.setdefault(resp.url, rec)


@register
class AccessControl(Check):
    """Opens user A's pages as somebody else."""
    name = "idor"
    kind = "final"
    order = 40
    fast = True
    description = "Two-user test: replay user A's object URLs as user B and anonymously"

    def run(self, ctx):
        """Replay all addresses, several at a time."""
        if two_user_enabled(ctx):
            ctx.map(lambda item: self._replay(ctx, *item), self._candidates(ctx).items())

    @staticmethod
    def _candidates(ctx):
        """{url: fingerprint}: pages seen by the crawl, then links that were never
        opened (fingerprint None)."""
        found = dict(ctx.kb.get("access", {}))
        for pt in ctx.crawl.points.values() if ctx.crawl is not None else ():
            if len(found) >= MAX_RECORDS:
                break
            if pt.method != "GET" or pt.where not in ("path", "query"):
                continue
            url = pt.req.url + ("?" + urlencode(pt.req.query) if pt.req.query else "")
            if url not in found and id_shaped(url):
                found[url] = None
        return found

    def _replay(self, ctx, url, rec):
        """Compare what user A, nobody and user B get to see at one address."""
        marker, user2 = ctx.opts.user1_marker, ctx.profiles.get("user2")
        plain = {"text_only": True, "allow_redirects": False}
        # -- user A
        if rec is None:
            r1 = ctx.get(url, text_only=True)
            if r1 is None or r1.status != 200 or not r1.body:
                return
            rec = fingerprint(r1, marker)
        # -- nobody
        nobody = ctx.request("GET", url, anonymous=True, **plain)
        if nobody is None:
            return                      # no answer: that is not a refusal
        is_open = nobody.status == 200 and bool(nobody.body)
        if is_open and marker and marker in nobody.text:
            ctx.report("idor", "high", f"anonymous request shows user 1's private data "
                       f"(marker {marker!r} present)", url=url, resp=nobody,
                       detail="anon-marker", proof={"who": "anonymous"})
            return
        if user2 is None or (is_open and near(fingerprint(nobody), rec)):
            return                      # nobody to compare with, or a public page
        # -- user B
        other = ctx.request("GET", url, profile=user2, **plain)
        if other is None or other.status != 200 or not other.body:
            return
        if marker and rec[2]:           # the marker is on the page: it decides alone
            if marker in other.text:
                ctx.report("idor", "high", f"user 2 can read user 1's data: marker "
                           f"{marker!r} visible in user 2's response", url=url, resp=other,
                           related=[nobody], detail="user2-marker", proof={"who": "user2"})
        elif near(fingerprint(other), rec) and self._shows_object(ctx, url, user2, other):
            ctx.report("idor", "medium", "user 2 receives the same object as user 1 while "
                       "an anonymous request is refused - confirm the object belongs to "
                       "user 1 (add --user1-marker for certainty)", url=url, resp=other,
                       related=[nobody], detail="user2-same",
                       proof={"anonymous_status": nobody.status})

    @staticmethod
    def _shows_object(ctx, url, user2, answer):
        """Does user B see the object, or only the page frame around "not found"?"""
        frame = ctx.request("GET", with_unused_id(url), profile=user2, text_only=True,
                            allow_redirects=False)
        if frame is None or frame.status != answer.status:
            return True                 # unknown IDs are refused, but this one was not
        mine = ctx.get(url, text_only=True)
        if mine is None:
            return False
        # What user A sees beyond the frame is the object itself.
        private = words_of(mine.text) - words_of(frame.text)
        return bool(private) and len(private & words_of(answer.text)) >= 0.6 * len(private)
