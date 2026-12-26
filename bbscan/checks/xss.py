"""Reflected XSS: does the page print our input in a way that could run as script?

How it works, step by step:

1. Send a unique marker followed by the characters an attack needs: " ' < > / ` \\
2. Find the marker in the answer and see what became of each character
   (char_fates: raw, encoded, escaped, replaced or stripped).
3. Find out where on the page the marker landed (PageMap: normal text, an
   attribute, a script string, a comment ...). The place decides which of the
   characters matter.
4. If it looks exploitable, send a second, harmless payload made for exactly
   that place and check that it arrives intact. Filters that remove whole
   tags are noticed here.

Nothing is executed: the payloads create an unknown tag or an unused
attribute. --browser-checks proves the execution in a real browser.
"""

# This module performs active tests. A finding describes an observation that still needs
# human review. It is not a confirmed incident.
import html
import re
from typing import NamedTuple

from . import Check, register
from .compare import REFUSED
from ..util import rand_token

EVIL = "evil.example"           # reserved example name: nobody can receive traffic there
PROBE_CHARS = ['"', "'", "<", ">", "/", "`", "\\"]
PROBE_TAIL = "".join(PROBE_CHARS)

# The harmless spellings a page may use for each character. The backslash forms
# are listed apart because "\'" is only safe while the backslash itself is escaped.
ENCODINGS = {
    '"': ["&quot;", "&QUOT;", "&#34;", "&#034;", "&#x22;", "&#X22;", "%22", "\\u0022", "\\x22"],
    "'": ["&#39;", "&#039;", "&#x27;", "&#X27;", "&apos;", "%27", "\\u0027", "\\x27"],
    "<": ["&lt;", "&LT;", "&#60;", "&#060;", "&#x3c;", "&#x3C;", "&#X3C;", "%3C", "%3c",
          "\\u003c", "\\u003C", "\\x3c", "\\x3C"],
    ">": ["&gt;", "&GT;", "&#62;", "&#062;", "&#x3e;", "&#x3E;", "&#X3E;", "%3E", "%3e",
          "\\u003e", "\\u003E", "\\x3e", "\\x3E"],
    "/": ["&#47;", "&#x2f;", "&#x2F;", "&sol;", "%2F", "%2f", "\\u002f", "\\u002F"],
    "`": ["&#96;", "&#x60;", "&grave;", "%60", "\\u0060", "\\x60"],
    "\\": ["\\\\", "&#92;", "&#x5c;", "&#x5C;", "&bsol;", "%5C", "%5c", "\\u005c", "\\u005C",
           "\\x5c"],
}


def char_fates(text, pos, chars=None):
    """What happened to each probe character, read from right after the marker.

    'raw'       printed unchanged          'encoded'   &lt; %3C \\u003c ...
    'escaped'   a backslash was added      'replaced'  one other character
    'stripped'  missing
    """
    chars = PROBE_CHARS if chars is None else chars
    fates = {}
    n = len(chars)
    for i, c in enumerate(chars):
        # encodings first: "\\\\" (an escaped backslash) also starts with "\\"
        enc = next((e for e in ENCODINGS[c] if text.startswith(e, pos)), None)
        if enc is None and text.startswith("&amp;", pos):    # double encoded: &amp;lt;
            end = text.find(";", pos + 5)
            enc = text[pos:end + 1] if 0 < end - pos < 14 else None
        if enc:
            fates[c] = "encoded"
            pos += len(enc)
            continue
        if text.startswith(c, pos):
            fates[c] = "raw"
            pos += 1
            continue
        if text.startswith("\\" + c, pos):
            fates[c] = "escaped"
            pos += 2
            continue
        # one unknown character, and after it the next probe character: replaced
        nxt = chars[i + 1] if i + 1 < n else None
        if nxt and pos < len(text) and (text.startswith(nxt, pos + 1) or any(
                text.startswith(e, pos + 1) for e in ENCODINGS[nxt])) and text[pos] not in chars:
            fates[c] = "replaced"
            pos += 1
            continue
        fates[c] = "stripped"
    return fates


# -- where in JavaScript ----------------------------------------------------------
_JS_TOKEN = re.compile(r"""//|/\*|["'`/{}]""")
_JS_STRING = {q: re.compile(rf"{q}[^{q}\\\r\n]*(?:\\[\s\S][^{q}\\\r\n]*)*{q}") for q in "\"'"}
_JS_TEMPLATE = re.compile(r"[^`\\$]*(?:(?:\\[\s\S]|\$(?!\{))[^`\\$]*)*")
_JS_REGEX = re.compile(r"/(?![*/])(?:[^\\/\[\r\n]|\\.|\[(?:[^\]\\\r\n]|\\.)*\])+/[a-z]*")
_NEWLINE = re.compile(r"[\r\n]")


def _skip(pattern, text, pos):
    """The position after `pattern`, or `pos` itself when it does not fit there."""
    m = pattern.match(text, pos)
    return m.end() if m else pos


def _starts_regex(code, at):
    """Is the "/" at `at` the start of a regular expression, or a division?
    It cannot be a division after an operator or an opening bracket."""
    i = at - 1
    while i >= 0 and code[i] in " \t\r\n":
        i -= 1
    return i < 0 or code[i] in "(,=:[!&|?{};+-*%~^<>" or code[max(0, i - 5):i + 1] == "return"


def js_state(code):
    """What JavaScript is in the middle of at the end of `code`:
    'single' / 'double' (a string), 'template', 'comment' or 'code'."""
    pos = 0
    open_braces = []            # one counter per unfinished `${ ... }`
    in_template = False
    while True:
        if in_template:
            # skip the text of a `template` up to its end or the next ${
            pos = _skip(_JS_TEMPLATE, code, pos)
            if pos >= len(code) or code[pos] == "\\":
                return "template"
            if code[pos] == "`":
                pos += 1
            else:
                open_braces.append(0)
                pos += 2
            in_template = False
        m = _JS_TOKEN.search(code, pos)
        if m is None:
            return "code"
        tok, at = m.group(), m.start()
        if tok == "//":                         # comment until the end of the line
            nl = _NEWLINE.search(code, at)
            if nl is None:
                return "comment"
            pos = nl.end()
        elif tok == "/*":
            end = code.find("*/", at + 2)
            if end == -1:
                return "comment"
            pos = end + 2
        elif tok in "\"'":
            whole = _JS_STRING[tok].match(code, at)
            if whole is None:                   # the string is still open ...
                nl = _NEWLINE.search(code, at)
                if nl is None:
                    return "double" if tok == '"' else "single"
                pos = nl.end()                  # ... or broken by a newline
            else:
                pos = whole.end()
        elif tok == "`":
            pos, in_template = at + 1, True
        elif tok == "/":
            whole = _JS_REGEX.match(code, at) if _starts_regex(code, at) else None
            pos = whole.end() if whole else at + 1
        else:                                   # { and } only matter inside ${ ... }
            pos = at + 1
            if open_braces:
                if tok == "{":
                    open_braces[-1] += 1
                elif open_braces[-1]:
                    open_braces[-1] -= 1
                else:
                    open_braces.pop()
                    in_template = True


# -- where in HTML ------------------------------------------------------------------
class Place(NamedTuple):
    """A position on a page: the kind of place, and the tag it belongs to."""
    context: str
    tag: str = ""


_OPEN = re.compile(r"<(?:!--|[!?]|/?[a-zA-Z])")
_TAG_NAME = re.compile(r"[^\s/>]+")
_GAP = re.compile(r"[\s/]*")
_ATTR_NAME = re.compile(r"=?[^\s/>=]*")
_EQUALS = re.compile(r"\s*=\s*")
_UNQUOTED = re.compile(r"[^\s>]*")
# Elements whose content is text for the browser: only their own closing tag ends them.
_RAW_TEXT = {name: re.compile(rf"</{name}(?=[\s/>])", re.I) for name in (
    "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript")}
# <script type=...> values that run. Others (JSON, templates) are only data.
_RUNS = re.compile(r"(?i)^(?:|module|(?:text|application)/(?:x-)?(?:java|ecma|j|live)script[\d.]*"
                   r"|text/babel)$")
# Attributes in which a javascript: address runs, and ones that load a script.
_JS_URL_ATTRS = {("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src"),
                 ("object", "data"), ("form", "action"), ("button", "formaction"),
                 ("input", "formaction")}
_SCRIPT_URL_ATTRS = {("script", "src"), ("script", "href"), ("base", "href")}


class PageMap:
    """Reads a page like a browser does and tells what is at a position.

    place() must be called with increasing positions: everything before the
    last one is not read again, which keeps pages with many hits fast.
    """

    def __init__(self, text):
        self.text = text
        self.pos = 0                    # up to here the page is understood

    def place(self, idx):
        """The Place of position `idx`."""
        text = self.text
        while True:
            m = _OPEN.search(text, self.pos)
            if m is None or m.start() >= idx:
                return Place("html")                    # ordinary text
            start, token = m.start(), m.group()
            if token == "<!--":
                end = text.find("-->", start + 2)       # "<!-->" is a whole comment
                if end == -1 or idx < end:
                    return Place("comment")
                self.pos = end + 3
                continue
            if token in ("<!", "<?"):                   # <!doctype ...>, <?xml ...>
                end = text.find(">", start)
                if end == -1 or idx < end:
                    return Place("comment")
                self.pos = end + 1
                continue
            # -- a tag: read its name and attributes
            name_at = start + (2 if token[1] == "/" else 1)
            nm = _TAG_NAME.match(text, name_at)
            name_end = nm.end() if nm else name_at + 1
            name = text[name_at:name_end].lower()
            if idx < name_end:
                return Place("tag", name)               # "<" stands right before our input
            end, place, kind = self._attributes(name, name_end, idx)
            if place is not None:
                return place
            closer = _RAW_TEXT.get(name) if token[1] != "/" else None
            if closer is None:
                self.pos = end
                continue
            # -- content of <script>, <textarea>, ...
            close = closer.search(text, end)
            stop = close.start() if close else len(text)
            if idx < stop:
                if name != "script":
                    return Place("rcdata", name)
                if not _RUNS.match(kind):
                    return Place("script-data", name)
                return Place("js-" + js_state(text[end:idx]), name)
            self.pos = stop

    def _attributes(self, tag, pos, idx):
        """Walk the attributes of one tag: (end of tag, Place or None, type=)."""
        text, n = self.text, len(self.text)
        kind = ""
        while True:
            pos = _skip(_GAP, text, pos)
            if pos >= n:
                return n, None, kind
            if text[pos] == ">":
                return pos + 1, None, kind
            end = _skip(_ATTR_NAME, text, pos)
            if idx < end:
                return n, Place("tag", tag), kind       # between or inside attribute names
            attr = text[pos:end].lower()
            eq = _EQUALS.match(text, end)
            if eq is None:                              # attribute without a value
                pos = end
                continue
            pos = eq.end()
            if pos >= n:
                return n, None, kind
            if text[pos] in "\"'":
                style = "double" if text[pos] == '"' else "single"
                start = pos + 1
                end = text.find(text[pos], start)
                pos = end + 1
                if end == -1:
                    end = pos = n
            else:
                style, start = "unquoted", pos
                end = pos = _skip(_UNQUOTED, text, pos)
            if idx < end or (idx == end and pos >= n):
                return n, self._in_value(tag, attr, style, text[start:idx]), kind
            if attr == "type":
                kind = text[start:end].strip().lower()

    @staticmethod
    def _in_value(tag, attr, style, before):
        """The Place inside an attribute value; `before` is the value up to us."""
        if attr == "srcdoc":
            return Place("srcdoc", tag)                 # a whole page inside an attribute
        if attr.startswith("on") and len(attr) > 2:     # onclick="... our input ..."
            return Place("handler-" + js_state(html.unescape(before)), tag)
        lead = html.unescape(before).strip().lower()
        if lead.startswith("javascript:"):
            return Place("handler-" + js_state(lead[11:]), tag)
        if not lead:                                    # we control how the value begins
            if (tag, attr) in _SCRIPT_URL_ATTRS:
                return Place("script-src", tag)
            if (tag, attr) in _JS_URL_ATTRS or attr == "xlink:href":
                return Place(f"attr-{style}-url", tag)
        return Place(f"attr-{style}", tag)


def reflection_context(text, idx):
    """Name of the place at `idx`, e.g. 'html', 'attr-double', 'js-single'."""
    return PageMap(text).place(idx).context


# -- is it exploitable? ---------------------------------------------------------------
def judge(ctx_name, fates):
    """How sure a break-out is, from the place and the surviving characters.
    Returns 'high', 'medium' or None (cannot be exploited like this)."""
    raw = {c for c, f in fates.items() if f == "raw"}
    new_tag = "<" in raw and ">" in raw
    close_tag = new_tag and "/" in raw          # </script>, </textarea>

    def ends_string(quote):
        # A raw quote ends the string. An escaped one (\') does as well when
        # the backslash is not escaped: \' becomes \\', and the string is over.
        return quote in raw or (fates.get(quote) == "escaped" and "\\" in raw)

    if ctx_name in ("html", "comment", "srcdoc"):
        return "high" if new_tag else ("medium" if "<" in raw else None)
    if ctx_name in ("rcdata", "script-data"):
        return "high" if close_tag else None
    if ctx_name.startswith("attr-double"):
        return "high" if '"' in raw else ("medium" if ctx_name.endswith("-url") else None)
    if ctx_name.startswith("attr-single"):
        return "high" if "'" in raw else ("medium" if ctx_name.endswith("-url") else None)
    if ctx_name.startswith("attr-unquoted"):
        return "high" if raw & {">", '"', "'"} else "medium"
    if ctx_name == "tag":
        return "high" if raw & {">", "/"} else "medium"
    if ctx_name == "script-src":
        return "high" if "/" in raw else "medium"
    if ctx_name in ("js-double", "handler-double"):
        return "high" if ends_string('"') or (close_tag and ctx_name[0] == "j") else None
    if ctx_name in ("js-single", "handler-single"):
        return "high" if ends_string("'") or (close_tag and ctx_name[0] == "j") else None
    if ctx_name in ("js-template", "handler-template"):
        return "high"                           # ${...} needs none of the characters
    if ctx_name in ("js-code", "handler-code"):
        return "high"
    if ctx_name in ("js-comment", "handler-comment"):
        return "high" if close_tag else ("medium" if "/" in raw else None)
    return None


_RANK = {"high": 3, "medium": 2, None: 0}


def best_reflection(text, marker, chars=None, max_hits=25):
    """The most promising of the first occurrences: (confidence, Place, fates),
    or None when the marker is not on the page."""
    best = None
    page, start = PageMap(text), 0
    for _ in range(max_hits):
        idx = text.find(marker, start)
        if idx == -1:
            break
        start = idx + len(marker)
        place = page.place(idx)
        if place.context.startswith("handler-") or place.context == "srcdoc":
            # The browser decodes &#39; and friends before it runs this value.
            fates = char_fates(html.unescape(text[start:start + 200]), 0, chars)
        else:
            fates = char_fates(text, start, chars)
        conf = judge(place.context, fates)
        if best is None or _RANK[conf] > _RANK[best[0]]:
            best = (conf, place, fates)
        if conf == "high":
            break                               # it cannot get better than that
    return best


def analyse_reflection(text, marker, probe_tail=None, max_hits=25):
    """Like best_reflection(), with the context as a plain name."""
    best = best_reflection(text, marker, probe_tail, max_hits)
    return best and (best[0], best[1].context, best[2])


def html_capable(resp):
    """Would a browser show this response as a web page? 'high', 'medium' or None."""
    if "attachment" in resp.headers.get("Content-Disposition", "").lower():
        return None                             # saved as a file, not displayed
    ct = resp.content_type.lower()
    if not ct:
        # without a type browsers guess, unless "nosniff" forbids it
        return "medium" if resp.headers.get("X-Content-Type-Options", "").lower() != "nosniff" \
            else None
    if "html" in ct:
        return "high"
    if "xml" in ct:
        return "medium"
    return None


# -- the second, made-to-measure payload -------------------------------------------------
def proof_payload(place, fates, m):
    """(payload, regex) for one place: the regex matches the answer only when
    the payload arrived in a form that breaks out of that place. `m` is a new
    marker; it doubles as the name of the unknown tag or attribute."""
    tag = f"<{m} a=1>"
    ctx = place.context
    raw = {c for c, f in fates.items() if f == "raw"}
    if ctx in ("html", "srcdoc"):
        return m + tag, re.escape(tag)
    if ctx == "comment":
        return f"{m}-->{tag}", re.escape(f"-->{tag}")
    if ctx in ("rcdata", "script-data"):
        close = f"</{place.tag}>"
        return m + close + tag, re.escape(close + tag)
    if ctx == "script-src":
        return f"//{EVIL}/{m}.js", rf"=\s*[\"']?\s*//{re.escape(EVIL)}/{m}\.js"
    if ctx.startswith("attr-"):
        style = ctx.split("-")[1]
        quote = {"double": '"', "single": "'", "unquoted": ""}[style]
        if ctx.endswith("-url") and quote not in raw:
            return f"javascript:{m}", rf"=\s*[\"']?\s*javascript:{m}"
        return f"{m}{quote} {m}=1 z={quote}", re.escape(f"{m}{quote} {m}=1")
    if ctx == "tag":
        return f"{m} {m}=1 ", re.escape(f"{m} {m}=1")
    # -- inside JavaScript
    state = ctx.split("-", 1)[1]
    if state in ("single", "double"):
        quote = "'" if state == "single" else '"'
        if fates.get(quote) == "raw":
            return f"{m}{quote}-{m}-{quote}", re.escape(f"{m}{quote}-{m}-{quote}")
        if fates.get(quote) == "escaped" and "\\" in raw:
            return f"{m}\\{quote}-{m}//", re.escape(f"{m}\\\\{quote}-{m}//")
        return f"{m}</script>{tag}", re.escape(f"</script>{tag}")
    if state == "template":
        return f"{m}${{{m}}}", re.escape(f"${{{m}}}")
    if state == "comment":
        return f"{m}*/{m}/*", re.escape(f"*/{m}/*")
    return f"{m};{m};", re.escape(f"{m};{m};")


@register
class ReflectedXss(Check):
    """Runs before the slower checks: what it learns about reflections in
    headers decides whether the CRLF and redirect checks are worth sending."""
    name = "xss"
    kind = "point"
    order = 5
    fast = True
    description = "Input printed back in a place where it could run as script"

    def run(self, ctx, pt, st):
        marker = "zqx" + rand_token(8)
        probe = marker + PROBE_TAIL
        r1 = ctx.send(pt, probe)
        # Remember the marker: it may turn up on another page later (stored XSS).
        if ctx.stored is not None:
            ctx.stored.register(marker, pt)
        if r1 is None:
            return
        # Which headers repeat the input? Redirect hops count as well.
        heads = [(k.lower(), str(v)) for h in (*r1.hops, r1) for k, v in h.headers.items()]
        st["echo_headers"] = {k for k, v in heads if marker in v}
        if marker not in r1.text:
            return
        best = best_reflection(r1.text, marker)
        if best is None:
            return
        conf, place, fates = best
        cap = html_capable(r1)
        if not conf or not cap:
            why = "special chars encoded" if not conf else \
                f"response is {r1.content_type or 'untyped'} (not rendered as HTML)"
            ctx.report("reflection", "low", f"reflected but {why} - informational", pt=pt,
                       payload=probe, resp=r1,
                       proof={"context": place.context, "fates": fates})
            return

        # -- it looks exploitable: test the exact break-out for this place
        m2 = "zqx" + rand_token(8)
        payload, expected = proof_payload(place, fates, m2)
        r2 = ctx.send(pt, payload)
        if r2 is None:
            return
        blocked = r2.status in REFUSED and r2.status != r1.status
        if not blocked and m2 not in r2.text:
            return                              # not repeatable: a coincidence
        body = r2.text
        if place.context.startswith("handler-") or place.context == "srcdoc":
            body = html.unescape(body)
        intact = not blocked and re.search(expected, body) is not None
        if not intact:
            conf = "low"                        # something filters complete payloads
        elif conf == "medium" and place.context.endswith(("-url", "script-src")):
            conf = "high"                       # the whole address is ours
        if cap == "medium" and conf == "high":
            conf = "medium"                     # not certain that browsers render it

        # -- report
        raw = [c for c in PROBE_CHARS if fates.get(c) == "raw"]
        if conf != "low":
            st["hits"].add("xss")
        shown = r2 if intact else r1
        sent = payload if intact else probe
        mark = m2 if intact else marker
        if conf != "low" and self._stored(ctx, pt, shown, mark, sent, conf, place, fates, raw):
            return
        note = "" if intact else " (but a complete payload was filtered: check by hand)"
        ctx.report("xss", conf, f"reflected in {place.context} context, unencoded {raw}{note}",
                   pt=pt, payload=sent, resp=shown, related=[r1] if intact else [r2],
                   proof={"context": place.context, "tag": place.tag, "fates": fates,
                          "verified": intact, "content_type": r1.content_type})

    @staticmethod
    def _stored(ctx, pt, shown, marker, payload, conf, place, fates, raw):
        """A form POST whose page still shows the input on a fresh GET (post ->
        303 -> list page, or a page that lists what was posted) stored it:
        report stored XSS, with the id the stored-XSS sweep would give it,
        instead of a reflected one. One extra request, only for non-GET hits."""
        if pt.method == "GET" or not shown.url or marker in shown.url:
            return False                 # GET, or the input travels in the redirect URL
        again = ctx.get(shown.url, text_only=True)
        if again is None or marker not in again.text:
            return False                 # one-off (flash message / echo via the redirect)
        ctx.report("xss-stored", conf,
                   f"marker submitted via {pt.method} {pt.action} [{pt.loc}:{pt.target}] is "
                   f"stored and rendered on {shown.url} in {place.context} context, "
                   f"unencoded {raw}",
                   pt=pt, payload=payload, resp=again, related=[shown],
                   detail=f"shown-on:{shown.url}",
                   proof={"rendered_on": shown.url, "context": place.context,
                          "tag": place.tag, "fates": fates})
        return True
