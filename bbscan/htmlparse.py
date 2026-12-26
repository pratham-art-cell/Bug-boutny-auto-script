"""Streaming HTML extraction: links, forms, scripts and a few resources.

Replaces BeautifulSoup for the crawler. BeautifulSoup builds a full element
tree (roughly 10x the page size, held in reference cycles that linger until
the cyclic GC runs); the crawler only needs links and forms, so this parser
keeps nothing else and is faster on large pages.
"""

# A streaming parser receives the page in small events, such as the start of a tag. It
# does not need a second copy of the entire page as a tree.
#
# Reading order for newcomers: parse_page() at the end of the class is the
# entry point; PageParser.handle_starttag / handle_data / handle_endtag are
# called by Python's HTMLParser for every tag and piece of text.
import re
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse

SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "about:", "blob:", "sms:", "ftp:")
LOGOUT_TEXT = re.compile(r"(?i)\b(log\s*-?\s*out|sign\s*-?\s*out|log\s*-?\s*off|sign\s*-?\s*off)\b")
MAX_LINKS = 5000
MAX_INLINE_JS = 256 * 1024

# -- values for fields the page leaves empty --------------------------------------
# A form with "1" as its e-mail address is rejected before the interesting code
# runs, so empty fields get a value of the kind the site expects.
FILL = {"email": "bbscan@example.com", "number": "1", "range": "1", "tel": "5550100",
        "url": "https://example.com/", "date": "2024-01-01", "datetime-local": "2024-01-01T00:00",
        "month": "2024-01", "week": "2024-W01", "time": "12:00", "color": "#000000",
        "checkbox": "on", "radio": "on", "search": "a"}
# Plain text fields: the name often tells what belongs in there.
_NAME_FILL = (
    (re.compile(r"(?i)e-?mail"), FILL["email"]),
    (re.compile(r"(?i)phone|mobile"), FILL["tel"]),
    (re.compile(r"(?i)^(?:url|uri|website|homepage)$"), FILL["url"]),
    (re.compile(r"(?i)^(?:q|s|query|search|keywords?|term)$"), FILL["search"]),
)


def default_value(name, ftype):
    """A plausible value for an empty form field."""
    if ftype in FILL:
        return FILL[ftype]
    if ftype in ("hidden", "file"):
        return ""                       # exactly what a browser would send
    if ftype in ("text", "textarea"):
        for rx, value in _NAME_FILL:
            if rx.search(name):
                return value
    return "1"


class Form:
    """One HTML form: where it goes, how, and its fields."""

    __slots__ = ("action", "method", "enctype", "fields", "id", "has_password", "has_file",
                 "page", "blank")

    def __init__(self, page, action, method, enctype, fid):
        self.page = page
        self.action = action
        self.method = method
        self.enctype = enctype
        self.id = fid
        self.fields = {}            # name -> [value, type]
        self.blank = set()          # fields the page left empty; their value is ours
        self.has_password = False
        self.has_file = False

    def add(self, name, value, ftype, checked=False, blank=False):
        """Add a field. For repeated names the last one wins, except that a
        radio button that is not selected never replaces one that is there."""
        if blank:
            self.blank.add(name)
        if ftype == "password":
            self.has_password = True
        if ftype == "file":
            self.has_file = True
        cur = self.fields.get(name)
        if cur is None:
            self.fields[name] = [value, ftype]
        elif ftype != "radio" or checked:
            cur[0] = value

    def items(self):
        """[(field name, value)] in the order of the page."""
        return [(n, v[0]) for n, v in self.fields.items()]

    def __repr__(self):
        """For debugging: Form(POST /login ['user', 'password'])"""
        return f"Form({self.method} {self.action} {list(self.fields)})"


# Tags the parser looks at. All others are skipped before their attributes are
# turned into a dict; on a typical page that is most of the tags.
_TAGS = frozenset({"a", "area", "base", "iframe", "frame", "script", "link", "object", "embed",
                   "img", "audio", "video", "source", "form", "input", "button", "textarea",
                   "select", "option", "meta", "title"})
# Attributes of any tag that hold a URL loaded by JavaScript (htmx, jQuery plugins).
_URL_ATTRS = frozenset({"data-href", "data-url", "hx-get", "data-hx-get"})
# Links in HTML comments: pages somebody hid from the menu but not from the server.
_COMMENT_URL = re.compile(r"(?i)\b(?:href|src|action)\s*=\s*[\"']([^\"'<>\s]{1,300})[\"']")


class PageParser(HTMLParser):
    """Collects what the crawler needs while the page streams through."""

    def __init__(self, url, keep_inline_js=True):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.base = url
        self._base_set = False
        # -- results
        self.links = []
        self._seen = set()
        self.forms = []
        self.scripts = []
        self.inline_js = []
        self._js_budget = MAX_INLINE_JS if keep_inline_js else 0
        self.http_resources = []     # (tag, url) loaded over plain http (mixed content)
        self.title = ""
        self.logout_links = []
        # -- what the parser is currently inside of
        self._form = None
        self._orphans = []           # (form_id, name, value, type, checked) for form= inputs
        self._select = None          # [name, chosen_value or None, first_value, form_id]
        self._option = None          # [value_or_None, text, selected]
        self._textarea = None        # [name, text, form_id]
        self._in_script = False
        self._in_title = False
        self._anchor = None          # [url, text]

    # -- helpers --------------------------------------------------------
    def _resolve(self, raw):
        """Absolute URL without fragment, or None for "#", mailto: and the like."""
        raw = (raw or "").strip()
        if not raw or raw.startswith("#"):
            return None
        low = raw[:12].lower()
        if low.startswith(SKIP_SCHEMES):
            return None
        try:
            url, _ = urldefrag(urljoin(self.base, raw))
        except ValueError:
            return None
        return url

    def _add_link(self, raw):
        """Remember a link once. Returns its absolute URL (or None)."""
        url = self._resolve(raw)
        if url and url not in self._seen and len(self.links) < MAX_LINKS:
            self._seen.add(url)
            self.links.append(url)
        return url

    def _resource(self, tag, raw):
        """Remember resources loaded over plain http (mixed content check)."""
        if raw and raw.strip().lower().startswith("http:"):
            url = self._resolve(raw)
            if url:
                self.http_resources.append((tag, url))

    def _field(self, form_id, name, value, ftype, checked=False, blank=False):
        """Give a field to its form: the open one, or the one named by form=."""
        if form_id is not None:
            self._orphans.append((form_id, name, value, ftype, checked, blank))
        elif self._form is not None:
            self._form.add(name, value, ftype, checked, blank)

    # -- parser callbacks ----------------------------------------------------
    def handle_starttag(self, tag, attrs):
        # URLs in data attributes can be on any tag
        for key, val in attrs:
            if key in _URL_ATTRS:
                self._add_link(val)
        if tag not in _TAGS:
            return
        a = {k: (v if v is not None else "") for k, v in attrs}
        # -- navigation
        if tag in ("a", "area"):
            href = a.get("href")
            if href is not None:
                url = self._add_link(href)
                if tag == "a" and url:
                    self._anchor = [url, ""]
        elif tag == "base":
            if not self._base_set and a.get("href"):
                try:
                    self.base = urljoin(self.url, a["href"].strip())
                    self._base_set = True
                except ValueError:
                    pass                # malformed: browsers ignore it as well
        elif tag in ("iframe", "frame"):
            self._add_link(a.get("src"))
            self._resource(tag, a.get("src"))
        # -- scripts and other resources
        elif tag == "script":
            src = a.get("src")
            if src:
                url = self._resolve(src)
                if url:
                    self.scripts.append(url)
                self._resource("script", src)
            else:
                self._in_script = True
        elif tag == "link":
            rel = a.get("rel", "").lower()
            href = a.get("href")
            if "stylesheet" in rel:
                self._resource("link", href)
            elif any(r in rel for r in ("canonical", "alternate", "next", "prev")):
                self._add_link(href)
        elif tag in ("object", "embed"):
            self._resource(tag, a.get("data") or a.get("src"))
        elif tag in ("img", "audio", "video", "source"):
            self._resource(tag, a.get("src"))
        # -- forms
        elif tag == "form":
            if self._form is None:          # nested <form> tags are ignored, as in browsers
                raw = a.get("action", "").strip()
                # no action -> the document URL; a javascript: action -> None (skipped)
                action = self._resolve(raw) if raw else urldefrag(self.url)[0]
                method = (a.get("method") or "get").strip().upper()
                if method not in ("GET", "POST"):
                    method = "GET"
                self._form = Form(self.url, action, method,
                                  (a.get("enctype") or "").lower(), a.get("id"))
        elif tag in ("input", "button"):
            name = a.get("name")
            if name:
                # an <input> is a text field by default, a <button> submits
                ftype = (a.get("type") or ("text" if tag == "input" else "submit")).lower()
                value = a.get("value") or ("" if tag == "button" else default_value(name, ftype))
                # "on" for a checkbox is the browser's own default, not our invention
                blank = not a.get("value") and ftype not in ("checkbox", "radio")
                self._field(a.get("form") or None, name, value, ftype, "checked" in a, blank)
        elif tag == "textarea":
            if a.get("name"):
                self._textarea = [a["name"], "", a.get("form") or None]
        elif tag == "select":
            if a.get("name"):
                self._select = [a["name"], None, None, a.get("form") or None]
        elif tag == "option":
            if self._select is not None:
                self._close_option()        # </option> is optional in HTML
                self._option = [a.get("value") if "value" in a else None, "", "selected" in a]
        # -- page data
        elif tag == "meta":
            if a.get("http-equiv", "").lower() == "refresh":
                m = re.search(r"(?i)url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""))
                if m:
                    self._add_link(m.group(1))
        elif tag == "title":
            self._in_title = True

    def handle_startendtag(self, tag, attrs):
        """<tag/>: an opening and, for tags with content, a closing tag."""
        self.handle_starttag(tag, attrs)
        if tag in ("option", "textarea", "script", "title", "a"):
            self.handle_endtag(tag)

    def handle_data(self, data):
        """Text between tags goes to whatever is open right now (size-capped)."""
        if self._in_script and self._js_budget > 0:
            chunk = data[: self._js_budget]
            self._js_budget -= len(chunk)
            self.inline_js.append(chunk)
        if self._in_title and len(self.title) < 200:
            self.title += data
        if self._option is not None and len(self._option[1]) < 200:
            self._option[1] += data
        if self._textarea is not None and len(self._textarea[1]) < 2000:
            self._textarea[1] += data
        if self._anchor is not None and len(self._anchor[1]) < 60:
            self._anchor[1] += data

    def handle_comment(self, data):
        """Commented-out links often still work."""
        if "=" in data:
            for raw in _COMMENT_URL.findall(data[:20000]):
                self._add_link(raw)

    def handle_endtag(self, tag):
        """Finish whatever the closing tag ends."""
        if tag == "form":
            self._close_form()
        elif tag == "script":
            self._in_script = False
        elif tag == "title":
            self._in_title = False
            self.title = self.title.strip()
        elif tag == "a":
            if self._anchor is not None:
                url, text = self._anchor
                if LOGOUT_TEXT.search(text):
                    self.logout_links.append(url)
                self._anchor = None
        elif tag == "option":
            self._close_option()
        elif tag == "select":
            self._close_option()
            if self._select is not None:
                name, chosen, first, fid = self._select
                value = chosen if chosen is not None else first
                self._field(fid, name, value or "1", "select")
                self._select = None
        elif tag == "textarea":
            if self._textarea is not None:
                name, text, fid = self._textarea
                text = text.strip("\n")
                self._field(fid, name, text or default_value(name, "textarea"), "textarea",
                            blank=not text)
                self._textarea = None

    def _close_option(self):
        """Work out what choosing the current <option> would send."""
        if self._option is not None and self._select is not None:
            value, text, selected = self._option
            val = value if value is not None else text.strip()
            if not self._select[2]:             # the first option that is not "please choose"
                self._select[2] = val
            if selected and self._select[1] is None:
                self._select[1] = val
        self._option = None

    def _close_form(self):
        """The end of a form (or of the page, when the end tag is missing): keep what we have."""
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def finish(self):
        """Close everything the page left open and tidy the results."""
        if self._select is not None:
            self.handle_endtag("select")
        if self._textarea is not None:
            self.handle_endtag("textarea")
        self._close_form()
        # fields outside their form that name it with form="id"
        if self._orphans:
            by_id = {f.id: f for f in self.forms if f.id}
            for fid, *field in self._orphans:
                form = by_id.get(fid)
                if form is not None:
                    form.add(*field)
            self._orphans = []
        # never follow a link whose text says "log out"
        if self.logout_links:
            bad = set(self.logout_links)
            self.links = [u for u in self.links if u not in bad]
        self._seen = set()


def parse_page(url, text, keep_inline_js=True):
    """Parse a page. Broken markup never raises: whatever was read is kept."""
    p = PageParser(url, keep_inline_js)
    try:
        p.feed(text)
        p.close()
    except (AssertionError, ValueError):
        pass                            # pathological markup: use what we have
    p.finish()
    return p


# -- URLs inside JavaScript -----------------------------------------------------------
# Quoted absolute paths and full URLs; the "+" tells that something is appended.
_JS_URL = re.compile(
    r"""["'`]((?:https?:)?//[A-Za-z0-9.\-]+(?::\d+)?(?:/[^"'`\s<>{}\\]*)?"""
    r"""|/[A-Za-z0-9_\-~.%][A-Za-z0-9_\-~./%:@]*(?:\?[^"'`\s<>{}\\]*)?)["'`](\s*\+)?""")
# Relative URLs are only trusted where the code clearly makes a request.
_JS_CALL = re.compile(
    r"""(?:\bfetch|\baxios(?:\.[a-z]+)?|\$\.(?:get|post|ajax|getJSON)|\.open)\s*\(\s*"""
    r"""(?:["'`][A-Z]{3,7}["'`]\s*,\s*)?["'`]([^"'`\s<>{}\\]{1,300})["'`](\s*\+)?"""
    r"""|\burl\s*:\s*["'`]([^"'`\s<>{}\\]{1,300})["'`](\s*\+)?""")
_JS_EXPR = re.compile(r"\$\{[^{}]{0,80}\}")
_ASSET_EXT = re.compile(r"(?i)\.(png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|otf|map|mp[34]|"
                        r"webm|avi|mov|pdf|zip)(?:$|\?)")
_HAS_LETTER = re.compile(r"[A-Za-z]")
_WS_URL = re.compile(r"""["'`](wss?://[^"'`\s<>]+)["'`]""")
_WS_CTOR = re.compile(r"""new\s+WebSocket\s*\(\s*["'`]([^"'`\s]+)["'`]""")


def _js_candidates(text):
    """Yield (url text, whether the code appends something to it)."""
    if "${" in text:
        text = _JS_EXPR.sub("1", text)  # `/api/user/${id}` -> /api/user/1
    for m in _JS_URL.finditer(text):
        yield m.group(1), m.group(2)
    for m in _JS_CALL.finditer(text):
        raw = m.group(1) or m.group(3)
        # "api/list", "list.php?x=1" are URLs; "modal" or "GET" are not
        if any(c in raw for c in "/.?") and not raw.lower().startswith(SKIP_SCHEMES):
            yield raw, m.group(2) or m.group(4)


def js_endpoints(text, base_url, limit=300):
    """Paths and URLs referenced from JavaScript (fetch/XHR targets, routes)."""
    out, seen = [], set()
    for raw, appended in _js_candidates(text):
        # skip images and styles, and "//" that starts a comment, not a host
        if _ASSET_EXT.search(raw) or raw.startswith("//") and "." not in raw[2:].split("/")[0]:
            continue
        if not _HAS_LETTER.search(raw):
            continue
        if appended and raw.endswith("/"):
            raw += "1"                  # "/api/user/" + id
        try:
            url, _ = urldefrag(urljoin(base_url, raw))
        except ValueError:
            continue
        if url not in seen:
            seen.add(url)
            out.append(url)
            if len(out) >= limit:
                break
    return out


def ws_endpoints(text, base_url):
    """WebSocket URLs named in JavaScript."""
    found = set(_WS_URL.findall(text))
    p = urlparse(base_url)
    ws_scheme = "wss" if p.scheme == "https" else "ws"
    for raw in _WS_CTOR.findall(text):
        if raw.startswith(("ws://", "wss://")):
            found.add(raw)
        elif raw.startswith("/"):
            found.add(f"{ws_scheme}://{p.netloc}{raw}")
    return sorted(found)
