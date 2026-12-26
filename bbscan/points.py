"""Injection points: where a payload can go, and how to send it.

A ``Req`` is a request template shared by every point derived from it (all
fields of one form share one template instead of one dict copy per field).
A ``Point`` names one place inside that request to put a payload.

Example: the link /item?id=5&lang=en gives one Req (GET /item with both
parameters) and two Points: "param id" and "param lang".
"""

# These objects can contain original form values. A saved copy may contain private data
# even if the final report is redacted.
import re
from collections import Counter
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

# Fields holding one-time tokens or framework state. A changed value is always
# rejected, so probing them costs requests and finds nothing.
CSRF_NAMES = re.compile(r"csrf|token|authenticity|verification|nonce|"
                        r"^__(?:viewstate|eventvalidation|previouspage)", re.I)
# Input types that hold no text a user could change.
SKIP_TYPES = {"submit", "button", "image", "file", "reset"}
# Of those, the ones a browser never sends when the form is submitted.
NOT_SENT = {"button", "reset", "image"}
# A path segment that looks like an id: digits, a hex string or a UUID.
ID_SEG = re.compile(r"^(?:\d{1,12}|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{32,})$")
# Characters that may stay as they are inside ONE path segment. "/" and ";"
# are missing on purpose: a server would split the payload at them.
PATH_SAFE = "=,!$&'()*+:@~"
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_JSESSION = re.compile(r"(?i);jsessionid=[^/?#;]*")
# /product/1, /product/2, ... run the same code: test this many of them.
MAX_PER_ROUTE = 2


class Req:
    """One request as the site itself would send it."""

    # __slots__ keeps the objects small: a scan holds thousands of them.
    __slots__ = ("method", "url", "query", "body_type", "body", "headers", "form", "src",
                 "file_fields", "normal")

    def __init__(self, method, url, query=(), body_type=None, body=None, headers=(),
                 form=False, src="crawl", file_fields=()):
        self.method = method.upper()
        self.url = url                     # scheme://host/path (no query)
        self.query = tuple(query)          # ((name, value), ...)
        self.body_type = body_type         # None | form | json | xml | multipart | raw
        self.body = body                   # pairs | parsed JSON | str
        self.headers = tuple(headers)      # extra request headers ((k, v), ...)
        self.form = form                   # came from an HTML form (safe-mode gate)
        self.src = src
        self.file_fields = tuple(file_fields)
        self.normal = None                 # the measured normal answer, shared by its points

    def to_dict(self):
        """Plain data for crawl.json, so a scan can be resumed."""
        pairs = self.body_type in ("form", "multipart") and self.body is not None
        return {"method": self.method, "url": self.url, "query": list(map(list, self.query)),
                "body_type": self.body_type,
                "body": [list(p) for p in self.body or ()] if pairs else self.body,
                "headers": list(map(list, self.headers)), "form": self.form, "src": self.src,
                "file_fields": list(self.file_fields)}

    @classmethod
    def from_dict(cls, d):
        """Rebuild a Req saved by to_dict()."""
        body = d.get("body")
        if d.get("body_type") in ("form", "multipart") and body is not None:
            body = tuple(tuple(p) for p in body)
        return cls(d["method"], d["url"], tuple(tuple(p) for p in d.get("query", ())),
                   d.get("body_type"), body, tuple(tuple(p) for p in d.get("headers", ())),
                   d.get("form", False), d.get("src", "crawl"), d.get("file_fields", ()))


class Point:
    """One place in a request that a payload can be put into."""

    __slots__ = ("loc", "target", "req", "where", "idx", "orig")

    def __init__(self, loc, target, req, where, idx=None, orig=None):
        self.loc = loc          # reported location: param/path/cookie/header/json/xml/multipart
        self.target = target    # parameter / cookie / header name, seg{i}, or json path
        self.req = req
        self.where = where      # query/body/path/cookie/header/json/xml/multipart
        self.idx = idx          # path segment index, json path tuple or xml node index
        self.orig = orig        # original value, used as the base for payloads

    @property
    def method(self):
        """GET, POST, ... of the request this point belongs to."""
        return self.req.method

    @property
    def action(self):
        """The address of the request this point belongs to."""
        return self.req.url

    def key(self):
        """Identity of the point: the same key is tested only once."""
        return (self.loc, self.req.method, self.req.url, self.target)

    # mapping-style access keeps the metrics module and old plugins working
    def __getitem__(self, name):
        if name in ("loc", "target", "method", "action"):
            return getattr(self, name)
        if name == "params":
            return dict(self.req.query if self.where != "body" else self.req.body or ())
        raise KeyError(name)

    def get(self, name, default=None):
        """The same names as in a dict, for older checks: pt.get("param")"""
        try:
            return self[name]
        except KeyError:
            return default

    def base_value(self):
        """The value probes start from: the site's own value when it is short
        and plain (so payloads hit an existing record), else '1'."""
        v = self.orig
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            v = str(v)
        if isinstance(v, str) and 0 < len(v) <= 64 and not _CTRL.search(v):
            return v
        return "1"

    def to_dict(self):
        """Plain data for crawl.json."""
        idx = list(self.idx) if isinstance(self.idx, tuple) else self.idx
        return {"loc": self.loc, "target": self.target, "where": self.where, "idx": idx,
                "orig": self.orig, "req": self.req.to_dict()}

    @classmethod
    def from_dict(cls, d, reqs=None):
        """Rebuild a Point. `reqs` lets points share one Req again."""
        rd = d["req"]
        req = Req.from_dict(rd)
        if reqs is not None:
            k = repr(sorted(rd.items(), key=lambda kv: kv[0]))
            req = reqs.setdefault(k, req)
        raw = d.get("idx")
        idx = tuple(raw) if isinstance(raw, list) else raw
        return cls(d["loc"], d["target"], req, d["where"], idx, d.get("orig"))

    def __repr__(self):
        """For debugging: Point(form:user POST http://...)"""
        return f"Point({self.loc}:{self.target} {self.req.method} {self.req.url})"


class PointSet(dict):
    """The points found so far: {key: Point}.

    Also counts points per route, so a shop with 5,000 product pages does not
    get the same product code tested 5,000 times.
    """

    def __init__(self):
        """`_routes` counts how often the same kind of address was added."""
        super().__init__()
        self._routes = Counter()

    def room_for(self, pt):
        """True (and counted) while this route still needs an example."""
        path = urlsplit(pt.req.url)
        if not any(ID_SEG.match(seg) for seg in path.path.split("/")):
            return True                 # no id in the path: a page of its own
        key = (pt.loc, pt.req.method, route_of(pt.req.url), pt.target)
        self._routes[key] += 1
        return self._routes[key] <= MAX_PER_ROUTE


# -- discovery helpers ------------------------------------------------------
def split_url(url):
    """(url without query, query pairs, parsed url).

    A Java ";jsessionid=..." is dropped: it is a session, not a new page.
    """
    p = urlsplit(url)
    p = p._replace(path=_JSESSION.sub("", p.path) or "/")
    action = urlunsplit((p.scheme, p.netloc, p.path, "", ""))
    return action, parse_qsl(p.query, keep_blank_values=True), p


def route_of(url):
    """The URL with ids replaced: /user/17/edit -> /user/{id}/edit."""
    p = urlsplit(url)
    path = "/".join("{id}" if ID_SEG.match(seg) else seg for seg in p.path.split("/"))
    return f"{p.scheme}://{p.netloc}{path}"


def add_point(points, pt):
    """Remember a point unless it, or enough points just like it, are known."""
    key = pt.key()
    if key in points:
        return
    if isinstance(points, PointSet) and not points.room_for(pt):
        return
    points[key] = pt


def _add_path_ids(points, req, path):
    """Points for id-like path segments: /user/17 -> segment "17"."""
    for i, seg in enumerate(path.split("/")):
        if seg and ID_SEG.match(seg):
            add_point(points, Point("path", f"seg{i}", req, "path", idx=i, orig=seg))


def points_from_url(url, points, src="crawl"):
    """Points of a link: its query parameters and the ids in its path."""
    action, qs, p = split_url(url)
    req = Req("GET", action, qs, src=src)
    for name, value in qs:
        add_point(points, Point("param", name, req, "query", orig=value))
    _add_path_ids(points, req, p.path)


def sent_fields(form):
    """[(name, value)] a browser would send: only ONE submit button (the one
    clicked), and no plain buttons. Sending "save" and "delete" together can
    trigger an action nobody asked for, or make the server reject the form."""
    pairs, clicked = [], False
    for name, (value, ftype) in form.fields.items():
        if ftype in NOT_SENT:
            continue
        if ftype == "submit":
            if clicked:
                continue
            clicked = True
        pairs.append((name, value))
    return pairs


def points_from_form(form, points, src="crawl"):
    """Points of an HTML form: every field a user could fill in."""
    if not form.action:
        return
    fields = sent_fields(form)
    if not fields:
        return
    action, action_qs, _ = split_url(form.action)
    targets = [n for n, (_value, ftype) in form.fields.items()
               if ftype not in SKIP_TYPES and not CSRF_NAMES.search(n)]
    if not targets:
        return
    if form.method == "GET":
        req = Req("GET", action, fields, form=True, src=src)     # browsers replace the query
        where = "query"
    elif form.has_file or "multipart" in form.enctype:
        files = [n for n, (_value, ftype) in form.fields.items() if ftype == "file"]
        body = [(n, v) for n, v in fields if n not in files]
        req = Req("POST", action, action_qs, "multipart", tuple(body), form=True, src=src,
                  file_fields=files)
        where = "multipart"
    else:
        req = Req("POST", action, action_qs, "form", tuple(fields), form=True, src=src)
        where = "body"
    for name in targets:
        loc = "param" if where in ("query", "body") else where
        add_point(points, Point(loc, name, req, where, orig=form.fields[name][0]))
    # <form method="post" action="/post/7/comment?ref=x">: the address counts too
    if form.method != "GET":
        for name, value in action_qs:
            add_point(points, Point("param", name, req, "query", orig=value))
        _add_path_ids(points, req, urlsplit(action).path)


def points_from_cookies(names_values, base_url, points):
    """Every cookie the site set is an input too (tracking ids, languages)."""
    req = Req("GET", base_url, src="cookie")
    for name, value in names_values:
        add_point(points, Point("cookie", name, req, "cookie", orig=value))


def points_from_headers(base_url, names, points, src="header"):
    """Request headers that sites often log or print (--test-headers)."""
    req = Req("GET", base_url, src=src)
    for name in names:
        add_point(points, Point("header", name, req, "header"))


# -- JSON and XML bodies --------------------------------------------------------
def json_leaves(obj, path=(), limit=200):
    """[(path, value)] of the texts and numbers inside a JSON document."""
    out = []

    def walk(o, p):
        if len(out) >= limit or len(p) > 12:
            return                      # huge or very deep documents: enough is enough
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, p + (k,))
        elif isinstance(o, list):
            for i, v in enumerate(o[:20]):
                walk(v, p + (i,))
        elif isinstance(o, (str, int, float)) and not isinstance(o, bool):
            out.append((p, o))
    walk(obj, path)
    return out


def json_path_name(path):
    """('user', 'tags', 0) -> 'user.tags[0]', the name shown in reports."""
    out = ""
    for part in path:
        out += f"[{part}]" if isinstance(part, int) else (("." if out else "") + str(part))
    return out or "$"


def json_replace(obj, path, value):
    """Copy only the containers along `path` (structural sharing)."""
    if not path:
        return value
    head, rest = path[0], path[1:]
    if isinstance(obj, dict):
        new = dict(obj)
        new[head] = json_replace(obj[head], rest, value)
        return new
    if isinstance(obj, list):
        new = list(obj)
        new[head] = json_replace(obj[head], rest, value)
        return new
    return value


_XML_TEXT = re.compile(r">([^<>]*[^<>\s][^<>]*)<")


def xml_text_nodes(xml):
    """[(start, end, text)] of the non-empty texts between XML tags."""
    return [(m.start(1), m.end(1), m.group(1)) for m in _XML_TEXT.finditer(xml)]


def xml_escape(value):
    """Text that may stand between two XML tags."""
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def xml_replace(xml, idx, value):
    """The document with text number `idx` replaced (and escaped)."""
    nodes = xml_text_nodes(xml)
    if idx >= len(nodes):
        return xml
    s, e, _ = nodes[idx]
    return xml[:s] + xml_escape(value) + xml[e:]


# Headers of a recorded request that are not worth testing one by one.
_PLAIN_HEADERS = frozenset({
    "content-type", "accept", "content-length", "host", "cookie", "authorization", "connection",
    "accept-encoding", "origin", "user-agent", "accept-language", "cache-control", "pragma",
    "referer"})


def points_from_request(req, points):
    """Points for an imported / captured request (HAR, Burp, Postman, OpenAPI, browser)."""
    for name, value in req.query:
        add_point(points, Point("param", name, req, "query", orig=value))
    # the body, by its type
    if req.body_type == "form":
        for name, value in req.body or ():
            if not CSRF_NAMES.search(name):
                add_point(points, Point("param", name, req, "body", orig=value))
    elif req.body_type == "multipart":
        for name, value in req.body or ():
            if not CSRF_NAMES.search(name):
                add_point(points, Point("multipart", name, req, "multipart", orig=value))
    elif req.body_type == "json":
        for path, value in json_leaves(req.body):
            add_point(points, Point("json", json_path_name(path), req, "json", idx=path,
                                    orig=value))
    elif req.body_type == "xml" and isinstance(req.body, str):
        for i, (_, _, text) in enumerate(xml_text_nodes(req.body)[:50]):
            add_point(points, Point("xml", f"node{i}", req, "xml", idx=i, orig=text))
    # headers the application added itself (X-Tenant, X-Api-Version, ...)
    for name, value in req.headers:
        if name.lower() not in _PLAIN_HEADERS and not name.lower().startswith("sec-"):
            add_point(points, Point("header", name, req, "header", orig=value))
    _add_path_ids(points, req, urlsplit(req.url).path)


# -- sending --------------------------------------------------------------------
def build_request(pt, value):
    """Keyword arguments for HttpClient.request that put `value` at `pt`."""
    req = pt.req
    value = str(value)
    kw = {"method": req.method, "url": req.url, "form_submission": req.form}
    headers = dict(req.headers)
    params = list(req.query)
    w = pt.where
    # -- the part of the request the payload goes into
    if w == "query":
        params = _replace_pair(params, pt.target, value)
    elif w == "path":
        p = urlsplit(req.url)
        segs = p.path.split("/")
        if pt.idx is not None and pt.idx < len(segs):
            segs[pt.idx] = quote(value, safe=PATH_SAFE)
        kw["url"] = urlunsplit((p.scheme, p.netloc, "/".join(segs), "", ""))
    elif w == "cookie":
        kw["cookie_override"] = (pt.target, value)
    elif w == "header":
        headers[pt.target] = value
    if params:
        kw["params"] = params
    # -- the body: rebuilt from the template, with the payload if it goes there
    if req.body_type == "form":
        body = list(req.body or ())
        if w == "body":
            body = _replace_pair(body, pt.target, value)
        kw["data"] = body
    elif req.body_type == "multipart":
        fields = list(req.body or ())
        if w == "multipart":
            fields = _replace_pair(fields, pt.target, value)
        files: list = [(n, (None, v)) for n, v in fields]
        for name in req.file_fields:
            files.append((name, ("probe.txt", b"probe", "text/plain")))
        kw["files"] = files
    elif req.body_type == "json":
        body = req.body
        if w == "json":
            # A number the site sends as 5 must stay 5 in the unchanged request:
            # many APIs refuse "5", and every comparison would be with an error.
            same = not isinstance(pt.orig, str) and value == str(pt.orig)
            body = json_replace(body, pt.idx or (), pt.orig if same else value)
        kw["json_body"] = body
    elif req.body_type == "xml":
        body = req.body or ""
        if w == "xml":
            body = xml_replace(body, pt.idx or 0, value)
        kw["content"] = body.encode("utf-8")
        headers.setdefault("Content-Type", "application/xml")
    elif req.body_type == "raw" and req.body is not None:
        kw["content"] = req.body.encode("utf-8") if isinstance(req.body, str) else req.body
    if headers:
        kw["headers"] = headers
    return kw


def _replace_pair(pairs, name, value):
    """The pairs with the first `name` set to `value` (added when missing)."""
    out, done = [], False
    for k, v in pairs:
        if k == name and not done:
            out.append((k, value))
            done = True
        else:
            out.append((k, v))
    if not done:
        out.append((name, value))
    return out
