"""Start from what you already have: recorded traffic and API descriptions.

Formats (recognised automatically by --import; --openapi is for API descriptions):
* HAR (browser dev tools, Burp, ZAP)       - response bodies are dropped while
                                              parsing, so only requests stay in memory
* Burp Suite "Save items" XML              - read item by item
* Postman collection v2.0 / v2.1           - folders, variables, --postman-env, auth
* OpenAPI 3.x / Swagger 2.0, JSON or YAML  - every operation becomes a request with
                                              example values built from its schema
* a raw HTTP request (Burp "Copy to file")

Each request becomes injection points exactly like crawled ones, so every check
(SQLi, XSS, SSRF, XXE, access control, ...) runs on API endpoints too. Scope,
the do-not-touch list and allowed methods are applied while importing.
"""

# Recorded traffic can contain real passwords, cookies and private response bodies. Use
# sanitized copies for examples and keep originals private.
import base64
import json
import os
import re
from collections import Counter
from typing import Any
from urllib.parse import quote, urljoin, urlencode, urlsplit, urlunsplit

from .auth import apply_cookie_string
from .crawler import request_from_capture
from .points import PATH_SAFE, Point, Req, add_point, points_from_request, xml_escape
from .util import load_yaml, origin_of

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# Where frameworks publish their API description by default.
SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
              "/swagger/v1/swagger.json", "/api-docs", "/api/openapi.json", "/api/swagger.json",
              "/openapi.yaml", "/swagger.yaml")
MAX_SPECS = 3                       # descriptions found by guessing: stop after this many
MAX_OPERATIONS = 3000               # per description
KNOWN_FORMATS = "HAR, Burp XML, Postman, OpenAPI/Swagger or a raw HTTP request"
# Recorded pictures, fonts and scripts have no parameters worth testing.
_STATIC_MIME = re.compile(r"^(image|font|video|audio)/|text/css|javascript|ecmascript|"
                          r"application/(wasm|octet-stream|pdf|zip)")
_REQ_LINE = re.compile(r"^([A-Z]{3,10})\s+(\S+)(?:\s+HTTP/[\d.]+)?\s*$")
_SPEC_KEY = re.compile(r"(?m)[\"']?\b(openapi|swagger)[\"']?\s*:")
_FORM = "application/x-www-form-urlencoded"


# -- files ---------------------------------------------------------------------------
def _decode(raw):
    """Bytes of a file as text. Windows PowerShell writes UTF-16 with ">"."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def _read_text(path):
    """A file as text, whatever its encoding is."""
    with open(path, "rb") as fh:
        return _decode(fh.read())


def detect_format(path):
    """har / burp / postman / openapi / raw / unknown, from the start of the file."""
    with open(path, "rb") as fh:
        head = _decode(fh.read(65536)).lstrip("\ufeff \t\r\n")
    # -- XML
    if head.startswith("<"):
        return "burp" if re.search(r"<items\b[^>]*burpVersion", head) else "unknown"
    # -- JSON
    if head.startswith(("{", "[")):
        if re.search(r'"log"\s*:\s*\{', head[:4096]) or '"entries"' in head[:4096]:
            return "har"
        if re.search(r'"(openapi|swagger)"\s*:', head):
            return "openapi"
        if "_postman_id" in head or "schema.getpostman.com" in head or \
                re.search(r'"item"\s*:\s*\[', head):
            return "postman"
        return "openapi" if '"paths"' in head else "unknown"
    # -- YAML or a raw request
    if re.search(r"(?m)^(openapi|swagger)\s*:", head):
        return "openapi"
    return "raw" if _REQ_LINE.match(head.split("\n", 1)[0].strip()) else "unknown"


def check_files(opts):
    """Look at --import, --openapi and --postman-env before the scan starts.

    A mistyped file name is an error at once, not a surprise after the crawl.
    """
    for option, paths in (("--import", opts.imports), ("--openapi", opts.openapi),
                          ("--postman-env", [opts.postman_env])):
        for path in paths or ():
            if not path or (option == "--openapi" and _is_url(path)):
                continue
            if not os.path.isfile(path):
                raise ValueError(f"{option}: no such file: {path}")
            if option == "--import" and detect_format(path) == "unknown":
                raise ValueError(f"{option} {path}: unrecognised format "
                                 f"({KNOWN_FORMATS} expected)")


def _is_url(text):
    """A complete address, not only a path?"""
    return text.startswith(("http://", "https://"))


def _content_type(headers):
    """The Content-Type of recorded headers, or ''."""
    return next((v for k, v in headers.items() if k.lower() == "content-type"), "")


def _multipart(fields, files):
    """(body, content type) of a form with files, for formats that only list
    the fields. request_from_capture() takes it apart again."""
    mark = "bbscan-import"

    def part(name, extra, value):
        """One field of the form, between two boundary lines."""
        name = str(name).replace('"', "%22")
        return (f'--{mark}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\n\r\n'
                f"{value}\r\n")
    body = "".join([part(n, "", v) for n, v in fields] +
                   [part(n, '; filename="probe.txt"', "probe") for n in files])
    return f"{body}--{mark}--\r\n", f"multipart/form-data; boundary={mark}"


# -- raw HTTP --------------------------------------------------------------------
def parse_raw_request(raw, scheme="https", host_hint=None, url_hint=None):
    """'METHOD /path HTTP/1.1' + headers + body -> (method, url, headers, body, ctype).

    The host comes from an absolute address, `url_hint`, the Host header or
    `host_hint`. None when the text is not a request.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    raw = raw.lstrip("\ufeff\r\n")
    # -- the request line and the headers
    head, _, body = raw.partition("\r\n\r\n" if "\r\n\r\n" in raw else "\n\n")
    lines = head.replace("\r\n", "\n").split("\n")
    m = _REQ_LINE.match(lines[0].strip())
    if not m:
        return None
    method, target = m.groups()
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    # -- the full address
    host = next((v for k, v in headers.items() if k.lower() == "host"), None) or host_hint
    if _is_url(target):
        url = target
    elif url_hint:
        url = origin_of(url_hint).rstrip("/") + target
    elif host:
        url = f"{scheme}://{host}{target}"
    else:
        return None
    return method, url, headers, (body or None), _content_type(headers)


# -- HAR ----------------------------------------------------------------------------
def _har_hook(d):
    """Called for every object while a HAR is parsed: forget response bodies.

    response.content has size + mimeType (+ text). Dropping the text here lets
    each body be freed at once instead of living until the end of the file.
    """
    if "mimeType" in d and "size" in d and "params" not in d:
        d.pop("text", None)
    return d


def _har_request(entry):
    """One HAR entry as a request, or None for static files and preflights."""
    req = entry.get("request") or {}
    content = (entry.get("response") or {}).get("content") or {}
    method = str(req.get("method") or "GET").upper()
    if method == "OPTIONS" or (method == "GET" and
                               _STATIC_MIME.search((content.get("mimeType") or "").lower())):
        return None
    headers = {h["name"]: h.get("value") or "" for h in req.get("headers") or ()
               if h.get("name")}
    # -- the body: as text, or as a list of form fields
    post = req.get("postData") or {}
    body = post.get("text")
    ctype = post.get("mimeType") or _content_type(headers)
    params = [p for p in post.get("params") or () if p.get("name")]
    if not body and params:
        if "multipart" in ctype.lower():
            files = [p["name"] for p in params if p.get("fileName")]
            body, ctype = _multipart([(p["name"], p.get("value") or "") for p in params
                                      if not p.get("fileName")], files)
        else:
            body = urlencode([(p["name"], p.get("value") or "") for p in params])
    return method, req.get("url") or "", headers, body, ctype


def iter_har(path, stats=None):
    """The requests of a HAR file. A damaged entry is counted, not fatal."""
    stats = Counter() if stats is None else stats
    data = json.loads(_read_text(path), object_hook=_har_hook)
    log = data.get("log") if isinstance(data, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("no log.entries in this HAR file")
    del data, log
    for entry in entries:
        try:
            found = _har_request(entry)
        except (AttributeError, TypeError, KeyError):
            stats["unreadable"] += 1
            continue
        if found:
            yield found


# -- Burp XML ------------------------------------------------------------------------
def _burp_request(item):
    """One <item> as a request, or None for static files and empty items."""
    node = item.find("request")
    if node is None or not node.text:
        return None
    raw = base64.b64decode(node.text) if node.get("base64") == "true" else node.text
    parsed = parse_raw_request(raw, url_hint=item.findtext("url") or None)
    if parsed is None:
        return None
    static = (item.findtext("mimetype") or "").lower() in ("image", "css", "script", "font")
    method = parsed[0].upper()
    return None if method == "OPTIONS" or (method == "GET" and static) else parsed


def iter_burp(path, stats=None):
    """The requests of a Burp Suite "Save items" export, read item by item."""
    import xml.etree.ElementTree as ET
    stats = Counter() if stats is None else stats
    root = None
    try:
        for event, elem in ET.iterparse(path, events=("start", "end")):
            if root is None:
                root = elem
            if event != "end" or elem.tag != "item":
                continue
            try:
                found = _burp_request(elem)
            except (ValueError, TypeError):
                stats["unreadable"] += 1
                found = None
            root.clear()                # forget the item: memory stays flat on big exports
            if found:
                yield found
    except ET.ParseError as exc:
        raise ValueError(f"damaged XML: {exc}") from exc


# -- Postman -------------------------------------------------------------------------
_VAR = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
# An unknown variable with one of these names must be the address of the API.
_BASE_VARS = {"baseurl", "base_url", "host", "url", "server", "baseuri", "base_uri", "api_url",
              "apiurl", "domain", "endpoint"}
# Postman's own variables ({{$guid}}) get fixed values, so that runs are comparable.
_DYNAMIC = {"guid": "00000000-0000-4000-8000-000000000001", "randomint": "1",
            "timestamp": "1700000000", "isotimestamp": "2024-01-01T00:00:00Z",
            "randomuuid": "00000000-0000-4000-8000-000000000001",
            "randomemail": "test@example.com"}


class _Postman:
    """Turns the requests of one collection into plain requests."""

    def __init__(self, variables, target):
        """`variables` come from the collection and its environment file; `target` replaces an
        unknown base address."""
        self.variables = variables
        self.base = origin_of(target).rstrip("/")

    # -- variables ----------------------------------------------------------------
    def fill(self, text):
        """The text with every {{variable}} replaced."""
        if text is None:
            return ""
        text = str(text)

        def value(m):
            """What stands for one {{name}}: a known variable, a dynamic one like {{$guid}}, the
            address of the target, or else 1."""
            name = m.group(1)
            if name in self.variables:
                return self.variables[name]
            if name.startswith("$"):
                return _DYNAMIC.get(name[1:].lower(), "test")
            return self.base if name.lower() in _BASE_VARS else "1"
        for _ in range(3):              # variables may refer to other variables
            new = _VAR.sub(value, text) if "{{" in text else text
            if new == text:
                break
            text = new
        return text

    def pairs(self, items):
        """[(name, value)] of a list of {"key", "value"} without the disabled ones."""
        return [(self.fill(i["key"]), self.fill(i.get("value"))) for i in items or ()
                if isinstance(i, dict) and i.get("key") and not i.get("disabled")]

    # -- parts of a request -----------------------------------------------------------
    def url(self, u):
        """The address, given as text or taken apart."""
        parts = u if isinstance(u, dict) else {"raw": u}
        raw = parts.get("raw")
        if not raw:
            host, path = parts.get("host") or "", parts.get("path") or ""
            host = ".".join(map(str, host)) if isinstance(host, list) else str(host)
            path = "/".join(map(str, path)) if isinstance(path, list) else str(path)
            port = f":{parts['port']}" if parts.get("port") else ""
            query = "&".join(f"{k}={v}" for k, v in self.pairs(parts.get("query")))
            scheme = f"{parts['protocol']}://" if parts.get("protocol") else ""
            raw = f"{scheme}{host}{port}/{path.lstrip('/')}" + (f"?{query}" if query else "")
        raw = self.fill(raw).strip()
        # "https://{{baseUrl}}/x" where the variable holds the scheme, too
        raw = re.sub(r"^[a-z][a-z0-9+.-]*://(?=[a-z][a-z0-9+.-]*://)", "", raw, flags=re.I)
        if raw.startswith("/"):
            raw = self.base + raw
        elif not re.match(r"[a-z][a-z0-9+.-]*://", raw, re.I):
            raw = f"{urlsplit(self.base).scheme}://{raw}"
        # -- /users/:id
        given = dict(self.pairs(parts.get("variable")))
        p = urlsplit(raw)
        segs = [(given.get(s[1:]) or "1") if len(s) > 1 and s[0] == ":" else s
                for s in p.path.split("/")]
        return urlunsplit(p._replace(path="/".join(segs), fragment=""))

    def headers(self, given):
        """Header fields; version 2.0 allows one block of text."""
        if isinstance(given, str):
            lines = [ln.split(":", 1) for ln in given.splitlines() if ":" in ln]
            return {k.strip(): self.fill(v.strip()) for k, v in lines}
        return dict(self.pairs(given))

    def body(self, b, ctype):
        """(body, content type)"""
        mode = b.get("mode")
        if mode == "raw" and b.get("raw"):
            lang = str(((b.get("options") or {}).get("raw") or {}).get("language") or "").lower()
            return self.fill(b["raw"]), ctype or {
                "json": "application/json", "xml": "application/xml",
                "text": "text/plain"}.get(lang, "")
        if mode == "urlencoded":
            return urlencode(self.pairs(b.get("urlencoded"))), ctype or _FORM
        if mode == "graphql" and b.get("graphql"):
            query, given = b["graphql"].get("query"), b["graphql"].get("variables")
            try:
                given = json.loads(self.fill(given)) if isinstance(given, str) else given
            except ValueError:
                given = None
            return json.dumps({"query": self.fill(query), "variables": given or {}}), \
                "application/json"
        if mode == "formdata":
            fields = [f for f in b.get("formdata") or () if isinstance(f, dict)]
            files = [n for n, _ in self.pairs([dict(f, value="") for f in fields
                                               if f.get("type") == "file"])]
            return _multipart(self.pairs([f for f in fields if f.get("type") != "file"]), files)
        return None, ctype

    def auth(self, auth):
        """Headers for the auth settings (only applied with --import-auth)."""
        if not isinstance(auth, dict):
            return {}
        kind = str(auth.get("type"))
        given = auth.get(kind) or {}
        if isinstance(given, list):         # version 2.1: a list of key / value objects
            given = {i.get("key"): i.get("value") for i in given if isinstance(i, dict)}
        vals = {k: self.fill(v) for k, v in given.items()} if isinstance(given, dict) else {}
        if kind == "bearer" and vals.get("token"):
            return {"Authorization": f"Bearer {vals['token']}"}
        if kind == "oauth2" and vals.get("accessToken"):
            return {"Authorization": f"Bearer {vals['accessToken']}"}
        if kind == "basic":
            cred = f"{vals.get('username', '')}:{vals.get('password', '')}".encode()
            return {"Authorization": "Basic " + base64.b64encode(cred).decode()}
        if kind == "apikey" and vals.get("key") and vals.get("in", "header") == "header":
            return {vals["key"]: vals.get("value", "")}
        return {}

    # -- the collection ---------------------------------------------------------------
    def walk(self, items, auth):
        """(request, auth) of every request in every folder. A folder's auth
        settings are valid for everything inside it that has none of its own."""
        for it in items or ():
            if not isinstance(it, dict):
                continue
            own = it.get("auth") or auth
            if "item" in it:
                yield from self.walk(it["item"], own)
                continue
            req = it.get("request")
            if isinstance(req, str):
                req = {"method": "GET", "url": req}
            if isinstance(req, dict):
                yield req, req.get("auth") or own

    def request(self, req, auth):
        """(method, url, headers, body, content type, auth headers)"""
        headers = self.headers(req.get("header"))
        body, ctype = self.body(req.get("body") or {}, _content_type(headers))
        return (str(req.get("method") or "GET").upper(), self.url(req.get("url")), headers, body,
                ctype, self.auth(auth))


def iter_postman(path, env_path=None, target="https://localhost/", stats=None):
    """The requests of a Postman collection, with the variables filled in."""
    stats = Counter() if stats is None else stats
    data = json.loads(_read_text(path))
    if not isinstance(data, dict):
        raise ValueError("not a Postman collection")
    # -- variables: the collection's own, then the chosen environment
    variables = {v["key"]: str(v.get("value") or "") for v in data.get("variable") or ()
                 if v.get("key")}
    if env_path:
        env = json.loads(_read_text(env_path))
        for v in (env.get("values") if isinstance(env, dict) else None) or ():
            if v.get("key") and v.get("enabled", True):
                variables[v["key"]] = str(v.get("value") or "")
    # -- requests
    postman = _Postman(variables, target)
    for req, auth in postman.walk(data.get("item"), data.get("auth")):
        try:
            yield postman.request(req, auth)
        except (ValueError, TypeError, AttributeError, KeyError):
            stats["unreadable"] += 1


# -- OpenAPI / Swagger ------------------------------------------------------------------
def load_spec_text(text):
    """An API description (JSON or YAML text) as a dict. ValueError if it is none."""
    text = text.lstrip("\ufeff \t\r\n")
    try:
        doc = json.loads(text) if text[:1] in ("{", "[") else \
            load_yaml(text, "this API description")
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise ValueError("it has no 'paths'")
    return doc


def _follow(doc, node):
    """Follow "$ref" links inside the document: (the real object, [refs passed])."""
    refs = []
    while isinstance(node, dict) and "$ref" in node and len(refs) < 30:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return {}, refs             # another file: not available
        refs.append(ref)
        node = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            node = node.get(part) if isinstance(node, dict) else None
    return (node if isinstance(node, dict) else {}), refs


def _text(v):
    """A sample value as it is written in a URL or a form field."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return "" if v is None else str(v)


def _string_sample(fmt, name):
    """A plausible text for a field, from its format and its name."""
    fmt, n = str(fmt or "").lower(), name.lower()
    if fmt == "email" or "email" in n:
        return "test@example.com"
    if fmt == "uuid" or n.endswith("uuid") or n == "guid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date":
        return "2024-01-01"
    if fmt == "date-time":
        return "2024-01-01T00:00:00Z"
    if fmt in ("uri", "url") or n.endswith(("url", "uri")):
        return "https://example.com/"
    if fmt == "ipv4":
        return "127.0.0.1"
    if fmt == "byte":
        return "dGVzdA=="
    if fmt == "password":
        return "Passw0rd!"
    # itemId, item_id, ID - but not "paid" or "valid"
    if n == "id" or n.endswith(("_id", "-id")) or name.endswith(("Id", "ID")):
        return "1"
    return "test"


def _number(value, default):
    """A schema limit as a number; some descriptions write it as text."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class Sampler:
    """Builds example values from the schemas of an API description.

    Schemas may contain themselves (a category has a parent category) or fan
    out into thousands of fields. A field that would repeat its own parent is
    left out, and one request gets at most MAX_VALUES values.
    """

    MAX_DEPTH = 6
    MAX_VALUES = 200
    NOTHING: Any = object()             # "leave this field out"

    def __init__(self, doc):
        self.doc = doc
        self._left = 0
        self._open: list[str] = []      # the $refs we are inside of

    def value(self, schema, name=""):
        """An example for a schema, or None."""
        self._left = self.MAX_VALUES
        v = self._value(schema, name, 0)
        return None if v is self.NOTHING else v

    def example(self, node):
        """The example written next to a schema, or None."""
        if node.get("example") is not None:
            return node["example"]
        many = node.get("examples")
        if isinstance(many, dict) and many:
            return _follow(self.doc, next(iter(many.values())))[0].get("value")
        return None

    def parameter(self, prm):
        """The example text of a path, query, header or form parameter."""
        v = self.example(prm)
        if v is None:
            content = prm.get("content")
            if prm.get("schema"):
                schema = prm["schema"]
            elif isinstance(content, dict) and content:
                schema = (next(iter(content.values())) or {}).get("schema") or {}
            else:                       # Swagger 2 writes the type into the parameter itself
                schema = {k: prm[k] for k in ("type", "format", "enum", "default", "items",
                                              "minimum", "maximum") if k in prm}
            v = self.value(schema, str(prm.get("name") or ""))
        if isinstance(v, list):         # ?tag=a&tag=b: one of them is enough
            v = v[0] if v else None
        return "1" if v is None or v == "" else _text(v)

    # -- inside a schema ------------------------------------------------------------------
    def _value(self, schema, name, depth):
        node, refs = _follow(self.doc, schema)
        if depth > self.MAX_DEPTH or self._left <= 0 or any(r in self._open for r in refs):
            return self.NOTHING
        self._left -= 1
        self._open.extend(refs)
        try:
            return self._from(node, name, depth)
        finally:
            del self._open[len(self._open) - len(refs):]

    def _from(self, s, name, depth):
        """The value for one schema object without $ref."""
        # -- a value the author wrote down
        for key in ("example", "default", "const"):
            if s.get(key) is not None:
                return s[key]
        for key in ("examples", "enum"):
            if isinstance(s.get(key), list) and s[key]:
                return s[key][0]
        # -- combined schemas: all of them, or the first real alternative
        if s.get("allOf") or s.get("properties"):
            return self._object(s, name, depth)
        for key in ("oneOf", "anyOf"):
            for sub in s.get(key) or ():
                if not (isinstance(sub, dict) and sub.get("type") == "null"):
                    return self._value(sub, name, depth + 1)
        # -- by type
        kind = s.get("type")
        if isinstance(kind, list):
            kind = next((k for k in kind if k != "null"), "string")
        if kind == "object":
            return self._object(s, name, depth)
        if kind == "array":
            item = self._value(s.get("items") or {}, name, depth + 1)
            return [] if item is self.NOTHING else [item]
        if kind in ("integer", "number"):
            low, high = _number(s.get("minimum"), None), _number(s.get("maximum"), None)
            n = low if low is not None else 1.0 if high is None else min(1.0, high)
            return int(n) if kind == "integer" else n
        if kind == "boolean":
            return True
        # -- text of an allowed length
        text = "test" if kind == "file" or s.get("format") == "binary" else \
            _string_sample(s.get("format"), name)
        text = text.ljust(min(200, int(_number(s.get("minLength"), 0) or 0)), "a")
        longest = _number(s.get("maxLength"), None)
        return text[:int(longest)] if longest else text

    def _object(self, s, name, depth):
        """All properties, also those that come in through "allOf"."""
        out, other = {}, self.NOTHING
        for sub in s.get("allOf") or ():
            v = self._value(sub, name, depth + 1)
            if isinstance(v, dict):
                out.update(v)
            elif other is self.NOTHING:
                other = v               # allOf around a single text or number type
        props = s.get("properties")
        for key, sub in list((props if isinstance(props, dict) else {}).items())[:60]:
            if isinstance(sub, dict) and sub.get("readOnly"):
                continue                # only sent by the server; many APIs refuse it
            v = self._value(sub, str(key), depth + 1)
            if v is not self.NOTHING:
                out[str(key)] = v
        if out or props:
            return out
        if other is not self.NOTHING:
            return other
        # -- a map with free keys: {"any name": value}
        if isinstance(s.get("additionalProperties"), dict):
            v = self._value(s["additionalProperties"], name, depth + 1)
            return {} if v is self.NOTHING else {"key": v}
        return out


def _xml_from(obj, tag="root"):
    """A sample value as XML."""
    if isinstance(obj, dict):
        inner = "".join(_xml_from(v, re.sub(r"[^A-Za-z0-9_.-]", "_", str(k)) or "x")
                        for k, v in obj.items())
        return f"<{tag}>{inner}</{tag}>"
    if isinstance(obj, list):
        return "".join(_xml_from(v, tag) for v in obj[:3]) or f"<{tag}/>"
    return f"<{tag}>{xml_escape(_text(obj))}</{tag}>"


def spec_base(doc, spec_url, target, scope):
    """Where the API lives. A server outside the scan scope is replaced by the
    target (specs often list the production host)."""
    tp = urlsplit(target)
    if doc.get("swagger"):
        host = str(doc.get("host") or tp.netloc)
        schemes = doc.get("schemes")
        scheme = tp.scheme
        if isinstance(schemes, list) and schemes and tp.scheme not in schemes and \
                host != tp.netloc:
            scheme = schemes[0]
        base = f"{scheme}://{host}{doc.get('basePath') or ''}"
    else:
        servers = doc.get("servers")
        srv = servers[0] if isinstance(servers, list) and servers and \
            isinstance(servers[0], dict) else {}
        url = str(srv.get("url") or "/")
        for name, var in (srv.get("variables") or {}).items():
            url = url.replace("{" + str(name) + "}", str((var or {}).get("default", "")))
        base = urljoin(spec_url or target, url)
    if not scope.allows(base):
        base = urlunsplit((tp.scheme, tp.netloc, urlsplit(base).path, "", ""))
    return base.rstrip("/")


def _fill_path(path, values):
    """/users/{id} -> ("/users/1", [(2, "1")]): the address and its parameter segments."""
    segs, found = [], []
    for i, seg in enumerate(path.split("/")):
        if "{" in seg:
            seg = re.sub(r"\{([^{}]+)\}", lambda m: quote(values.get((m.group(1), "path"), "1"),
                                                          safe=PATH_SAFE), seg)
            found.append((i, seg))
        segs.append(seg)
    return "/".join(segs) or "/", found


def _swagger2_body(sampler, doc, op, params, values):
    """(body type, body, file fields, extra headers) of a Swagger 2 operation."""
    whole = next((p for (_name, where), p in params.items() if where == "body"), None)
    if whole is not None:
        body = sampler.value(whole.get("schema") or {})
        return "json", {} if body is None else body, (), []
    form = {name: p for (name, where), p in params.items() if where == "formData"}
    if not form:
        return None, None, (), []
    files = [n for n, p in form.items() if p.get("type") == "file"]
    pairs = [(n, values[(n, "formData")]) for n in form if n not in files]
    consumes = op.get("consumes") or doc.get("consumes") or ()
    kind = "multipart" if files or any("multipart" in str(c) for c in consumes) else "form"
    return kind, pairs, files, []


# Body types, the best understood one first.
_BODY_TYPES = ("application/json", _FORM, "multipart/form-data", "application/xml", "text/xml",
               "text/plain")


def _openapi3_body(sampler, doc, op):
    """(body type, body, file fields, extra headers) of an OpenAPI 3 operation."""
    content = _follow(doc, op.get("requestBody"))[0].get("content")
    if not isinstance(content, dict) or not content:
        return None, None, (), []
    ctype = next((c for c in _BODY_TYPES if c in content), str(next(iter(content))))
    media = content.get(ctype) or {}
    schema = media.get("schema") or {}
    body = sampler.example(media)
    if body is None:
        body = sampler.value(schema)
    kind = ctype.lower()
    typed = [("Content-Type", ctype)]
    if "json" in kind or kind == "*/*":
        if isinstance(body, str) and body.lstrip()[:1] in ("{", "["):
            try:                        # an example written as text
                body = json.loads(body)
            except ValueError:
                pass
        plain = kind in ("application/json", "*/*")
        return "json", {} if body is None else body, (), [] if plain else typed
    fields = [(str(k), _text(v)) for k, v in body.items()] if isinstance(body, dict) else []
    if "x-www-form-urlencoded" in kind:
        return "form", fields, (), []
    if "multipart" in kind:
        props = _follow(doc, schema)[0].get("properties") or {}
        files = [k for k, v in props.items()
                 if _follow(doc, v)[0].get("format") in ("binary", "base64")]
        return "multipart", [(k, v) for k, v in fields if k not in files], files, []
    if "xml" in kind:
        node, refs = _follow(doc, schema)
        name = (node.get("xml") or {}).get("name") or (refs[-1].rsplit("/", 1)[-1] if refs else "")
        root = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name)) or "root"
        return "xml", _xml_from({} if body is None else body, root), (), typed
    return "raw", _text("test" if body is None else body), (), typed


def iter_openapi(doc, spec_url, target, scope, max_ops=MAX_OPERATIONS):
    """(Req, [(path segment number, value), ...]) for every operation."""
    bp = urlsplit(spec_base(doc, spec_url, target, scope))
    sampler = Sampler(doc)
    count = 0
    for path, item in doc["paths"].items():
        item = _follow(doc, item)[0]
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            count += 1
            if count > max_ops:
                return
            # -- parameters: an operation can override those of the whole path
            params = {}
            for prm in [*(item.get("parameters") or ()), *(op.get("parameters") or ())]:
                prm = _follow(doc, prm)[0]
                if prm.get("name") and prm.get("in"):
                    params[(str(prm["name"]), prm["in"])] = prm
            values = {key: sampler.parameter(prm) for key, prm in params.items()
                      if key[1] != "body"}
            full = bp.path.rstrip("/") + "/" + str(path).lstrip("/")
            filled, in_path = _fill_path(full, values)
            query = [(n, v) for (n, where), v in values.items() if where == "query"]
            headers = [(n, v) for (n, where), v in values.items() if where == "header"
                       and n.lower() not in ("authorization", "accept", "content-type", "cookie")]
            # -- the body
            kind, body, files, extra = _swagger2_body(sampler, doc, op, params, values) \
                if doc.get("swagger") else _openapi3_body(sampler, doc, op)
            if kind in ("form", "multipart"):
                body = tuple(body or ())
            yield Req(method, urlunsplit((bp.scheme, bp.netloc, filled, "", "")), query, kind,
                      body, headers + extra, src="openapi", file_fields=files), in_path


def needs_login(doc):
    """Does the description mention a login for any operation?"""
    return bool(doc.get("security")) or any(
        isinstance(op, dict) and op.get("security")
        for item in doc["paths"].values() if isinstance(item, dict) for op in item.values())


def login_hints(doc):
    """How callers identify themselves: {"header X-API-Key", "a bearer token"}."""
    parts = doc.get("components")
    schemes = (parts.get("securitySchemes") if isinstance(parts, dict) else None) or \
        doc.get("securityDefinitions")
    hints = set()
    for raw in (schemes if isinstance(schemes, dict) else {}).values():
        s = _follow(doc, raw)[0]
        kind, scheme = s.get("type"), str(s.get("scheme") or "").lower()
        if kind == "apiKey":
            hints.add(f"{s.get('in')} {s.get('name')}")
        elif kind == "basic" or scheme == "basic":
            hints.add("user name and password (HTTP Basic)")
        elif kind:
            hints.add("a bearer token")
    return hints


# -- driver -------------------------------------------------------------------------------
class Importer:
    """Adds everything from files and API descriptions to the crawl result."""

    # What was left out, and how the summary calls it.
    SKIPPED = {"out_of_scope": "out of scope", "do_not_touch": "do-not-touch address",
               "method_not_allowed": "method not allowed", "unsupported_body": "body not usable",
               "unreadable": "damaged entry"}

    def __init__(self, ctx, opts, result, printer=print):
        self.ctx = ctx
        self.client = ctx.client
        self.opts = opts
        self.result = result
        self.printer = printer
        self.stats = Counter()
        self.auth_seen = {}             # login headers found in recorded traffic
        self.spec_sources = set()
        self.login_hints: set[str] = set()
        self.wants_auth = False

    # -- one request ----------------------------------------------------------------------
    def _allowed(self, method, url):
        """The same rules as for every other request, counted for the summary."""
        scope = self.client.scope
        if not scope.allows(url):
            self.stats["out_of_scope"] += 1
        elif scope.excluded(url):
            self.stats["do_not_touch"] += 1
        elif method not in self.client.allowed_methods:
            self.stats["method_not_allowed"] += 1
        else:
            return True
        return False

    def add_capture(self, method, url, headers, body, ctype, auth=None, *, src):
        """A recorded request: remember its login and add its injection points."""
        method = (method or "GET").upper()
        if not url or not self._allowed(method, url):
            return
        # Only logins of requests that are in scope: a collection may also hold
        # keys for other companies' APIs, which must not be sent to the target.
        for k, v in headers.items():
            if k.lower() in ("cookie", "authorization"):
                self.auth_seen[k.lower()] = v
        self.auth_seen.update({k.lower(): v for k, v in (auth or {}).items()})
        req = request_from_capture(method, url, headers, body, ctype, src=src)
        if req is None:
            self.stats["unsupported_body"] += 1
            return
        self._add_req(req)

    def _add_req(self, req, param_idx=()):
        """Add the injection points of a request template."""
        points = self.result.points
        before = len(points)
        points_from_request(req, points)
        for i, value in param_idx:
            add_point(points, Point("path", f"seg{i}", req, "path", idx=i, orig=value))
        self.stats["requests"] += 1
        self.stats["points"] += len(points) - before

    # -- API descriptions --------------------------------------------------------------------
    def add_spec(self, doc, source):
        """Every operation of an API description. Returns how many there were."""
        if source in self.spec_sources:
            return 0
        self.spec_sources.add(source)
        if needs_login(doc):
            self.wants_auth = True
            self.login_hints |= login_hints(doc)
        n = 0
        for req, param_idx in iter_openapi(doc, source if _is_url(source) else None,
                                           self.opts.target, self.client.scope):
            n += 1
            if self._allowed(req.method, req.url):
                self._add_req(req, param_idx)
        self.stats["operations"] += n
        if n >= MAX_OPERATIONS:
            self.printer(f"[import] {source}: only the first {MAX_OPERATIONS} operations are used")
        return n

    def fetch_spec(self, url, report_exposed=False):
        """Download an API description. None when there is none at that address."""
        r = self.ctx.get(url, text_only=True)
        if r is None or r.status != 200 or not _SPEC_KEY.search(r.text[:5000]):
            return None
        try:
            doc = load_spec_text(r.text)
        except ValueError as exc:
            self.printer(f"[import] {url}: not a usable API description ({exc})")
            return None
        if report_exposed:
            version = doc.get("openapi") or doc.get("swagger")
            ops = sum(m in HTTP_METHODS for item in doc["paths"].values()
                      if isinstance(item, dict) for m in item)
            self.ctx.report("info", "high", f"API description (OpenAPI/Swagger {version}) is "
                            f"served publicly: {ops} operation(s)", url=url, resp=r,
                            detail="openapi-exposed")
        return doc

    def discover(self):
        """Look for an API description on the target itself."""
        root = origin_of(self.opts.target)
        places = [*sorted(self.result.spec_urls), *(urljoin(root, s) for s in SPEC_PATHS)]
        found = 0
        for url in dict.fromkeys(places):
            if url in self.spec_sources or not self.client.scope.allows(url):
                continue
            doc = self.fetch_spec(url, report_exposed=True)
            if doc is None:
                continue
            self.printer(f"[import] found API description {url}: {self.add_spec(doc, url)} "
                         f"operation(s)")
            found += 1
            if found >= MAX_SPECS:
                break

    # -- files ---------------------------------------------------------------------------------
    def import_file(self, path):
        """One --import file. Returns its format."""
        o, fmt = self.opts, detect_format(path)
        if fmt == "har":
            for cap in iter_har(path, self.stats):
                self.add_capture(*cap, src=fmt)
        elif fmt == "burp":
            for cap in iter_burp(path, self.stats):
                self.add_capture(*cap, src=fmt)
        elif fmt == "postman":
            for cap in iter_postman(path, o.postman_env, o.target, self.stats):
                self.add_capture(*cap, src=fmt)
        elif fmt == "openapi":
            self.add_spec(load_spec_text(_read_text(path)), os.path.abspath(path))
        elif fmt == "raw":
            parsed = parse_raw_request(_read_text(path), scheme=urlsplit(o.target).scheme)
            if parsed is None:
                raise ValueError("no Host header")
            self.add_capture(*parsed, src=fmt)
        else:
            raise ValueError(f"unrecognised format - {KNOWN_FORMATS} expected")
        return fmt

    def import_spec(self, source):
        """One --openapi file or address."""
        doc = self.fetch_spec(source) if _is_url(source) else load_spec_text(_read_text(source))
        if doc is None:
            self.printer(f"[import] {source}: no API description found")
            return
        n = self.add_spec(doc, source if _is_url(source) else os.path.abspath(source))
        self.printer(f"[import] {source}: {n} API operation(s)")

    def run(self):
        """Import everything the options name, then look on the target itself."""
        o, pr = self.opts, self.printer
        problems = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)
        for path in o.imports or ():
            before = self.stats["requests"]
            try:
                fmt = self.import_file(path)
                pr(f"[import] {path}: {fmt}, {self.stats['requests'] - before} request(s)")
            except problems as exc:
                pr(f"[import] {path}: could not import ({exc})")
        for source in o.openapi or ():
            try:
                self.import_spec(source)
            except problems as exc:
                pr(f"[import] {source}: could not import ({exc})")
        if not o.no_api_discovery:
            self.discover()
        self.apply_auth()
        self.summary()
        self.result.stats.update({f"import_{k}": v for k, v in self.stats.items()})
        return self.stats

    def summary(self):
        """One line about the result, and about what was left out."""
        skipped = ", ".join(f"{self.stats[k]} {text}" for k, text in self.SKIPPED.items()
                            if self.stats[k])
        if self.stats["requests"] or skipped:
            self.printer(f"[import] {self.stats['requests']} request(s) -> {self.stats['points']} "
                         f"new injection point(s)" + (f"; left out: {skipped}" if skipped else ""))
        if self.stats["method_not_allowed"]:
            self.printer("[import] some API calls use PUT/PATCH/DELETE - add --allow-methods "
                         "PUT,PATCH to test them (DELETE only if you really mean it)")

    def apply_auth(self):
        """Use the recorded login (--import-auth), or say that there is one."""
        prof, pr = self.ctx.profile, self.printer
        if prof.cookies() or any(k.lower() == "authorization" for k in prof.headers):
            return                      # the scan has a login of its own
        if self.auth_seen and self.opts.import_auth:
            for name, value in self.auth_seen.items():
                if name == "cookie":
                    apply_cookie_string(prof, value)
                elif name == "authorization":
                    prof.headers["Authorization"] = value
                    prof.token_auth = True
                else:
                    prof.headers[name] = value
            pr("[import] using the session found in the imported traffic (--import-auth); it may "
               "have expired")
        elif self.auth_seen:
            pr("[import] the imported traffic carries a session (Cookie / Authorization) - pass it "
               "with --cookie / --bearer / --header, or add --import-auth to reuse it")
        elif self.wants_auth and not prof.headers:
            wanted = " or ".join(sorted(self.login_hints)) or "a login"
            pr(f"[import] the API description asks for {wanted} - pass --bearer / --header / a "
               f"login option so operations can be tested")


def import_all(ctx, opts, result, printer=print):
    """Called by the engine after the crawl."""
    ctx.client.set_check("import")
    return Importer(ctx, opts, result, printer).run()
