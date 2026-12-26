"""Small shared helpers: ids, file writing, JSON lines and hiding secrets.

Nothing here touches the network, so every function can be used offline.
"""

import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit


# -- ids and random values --------------------------------------------------------
def digest(*parts):
    """16-byte key for de-duplication sets.

    A set of 16-byte digests costs far less than a set of URL tuples, and a
    128-bit BLAKE2 collision is not a practical concern, so accuracy is kept.
    """
    h = hashlib.blake2b(digest_size=16)
    for part in parts:
        h.update(str(part).encode("utf-8", "surrogatepass"))
        h.update(b"\0")                 # separator: ("ab", "c") differs from ("a", "bc")
    return h.digest()


def short_id(*parts, size=12):
    """Stable short hex id: the same parts give the same id in every scan."""
    return hashlib.sha1("\0".join(map(str, parts)).encode("utf-8", "surrogatepass")).hexdigest()[:size]


def rand_token(n=10):
    """Lowercase hex marker that is unique per probe."""
    return secrets.token_hex((n + 1) // 2)[:n]


def rand_alnum(n):
    """Random lowercase letters and digits, e.g. a wrong-on-purpose CSRF token."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(n))


def now_iso():
    """Current UTC time such as 2025-01-31T12:00:00Z."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def origin_of(url):
    """Start page of the site a URL belongs to: https://host:port/"""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/", "", ""))


# -- YAML -----------------------------------------------------------------------------
_yaml_loader: Any = None


def load_yaml(text, what="this file"):
    """Data from YAML text. Every problem is a ValueError with a readable text.

    Uses the fast C parser of PyYAML when it is installed. Differences to
    yaml.safe_load: a date stays text (a JSON body cannot hold a date), and
    yes / no / on / off are words, as in YAML 1.2, instead of true / false.
    """
    global _yaml_loader
    try:
        import yaml
    except ImportError as exc:
        raise ValueError(f"{what} is YAML - install PyYAML: pip install pyyaml") from exc
    if _yaml_loader is None:
        base: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

        class Loader(base):
            """PyYAML's safe loader with fewer surprises."""

        def wanted(first, tag):
            """Dates stay text, and so do yes/no/on/off: only true and false are truth values."""
            return tag != "tag:yaml.org,2002:timestamp" and \
                not (tag == "tag:yaml.org,2002:bool" and first in "yYnNoO")
        # The table maps the first character of a word to the types it may have.
        Loader.yaml_implicit_resolvers = {
            first: [(tag, rx) for tag, rx in kinds if wanted(first, tag)]
            for first, kinds in Loader.yaml_implicit_resolvers.items()}
        _yaml_loader = Loader
    try:
        return yaml.load(text, _yaml_loader)
    except yaml.YAMLError as exc:
        reason = " ".join(str(exc).split())
        raise ValueError(f"damaged YAML: {reason[:200]}") from exc


# -- fast text search -------------------------------------------------------------
class Prefiltered:
    """`regex.search(text)`, run only when the text contains one of the literal
    words that every match must include (compared case-insensitively when the
    regex ignores case). Same result; a page without any of the words cannot
    match. A long alternation, or a pattern starting with \\b, is otherwise tried
    at every position: 25-35 ms on a 48 KiB page instead of under 1 ms."""

    __slots__ = ("regex", "words", "fold")

    def __init__(self, regex, words):
        self.regex = regex
        self.fold = bool(regex.flags & re.IGNORECASE)
        words = [w.casefold() if self.fold else w for w in words]
        # "sql syntax" is pointless next to "sql": whatever contains the long
        # word contains the short one too. Fewer words means faster pages.
        self.words = tuple(w for w in dict.fromkeys(words)
                           if not any(o != w and o in w for o in words))

    def search(self, text):
        """Like re.search: the match object, or None."""
        if not text:
            return None
        hay = text.casefold() if self.fold else text
        for word in self.words:
            if word in hay:
                return self.regex.search(text)
        return None

    @property
    def pattern(self):
        """The text of the full pattern."""
        return self.regex.pattern


# -- options ---------------------------------------------------------------------
# Options that may hold a password or a token. They are never written to a file,
# and their value may be given as "env:NAME" (see cli.py).
SECRET_OPTS = {"cookie", "login_pass", "header", "bearer", "oauth_client_secret", "totp_secret",
               "user2_cookie", "user2_header", "user2_login_pass", "token_cmd", "oast_token",
               "user1_marker", "agent_canary", "agent_header", "mcp_header", "proxy",
               "oauth_client_id", "login_user", "user2_login_user"}


# Why a run ended early when the user pressed Ctrl+C. It also decides the exit code.
INTERRUPTED = "interrupted by user"

# -- run folders ----------------------------------------------------------------
# Files a running scan writes. Their presence means "a scan lives here".
LIVE_FILES = ("state.json", "findings.jsonl", "evidence.jsonl", "progress.jsonl",
              "requests.jsonl", "requests.jsonl.gz", "crawl.json")


def holds_scan(path):
    """True when `path` already holds an earlier run's live files. A new run
    there would append to them, and recovery or --compare would then mix the
    two runs' findings."""
    return any(os.path.exists(os.path.join(path, name)) for name in LIVE_FILES)


def stamped_dir(base):
    """`base-YYYYmmdd-HHMMSS` for now, or a second later while that folder
    exists: two runs started in the same second must not share a folder, and
    --compare last looks for exactly this name format."""
    when = datetime.now()
    while True:
        path = f"{base}-{when.strftime('%Y%m%d-%H%M%S')}"
        if not os.path.exists(path):
            return path
        when += timedelta(seconds=1)


# -- writing files safely -----------------------------------------------------------
def unique_json_object(pairs):
    """Reject ambiguous JSON such as two different decisions for the same field."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field in JSON object")
    return result


@contextmanager
def atomic_text_stream(path, encoding="utf-8", *, errors="strict"):
    """Stream into a sibling temporary file and publish only on success.

    A crash or a full disk therefore never leaves half a report behind: the
    old file stays until the new one is complete.
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding=encoding, errors=errors, newline="\n",
                       buffering=65536) as stream:
            yield stream
        os.replace(tmp, path)           # one atomic step: old file -> new file
    except BaseException:
        # also on Ctrl+C: remove the unfinished temporary file, then re-raise
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def atomic_write_text(path, text, encoding="utf-8"):
    """Write a whole text file through atomic_text_stream."""
    with atomic_text_stream(path, encoding) as stream:
        stream.write(text)


def atomic_write_json(path, data, indent: int | None = 2):
    """Stream JSON to a temp file, then rename. json.dump encodes in chunks,
    so a large document never exists as one big string in memory."""
    with atomic_text_stream(path) as stream:
        json.dump(data, stream, indent=indent, allow_nan=False, default=str)
        stream.write("\n")


# -- JSON lines: one record per line, readable even after a crash ----------------------
def prepare_jsonl(path):
    """Keep an interrupted final record separate from the next append.

    Preserve the original bytes for recovery. A valid unterminated record
    survives too. Readers distinguish bad records from incomplete tails.
    """
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a+b") as stream:
        if stream.tell():               # not empty: does it end with a newline?
            stream.seek(-1, os.SEEK_END)
            if stream.read(1) != b"\n":
                stream.write(b"\n")


class JsonlWriter:
    """Append-only JSON-lines file, flushed per record so a crash loses
    at most the record being written. Thread-safe."""

    def __init__(self, path, fsync=False):
        self.path = path
        prepare_jsonl(path)
        # Half of a surrogate pair (a server may send "\\ud800") has no UTF-8 form.
        # backslashreplace writes exactly the escape that JSON uses for it.
        self._fh = open(path, "a", encoding="utf-8", errors="backslashreplace", newline="\n")
        self._lock = threading.Lock()
        self._fsync = fsync             # also force it onto the disk (slower)

    def write(self, record):
        """Append one record as one line."""
        line = json.dumps(record, separators=(",", ":"), default=str, ensure_ascii=False)
        with self._lock:
            if self._fh is None:
                return                  # already closed
            self._fh.write(line + "\n")
            self._fh.flush()
            if self._fsync:
                os.fsync(self._fh.fileno())

    def close(self):
        """Close the file. Calling it twice does no harm."""
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


def iter_jsonl(path, *, on_error=None, validate=None, object_pairs_hook=None):
    """Decode lines independently so even a split UTF-8 tail is recoverable.

    A line can contain valid JSON but still be the wrong kind of record.
    Validate it here while we still know its original line number.
    `on_error(line_number)` is called for every line that had to be skipped.
    """
    decode = json.JSONDecoder(object_pairs_hook=object_pairs_hook).decode
    with open(path, "rb") as stream:
        for number, raw in enumerate(stream, 1):
            # The JSON decoder accepts surrounding whitespace. Avoid copying
            # a full record just to remove the newline at its end.
            line = raw.removeprefix(b"\xef\xbb\xbf") if number == 1 else raw
            if not line or line.isspace():
                continue
            try:
                record = decode(line.decode("utf-8"))
                if validate is not None:
                    validate(record)
            except (ValueError, RecursionError):
                if on_error is not None:
                    on_error(number)
                continue
            yield record


# -- hiding secrets in logs and reports ---------------------------------------------
_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization",
                   "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
# Headers that describe the client and not the user. Every other header given on the command
# line is treated as a login, whatever its name is, and its value is masked like the ones above.
PUBLIC_HEADERS = frozenset((
    "accept", "accept-encoding", "accept-language", "cache-control", "content-type", "host",
    "mcp-protocol-version", "origin", "pragma", "referer", "user-agent", "x-requested-with"))
_given_headers: set[str] = set()        # filled by parse_header_args()

# Field names whose value is probably a secret. Hiding too much is harmful as
# well: a masked payload cannot be reproduced. So "author", "passenger" and
# "footprint" must not count as "auth", "pass" and "otp".
_SECRET_FIELD = re.compile(
    r"(?i)(?<!by)(?<!com)pass(?:w|phrase|code|key|[_-]|\d*$)|secret|token|api[_-]?key|"
    r"(?<![a-z])otp|otp(?![a-z])|sess(?:ion|id|_|$)|auth(?!or(?!i[sz]ation))|"
    r"cookie|csrf|xsrf|signature|^(?:key|code|sid|pwd|jwt|sig)$")


def redact_fields(text):
    """Keep the original spelling, order and duplicates of form/query fields."""
    def mask(match):
        """key=value with the value hidden when the key names a secret."""
        separator, key, value = match.groups()
        return separator + key + "=" + redact_value(unquote_plus(key), value)
    return re.sub(r"(^|[&;])([^&;=]+)=([^&;]*)", mask, text)


# a bare opaque token as the whole fragment (#eyJhbGciOi...): letters and digits, 20+ long
_BARE_TOKEN = re.compile(r"(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-.~+/]{18,}={0,2}")


def _redact_fragment(fragment):
    """OAuth implicit flows return tokens in the fragment (#access_token=...):
    mask secret-looking fields as in the query, and a bare token entirely.
    Anything else is kept - it can be the proof itself (a DOM XSS payload
    lives in the fragment)."""
    if not fragment:
        return ""
    # A trailing '=' may be token padding. Treating it as a field separator
    # would expose the token as a parameter name with an empty value.
    if not fragment.startswith("/") and _BARE_TOKEN.fullmatch(fragment):
        return "[redacted]"
    if "?" in fragment and "=" not in fragment.partition("?")[0]:
        route, query = fragment.split("?", 1)       # a client-side route: #/page?token=...
        return route + "?" + redact_fields(query)
    if "=" in fragment and not fragment.lstrip().startswith("<"):
        return redact_fields(fragment)
    return fragment


def redact_url(url, enabled=True, fragment=False):
    """Hide credentials and secret-looking query fields. The fragment is never
    sent over the wire, so logs drop it; `fragment=True` (finding proof) keeps
    it with secret-looking parts masked."""
    if not enabled or not url or not any(c in url for c in "@?#"):
        return url                      # nothing in it that could be secret
    try:
        p = urlsplit(url)
    except ValueError:
        return "[invalid URL]"
    return urlunsplit((p.scheme, p.netloc.rsplit("@", 1)[-1], p.path,
                       redact_fields(p.query), _redact_fragment(p.fragment) if fragment else ""))


def redact_headers(headers, enabled=True):
    """Copy of the headers with secret values masked."""
    if not enabled:
        return dict(headers)
    out = {}
    for k, v in headers.items():
        if k.lower() in _SECRET_HEADERS or k.lower() in _given_headers or \
                _SECRET_FIELD.search(k):
            out[k] = "[redacted]"
        elif k.lower() in ("location", "referer", "content-location"):
            out[k] = redact_url(v)      # these hold a URL with its own secrets
        else:
            out[k] = v
    return out


def redact_value(name, value, enabled=True):
    """The value, or "[redacted]" when the field's name sounds secret."""
    if enabled and name and _SECRET_FIELD.search(str(name)):
        return "[redacted]"
    return value


# -- small text helpers -----------------------------------------------------------
def parse_header_args(values):
    """['Name: value', ...] -> dict (case preserved, later wins). The values of these
    headers are masked in all logs and reports from now on (see PUBLIC_HEADERS)."""
    out = {}
    for raw in values or ():
        if ":" not in raw:
            raise ValueError("Expected a header in the form 'Name: value'")
        k, v = raw.split(":", 1)
        k = k.strip()
        if not k or any(c in k for c in "\r\n") or any(c in v for c in "\r\n"):
            # A malformed header can still contain a real credential.
            raise ValueError("Invalid header name or line break in a header")
        out[k] = v.strip()
        if k.lower() not in PUBLIC_HEADERS:
            _given_headers.add(k.lower())
    return out


def clip(text, n=300):
    """Shorten long text and say how much was left out."""
    text = str(text)
    return text if len(text) <= n else text[:n] + f"...[+{len(text) - n} chars]"
