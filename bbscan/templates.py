"""Nuclei-style YAML templates: known holes in known software, kept current by
``--update-templates`` (the projectdiscovery/nuclei-templates repository), plus
your own templates - new checks without touching the code.

Supported subset (templates that use anything else are skipped and counted):
* ``http`` / legacy ``requests`` blocks with ``method`` + ``path``, ``headers``,
  ``body``, ``redirects``, or ``raw`` requests
* ``payloads`` (inline lists; batteringram / pitchfork / clusterbomb up to 20
  combinations) and ``variables``
* matchers: word, regex, status, size, binary, dsl (with ``negative``,
  ``condition``, ``case-insensitive``, ``part``); ``matchers-condition``
* extractors: regex, kval, json (plain paths), dsl; ``internal`` values feed
  later requests
* numbered answers (``body_1``, ``status_code_2``, ...)
* ``flow: http(1) && http(2)`` (no scripts)
* ``{{interactsh-url}}`` when --oast is on
"""

# How the pieces fit together (the requests themselves are sent by checks/templates.py):
#
#   load_templates()     reads the files, one at a time, and leaves out what cannot run
#   build_requests()     fills the placeholders and yields the requests of a block
#   AnswerValues         what a template can ask about an answer ("body", "status_code")
#   run_matcher()        does the answer show the hole?
#   run_extractors()     values taken from the answer, for the report or the next request
#
# A template can come from anybody. Its small expression language (DSL) is parsed with
# Python's `ast` module and evaluated over a short list of node types and functions:
# nothing in a template can run code, read a file or reach a Python object.
import ast
import base64
import functools
import hashlib
import html
import itertools
import json
import operator
import os
import random
import re
import string
import time
import zlib
from collections import ChainMap
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from .util import load_yaml

DEFAULT_DIR = os.path.join(os.path.expanduser("~"), ".mini_scanner", "templates")
TEMPLATES_ZIP = os.environ.get(
    "MINI_SCANNER_TEMPLATES_URL",
    "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip")

# Parts of the format that this scanner does not run. A template with one of them is
# skipped as a whole: half a check would give wrong results.
UNSUPPORTED_BLOCKS = ("dns", "network", "tcp", "ssl", "file", "headless", "code", "javascript",
                      "websocket", "whois", "workflows", "self-contained", "signature")
UNSUPPORTED_KEYS = ("fuzzing", "race", "unsafe", "digest-username", "pre-condition")
MATCHER_TYPES = ("word", "regex", "status", "size", "dsl", "binary")
EXTRACTOR_TYPES = ("regex", "kval", "json", "dsl")
SEVERITIES = ("info", "low", "medium", "high", "critical")

MAX_FILE = 2 * 1024 * 1024              # one community file holds 58,000 plugin names: 10 MB
MAX_COMBINATIONS = 20                   # payload combinations of one block
MAX_TEXT = 8 * 1024 * 1024              # longest text an expression may build


class Unsupported(Exception):
    """The template needs something this scanner does not do."""


class NoValue(Unsupported):
    """An expression uses a name that has no value (yet), e.g. a missing header."""


# Errors that a broken template can cause while it runs. They end that template only.
TEMPLATE_ERRORS = (re.error, ValueError, TypeError, LookupError, AttributeError, ArithmeticError,
                   RecursionError)


# -- small helpers ---------------------------------------------------------------------------
def as_list(value):
    """A YAML value as a list: one value stands for a list with one entry."""
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def as_names(value):
    """Tags, CVE ids, ...: a list, or one text with commas."""
    return [name.strip() for item in as_list(value) for name in str(item).split(",")
            if name.strip()]


def text_of(value):
    """A YAML value as text. Numbers and true / false are written as in the file."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return json.dumps(value) if isinstance(value, (dict, list)) else str(value)


def _bytes(value):
    """Text as UTF-8; bytes stay as they are."""
    return value if isinstance(value, bytes) else str(value).encode("utf-8", "surrogatepass")


def _rand(chars, n):
    """n random characters. The limit keeps a template from filling the memory."""
    if not 0 <= int(n) <= 4096:
        raise Unsupported("random text of that length")
    return "".join(random.choice(chars) for _ in range(int(n)))


# -- DSL: the functions ------------------------------------------------------------------------
def _version(text):
    """"v2.4.49-rc1" -> (2, 4, 49). ValueError when the text is not a version."""
    m = re.match(r"\s*[vV]?(\d+(?:\.\d+)*)", str(text))
    if m is None:
        # Without this, "unknown" would count as version 0: older than every fix.
        raise ValueError(f"not a version: {str(text)[:40]!r}")
    return tuple(int(part) for part in m.group(1).split("."))


_ORDER = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
          "=": operator.eq, "==": operator.eq, "!=": operator.ne}


def _compare_versions(version, *constraints):
    """compare_versions("2.4.49", ">= 2.4.0", "< 2.4.51"): do all of them hold?"""
    have, rules = _version(version), as_names(constraints)
    if not rules:
        raise ValueError("no version to compare with")
    for rule in rules:                           # one text may hold several: ">= 1, < 2"
        m = re.fullmatch(r"(<=|>=|==|!=|<|>|=)?\s*([vV]?\d.*)", rule)
        if m is None:
            raise Unsupported(f"version rule {rule[:20]}")
        want = _version(m.group(2))
        # 2.4 and 2.4.0 are the same version: fill up the shorter one
        size = max(len(have), len(want))
        a, b = (v + (0,) * (size - len(v)) for v in (have, want))
        if not _ORDER[m.group(1) or "=="](a, b):
            return False
    return True


def _sized(length):
    """A hostile template could ask for a text that fills the memory: refuse that."""
    if not 0 <= length <= MAX_TEXT:
        raise Unsupported("text too long")


def _replace(text, old, new):
    """replace("a-b", "-", "+") gives "a+b"."""
    text, old, new = str(text), str(old), str(new)
    _sized(len(text) + (text.count(old) if old else len(text) + 1) * len(new))
    return text.replace(old, new)


def _replace_regex(text, pattern, new):
    """Like replace, with a regular expression."""
    text, new, rx = str(text), str(new), _regex(pattern)
    _sized(len(text) + sum(1 for _ in rx.finditer(text)) * len(new))
    return rx.sub(lambda m: new, text)


def _repeat(text, n):
    """repeat("ab", 3) gives "ababab"."""
    _sized(len(str(text)) * int(n))
    return str(text) * int(n)


@functools.lru_cache(maxsize=2)
def _base64_lines(data):
    """Base64 with a line break every 76 characters (what icon hashes are made of)."""
    return base64.encodebytes(data).decode()


@functools.lru_cache(maxsize=2)
def _murmur3(data):
    """MurmurHash3 (32 bit, signed) as text: the usual fingerprint of a site icon.

    The newest results are remembered, because one template compares the same icon
    with hundreds of known values."""
    mask = 0xFFFFFFFF
    h, whole = 0, len(data) // 4 * 4
    for i in range(0, whole, 4):
        k = int.from_bytes(data[i:i + 4], "little") * 0xcc9e2d51 & mask
        k = (k << 15 | k >> 17) * 0x1b873593 & mask
        h ^= k
        h = ((h << 13 | h >> 19) & mask) * 5 + 0xe6546b64 & mask
    if whole < len(data):
        k = int.from_bytes(data[whole:], "little") * 0xcc9e2d51 & mask
        h ^= (k << 15 | k >> 17) * 0x1b873593 & mask
    # final mixing
    h ^= len(data)
    h = (h ^ h >> 16) * 0x85ebca6b & mask
    h = (h ^ h >> 13) * 0xc2b2ae35 & mask
    h ^= h >> 16
    return str(h - (1 << 32) if h >> 31 else h)


def _number(text):
    """to_number("7") -> 7, to_number("7.5") -> 7.5"""
    value = float(text)
    return int(value) if value.is_integer() else value


_LETTERS, _DIGITS = string.ascii_letters, string.digits

# Every function a template may call. Those in the second group work on bytes: a hash or
# the length of a page has to be computed from what the server sent, not from the text
# that was decoded from it.
FUNCS: dict[str, Any] = {
    # -- searching and comparing
    "contains": lambda s, sub: str(sub) in str(s),
    "contains_any": lambda s, *subs: any(str(x) in str(s) for x in subs),
    "contains_all": lambda s, *subs: all(str(x) in str(s) for x in subs),
    "equals_any": lambda s, *others: any(str(x) == str(s) for x in others),
    "regex": lambda pattern, s: _regex(pattern).search(str(s)) is not None,
    "starts_with": lambda s, *p: any(str(s).startswith(str(x)) for x in p),
    "ends_with": lambda s, *p: any(str(s).endswith(str(x)) for x in p),
    "line_starts_with": lambda s, *p: any(line.startswith(str(x)) for line in
                                          str(s).splitlines() for x in p),
    "line_ends_with": lambda s, *p: any(line.endswith(str(x)) for line in
                                        str(s).splitlines() for x in p),
    "compare_versions": _compare_versions,
    # -- changing text
    "tolower": lambda s: str(s).lower(), "to_lower": lambda s: str(s).lower(),
    "toupper": lambda s: str(s).upper(), "to_upper": lambda s: str(s).upper(),
    "to_title": lambda s: str(s).title(),
    "trim": lambda s, cut=None: str(s).strip(cut), "trim_space": lambda s: str(s).strip(),
    "trim_left": lambda s, cut: str(s).lstrip(cut), "trim_right": lambda s, cut: str(s).rstrip(cut),
    "trim_prefix": lambda s, x: str(s).removeprefix(str(x)),
    "trim_suffix": lambda s, x: str(s).removesuffix(str(x)),
    "replace": _replace,
    "replace_regex": _replace_regex,
    "remove_bad_chars": lambda s, bad: "".join(c for c in str(s) if c not in str(bad)),
    "reverse": lambda s: str(s)[::-1],
    "repeat": _repeat,
    "concat": lambda *parts: "".join(map(str, parts)),
    "join": lambda glue, *parts: str(glue).join(map(str, parts)),
    "to_number": _number, "to_string": lambda s: str(s),
    # -- encoding
    "base64_decode": lambda s: base64.b64decode(str(s) + "===").decode("utf-8", "replace"),
    "url_encode": lambda s: quote(str(s), safe=""), "url_decode": lambda s: unquote(str(s)),
    "html_escape": lambda s: html.escape(str(s)), "html_unescape": lambda s: html.unescape(str(s)),
    "hex_decode": lambda s: bytes.fromhex(str(s)).decode("utf-8", "replace"),
    # -- random values and the time
    "rand_base": lambda n, chars=string.ascii_lowercase + _DIGITS: _rand(chars, n),
    "rand_char": lambda chars=_LETTERS: _rand(chars, 1),
    "rand_text_alpha": lambda n, bad="": _rand([c for c in _LETTERS if c not in bad], n),
    "rand_text_alphanumeric": lambda n, bad="": _rand(
        [c for c in _LETTERS + _DIGITS if c not in bad], n),
    "rand_text_numeric": lambda n, bad="": _rand([c for c in _DIGITS if c not in str(bad)], n),
    "rand_int": lambda lo=0, hi=2 ** 31 - 1: random.randint(int(lo), int(hi)),
    "unix_time": lambda later=0: int(time.time() + later),
}
BYTE_FUNCS: dict[str, Any] = {
    "len": len,
    "md5": lambda b: hashlib.md5(b).hexdigest(),
    "sha1": lambda b: hashlib.sha1(b).hexdigest(),
    "sha256": lambda b: hashlib.sha256(b).hexdigest(),
    "crc32": lambda b: str(zlib.crc32(b)),
    "mmh3": _murmur3,
    "base64": lambda b: base64.b64encode(b).decode(),
    "base64_py": _base64_lines,
    "hex_encode": lambda b: b.hex(),
}


# -- DSL: reading an expression --------------------------------------------------------------
_ALLOWED = (ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.USub,
            ast.UAdd, ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.Compare,
            ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Call,
            ast.Name, ast.Load, ast.Constant, ast.Tuple)
_HEX_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}")


def translate(expr):
    """The expression in Python's spelling: && || ! become and / or / not.

    Text in quotes stays the same. Only its backslashes need care: "\\n" is a line
    break in both languages, but "\\d" (from a regular expression) has to stay a
    backslash and a d."""
    if "`" in expr:
        raise Unsupported("backtick string in DSL")
    out, i, quoted = [], 0, None
    while i < len(expr):
        ch, two = expr[i], expr[i:i + 2]
        step = 1
        if quoted:
            if ch == "\\" and len(two) == 2:
                step = 2
                known = two[1] in "\\'\"nrt" or _HEX_ESCAPE.match(expr, i)
                out.append(two if known else "\\" + two)
            elif ch == "\n":
                out.append("\\n")
            else:
                out.append(ch)
                if ch == quoted:
                    quoted = None
        elif ch in "\"'":
            quoted = ch
            out.append(ch)
        elif two in ("&&", "||"):
            out.append(" and " if two == "&&" else " or ")
            step = 2
        elif two in ("{{", "}}"):       # {{name}} outside quotes is simply the name
            step = 2
        elif two == "=~":
            raise Unsupported("=~ operator")
        elif ch == "!" and two != "!=":
            out.append(" not ")
        else:
            out.append(ch)
        i += step
    return "".join(out)


def _parse(text, what):
    """Python's syntax tree of a translated text (in brackets: it may span lines)."""
    try:
        return ast.parse(f"({text.strip()}\n)", mode="eval")
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        raise Unsupported(what) from exc


@functools.lru_cache(maxsize=512)
def compile_dsl(expr):
    """The checked syntax tree of an expression. Unsupported if it does more than
    compare, calculate and call the functions above."""
    tree = _parse(translate(expr), f"DSL syntax: {expr[:60]}")
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED):
            raise Unsupported(f"DSL element {type(node).__name__}")
        if isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else None
            if node.keywords or (name not in FUNCS and name not in BYTE_FUNCS):
                raise Unsupported(f"DSL function {name}")
    return tree.body


# -- DSL: evaluating it ----------------------------------------------------------------------
_CONSTANTS = {"true": True, "false": False, "nil": None}
_CALCULATE = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
              ast.Div: operator.truediv, ast.Mod: operator.mod}
_COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
            ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
            ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}


def dsl_eval(expr, variables):
    """The value of an expression. NoValue when it uses a name without a value."""
    return _ev(compile_dsl(expr), variables)


def _ev(node, v):
    """Evaluate one node of a checked syntax tree with the names in `v`."""
    if isinstance(node, ast.Constant):
        return fill_text(node.value, v) if isinstance(node.value, str) else node.value
    if isinstance(node, ast.Name):
        if node.id in _CONSTANTS:
            return _CONSTANTS[node.id]
        try:
            return v[node.id]
        except KeyError:
            raise NoValue(f"unknown DSL variable {node.id}") from None
    if isinstance(node, ast.BoolOp):
        test = all if isinstance(node.op, ast.And) else any
        return test(_ev(x, v) for x in node.values)
    if isinstance(node, ast.UnaryOp):
        value = _ev(node.operand, v)
        if isinstance(node.op, ast.Not):
            return not value
        return -value if isinstance(node.op, ast.USub) else +value
    if isinstance(node, ast.BinOp):
        return _calculate(node.op, _ev(node.left, v), _ev(node.right, v))
    if isinstance(node, ast.Compare):
        left = _ev(node.left, v)
        for op, comparator in zip(node.ops, node.comparators):      # a < b < c
            right = _ev(comparator, v)
            if not _COMPARE[type(op)](left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Tuple):
        return tuple(_ev(x, v) for x in node.elts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        name = node.func.id
        if name in BYTE_FUNCS:
            return BYTE_FUNCS[name](*[_bytes(_raw(a, v)) for a in node.args])
        result = FUNCS[name](*[_ev(a, v) for a in node.args])
        if isinstance(result, str):
            _sized(len(result))
        return result
    raise Unsupported(type(node).__name__)


def _calculate(op, a, b):
    """a op b. A plus sign between two texts, or a text and a number, joins them."""
    if isinstance(op, ast.Add) and (isinstance(a, str) or isinstance(b, str)):
        _sized(len(str(a)) + len(str(b)))
        return str(a) + str(b)
    if not all(isinstance(x, (int, float)) for x in (a, b)):
        raise Unsupported("arithmetic with text")        # "x" * 1000000000
    return _CALCULATE[type(op)](a, b)


def _raw(node, v):
    """Like _ev, but the name `body` stands for the bytes the server sent."""
    if isinstance(node, ast.Name) and re.fullmatch(r"body(_\d+)?", node.id):
        try:
            return v[node.id.replace("body", "raw_body")]
        except KeyError:
            pass
    return _ev(node, v)


# -- placeholders ------------------------------------------------------------------------------
# {{name}} or {{function("text")}}. A quoted text inside may hold }} or another placeholder.
_PLACEHOLDER = re.compile(r"""\{\{((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\{\{[\w-]+\}\}"""
                          r"""|[^"'{}]|\{(?!\{)|\}(?!\}))+)\}\}""", re.S)
_RANDSTR = re.compile(r"randstr(_\w+)?")
_CALLBACK = "interactsh-url"


def new_randstr():
    """A text that no page contains by chance."""
    return "bbx" + _rand(string.ascii_lowercase + _DIGITS, 12)


def render(text, variables, strict=True):
    """The text with every {{name}} and {{function(...)}} filled in.

    A placeholder without a value raises Unsupported, because a half-finished request
    proves nothing. With strict=False it stays in the text."""
    if not isinstance(text, str) or "{{" not in text:
        return text

    def value(m):
        inner = m.group(1).strip()
        if inner.startswith(_CALLBACK):         # also interactsh-url_1, interactsh-url_2
            inner = _CALLBACK
        try:
            return str(variables[inner])
        except KeyError:
            pass
        if _RANDSTR.fullmatch(inner):           # randstr_1: the same value every time
            return variables.setdefault(inner, new_randstr())
        try:
            return str(dsl_eval(inner, variables))
        except Unsupported:
            if strict:
                raise
            return m.group(0)
    return _PLACEHOLDER.sub(value, text)


def fill_text(text, values):
    """A text to look for, with its placeholders filled in. Braces that are not a
    placeholder ("{{ user.name }}") are simply part of the text."""
    try:
        return render(text, values)
    except NoValue:
        raise
    except Unsupported:
        return text


# -- regular expressions -----------------------------------------------------------------------
_FLAG_GROUP = re.compile(r"\(\?([ims]+)\)")


@functools.lru_cache(maxsize=512)
def _regex(pattern, flags=0):
    """A compiled pattern. Templates are written for Go, which accepts (?i) in the
    middle of a pattern; Python wants such a switch at the beginning."""
    try:
        return re.compile(str(pattern), flags)
    except re.error:
        letters = "".join(_FLAG_GROUP.findall(str(pattern)))
        if not letters:
            raise
        for letter in letters:
            flags |= {"i": re.I, "m": re.M, "s": re.S}[letter]
        return re.compile(_FLAG_GROUP.sub("", str(pattern)), flags)


# -- JSON extractors --------------------------------------------------------------------------
_JSON_STEP = re.compile(r'\.?\["([^"]+)"\]|\.?\[(\d*)\]|\.([A-Za-z_][\w-]*)|\."([^"]+)"')


@functools.lru_cache(maxsize=256)
def json_steps(path):
    """`.data[0].token` -> ("data", 0, "token"). [] (every entry) becomes None.
    Only plain paths of the jq language are supported, no filters."""
    steps, at = [], 0
    path = str(path).strip()
    while at < len(path) and path != ".":
        m = _JSON_STEP.match(path, at)
        if m is None:
            raise Unsupported("json extractor")
        name = m.group(1) or m.group(3) or m.group(4)
        steps.append(name if name else int(m.group(2)) if m.group(2) else None)
        at = m.end()
    return tuple(steps)


def json_values(path, data):
    """All values at `path` in parsed JSON, as text."""
    found = [data]
    for step in json_steps(path):
        after = []
        for value in found:
            if step is None:
                after += value if isinstance(value, list) else \
                    list(value.values()) if isinstance(value, dict) else []
            elif isinstance(step, int):
                after += value[step:step + 1] if isinstance(value, list) else []
            elif isinstance(value, dict) and step in value:
                after.append(value[step])
        found = after
    return [text_of(v) for v in found if v is not None]


# -- loading -------------------------------------------------------------------------------------
def resolve_dirs(values, templates_dir=None):
    """The folders and files behind --templates. ValueError when one does not exist."""
    out = []
    for v in values or ():
        if v == "default":
            v = templates_dir or DEFAULT_DIR
            if not os.path.isdir(v):
                raise ValueError(f"no downloaded templates in {v} - run --update-templates first")
        if not os.path.isdir(v) and not os.path.isfile(v):
            raise ValueError(f"template folder not found: {v}")
        out.append(v)
    if out:
        load_yaml("", "a template")         # says so when PyYAML is not installed
    return out


def iter_template_files(dirs):
    """Every .yaml file below the folders, in a fixed order."""
    for d in dirs:
        if os.path.isfile(d):
            yield d
            continue
        for root, subdirs, files in os.walk(d):
            subdirs[:] = sorted(s for s in subdirs if not s.startswith("."))
            for f in sorted(files):
                if f.endswith((".yaml", ".yml")):
                    yield os.path.join(root, f)


# The id and the severity stand at fixed places of the file. With a filter on them, most
# files can be left out without parsing the YAML (that is about 20 times faster).
_ID_LINE = re.compile(r"(?m)^id:[ \t]*([\w.-]+)[ \t]*$")
_SEVERITY_LINE = re.compile(r"(?m)^info:[ \t]*\n(?:[ \t]*#.*\n)*([ \t]+)\S[^\n]*\n"
                            r"(?:.*\n)*?\1severity:[ \t]*(\w+)[ \t]*$")


def _surely_unwanted(text, ids, severities):
    """True when the text alone shows that the filters leave this template out."""
    if ids:
        m = _ID_LINE.search(text)
        return m is not None and m.group(1) not in ids
    if severities:
        m = _SEVERITY_LINE.search(text)
        return m is not None and m.group(2).lower() not in severities
    return False


def load_templates(dirs, tags=(), exclude_tags=(), severities=(), ids=(), stats=None):
    """Yield (path, template) for each template that is wanted and supported.

    One file is read at a time, so a folder with thousands of templates needs no
    more memory than a single one. `stats` counts what was left out, and why."""
    stats = stats if stats is not None else {}

    def count(key):
        """Statistics for the summary: how many templates were loaded or left out, and why."""
        stats[key] = stats.get(key, 0) + 1

    tags, exclude_tags, severities = ({str(x).lower() for x in group}
                                      for group in (tags, exclude_tags, severities))
    ids = {str(x) for x in ids}
    for path in iter_template_files(dirs):
        # -- read the file
        try:
            if os.path.getsize(path) > MAX_FILE:
                count("skipped: larger than 2 MB")
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if _surely_unwanted(text, ids, severities):
                continue
            tpl = load_yaml(text, "a template")
        except (OSError, ValueError):
            count("unreadable")
            continue
        if not isinstance(tpl, dict) or "id" not in tpl:
            count("not_a_template")
            continue
        # -- does the user want it?
        info = tpl.get("info")
        info = info if isinstance(info, dict) else {}
        own_tags = {t.lower() for t in as_names(info.get("tags"))}
        named = str(tpl["id"]) in ids
        if ids and not named:
            continue
        if tags and not own_tags & tags:
            continue
        if own_tags & exclude_tags and not named:
            count("excluded_tag")
            continue
        if severities and str(info.get("severity", "info")).lower() not in severities:
            continue
        # -- can this scanner run it?
        try:
            reason = unsupported_reason(tpl)
        except Exception:                # a list where a mapping should be, ...
            reason = "malformed template"
        if reason:
            count(f"skipped: {reason}")
            continue
        count("selected")
        yield path, tpl


def http_blocks(tpl):
    """The request blocks of a template ("requests" is their old name)."""
    return tpl.get("http") or tpl.get("requests") or []


def unsupported_reason(tpl):
    """Why the scanner cannot run this template, or None when it can."""
    for key in UNSUPPORTED_BLOCKS:
        if tpl.get(key):
            return f"{key} block"
    blocks = http_blocks(tpl)
    if not blocks:
        return "no http block"
    try:
        if tpl.get("flow"):
            parse_flow(tpl["flow"], len(blocks))
        for block in blocks:
            for key in UNSUPPORTED_KEYS:
                if block.get(key):
                    return key
            if any(not isinstance(v, list) for v in (block.get("payloads") or {}).values()):
                return "payload file"
            for m in block.get("matchers") or ():
                if m.get("type") not in MATCHER_TYPES:
                    return f"{m.get('type')} matcher"
                for expr in as_list(m.get("dsl")):
                    compile_dsl(str(expr))
            for e in block.get("extractors") or ():
                if e.get("type") not in EXTRACTOR_TYPES:
                    return f"{e.get('type')} extractor"
                for expr in as_list(e.get("dsl")):
                    compile_dsl(str(expr))
                for path in as_list(e.get("json")):
                    json_steps(path)
    except Unsupported as exc:
        return str(exc)
    return None


# -- flow ------------------------------------------------------------------------------------
def parse_flow(text, blocks):
    """`flow: http(1) && http(2)` as a checked syntax tree. Unsupported for scripts."""
    tree = _parse(translate(str(text).strip().rstrip(";")), "flow script")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fine = isinstance(node.func, ast.Name) and not node.keywords and len(node.args) <= 1
        elif isinstance(node, ast.Name):
            fine = node.id == "http"
        elif isinstance(node, ast.Constant):
            fine = type(node.value) is int and 1 <= node.value <= blocks
        else:
            fine = isinstance(node, (ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp,
                                     ast.Not, ast.Load))
        if not fine:
            raise Unsupported("flow script")
    return tree.body


def run_flow(node, run_block, blocks):
    """Follow a flow. run_block(number) runs one block and tells whether it matched.
    As in a program, && stops at the first "no" and || at the first "yes"."""
    if isinstance(node, ast.BoolOp):
        test = all if isinstance(node.op, ast.And) else any
        return test(run_flow(x, run_block, blocks) for x in node.values)
    if isinstance(node, ast.UnaryOp):
        return not run_flow(node.operand, run_block, blocks)
    if isinstance(node, ast.Call):
        numbers = [a.value for a in node.args if isinstance(a, ast.Constant)]
        return any([run_block(n) for n in numbers or range(1, blocks + 1)])
    raise Unsupported("flow script")


# -- the values of an answer --------------------------------------------------------------------
def base_variables(url):
    """The placeholders that every template can use, taken from the start URL.

    Templates add their own paths ("{{BaseURL}}/.env"). These belong into the folder of
    the start page, like the links on it: for https://a.test/shop/index.php?x=1 the
    BaseURL is https://a.test/shop."""
    p = urlsplit(url)
    folder, _, file = (p.path or "/").rpartition("/")
    root = f"{p.scheme}://{p.netloc}"
    return {"BaseURL": root + folder, "RootURL": root, "Hostname": p.netloc,
            "Host": p.hostname or "", "Port": str(p.port or (443 if p.scheme == "https" else 80)),
            "Path": folder, "File": file, "Scheme": p.scheme, "randstr": new_randstr()}


class AnswerValues(dict):
    """What a template can ask about one answer, by name: "body", "status_code", or a
    header or cookie ("x_powered_by").

    The whole answer in one text ("response") would double the memory of every page.
    It is put together only when a template really asks for it."""

    OTHER_NAMES = {"all_headers": "header", "headers": "header", "all": "response",
                   "raw": "response"}

    def __init__(self, resp):
        super().__init__()
        # Headers and cookies come first: a server cannot hide its answer by sending a
        # header that is called "body".
        for cookie in resp.set_cookies:
            name, _, value = cookie.partition(";")[0].partition("=")
            self[name.strip().lower()] = value.strip()
        for name, value in resp.headers.items():
            self[name.lower().replace("-", "_")] = value
        head = f"HTTP/1.1 {resp.status} {resp.reason}\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in resp.headers.items())
        self.update(body=resp.text, raw_body=resp.body, header=head, status_code=resp.status,
                    content_length=resp.size, content_type=resp.content_type,
                    duration=resp.elapsed, url=resp.url, host=urlsplit(resp.url).netloc)

    def __missing__(self, name):
        """Values that few templates ask for are only made when they are needed."""
        if name == "response":
            self[name] = self["header"] + "\r\n" + self["body"]
            return self[name]
        if name in self.OTHER_NAMES:
            return self[self.OTHER_NAMES[name]]
        raise KeyError(name)


_NUMBERED = re.compile(r"([a-z]\w*?)_(\d{1,2})")


class History(dict):
    """The answers so far, by number: "body_2" is the body of the second answer.
    An answer that has not arrived yet has no value."""

    def __init__(self):
        """`answers` holds the answer to each request of the block, None for a failed one."""
        super().__init__()
        self.answers: list[AnswerValues | None] = []

    def __missing__(self, name):
        """body_2 means "body" of the second answer."""
        m = _NUMBERED.fullmatch(name)
        number = int(m.group(2)) if m else 0
        answer = self.answers[number - 1] if 1 <= number <= len(self.answers) else None
        if m is None or answer is None:
            raise KeyError(name)
        return answer[m.group(1)]


def uses_numbers(block):
    """Do the matchers or extractors look at numbered answers (body_1, status_code_2)?"""
    if block.get("req-condition"):
        return True
    texts = [str(x) for m in [*(block.get("matchers") or ()), *(block.get("extractors") or ())]
             for x in [m.get("part"), *as_list(m.get("dsl"))]]
    return any(re.search(r"\b(?:body|header|all_headers|status_code|content_type|response|raw|"
                         r"content_length|duration|location)_\d", t) for t in texts)


# -- matchers and extractors ---------------------------------------------------------------------
def part_text(values, part):
    """The text that a matcher or extractor looks at. KeyError when there is none."""
    return str(values[str(part or "body").lower().replace("-", "_")])


def _holds(expr, values):
    """Is a DSL expression true? One that cannot be computed for this answer (a missing
    header, a text that is not a number) is not true."""
    try:
        return bool(dsl_eval(str(expr), values))
    except (NoValue, ArithmeticError, TypeError, ValueError, LookupError):
        return False


def run_matcher(m, rv, variables, body_bytes):
    """(matched, what matched) for one matcher and one answer.

    rv: the values of the answer. variables: those of the template (they win, so a
    server cannot change them by sending a header with the same name)."""
    kind, names = m.get("type"), ChainMap(variables, rv)
    test = all if str(m.get("condition") or "or").lower() == "and" else any
    # -- tests that do not look at one part of the answer
    if kind == "status":
        found = [rv["status_code"] == int(s) for s in as_list(m.get("status"))]
        ok, hits = any(found), [f"status {rv['status_code']}"]
    elif kind == "dsl":
        found = [_holds(e, names) for e in as_list(m.get("dsl"))]
        ok, hits = bool(found) and test(found), ["dsl"]
    elif kind == "binary" or (kind == "word" and m.get("encoding") == "hex"):
        patterns = [bytes.fromhex(text_of(b)) for b in as_list(m.get("binary") or m.get("words"))]
        ok, hits = bool(patterns) and test(p in body_bytes for p in patterns), ["binary"]
    # -- tests on the text of one part
    elif kind in ("word", "regex", "size"):
        try:
            text = part_text(rv, m.get("part"))
            words = [fill_text(text_of(w), names) for w in as_list(m.get("words"))
                     if w is not None]
        except (KeyError, NoValue):     # no such header: neither "is" nor "is not"
            return False, []
        if kind == "word":
            if m.get("case-insensitive"):
                text, words = text.lower(), [w.lower() for w in words]
            hits = [w for w in words if w in text]
            ok = bool(words) and test(w in hits for w in words)
        elif kind == "regex":
            flags = re.I if m.get("case-insensitive") else 0
            matches = [_regex(text_of(p), flags).search(text) for p in as_list(m.get("regex"))]
            hits = [match.group(0)[:80] for match in matches if match]
            ok = bool(matches) and test(match is not None for match in matches)
        else:
            whole_body = str(m.get("part") or "body").lower() == "body"
            size = rv["content_length"] if whole_body else len(text)
            ok, hits = size in [int(s) for s in as_list(m.get("size"))], [f"size {size}"]
    else:
        raise Unsupported(f"{kind} matcher")
    if m.get("negative"):
        return not ok, []
    return ok, hits if ok else []


def facts(m):
    """How many separate things have to be true before this matcher says yes."""
    every = str(m.get("condition") or "or").lower() == "and"
    if m.get("type") == "dsl":
        parts = [1 if "||" in e else 1 + e.count("&&") for e in map(str, as_list(m.get("dsl")))]
        return (sum(parts) if every else min(parts)) if parts else 0
    if every and m.get("type") in ("word", "regex", "binary"):
        return len(as_list(m.get("words") or m.get("regex") or m.get("binary")))
    return 1


def compares_versions(m):
    """Does this matcher judge by a version number? Distributions repair old versions
    without changing the number, so that is a clue and not a proof."""
    return any("compare_versions" in str(e) for e in as_list(m.get("dsl")))


def run_extractors(extractors, rv, variables):
    """Take values out of an answer: named ones are stored in `variables` for the next
    requests, and those that are not internal are returned for the report."""
    shown = []
    for e in extractors or ():
        kind, values = e.get("type"), []
        try:
            if kind == "regex":
                group = int(e.get("group") or 0)
                text = part_text(rv, e.get("part"))
                for pattern in as_list(e.get("regex")):
                    rx = _regex(text_of(pattern))
                    values += [m.group(group if group <= rx.groups else 0)
                               for m in itertools.islice(rx.finditer(text), 5)]
            elif kind == "kval":
                for name in as_list(e.get("kval")):
                    try:
                        values.append(str(rv[str(name).lower().replace("-", "_")]))
                    except KeyError:        # this answer does not have the header
                        pass
            elif kind == "json":
                data = json.loads(part_text(rv, e.get("part")))
                for path in as_list(e.get("json")):
                    values += json_values(path, data)[:5]
            elif kind == "dsl":
                for expr in as_list(e.get("dsl")):
                    values.append(text_of(dsl_eval(str(expr), ChainMap(variables, rv))))
        except (NoValue, LookupError, ArithmeticError, TypeError, ValueError, RecursionError):
            continue                        # nothing to extract from this answer
        values = [v for v in values if v]
        if values and e.get("name"):
            variables[str(e["name"])] = values[0]
        if not e.get("internal"):
            shown += values[:3]
    return shown


# -- the requests ------------------------------------------------------------------------------
def payload_sets(block, variables):
    """The payload combinations of a block as a list of {name: value}."""
    lists = {str(name): [render(text_of(v), variables) for v in values]
             for name, values in (block.get("payloads") or {}).items()}
    if not lists:
        return [{}]
    attack = str(block.get("attack") or "batteringram").lower()
    if attack == "clusterbomb":             # every value with every other one
        rows: Any = itertools.product(*lists.values())
    elif attack == "pitchfork":             # the first ones together, the second ones, ...
        rows = zip(*lists.values())
    else:                                   # the same value in every place
        rows = ([value] * len(lists) for value in next(iter(lists.values())))
    rows = list(itertools.islice(rows, MAX_COMBINATIONS + 1))
    if len(rows) > MAX_COMBINATIONS:
        raise Unsupported(f"more than {MAX_COMBINATIONS} payload combinations")
    return [dict(zip(lists, row)) for row in rows]


def build_requests(block, variables):
    """Yield (method, url, headers, body) for each path or raw request of a block.

    A generator on purpose: the second request is filled in after the answer to the
    first one was read, because it may use a value that was extracted from it."""
    def fill(value):
        """Replace the {{variables}} in one part of the request."""
        return render(text_of(value), variables, strict=not block.get("skip-variables-check"))

    if block.get("raw"):
        for raw in as_list(block["raw"]):
            yield _raw_request(fill(raw), variables)
        return
    method = str(block.get("method") or "GET").upper()
    for path in as_list(block.get("path")):
        headers = {str(k): fill(v) for k, v in (block.get("headers") or {}).items()}
        body = fill(block["body"]) if block.get("body") is not None else None
        yield method, fill(path), headers, body


def _raw_request(text, variables):
    """One request that is written out in full in the template."""
    from .importers import parse_raw_request
    # "@timeout: 20s" and similar notes may stand above the request
    text = text.lstrip()
    while text.startswith("@"):
        note, _, text = text.partition("\n")
        if note.partition(":")[0].strip().lower() not in ("@timeout", "@once"):
            raise Unsupported(f"{note.partition(':')[0].strip()} in a raw request")
    # It always goes to the target. A different Host header is part of the test then.
    parsed = parse_raw_request(text, url_hint=variables["RootURL"])
    if parsed is None:
        raise Unsupported("unparseable raw request")
    method, url, headers, body, _ = parsed
    first_line = text.partition("\n")[0].split()
    if variables["Path"] and len(first_line) > 1 and first_line[1].startswith("/"):
        url = variables["BaseURL"] + first_line[1]
    # These headers describe the connection. The HTTP client sets its own.
    headers = {k: v for k, v in headers.items()
               if k.lower() not in ("content-length", "connection", "transfer-encoding")
               and not (k.lower() == "host" and v.lower() == variables["Hostname"].lower())}
    if body:
        # YAML adds one line break at the end. Lines inside a body end with CR LF on the
        # wire (file uploads need that).
        body = body.removesuffix("\n").removesuffix("\r")
        if "\r\n" not in body:
            body = body.replace("\n", "\r\n")
    return method, url, headers, body or None


# -- updating -----------------------------------------------------------------------------------
def update_templates(dest=None, proxy=None, verify=True, printer=print):
    """Download the community templates (HTTP ones only) into `dest`.
    Re-running is cheap: an unchanged archive is not downloaded again (ETag).
    A folder that was not created by this command is never replaced.

    Returns the exit code: 0 done, 1 the download failed, 2 wrong folder."""
    import shutil
    import tempfile
    import zipfile
    from .http import _requests
    rq = _requests()
    dest = os.path.abspath(dest or DEFAULT_DIR)
    meta_path = os.path.join(dest, ".version.json")
    # -- only replace a folder of our own
    if os.path.isdir(dest) and os.listdir(dest) and not os.path.exists(meta_path):
        printer(f"[templates] {dest} already exists and was not created by --update-templates; "
                f"choose an empty folder with --templates-dir")
        return 2
    old: dict[str, Any] = {}
    try:
        with open(meta_path, encoding="utf-8") as fh:
            loaded = json.load(fh)
        old = loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        pass                                # first download, or a damaged note
    parent = os.path.dirname(dest)
    os.makedirs(parent, exist_ok=True)
    # -- ask for the archive, unless we already have this version
    session = rq.Session()
    session.trust_env = False
    session.verify = verify
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    headers = {"If-None-Match": str(old["etag"])} if old.get("etag") else {}
    printer(f"[templates] downloading {TEMPLATES_ZIP}")
    tmp_zip = staging = None
    try:
        with session.get(TEMPLATES_ZIP, stream=True, timeout=(15, 120), headers=headers) as r:
            if r.status_code == 304:
                printer(f"[templates] already up to date ({old.get('count', '?')} templates in "
                        f"{dest})")
                return 0
            if r.status_code != 200:
                printer(f"[templates] download failed: HTTP {r.status_code}")
                return 1
            # -- download next to the final place, under names that are only ours
            fd, tmp_zip = tempfile.mkstemp(suffix=".zip", dir=parent)
            staging = tempfile.mkdtemp(prefix=".templates-new-", dir=parent)
            size = 0
            with os.fdopen(fd, "wb") as fh:
                for chunk in r.iter_content(1 << 20):
                    fh.write(chunk)
                    size += len(chunk)
            etag = r.headers.get("ETag")
        with zipfile.ZipFile(tmp_zip) as archive:
            count = _unpack_http_templates(archive, staging)
        with open(os.path.join(staging, ".version.json"), "w", encoding="utf-8") as fh:
            json.dump({"source": TEMPLATES_ZIP, "etag": etag, "count": count,
                       "downloaded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "bytes": size}, fh, indent=2)
        _swap_folder(staging, dest)
    except (rq.RequestException, zipfile.BadZipFile, OSError) as exc:
        # The old templates are still there: they are replaced in the last step only.
        printer(f"[templates] update failed: {exc}")
        return 1
    finally:
        session.close()
        if tmp_zip and os.path.exists(tmp_zip):
            os.remove(tmp_zip)
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
    printer(f"[templates] {count} HTTP templates installed in {dest}")
    return 0


def _unpack_http_templates(archive, folder):
    """Unpack the HTTP templates of the archive. Returns how many there were."""
    import shutil
    root = os.path.abspath(folder) + os.sep
    count = 0
    for info in archive.infolist():
        # the first folder is the name of the repository
        rel = info.filename.partition("/")[2]
        if info.is_dir() or not rel.startswith("http/") or not rel.endswith(".yaml") or \
                rel.startswith("http/fuzzing/"):
            continue
        target = os.path.normpath(os.path.join(folder, rel))
        if not target.startswith(root):     # a name like ../../x must not leave the folder
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with archive.open(info) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out)
        count += 1
    return count


def _swap_folder(new, dest):
    """Put a new folder in the place of the old one, or leave the old one as it was."""
    import shutil
    if not os.path.isdir(dest):
        os.replace(new, dest)
        return
    retired = f"{dest}.old-{os.getpid()}-{int(time.time())}"        # never exists already
    os.replace(dest, retired)
    try:
        os.replace(new, dest)
    except OSError:                         # for example a file that is open elsewhere
        os.replace(retired, dest)
        raise
    shutil.rmtree(retired, ignore_errors=True)
