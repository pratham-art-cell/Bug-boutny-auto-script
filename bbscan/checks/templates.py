"""Runs Nuclei-style YAML templates (--templates DIR, or 'default' for the set
downloaded by --update-templates). Templates are read a few at a time: parsed,
run and released before the next ones are read."""

# The format itself (placeholders, matchers, extractors) lives in bbscan/templates.py. This
# file sends the requests and decides what is a finding:
#
#   TemplateCheck      reads the templates, runs them (in parallel with --workers), counts
#   run_template()     one template against the start URL
#   TemplateRun        its state: values taken from answers, cookies, the best match
#   AnswerCache        many templates ask for the same page; it is downloaded once
#
# A template describes actions, so it deserves a review like code, even though it is
# written in a data format.
import itertools
import json
import re
import threading
import time
from collections import ChainMap, Counter, OrderedDict

from . import Check, register
from .passive import is_deletion, parse_set_cookie
from ..http import ScanStopped
from ..templates import (SEVERITIES, TEMPLATE_ERRORS, AnswerValues, History, Unsupported, as_list,
                         as_names, base_variables, build_requests, compares_versions, facts,
                         http_blocks, load_templates, parse_flow, payload_sets, render,
                         resolve_dirs, run_extractors, run_flow, run_matcher, text_of,
                         uses_numbers)

_CVSS3 = re.compile(r"^CVSS:3\.[01]/")
MAX_REQUESTS = 10                       # requests per block and payload set
PROGRESS_SECONDS = 30                   # a line about the progress this often
SHOWN_ERRORS = 5                        # broken templates that are named; the rest is counted


# -- what a template says about itself -----------------------------------------------------
def template_meta(tpl):
    """The parts of a finding that come from the template: title, severity, advice, ..."""
    info = tpl.get("info") or {}
    cls = info.get("classification") or {}
    cves = [c.upper() for c in as_names(cls.get("cve-id"))]
    cwes = [c.upper() for c in as_names(cls.get("cwe-id"))]
    severity = str(info.get("severity", "info")).lower()
    vector = cls.get("cvss-metrics")
    vector = _CVSS3.sub("", vector) if isinstance(vector, str) and _CVSS3.match(vector) else None
    title = str(info.get("name") or tpl["id"]) + (f" ({', '.join(cves)})" if cves else "")
    return {"ftype": "cve" if cves else "template",
            "severity": severity if severity in SEVERITIES else "info", "vector": vector,
            "cwe": cwes[0] if cwes else None, "title": title,
            "refs": [str(r) for r in as_list(info.get("reference"))] or None,
            "fix": info.get("remediation") or None, "detail": f"tpl:{tpl['id']}"}


# -- callbacks (out-of-band matchers) --------------------------------------------------------
def _out_of_band(m):
    """Does this matcher look at a callback instead of the answer?"""
    return str(m.get("part", "")).startswith("interactsh")


def _all_needed(block):
    """matchers-condition: must all matchers of the block agree?"""
    return str(block.get("matchers-condition") or "or").lower() == "and"


def _needs_callback(block):
    """'and' matchers that mix an out-of-band condition with in-band ones: the
    in-band part alone is not a match, the callback has to arrive too."""
    ms = block.get("matchers") or []
    return _all_needed(block) and any(map(_out_of_band, ms)) and not all(map(_out_of_band, ms))


def _callback_alone(block):
    """Out-of-band matchers that decide by themselves ('or', or nothing in-band)."""
    ms = block.get("matchers") or []
    return any(map(_out_of_band, ms)) and not _needs_callback(block)


# -- shared answers ----------------------------------------------------------------------------
class AnswerCache:
    """Answers to plain GET requests. Hundreds of community templates look at "/" or
    "/favicon.ico"; each address is requested once. Only the newest answers are kept,
    and no large ones, so this stays below 8 MiB."""

    SIZE = 32
    LARGEST = 256 * 1024

    def __init__(self):
        self._answers = OrderedDict()
        self._lock = threading.Lock()           # templates may run in parallel
        self.saved = 0

    def get(self, key):
        """The stored answer, or None."""
        with self._lock:
            resp = self._answers.get(key)
            if resp is not None:
                self._answers.move_to_end(key)  # used again: keep it longer
                self.saved += 1
            return resp

    def put(self, key, resp):
        """Keep an answer; the one that was not used for the longest time goes."""
        if len(resp.body) > self.LARGEST:
            return
        with self._lock:
            self._answers[key] = resp
            while len(self._answers) > self.SIZE:
                self._answers.popitem(last=False)


# -- one template --------------------------------------------------------------------------------
class Match:
    """What the report needs to know about a template that matched."""

    def __init__(self, resp, hits, extracted, confidence):
        """`resp` is the answer that matched, `hits` the reasons, `extracted` the values read from
        it."""
        self.resp, self.hits, self.extracted = resp, hits, extracted
        self.confidence = confidence


class TemplateRun:
    """One template against one address."""

    def __init__(self, ctx, tpl, url, cache=None):
        self.ctx, self.tpl, self.cache = ctx, tpl, cache
        self.meta = template_meta(tpl)
        self.blocks = http_blocks(tpl)
        self.variables = base_variables(url)    # placeholders, and values from answers
        self.cookies = {}                       # what the target set during this template
        self.changed_state = False              # something other than a plain GET was sent
        self.in_band = False                    # a match that still needs its callback
        self.match: Match | None = None

    def run(self):
        """Run the blocks. True when the template matched (self.match has the details)."""
        for name, value in (self.tpl.get("variables") or {}).items():
            self.variables[str(name)] = render(text_of(value), self.variables)
        if self.tpl.get("flow"):
            # Only the complete chain counts: "the plugin is there" && "it is open"
            flow = parse_flow(self.tpl["flow"], len(self.blocks))
            if not run_flow(flow, lambda n: self._block(self.blocks[n - 1]), len(self.blocks)):
                self.match = None
        else:
            for block in self.blocks:
                if self._block(block) and self.match is not None:
                    break
        return self.match is not None

    def _block(self, block):
        """Send the requests of a block until one matches. True when it matched."""
        extractors = block.get("extractors") or []
        history = History() if uses_numbers(block) else None
        follow = bool(block.get("redirects") or block.get("host-redirects"))
        # An answer time says something about one request, so it cannot be shared.
        shared = "duration" not in json.dumps(block, default=str)
        for payloads in payload_sets(block, self.variables):
            names = {**self.variables, **payloads}
            for request in itertools.islice(build_requests(block, names), MAX_REQUESTS):
                resp = self._send(block, request, follow, shared)
                answer = AnswerValues(resp) if resp is not None else None
                if history is not None:         # also counts a request without an answer
                    history.answers.append(answer)
                if resp is None or answer is None:
                    continue
                values = answer if history is None else ChainMap(answer, history)
                extracted = run_extractors(extractors, values, names)
                # what was extracted here is available to the following blocks
                self.variables.update({e["name"]: names[e["name"]] for e in extractors
                                       if e.get("name") in names})
                if self._decide(block, resp, values, names, extracted):
                    return True
        # A block without matchers only prepares something, such as reading a form token.
        return not block.get("matchers") and all(
            e.get("name") in self.variables for e in extractors if e.get("internal"))

    def _send(self, block, request, follow, shared):
        """Send one request, or take the answer from the cache. None when it was
        refused by the rules of the scan, or failed."""
        method, url, headers, body = request
        if not self.ctx.client.scope.allows(url):
            return None
        plain = method == "GET" and not body
        self.changed_state = self.changed_state or not plain
        # A request may use the shared answers as long as nothing makes it special.
        cache = self.cache if shared and not self.changed_state and not self.cookies else None
        key = (url, tuple(sorted(headers.items())), follow)
        if cache is not None:
            resp = cache.get(key)
            if resp is not None:
                self._remember_cookies(block, resp)
                return resp
        extra = {"cookie_override": dict(self.cookies)} if self.cookies else {}
        resp = self.ctx.request(method, url, headers=headers or None,
                                content=body.encode("utf-8", "replace") if body else None,
                                allow_redirects=follow, **extra)
        if resp is not None:
            self._remember_cookies(block, resp)
            if cache is not None:
                cache.put(key, resp)
        return resp

    def _remember_cookies(self, block, resp):
        """Send the cookies of an answer with the next requests: a template that logs in
        first needs its session. (Only for this template; the scan's own session is
        left alone.)"""
        if block.get("disable-cookie") or len(self.blocks) == 1 and not (
                block.get("raw") or len(as_list(block.get("path"))) > 1):
            return                              # there is no next request
        for answer in (*resp.hops, resp):
            for header in answer.set_cookies:
                name, value, attrs = parse_set_cookie(header)
                if is_deletion(value, attrs):
                    self.cookies.pop(name, None)
                elif name:
                    self.cookies[name] = value

    def _decide(self, block, resp, values, names, extracted):
        """Judge one answer. True when the block matched."""
        every = block.get("matchers") or []
        matchers = [m for m in every if not _out_of_band(m)]
        if not every and extracted:             # a template that only reads a value
            self.match = Match(resp, ["extractor"], extracted, "medium")
            return True
        if not matchers:
            return False                        # nothing to judge, or only by the callback
        ok, hits, confidence = evaluate(matchers, _all_needed(block), values, names, resp.body)
        if ok and _needs_callback(block):       # half a match: the callback has to arrive too
            self.in_band = True
            return False
        # "internal" matchers are a step of a flow and nothing to report
        if ok and not all(m.get("internal") for m in matchers):
            self.match = Match(resp, hits, extracted, confidence)
        return ok

    def report(self):
        """Turn the match into a finding."""
        m, meta = self.match, self.meta
        if m is None:
            return
        text = f"[{self.tpl['id']}] {meta['title']}"
        if m.hits:
            text += " - matched " + ", ".join(str(h)[:60] for h in m.hits[:8])
        if m.extracted:
            text += f"; extracted {[str(x)[:60] for x in m.extracted[:3]]}"
        self.ctx.report(meta["ftype"], m.confidence, text, url=m.resp.url, resp=m.resp,
                        detail=meta["detail"], severity=meta["severity"], vector=meta["vector"],
                        cwe=meta["cwe"], title=meta["title"], refs=meta["refs"], fix=meta["fix"])


def evaluate(matchers, all_needed, values, variables, body):
    """(matched, what matched, how sure) for the matchers of a block and one answer.

    Sure ("high") means that at least two separate facts had to be true. A single word,
    a status code or a version number is a clue ("medium")."""
    hits, matched = [], []
    for m in matchers:
        ok, found = run_matcher(m, values, variables, body)
        if ok:
            matched.append(m)
            # a named matcher says what was found: "nginx", "admin panel"
            hits += [str(m["name"])] if m.get("name") else found
        elif all_needed:
            return False, [], None
    if not matched:
        return False, [], None
    proof = sum(map(facts, matched)) if all_needed else max(map(facts, matched))
    sure = proof >= 2 and not any(map(compares_versions, matched))
    return True, hits, "high" if sure else "medium"


def run_template(ctx, tpl, url, cache=None):
    """Run one template. True when it matched; a match that depends on a callback is
    reported by the listener when the callback arrives."""
    run = TemplateRun(ctx, tpl, url, cache)
    if "interactsh-url" not in json.dumps([tpl.get("variables"), run.blocks], default=str):
        matched = run.run()
    else:
        if ctx.oast is None:
            raise Unsupported("needs --oast")
        # -- a callback address of its own for this template
        fields = {k: v for k, v in run.meta.items() if k != "ftype"}
        held = any(map(_needs_callback, run.blocks))
        probe = ctx.oast.payload(run.meta["ftype"], url=url, note=f"template {tpl['id']}",
                                 check="templates", conf_dns="medium", hold=held, **fields)
        # `address` and not `host`: a plain listener recognises its visitors by the path
        run.variables["interactsh-url"] = probe.address
        ctx.oast.set_payload(probe, f"template {tpl['id']}")
        try:
            matched = run.run()
        finally:
            if held:      # callbacks count only if a block's in-band part matched
                ctx.oast.release(probe, keep=run.in_band or any(map(_callback_alone, run.blocks)))
    if matched:
        run.report()
    return matched


# -- all templates ---------------------------------------------------------------------------------
@register
class TemplateCheck(Check):
    """Streams the selected templates through run_template()."""
    name = "templates"
    kind = "site"
    order = 90
    opt_in = True
    description = "Nuclei-style YAML templates (--templates)"

    def run(self, ctx, url):
        o = ctx.opts
        if url != o.target or not o.templates:
            return
        stats, cache = Counter(), AnswerCache()
        ran = matched = 0

        def one(item):
            """Run one template: "matched", "nothing", "skipped: ..." or "error: ..."."""
            path, tpl = item
            ctx.client.set_check(f"template:{tpl['id']}")       # shown in the request log
            try:
                return "matched" if run_template(ctx, tpl, url, cache) else "nothing"
            except ScanStopped:
                raise
            except Unsupported as exc:
                return f"skipped at run: {str(exc)[:40]}"
            except TEMPLATE_ERRORS as exc:
                return f"error: {path}: {type(exc).__name__}: {exc}"

        # Only a handful of templates is in memory at any time.
        chosen = load_templates(resolve_dirs(o.templates, o.templates_dir), o.template_tags,
                                o.template_exclude_tags, o.template_severity, o.template_ids,
                                stats)
        at_once = 1 if o.workers <= 1 else o.workers * 4
        last_line = time.monotonic()
        try:
            while group := list(itertools.islice(chosen, at_once)):
                for outcome in ctx.map(one, group):
                    if outcome in ("matched", "nothing"):
                        ran += 1
                        matched += outcome == "matched"
                    elif outcome.startswith("error: "):
                        stats["errors"] += 1
                        if stats["errors"] <= SHOWN_ERRORS:
                            ctx.printer(f"[templates] {outcome[7:]}")
                    else:
                        stats[outcome] += 1
                # -- a sign of life: the community set runs for a long time
                if time.monotonic() - last_line >= PROGRESS_SECONDS:
                    last_line = time.monotonic()
                    ctx.printer(f"[templates] {ran} run so far, {matched} matched")
        finally:
            # -- the summary, also when the scan is stopped half way: "skipped" and "not
            #    reached" must not look like "clean"
            skipped = {k: v for k, v in stats.items() if k != "selected"}
            ctx.printer(f"[templates] ran {ran} template(s), {matched} matched"
                        + (f"; {skipped}" if skipped else ""))
            ctx.kb["templates"] = {"ran": ran, "matched": matched, **stats}
