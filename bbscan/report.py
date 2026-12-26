"""Build local Markdown and SARIF reports and compare saved findings.

    write_reports()   called at the end of every scan
    regenerate()      --report-only: the same reports again from a saved folder
    compare_with()    --compare: what is new, gone or changed since an earlier scan
    diff_files()      --diff: the same for two saved files

Treat saved files as untrusted data. Check the structure before writing and
escape free text so it stays readable in a Markdown viewer.
"""

# Large scans can hold thousands of findings and hundreds of MiB of recorded traffic.
# Reports are therefore written piece by piece, and one recorded exchange is loaded at a time.
import glob
import hashlib
import json
import math
import os
import re
from collections import Counter
from functools import lru_cache
from itertools import islice
from typing import Any
from urllib.parse import quote

from . import __version__, kb
from .findings import evidence_reader, finding_id, load_evidence
from .util import (atomic_text_stream, atomic_write_json, iter_jsonl, redact_url, short_id,
                   unique_json_object)

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
MAX_MD_BODY = 4000                  # characters of a body shown in report.md
DEFAULT_FORMATS = ("md", "sarif")
REPORT_FILES = ("scan.json", "comparison.json", "report.md", "report.sarif")


# -- checking what we are given ------------------------------------------------------
def report_formats(formats):
    """Validate the entire selection before opening or replacing any output."""
    if formats is None:
        return list(DEFAULT_FORMATS)
    if not isinstance(formats, (list, tuple)) or not all(isinstance(f, str) for f in formats):
        raise ValueError("Expected a list of report formats")
    names = [f.strip().lower() for f in formats]
    if not names or set(names) - {"md", "markdown", "sarif"}:
        raise ValueError("Choose report formats from md and sarif")
    # A repeated format or its long name still produces just one file.
    return list(dict.fromkeys("md" if name == "markdown" else name for name in names))


def _metadata_file(path):
    """Read a saved summary without following paths embedded inside it."""
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh, object_pairs_hook=unique_json_object)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def _check_metadata(meta):
    """Check saved counts before trusting them in a summary or replacing a file."""
    if type(meta.get("approval_log_supplied", False)) is not bool:
        raise ValueError("Expected a boolean for approval_log_supplied")
    for key in ("tools_reviewed", "calls_reviewed"):
        # A recorded approval review needs both counts, even when a count is zero.
        if key in meta or meta.get("approval_log_supplied"):
            if type(meta.get(key)) is not int or meta[key] < 0:
                raise ValueError(f"Invalid review count for {key}")
    for key in ("profiles", "metrics", "comparison"):
        if meta.get(key) is not None and not isinstance(meta[key], dict):
            raise ValueError(f"Expected an object for {key}")
    summary = meta.get("comparison")
    if summary is not None:
        for key in ("new", "fixed", "unchanged", "changed"):
            if type(summary.get(key)) is not int or summary[key] < 0:
                raise ValueError(f"Invalid comparison count for {key}")
    run = (meta.get("metrics") or {}).get("run")
    if run is not None and not isinstance(run, dict):
        raise ValueError("Expected an object for metrics.run")
    run = run or {}
    for key in ("elapsed_seconds", "peak_rss_mib"):
        value = run.get(key)
        if value is not None and (type(value) not in (float, int) or
                                  not 0 <= value < math.inf):
            raise ValueError(f"Invalid measurement for {key}")
    for values in (meta.get("scope"), run.get("waf_seen")):
        if values is not None and (not isinstance(values, list) or
                                   not all(isinstance(s, str) for s in values)):
            raise ValueError("Expected a list of names in the report metadata")


# -- report.md ------------------------------------------------------------------------
def severity_counts(findings):
    """{severity: number of findings}, every severity included."""
    c = Counter(f["severity"] for f in findings)
    return {s: c.get(s, 0) for s in SEV_ORDER}


def _review_scope(meta):
    """What an offline review of tool metadata (--mcp-file) looked at."""
    if "tools_reviewed" not in meta:
        return ""
    text = f"Reviewed {meta['tools_reviewed']} tool definitions"
    if meta.get("approval_log_supplied"):
        text += f" and {meta['calls_reviewed']} recorded calls"
    else:
        text += " without a call log"
    return text + ". The review used only saved records. It cannot establish why an agent acted."


def _preview(first_line, part, limit):
    """Slice the body before joining it to avoid copying a large request in full."""
    lines = [first_line]
    lines.extend(f"{key}: {value}" for key, value in part.get("headers", {}).items())
    body = part.get("body") or ""
    if body:
        lines.extend(("", body[:limit]))
        if len(body) > limit:
            lines.append(f"... [{len(body) - limit} more characters in evidence.jsonl]")
    elif part.get("body_b64"):
        lines.extend(("", "[binary body, base64 in evidence.jsonl]"))
    # A shortened preview and an incomplete recording are independent conditions.
    if part.get("body_truncated") or part.get("body_truncated_at_capture"):
        lines.append("... [body truncated at capture]")
    return "\n".join(lines)


def _fmt_exchange(ex, limit):
    """The texts (request, response) shown for one recorded exchange."""
    req = ex.get("request", {})
    res = ex.get("response", {})
    request = f"{req.get('method', '')} {req.get('url', '')}"
    status = (f"HTTP {res.get('status', '')} {res.get('reason') or ''}  "
              f"({res.get('elapsed_ms', '?')} ms)")
    return _preview(request, req, limit), _preview(status, res, limit)


# Characters with a meaning in Markdown or HTML are written as &#NN;.
_MD_CHARS = "\\&<>*_\x60[]~!|"
_MD_SPECIAL = re.compile(f"[{re.escape(_MD_CHARS)}]")
_MD_ENTITIES = {ord(c): f"&#{ord(c)};" for c in _MD_CHARS}


def _md(value):
    """Render untrusted text as a single line, without active Markdown or HTML."""
    if value is None:
        return ""
    text = " ".join(str(value).splitlines())
    # Most fields are plain labels. Avoid allocating another string for them.
    return text.translate(_MD_ENTITIES) if _MD_SPECIAL.search(text) else text


def _md_http(text):
    """A recorded request or response as a code block."""
    # A captured body can itself contain arbitrary Markdown fences.
    fence = "~~~"
    if fence in text:
        fence = "~" * (1 + max(len(m[0]) for m in re.finditer(r"~+", text)))
    return f"{fence}http\n{text}\n{fence}\n\n"


def _number(source, key):
    """A saved counter, or None. The file could have been edited by hand."""
    value = source.get(key)
    return value if type(value) is int and value >= 0 else None


def _coverage(meta):
    """What the scan really did, as list items.

    "No findings" only means something together with what was tested: a failed
    login or a crashed check must not look like a clean result.
    """
    run = (meta.get("metrics") or {}).get("run") or {}
    items = []
    # -- accounts: a failed login means only public pages were tested
    for name, status in (meta.get("profiles") or {}).items():
        items.append(f"**Account {_md(name)}** {_md(status)}")
    # -- pages and injection points
    found = _number(run, "points_discovered")
    if found is not None:
        items.append(f"**Discovery** {_number(run, 'html_pages') or 0} pages, {found} injection "
                     f"points")
        gaps = [(_number(run, "points_no_baseline"), "without a stable normal answer"),
                (_number(run, "points_failed"), "failed"),
                (_number(run, "points_not_tested"), "not reached")]
        rest = ", ".join(f"{n} {text}" for n, text in gaps if n)
        items.append(f"**Tested** {_number(run, 'points_completed') or 0} of {found} injection "
                     f"points" + (f" ({rest})" if rest else ""))
    # -- requests
    sent = _number(run, "request_attempts")
    if sent is not None:
        extra = "".join(f", {n} {text}" for n, text in (
            (_number(run, "refused_requests"), "not sent because of the safety rules"),
            (_number(run, "request_errors"), "without an answer")) if n)
        items.append(f"**Requests** {sent} sent{extra}")
    # -- things that need attention
    errors = run.get("check_errors")
    if isinstance(errors, dict) and errors:
        names = ", ".join(f"{_md(name)} ({_md(n)}x)" for name, n in sorted(errors.items()))
        items.append(f"**Crashed checks** {names} - their results are incomplete")
    templates = meta.get("templates")
    if isinstance(templates, dict):
        items.append(f"**Templates** {_md(templates.get('ran'))} run, "
                     f"{_md(templates.get('matched'))} matched")
    items += _ai_coverage(meta)
    files = meta.get("uploaded_files")
    names = [_md(f.get("file")) for f in files if isinstance(f, dict)] \
        if isinstance(files, list) else []
    if names:
        items.append(f"**Files to remove from the server** {', '.join(names)}")
    return items


def _ai_coverage(meta):
    """The same for the AI modes: MCP audit, agent test and honeypot."""
    items = []
    # -- --mcp: what the server offers
    audit = meta.get("mcp")
    if isinstance(audit, dict) and _number(audit, "tools") is not None:
        server = audit.get("server")
        name = server.get("name") if isinstance(server, dict) else None
        items.append(f"**MCP server** {_md(name or 'unnamed')}: {_number(audit, 'tools')} tools "
                     f"({_number(audit, 'risky_tools') or 0} to review), "
                     f"{_number(audit, 'prompts') or 0} prompts, "
                     f"{_number(audit, 'resources') or 0} resources")
    # -- --agent-url: a probe without a usable reply says nothing about the agent
    cases = meta.get("agent_cases")
    if isinstance(cases, list) and cases:
        count = Counter(c.get("result") for c in cases if isinstance(c, dict))
        items.append(f"**Agent probes** {len(cases)} sent, {count['vulnerable']} worked, "
                     f"{count['resisted']} resisted" +
                     (f", {count['error']} without a usable reply" if count["error"] else ""))
    # -- --mcp-honeypot: did the agent use the bait server at all?
    calls = _number(meta, "tool_calls_total")
    if calls is not None:
        items.append(f"**Honeypot** {calls} tool calls received" +
                     ("" if calls else " - the agent did not use the server"))
    return items


def write_markdown(path, findings, meta, comparison, evidence_path, *, counts=None):
    """Write one finding and one preview at a time, in the supplied order."""
    if counts is None:
        counts = severity_counts(findings)
    # Repeated labels and advice are common. Keep a small cache for this one
    # file, leaving URLs, payloads and evidence out of it.
    cached_label = lru_cache(maxsize=128)(_md)

    def label(value):
        """A short text that occurs often (remembered); long ones are converted each time."""
        return cached_label(value) if isinstance(value, str) and len(value) <= 512 else _md(value)

    new_ids = {f["id"] for f in comparison.get("new", ())} if comparison else set()
    # JSON can contain escaped, unpaired UTF-16 surrogates. Keep those escapes
    # visible instead of aborting a UTF-8 report partway through a finding.
    with (atomic_text_stream(path, errors="backslashreplace") as stream,
          evidence_reader(evidence_path) as evidence):
        w = stream.write
        # -- summary
        w(f"# Security review of {_md(meta.get('target'))}\n\n")
        w(f"Reviewed {_md(meta.get('started'))} to {_md(meta.get('finished'))} with "
          f"mini_scanner {_md(meta.get('version'))}.\n\n")
        review = _review_scope(meta)
        if review:
            w(f"{_md(review)}\n\n")
        if meta.get("stopped_early"):
            w(f"> **Partial scan** - {_md(meta['stopped_early'])}\n\n")
        w("| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n")
        w("| " + " | ".join(str(counts[s]) for s in SEV_ORDER) + " |\n\n")
        if comparison:
            s = comparison["summary"]
            w(f"**{s['new']} new**, {s['fixed']} no longer observed, {s['unchanged']} "
              f"unchanged, {s['changed']} changed severity or confidence.\n\n")
        coverage = _coverage(meta)
        if coverage:
            w("## What was covered\n\n" + "".join(f"- {item}\n" for item in coverage) + "\n")
        # -- one section per finding, the most severe first
        w("## Findings\n\n")
        if not findings:
            w("Nothing was reported. This is not a proof that the application is secure: "
              "check above what was covered.\n\n" if coverage else "Nothing was reported.\n\n")
        for i, f in enumerate(findings, 1):
            tag = " **New**" if f["id"] in new_ids else ""
            w(f"### {i}. {label(f['title'])} ({label(f['severity'].upper())}){tag}\n\n")
            w(f"- **Finding ID** {_md(f['id'])}\n")
            if f["location"] == "tool":
                w(f"- **Tool** {_md(f['param'])}")
            else:
                method = "" if f["method"] == "-" else label(f["method"]) + " "
                w(f"- **Location** {method}{_md(f['url'])}")
                if f["param"] != "-":
                    w(f" - {label(f['location'])} {_md(f['param'])}")
            w(f"\n- **Confidence** {label(f['confidence'])}\n")
            if f.get("cvss") is not None:
                w(f"- **CVSS 3.1** {label(str(f['cvss']))} {label(f.get('cvss_vector'))}\n")
            w(f"- **CWE / OWASP** {label(f.get('cwe') or '-')} / {label(f.get('owasp') or '-')}\n")
            w(f"- **Evidence** {_md(f['evidence'])}\n\n")
            if f.get("payload"):
                w(f"**Payload** {_md(f['payload'])}\n\n")
            if "evidence_offset" in f:
                _write_evidence(w, evidence, f)
            w(f"**How to fix** {label(f.get('remediation'))}\n\n")
            refs = [_md(r) for r in f.get("references") or [] if r]
            if refs:
                w("**References** " + ", ".join(refs) + "\n\n")


def _write_evidence(write, stream, finding):
    """Release this exchange before loading the next record, even for large bodies."""
    record = load_evidence(stream, finding["evidence_offset"], finding["id"])
    if record is None:
        write("Evidence record missing or invalid.\n\n")
    elif record.get("request"):
        write("**Request and response**\n\n")
        for preview in _fmt_exchange(record, MAX_MD_BODY):
            write(_md_http(preview))


# -- report.sarif -----------------------------------------------------------------------
def write_sarif(path, findings, meta):
    """The findings in the format GitHub code scanning and many editors read."""
    # Many findings can share the same rule. Describe each rule once, then
    # stream the individual results so a large report needs no second list.
    rules = {}
    for f in findings:
        rid = f["type"]
        if rid not in rules:
            rule = {"id": rid, "name": f["title"], "shortDescription": {"text": f["title"]},
                    "fullDescription": {"text": f.get("remediation") or f["title"]},
                    "help": {"text": f.get("remediation") or ""},
                    "properties": {"tags": ["security"] + ([f["cwe"]] if f.get("cwe") else [])}}
            refs = f.get("references") or []
            if refs and isinstance(refs[0], str) and re.match(r"^https?://", refs[0], re.I):
                rule["helpUri"] = refs[0]
            rules[rid] = rule
        score = f.get("cvss")
        if score is not None:
            prev = rules[rid]["properties"].get("security-severity")
            if prev is None or float(prev) < score:
                rules[rid]["properties"]["security-severity"] = f"{score:.1f}"
    driver = {"name": "mini_scanner", "version": __version__, "rules": list(rules.values())}
    with atomic_text_stream(path) as stream:
        stream.write('{"$schema":"https://json.schemastore.org/sarif-2.1.0.json",'
                     '"version":"2.1.0","runs":[{"tool":{"driver":')
        json.dump(driver, stream, allow_nan=False)
        stream.write('},"properties":')
        json.dump({"target": meta.get("target"), "stoppedEarly": meta.get("stopped_early")}, stream)
        stream.write(',"results":[')
        # Reuse the encoder without accumulating the encoded results in memory.
        encode = json.JSONEncoder(allow_nan=False).encode
        for i, f in enumerate(findings):
            if i:
                stream.write(",")
            stream.write(encode(_sarif_result(f)))
        stream.write("]}]}\n")


def _sarif_result(f):
    """One finding. SARIF was made for source files, so line 1 stands for "the
    whole page", and the address must not contain spaces or other raw characters."""
    level = {"critical": "error", "high": "error", "medium": "warning"}.get(f["severity"], "note")
    address = quote(f["url"], safe="%/:;=&?~#+!$,'()*@[]", errors="replace") or "unknown"
    return {
        "ruleId": f["type"], "level": level,
        "message": {"text": f"{f['title']}: {f['evidence']}"
                    + (f" (parameter {f['param']})" if f["param"] != "-" else "")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": address},
                                            "region": {"startLine": 1}}}],
        "partialFingerprints": {"findingId/v1": f["id"]},
        "properties": {"severity": f["severity"], "confidence": f["confidence"],
                       "location": f["location"], "parameter": f["param"], "method": f["method"]}}


# -- reading saved findings ---------------------------------------------------------
def _has_journal_data(path):
    """A blank line or a UTF-8 marker alone cannot supersede a saved snapshot."""
    with open(path, "rb") as stream:
        chunk = stream.read(4096).removeprefix(b"\xef\xbb\xbf")
        while chunk:
            if not chunk.isspace():
                return True
            chunk = stream.read(4096)
    return False


def _source(path):
    """A newer journal means the final snapshot may be missing later updates."""
    if not os.path.isdir(path):
        return os.fspath(path)
    final = os.path.join(path, "findings.json")
    journal = os.path.join(path, "findings.jsonl")
    if os.path.isfile(journal):
        if not os.path.isfile(final):
            return journal
        # Simply creating or touching an empty journal is not a finding update.
        info = os.stat(journal)
        if (info.st_size and info.st_mtime_ns > os.stat(final).st_mtime_ns
                and _has_journal_data(journal)):
            return journal
    return final


def _validate(f):
    """Refuse a saved finding whose fields have the wrong type."""
    if not isinstance(f, dict) or not isinstance(f.get("type"), str) or not f["type"].strip():
        raise ValueError("Expected a finding with a nonempty type")
    for key in ("id", "method", "location", "url", "param", "title", "confidence", "severity"):
        if key in f and not isinstance(f[key], str):
            raise ValueError(f"Invalid finding field {key}")
    if f.get("severity", "info") not in kb.SEV_RANK:
        raise ValueError("Unknown finding severity")
    for key in ("cwe", "owasp", "remediation", "cvss_vector"):
        if f.get(key) is not None and not isinstance(f[key], str):
            raise ValueError(f"Invalid finding field {key}")
    refs = f.get("references")
    if refs is not None and (not isinstance(refs, list) or not all(isinstance(r, str) for r in refs)):
        raise ValueError("Finding references must be a list of strings")
    score = f.get("cvss")
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
        raise ValueError("CVSS score must be a number between 0 and 10")
    if score is None and f.get("cvss_vector"):
        # Validate a vector-only record while we still know the journal line.
        # This updates the decoded object only, leaving the saved file intact.
        f["cvss"] = kb.cvss31(f["cvss_vector"])
    if "id" in f and not f["id"].strip():
        raise ValueError("Finding ID cannot be empty")
    return f


def _saved_rows(path, on_error):
    """Validate records as they arrive. Only journals support skipping torn lines."""
    from scan_metrics import iter_findings

    if path.lower().endswith(".jsonl"):
        def invalid(number):
            """By default one unreadable line makes the whole file invalid."""
            raise ValueError(f"Invalid journal record at line {number}")

        yield from iter_jsonl(path, on_error=on_error or invalid, validate=_validate,
                              object_pairs_hook=unique_json_object)
    else:
        for finding in iter_findings(path):
            yield _validate(finding)


# Only these fields need to survive the sort. Raw requests, proof objects and
# arbitrary extension data can be much larger than the text in either report.
_DIFF_FIELDS = {"type", "url", "param", "severity", "confidence", "cvss"}
_SARIF_FIELDS = _DIFF_FIELDS | {"title", "location", "method", "cwe", "evidence",
                                "remediation", "references"}
_REPORT_FIELDS = _SARIF_FIELDS | {"owasp", "cvss_vector", "evidence_offset", "payload"}


def _load_index(path, *, on_error=None, fields=None):
    """Keep the last valid update per ID, preserving the first appearance order."""
    source = _source(path)
    latest = {}
    for row in _saved_rows(source, on_error):
        # Older exports can require detail or evidence to reconstruct an ID.
        # Compute it before dropping fields that the selected output won't use.
        fid = _fid(row)
        if fields is None:
            latest[fid] = row
        else:
            selected = {key: value for key, value in row.items() if key in fields}
            selected["id"] = fid
            latest[fid] = selected
    return latest


def load_findings(path, *, on_error=None, fields=None):
    """Return complete records by default, or only the requested display fields."""
    return list(_load_index(path, on_error=on_error, fields=fields).values())


def _diff_index(path):
    """{id: finding} with a severity for every finding, for comparisons."""
    findings = _load_index(path, fields=_DIFF_FIELDS)
    defaults = {}
    for item in findings.values():
        if "severity" not in item:
            item["severity"] = _severity(item, defaults)
    return findings


def load_for_diff(path):
    """A comparison needs identity and ratings, never the full evidence."""
    return list(_diff_index(path).values())


def _fid(f):
    """The finding's id, computed for old exports that have none."""
    if f.get("id"):
        return f["id"]
    loc = f.get("location", "site")
    # Some old exports lack both an ID and a discriminator. Two site findings
    # can share the same introductory text and differ only at the end.
    detail = f.get("detail") or (str(f.get("evidence", "")) if loc == "site" else "")
    parts = (loc, f.get("method", "-"), f.get("url", ""), f.get("param", "-"),
             f.get("type", "?"), str(detail))
    if any("\0" in part for part in parts):
        # Escaped NULs in a field must stay distinct from separator characters.
        return short_id(json.dumps((loc, parts[1].upper(), *parts[2:])))
    return finding_id(*parts)


# -- comparison -------------------------------------------------------------------
def _type_defaults(kind, cache):
    """Compute the read-only display values once per type in a legacy export."""
    if kind not in cache:
        cache[kind] = kb.enrich({"type": kind})
    return cache[kind]


def _severity(finding, defaults):
    """An explicit rating wins, followed by the saved score, then the type default."""
    if "severity" in finding:
        return finding["severity"]
    if finding.get("cvss") is not None:
        return kb.severity_from_score(finding["cvss"])
    return _type_defaults(finding["type"], defaults)["severity"]


def diff_findings(old, new, baseline_label=""):
    """Match stable IDs first. An absent finding alone does not prove a fix."""
    return _compare_indexes({_fid(f): f for f in old}, {_fid(f): f for f in new}, baseline_label)


def diff_files(old_path, new_path):
    """Reuse each saved file's ID index instead of copying it through a list."""
    return _compare_indexes(_diff_index(old_path), _diff_index(new_path), os.fspath(old_path))


def _compare_indexes(previous, current, baseline_label):
    """Consume the private baseline index. Caller-owned finding records stay intact."""
    new_items, unchanged, changed = [], [], []
    defaults = {}
    for fid, record in current.items():
        f = record if record.get("id") else dict(record, id=fid)
        o = previous.pop(fid, None)
        if o is None:
            new_items.append(f)
        elif (_severity(o, defaults) != _severity(f, defaults)
              or o.get("confidence", "unknown") != f.get("confidence", "unknown")):
            changed.append({"old": o, "new": f})
        else:
            unchanged.append(f)
    # Only unmatched entries from the previous file remain.
    fixed = list(previous.values())
    return {"new": new_items, "fixed": fixed, "unchanged": unchanged, "changed": changed,
            "summary": {"baseline": baseline_label, "new": len(new_items), "fixed": len(fixed),
                        "unchanged": len(unchanged), "changed": len(changed)}}


def find_previous(report_dir):
    """The newest earlier scan of the same host next to `report_dir`."""
    parent = os.path.dirname(os.path.abspath(report_dir))
    name = os.path.basename(os.path.abspath(report_dir))
    dated = re.fullmatch(r"(.+)-\d{8}-\d{6}", name)
    host = dated[1] if dated else name
    stamp = re.compile(re.escape(host) + r"-\d{8}-\d{6}$")   # not 'app-staging-...' for 'app'
    pattern = os.path.join(glob.escape(parent), glob.escape(host) + "-*")
    candidates = (d for d in glob.iglob(pattern)
                  if stamp.match(os.path.basename(d))
                  and (not dated or os.path.basename(d) < name)
                  and os.path.isfile(os.path.join(d, "findings.json")))
    return max(candidates, default=None)


def compare_with(spec, current, report_dir, printer=print):
    """--compare: print and return the differences to an earlier scan. None when there is none
    to compare with."""
    path = find_previous(report_dir) if spec == "last" else spec
    if not path:
        printer("[compare] no previous scan found - nothing to compare")
        return None
    try:
        old = _diff_index(path)
    except (OSError, ValueError) as exc:
        printer(f"[compare] could not read {path}: {exc}")
        return None
    diff = _compare_indexes(old, {_fid(f): f for f in current}, os.fspath(path))
    s = diff["summary"]
    printer(f"[compare] vs {path}: {s['new']} new, {s['fixed']} no longer observed, "
            f"{s['unchanged']} unchanged, {s['changed']} changed severity or confidence")
    for f in diff["new"][:20]:
        printer(f"   NEW   {f['severity']:8} {f['type']:16} {f['url']} {f.get('param', '')}")
    for f in diff["fixed"][:20]:
        printer(f"   ABSENT {f.get('severity', '?'):8} {f['type']:16} {f.get('url', '')} "
                f"{f.get('param', '')}")
    return diff


def _batches(records):
    """Amortize JSON encoder calls over a bounded batch of small summary records."""
    rows = iter(records)
    while batch := list(islice(rows, 256)):
        yield batch


def _comparison_key(findings):
    """Identify the rows that determined the saved comparison, without storing their text."""
    # Include confidence as well as severity. Equal counts can hide a replaced
    # finding or a changed rating. Reordering rows conservatively expires the key.
    digest = hashlib.sha256()
    encode = json.JSONEncoder().encode
    rows = ((f["id"], f["severity"], f.get("confidence", "unknown")) for f in findings)
    for batch in _batches(rows):
        digest.update(encode(batch).encode("ascii"))
    return digest.hexdigest()


def _write_comparison(path, comparison):
    """Stream changes in order without making another list of per-finding dictionaries."""
    def changes():
        """One entry at a time, so a long comparison is never in memory as a whole."""
        for change in comparison["changed"]:
            old, new = change["old"], change["new"]
            yield {"id": _fid(new), "old": old.get("severity"), "new": new.get("severity"),
                   "old_confidence": old.get("confidence"), "new_confidence": new.get("confidence")}

    encode = json.JSONEncoder(allow_nan=False, default=str).encode
    with atomic_text_stream(path) as stream:
        stream.write('{"summary":' + encode(comparison["summary"]))
        for name, rows in (("new", (f["id"] for f in comparison["new"])),
                           ("fixed", (_fid(f) for f in comparison["fixed"])),
                           ("changed", changes())):
            stream.write(',\n"' + name + '":[')
            for i, batch in enumerate(_batches(rows)):
                if i:
                    stream.write(",\n")
                # The outer brackets belong to the whole array, not each batch.
                stream.write(encode(batch)[1:-1])
            stream.write("]")
        stream.write("}\n")


def _saved_comparison(directory, meta, findings, printer):
    """Reuse only a comparison that still describes the current saved results."""
    summary = meta["comparison"]
    stamp = meta.get("comparison_key")
    current_count = summary["new"] + summary["unchanged"] + summary["changed"]
    stale = current_count != len(findings) or (stamp is not None and stamp != _comparison_key(findings))
    new = []
    path = os.path.join(directory, "comparison.json")
    if not stale and os.path.isfile(path):
        saved = _metadata_file(path)
        if saved.get("summary") == summary:
            ids = saved.get("new", [])
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise ValueError("Expected a list of finding IDs in comparison.json")
            new_ids = set(ids)
            new = [f for f in findings if f["id"] in new_ids]
            # Older summaries lack a key. At minimum verify their counts and IDs.
            stale = not (len(new) == len(ids) == summary["new"])
        else:
            stale = True
    if stale:
        # Never follow a baseline path from metadata or overwrite comparison.json.
        meta.pop("comparison", None)
        meta.pop("comparison_key", None)
        printer("[report] Ignoring stale comparison. Supply --compare to recompute it.")
        return None
    return {"summary_only": True, "summary": summary, "new": new, "fixed": []}


# -- all files of a report ------------------------------------------------------------
def write_reports(directory, findings, meta, comparison, formats, printer=print):
    """scan.json, comparison.json and the chosen report formats."""
    formats = report_formats(formats)
    evidence_path = os.path.join(directory, "evidence.jsonl")
    summary: dict[str, Any] = dict(meta, counts=severity_counts(findings))
    if comparison:
        summary["comparison"] = comparison["summary"]
    _check_metadata(summary)
    if comparison and not comparison.get("summary_only"):
        summary["comparison_key"] = _comparison_key(findings)
        _write_comparison(os.path.join(directory, "comparison.json"), comparison)
    atomic_write_json(os.path.join(directory, "scan.json"), summary)
    written = []
    if "md" in formats:
        write_markdown(os.path.join(directory, "report.md"), findings, meta, comparison,
                       evidence_path, counts=summary["counts"])
        written.append("report.md")
    if "sarif" in formats:
        write_sarif(os.path.join(directory, "report.sarif"), findings, meta)
        written.append("report.sarif")
    printer(f"[*] Reports: {', '.join(os.path.join(directory, w) for w in written)}")
    return written


def regenerate(directory, formats, printer=print, *, compare=None):
    """Rebuild reports from a saved scan directory (no network)."""
    if not os.path.isdir(directory):
        raise ValueError("Expected a saved report directory")
    formats = report_formats(formats)
    source = _source(directory)
    if compare and compare != "last":
        # An explicitly named baseline can itself have an output filename.
        # Resolve aliases before doing any work that could replace it.
        from scan_metrics import check_paths
        outputs = ["scan.json", "comparison.json", *(f"report.{fmt}" for fmt in formats)]
        check_paths(_source(compare), *(os.path.join(directory, name) for name in outputs))
    skipped = 0

    def warn(number):
        """Skip a damaged line of the journal, but say so and count it."""
        nonlocal skipped
        skipped += 1
        printer(f"[report] Skipping unreadable journal record on line {number}")

    # -- the findings
    fields = _REPORT_FIELDS if "md" in formats else _SARIF_FIELDS
    findings = load_findings(source, on_error=warn, fields=fields)
    if skipped and not findings:
        raise ValueError("No readable findings in the damaged journal")
    # -- the summary: from scan.json, or from state.json when the scan never finished
    meta_path = os.path.join(directory, "scan.json")
    meta: dict[str, Any] = {}
    if source.endswith(".jsonl"):
        state_path = os.path.join(directory, "state.json")
        if os.path.isfile(state_path):
            state = _metadata_file(state_path)
            meta = {k: state[k] for k in ("version", "target", "started") if k in state}
            if "target" in meta:
                if not isinstance(meta["target"], str):
                    raise ValueError("Invalid target in state.json")
                meta["target"] = redact_url(meta["target"])
        meta["stopped_early"] = f"Recovered from the findings journal. Skipped {skipped} damaged records"
        printer(f"[report] Partial report from {len(findings)} recovered findings")
    elif os.path.exists(meta_path):
        meta = _metadata_file(meta_path)
        _check_metadata(meta)
    meta.setdefault("version", __version__)
    meta.setdefault("target", "saved findings")
    meta.setdefault("started", "unknown")
    meta.setdefault("finished", "unknown")
    # -- fill in what older exports lack
    defaults = {}
    for f in findings:
        for key, default in (("location", "site"), ("method", "-"), ("param", "-"),
                             ("url", ""), ("confidence", "unknown"), ("evidence", "")):
            f.setdefault(key, default)
        if f.get("cvss") is not None:
            # A score from the file may differ from the generic type rating.
            # Never pair that score with a vector from a different source.
            f.setdefault("cvss_vector", None)
            if "severity" not in f:
                f["severity"] = _severity(f, defaults)
        if "severity" not in f or "title" not in f or "remediation" not in f:
            for key, value in _type_defaults(f["type"], defaults).items():
                f.setdefault(key, value)
        f.setdefault("cvss_vector", None)
    findings.sort(key=lambda f: (-kb.SEV_RANK[f["severity"]], -kb.CONF_RANK.get(f["confidence"], 0)))
    # -- compare again, or reuse the saved comparison
    comparison = None
    if compare:
        comparison = compare_with(compare, findings, directory, printer)
        if comparison is None:
            raise ValueError("Could not load the comparison baseline")
    elif meta.get("comparison"):
        comparison = _saved_comparison(directory, meta, findings, printer)
    return write_reports(directory, findings, meta, comparison, formats, printer)
