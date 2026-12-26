"""Findings and the traffic that proves them.

Two files grow while the scan runs, so nothing is lost if it is interrupted:

* findings.jsonl  one line per new or updated finding (the last line wins)
* evidence.jsonl  the request and response behind each finding, size limited

In memory a finding only keeps the position of its evidence in the file, not
the bodies themselves. Secrets are masked before anything is written.
"""

import base64
import json
import os
import threading
from contextlib import contextmanager
from itertools import islice
from typing import Any

from . import kb
from .util import (JsonlWriter, clip, iter_jsonl, now_iso, prepare_jsonl, redact_fields,
                   redact_headers, redact_url, redact_value, short_id)

# Text previews are readable in a report. For binary data, base64 preserves
# bytes as text but does not hide private information.
TEXTUAL_HINTS = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "html", "csv",
                 "yaml", "graphql")


# -- turning a captured exchange into plain, masked data -----------------------------
def is_textual(content_type):
    """Can a body of this type be stored as text?"""
    ct = (content_type or "").lower()
    return not ct or any(h in ct for h in TEXTUAL_HINTS)


def _scrub_json(value):
    """Copy of parsed JSON with secret-looking fields and URLs masked."""
    if isinstance(value, dict):
        return {key: _scrub_json(redact_value(key, child)) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_json(child) for child in value]
    if isinstance(value, str) and value[:8].lower().startswith(
            ("https://", "http://", "ws://", "wss://")):
        return redact_url(value, fragment=True)
    return value


def _body_repr(data, content_type, limit, redact, truncated=False):
    """A body as stored in the evidence file: text or base64, cut at `limit`.

    The original size is recorded even if the preview must be hidden.
    """
    if data is None:
        return {"body": "", "body_len": 0}
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    out: dict[str, Any] = {"body_len": len(data)}
    clipped = data[:limit]
    if len(data) > limit:
        out["body_truncated"] = True
    kind = (content_type or "").lower()
    # -- bodies made of fields: mask the secret ones
    if redact and data and ("json" in kind or "multipart/" in kind
                            or "x-www-form-urlencoded" in kind):
        if truncated or len(data) > limit or "multipart/" in kind:
            return dict(out, body="[redacted: multipart or incomplete structured body]")
        try:
            text = clipped.decode("utf-8-sig")
            if "json" in kind:
                text = json.dumps(_scrub_json(json.loads(text)), ensure_ascii=False)
            else:
                text = redact_fields(text)
        except (ValueError, RecursionError):
            text = "[redacted: invalid structured body]"
        # JSON formatting and a replacement like "[redacted]" can increase
        # the size. Never expose a partial replacement or a partial field.
        if len(text.encode("utf-8", "replace")) > limit:
            return dict(out, body="[redacted: structured body exceeds limit]", body_truncated=True)
        out["body"] = text
        return out
    # -- everything else as it is
    if is_textual(content_type):
        out["body"] = clipped.decode("utf-8", "replace")
    else:
        out["body_b64"] = base64.b64encode(clipped).decode("ascii")
    return out


def finding_id(location, method, url, param, ftype, detail=""):
    """The same problem in the same place has the same id in every scan."""
    return short_id(location, (method or "").upper(), url, param, ftype, detail)


# -- evidence.jsonl ------------------------------------------------------------------
class EvidenceStore:
    """Append-only evidence file. Offsets are kept in memory, bodies are not."""

    def __init__(self, path, max_body=1024 * 1024, redact=True):
        """Open the file `path`. Bodies are cut after `max_body` bytes; `redact` hides secrets."""
        self.path = path
        self.max_body = max_body
        self.redact = redact
        self._lock = threading.Lock()
        prepare_jsonl(path)
        self._fh = open(path, "ab")

    def save(self, fid, resp=None, extra=None, exchanges=None):
        """Store the proof for finding `fid`; returns the byte offset."""
        record: dict[str, Any] = {"finding": fid, "time": now_iso()}
        if resp is not None:
            record.update(self.exchange(resp))
        if exchanges:
            related = (r for r in exchanges if r is not None)
            record["related"] = [self.exchange(r) for r in islice(related, 4)]
        if extra:
            record["extra"] = _scrub_json(extra) if self.redact else extra
        line = (json.dumps(record, ensure_ascii=False, default=str) + "\n").encode(
            "utf-8", "backslashreplace")        # see JsonlWriter in util.py
        with self._lock:
            if self._fh is None:
                return None                     # already closed
            offset = self._fh.tell()
            self._fh.write(line)
            self._fh.flush()
        return offset

    def exchange(self, resp):
        """One request and its response as plain data."""
        # -- request
        req = {"method": resp.method, "url": redact_url(resp.url, self.redact),
               "headers": redact_headers(resp.req_headers or {}, self.redact)}
        content_type = next((v for k, v in req["headers"].items()
                             if k.lower() == "content-type"), "")
        short = getattr(resp, "req_truncated", False)
        req.update(_body_repr(resp.req_body, content_type, self.max_body, self.redact, short))
        if short:
            req["body_truncated_at_capture"] = True
        # -- response
        res = {"status": resp.status, "reason": resp.reason,
               "headers": redact_headers(resp.headers or {}, self.redact),
               "elapsed_ms": round((resp.elapsed or 0) * 1000, 1)}
        content_type = next((v for k, v in res["headers"].items() if k.lower() == "content-type"), "")
        res.update(_body_repr(resp.body, content_type, self.max_body, self.redact, resp.truncated))
        if resp.truncated:
            res["body_truncated_at_capture"] = True
        return {"request": req, "response": res}

    def close(self):
        """Safe to call twice."""
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


@contextmanager
def evidence_reader(path):
    """Open the evidence once per report. Binary mode keeps byte offsets exact."""
    if not path or not os.path.isfile(path):
        yield None
        return
    with open(path, "rb") as fh:
        yield fh


def _valid_exchange(exchange):
    """Does a stored record have the shape that the reports rely on?"""
    if not isinstance(exchange, dict):
        return False
    for side in ("request", "response"):
        part = exchange.get(side, {})
        if not isinstance(part, dict) or not isinstance(part.get("headers", {}), dict):
            return False
        if not isinstance(part.get("body", ""), str):
            return False
    return True


def load_evidence(path, offset, fid=None) -> dict[str, Any] | None:
    """The record at `offset` of an evidence file (a path or an open file).
    None if a stale offset points to another finding or to invalid data."""
    if type(offset) is not int or not 0 <= offset < 2**63 or not path:
        return None
    if not hasattr(path, "readline"):
        with evidence_reader(path) as stream:
            return load_evidence(stream, offset, fid)
    fh = path
    try:
        fh.seek(offset)
        line = fh.readline()
        record = json.loads(line.decode("utf-8"))
        if not _valid_exchange(record) or (fid is not None and record.get("finding") != fid):
            return None
        related = record.get("related", [])
        if isinstance(related, list) and all(_valid_exchange(item) for item in related):
            return record
    except (ValueError, OSError, RecursionError):
        pass
    return None


# -- findings.jsonl --------------------------------------------------------------------
class FindingStore:
    """All findings of a scan. Reporting the same one twice keeps the better one."""

    def __init__(self, live_path=None, evidence=None, quiet=False, printer=print):
        self.items: dict[str, dict[str, Any]] = {}      # finding id -> finding
        self._lock = threading.Lock()
        self.live = JsonlWriter(live_path) if live_path else None
        self.evidence = evidence
        self.quiet = quiet
        self.printer = printer
        self.listeners = []                 # called with every new or upgraded finding

    def _export(self, finding):
        """Protect known secrets at the file boundary without changing the ID."""
        if self.evidence is not None and not self.evidence.redact:
            return finding
        url = finding.get("url", "")
        public_url = redact_url(url)
        if url == public_url and not finding.get("proof"):
            return finding
        row = dict(finding, url=public_url)
        if url and url != public_url:
            for key in ("request", "evidence", "detail", "confirmed"):
                if isinstance(row.get(key), str):
                    row[key] = row[key].replace(url, public_url)
        if row.get("proof"):
            row["proof"] = _scrub_json(row["proof"])
        return row

    def add(self, *, ftype, confidence, evidence, location="site", method="-", url="",
            param="-", payload=None, request_summary=None, resp=None, related=None,
            detail=None, check=None, proof=None, vector=None, severity=None, cwe=None,
            owasp=None, fix=None, refs=None, title=None, where=None):
        """Store a finding. Returns it, or None when it adds nothing new.

        `detail` tells findings of the same type in the same place apart.
        `resp` and `related` are the exchanges kept as proof.
        """
        if confidence not in kb.CONF_RANK:
            raise ValueError(f"bad confidence {confidence!r}")
        method = (method or "-").upper() if method != "-" else "-"
        # -- identity
        if location == "site":
            disc = detail if detail is not None else str(evidence)[:50]
        else:
            disc = detail or ""
        fid = finding_id(location, method, url, param, ftype, disc)
        # -- the record itself, with severity and advice from kb.py
        finding = {
            "id": fid, "type": ftype, "confidence": confidence, "location": location,
            "method": method, "url": url, "param": param, "evidence": str(evidence),
            "request": request_summary or (
                f"{method} {url}" if location == "site"
                else f"{method} {url} [{location}:{param}={clip(payload, 120)}]"),
        }
        if payload is not None:
            finding["payload"] = str(payload)
        for key, value in (("in", where), ("detail", detail), ("check", check), ("proof", proof)):
            if value:
                finding[key] = value
        kb.enrich(finding, vector=vector, severity=severity, cwe=cwe, owasp=owasp, fix=fix,
                  refs=refs, title=title)
        with self._lock:
            # -- known already? then only a surer or more serious version counts
            cur = self.items.get(fid)
            if cur is not None and self._rank(finding) <= self._rank(cur):
                return None
            finding["first_seen"] = cur.get("first_seen", now_iso()) if cur else now_iso()
            finding["last_seen"] = now_iso()
            # Persist in the same order as confidence upgrades. Otherwise an
            # earlier slow writer can silently win on journal recovery.
            # A confidence upgrade with only a note must keep the earlier
            # request and response. The note already lives in the finding.
            old_offset = cur.get("evidence_offset") if cur else None
            has_new_evidence = resp is not None or related or (proof and old_offset is None)
            if self.evidence is not None and has_new_evidence:
                finding["evidence_offset"] = self.evidence.save(
                    fid, resp, extra={"proof": proof} if proof else None, exchanges=related)
            elif old_offset is not None:
                # Offset zero is valid. It means the first line of the file.
                finding["evidence_offset"] = old_offset
            if self.live:
                self.live.write(self._export(finding))
            self.items[fid] = finding
        # -- tell the user and the listeners (outside the lock: they may be slow)
        if not self.quiet:
            where_txt = "site" if location == "site" else f"{location}:{param}"
            public = self._export(finding)
            self.printer(f"  [+] {finding['severity'].upper():8} {confidence:6} {ftype:16} "
                         f"{where_txt} @ {public['url']} - {clip(public['evidence'], 160)}")
        for fn in self.listeners:
            fn(finding)
        return finding

    @staticmethod
    def _rank(finding):
        """Order of two versions of one finding: how sure, then how serious."""
        return kb.CONF_RANK[finding["confidence"]], kb.SEV_RANK[finding["severity"]]

    def confirm(self, fid, note, proof=None):
        """Mark a finding as proven (e.g. executed in a browser): confidence
        becomes high and the updated record is appended to the live file (the
        last record for an id wins when a scan is resumed or re-read)."""
        with self._lock:
            finding = self.items.get(fid)
            if finding is None:
                return None
            finding["confirmed"] = note
            finding["confidence"] = "high"
            finding["evidence"] = f"{finding['evidence']} | CONFIRMED: {note}"
            if proof:
                finding["proof"] = {**(finding.get("proof") or {}), **proof}
            finding["last_seen"] = now_iso()
            if self.live:
                self.live.write(self._export(finding))
        if not self.quiet:
            public = self._export(finding)
            self.printer(f"  [+] CONFIRMED {finding['type']} {finding.get('param', '')} @ "
                         f"{public['url']} - {clip(public['confirmed'], 120)}")
        return finding

    def values(self, *, for_report=False):
        """All findings, the most serious first."""
        with self._lock:
            items = list(self.items.values())
        items.sort(key=lambda f: (-kb.SEV_RANK[f["severity"]],
                                  -kb.CONF_RANK[f["confidence"]], f["type"], f["url"]))
        if for_report:
            self.prepare_export(items)
        return items

    def prepare_export(self, items):
        """Replace sensitive rows in a snapshot, leaving the stored rows intact."""
        for i, item in enumerate(items):
            items[i] = self._export(item)

    def has(self, location, method, url, param, ftype):
        """Is there already a finding of this type at this injection point?"""
        with self._lock:
            return any(f["location"] == location != "site" and f["method"] == method
                       and f["url"] == url and f["param"] == param and f["type"] == ftype
                       for f in self.items.values())

    def restore(self, path):
        """Load the findings.jsonl of an interrupted run; returns how many lines.

        The rows are stored under their saved id. Building it again from the
        row would give a second, different id whenever the saved URL was masked.
        """
        count = 0
        for f in iter_jsonl(path):
            # a line of an older or damaged file that no report could use
            if not isinstance(f, dict) or not isinstance(f.get("type"), str) \
                    or f.get("severity") not in kb.SEV_RANK \
                    or f.get("confidence") not in kb.CONF_RANK:
                continue
            for key, default in (("location", "site"), ("method", "-"), ("url", ""),
                                 ("param", "-"), ("evidence", "")):
                f.setdefault(key, default)
            if not f.get("id"):
                f["id"] = finding_id(f["location"], f["method"], f["url"], f["param"], f["type"],
                                     f.get("detail") or (str(f["evidence"])[:50]
                                                         if f["location"] == "site" else ""))
            self.items[f["id"]] = f
            count += 1
        return count

    def close(self):
        """Close both files. Safe to call twice."""
        if self.live:
            self.live.close()
        if self.evidence:
            self.evidence.close()
