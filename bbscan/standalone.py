"""Shared plumbing for the modes that do not scan a web site (MCP audit, MCP
honeypot, agent test): live findings and evidence on disk, the same reports and
exit codes as a web scan, and reading answers that arrive piece by piece."""

# A run of one of these modes looks like this:
#
#   run = MiniRun(args, "mcp", "example.com")     creates the report folder
#   run.report(...)                               as often as something is found
#   return run.finish(target, "mcp", {...})       writes the reports, gives the exit code
#
# The recorded exchanges can be structured data (a tool call) instead of a real HTTP
# answer. pseudo_resp() gives them the same form, so the reports need no special case.
import json
import os
import re
import time

from . import __version__
from .findings import EvidenceStore, FindingStore
from .http import Resp
from .util import atomic_write_json, now_iso, redact_url, stamped_dir

JSON_HEADERS = {"Content-Type": "application/json"}


# -- evidence ---------------------------------------------------------------------------
def slug(text):
    """A text that is safe as a part of a folder name on every system."""
    return re.sub(r"[^A-Za-z0-9.-]+", "_", text)[:40].strip("_") or "target"


def _as_bytes(value):
    """Text and bytes as they are, anything else as JSON."""
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, default=str)
    return value.encode("utf-8", "backslashreplace")


def pseudo_resp(method, url, request_obj, response_obj, status=200, elapsed=0.0,
                req_headers=None, headers=None):
    """Evidence record for a non-HTTP (or JSON-RPC) exchange."""
    body = _as_bytes(response_obj)
    return Resp(method, url, status, "", headers or JSON_HEADERS, body, len(body), elapsed,
                req_headers=req_headers or JSON_HEADERS, req_body=_as_bytes(request_obj))


# -- connections ---------------------------------------------------------------------------
def make_session(args, purpose):
    """An HTTP session with the proxy and certificate options of the command line."""
    from .http import _requests
    rq = _requests()
    s = rq.Session()
    s.trust_env = False                 # the command line has resolved the proxy already
    if args.proxy:
        s.proxies = {"http": args.proxy, "https": args.proxy}
    s.verify = args.ca_bundle or (not args.insecure)
    if args.insecure:
        # the user chose --insecure; one warning per request helps nobody
        import urllib3
        urllib3.disable_warnings()
    s.headers["User-Agent"] = args.user_agent or \
        f"mini-scanner/{__version__} (authorized {purpose})"
    return s


def _pieces(resp):
    """The body of a running answer, piece by piece, as soon as each one arrives."""
    read1 = getattr(resp.raw, "read1", None)
    if read1 is None:                   # an older urllib3: byte by byte never waits too long
        yield from resp.iter_content(1)
        return
    while data := read1(65536, decode_content=True):
        yield data


def _lines(resp, limit):
    """The lines of a running answer. An event stream is always UTF-8."""
    waiting, total = [], 0
    for piece in _pieces(resp):
        total += len(piece)
        if total > limit:
            return
        waiting.append(piece)
        if b"\n" not in piece and b"\r" not in piece:
            continue                    # still in the middle of a line
        # A CR at the very end may be the first half of a CR LF: keep it for now.
        *lines, rest = re.split(rb"\r\n|\n|\r(?!\Z)", b"".join(waiting))
        waiting = [rest]
        for line in lines:
            yield line.decode("utf-8", "replace")
    yield b"".join(waiting).decode("utf-8", "replace").rstrip("\r")


def iter_sse(resp, limit=8 * 1024 * 1024):
    """(event, data) pairs from a text/event-stream answer, at most `limit` bytes."""
    event, data = "message", []
    for line in _lines(resp, limit):
        if not line:                    # an empty line ends the event
            if data:
                yield event, "\n".join(data)
            event, data = "message", []
            continue
        field, _, value = line.partition(":")
        value = value.removeprefix(" ")         # exactly one space belongs to the format
        if field == "data":
            data.append(value)
        elif field == "event":
            event = value.strip()
    if data:                            # the stream ended without an empty line
        yield event, "\n".join(data)


# -- one run ----------------------------------------------------------------------------------
class MiniRun:
    """The report folder, the findings and the final reports of one run."""

    def __init__(self, args, kind, name, printer=print):
        """Create the report folder and open the files for findings and evidence."""
        self.args = args
        self.printer = printer
        self.dir = args.report_dir or stamped_dir(os.path.join("reports",
                                                               f"{kind}-{slug(name)}"))
        os.makedirs(self.dir, exist_ok=True)
        self.evidence = EvidenceStore(os.path.join(self.dir, "evidence.jsonl"),
                                      max_body=int(args.evidence_max * 1024),
                                      redact=not args.log_secrets)
        self.findings = FindingStore(os.path.join(self.dir, "findings.jsonl"), self.evidence,
                                     quiet=args.quiet, printer=printer)
        self.started = now_iso()
        self.t0 = time.perf_counter()

    def banner(self, *lines):
        """The frame with the most important facts that every mode prints first."""
        for text in ("=" * 78, *(f" {line}" for line in lines), "=" * 78):
            self.printer(text)

    def report(self, ftype, confidence, evidence, url, **kw):
        """Add one finding about the whole target."""
        return self.findings.add(ftype=ftype, confidence=confidence, evidence=evidence,
                                 location="site", url=url, **kw)

    def finish(self, target, mode, extra_meta=None, stopped=None, broken=False):
        """Write all reports. Returns the exit code.

        stopped: why the run ended early (shown in the report).
        broken: nothing could be tested, so the result must not look like a clean one."""
        from . import report as reporting
        from .engine import exit_code
        a, pr = self.args, self.printer
        # -- the findings: in the chosen file and in the report folder
        out = self.findings.values(for_report=True)
        own_copy = os.path.join(self.dir, "findings.json")
        atomic_write_json(a.out, out)
        if os.path.abspath(a.out) != os.path.abspath(own_copy):
            atomic_write_json(own_copy, out)
        # -- facts about the run, and the comparison with an earlier one
        meta = {"version": __version__, "target": redact_url(target, not a.log_secrets),
                "mode": mode, "started": self.started, "finished": now_iso(),
                "elapsed_s": round(time.perf_counter() - self.t0, 2)}
        if stopped:
            meta["stopped_early"] = stopped
        meta.update(extra_meta or {})
        comparison = None
        if a.compare:
            comparison = reporting.compare_with(a.compare, out, self.dir, pr)
            meta["comparison"] = comparison and comparison["summary"]
        # -- the reports
        pr(f"\n[*] Done. {len(out)} finding(s) -> {a.out}")
        reporting.write_reports(self.dir, out, meta, comparison, a.formats, pr)
        self.findings.close()
        return exit_code(a, out, comparison, stopped, None, broken)
