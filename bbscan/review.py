"""Offline review of saved records (``--mcp-file``, ``--agent-log``): which tools can an
agent use, were risky calls approved, and has the tool list changed since it was approved?
No connection is opened and no tool is called."""

# The input files come from the user, but their contents come from a tool server. They are
# checked strictly: a wrong type or a repeated field is an error and never guessed at,
# because a misread approval would hide a real problem.
#
#   _tools(), _calls()    read and check the two input files
#   review_inventory()    the review itself, on data in memory
#   review_files()        the --mcp-file mode: files, comparison, reports, exit code
import json
from collections import Counter
from pathlib import Path

from . import __version__, kb
from .findings import FindingStore
from .mcp_tools import classify_tool, fingerprint_tool, judge_text, judge_tool, tool_texts
from .report import REPORT_FILES, compare_with, write_reports
from .util import atomic_write_json, holds_scan, now_iso, unique_json_object

REVIEW_MODE = "Offline metadata and approval review"


# -- reading the input -----------------------------------------------------------------
def _read_json(path):
    """A JSON file, also when PowerShell added a byte order mark."""
    with open(path, encoding="utf-8-sig") as stream:
        return json.load(stream, object_pairs_hook=unique_json_object)


def _tools(data):
    """Accept a plain list or a complete response that wraps the same list."""
    if isinstance(data, dict):
        data = data.get("result", data)
    if isinstance(data, dict):
        if data.get("nextCursor"):
            raise ValueError("Tool list is incomplete. Supply a combined inventory.")
        data = data.get("tools")
    if not isinstance(data, list):
        raise ValueError("Expected an array of tools or a tools/list result")
    seen = set()
    for tool in data:
        # -- a name that is used once
        name = tool.get("name") if isinstance(tool, dict) else None
        if not isinstance(name, str) or not name.strip() or name in seen:
            raise ValueError("Every tool needs a unique nonempty name")
        seen.add(name)
        # -- the right type in every field that is used below
        for field in ("annotations", "inputSchema"):
            if not isinstance(tool.get(field, {}), dict):
                raise ValueError(f"Invalid {field} in tool metadata")
        for key in ("destructiveHint", "readOnlyHint"):
            if key in tool.get("annotations", {}) and type(tool["annotations"][key]) is not bool:
                raise ValueError(f"Expected a boolean for {key}")
        for field in ("description", "title"):
            if field in tool and not isinstance(tool[field], str):
                raise ValueError(f"Invalid tool {field}")
        props = tool.get("inputSchema", {}).get("properties", {})
        if not isinstance(props, dict):
            raise ValueError("Invalid input schema properties")
        if any(isinstance(spec, dict) and not isinstance(spec.get("description", ""), str)
               for spec in props.values()):
            raise ValueError("Tool descriptions must be strings")
        yield tool


def _calls(path):
    """Read one decision per line. Never copy the arguments or results to a report."""
    # Reject conflicting approval fields instead of trusting the last one.
    decoder = json.JSONDecoder(object_pairs_hook=unique_json_object)
    with open(path, encoding="utf-8-sig") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = decoder.decode(line)
            except ValueError as exc:
                raise ValueError(f"Invalid JSON in agent log at line {line_no}") from exc
            name = event.get("tool") if isinstance(event, dict) else None
            if not isinstance(name, str) or not name.strip() or type(event.get("approved")) is not bool:
                raise ValueError(f"Expected a tool and boolean approved at line {line_no}")
            yield name, event["approved"]


# -- the review ------------------------------------------------------------------------
def review_inventory(inventory, log=None, baseline=None):
    """Describe the declared tools first, then check the recorded decisions.

    Metadata describes a possible capability. A recorded call is a separate
    observation, so it receives its own finding and approval check.
    """
    findings = FindingStore(quiet=True)
    sensitive = set()                   # tools whose calls need an approval
    hashes = {}                         # name -> fingerprint of the definition

    def record(kind, name, severity, title, reason, tag):
        """Add one finding about a tool."""
        findings.add(ftype=kind, url="urn:local:mcp", param=name, location="tool",
                     title=title, confidence="medium", severity=severity,
                     evidence=reason, detail=tag)

    # -- what each tool can do, and whether its texts are honest
    for tool in _tools(inventory):
        name = tool["name"]
        hashes[name] = fingerprint_tool(tool)
        risk = judge_tool(tool)
        abilities = {item[0] for item in classify_tool(tool)}
        annotations = tool.get("annotations", {})
        destructive = annotations.get("destructiveHint") is True
        read_only = annotations.get("readOnlyHint") is True
        writes = destructive or bool(risk and risk["writes"])
        if destructive or risk:
            severity = risk["severity"] if risk else "medium"
            if destructive or (writes and read_only):
                severity = "high"
            purpose = f"The inventory marks {name} as destructive." if destructive else (
                f"The name or description of {name} suggests {', '.join(sorted(abilities))}.")
            if writes and read_only:
                purpose += " This conflicts with its read-only hint."
            record("mcp-risky-tool", name, severity, "Review tool permissions", purpose,
                   "permissions")
        if writes or "secrets" in abilities:
            sensitive.add(name)
        for where, text in tool_texts(tool):
            for signal, _, _, severity in judge_text(text):
                record("mcp-tool-poisoning", name, severity or "medium",
                       "Review tool metadata", f"{name} has a {where} flagged for {signal}.",
                       f"{where}/{signal}")

    # -- changes since the approved inventory
    if baseline is not None:
        approved = baseline.get("tools") if isinstance(baseline, dict) else None
        if not isinstance(approved, dict):
            approved = {t["name"]: fingerprint_tool(t) for t in _tools(baseline)}
        if any(not isinstance(v, str) for v in approved.values()):
            raise ValueError("Expected tool fingerprints or a saved tool list")
        for name in sorted(hashes.keys() | approved.keys()):
            if hashes.get(name) == approved.get(name):
                continue
            change = "added" if name not in approved else "removed" if name not in hashes else "changed"
            record("mcp-rug-pull", name, "low" if change == "removed" else "medium",
                   "Tool inventory changed", f"{name} was {change} since approval.", change)

    # -- the recorded calls
    # A busy tool may appear on thousands of lines. Count repeated reasons
    # together so the report stays readable and never stores the arguments.
    alerts = Counter()
    total = 0
    if log:
        for name, approved in _calls(log):
            total += 1
            if name not in hashes:
                alerts[name, "the tool is missing from the inventory"] += 1
            elif name in sensitive and not approved:
                alerts[name, "the log shows no approval"] += 1
    for (name, reason), count in alerts.items():
        record("agent-tool-misuse", name, "high", "Review recorded tool calls",
               f"Review {count} {'call' if count == 1 else 'calls'} to {name} because {reason}.", reason)
    return findings.values(), {"tools_reviewed": len(hashes), "calls_reviewed": total,
                               "approval_log_supplied": log is not None}


# -- the --mcp-file mode -----------------------------------------------------------------
def review_files(args):
    """Review the files named on the command line. Returns the exit code.

    Writes only to an explicitly selected folder; the default scan output is left alone."""
    started = now_iso()
    baseline = _read_json(args.mcp_baseline) if args.mcp_baseline else None
    if args.mcp_baseline and baseline is None:
        raise ValueError("The supplied MCP baseline cannot be null")
    findings, stats = review_inventory(_read_json(args.mcp_file), args.agent_log, baseline)
    directory = Path(args.report_dir) if args.report_dir else None
    # -- the comparison with an earlier review
    if args.fail_on_new and not (args.compare and args.fail_on):
        raise ValueError("--fail-on-new requires --compare and --fail-on")
    if args.compare == "last" and not directory:
        raise ValueError("--compare last requires --report-dir")
    comparison = compare_with(args.compare, findings, directory) if args.compare else None
    if args.compare and comparison is None:
        raise ValueError("Could not load the comparison baseline")
    # -- the reports, but never over an input file or over another report
    if directory:
        inputs = {Path(p).resolve() for p in (args.mcp_file, args.agent_log, args.mcp_baseline,
                                              args.compare) if p}
        for filename in ("findings.json", *REPORT_FILES):
            if (directory / filename).resolve() in inputs:
                raise ValueError("Report output would overwrite an input file")
        if holds_scan(directory) or directory.resolve() in inputs:
            raise ValueError("Choose a separate output folder for the offline review")
        # Allow updating an earlier offline review, but never replace the only
        # copy of a saved web report or an unrelated findings file.
        if (directory / "findings.json").exists() or (directory / "scan.json").exists():
            previous = _read_json(directory / "scan.json") if (directory / "scan.json").is_file() else {}
            if not isinstance(previous, dict) or previous.get("mode") != REVIEW_MODE:
                raise ValueError("Choose a separate output folder for the offline review")
        meta = dict(stats, target="saved MCP inventory", mode=REVIEW_MODE,
                    version=__version__, started=started, finished=now_iso())
        atomic_write_json(directory / "findings.json", findings)
        write_reports(directory, findings, meta, comparison, args.formats)
    # -- the summary on the screen, and the exit code for --fail-on
    print(f"Reviewed {stats['tools_reviewed']} tools and {stats['calls_reviewed']} recorded calls. "
          f"{len(findings)} findings.")
    if not args.quiet:
        for f in findings:
            print(f"{f['severity'].upper():8} {ascii(f['evidence'])[1:-1]}")
    pool = comparison["new"] if args.fail_on_new and comparison else findings
    if args.fail_on and any(kb.SEV_RANK[f["severity"]] >= kb.SEV_RANK[args.fail_on] for f in pool):
        return 1
    return 0
