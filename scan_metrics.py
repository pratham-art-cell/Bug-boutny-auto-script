"""Counts and rates for one scan: how much was tested, and how right was the result?

Used by mini_scanner after every scan, and for saved files with ``--evaluate``. Nothing here
opens a network connection. METRICS.md explains every number.
"""

# Parts of this file:
#
#   _ReportReader     reads a large JSON file piece by piece, so memory stays small
#   Benchmark         the reviewed answers: which cases are real holes, which are not
#   run_summary()     the numbers of a running scan (points, requests, time, memory)
#   build_report()    findings + benchmark + run = one report (a plain dict)
#   print_report()    the report as text, emit_report() also saves it as JSON

import json
import re
import sys
from collections import Counter
from operator import itemgetter
from pathlib import Path


# Rates are fractions from 0 to 1. Formatting them as percentages happens
# only when printing, so a file keeps the original precision.
def ratio(numerator, denominator):
    """No examples means the rate is unknown. A measured zero is different."""
    return numerator / denominator if denominator else None


def read_json(path):
    """Load a small JSON file completely."""
    with open(path, encoding="utf-8-sig") as stream:
        return json.load(stream)


# -- reading large files ------------------------------------------------------------------
class _ReportReader:
    """Read a findings array or benchmark object in small batches.

    `buffer` holds the part of the file that is being read, `pos` the place in it."""

    chunk_size = 64 * 1024
    _space = re.compile(r"[^ \t\r\n]").search

    def __init__(self, stream, *, object_pairs_hook=None):
        """Prepare to read `stream` piece by piece: `buffer` holds the text that was read, `pos` is
        the place in it."""
        self.stream = stream
        self.decode = json.JSONDecoder(object_pairs_hook=object_pairs_hook).raw_decode
        self.buffer = ""
        self.pos = 0
        self.try_batch = True

    def peek(self):
        """The next character that is not a space, without taking it ("" at the end)."""
        while True:
            found = self._space(self.buffer, self.pos)
            if found:
                self.pos = found.start()
                return self.buffer[self.pos]
            self.buffer = self.stream.read(self.chunk_size)
            self.pos = 0
            self.try_batch = True
            if not self.buffer:
                return ""

    def expect(self, token):
        """Take the next character, which has to be `token`."""
        if self.peek() != token:
            raise ValueError(f"Expected {token!r} in JSON input")
        self.pos += 1

    def value(self):
        """The next complete JSON value, whatever its size."""
        # Leave escaping, Unicode and nested structures to the standard decoder.
        # Grow geometrically if an individual record exceeds the read buffer.
        while True:
            try:
                value, self.pos = self.decode(self.buffer, self.pos)
                return value
            except json.JSONDecodeError as error:
                # A short literal or Unicode escape may straddle the boundary.
                # An error further back can only be an incomplete string or bad input.
                if error.pos + 8 < len(self.buffer) and not error.msg.startswith("Unterminated string"):
                    raise
                more = self.stream.read(max(self.chunk_size, len(self.buffer) - self.pos))
                if not more:
                    raise
            # Leave the exception handler before retrying. The decoder's exception
            # holds a reference to the old buffer, which can be several MiB.
            self.buffer = self.buffer[self.pos:] + more
            del more
            self.pos = 0
            self.try_batch = True

    def _complete_batch(self):
        """All complete objects of the buffer at once (much faster than one by one), or
        None when they cannot be separated that way."""
        # Try a slice ending at the last complete object in this buffer.
        # Only the decoder can tell if the brace is inside a string or nested value.
        candidate_end = self.buffer.rfind("}", self.pos) + 1
        if not candidate_end:
            return None
        try:
            # Join once so large batches don't need an intermediate copy.
            batch, decoded_end = self.decode(
                "".join(("[", self.buffer[self.pos:candidate_end], "]")))
        except json.JSONDecodeError:
            return None
        # Exclude the opening bracket and leave any real closing bracket unread.
        self.pos += decoded_end - len("[]")
        return batch

    def rows(self):
        """Every object of a JSON array, one after the other."""
        self.expect("[")
        if self.peek() == "]":
            self.pos += 1
            return
        while True:
            if self.peek() != "{":
                raise ValueError("Expected a JSON object in the array")
            batch = self._complete_batch() if self.try_batch else None
            if batch is None:
                # Skip another speculative decode until the next read. A flag
                # avoids keeping a previous, potentially oversized buffer alive.
                self.try_batch = False
                yield self.value()
            else:
                yield from batch
                del batch
            if self.peek() == "]":
                self.pos += 1
                return
            self.expect(",")

    def sections(self):
        """(name, rows) for every section of a benchmark file."""
        self.expect("{")
        if self.peek() != "}":
            seen = set()
            while True:
                name = self.value()
                if not isinstance(name, str) or name in seen:
                    raise ValueError("Expected a unique benchmark section name")
                seen.add(name)
                self.expect(":")
                self.peek()
                yield name, self.value() if name == "auth" else self.rows()
                if self.peek() == "}":
                    break
                self.expect(",")
                if self.peek() != '"':
                    raise ValueError("Expected a benchmark section after the comma")
        self.pos += 1
        self.finish()

    def finish(self):
        """Nothing may follow the document: two joined files would be read by half."""
        if self.peek():
            raise ValueError("Unexpected content after the JSON document")


def check_paths(*paths):
    """Keep benchmark, findings and metric files distinct, including existing aliases."""
    seen = []
    for path in paths:
        if path is None:
            continue
        current = Path(path).resolve()
        if current.is_dir():
            raise ValueError(f"Expected a file path, got directory {path}")
        if current in seen or (current.exists() and any(
                other.exists() and current.samefile(other) for other in seen)):
            raise ValueError(f"Input and output paths must be distinct. Duplicate file {current}")
        seen.append(current)


# -- cases and points --------------------------------------------------------------------
def _field(row, name):
    """A required text of a row, or an error that names the field."""
    value = row.get(name)
    # Only test for blank text. Whitespace is significant in exact case keys.
    if not isinstance(value, str) or not value or value.isspace():
        raise ValueError(f"Expected a nonempty string for {name!r}")
    return value


def _point(row):
    """(location, METHOD, url, parameter): what identifies one input of the application."""
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object for each point")
    return (_field(row, "location"), _field(row, "method").upper(),
            _field(row, "url"), _field(row, "param"))


def _compact_key(parts):
    """The parts as one text, which needs less memory than a tuple."""
    # Keep one string per key. Fall back to the tuple for embedded separators
    # so even escaped NULs in JSON cannot conflate two different cases.
    key = "\0".join(parts)
    return key if key.count("\0") == len(parts) - 1 else parts


_CASE_NAMES = ("location", "method", "url", "param", "type", "confidence")
_LABEL_VALUES = itemgetter(*_CASE_NAMES[:-1])
_PREDICTION_VALUES = itemgetter(*_CASE_NAMES)


def _case(row, prediction=False):
    """(key, type, confidence) of a row. Only predictions need a confidence.

    All fields are read together, because this runs for every row of a large file."""
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object for each case")
    try:
        if prediction:
            values = _PREDICTION_VALUES(row)
            location, method, url, param, kind, confidence = values
        else:
            values = _LABEL_VALUES(row)
            location, method, url, param, kind = values
            confidence = None
        # str.isspace rejects non-strings too. Only repeat individual lookups
        # when a bad record needs a field-specific error message.
        if not all(values) or any(map(str.isspace, values)):
            raise ValueError("Blank case field")
    except (KeyError, TypeError, ValueError):
        for name in (_CASE_NAMES if prediction else _CASE_NAMES[:-1]):
            _field(row, name)
        raise
    key = _compact_key((location, method.upper(), url, param, kind))
    return key, kind, confidence


class Benchmark:
    """The reviewed answers. A finding that is not listed is neither right nor wrong.

    cases: key -> index into labels; labels: a (type, cwe, owasp) group for a real hole,
    None for a safe case; surface: the known inputs; auth: checks done by hand."""

    def __init__(self, data):
        """Check the shape of the answer key and load its three parts."""
        if not isinstance(data, dict) or data.keys() - {"cases", "surface", "auth"}:
            raise ValueError("Expected a benchmark object with cases, surface or auth")
        for name in ("cases", "surface"):
            if not isinstance(data.get(name, []), list):
                raise ValueError(f"{name} must be a JSON array")

        self.cases = {}
        self.labels = []
        self.surface = set()
        self.auth = {}
        self._load(data.items(), retain_surface=True)

    @classmethod
    def from_file(cls, path, *, retain_surface=True):
        """Read a benchmark file; without a path the benchmark is empty."""
        benchmark = cls({})
        if path is not None:
            from bbscan.util import unique_json_object

            # Duplicate labels could silently reverse the expected answer.
            with open(path, encoding="utf-8-sig") as stream:
                reader = _ReportReader(stream, object_pairs_hook=unique_json_object)
                benchmark._load(reader.sections(), retain_surface)
        return benchmark

    def _load(self, sections, retain_surface):
        """Check and keep the sections of a benchmark."""
        for name, rows in sections:
            if name == "cases":
                self._load_cases(rows)
            elif name == "surface":
                # An offline report still validates inventory uniqueness.
                # It has no run observations to match against the inventory.
                inventory = self.surface if retain_surface else set()
                for row in rows:
                    key = _point(row)
                    if not retain_surface:
                        key = _compact_key(key)
                    if key in inventory:
                        raise ValueError("Duplicate point in the surface inventory")
                    inventory.add(key)
                del inventory
            elif name == "auth":
                if not isinstance(rows, dict) or any(
                    value is not None and type(value) is not bool for value in rows.values()
                ):
                    raise ValueError("auth must map check names to true, false or null")
                self.auth = rows
            else:
                raise ValueError(f"Unknown benchmark section {name!r}")

    def _load_cases(self, rows):
        """Check and keep the cases. Equal groups share one object to save memory."""
        groups = {}
        for index, row in enumerate(rows):
            key, kind, _ = _case(row)
            if self.cases.setdefault(key, index) != index:
                raise ValueError(f"Duplicate benchmark case at index {index}")
            if type(row.get("vulnerable")) is not bool:
                raise ValueError(f"cases[{index}].vulnerable must be true or false")
            cwe = _field(row, "cwe") if "cwe" in row else None
            owasp = _field(row, "owasp") if "owasp" in row else None
            if row["vulnerable"]:
                group = (kind, cwe, owasp)
                self.labels.append(groups.setdefault(group, group))
            else:
                self.labels.append(None)


# -- numbers -----------------------------------------------------------------------------
def _coverage(matched, total):
    """How many of how many, and the rate."""
    return {"matched": matched, "total": total, "rate": ratio(matched, total)}


def _score(matched, labels, unlabeled):
    """(accuracy numbers, coverage by class). Only reviewed cases are counted.

    matched: one byte for each case, 1 = the scanner reported it."""
    if len(matched) != len(labels):
        raise ValueError("Expected one match flag per benchmark label")
    if not labels:
        return None, {}
    positives = tp = 0
    expected, detected = set(), set()
    for group, flagged in zip(labels, matched, strict=True):
        if group is not None:
            positives += 1
            expected.add(group)
            if flagged:
                tp += 1
                detected.add(group)
    # Every matched case is either a true positive or a false positive.
    # Unlisted observations are counted separately and cannot change either.
    fp = matched.count(1) - tp
    fn = positives - tp
    tn = len(labels) - positives - fp
    scores = {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "unlabeled_predictions": unlabeled,
    }
    classes = {}
    for index, name in enumerate(("type", "cwe", "owasp")):
        total = len({g[index] for g in expected if g[index] is not None})
        if total:
            hits = len({g[index] for g in detected if g[index] is not None})
            classes[name] = _coverage(hits, total)
    return scores, classes


def peak_rss_mib():
    """Process lifetime peak working set, excluding child processes."""
    try:
        if sys.platform == "win32":
            import ctypes as ct
            from ctypes import wintypes as wt

            class MemoryCounters(ct.Structure):
                """The structure that Windows fills with the memory numbers of a process."""
                _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD),
                            ("PeakWorkingSetSize", ct.c_size_t), ("WorkingSetSize", ct.c_size_t),
                            ("quota_and_pagefile", ct.c_size_t * 6)]

            kernel = ct.WinDLL("kernel32")
            kernel.GetCurrentProcess.restype = wt.HANDLE
            query = kernel.K32GetProcessMemoryInfo
            query.argtypes = (wt.HANDLE, ct.POINTER(MemoryCounters), wt.DWORD)
            query.restype = wt.BOOL
            counters = MemoryCounters()
            if query(kernel.GetCurrentProcess(), ct.byref(counters), ct.sizeof(counters)):
                return counters.PeakWorkingSetSize / (1024 ** 2)
        elif sys.platform in ("linux", "darwin"):
            import resource
            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return peak / (1024 ** 2 if sys.platform == "darwin" else 1024)
    except (ImportError, AttributeError, OSError):
        pass
    return None


def _inventory_coverage(inventory, points, outcomes):
    """How much of the known surface was found and tested, for inputs and for pages."""
    if not inventory:
        return None
    # A point may be observed repeatedly or with different method casing.
    # Remember the strongest outcome for each reference key, without mutating
    # the benchmark. 0 = unseen, 1 = discovered, 2 = completed.
    point_states = dict.fromkeys(inventory, 0)
    for point, outcome in zip(points, outcomes, strict=True):
        key = (point["loc"], point["method"].upper(), point["action"], point["target"])
        if key in point_states:
            if outcome == "completed":
                point_states[key] = 2
            elif not point_states[key]:
                point_states[key] = 1

    # One completed input is enough to count its endpoint as tested.
    endpoints = {}
    for key, state in point_states.items():
        endpoint = key[1:3]
        if state > endpoints.get(endpoint, -1):
            endpoints[endpoint] = state
    point_counts = Counter(point_states.values())
    endpoint_counts = Counter(endpoints.values())
    return {
        "points_discovered": _coverage(len(inventory) - point_counts[0], len(inventory)),
        "points_tested": _coverage(point_counts[2], len(inventory)),
        "endpoints_discovered": _coverage(len(endpoints) - endpoint_counts[0], len(endpoints)),
        "endpoints_tested": _coverage(endpoint_counts[2], len(endpoints)),
    }


def run_summary(benchmark, points, outcomes, *, requests, elapsed, cpu_seconds,
                html_pages, crawl_seconds, workers, peak_workers, login_requested,
                cookie_supplied, render_requested, max_pages, extra=None):
    """The numbers of one scan. Contains no addresses, parameters or credentials."""
    counts = Counter(outcomes)
    summary = {
        "points_discovered": len(points),
        "points_by_location": dict(Counter(p["loc"] for p in points)),
        "points_completed": counts["completed"],
        "points_no_baseline": counts["no_baseline"],
        "points_failed": counts["failed"],
        "inventory": _inventory_coverage(benchmark.surface, points, outcomes),
        "login_requested": login_requested, "cookie_supplied": cookie_supplied,
        "render_requested": render_requested, "crawl_cap": max_pages,
        "request_attempts": requests, "elapsed_seconds": elapsed,
        "requests_per_second": ratio(requests, elapsed),
        "html_pages": html_pages, "crawl_seconds": crawl_seconds,
        "html_pages_per_minute": ratio(html_pages * 60, crawl_seconds),
        "cpu_seconds": cpu_seconds, "peak_rss_mib": peak_rss_mib(),
        "workers_configured": workers, "peak_active_workers": peak_workers,
    }
    if extra:
        summary.update(extra)
    return summary


# -- the report --------------------------------------------------------------------------
def build_report(findings, benchmark, declared_types, run=None):
    """The report for findings that are already in memory."""
    if not isinstance(findings, list):
        raise ValueError("Expected a JSON array of findings")
    return _aggregate(findings, benchmark, declared_types, run)


def iter_findings(path):
    """Read the saved array incrementally, including a trailing-data check."""
    from bbscan.util import unique_json_object

    with open(path, encoding="utf-8-sig") as stream:
        # Ambiguous fields such as two severity or type values must not silently
        # change a result when comparing, exporting or scoring the same file.
        reader = _ReportReader(stream, object_pairs_hook=unique_json_object)
        for row in reader.rows():
            if not isinstance(row, dict):
                raise ValueError("Expected an object for every finding")
            yield row
        reader.finish()


def evaluate_file(path, benchmark, declared_types):
    """The report for a saved findings file, read piece by piece (--evaluate)."""
    return _aggregate(iter_findings(path), benchmark, declared_types, None)


def _aggregate(findings, benchmark, declared_types, run):
    """Go through the findings once and put all parts of the report together."""
    by_type, by_confidence = {}, {}
    # One byte per case tracks exact matches without copying the benchmark keys.
    matched = bytearray(len(benchmark.labels))
    unlabeled = set()
    for finding in findings:
        key, kind, confidence = _case(finding, prediction=True)
        # More than one row can describe a single case. Setting the same byte
        # twice keeps the row count accurate without counting two successes.
        index = benchmark.cases.get(key)
        if index is None:
            unlabeled.add(key)
        else:
            matched[index] = 1
        by_type[kind] = by_type.get(kind, 0) + 1
        by_confidence[confidence] = by_confidence.get(confidence, 0) + 1
    # Each accepted row contributes to exactly one type. Summing those small
    # counters avoids keeping a separate running index over the input stream.
    count = sum(by_type.values())
    scores, classes = _score(matched, benchmark.labels, len(unlabeled))
    unique = len(unlabeled)
    if scores:
        unique += scores["tp"] + scores["fp"]
    auth = None
    if benchmark.auth:
        counts = Counter(benchmark.auth.values())
        auth = {"checks": benchmark.auth, "passed": counts[True], "failed": counts[False],
                "unknown": counts[None],
                "verified": _coverage(counts[True] + counts[False], len(benchmark.auth))}
    if run is not None:
        requests = run["request_attempts"]
        run = dict(run, requests_per_finding=ratio(requests, count),
                   requests_per_confirmed_case=ratio(requests, scores["tp"]) if scores else None)
    return {
        "findings": {"count": count, "unique_cases": unique,
                     "by_type": by_type, "by_confidence": by_confidence},
        "accuracy": scores, "positive_class_coverage": classes,
        "declared_types": sorted(set(declared_types)),
        "reviewed_auth": auth,
        "run": run,
        "limitations": [
            "Confidence is not confirmation. Review individual reports.",
            "Review authorization, IDOR, business rules and multi-step chains manually.",
        ],
    }


# -- printing ----------------------------------------------------------------------------
def _number(value):
    """Two decimals, "N/A" for an unknown value."""
    return f"{value:.2f}" if value is not None else "N/A"


def _percent(value):
    """A rate as a percentage."""
    return f"{value:.2%}" if value is not None else "N/A"


def _fraction(coverage):
    """matched/total and the percentage."""
    if not coverage:
        return "N/A"
    return f"{coverage['matched']}/{coverage['total']} ({_percent(coverage['rate'])})"


def _counts(counts):
    """"high=2, low=1" from a dict of counters."""
    return ", ".join(f"{name}={n}" for name, n in sorted(counts.items())) or "none"


def print_report(report):
    """Print the report. Every line starts with the topic, so that it can be searched."""
    # -- findings
    f = report["findings"]
    print("\nSCAN METRICS")
    print(f" Findings    {f['count']} ({_counts(f['by_confidence'])}), "
          f"{f['unique_cases']} distinct cases")
    print(f" Types       {len(report['declared_types'])} declared labels, "
          f"{len(f['by_type'])} observed ({_counts(f['by_type'])})")
    # -- accuracy, when a benchmark was given
    scores = report["accuracy"]
    if scores:
        print(f" Labeled     TP={scores['tp']} FP={scores['fp']} TN={scores['tn']} FN={scores['fn']}"
              f" | {scores['unlabeled_predictions']} unlabeled predictions excluded")
        print(f" Accuracy    Precision {_percent(scores['precision'])} | "
              f"Recall {_percent(scores['recall'])} | F1 {_percent(scores['f1'])} | "
              f"FPR {_percent(scores['false_positive_rate'])}")
        for name, coverage in report["positive_class_coverage"].items():
            print(f" Classes     {name.upper()} with a true positive {_fraction(coverage)}")
    else:
        print(" Accuracy    Precision, recall, F1 and FPR N/A without labeled cases")
    # -- the scan itself, missing for a saved findings file
    r = report["run"]
    if r is not None:
        print(f" Points      {r['points_discovered']} discovered ({_counts(r['points_by_location'])}), "
              f"{r['points_completed']} completed, {r['points_no_baseline']} no baseline, "
              f"{r['points_failed']} failed")
        inventory = r["inventory"]
        if inventory:
            for unit in ("points", "endpoints"):
                print(f" Inventory   {unit} discovered {_fraction(inventory[unit + '_discovered'])} | "
                      f"tested {_fraction(inventory[unit + '_tested'])}")
        else:
            print(" Inventory   Coverage N/A without a reference inventory")
        print(f" Options     Login requested={r['login_requested']}, cookie supplied={r['cookie_supplied']}, "
              f"render requested={r['render_requested']}, crawl cap={r['crawl_cap']}")
        print(f" Performance {r['request_attempts']} HTTP attempts in {_number(r['elapsed_seconds'])}s "
              f"({_number(r['requests_per_second'])}/s), {r['html_pages']} HTML pages "
              f"({_number(r['html_pages_per_minute'])}/min during crawl)")
        print(f" Efficiency  HTTP attempts per finding {_number(r['requests_per_finding'])} | "
              f"per labeled TP {_number(r['requests_per_confirmed_case'])}")
        print(f" Resources   CPU {_number(r['cpu_seconds'])}s, peak RAM {_number(r['peak_rss_mib'])} MiB, "
              f"peak workers {r['peak_active_workers']}/{r['workers_configured']}")
        if "refused_requests" in r:
            print(f" Safety      {r['refused_requests']} request(s) refused (scope / do-not-touch / "
                  f"safe mode), {r.get('request_errors', 0)} error(s), "
                  f"blocked={r.get('blocked')}, re-logins={r.get('relogins', 0)}")
        if r.get("stopped_early"):
            print(f" Stopped     early: {r['stopped_early']} "
                  f"({r.get('points_not_tested', 0)} point(s) not tested)")
    else:
        print(" Run         Surface and performance N/A in a findings-only file")
    # -- checks that somebody did by hand
    auth = report["reviewed_auth"]
    if auth:
        print(f" Auth        Reviewed {_fraction(auth['verified'])} | "
              f"{auth['passed']} passed, {auth['failed']} failed, {auth['unknown']} unknown")
    else:
        print(" Auth        Coverage N/A without reviewed checks")
    for note in report["limitations"]:
        print(f" {note}")


def emit_report(report, path):
    """Print the report and save it as JSON. If writing fails, an older file stays intact."""
    print_report(report)
    if path:
        from bbscan.util import atomic_text_stream
        with atomic_text_stream(path) as stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
        print(f" Metrics saved to {path}")
