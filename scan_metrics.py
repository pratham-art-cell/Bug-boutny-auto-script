"""Local reporting for mini_scanner. No network access or per-request sampling."""

import json
import re
import sys
from collections import Counter
from pathlib import Path


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def read_json(path):
    with open(path, encoding="utf-8-sig") as stream:
        return json.load(stream)


class _ReportReader:
    """Read a findings array or benchmark object in small batches."""

    chunk_size = 64 * 1024
    _space = re.compile(r"[ \t\r\n]*").match

    def __init__(self, stream):
        self.stream = stream
        self.decode = json.JSONDecoder().raw_decode
        self.buffer = ""
        self.pos = 0

    def peek(self):
        while True:
            self.pos = self._space(self.buffer, self.pos).end()
            if self.pos < len(self.buffer):
                return self.buffer[self.pos]
            self.buffer = self.stream.read(self.chunk_size)
            self.pos = 0
            if not self.buffer:
                return ""

    def expect(self, token):
        if self.peek() != token:
            raise ValueError(f"Expected {token!r} in JSON input")
        self.pos += 1

    def value(self):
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
                tail = self.buffer[self.pos:]
                more = self.stream.read(max(self.chunk_size, len(tail)))
                if not more:
                    raise
                self.buffer = tail + more
                self.pos = 0

    def _complete_batch(self):
        # Try a slice ending at the last complete object in this buffer.
        # Only the decoder can tell if the brace is inside a string or nested value.
        candidate_end = self.buffer.rfind("}", self.pos) + 1
        if not candidate_end:
            return None
        try:
            batch, decoded_end = self.decode(
                "[" + self.buffer[self.pos:candidate_end] + "]")
        except json.JSONDecodeError:
            return None
        # Exclude the opening bracket and leave any real closing bracket unread.
        self.pos += decoded_end - len("[]")
        return batch

    def rows(self):
        self.expect("[")
        if self.peek() == "]":
            self.pos += 1
            return
        last_batch_buffer = None
        while True:
            if self.peek() != "{":
                raise ValueError("Expected a JSON object in the array")
            batch = (self._complete_batch()
                     if self.buffer is not last_batch_buffer else None)
            if batch is None:
                # Avoid repeatedly attempting the same invalid batch boundary.
                last_batch_buffer = self.buffer
                yield self.value()
            else:
                last_batch_buffer = None
                yield from batch
                del batch
            if self.peek() == "]":
                self.pos += 1
                return
            self.expect(",")

    def sections(self):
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
            raise ValueError("Findings, benchmark and metrics must use different files")
        seen.append(current)


def _field(row, name):
    value = row.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Expected a nonempty string for {name!r}")
    return value


def _point(row):
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object for each point")
    return (_field(row, "location"), _field(row, "method").upper(),
            _field(row, "url"), _field(row, "param"))


def _compact_key(parts):
    # Keep one string per key. Fall back to the tuple for embedded separators
    # so even escaped NULs in JSON cannot conflate two different cases.
    key = "\0".join(parts)
    return key if key.count("\0") == len(parts) - 1 else parts


def _case(row):
    point = _point(row)
    kind = _field(row, "type")
    return _compact_key((*point, kind)), kind


class Benchmark:
    """An explicit evaluation universe. Unlisted findings have unknown truth."""

    def __init__(self, data):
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
        benchmark = cls({})
        if path is not None:
            with open(path, encoding="utf-8-sig") as stream:
                benchmark._load(_ReportReader(stream).sections(), retain_surface)
        return benchmark

    def _load(self, sections, retain_surface):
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
        groups = {}
        for index, row in enumerate(rows):
            key, kind = _case(row)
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


def _coverage(matched, total):
    return {"matched": matched, "total": total, "rate": ratio(matched, total)}


def _score(matched, labels, unlabeled):
    if not labels:
        return None, {}
    positives = tp = 0
    expected, detected = set(), set()
    for group, flagged in zip(labels, matched):
        if group is not None:
            positives += 1
            expected.add(group)
            if flagged:
                tp += 1
                detected.add(group)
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
    if not inventory:
        return None
    # Keep one state per method/URL pair, including when several inputs share it.
    endpoints = {key[1:3]: 0 for key in inventory}
    discovered = tested = 0
    # The caller has already deduplicated points by (location, method, URL, param).
    for point, outcome in zip(points, outcomes, strict=True):
        key = (point["loc"], point["method"].upper(), point["action"], point["target"])
        if key in inventory:
            discovered += 1
            endpoint = key[1:3]
            if outcome == "completed":
                tested += 1
                endpoints[endpoint] = 2
            elif not endpoints[endpoint]:
                endpoints[endpoint] = 1
    states = Counter(endpoints.values())
    return {
        "points_discovered": _coverage(discovered, len(inventory)),
        "points_tested": _coverage(tested, len(inventory)),
        "endpoints_discovered": _coverage(states[1] + states[2], len(endpoints)),
        "endpoints_tested": _coverage(states[2], len(endpoints)),
    }


def run_summary(benchmark, points, outcomes, *, requests, elapsed, cpu_seconds,
                html_pages, crawl_seconds, workers, peak_workers, login_requested,
                cookie_supplied, render_requested, max_pages):
    """Aggregate completed work without exporting URLs, parameters or credentials."""
    counts = Counter(outcomes)
    return {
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


def build_report(findings, benchmark, declared_types, run=None):
    if not isinstance(findings, list):
        raise ValueError("Expected a JSON array of findings")
    return _aggregate(findings, benchmark, declared_types, run)


def evaluate_file(path, benchmark, declared_types):
    with open(path, encoding="utf-8-sig") as stream:
        reader = _ReportReader(stream)
        report = _aggregate(reader.rows(), benchmark, declared_types, None)
        reader.finish()
        return report


def _aggregate(findings, benchmark, declared_types, run):
    by_type, by_confidence = Counter(), Counter()
    # One byte per case tracks exact matches without copying the benchmark keys.
    matched = bytearray(len(benchmark.labels))
    unlabeled = set()
    count = 0
    for count, finding in enumerate(findings, 1):
        key, kind = _case(finding)
        index = benchmark.cases.get(key)
        if index is None:
            unlabeled.add(key)
        else:
            matched[index] = 1
        by_type[kind] += 1
        by_confidence[_field(finding, "confidence")] += 1
    unique = len(unlabeled) + matched.count(1)
    scores, classes = _score(matched, benchmark.labels, len(unlabeled))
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
                     "by_type": dict(by_type), "by_confidence": dict(by_confidence)},
        "accuracy": scores, "positive_class_coverage": classes,
        "declared_types": sorted(set(declared_types)),
        "reviewed_auth": auth,
        "run": run,
        "limitations": [
            "Confidence is not confirmation. Review individual reports.",
            "Review authorization, IDOR, business rules and multi-step chains manually.",
        ],
    }


def _number(value):
    return f"{value:.2f}" if value is not None else "N/A"


def _percent(value):
    return f"{value:.2%}" if value is not None else "N/A"


def _fraction(coverage):
    if not coverage:
        return "N/A"
    return f"{coverage['matched']}/{coverage['total']} ({_percent(coverage['rate'])})"


def _counts(counts):
    return ", ".join(f"{name}={n}" for name, n in sorted(counts.items())) or "none"


def print_report(report):
    f = report["findings"]
    print("\nSCAN METRICS")
    print(f" Findings    {f['count']} ({_counts(f['by_confidence'])}), "
          f"{f['unique_cases']} distinct cases")
    print(f" Types       {len(report['declared_types'])} declared labels, "
          f"{len(f['by_type'])} observed ({_counts(f['by_type'])})")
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
    else:
        print(" Run         Surface and performance N/A in a findings-only file")
    auth = report["reviewed_auth"]
    if auth:
        print(f" Auth        Reviewed {_fraction(auth['verified'])} | "
              f"{auth['passed']} passed, {auth['failed']} failed, {auth['unknown']} unknown")
    else:
        print(" Auth        Coverage N/A without reviewed checks")
    for note in report["limitations"]:
        print(f" {note}")


def emit_report(report, path):
    print_report(report)
    if path:
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
        print(f" Metrics saved to {path}")
