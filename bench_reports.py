"""Measure memory and time of the report writers, without any network.

    python bench_reports.py

The findings are made up. After each measurement the written files are read back: a fast
writer that loses a finding is no improvement.
"""

# Three measurements, one after the other:
#
#   benchmark()             write report.md and report.sarif from findings in memory
#   benchmark_rebuild()     the same from a saved findings.json (--report-only)
#   benchmark_comparison()  compare two scans with many changes
#
# The input is built before the clock starts, so only the writing is measured.
import gc
import json
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

from bbscan import kb, report
from bbscan.findings import EvidenceStore
from bbscan.http import Resp


def benchmark(directory, count=800):
    """Write `count` findings, each with a recorded response of 16 KiB."""
    # -- the made-up findings and their evidence file
    path = directory / "evidence.jsonl"
    store = EvidenceStore(path)
    findings = []
    try:
        for i in range(count):
            f: dict[str, Any] = {"type": "fixture", "id": str(i), "url": "fixture:one",
                                 "location": "site", "method": "GET", "param": "-",
                                 "confidence": "medium", "evidence": "Sample"}
            kb.enrich(f, severity="low", fix="Review settings")
            resp = Resp("GET", "fixture:one", 200, "OK", {"Content-Type": "text/plain"},
                        b"X" * 16384, 16384, 0.1)
            f["evidence_offset"] = store.save(str(i), resp)
            findings.append(f)
    finally:
        store.close()
    print(f"{count} findings, 16 KiB per response. Peak traced allocations during writing only.")
    for kind in ("md", "sarif"):
        # -- write one report and measure it
        output = directory / f"report.{kind}"
        gc.collect()
        tracemalloc.start()
        try:
            start = time.perf_counter()
            # Only Markdown reads the recorded exchanges from disk.
            meta = {"target": "fixture:one"}
            if kind == "sarif":
                report.write_sarif(output, findings, meta)
            else:
                report.write_markdown(output, findings, meta, None, path)
            elapsed = time.perf_counter() - start
            peak = tracemalloc.get_traced_memory()[1] / 1024 ** 2
        finally:
            tracemalloc.stop()
        # -- is every finding in the file?
        with output.open(encoding="utf-8") as stream:
            if kind == "sarif":
                results = json.load(stream)["runs"][0]["results"]
                ids = [r["partialFingerprints"]["findingId/v1"] for r in results]
                if ids != [f["id"] for f in findings]:
                    raise ValueError("Incorrect SARIF finding IDs")
            else:
                size = report.MAX_MD_BODY
                if sum(line.count("X" * size) for line in stream) != count:
                    raise ValueError(f"Incorrect {kind} evidence count")
        print(f"{kind:5} {peak:.2f} MiB, {elapsed:.3f} s")


def _measure(operation):
    """Time untraced runs after warming the cache. Measure allocations separately."""
    operation()
    times = []
    for _ in range(3):
        gc.collect()
        start = time.perf_counter()
        operation()
        times.append(time.perf_counter() - start)
    gc.collect()
    tracemalloc.start()
    try:
        operation()
        peak = tracemalloc.get_traced_memory()[1] / 1024 ** 2
    finally:
        tracemalloc.stop()
    return peak, statistics.median(times)


def benchmark_rebuild(directory, count=1600):
    """Include reading and sorting a saved file with large, unused proof fields."""
    # -- a saved scan; the "proof" fields are read but not needed for the reports
    source = directory / "findings.json"
    with source.open("w", encoding="utf-8") as stream:
        stream.write("[")
        for i in range(count):
            if i:
                stream.write(",")
            json.dump({"type": "fixture", "id": str(i), "url": "fixture:one", "location": "site",
                       "confidence": "medium", "evidence": "Sample", "proof": {"raw": "x" * 16384}},
                      stream)
        stream.write("]")

    def rebuild():
        """What --report-only does."""
        report.regenerate(directory, ["md", "sarif"], printer=lambda _: None)

    peak, elapsed = _measure(rebuild)

    # The memory optimisation must preserve every finding in both formats.
    with (directory / "report.sarif").open(encoding="utf-8") as stream:
        results = json.load(stream)["runs"][0]["results"]
    with (directory / "report.md").open(encoding="utf-8") as stream:
        prefix = "- **Finding ID** "
        md_ids = [line[len(prefix):].strip() for line in stream if line.startswith(prefix)]
    expected = [str(i) for i in range(count)]
    if md_ids != expected or [r["partialFingerprints"]["findingId/v1"] for r in results] != expected:
        raise ValueError("Rebuilt report IDs differ from the input")
    print(f"Rebuild {count} saved findings with 16 KiB proof each, both formats")
    print(f"Peak traced allocations {peak:.2f} MiB, median time {elapsed:.3f} s")


def benchmark_comparison(directory, count=20000):
    """Measure export when every saved finding has a confidence change."""
    # -- the same findings twice, with another confidence in the earlier scan
    records = [{"location": "query", "method": "GET", "url": f"fixture:{i}", "param": "field",
                "type": "fixture", "id": str(i), "severity": "medium", "confidence": "high",
                "evidence": "Sample", "title": "Sample record", "remediation": "Review the setting",
                "references": ["https://example.invalid/"]} for i in range(count)]
    previous = (dict(row, confidence="low") for row in records)
    comparison = report.diff_findings(previous, records)

    def export():
        """What --baseline does at the end of a scan."""
        report.write_reports(directory, records, {"target": "fixture"}, comparison,
                             ["sarif"], printer=lambda _: None)

    peak, elapsed = _measure(export)

    # -- all changes have to be listed, in the same order
    with (directory / "comparison.json").open(encoding="utf-8") as stream:
        changes = json.load(stream)["changed"]
    if len(changes) != count or any(
            (row["id"], row["old_confidence"], row["new_confidence"]) != (str(i), "low", "high")
            for i, row in enumerate(changes)):
        raise ValueError("Changed finding IDs or ratings differ from the input")
    print(f"Export comparison and SARIF for {count} changed findings")
    print(f"Peak traced allocations {peak:.2f} MiB, median time {elapsed:.3f} s")


# Each measurement gets its own temporary folder, which is removed afterwards.
if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        benchmark(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        benchmark_rebuild(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:
        benchmark_comparison(Path(tmp))
