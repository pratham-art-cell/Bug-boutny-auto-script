"""Offline checks for the metric definitions and the two reporting paths."""

# The examples supply known answers. Comparing the numbers by hand makes errors such as
# counting duplicate observations easier to spot.
import io
import json
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import mini_scanner as scanner
import scan_metrics as metrics
from tests.helpers import must


EXAMPLES = Path(__file__).parent / "examples" / "metrics"
FINDINGS = EXAMPLES / "predictions.json"
LABELS = EXAMPLES / "benchmark.json"


class ScoringTests(unittest.TestCase):
    def setUp(self):
        """The small example files of the folder examples/."""
        self.findings = metrics.read_json(FINDINGS)
        self.labels = metrics.read_json(LABELS)

    def score(self, findings, labels):
        """The report for these findings and this answer key."""
        return metrics.build_report(findings, metrics.Benchmark(labels), ["alpha", "beta"])

    def test_confusion_matrix_and_class_coverage(self):
        """Counted by hand: 2 found, 1 false, 2 missed, 3 rightly silent."""
        report = self.score(self.findings, self.labels)
        self.assertEqual(report["accuracy"], {
            "tp": 2, "fp": 1, "tn": 3, "fn": 2, "unlabeled_predictions": 1,
            "precision": 2/3, "recall": 1/2, "f1": 4/7, "false_positive_rate": 1/4,
        })
        coverage = report["positive_class_coverage"]
        self.assertEqual(coverage["type"]["rate"], 0.5)
        self.assertEqual(coverage["cwe"]["rate"], 0.5)
        self.assertEqual(coverage["owasp"]["rate"], 1)
        self.assertEqual(report["reviewed_auth"]["verified"]["rate"], 0.5)
        self.assertEqual(report["reviewed_auth"]["unknown"], 2)
        self.assertEqual(report["reviewed_auth"]["failed"], 1)

    def test_repeated_case_and_method_casing(self):
        """The same finding twice, once with "get" instead of "GET", is one case."""
        repeat = dict(self.findings[0], method="get", confidence="low")
        report = self.score([*self.findings, repeat], self.labels)
        self.assertEqual(report["findings"]["count"], 5)
        self.assertEqual(report["findings"]["unique_cases"], 4)
        self.assertEqual(report["accuracy"]["tp"], 2)

    def test_missing_or_extra_match_flags_cannot_produce_a_score(self):
        """A bookkeeping error must not look like a result."""
        positive = ("alpha", None, None)
        for flags, labels in (([], [positive]), ([1, 0], [positive]), ([1], [])):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "one match flag"):
                metrics._score(bytearray(flags), labels, 0)

    def test_unlabeled_row_counts_and_blank_fields(self):
        """Without an answer key findings are only counted. Empty fields are refused."""
        first = self.findings[0]
        report = self.score([first, first, dict(first, param="different")], {})
        self.assertEqual(report["findings"]["count"], 3)
        self.assertEqual(report["findings"]["unique_cases"], 2)
        self.assertEqual(self.score([], {})["findings"]["count"], 0)
        for value in ("", " \t\n", "\u2003", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.score([dict(first, confidence=value)], {})

    def test_exact_keys_and_reusing_a_benchmark(self):
        """Texts with unusual characters are not mixed up, and one evaluation does not influence the
        next."""
        left = dict(self.findings[0], url="a\0b", param="c")
        right = dict(self.findings[0], url="a", param="b\0c")
        benchmark = metrics.Benchmark({"cases": [
            dict(left, vulnerable=True), dict(right, vulnerable=False),
        ]})
        first = metrics.build_report([left, left], benchmark, [])
        second = metrics.build_report([right], benchmark, [])
        self.assertEqual(first["accuracy"]["tp"], 1)
        self.assertEqual(first["accuracy"]["fp"], 0)
        self.assertEqual(second["accuracy"]["fn"], 1)
        self.assertEqual(second["accuracy"]["fp"], 1)

    def test_unlabeled_findings_are_not_false_positives(self):
        """A finding that the answer key does not know is neither right nor wrong."""
        for field in ("location", "method", "url", "param", "type"):
            with self.subTest(field=field):
                changed = {**self.findings[0], field: "different"}
                scores = self.score([changed], self.labels)["accuracy"]
                self.assertEqual(scores["unlabeled_predictions"], 1)
                self.assertEqual(scores["fn"], 4)
                self.assertEqual(scores["fp"], 0)
                self.assertIsNone(scores["precision"])

    def test_no_ground_truth(self):
        """Without an answer key there is no accuracy."""
        report = self.score(self.findings, {})
        for field in ("accuracy", "reviewed_auth", "run"):
            self.assertIsNone(report[field])
        self.assertFalse(report["positive_class_coverage"])

    def test_inventory_counts_repeated_observations_once_in_any_order(self):
        # Two parameters share one endpoint. Repeating one of them cannot
        # turn partial coverage into full coverage or erase an earlier success.
        inventory = {("query", "GET", "fixture:one", param) for param in ("a", "b")}
        point = {"loc": "query", "method": "GET", "action": "fixture:one", "target": "a"}
        for outcomes in (["failed", "completed", "completed"], ["completed", "failed", "failed"]):
            with self.subTest(outcomes=outcomes):
                coverage = must(metrics._inventory_coverage(
                    inventory, [point, dict(point, method="get"), point], outcomes))
                for field in ("points_discovered", "points_tested"):
                    self.assertEqual(coverage[field], {"matched": 1, "total": 2, "rate": 0.5})
                for field in ("endpoints_discovered", "endpoints_tested"):
                    self.assertEqual(coverage[field]["rate"], 1)
        empty = must(metrics._inventory_coverage(inventory, [], []))
        self.assertEqual(empty["points_tested"]["matched"], 0)
        self.assertEqual(empty["endpoints_discovered"]["matched"], 0)

    def test_undefined_denominators_and_real_zeros(self):
        """0% is something else than "cannot be calculated" (None)."""
        positive = self.labels["cases"][0]
        scores = self.score([], {"cases": [positive]})["accuracy"]
        self.assertEqual(scores["f1"], 0)
        self.assertEqual(scores["recall"], 0)
        self.assertIsNone(scores["precision"])
        self.assertIsNone(scores["false_positive_rate"])
        negative = self.labels["cases"][2]
        scores = self.score([], {"cases": [negative]})["accuracy"]
        self.assertEqual(scores["false_positive_rate"], 0)
        for field in ("precision", "recall", "f1"):
            self.assertIsNone(scores[field])

    def test_malformed_or_ambiguous_inputs(self):
        """Contradictions and unknown fields in the answer key are errors."""
        case = self.labels["cases"][0]
        for data in ([], {"bad_key": []}, {"auth": {"login": 1}}, {"cases": {}},
                     {"cases": [case, dict(case, method="get")]},
                     {"cases": [dict(case, vulnerable="false")]},
                     {"surface": [case, case]}, {"surface": [{"param": "p"}]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                metrics.Benchmark(data)
        with self.assertRaises(ValueError):
            self.score([{"type": "alpha"}], self.labels)

    def test_efficiency_uses_true_positives(self):
        """Requests per confirmed case count only findings that the answer key confirms."""
        run = {"request_attempts": 20}
        benchmark = metrics.Benchmark(self.labels)
        report = metrics.build_report(self.findings, benchmark, [], run)["run"]
        self.assertEqual(report["requests_per_finding"], 5)
        self.assertEqual(report["requests_per_confirmed_case"], 10)
        empty = metrics.build_report([], benchmark, [], run)["run"]
        self.assertIsNone(empty["requests_per_confirmed_case"])
        self.assertIsNone(empty["requests_per_finding"])

    def test_rate_units_and_absent_inventory(self):
        """Requests per second, pages per minute, and N/A where nothing is known."""
        benchmark = metrics.Benchmark({})
        with patch.object(metrics, "peak_rss_mib", return_value=None):
            run = metrics.run_summary(
                benchmark, [], [], requests=150, elapsed=75, cpu_seconds=2,
                html_pages=30, crawl_seconds=15, workers=4, peak_workers=0,
                login_requested=True, cookie_supplied=True, render_requested=False, max_pages=50,
            )
        report = metrics.build_report(self.findings, benchmark, [], run)
        self.assertEqual(run["requests_per_second"], 2)
        self.assertEqual(run["html_pages_per_minute"], 120)
        self.assertIsNone(run["peak_rss_mib"])
        self.assertIsNone(run["inventory"])
        self.assertIsNone(report["reviewed_auth"])
        self.assertIsNone(report["run"]["requests_per_confirmed_case"])
        with redirect_stdout(io.StringIO()) as output:
            metrics.print_report(report)
        self.assertIn("N/A without a reference inventory", output.getvalue())


class ReportingTests(unittest.TestCase):
    def setUp(self):
        """Two output files in a temporary folder."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "findings.json"
        self.report = Path(temp.name) / "metrics.json"

    def invoke(self, *args):
        """Run the real command line and return what it prints."""
        output = io.StringIO()
        with patch.object(sys, "argv", ["mini_scanner.py", *map(str, args)]), \
                redirect_stdout(output), redirect_stderr(output):
            scanner.main()
        return output.getvalue()

    def test_offline_cli_never_opens_a_session(self):
        """--evaluate only reads files."""
        with patch("bbscan.http._requests") as requests:
            text = self.invoke("--evaluate", FINDINGS, "--benchmark", LABELS,
                               "--metrics-out", self.report)
            requests.assert_not_called()
        self.assertIn("FPR 25.00%", text)
        data = metrics.read_json(self.report)
        self.assertEqual(data["accuracy"]["fn"], 2)
        self.assertIsNone(data["run"])
        self.assertNotIn("fixture:", self.report.read_text())

    def test_live_cli_requires_authorization_confirmation_before_session(self):
        """Without --authorized the program ends before anything is sent."""
        with patch("bbscan.http._requests") as requests:
            with self.assertRaises(SystemExit) as error:
                self.invoke("https://example.invalid", "--out", self.out)
            self.assertEqual(error.exception.code, 2)
            requests.assert_not_called()

    def test_streamed_files_match_in_memory_report(self):
        """Files are read in small pieces. The result is the same for every size of the pieces."""
        labels = metrics.read_json(LABELS)
        findings = metrics.read_json(FINDINGS)
        findings[0]["extra"] = ['escaped "}, { ]', {"nested": [True, None, "\U0001f604"]}]
        findings += [findings[0], findings[-1]]
        expected = metrics.build_report(findings, metrics.Benchmark(labels), [])
        self.out.write_text(json.dumps(findings, indent=2), encoding="utf-8-sig")
        self.report.write_text(json.dumps(dict(reversed(list(labels.items())))), encoding="utf-8")
        for size in (1, 7, 64, 137, 512, 65536):
            with self.subTest(size=size), patch.object(metrics._ReportReader, "chunk_size", size):
                benchmark = metrics.Benchmark.from_file(self.report, retain_surface=False)
                self.assertFalse(benchmark.surface)
                self.assertEqual(metrics.evaluate_file(self.out, benchmark, []), expected)

    def test_long_record_and_many_batches(self):
        """One very long record, then more records than fit into one batch."""
        one = metrics.read_json(FINDINGS)[0]
        predictions = [dict(one, evidence="x" * 300000)] + [one] * 1200
        self.out.write_text(json.dumps(predictions), encoding="utf-8")
        results = metrics.evaluate_file(self.out, metrics.Benchmark({}), [])
        self.assertEqual(results["findings"]["count"], len(predictions))
        self.assertEqual(results["findings"]["unique_cases"], 1)

    def test_reject_invalid_files_even_after_complete_records(self):
        """A file that breaks off is an error, although its first records were fine."""
        one = json.dumps(metrics.read_json(FINDINGS)[0])
        for raw in ("", "{}", "[] trailing", "[", f"[{one}", f"[{one},]",
                    f"[{one}{one}]", f"[{one}, 42]", f"[{one}],[]"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.out.write_text(raw)
                metrics.evaluate_file(self.out, metrics.Benchmark({}), [])
        point = metrics.read_json(LABELS)["surface"][0]
        for raw in ('{"cases":[],"cases":[]}', '{"cases":[],"auth":null}', '{"cases":{}}',
                    '{"surface":[],}', json.dumps({"surface": [point, point]})):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.out.write_text(raw)
                metrics.Benchmark.from_file(self.out, retain_surface=False)

    def test_duplicate_fields_cannot_reverse_a_label(self):
        """"vulnerable" given twice in one record: refuse it, do not choose one."""
        case = json.dumps(metrics.read_json(LABELS)["cases"][0])
        conflicting = case[:-1] + ', "vulnerable": false}'
        for raw in ('{"auth":{"login":false,"login":true}}', '{"cases":[' + conflicting + ']}'):
            self.out.write_text(raw, encoding="utf-8")
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "Duplicate field"):
                metrics.Benchmark.from_file(self.out)

    def test_duplicate_prediction_keys_cannot_change_the_scored_case(self):
        """The same for the records of the findings."""
        first = json.dumps(metrics.read_json(FINDINGS)[0])
        ambiguous = first[:-1] + ', "type": "other"}'
        self.out.write_text(f"[{first},{ambiguous}]", encoding="utf-8")
        for size in (7, 65536):
            with patch.object(metrics._ReportReader, "chunk_size", size), \
                    self.assertRaisesRegex(ValueError, "Duplicate field"):
                metrics.evaluate_file(self.out, metrics.Benchmark({}), [])

    def test_conflicting_files_and_sources(self):
        """An output may not overwrite an input, and there can be only one source."""
        self.out.write_text("[]")
        with patch("bbscan.http._requests") as requests:
            for args in (("--evaluate", self.out, "--metrics-out", self.out),
                         ("fixture:one", "--out", self.out, "--benchmark", self.out),
                         ("fixture:one", "--evaluate", self.out)):
                with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                    self.invoke(*args)
                self.assertEqual(error.exception.code, 2)
            requests.assert_not_called()
        self.assertEqual(self.out.read_text(), "[]")

    def test_metrics_write_is_atomic_and_creates_missing_folders(self):
        # A failed second export should leave the first valid file readable.
        path = self.report.parent / "new" / "metrics.json"
        with patch.object(metrics, "print_report"), redirect_stdout(io.StringIO()):
            metrics.emit_report({"count": 3}, path)
            with self.assertRaises(ValueError):
                metrics.emit_report({"count": float("nan")}, path)
        self.assertEqual(metrics.read_json(path), {"count": 3})

    def test_run_reporting_with_mocked_work(self):
        """A complete scan without network: discovery and tests are replaced, the numbers in the
        report have to fit."""
        from bbscan import engine
        from bbscan.crawler import CrawlResult
        from bbscan.points import Point, Req

        def fake_discovery(scan):
            """Two pages and three injection points, found with twelve requests."""
            scan.client.stats["requests"] = 12
            result = CrawlResult()
            result.stats["html_pages"] = 2
            for url, target in (("fixture:one", "a"), ("fixture:one", "b"), ("fixture:extra", "z")):
                p = Point("param", target, Req("GET", url), "query")
                result.points[p.key()] = p
            scan.ctx.crawl = result

        def outcome(ctx, point, *args):
            """One point is tested, one has no normal answer, one test fails."""
            if point.target == "z":
                raise ValueError("mock error")
            return "completed" if point.target == "a" else "no_baseline"

        with patch("requests.Session.send", side_effect=AssertionError("network disabled")) as send, \
                patch.object(engine.Scan, "phase_auth"), \
                patch.object(engine.Scan, "phase_discover", fake_discovery), \
                patch.object(engine.checks, "selected", return_value=[]), \
                patch.object(engine, "test_point", outcome):
            for workers in (1, 2):
                with self.subTest(workers=workers):
                    self.invoke("https://example.invalid", "--authorized", "--out", self.out, "--workers", workers,
                                "--report-dir", self.out.parent / str(workers),
                                "--metrics-out", self.report, "--benchmark", LABELS)
                    send.assert_not_called()
                    self.assertEqual(metrics.read_json(self.out), [])
                    run = metrics.read_json(self.report)["run"]
                    self.assertEqual(run["request_attempts"], 12)
                    self.assertEqual(run["html_pages"], 2)
                    self.assertEqual(run["points_completed"], 1)
                    self.assertEqual(run["points_no_baseline"], 1)
                    self.assertEqual(run["points_failed"], 1)
                    self.assertTrue(1 <= run["peak_active_workers"] <= workers)
                    self.assertIsNone(run["requests_per_finding"])
                    self.assertIsNone(run["requests_per_confirmed_case"])
                    inventory = run["inventory"]
                    self.assertEqual(inventory["points_discovered"]["rate"], 2/9)
                    self.assertEqual(inventory["points_tested"]["rate"], 1/9)
                    self.assertEqual(inventory["endpoints_tested"]["rate"], 1/8)
                    json.dumps(run, allow_nan=False)


class WorkerSessionTests(unittest.TestCase):
    """--workers >1 must not share a cookie jar across threads."""

    def setUp(self):
        """A client that is never used to send anything."""
        from bbscan.http import HttpClient, Scope
        self.client = HttpClient(scope=Scope(["example.invalid"]), verify=True)
        self.addCleanup(self.client.close)

    def test_each_worker_gets_an_isolated_jar_but_shares_pools(self):
        from bbscan.auth import AuthProfile

        profile = AuthProfile()
        profile.set_cookie("session", "abc", domain="example.invalid")
        base = self.client.session()
        with ThreadPoolExecutor(max_workers=1) as pool:
            other = pool.submit(self.client.session).result()
        self.assertIsNot(base, other)
        self.assertIsNot(base.cookies, other.cookies)
        self.assertIs(base.adapters, other.adapters)
        self.assertTrue(other.verify)
        # Profiles own cookies. Per-thread transport jars must retain nothing.
        other.cookies.set("leak", "1")
        self.assertIsNone(other.cookies.get("leak"))
        self.assertIsNone(base.cookies.get("leak"))
        self.assertEqual(profile.cookie_header("https://example.invalid/"), "session=abc")
        self.assertIsNone(profile.cookie_header("https://elsewhere.invalid/"))

    def test_parallel_run_uses_a_distinct_session_per_thread(self):
        """Each thread has its own session and cookies; the connections are shared."""
        ready = threading.Barrier(4, timeout=10)

        def record(_):
            """The session of this thread. The barrier makes sure that four threads are alive at
            once."""
            session = self.client.session()
            ready.wait()
            self.assertIs(session, self.client.session())
            return session

        with ThreadPoolExecutor(max_workers=4) as pool:
            sessions = list(pool.map(record, range(4)))
        self.assertEqual(len({id(s) for s in sessions}), 4)
        self.assertEqual(len({id(s.cookies) for s in sessions}), 4)
        self.assertEqual(len({id(s.adapters) for s in sessions}), 1)


if __name__ == "__main__":
    unittest.main()
