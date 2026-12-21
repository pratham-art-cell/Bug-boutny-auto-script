"""Offline checks for the metric definitions and the two reporting paths."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import mini_scanner as scanner
import scan_metrics as metrics


EXAMPLES = Path(__file__).parent / "examples" / "metrics"
FINDINGS = EXAMPLES / "predictions.json"
LABELS = EXAMPLES / "benchmark.json"


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.findings = metrics.read_json(FINDINGS)
        self.labels = metrics.read_json(LABELS)

    def score(self, findings, labels):
        return metrics.build_report(findings, metrics.Benchmark(labels), ["alpha", "beta"])

    def test_confusion_matrix_and_class_coverage(self):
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
        repeat = dict(self.findings[0], method="get", confidence="low")
        report = self.score(self.findings + [repeat], self.labels)
        self.assertEqual(report["findings"]["count"], 5)
        self.assertEqual(report["findings"]["unique_cases"], 4)
        self.assertEqual(report["accuracy"]["tp"], 2)

    def test_exact_keys_and_reusing_a_benchmark(self):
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
        for field in ("location", "method", "url", "param", "type"):
            with self.subTest(field=field):
                changed = {**self.findings[0], field: "different"}
                scores = self.score([changed], self.labels)["accuracy"]
                self.assertEqual(scores["unlabeled_predictions"], 1)
                self.assertEqual(scores["fn"], 4)
                self.assertEqual(scores["fp"], 0)
                self.assertIsNone(scores["precision"])

    def test_no_ground_truth(self):
        report = self.score(self.findings, {})
        for field in ("accuracy", "reviewed_auth", "run"):
            self.assertIsNone(report[field])
        self.assertFalse(report["positive_class_coverage"])

    def test_undefined_denominators_and_real_zeros(self):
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
        run = {"request_attempts": 20}
        benchmark = metrics.Benchmark(self.labels)
        report = metrics.build_report(self.findings, benchmark, [], run)["run"]
        self.assertEqual(report["requests_per_finding"], 5)
        self.assertEqual(report["requests_per_confirmed_case"], 10)
        empty = metrics.build_report([], benchmark, [], run)["run"]
        self.assertIsNone(empty["requests_per_confirmed_case"])
        self.assertIsNone(empty["requests_per_finding"])

    def test_rate_units_and_absent_inventory(self):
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
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name) / "findings.json"
        self.report = Path(temp.name) / "metrics.json"

    def invoke(self, *args):
        output = io.StringIO()
        with patch.object(sys, "argv", ["mini_scanner.py", *map(str, args)]), \
                redirect_stdout(output), redirect_stderr(output):
            scanner.main()
        return output.getvalue()

    def test_offline_cli_never_opens_a_session(self):
        with patch.object(scanner, "requests") as requests:
            text = self.invoke("--evaluate", FINDINGS, "--benchmark", LABELS,
                               "--metrics-out", self.report)
            requests.Session.assert_not_called()
        self.assertIn("FPR 25.00%", text)
        data = metrics.read_json(self.report)
        self.assertEqual(data["accuracy"]["fn"], 2)
        self.assertIsNone(data["run"])
        self.assertNotIn("fixture:", self.report.read_text())

    def test_live_cli_requires_authorization_confirmation_before_session(self):
        with patch.object(scanner, "requests") as requests:
            with self.assertRaises(SystemExit) as error:
                self.invoke("https://example.invalid", "--out", self.out)
            self.assertEqual(error.exception.code, 2)
            requests.Session.assert_not_called()

    def test_streamed_files_match_in_memory_report(self):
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
        one = metrics.read_json(FINDINGS)[0]
        predictions = [dict(one, evidence="x" * 300000)] + [one] * 1200
        self.out.write_text(json.dumps(predictions), encoding="utf-8")
        results = metrics.evaluate_file(self.out, metrics.Benchmark({}), [])
        self.assertEqual(results["findings"]["count"], len(predictions))
        self.assertEqual(results["findings"]["unique_cases"], 1)

    def test_reject_invalid_files_even_after_complete_records(self):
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

    def test_conflicting_files_and_sources(self):
        self.out.write_text("[]")
        with patch.object(scanner, "requests") as requests:
            for args in (("--evaluate", self.out, "--metrics-out", self.out),
                         ("fixture:one", "--out", self.out, "--benchmark", self.out),
                         ("fixture:one", "--evaluate", self.out)):
                with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                    self.invoke(*args)
                self.assertEqual(error.exception.code, 2)
            requests.Session.assert_not_called()
        self.assertEqual(self.out.read_text(), "[]")

    def test_run_reporting_with_mocked_work(self):
        def fake_crawl(*args):
            scanner._STATS["requests"] += 12
            scanner._STATS["html_pages"] += 2
            return [
                {"loc": "param", "method": "GET", "action": "fixture:one", "target": "a"},
                {"loc": "param", "method": "GET", "action": "fixture:one", "target": "b"},
                {"loc": "param", "method": "GET", "action": "fixture:extra", "target": "z"},
            ]

        def outcome(session, point, *args):
            if point["target"] == "z":
                raise ValueError("mock error")
            return "completed" if point["target"] == "a" else "no_baseline"

        with patch.object(scanner, "requests"), patch.object(scanner, "passive_checks"), \
                patch.object(scanner, "crawl", fake_crawl), patch.object(scanner, "test_point", outcome), \
                patch.dict(scanner._STATS):
            for workers in (1, 2):
                with self.subTest(workers=workers):
                    self.invoke("https://example.invalid", "--authorized", "--out", self.out, "--workers", workers,
                                "--metrics-out", self.report, "--benchmark", LABELS)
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

    def test_each_worker_gets_an_isolated_jar_but_shares_pools(self):
        import requests
        base = requests.Session()
        base.verify = False
        base._read_to = 42
        base.cookies.set("session", "abc")
        a = scanner._new_worker_session(base)
        b = scanner._new_worker_session(base)
        # Distinct Session objects and distinct cookie jars per worker.
        self.assertIsNot(a, b)
        self.assertIsNot(a.cookies, b.cookies)
        self.assertIsNot(a.cookies, base.cookies)
        # Seeded from the base session (auth cookie carried into each worker).
        self.assertEqual(a.cookies.get("session"), "abc")
        self.assertEqual(b.cookies.get("session"), "abc")
        self.assertFalse(a.verify)
        self.assertEqual(a._read_to, 42)
        # Connection pools are shared (no extra sockets / memory).
        self.assertIs(a.adapters, base.adapters)
        # A cookie set on one worker leaks to neither the base nor its peers.
        a.cookies.set("leak", "1")
        self.assertIsNone(base.cookies.get("leak"))
        self.assertIsNone(b.cookies.get("leak"))

    def test_parallel_run_uses_a_distinct_session_per_thread(self):
        seen, lock = set(), scanner.threading.Lock()

        def fake_crawl(*args):
            return [{"loc": "param", "method": "GET", "action": f"https://t/{i}", "target": "a"}
                    for i in range(8)]

        def record(session, point, *args):
            with lock:
                seen.add(id(session))
            return "completed"

        import requests
        with patch.object(scanner, "passive_checks"), patch.object(scanner, "crawl", fake_crawl), \
                patch.object(scanner, "test_point", record), patch.dict(scanner._STATS):
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "f.json"
                output = io.StringIO()
                with patch.object(sys, "argv", ["mini_scanner.py", "https://t/", "--authorized",
                                                "--workers", "4", "--out", str(out)]), \
                        redirect_stdout(output), redirect_stderr(output):
                    scanner.main()
        # Several distinct per-thread sessions were used, never just one shared jar.
        self.assertGreater(len(seen), 1)


if __name__ == "__main__":
    unittest.main()
