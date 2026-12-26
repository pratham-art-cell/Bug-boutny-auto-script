"""Network-free tests for the refusal, accounting and redaction boundaries."""

# Mocks stand in for network calls and clocks. A refused request should never reach the
# sender, even when a worker has been waiting.
import gzip
import io
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from bbscan.cli import main
from bbscan.http import (BlockDetector, Budget, HttpClient, RateLimiter, RequestLog,
                         Resp, ScanStopped, Scope)
from bbscan.util import parse_header_args, redact_url

ROOT = "https://example.invalid"


class PolicyTests(unittest.TestCase):
    def setUp(self):
        """A client that may never really send: every try to use the network fails the test."""
        self.scope = Scope(["example.invalid", "other.invalid"], [r"^/private(?:/|$)"])
        self.client = HttpClient(scope=self.scope, safe_mode=True, allow_forms=[r"/approved$"])
        self.addCleanup(self.client.close)
        self.send = Mock(side_effect=AssertionError("network disabled"))
        self.client._send = self.send

    def test_exclusions_include_encoded_and_normalized_forms(self):
        """Log-out and delete links stay forbidden however they are written; similar words do
        not."""
        for suffix in ("/logout", "/SIGN_OUT", "/log%2Doff", "/s;%64elete", "/user?action=remove",
                       "/%256cogout", "/x/../private", "/private?x=3", "/%70rivate/anything",
                       "/?op=sign+out", "/x%2f%2e%2e%2fprivate"):
            with self.subTest(suffix=suffix):
                self.assertTrue(self.scope.excluded(ROOT + suffix))
        for suffix in ("/", "/logged-in", "/revokeLater", "/privateer"):
            self.assertIsNone(self.scope.excluded(ROOT + suffix))

    def test_query_parameters_checked_before_http(self):
        """The rules look at the final address, with its parameters."""
        self.assertIsNone(self.client.request("GET", ROOT, params={"action": "logout"}))
        self.send.assert_not_called()
        self.assertEqual(self.client.stats["refused"], 1)

    def test_reject_invalid_and_external_destinations(self):
        """Other schemes, other hosts and names that only look like ours are refused."""
        for url in ("file:///example.invalid", ROOT + ".elsewhere/", ROOT + ":bad",
                    "https://user:password@example.invalid/", "https://unlisted.invalid/"):
            self.assertFalse(self.scope.allows(url))
            self.assertIsNone(self.client.request("GET", url, trusted=True))
        self.send.assert_not_called()

    def test_safe_mode_covers_get_forms_login_and_methods(self):
        """--safe refuses everything that could change data, even a login, unless --allow-form names
        it."""
        cases: list[tuple[str, str, dict[str, Any]]] = [
                ("GET", "/", {"form_submission": True}),
                ("GET", "/", {"data": {"field": "value"}}),
                ("GET", "/login", {"trusted": True, "unsafe_ok": True}),
                ("POST", "/login", {"trusted": True, "unsafe_ok": True, "internal": True}),
                ("POST", "/other?next=/approved", {}),
                ("POST", "/private/approved", {}),
                ("TRACE", "/approved", {}),
                ("DELETE", "/approved", {"unsafe_ok": True})]
        for method, path, kwargs in cases:
            with self.subTest(method=method, path=path):
                self.assertIsNone(self.client.request(method, ROOT + path, **kwargs))
        self.send.assert_not_called()
        self.assertIsNone(self.client.refusal("GET", ROOT + "/"))
        self.assertIsNone(self.client.refusal("POST", ROOT + "/approved", True))

    def test_redirect_cannot_forward_body_or_leave_origin(self):
        """A redirect has to pass the same rules; otherwise the redirect itself is the answer."""
        for status, target in ((307, "/other"), (308, "/other"), (302, "/logout"),
                               (302, "https://other.invalid/approved")):
            with self.subTest(status=status, target=target):
                resp = Resp("POST", ROOT + "/approved", status, "", {"Location": target}, b"", 0, 0)
                self.send.reset_mock()
                self.send.side_effect = [resp]
                result = self.client.request("POST", resp.url, form_submission=True)
                self.assertIs(result, resp)
                self.send.assert_called_once()

    def test_cli_rejects_invalid_limits_and_unmanaged_safe_mode(self):
        """Impossible numbers, and options that --safe cannot control, end the program before a scan
        starts."""
        for invalid in (["--max-time", "nan"], ["--max-requests", "-1"], ["--delay", "inf"],
                        ["--rate", "-1"], ["--evidence-max", "-1"], ["--safe", "--render"],
                        ["--safe", "--mcp", "dummy"], ["--safe", "--agent-url", ROOT],
                        ["--safe", "--token-cmd", "dummy"],
                        ["--safe", "--plugins", "unused"], ["--safe", "--browser-login", ROOT]):
            with self.subTest(args=invalid), redirect_stderr(io.StringIO()), \
                    patch("bbscan.engine.Scan") as scan, self.assertRaises(SystemExit) as exc:
                main([ROOT, "--authorized", *invalid])
            self.assertEqual(exc.exception.code, 2)
            scan.assert_not_called()

    def test_safe_config_rejects_ambiguous_values(self):
        """In a settings file, "false" in quotes is a text and not a truth value: ask instead of
        guessing."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "safety.toml"
            for text in ('safe = "false"', 'on_block = "invalid"', 'exclude = ".*"',
                         'max_pages = 1.5', 'max_time = inf', 'max_requests = 3\nmax-requests = 5'):
                path.write_text(text)
                with self.subTest(text=text), redirect_stderr(io.StringIO()), \
                        patch("bbscan.engine.Scan") as scan, self.assertRaises(SystemExit):
                    main([ROOT, "--authorized", "--config", str(path)])
                scan.assert_not_called()

    def test_empty_form_permission_rejected(self):
        """An --allow-form that allows every form is certainly a mistake."""
        for value in ("", ".*", "^"):
            with self.subTest(expression=value), self.assertRaises(ValueError):
                HttpClient(scope=self.scope, safe_mode=True, allow_forms=[value])

    def test_conflicting_outputs_fail_before_any_work(self):
        # Passing the comparison file as --out would replace the previous
        # results before the difference could be calculated.
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            root = Path(tmp)
            prior = root / "previous"
            prior.mkdir()
            saved = prior / "findings.json"
            saved.write_text('[{"type":"keep"}]')
            new = root / "new"
            for flags in (["--compare", str(prior), "--out", str(saved)],
                          ["--out", str(new / "evidence.jsonl")],
                          ["--metrics-out", str(new / "scan.json")],
                          ["--request-log", str(new / "findings.jsonl")],
                          ["--cookie-file", str(saved), "--out", str(saved)]):
                with self.subTest(flags=flags), patch("bbscan.engine.Scan") as scan, \
                        self.assertRaises(SystemExit) as exc:
                    main([ROOT, "--authorized", "--report-dir", str(new), *flags])
                self.assertEqual(exc.exception.code, 2)
                scan.assert_not_called()
            self.assertFalse(new.exists())
            self.assertEqual(saved.read_text(), '[{"type":"keep"}]')

    def test_invalid_state_cannot_start_work(self):
        """--resume refuses a damaged state file."""
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            for state in ([], {}, {"target": ROOT, "options": []},
                          {"target": ROOT, "secrets_used": ["cookie", False]}):
                (Path(tmp) / "state.json").write_text(json.dumps(state))
                with self.subTest(state=state), patch("bbscan.engine.Scan") as scan, \
                        self.assertRaises(SystemExit) as exc:
                    main(["--authorized", "--resume", tmp])
                self.assertEqual(exc.exception.code, 2)
                scan.assert_not_called()

    def test_browser_rejects_out_of_scope_resources(self):
        """The browser may not load a script from a foreign host either."""
        from bbscan.browser import Renderer
        browser = object.__new__(Renderer)
        browser.dom_mode = False
        browser.client = self.client
        route = Mock()
        request = Mock(url="https://elsewhere.invalid/file", method="GET", resource_type="script")
        browser._route(route, request)
        route.abort.assert_called_once()
        route.continue_.assert_not_called()


class LimitTests(unittest.TestCase):
    """Request budget, speed limit and the reaction to a site that blocks us."""
    def test_shared_request_limit_is_atomic(self):
        """Eight workers together never send more than the budget."""
        budget, limiter = Budget(7), RateLimiter(0)

        def take(_):
            """1 when a request was allowed, else 0."""
            try:
                limiter.wait(budget)
                return 1
            except ScanStopped:
                return 0

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(take, range(100))), 7)
        self.assertEqual(budget.count, 7)

    def test_timeout_while_waiting_does_not_consume_a_request(self):
        """The time ran out while waiting for the next turn: that request was never sent."""
        with patch("bbscan.http.time.monotonic", return_value=100) as clock, \
                patch("bbscan.http.time.sleep") as sleep:
            budget, limiter = Budget(max_seconds=2), RateLimiter(60)
            limiter.wait(budget)
            sleep.side_effect = lambda delay: setattr(clock, "return_value", 100 + delay)
            with self.assertRaisesRegex(ScanStopped, "time budget"):
                limiter.wait(budget)
            sleep.assert_called_once_with(2)
            self.assertEqual(budget.count, 1)

    def test_queued_worker_observes_late_pause(self):
        """A pause that starts while a worker is waiting counts for this worker, too."""
        with patch("bbscan.http.time.monotonic", return_value=100) as clock, \
                patch("bbscan.http.time.sleep") as sleep:
            limiter = RateLimiter(1)
            limiter.wait()

            def advance(delay):
                """Instead of sleeping, move the clock; during the first sleep somebody asks for a
                pause."""
                clock.return_value += delay
                if sleep.call_count == 1:
                    limiter.pause(5)

            sleep.side_effect = advance
            limiter.wait()
            self.assertEqual(clock.return_value, 106)
            self.assertEqual(sleep.call_count, 2)

    def test_slow_down_never_increases_requested_rate(self):
        """After a slow-down and a recovery the scan is never faster than the user wanted."""
        limiter = RateLimiter(20)
        limiter.slow_down()
        limiter.recover()
        self.assertGreaterEqual(limiter.interval, 20)

    def test_block_signals_stop_all_waiters(self):
        """A clear sign of a block stops all workers at once, without another request."""
        for status, headers in ((429, {"Retry-After": "9" * 5000}),
                                (403, {"CF-Mitigated": "challenge"})):
            stop = threading.Event()
            limiter = RateLimiter(0, stop)
            detector = BlockDetector("stop", limiter, stop)
            detector.canary = Mock()
            with self.assertRaises(ScanStopped):
                detector.observe(status, headers)
            self.assertTrue(stop.is_set())
            self.assertTrue(detector.blocked_reason)
            with self.assertRaises(ScanStopped):
                limiter.wait()
            detector.canary.assert_not_called()

    def test_ordinary_single_refusal_does_not_stop(self):
        """One "403 Forbidden" is normal."""
        stop = threading.Event()
        detector = BlockDetector("stop", stop_event=stop)
        detector.observe(403, {})
        self.assertFalse(stop.is_set())

    def test_repeated_refusals_stop_before_further_traffic(self):
        """Three in a row are not."""
        stop = threading.Event()
        detector = BlockDetector(stop_event=stop, window=3)
        detector.canary = Mock()
        detector.observe(403)
        detector.observe(403)
        with self.assertRaises(ScanStopped):
            detector.observe(403)
        self.assertTrue(stop.is_set())
        detector.canary.assert_not_called()


class RequestLogTests(unittest.TestCase):
    """What the log of all requests may contain."""
    def test_credential_fragments_are_masked_without_losing_public_routes(self):
        """The part after # can hold a token or simply the name of a page."""
        for fragment in ("DUMMY123456789012345678==", "/page?token=DUMMY&x=2",
                         "access_token=DUMMY?x=2"):
            with self.subTest(fragment=fragment):
                public = redact_url(ROOT + "/#" + fragment, fragment=True)
                self.assertNotIn("DUMMY", public)
        self.assertEqual(redact_url(ROOT + "/#/public/7", fragment=True), ROOT + "/#/public/7")

    def test_malformed_header_messages_hide_values(self):
        """The error message about a wrong --header does not repeat the secret."""
        for raw in ("Bearer DUMMY", "Authorization: DUMMY\nsecond"):
            with self.assertRaises(ValueError) as error:
                parse_header_args([raw])
            self.assertNotIn("DUMMY", str(error.exception))

    def test_errors_without_a_category_are_redacted(self):
        """Of an error only its type is logged; the text could contain an address with a secret."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = RequestLog(path)
            try:
                log.write({"error": "DUMMY"})
                log.write({"error": "Timeout: DUMMY"})
            finally:
                log.close()
            entries = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([row["error"] for row in entries], ["request failed", "Timeout"])

    def test_request_log_is_timestamped_and_redacted(self):
        """Plain and compressed logs: numbered, with the time, without any secret."""
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in ("", ".gz"):
                path = Path(tmp) / "audit" / ("requests.jsonl" + suffix)
                log = RequestLog(path)
                try:
                    log.write({"method": "GET", "url": "https://u:SECRET@example.invalid/"
                               "?x=1&access_token=SECRET&%70assword=SECRET#SECRET",
                               "req_headers": {"Cookie": "SECRET", "X-Api-Key": "SECRET"},
                               "error": "Timeout: SECRET"})
                    log.write({"method": "GET", "url": ROOT, "skipped": "out of scope"})
                finally:
                    log.close()
                with (gzip.open if suffix else open)(path, "rt", encoding="utf-8") as stream:
                    raw = stream.read()
                self.assertNotIn("SECRET", raw)
                first, second = map(json.loads, raw.splitlines())
                self.assertIn("x=1", first["url"])
                self.assertTrue(first["t"].endswith("Z"))
                self.assertEqual((first["seq"], second["seq"]), (1, 2))
