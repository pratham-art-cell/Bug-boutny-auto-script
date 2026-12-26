"""The two older scripts, scanner.py and burtforce.py, against a tiny local site."""

# Neither script may do anything when it is imported, print a secret, or treat a failed
# login or an expired lab as a result. The site below answers on 127.0.0.1 only.
import asyncio
import contextlib
import csv
import io
import os
import sqlite3
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs

from tests.support import serve_in_background, tempdir

try:
    import burtforce
    import scanner
except ImportError as exc:              # httpx and python-dotenv are not always installed
    raise unittest.SkipTest(f"packages of the small scripts are missing: {exc}") from exc

PASSWORD = "aZ9';%~x"                   # contains the characters that broke the old script


class Site(BaseHTTPRequestHandler):
    """A login form with a CSRF token, a form with a hole, and the SQL lab."""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def _send(self, status, body, *headers):
        """Answer with a page."""
        data = body.encode("utf-8")
        self.send_response(status)
        for name, value in (("Content-Type", "text/html; charset=utf-8"),
                            ("Content-Length", str(len(data))), *headers):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _cookie(self, name):
        """The value of a cookie exactly as it was sent."""
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return ""

    def do_GET(self):
        """The lab, or the login page."""
        if self.path == "/lab":
            return self._lab()
        self._send(200, '<form method="post" action="/login"><input type="hidden" name="csrf" '
                        'value="t0k"><input name="username"><input type="password" '
                        'name="password"></form>')

    def _lab(self):
        """The hole of the lab: the cookie becomes part of an SQL query."""
        if self._cookie("session") != "s1":
            return self._send(504, "<p>This lab has expired.</p>")
        db = sqlite3.connect(":memory:")
        db.create_function("ASCII", 1, lambda s: ord(s[0]) if s else None)
        db.create_function("SUBSTRING", 3, lambda s, start, n: s[start - 1:start - 1 + n])
        db.executescript("CREATE TABLE tracking(id); INSERT INTO tracking VALUES('xyz');"
                         "CREATE TABLE users(username, password);")
        db.execute("INSERT INTO users VALUES('administrator', ?)", (PASSWORD,))
        try:
            query = f"SELECT id FROM tracking WHERE id='{self._cookie('TrackingId')}'"
            known = db.execute(query).fetchone()
        except sqlite3.Error:
            known = None
        finally:
            db.close()
        self._send(200, "<p>Welcome back!</p>" if known else "<p>Shop</p>",
                   ("Set-Cookie", "TrackingId=new; Path=/"))

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if self.path == "/login":
            if form.get("csrf") != "t0k":
                return self._send(403, "bad token")
            if form.get("password") != "right":     # the usual answer to a wrong password
                return self.do_GET()
            return self._send(302, "", ("Location", "/"), ("Set-Cookie", "sid=SECRETVALUE"))
        self.server.seen.append(form)               # type: ignore[attr-defined]
        if self._cookie("sid") != "SECRETVALUE":
            return self._send(401, "login first")
        value = form.get("comment", "")
        self._send(500 if "<" in value else 200, "x" * (300 if "'" in value else 100))

    def log_message(self, format, *args):
        """Keep the test output clean."""
        pass


class SmallScripts(unittest.TestCase):
    """One site for all tests of this file."""

    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        self.seen = self.httpd.seen = []            # type: ignore[attr-defined]
        serve_in_background(self.httpd)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    # -- burtforce.py
    def test_the_lab_password_is_read_with_all_its_special_characters(self):
        oracle = burtforce.Oracle(self.base + "/lab", "s1", "xyz")
        self.assertEqual(burtforce.read_password(oracle, printer=lambda line: None), PASSWORD)
        # one BETWEEN and seven halvings for each character, the length and two test questions
        self.assertLessEqual(oracle.requests, 8 * (len(PASSWORD) + 1) + 2)

    def test_an_expired_lab_and_a_wrong_cookie_are_explained(self):
        """The message says which setting to renew."""
        for session, tracking, message in (("old", "xyz", "expired"),
                                           ("s1", "unknown", "BURT_TRACKING_ID")):
            oracle = burtforce.Oracle(self.base + "/lab", session, tracking)
            with self.assertRaisesRegex(burtforce.LabError, message):
                burtforce.read_password(oracle, printer=lambda line: None)

    def test_only_labs_and_this_computer_work_without_authorized(self):
        """Any other host needs the promise --authorized. Look-alike names do not help."""
        self.assertTrue(burtforce.is_training_host("https://0a1b.web-security-academy.net/"))
        self.assertTrue(burtforce.is_training_host("http://localhost:8080/"))
        for url in ("https://example.com/", "https://web-security-academy.net.example.com/", ""):
            self.assertFalse(burtforce.is_training_host(url), url)
        settings = {"BURT_URL": "https://example.com/", "BURT_SESSION": "s",
                    "BURT_TRACKING_ID": "t"}
        with mock.patch.dict(os.environ, settings), mock.patch("burtforce.load_dotenv"), \
                mock.patch("sys.argv", ["burtforce.py"]), \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit) as stop:
            burtforce.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--authorized", err.getvalue())

    # -- scanner.py
    def run_scanner(self, password="right", **more):
        """Run scanner.main() with these settings. Returns (what it printed, CSV rows)."""
        folder = tempdir(self)
        words = folder / "words.txt"
        words.write_text("## a comment\n'\n#{7*7}\n\nplain \n<b>\nplain2\n", encoding="utf-8")
        settings = {"LOGIN_URL": self.base + "/login", "LOGIN_USER": "bob", "LOGIN_PASS": password,
                    "TARGET": self.base + "/form", "TARGET_BODY": "page=1&comment=FUZZ",
                    "WORDLIST": str(words), "CONCURRENCY": "3", "LOGIN_FIELDS": "", **more}
        results = folder / "results.csv"
        out = io.StringIO()
        with mock.patch.dict(os.environ, settings), mock.patch("scanner.load_dotenv"), \
                mock.patch("scanner.RESULTS", str(results)), contextlib.redirect_stdout(out):
            asyncio.run(scanner.main())
        with open(results, newline="", encoding="utf-8") as fh:
            return out.getvalue(), list(csv.DictReader(fh))

    def test_every_payload_is_sent_after_the_login_and_the_odd_answers_are_shown(self):
        out, rows = self.run_scanner()
        self.assertEqual({r["payload"] for r in rows}, {"'", "#{7*7}", "plain ", "<b>", "plain2"})
        self.assertEqual({r["payload"]: r["status"] for r in rows}["<b>"], "500")
        self.assertEqual({f["page"] for f in self.seen}, {"1"})
        summary = out.split("Biggest differences")[1]
        self.assertIn("\"'\", 200, 300, 200", summary)      # the longer answer
        self.assertIn("another status than 200", summary)
        self.assertNotIn("plain", summary)
        self.assertIn("Cookies: sid", out)
        self.assertNotIn("SECRETVALUE", out)                # the cookie itself is a secret

    def test_a_failed_login_ends_the_script(self):
        with self.assertRaisesRegex(SystemExit, "login form came back"):
            self.run_scanner(password="wrong")
        self.assertEqual(self.seen, [])                     # nothing was sent to the target

    def test_wrong_settings_name_the_line_to_change(self):
        for more, message in (({"CONCURRENCY": "many"}, "CONCURRENCY"),
                              ({"TARGET_BODY": "a=b"}, "TARGET_BODY"),
                              ({"LOGIN_FIELDS": "email"}, "LOGIN_FIELDS"),
                              ({"WORDLIST": str(Path("no") / "such.txt")}, "word list"),
                              ({"TARGET": ""}, "TARGET")):
            with self.subTest(**more), self.assertRaisesRegex(SystemExit, message):
                self.run_scanner(**more)
        # a line without a value means "use the default"
        with mock.patch.dict(os.environ, {"LOGIN_URL": "x", "LOGIN_USER": "x", "LOGIN_PASS": "x",
                                          "TARGET": "x", "CONCURRENCY": "", "TARGET_BODY": "",
                                          "LOGIN_FIELDS": ""}), mock.patch("scanner.load_dotenv"):
            settings = scanner.read_settings()
        self.assertEqual((settings.workers, settings.body), (20, [("some_field", "FUZZ")]))


if __name__ == "__main__":
    unittest.main()
