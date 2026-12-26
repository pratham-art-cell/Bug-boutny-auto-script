"""End-to-end detector tests with a login (form + CSRF token + TOTP), a second
user, upload testing, an out-of-band listener, templates and a plugin. The
app also expires sessions so the scanner has to notice and log in again."""

# The accounts in these tests are fixtures. Never replace them with personal credentials
# or a production session.
import unittest
from urllib.parse import urlsplit

from tests.support import HAVE_YAML, ROOT, App, free_port, scan, tempdir

NEEDS = ("auth", "oast", "uploads")


class AuthenticatedScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = App(session_ttl=150)            # forces re-logins during the scan
        cls.addClassCleanup(cls.app.close)
        b = cls.app.base
        oast_port = cls.oast_port = free_port()
        extra = ["--login-url", f"{b}/login", "--login-user", "alice", "--login-pass",
                 "alice123", "--totp-secret", "JBSWY3DPEHPK3PXP",
                 "--logged-in-regex", "Logged in as", "--session-check-url", f"{b}/account",
                 "--user2-login-user", "bob", "--user2-login-pass", "bob123",
                 "--user1-marker", "alice@corp.example", "--test-uploads",
                 "--plugins", ROOT / "plugins",
                 "--oast", "listen", "--oast-listen", f"127.0.0.1:{oast_port}",
                 "--oast-public", f"127.0.0.1:{oast_port}", "--oast-wait", "3"]
        if HAVE_YAML:
            extra += ["--templates", ROOT / "templates"]
        cls.r = scan(cls.app, tempdir(cls), *extra, benchmark_needs=NEEDS)

    def test_scan_completes(self):
        """Nothing stopped the scan."""
        self.assertEqual(self.r.code, 0, self.r.output[-2000:])

    def test_two_step_login_succeeds_for_both_users(self):
        """Alice needs a one-time code, Bob does not."""
        self.assertIn("user1: submitting one-time code", self.r.output)
        self.assertGreaterEqual(self.r.output.count("looks authenticated"), 2,
                                self.r.output[:3000])

    def test_every_planted_hole_found_and_no_false_positive(self):
        """The answer key again, now with the pages behind the login."""
        missed, false = self.r.missed_and_false(self.app, NEEDS)
        self.assertEqual(missed, [], "planted holes not found")
        self.assertEqual(false, [], "safe cases reported")

    def test_two_user_access_control(self):
        """Bob can read Alice's order; her address in it is the proof."""
        hits = self.r.find("idor", "order_id=1")
        self.assertTrue(hits)
        self.assertIn("alice@corp.example", hits[0]["evidence"])

    def test_csrf_only_on_forms_without_tokens(self):
        urls = {f["url"].rsplit("/", 1)[-1] for f in self.r.find("csrf")}
        self.assertTrue({"comments", "settings"} <= urls, urls)
        self.assertNotIn("login", urls)          # the login form carries a CSRF token

    def test_upload_execution_is_proven(self):
        """The uploaded file calculated 7*7 on the server."""
        up = self.r.find("upload", "/upload")
        self.assertTrue(up)
        self.assertEqual(up[0]["severity"], "critical")

    def test_blind_ssrf_found_out_of_band_only_for_the_fetching_parameter(self):
        self.assertTrue(self.r.find("ssrf", "/webhook", "callback"))
        # /go?next= is an open redirect: the scanner must not follow it to its own
        # callback listener and call that SSRF
        self.assertFalse(self.r.find("ssrf", "/go", "next"))

    def test_scanner_never_contacts_its_own_callback_host(self):
        """A callback from ourselves would prove nothing."""
        own = f"127.0.0.1:{self.oast_port}"
        sent = [r["url"] for r in self.r.requests()
                if not r.get("skipped") and urlsplit(r["url"]).netloc == own]
        self.assertEqual(sent, [])

    def test_session_is_restored_after_it_expires(self):
        """The app logs users out after some requests. That is not a finding."""
        self.assertIn("logging in again", self.r.output)
        self.assertFalse(self.r.find("session-fixation"))

    def test_logout_is_never_requested(self):
        """The link is on every page, but it stays untouched."""
        sent = [r["url"] for r in self.r.requests() if not r.get("skipped")]
        self.assertFalse([u for u in sent if "/logout" in u])

    @unittest.skipUnless(HAVE_YAML, "pyyaml not installed")
    def test_templates_match_known_exposures(self):
        """Three of the templates in templates/ fit this app, the others do not."""
        ids = {f.get("detail") for f in self.r.findings if f["type"] in ("cve", "template")}
        self.assertTrue({"tpl:apache-2449-banner", "tpl:dotenv-exposure",
                         "tpl:git-config-exposure"} <= ids, ids)
        self.assertNotIn("tpl:phpinfo-exposure", ids)

    def test_plugin_is_loaded_without_engine_changes(self):
        """The example in plugins/ is used."""
        self.assertIn("debug_headers.py: debug-headers", self.r.output)


if __name__ == "__main__":
    unittest.main()
