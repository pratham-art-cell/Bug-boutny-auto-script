"""Logging in and staying logged in, against a tiny site that each test
describes itself: the exact form fields that are sent, logins in two pages,
refused logins, lost sessions, tokens that expire and cookie files."""

# Every account, code and cookie here is made up. Do not replace them with real ones.
import json
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

from bbscan import auth
from bbscan.auth import (AuthProfile, apply_cookie_string, check_totp_secret, load_cookie_file,
                         load_login_script, make_form_login, make_oauth_login, make_script_login)
from bbscan.http import HttpClient, Scope
from tests.helpers import must
from tests.support import serve_in_background, tempdir

LOGIN_FORM = ('<form method="post" action="/login"><input name="user"><input type="password" '
              'name="pw"><button>Go</button></form>')


class Site:
    """A web site made of one function: page(site, method, path, fields, cookies).

    It returns (status, body, headers). `seen` keeps every request.
    """

    def __init__(self, page):
        self.seen = []
        self.state = {}
        self.lock = threading.Lock()
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                """Remember the request, then let page() answer it."""
                size = int(self.headers.get("Content-Length") or 0)
                url = urlsplit(self.path)
                body = self.rfile.read(size).decode()
                fields = parse_qsl(url.query, keep_blank_values=True) + \
                    parse_qsl(body, keep_blank_values=True)
                cookies = dict(p.strip().split("=", 1) for p in
                               (self.headers.get("Cookie") or "").split(";") if "=" in p)
                with site.lock:
                    site.seen.append((self.command, url.path, fields, cookies,
                                      self.headers.get("Authorization")))
                    status, text, headers = page(site, self.command, url.path, fields, cookies)
                data = text.encode()
                self.send_response(status)
                for name, value in {"Content-Type": "text/html", **headers}.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = answer

            def log_message(self, format, *args):       # keep the test output clean
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        serve_in_background(self.server)

    def count(self, method, path):
        """How often this address was asked for."""
        return sum(r[0] == method and r[1] == path for r in self.seen)

    def close(self):
        """Stop the server and free its port."""
        self.server.shutdown()
        self.server.server_close()


class LoginCase(unittest.TestCase):
    """Shared set-up: a site, a client that may talk to it and one profile."""

    def open(self, page):
        """Start a site made of page(site, method, path, fields, cookies), and a client for it."""
        self.site = Site(page)
        self.addCleanup(self.site.close)
        self.lines = []
        self.client = HttpClient(scope=Scope(["127.0.0.1"]), printer=self.lines.append)
        self.addCleanup(self.client.close)
        self.profile = AuthProfile("user1", self.lines.append)
        self.profile.login_url = self.site.base + "/login"
        return self.site

    def form_login(self, **kw):
        """Log in through the login form as alice."""
        self.profile.login_fn = make_form_login(self.profile.login_url, "alice", "secret", **kw)
        return self.profile.login(self.client)

    def get(self, path, **kw):
        """Request a page of the site with the profile's session. It has to answer."""
        return must(self.client.request("GET", self.site.base + path, profile=self.profile, **kw))


class FormLogin(LoginCase):
    def test_the_form_is_sent_the_way_a_browser_sends_it(self):
        def page(site, method, path, fields, cookies):
            """A form with a hidden token, a choice list, an empty trap field and a button with a
            name."""
            if method == "POST":
                return 200, "Welcome", {"Set-Cookie": "sid=1"}
            return 200, ('<form method="post" action="/session"><input type="hidden" name="csrf" '
                         'value="t0k"><input name="mail" type="email"><input type="password" '
                         'name="pass"><select name="realm"><option value="eu">EU<option '
                         'value="us" selected>US</select><input name="website" value="">'
                         '<input type="submit" name="go" value="Log in"></form>'), {}
        self.open(page)
        self.assertTrue(self.form_login(), self.lines)
        self.assertEqual(self.site.seen[-1][:3], ("POST", "/session", [
            ("csrf", "t0k"), ("mail", "alice"), ("pass", "secret"), ("realm", "us"),
            ("website", ""), ("go", "Log in")]))        # the robot trap stays empty

    def test_user_name_and_password_on_separate_pages(self):
        """Two steps, as many large sites do it."""
        def page(site, method, path, fields, cookies):
            """First a page for the address, then one for the password. The search form is a
            distraction."""
            f = dict(fields)
            if path == "/password" and method == "POST":
                ok = (f.get("mail"), f.get("pw")) == ("alice", "secret")
                return 200, "Hello" if ok else "Wrong password", {}
            if method == "POST":
                return 200, (f'<form method="post" action="/password"><input type="hidden" '
                             f'name="mail" value="{f.get("mail")}"><input type="password" '
                             f'name="pw"></form>'), {}
            return 200, ('<form action="/search"><input name="q"></form><form method="post" '
                         'action="/login"><input type="email" name="mail"></form>'), {}
        self.open(page)
        self.assertTrue(self.form_login(), self.lines)
        self.assertEqual([r[:2] for r in self.site.seen],
                         [("GET", "/login"), ("POST", "/login"), ("POST", "/password")])

    def test_the_login_form_is_preferred_to_the_registration_form(self):
        """Two password fields mean "register"."""
        def page(site, method, path, fields, cookies):
            """Both forms on one page, the wrong one first."""
            if method == "POST":
                return (200, "ok", {}) if path == "/login" else (400, "taken", {})
            return 200, ('<form method="post" action="/register"><input name="user"><input '
                         'type="password" name="pw"><input type="password" name="pw2"></form>'
                         + LOGIN_FORM), {}
        self.open(page)
        self.assertTrue(self.form_login(), self.lines)

    def test_a_refused_login_is_not_called_a_success(self):
        """Sites refuse in many ways, often with status 200 and a new cookie."""
        answers = {
            "login page again, message in a new cookie":
                (200, "<p>Try again</p>" + LOGIN_FORM, {"Set-Cookie": "session=flash"}),
            "a page without a form": (200, "<h1>Login failed</h1>", {"Set-Cookie": "sid=2"}),
            "back to the login page": (302, "", {"Location": "/login"}),
            "an error status": (400, "bad request", {"Set-Cookie": "sid=3"}),
            "a JSON answer": (200, '{"error": "Invalid credentials"}',
                              {"Content-Type": "application/json"})}
        for name, answer in answers.items():
            with self.subTest(name):
                self.open(lambda site, method, *rest, a=answer:
                          a if method == "POST" else (200, LOGIN_FORM, {}))
                self.assertFalse(self.form_login())
                self.assertIn("login likely FAILED", "\n".join(self.lines))
                self.assertIn("LOGIN FAILED", self.profile.describe())

    def test_messages_inside_scripts_do_not_count(self):
        """A script contains the text for errors that did not happen."""
        def page(site, method, path, fields, cookies):
            """The login works; the script of the next page mentions a wrong password."""
            if method == "POST":
                return 200, '<h1>Hi</h1><script>var m = "Wrong password";</script>', {}
            return 200, LOGIN_FORM, {}
        self.open(page)
        self.assertTrue(self.form_login(), self.lines)

    def test_a_form_that_leaves_the_scope_is_explained(self):
        """The password is not sent to a foreign host; the output says how to allow it."""
        self.open(lambda *a: (200, LOGIN_FORM.replace("/login", "http://sso.test/login"), {}))
        self.assertFalse(self.form_login())
        self.assertIn("add --scope sso.test", "\n".join(self.lines))

    def test_a_used_up_code_waits_for_the_next_one(self):
        def page(site, method, path, fields, cookies):
            f = dict(fields)
            if path == "/otp":
                fresh = f["code"] not in site.state         # each code works once
                site.state[f["code"]] = True
                return (200, "Welcome", {}) if fresh else (403, "no", {})
            if method == "POST":
                return 200, ('<p>Enter the 6-digit code</p><form method="post" action="/otp">'
                             '<input name="code"></form>'), {}
            return 200, LOGIN_FORM, {}
        self.open(page)
        codes = iter(["111111", "111111", "222222"])
        with mock.patch.object(auth, "totp", lambda secret: next(codes)), \
                mock.patch.object(self.client.stop_event, "wait", return_value=False) as wait:
            self.assertTrue(self.form_login(totp_secret="X"))
            self.assertTrue(self.profile.login(self.client), self.lines)
        self.assertEqual(wait.call_count, 1)                # only for the second login
        self.assertLessEqual(wait.call_args[0][0], 31)

    def test_a_coupon_field_is_not_a_one_time_code(self):
        """A field called "code" after the login can be something else."""
        def page(site, method, path, fields, cookies):
            """After the login comes a shop with a coupon field."""
            if method == "POST":
                return 200, '<h1>Shop</h1><form action="/coupon"><input name="code"></form>', {}
            return 200, LOGIN_FORM, {}
        self.open(page)
        self.assertTrue(self.form_login(totp_secret="JBSWY3DPEHPK3PXP"))
        self.assertEqual(self.site.count("GET", "/coupon"), 0)

    def test_a_mistyped_totp_secret_is_reported_without_showing_it(self):
        """Spaces are fine, other wrong characters are an error."""
        check_totp_secret("JBSW Y3DP EHPK 3PXP")
        with self.assertRaises(ValueError) as caught:
            check_totp_secret("not-base32-0189")
        self.assertNotIn("0189", str(caught.exception))


def member_site(site, method, path, fields, cookies):
    """A site with a session: /login gives one, /kill ends all of them."""
    valid = site.state.setdefault("valid", set())
    if path == "/login" and method == "POST":
        sid = f"s{len(site.seen)}"
        valid.add(sid)
        return 302, "", {"Location": "/home", "Set-Cookie": f"sid={sid}"}
    if path == "/login":
        return 200, LOGIN_FORM, {}
    if path.startswith("/admin") or cookies.get("sid") not in valid:
        return 302, "", {"Location": "/login"}          # /admin is closed to everybody
    return 200, "member page", {}


class StayingLoggedIn(LoginCase):
    def setUp(self):
        """Start logged in."""
        self.open(member_site)
        self.assertTrue(self.form_login(), self.lines)

    def test_a_lost_session_is_restored_and_the_request_repeated(self):
        """The site forgets the session; the caller still gets the page."""
        self.site.state["valid"].clear()
        self.assertEqual(self.get("/a").text, "member page")
        self.assertEqual(self.profile.relogins, 1)
        self.assertIn(f"{auth.TO_LOGIN} - logging in again", "\n".join(self.lines))

    def test_several_workers_log_in_only_once(self):
        for _ in range(3):              # also when the session is lost again right away
            before = self.site.count("POST", "/login")
            self.site.state["valid"].clear()
            with ThreadPoolExecutor(6) as pool:
                texts = list(pool.map(lambda i: self.get(f"/p{i}").text, range(12)))
            self.assertEqual(texts, ["member page"] * 12)
            self.assertEqual(self.site.count("POST", "/login"), before + 1)

    def test_pages_this_user_may_not_open_do_not_cause_a_login_storm(self):
        for _ in range(5):
            self.get("/admin", allow_redirects=False)
        self.assertEqual(self.profile.relogins, 1)      # one try, then it is remembered
        for i in range(6):
            self.get(f"/admin/{i}", allow_redirects=False)
        self.assertEqual(self.profile.relogins, auth.MAX_USELESS)
        self.assertIn("no more attempts for 5 minutes", "\n".join(self.lines))
        self.assertFalse(self.profile.can_relogin())

    def test_a_working_login_resets_the_count(self):
        """Forbidden pages in between must not use up the tries."""
        for i in range(6):
            self.get(f"/admin/{i}", allow_redirects=False)
            self.profile._paused_until = float("-inf")
            self.site.state["valid"].clear()
            self.assertEqual(self.get("/a").text, "member page")

    def test_failing_logins_stop_after_a_few_tries(self):
        """Otherwise the account could be locked."""
        self.profile.login_fn = lambda client, profile: False
        self.site.state["valid"].clear()
        for i in range(10):
            self.get(f"/{i}", allow_redirects=False)
        self.assertEqual(self.profile.relogins, auth.MAX_USELESS)

    def test_an_error_in_the_login_does_not_end_the_scan(self):
        """It counts as a failed login."""
        def broken(client, profile):
            """A login with a bug."""
            raise KeyError("oops")
        self.profile.login_fn = broken
        self.assertFalse(self.profile.login(self.client))
        self.assertIn("login failed", self.lines[-1])


class LoginOnTheStartPage(LoginCase):
    def test_a_redirect_home_is_not_a_lost_session(self):
        def page(site, method, path, fields, cookies):
            alive = cookies.get("sid") == site.state.get("sid", "1")
            if path == "/" and method == "POST":
                site.state["sid"] = f"n{len(site.seen)}"
                return 302, "", {"Location": "/", "Set-Cookie": f"sid={site.state['sid']}"}
            if path == "/":
                return 200, "Dashboard" if alive else LOGIN_FORM.replace("/login", "/"), {}
            return 302, "", {"Location": "/"}           # every action ends on the start page
        self.open(page)
        self.profile.login_url = self.site.base + "/"
        self.assertTrue(self.form_login(), self.lines)
        self.get("/save")
        self.assertEqual(self.profile.relogins, 0)
        self.site.state["sid"] = "gone"                 # now the session really is lost
        self.get("/save")
        self.assertEqual(self.profile.relogins, 1)


class Tokens(LoginCase):
    def oauth(self, answer):
        """Ask for a token at a server that always gives this answer."""
        self.open(lambda *a: (200, json.dumps(answer), {"Content-Type": "application/json"}))
        self.profile.login_fn = make_oauth_login(self.site.base + "/token", "id", "pw")
        return self.profile.login(self.client)

    def test_tokens_that_expire_quickly_are_renewed_every_time(self):
        self.assertTrue(self.oauth({"access_token": "T", "token_type": None, "expires_in": "20"}))
        self.assertEqual(self.profile.headers["Authorization"], "Bearer T")
        self.assertAlmostEqual(must(self.profile.expires_at), time.time() + 10, delta=5)
        for _ in range(8):
            self.profile.expires_at = time.time() - 1
            self.assertIsNotNone(self.get("/api"))
        self.assertEqual(self.profile.relogins, 8)
        self.assertTrue(self.profile.can_relogin())     # not mistaken for a broken login

    def test_odd_token_answers(self):
        """A lifetime that is no number, an error, a list instead of an object."""
        self.assertTrue(self.oauth({"access_token": "T", "expires_in": "soon"}))
        self.assertIsNone(self.profile.expires_at)
        self.assertFalse(self.oauth({"error": "invalid_client"}))
        self.assertIn("invalid_client", self.lines[-1])
        self.assertFalse(self.oauth(["not", "a", "table"]))


class LoginScripts(LoginCase):
    """Logins with several steps, described in a TOML or JSON file."""
    def write(self, name, text):
        """Save a login script and return its path."""
        path = tempdir(self) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_values_travel_from_step_to_step(self):
        """Step 1 reads a number, step 2 sends it and gets a token, the token becomes a header."""
        def page(site, method, path, fields, cookies):
            """Gives out a token only for the right number, name and password."""
            if path == "/start":
                return 200, '<input name="nonce" value="n-42">', {}
            ok = dict(fields) == {"nonce": "n-42", "u": "alice", "p": "secret"}
            return 200, json.dumps({"data": {"tokens": ["T1"]}} if ok else {}), {}
        self.open(page)
        script = load_login_script(self.write("login.toml", f'''
            [[steps]]
            url = "{self.site.base}/start"
            extract = {{ nonce = 'name="nonce" value="([^"]+)"' }}
            [[steps]]
            method = "POST"
            url = "/token"
            form = {{ nonce = "{{{{nonce}}}}", u = "{{{{user}}}}", p = "{{{{pass}}}}" }}
            extract_json = {{ token = "data.tokens.0" }}
            [set_headers]
            Authorization = "Bearer {{{{token}}}}"
        '''))
        self.profile.login_fn = make_script_login(script, {"user": "alice", "pass": "secret"})
        self.assertTrue(self.profile.login(self.client), self.lines)
        self.assertEqual(self.profile.headers["Authorization"], "Bearer T1")
        self.assertTrue(self.profile.token_auth)

    def test_mistakes_are_named_before_the_scan(self):
        """The message names the step and the mistake."""
        for text, message in (
                ('{"steps": []}', "non-empty 'steps'"), ('[1]', "non-empty 'steps'"),
                ('{"steps": [{"method": "GET"}]}', "step 1 needs a 'url'"),
                ('{"steps": [{"url": "/", "expects": "x"}]}', "unknown key expects"),
                ('{"steps": [{"url": "/", "expect": "("}]}', "bad pattern"),
                ('{"steps": [{"url": "/", "extract": ["x"]}]}', "'extract' must be a table")):
            with self.subTest(text), self.assertRaisesRegex(ValueError, message):
                load_login_script(self.write("s.json", text))


class CookieSources(unittest.TestCase):
    def load(self, text, url):
        """Read a cookie file: (account, number of cookies, notes, the header for `url`)."""
        path = tempdir(self) / "cookies"
        path.write_text(text, encoding="utf-8")
        profile = AuthProfile(printer=lambda line: None)
        count, notes = load_cookie_file(profile, path)
        return profile, count, " ".join(notes), profile.cookie_header(url)

    def test_netscape_file(self):
        later = int(time.time()) + 9999
        text = ("# Netscape HTTP Cookie File\n"
                f"#HttpOnly_.shop.test\tTRUE\t/\tTRUE\t{later}\tsid\tabc\n"
                "shop.test\tFALSE\t/\tFALSE\t1000\told\t1\n")
        profile, count, notes, header = self.load(text, "https://www.shop.test/")
        self.assertEqual((count, header), (2, "sid=abc; old=1"))
        self.assertIn("1 of 2 cookie(s) are past their expiry date", notes)
        # a cookie marked Secure never travels over plain HTTP
        self.assertEqual(profile.cookie_header("http://www.shop.test/"), "old=1")

    def test_browser_exports_keep_samesite_and_work_for_localhost(self):
        """The JSON that browser extensions export."""
        text = json.dumps([{"name": "sid", "value": "a", "domain": "localhost",
                            "sameSite": "lax", "expirationDate": time.time() + 99},
                           {"name": "x", "value": "b", "domain": "localhost",
                            "sameSite": "no_restriction"}])
        profile, count, notes, header = self.load(text, "http://localhost:3000/")
        self.assertEqual((count, notes, header), (2, "", "sid=a; x=b"))
        flags = {c.name: c.get_nonstandard_attr("SameSite") for c in profile.jar}
        self.assertEqual(flags, {"sid": "lax", "x": "None"})

    def test_storage_state_names_tokens_but_never_shows_them(self):
        """A token outside the cookies cannot be used directly: say its name, not its value."""
        text = json.dumps({"cookies": [], "origins": [{"origin": "https://a.test", "localStorage": [
            {"name": "authToken", "value": "hidden-value"}]}]})
        _, count, notes, _ = self.load(text, "https://a.test/")
        self.assertEqual(count, 0)
        self.assertIn("authToken", notes)
        self.assertNotIn("hidden-value", notes)

    def test_pasted_cookie_header(self):
        """As copied from the developer tools, with the word "Cookie:" and small mistakes."""
        profile = AuthProfile(printer=lambda line: None)
        apply_cookie_string(profile, "Cookie: a=1; b=x=y; ;broken")
        self.assertEqual(profile.cookie_map(), {"a": "1", "b": "x=y"})


if __name__ == "__main__":
    unittest.main()
