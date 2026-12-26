"""Single checks against very small sites: is a hole found, and does its harmless twin stay
silent? Every class here stands for a mistake that a check once made."""

# The whole scan is tested elsewhere (test_detect_*.py). Here a check runs alone, so a test
# takes milliseconds and can repeat what goes wrong only now and then.
import itertools
import json
import secrets
import sqlite3
import threading
import time
import unittest
import uuid
from types import SimpleNamespace

from bbscan.auth import AuthProfile
from bbscan.checks.access import AccessControl, fingerprint
from bbscan.checks.compare import Baseline, PageModel, delay_confirmed
from bbscan.checks.csrf import CsrfPassive
from bbscan.checks.injection import BooleanSqli, ErrorSqli
from bbscan.checks.tls import PlainHttp
from bbscan.checks.tokens import JwtChecks, WeakSessionToken, crack_hmac, decode_jwt
from bbscan.checks.upload import FileUpload
from bbscan.checks.websocket import WebSocketChecks
from bbscan.context import ScanContext, TimingGate
from bbscan.htmlparse import Form
from bbscan.http import HttpClient, Resp, Scope
from bbscan.oast import Listener
from tests.support import Server, free_port
from tests.test_detector_logic import jwt


def page(text, status=200, kind="text/html"):
    """An answer that exists only in memory."""
    data = text.encode()
    return Resp("GET", "http://a.test/", status, "OK", {"Content-Type": kind}, data, len(data),
                0.01)


class CheckCase(unittest.TestCase):
    """Gives a check the parts of a scan it needs and collects what it reports."""

    def context(self, target="http://127.0.0.1/", **options):
        """A scan of `target` with the default options that the checks here look at."""
        def quiet(*_):
            """Nobody reads the messages of these tests."""
        self.found = []
        self.client = HttpClient(scope=Scope(["127.0.0.1"]))
        self.client.printer = quiet
        self.addCleanup(self.client.session().close)
        known = {"target": target, "workers": 2, "samples": 2, "token_samples": 8,
                 "user1_marker": None, "cookie": None, "cookie_file": None, "storage_state": None,
                 "proxy": None, "ca_bundle": None, "insecure": False}
        store = SimpleNamespace(add=lambda **finding: self.found.append(finding))
        return ScanContext(client=self.client, profile=AuthProfile(printer=quiet), findings=store,
                           opts=SimpleNamespace(**{**known, **options}), printer=quiet)

    def reported(self):
        """[(type, confidence, detail)] of all findings so far."""
        return [(f["ftype"], f["confidence"], f.get("detail")) for f in self.found]


# -- pages that change by themselves ---------------------------------------------------------------
class PagesWithAClock(unittest.TestCase):
    """The scanner learns a page from two samples. When a clock shows the same time in both,
    it looks like fixed text - and every later answer like a different page."""

    def setUp(self):
        """A database with one article: number 3."""
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE goods (id INTEGER, name TEXT)")
        self.db.execute("INSERT INTO goods VALUES (3, 'cable')")

    def in_stock(self, value, careful):
        """Look the value up: as part of the query text, or (careful) as a parameter."""
        try:
            if careful:
                rows = self.db.execute("SELECT 1 FROM goods WHERE id = ?", (value,))
            else:
                rows = self.db.execute(f"SELECT 1 FROM goods WHERE id = {value}")
            return bool(rows.fetchall())
        except (sqlite3.Error, sqlite3.Warning):
            return False                # the page hides the error

    def scan(self, stands_still, careful):
        """Run the SQL checks. The clock does not move for the first `stands_still` requests."""
        asked, found = itertools.count(1), []

        def send(_, value):
            """The article page. It has a one-time token, a clock and one line from the database."""
            n = next(asked)
            clock = "10:00" if n <= stands_still else f"10:{n:02d}"
            stock = "In stock" if self.in_stock(value, careful) else "Sold out"
            return page(f'<input name="csrf" value="{secrets.token_hex(16)}"><p>{clock}</p>'
                        f"<h2>Cable</h2><p>{stock}</p><p>Ask us anything</p>")
        ctx = SimpleNamespace(send=send, opts=SimpleNamespace(samples=2),
                              report=lambda *a, **_: found.append(a[:2]))
        point = SimpleNamespace(target="id", orig="3", base_value=lambda: "3",
                                req=SimpleNamespace(normal=None))
        st = {"hits": set()}
        for check in (Baseline(), ErrorSqli(), BooleanSqli()):
            check.run(ctx, point, st)
        return found

    def test_the_hole_is_found_whenever_the_clock_starts_to_move(self):
        """The clock may start before, between or after any of the requests."""
        for stands_still in range(12):
            for _ in range(20):
                with self.subTest(stands_still=stands_still):
                    self.assertEqual(self.scan(stands_still, careful=False), [("sqli", "high")])

    def test_a_careful_page_stays_silent(self):
        """The same page with a safe query: a ticking clock is no proof of anything."""
        for stands_still in range(12):
            for _ in range(20):
                with self.subTest(stands_still=stands_still):
                    self.assertEqual(self.scan(stands_still, careful=True), [])

    def test_the_model_learns_what_changed(self):
        """After a second look the clock is noise, but a missing line still counts."""
        def visit(clock, rows="<li>cable</li>"):
            """The page at this time, with these rows."""
            return page(f"<p>{clock}</p><ul>{rows}</ul><p>a</p><p>b</p>")
        model = PageModel([visit("10:00"), visit("10:00")])
        self.assertFalse(model.look(visit("10:01"))[0])
        model.learn(visit("10:01"))
        self.assertTrue(model.look(visit("10:02"))[0])
        self.assertFalse(model.look(visit("10:03", ""))[0])
        self.assertFalse(model.look(visit("10:03", "<li>cable</li><li>phone</li>"))[0])


# -- response times --------------------------------------------------------------------------------
class ServersThatWait(unittest.TestCase):
    """Does the payload make the server wait? Nothing really waits here: each test says how long
    the server takes for a payload that asks for `n` seconds."""

    def check(self, *answers, server=None, sleep=3, uneven=False, usual=0.1, gate=None):
        """Run the decision. `answers` are used up one by one, then `server(n)` replies.
        Keeps the waits that were asked for in self.asked."""
        self.asked, waiting = [], list(answers)

        def send(_point, payload):
            """The answer of the pretended server."""
            n = int(payload)
            self.asked.append(n)
            seconds = waiting.pop(0) if waiting else (server or (lambda _: 0.1))(n)
            return None if seconds is None else SimpleNamespace(elapsed=seconds)
        self.ctx = SimpleNamespace(send=send, timing=gate or TimingGate(), uneven=uneven)
        return delay_confirmed(self.ctx, None, {"value": "", "time": usual}, "{n}", sleep)

    def test_a_quick_answer_costs_one_request(self):
        """The normal case: no hole, no second look."""
        self.assertIsNone(self.check())
        self.assertEqual(self.asked, [3])

    def test_a_steady_server_needs_only_short_waits(self):
        """3 seconds of extra waiting are enough, for every value of --sleep."""
        for sleep in (1, 2, 3, 5):
            with self.subTest(sleep=sleep):
                proof = self.check(server=lambda n: n + 0.1, sleep=sleep)
                self.assertEqual(self.asked, [sleep, 0, 1, 0, 2, 0])
                self.assertIn(f"{sleep}s", (proof or {}).get("delays", ()))
                self.assertFalse(self.ctx.uneven)

    def test_a_wait_for_each_row_of_a_table(self):
        """The database waits four times as long as we asked: a hole as well."""
        self.assertIsNotNone(self.check(server=lambda n: 4 * n + 0.1))

    def test_one_early_answer_ends_it(self):
        """A server can be late, but never early. It is remembered as uneven."""
        self.assertIsNone(self.check(3.2, 0.1, 0.7))
        self.assertEqual(self.asked, [3, 0, 1])
        self.assertTrue(self.ctx.uneven)

    def test_a_firewall_that_delays_every_attack(self):
        """Always the same delay, or a delay that ignores the number: not a hole."""
        self.assertIsNone(self.check(server=lambda n: 5.0))
        self.assertIsNone(self.check(server=lambda n: 5.0 if n else 0.1))

    def test_a_hole_on_an_uneven_server(self):
        """One hiccup does not hide the hole; it only costs more measurements."""
        self.assertIsNotNone(self.check(3.1, 0.1, 1.1, 2.6, server=lambda n: n + 0.1))
        self.assertTrue(self.ctx.uneven)
        self.assertGreater(len(self.asked), 10)

    def test_an_uneven_server_needs_twice_the_proof(self):
        """What is enough on a steady server can be chance on this one."""
        lucky = (3.1, 0.1, 1.1, 0.1, 2.1, 0.1)
        self.assertIsNotNone(self.check(*lucky))
        self.assertIsNone(self.check(*lucky, uneven=True))

    def test_the_usual_time_was_measured_at_a_bad_moment(self):
        """Another worker kept the server busy just then. That used to hide the hole."""
        self.assertIsNotNone(self.check(server=lambda n: n + 0.1, usual=2.5))
        self.assertEqual(self.asked[:3], [3, 0, 0])

    def test_a_slow_page_is_looked_at_again_only_once(self):
        """Every answer takes 4 seconds: no hole, and no long series of requests."""
        self.assertIsNone(self.check(server=lambda _: 4.0, usual=4.0))
        self.assertEqual(self.asked, [3, 0])

    def test_our_own_workers_do_not_make_a_server_uneven(self):
        """On a server that works on one request at a time, the wait of one worker delays the
        answer to the other. The delay is examined, but it does not count against the server."""
        gate = TimingGate()
        with gate.probe():              # the other worker starts first ...
            probe = threading.Thread(target=self.check, args=(5.2,), kwargs={"gate": gate})
            probe.start()
            while not getattr(self, "asked", None):
                time.sleep(0.001)
        probe.join(5)                   # ... and its request has ended here
        self.assertEqual(self.asked, [3, 0, 1])
        self.assertFalse(self.ctx.uneven)

    def test_nobody_else_waits_during_a_measurement(self):
        """Six workers, each with a first look and a measurement."""
        gate, wrong = TimingGate(), []
        probing, measuring = [], []     # one entry for each worker that is busy with it

        def worker():
            """Notes every overlap that must not happen."""
            with gate.probe():
                probing.append(1)
                wrong.extend(["probe"] * len(measuring))
                time.sleep(0.01)
                probing.pop()
            with gate.measure():
                measuring.append(1)
                if probing or len(measuring) > 1:
                    wrong.append("measure")
                time.sleep(0.005)
                measuring.pop()
        workers = [threading.Thread(target=worker) for _ in range(6)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(5)
        self.assertEqual((wrong, any(w.is_alive() for w in workers)), ([], False))

    def test_the_gate_opens_again_after_an_error(self):
        """A scan that is stopped inside a measurement must not block the other workers."""
        gate = TimingGate()
        for block in (gate.probe, gate.measure):
            with self.assertRaises(RuntimeError), block():
                raise RuntimeError("stopped")
        with gate.probe() as alone:
            pass
        self.assertTrue(alone())
        with gate.measure():
            pass

    def test_no_answer_is_no_proof(self):
        """A connection that breaks at any moment must not look like a delay."""
        waits = (3.1, 0.1, 1.1, 0.1, 2.1, 0.1)
        for lost in range(len(waits)):
            with self.subTest(lost=lost):
                self.assertIsNone(self.check(*waits[:lost], server=lambda n: None))


# -- session IDs -----------------------------------------------------------------------------------
class SessionIds(CheckCase):
    """Fresh session IDs, collected from a site that hands them out."""

    def judge(self, make, samples=8):
        """What is said about a site whose visitor number i receives the ID make(i)."""
        visitors = itertools.count(1)

        def answer(*_):
            """Every visit gets a new session."""
            return 200, {"Set-Cookie": f"sessionid={make(next(visitors))}; Path=/"}, "hello"
        url = Server(self, answer).url + "/"
        WeakSessionToken().run(self.context(url, token_samples=samples), url)
        return self.reported()

    def test_strong_ids_are_fine_even_with_few_samples(self):
        """Five samples cannot show all the randomness of an ID; that is no weakness."""
        for make in (lambda _: secrets.token_hex(16), lambda _: secrets.token_urlsafe(16),
                     lambda _: str(uuid.uuid4()), lambda _: str(secrets.randbits(120))):
            for samples in (5, 8):
                self.assertEqual(self.judge(make, samples), [])

    def test_a_session_inside_a_signed_cookie_may_repeat(self):
        """Flask, Django and Rails write the (still empty) session itself into the cookie."""
        for value in ("eyJfcGVybWFuZW50Ijp0cnVlfQ.ZabcDE.Gm3kXy1vQ0b7pW5sT9uR2nL8cJ4",
                      "eyJjc3JmIjoiMSJ9:1rXyZ2:Gm3kXy1vQ0b7pW5sT9uR2nL8cJ4dF6hKq0xVz1y",
                      "BAh7BkkiD3Nlc3Npb25faWQ=--" + "0123456789abcdef" * 4):
            with self.subTest(value=value[:12]):
                self.assertEqual(self.judge(lambda _, v=value: v), [])

    def test_weak_ids_are_reported(self):
        """The same ID for everybody, a counter, and six random digits."""
        self.assertEqual(self.judge(lambda _: "abcdef0123456789"),
                         [("weak-token", "high", "sessionid:fixed")])
        self.assertEqual(self.judge(lambda i: 70000 + 3 * i),
                         [("weak-token", "high", "sessionid:sequential")])
        self.assertEqual(self.judge(lambda i: f"user{secrets.randbelow(10 ** 6):06d}x", 20),
                         [("weak-token", "medium", "sessionid:low-entropy")])


# -- JSON Web Tokens -------------------------------------------------------------------------------
class ForgedTokens(CheckCase):
    """Does the server accept a login token that nobody signed?"""
    SECRET = "4f0c-long-and-random-1b7e"

    def signed(self, token):
        """The check of a careful server."""
        return crack_hmac(token, [self.SECRET]) is not None

    def report_on(self, accepts=None, **claims):
        """Run the check against a site where accepts(token) opens the private page."""
        accepts = accepts or self.signed

        def answer(method, path, headers, body):
            """The private page for accepted tokens, the login page for all others."""
            token = (headers.get("Authorization") or "").removeprefix("Bearer ")
            private = "<p>Hello Ann</p><p>Your orders</p>" if accepts(token) else \
                "<p>Please log in</p>"
            return 200, {"Content-Type": "text/html"}, f"<h1>Shop</h1>{private}"
        url = Server(self, answer).url + "/"
        ctx = self.context(url)
        claims = {"sub": "ann", "exp": int(time.time()) + 3600, **claims}
        ctx.profile.headers["Authorization"] = "Bearer " + jwt(claims, self.SECRET.encode())
        JwtChecks().run(ctx, url)
        return self.reported()

    def test_a_careful_server(self):
        """It checks every signature."""
        self.assertEqual(self.report_on(), [])

    def test_a_page_that_does_not_use_the_token(self):
        """Garbage opens the page as well: that says nothing about forged tokens."""
        self.assertEqual(self.report_on(lambda token: True), [])
        self.assertEqual(self.report_on(lambda token: token != ""), [])

    def test_unsigned_tokens_are_noticed(self):
        """The report explains the forged token but does not hand one out."""
        def accepts(token):
            """Checks the signature, but believes a token that says it has none."""
            read = decode_jwt(token)
            return self.signed(token) or (read is not None and read[0]["alg"] == "none")
        self.assertEqual(self.report_on(accepts), [("jwt", "high",
                                                    "accepted:alg=none:Authorization")])
        self.assertIn("<original claims>", self.found[0]["payload"])

    def test_a_signature_that_is_never_checked(self):
        """The server reads the token without looking at the signature."""
        def accepts(token):
            """Any readable token of the usual kind."""
            read = decode_jwt(token)
            return read is not None and read[0]["alg"] == "HS256"
        self.assertEqual(self.report_on(accepts), [("jwt", "high",
                                                    "accepted:broken signature:Authorization")])

    def test_odd_claims(self):
        """Claims can hold anything. Only a real number is a time."""
        for claims, expected in (
                ({"exp": "tomorrow"}, []), ({"exp": True}, []), ({"exp": None, "iat": []}, []),
                ({"iat": "x"}, []), ({"exp": time.time() + 90 * 86400}, ["long-exp"]),
                ({"password": "x"}, ["sensitive-claims"])):
            with self.subTest(claims=claims):
                self.assertEqual([d.split(":")[0] for _, _, d in self.report_on(**claims)],
                                 expected)


# -- two users -------------------------------------------------------------------------------------
class SomebodyElsesOrder(CheckCase):
    """Ann's order page, opened by Bob and by nobody."""
    FRAME = "<h1>Shop</h1>" + "".join(f"<p>menu entry {i} about topic {i}</p>" for i in range(80))

    def replay(self, answers):
        """answers(who, order) is the page (status, text) for "ann", "bob" or ""."""
        def answer(method, path, headers, body):
            """The cookie says who is asking."""
            who = (headers.get("Cookie") or "").removeprefix("who=")
            status, text = answers(who, path.rsplit("/", 1)[1])
            return status, {"Content-Type": "text/html"}, self.FRAME + text
        site = Server(self, answer)
        ctx = self.context(site.url + "/")
        ctx.profile.set_cookie("who", "ann")
        bob = AuthProfile("user2", printer=lambda *_: None)
        bob.set_cookie("who", "bob")
        ctx.profiles["user2"] = bob
        url = site.url + "/order/17"
        ctx.kb["access"] = {url: fingerprint(page(self.FRAME + answers("ann", "17")[1]))}
        AccessControl().run(ctx)
        return self.reported()

    def test_an_order_shown_to_everybody_with_an_account(self):
        """The server checks that somebody is logged in, but not who."""
        def answers(who, order):
            """Every user sees order 17."""
            if not who:
                return 403, "<p>Please log in</p>"
            return 200, "<p>Order 17: one phone for Ann, Main Street 5</p>" if order == "17" \
                else "<p>We have no such order</p>"
        self.assertEqual(self.replay(answers), [("idor", "medium", "user2-same")])

    def test_not_found_inside_the_usual_page(self):
        """Bob gets status 200 and nearly the same page, but not the order."""
        def answers(who, order):
            """Only Ann sees order 17."""
            if not who:
                return 403, "<p>Please log in</p>"
            return 200, "<p>Order 17: one phone for Ann, Main Street 5</p>" \
                if who == "ann" and order == "17" else "<p>We have no such order</p>"
        self.assertEqual(self.replay(answers), [])

    def test_no_answer_is_not_a_refusal(self):
        """The connection breaks for the visitor without a session. Whether the page is
        public stays unknown, so nothing may be claimed."""
        def answers(who, order):
            """Hangs up on visitors without a session."""
            if not who:
                raise ConnectionResetError
            return 200, "<p>Order 17: one phone for Ann, Main Street 5</p>"
        self.assertEqual(self.replay(answers), [])


# -- forms without a token -------------------------------------------------------------------------
class CookieSettings(CheckCase):
    """A cookie given on the command line does not say whether it is SameSite."""

    def judge(self, **cookie):
        """The verdict on a form without a token, for a session cookie with these settings."""
        ctx = self.context(cookie="session=1")
        ctx.profile.set_cookie("session", "1", **cookie)
        form = Form("http://127.0.0.1/", "http://127.0.0.1/pay", "POST", "", "")
        form.add("amount", "5", "text")
        ctx.crawl = SimpleNamespace(forms=[(form.page, form)])      # type: ignore[assignment]
        CsrfPassive().run(ctx)
        return [f["confidence"] for f in self.found]

    def test_verdicts(self):
        """Lax protects. "Not set" and None do not. Unknown is only a hint."""
        self.assertEqual(self.judge(samesite="Lax"), [])
        self.assertEqual(self.judge(samesite="unspecified"), ["medium"])
        self.assertEqual(self.judge(samesite="no_restriction"), ["medium"])
        self.assertEqual(self.judge(), ["low"])
        self.assertIn("unknown", self.found[0]["evidence"])


# -- uploads ---------------------------------------------------------------------------------------
class RenamedUploads(CheckCase):
    """Most sites store an upload under a new name and tell the new address."""

    def upload(self, kind, extra=None):
        """Upload the marker files to a site that serves them as `kind`."""
        files = {}

        def answer(method, path, headers, body):
            if method == "POST":
                # the content of the only file of a multipart body
                name = body.split('filename="', 1)[1].split('"', 1)[0]
                content = body.split("\r\n\r\n", 1)[1].rsplit("\r\n--", 1)[0]
                new = f"/data/{len(files)}.{name.rsplit('.', 1)[1]}"
                files[new] = content
                return 200, {"Content-Type": "application/json"}, \
                    json.dumps({"url": new}).replace("/", "\\/")
            if path in files:
                return 200, {"Content-Type": kind, **(extra or {})}, files[path]
            return 404, {"Content-Type": "text/html"}, "<p>Not here</p>"
        site = Server(self, answer)
        ctx = self.context(site.url + "/", safe=False)
        form = Form(site.url + "/", site.url + "/upload", "POST", "multipart/form-data", "")
        form.add("photo", "", "file")
        ctx.crawl = SimpleNamespace(forms=[(form.page, form)], pages={})  # type: ignore[assignment]
        FileUpload().run(ctx)
        return {(kind, detail) for kind, _, detail in self.reported()}

    def test_a_page_in_an_upload_is_found_under_its_new_name(self):
        """The answer of the upload names the new address."""
        self.assertIn(("upload", "inline.html"), self.upload("text/html"))

    def test_downloads_and_plain_text_are_harmless(self):
        """A browser does not run a script in such files."""
        self.assertEqual(self.upload("text/plain"), set())
        self.assertEqual(self.upload("text/html", {"Content-Disposition": "attachment"}), set())
        self.assertEqual(self.upload("text/html", {"Content-Security-Policy": "sandbox"}), set())


# -- WebSockets ------------------------------------------------------------------------------------
class FakeProbe:
    """Stands in for WsProbe: `doors` are the results of connect(), one after the other, and
    talk(message) gives the replies (None: the server hangs up)."""

    def __init__(self, doors=(), talk=None):
        """`connections` counts the calls of connect()."""
        self.doors, self.talk, self.connections = list(doors), talk, 0

    def connect(self, *_, **__):
        """(socket or None, HTTP status or None)"""
        self.connections += 1
        ws = SimpleNamespace(close=lambda: None)
        return (ws, 101) if not self.doors else \
            (ws if self.doors[0] == 101 else None, self.doors.pop(0))

    def exchange(self, ws, url, message):
        """The replies to one message."""
        return self.talk(message) if self.talk else []


class WebSockets(CheckCase):
    URL = "ws://127.0.0.1/live"

    def hijack(self, *doors):
        """Two handshakes: a foreign website with the cookie, then nobody."""
        WebSocketChecks._hijack(self.context(), FakeProbe(doors), self.URL, "http://127.0.0.1")
        return self.reported()

    def test_who_may_connect(self):
        self.assertEqual(self.hijack(101, 401), [("websocket", "high", "cswsh")])
        self.assertEqual(self.hijack(101, 101), [("websocket", "medium", "cswsh-any-origin")])
        self.assertEqual(self.hijack(403), [])
        # the network failed in the second try: not a refusal, so no proof
        self.assertEqual(self.hijack(101, None), [])

    def talk(self, reply, messages=('{"text": "hi"}',)):
        """Send the odd messages to a server that answers with reply(message)."""
        self.probe = FakeProbe(talk=reply)
        WebSocketChecks()._inject(self.context(), self.probe, self.URL, "http://127.0.0.1",
                                  list(messages))
        return self.reported()

    def test_a_reflection_inside_json_is_seen(self):
        r"""JSON writes a quote as \", which used to hide the reflected text."""
        def reply(message):
            """Send the text on to everybody, unchanged."""
            return [json.dumps({"from": "ann", "text": json.loads(message)["text"]})]
        self.assertEqual(self.talk(reply), [("websocket", "medium", "ws-reflection")])

    def test_encoded_text_is_fine(self):
        """The server encodes < and quotes before it sends the text on."""
        def reply(message):
            """Send the text on, encoded."""
            text = json.loads(message)["text"].replace("<", "&lt;").replace('"', "&quot;")
            return [json.dumps({"text": text})]
        self.assertEqual(self.talk(reply), [])

    def test_an_error_that_every_message_causes_proves_nothing(self):
        """Only an error that appears because of the quote counts."""
        error = "You have an error in your SQL syntax; check the manual that corresponds to " \
                "your MySQL server version"
        self.assertEqual(self.talk(lambda message: [error]), [])
        self.assertEqual(self.talk(lambda message: [error] if "'" in message else ["ok"]),
                         [("sqli", "medium", "websocket")])

    def test_a_server_that_hangs_up_is_called_again(self):
        """It closes the connection after odd messages; the next message is still tested."""
        tested = []

        def reply(message):
            """Hang up on the first odd messages."""
            tested.append(message)
            return None if "zqx" in message and len(tested) < 4 else ["ok"]
        self.talk(reply, messages=("one", "two"))
        self.assertGreaterEqual(self.probe.connections, 2)
        self.assertTrue(any("zqx" in message for message in tested[-3:]))


# -- our own behaviour -----------------------------------------------------------------------------
class OurOwnTraffic(CheckCase):
    """What the scanner itself sends and opens."""
    def test_the_session_never_travels_unencrypted(self):
        """The check for http:// must not send the cookie of the https:// site."""
        asked = []

        def request(method, url, **how):
            """Remember the address and whether the session was left out."""
            asked.append((url, how.get("anonymous")))
        ctx = SimpleNamespace(opts=SimpleNamespace(target="https://127.0.0.1/"), crawl=None,
                              request=request)
        PlainHttp().run(ctx, "https://127.0.0.1/")
        self.assertEqual(asked, [("http://127.0.0.1/", True)])

    def test_cookies_can_be_replaced_for_one_request(self):
        """One cookie as a pair, or several as a dict; the others stay."""
        ctx = self.context()
        for name in ("a", "b"):
            ctx.profile.set_cookie(name, "1")

        def sent(override):
            """The Cookie header with these cookies replaced."""
            headers = self.client._headers_for("http://127.0.0.1/", {}, ctx.profile, override)
            return sorted(headers["Cookie"].split("; "))
        self.assertEqual(sent(None), ["a=1", "b=1"])
        self.assertEqual(sent(("a", "2")), ["a=2", "b=1"])
        self.assertEqual(sent({"a": "2", "c": "3"}), ["a=2", "b=1", "c=3"])

    def test_two_listeners_never_share_a_port(self):
        """On Windows they could: the callbacks of one scan reached the other."""
        address = f"127.0.0.1:{free_port()}"
        first = Listener(address, public=address, printer=lambda *_: None)
        self.addCleanup(first.close)
        with self.assertRaisesRegex(ValueError, "--oast-listen: cannot listen on"):
            Listener(address, public=address, printer=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
