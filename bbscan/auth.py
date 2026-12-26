"""Logging in, and staying logged in.

An AuthProfile is one account: a cookie jar plus login headers (bearer
tokens, API keys). Ways to get a session:

* a pasted cookie, a cookie file, headers or a bearer token
* the site's own login form, also in two pages, with a one-time code (TOTP)
* a login script with several steps (JSON or TOML)
* OAuth2 client credentials, or a command that prints a token
* a person who logs in in a real browser (browser.py)

Staying logged in: every answer is checked for signs that the session ended
(a redirect to the login page, a logged-out text, 401 with a token, or a
missing logged-in text on a regular check). The profile then logs in again,
one worker at a time, and the request is repeated once.
"""

# A profile belongs to one account. Its cookies and access tokens are private even when
# an error message would be useful for debugging.
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlparse

from .formsubmit import form_pairs
from .htmlparse import parse_page
from .http import ScanStopped, _requests

# Cookie names that usually hold a login session.
SESSION_COOKIE = re.compile(
    r"(?i)sess|sid$|^sid|auth|token|jwt|login|remember|connect\.sid|phpsessid|jsessionid|"
    r"asp\.net_sessionid|laravel_session|_session")
# Form fields that ask for a one-time code, and field names that hold a user name.
OTP_FIELD = re.compile(r"(?i)otp|totp|mfa|2fa|two.?factor|one.?time|verification.?code|"
                       r"auth.?code|passcode|security.?code")
USER_FIELD_HINT = re.compile(r"(?i)user|login|email|mail|name|account|ident")
# A field that is only called "code" may be a coupon field: the page has to explain it.
_CODE_PAGE = re.compile(r"(?i)one.?time|verif|authenticat|two.?(?:factor|step)|2.?fa|mfa|otp|"
                        r"security code|\d.?digit")
# An answer that says no while the HTTP status says 200: a page, and a JSON answer.
_REFUSED = re.compile(r"(?i)\b(?:invalid|incorrect|wrong|unknown)\s+(?:user|e-?mail|login|"
                      r"password|credential|name|code)|\b(?:login|sign.?in|authentication)\s+"
                      r"(?:has\s+)?failed")
_JSON_REFUSED = re.compile(r"(?i)invalid|incorrect|wrong|failed|denied|unauthori[sz]ed|not found")
_OTHER_FORM = re.compile(r"(?i)regist|sign.?up|create|reset|forgot|recover")
# Scripts and tags. What is left of a page is roughly what a person sees.
_NOT_VISIBLE = re.compile(r"(?is)<(script|style|template)\b.*?</\1\s*>|<[^>]+>")

TOTP_PERIOD = 30
# Three new logins in a row that did not help: stop trying for this many seconds.
MAX_USELESS, PAUSE_SECONDS = 3, 300
# The sign that needs a second look when the login page is the start page.
TO_LOGIN = "redirected to the login page"

LoginFn = Callable[[Any, "AuthProfile"], bool]


# -- one-time codes ----------------------------------------------------------------
def totp(secret, for_time=None, digits=6, period=TOTP_PERIOD, algorithm="sha1"):
    """The code an authenticator app shows (RFC 6238), standard library only."""
    clean = re.sub(r"[\s-]", "", secret).upper()
    clean += "=" * (-len(clean) % 8)
    key = base64.b32decode(clean)
    counter = int((time.time() if for_time is None else for_time) // period)
    mac = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algorithm)).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def check_totp_secret(secret):
    """Raise a clear error for a mistyped --totp-secret before the scan starts."""
    try:
        totp(secret)
    except ValueError as exc:           # the secret itself must not be printed
        raise ValueError(f"--totp-secret is not a valid base32 secret ({exc})") from exc


def _path(url):
    """The path of a URL without a trailing slash: "" for the start page."""
    return urlparse(url or "").path.rstrip("/")


class _Target:
    """The two attributes of a request that the cookie library reads."""

    __slots__ = ("url", "headers")

    def __init__(self, url):
        """Without headers: the library only compares the address."""
        self.url = url
        self.headers: dict[str, str] = {}


# -- one account ---------------------------------------------------------------------
class AuthProfile:
    """One account: its cookies, its headers and how to log it in."""

    def __init__(self, name="user1", printer=print):
        self.name = name
        self.printer = printer
        self.jar = _requests().cookies.RequestsCookieJar()
        self.headers: dict[str, str] = {}
        # -- how to log in (login_fn is None when there is nothing to log in with)
        self.login_fn: LoginFn | None = None
        self.login_url: str | None = None
        self.token_auth = False                 # the session is a header, not a cookie
        self.expires_at: float | None = None    # time.time() when the token must be renewed
        # -- how to notice that the session ended
        self.logged_in_rx: re.Pattern[str] | None = None
        self.logged_out_rx: re.Pattern[str] | None = None
        self.check_url: str | None = None
        self.check_every = 100                  # requests between two regular checks
        # -- what happened so far
        self.authenticated = False              # the last login worked
        self.relogins = 0
        self.observations: list[dict[str, Any]] = []    # turned into findings by the engine
        self.generation = 0                     # number of logins, successful or not
        self.code_reused = False                # the last one-time code was sent before
        self._last_code: str | None = None
        self._useless = 0                       # new logins in a row that did not help
        self._paused_until = float("-inf")
        self._restricted: set[str] = set()      # pages this user may never open
        self._count = 0
        self._login_lock = threading.Lock()     # held during a login
        self._count_lock = threading.Lock()     # guards the counters

    # -- cookies --------------------------------------------------------
    def cookie_header(self, url):
        """The Cookie header a browser would send to this URL, or None."""
        target: Any = _Target(url)
        return _requests().cookies.get_cookie_header(self.jar, target)

    def absorb(self, r):
        """Store the cookies an answer sets."""
        _requests().cookies.extract_cookies_to_jar(self.jar, r.request, r.raw)

    def set_cookie(self, name, value, domain="", path="/", secure=False, samesite=None):
        """Add one cookie the user gave us or a browser held. Without a domain it
        is sent to every host in scope."""
        if domain and "." not in domain:
            domain += ".local"          # what the cookie library calls a host like "localhost"
        # browser exports have their own words for SameSite=None and "not set"
        if samesite == "no_restriction":
            samesite = "None"
        if samesite is None:
            rest = {"Given": ""}        # "a=1; b=2" says nothing about its settings
        else:
            rest = {} if samesite == "unspecified" else {"SameSite": samesite}
        self.jar.set(name, value, domain=domain, path=path, secure=secure, rest=rest)

    def cookies(self):
        """[(name, value)] of all cookies."""
        with self.jar._cookies_lock:            # a download thread may be adding one
            stored: list[Any] = list(self.jar)
        return [(c.name, c.value) for c in stored]

    def cookie_map(self):
        """{name: value}; the first one wins when a name is used twice."""
        out = {}
        for n, v in self.cookies():
            out.setdefault(n, v)
        return out

    def describe(self):
        """One line for the report. Names only, never values."""
        bits = []
        if self.login_fn is not None:
            bits.append("logged in" if self.authenticated else "LOGIN FAILED")
        if self.cookies():
            bits.append(f"{len(self.cookies())} cookie(s)")
        if self.headers:
            bits.append("headers: " + ", ".join(sorted(self.headers)))
        return "; ".join(bits) or "anonymous"

    # -- noticing that the session ended ---------------------------------------------
    def can_relogin(self):
        """Is there a way to log in, and is it worth trying right now?"""
        return self.login_fn is not None and time.monotonic() >= self._paused_until

    def looks_logged_out(self, resp):
        """Why this answer suggests that the session ended; "" if it does not."""
        if not self.can_relogin():
            return ""
        if self.logged_out_rx is not None and resp.body and resp.is_html \
                and self.logged_out_rx.search(resp.text):
            return self._unless_restricted(resp, "the logged-out text appeared")
        if resp.status == 401 and self.token_auth:
            return self._unless_restricted(resp, "the token was refused (HTTP 401)")
        if self.login_url and resp.is_redirect and resp.location \
                and _path(resp.location) == _path(self.login_url):
            return self._unless_restricted(resp, TO_LOGIN)
        return ""

    def _unless_restricted(self, resp, reason):
        """Ignore the sign on a page that shows it right after a login as well."""
        return "" if _path(resp.url) in self._restricted else reason

    def ensure_fresh(self, client):
        """Before a request: renew an expired token, check the session now and then."""
        if not self.can_relogin():
            return
        seen = self.generation
        if self.expires_at is not None and time.time() >= self.expires_at:
            self.relogin(client, "the token expired", seen)
            return
        if self.logged_in_rx is None or not self.check_url:
            return
        with self._count_lock:
            self._count += 1
            due = self._count % self.check_every == 0
        if due:
            r = client.request("GET", self.check_url, profile=self, internal=True,
                               retry_auth=False, trusted=True)
            if r is not None and not self.logged_in_rx.search(r.text):
                self.relogin(client, "the logged-in text is missing", seen)

    # -- logging in ----------------------------------------------------------------------
    def login(self, client):
        """The first login of a scan. True when it worked or none is needed."""
        if self.login_fn is None:
            return True
        with self._login_lock:
            return self._try_login(client)

    def relogin(self, client, reason="the session looks lost", seen=None):
        """Log in again. True when the caller should repeat its request.

        `seen` is the login number (`generation`) from before the caller's
        request. When it is no longer the current one, another worker logged
        in meanwhile and the request only has to be repeated.
        """
        if not self.can_relogin():
            return False
        with self._login_lock:
            if seen is not None and seen != self.generation:
                return self.authenticated
            # When the login page is the start page, a redirect there can also be
            # the normal end of an action. Look at the page before logging in.
            if reason == TO_LOGIN and not _path(self.login_url) \
                    and not self._asks_for_password(client):
                return False
            self.printer(f"[auth] {self.name}: {reason} - logging in again")
            self.relogins += 1
            ok = self._try_login(client)
        if not ok:
            self._note(useless=True)
        return ok

    def after_retry(self, resp):
        """Tell the profile how the request repeated after a new login went."""
        still_out = bool(self.looks_logged_out(resp))
        if still_out and len(self._restricted) < 1000:
            # Logged in a moment ago and still sent away: this user may not
            # open the page. It says nothing about the session any more.
            self._restricted.add(_path(resp.url))
        self._note(useless=still_out)

    def _note(self, useless):
        """Count new logins that did not help, and pause after a few of them.

        This protects the account from being locked and the scan from logging
        in once per request when a setting is wrong.
        """
        with self._count_lock:
            self._useless = self._useless + 1 if useless else 0
            if self._useless < MAX_USELESS:
                return
            self._useless = 0
            self._paused_until = time.monotonic() + PAUSE_SECONDS
        self.printer(f"[auth] {self.name}: logging in again does not help - no more attempts for "
                     f"{PAUSE_SECONDS // 60} minutes (check the credentials and "
                     f"--logged-out-regex)")

    def _asks_for_password(self, client):
        """Does the login page show a password field to our current session?"""
        r = client.request("GET", self.login_url, profile=self, internal=True,
                           retry_auth=False, trusted=True)
        return r is not None and r.is_html and any(
            f.has_password for f in parse_page(r.url, r.text, keep_inline_js=False).forms)

    def one_time_code(self, secret):
        """The current one-time code. Remembers whether it was sent before."""
        code = totp(secret)
        self.code_reused = code == self._last_code
        self._last_code = code
        return code

    def _try_login(self, client):
        """Log in; once more if only a used-up one-time code was in the way."""
        ok = self._run_login(client)
        if not ok and self.code_reused:
            # Servers refuse a one-time code they already accepted.
            wait = TOTP_PERIOD - time.time() % TOTP_PERIOD + 1
            self.printer(f"[auth] {self.name}: waiting {wait:.0f}s for the next one-time code")
            if client.stop_event.wait(wait):
                raise ScanStopped("stopped")
            ok = self._run_login(client)
        self.generation += 1
        self.authenticated = ok
        return ok

    def _run_login(self, client):
        """Call the login function; a broken login must not end the scan."""
        self.code_reused = False
        if self.login_fn is None:
            return False
        try:
            return bool(self.login_fn(client, self))
        except ScanStopped:
            raise
        except Exception as exc:
            self.printer(f"[auth] {self.name}: login failed: {exc}")
            return False


# -- cookies the user already has --------------------------------------------------
def apply_cookie_string(profile, cookie_string):
    """--cookie "a=1; b=2". A copied "Cookie: a=1; b=2" line works too."""
    text = re.sub(r"(?i)^\s*cookie\s*:", "", cookie_string or "")
    for part in text.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                profile.set_cookie(k.strip(), v.strip())


def _expired(value):
    """Is this expiry date (seconds or milliseconds) in the past? 0 and -1 mean never."""
    try:
        when = float(value)
    except (TypeError, ValueError):
        return False
    if when > 1e11:
        when /= 1000
    return 0 < when < time.time()


def _json_cookies(data, notes):
    """Cookies of a browser extension export or a Playwright storage state."""
    listed = data.get("cookies") if isinstance(data, dict) else data
    for c in listed if isinstance(listed, list) else ():
        if isinstance(c, dict) and c.get("name"):
            yield (str(c["name"]), str(c.get("value", "")), c.get("domain") or "",
                   c.get("path") or "/", bool(c.get("secure")), c.get("sameSite"),
                   c.get("expirationDate", c.get("expires")))
    # A storage state also lists what the site keeps in localStorage. Such a token is
    # sent as a header by the site's own JavaScript, so it cannot be used as a cookie.
    origins = data.get("origins") if isinstance(data, dict) else None
    for origin in origins if isinstance(origins, list) else ():
        for item in origin.get("localStorage") or []:
            if re.search(r"(?i)token|auth|jwt|session", item.get("name", "")):
                notes.append(f"token in browser storage: {origin.get('origin')} "
                             f"localStorage[{item['name']}] - pass it with --bearer or --header "
                             f"if the app sends it as a header")


def _netscape_cookies(text):
    """Cookies of a cookies.txt file: seven columns separated by tabs."""
    for line in text.splitlines():
        # "#HttpOnly_" marks a real cookie, any other "#" a comment
        line = line.removeprefix("#HttpOnly_")
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            domain, _, path, secure, expires, name, value = parts[:7]
            yield (name, value.strip(), domain, path or "/", secure.upper() == "TRUE", None,
                   expires)


def load_cookie_file(profile, path):
    """Load cookies.txt, a JSON cookie export or a Playwright storage state.
    Returns (number of cookies, [things the user should know])."""
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    notes: list[str] = []
    if text.lstrip().startswith(("[", "{")):
        found = _json_cookies(json.loads(text), notes)
    else:
        found = _netscape_cookies(text)
    count = old = 0
    for name, value, domain, cookie_path, secure, samesite, expires in found:
        profile.set_cookie(name, value, domain=domain.lstrip("."), path=cookie_path,
                           secure=secure, samesite=samesite)
        count += 1
        old += _expired(expires)
    if not count:
        notes.append("the file contains no cookies")
    elif old:
        notes.append(f"{old} of {count} cookie(s) are past their expiry date - log in again and "
                     f"export them once more if the scan looks logged out")
    return count, notes


# -- form login --------------------------------------------------------------------
def _request(client, profile, method, url, **kw):
    """Send a login request, and say why when the safety rules refuse it."""
    submits = method != "GET"
    r = client.request(method, url, profile=profile, persist_cookies=True, unsafe_ok=submits,
                       retry_auth=False, internal=True, trusted=True, **kw)
    if r is None:
        why = client.refusal(method, url, form_submission=submits or "params" in kw,
                             unsafe_ok=True)
        if why:
            hint = {"out of scope": f" - add --scope {urlparse(url).hostname}",
                    "safe mode: form submission not allowed": " - allow it with --allow-form"}
            profile.printer(f"[login] {profile.name}: {method} {url} was not sent: "
                            f"{why}{hint.get(why, '')}")
    return r


def _send_form(client, profile, method, action, pairs):
    """Submit fields: in the URL for a GET form, else in the body."""
    if method == "GET":
        return _request(client, profile, method, action, params=pairs)
    return _request(client, profile, method, action, data=pairs)


def _pick_login_form(forms, userfield, passfield):
    """The form to fill in: one with a password, else one that asks for the user."""
    def rank(form):
        # A page can hold a registration form too: it repeats the password field.
        passwords = sum(t == "password" for _, t in form.fields.values())
        return passwords != 1, bool(_OTHER_FORM.search(form.action or ""))

    with_password = [f for f in forms if f.has_password or passfield in f.fields]
    if with_password:
        return min(with_password, key=rank)
    for form in forms:
        if userfield in form.fields or any(
                t == "email" or (t in ("text", "tel") and USER_FIELD_HINT.search(n))
                for n, (_, t) in form.fields.items()):
            return form
    return None


def _guess_fields(form, userfield, passfield):
    """The real names of the two fields, when the form uses other names."""
    types = {name: field[1] for name, field in form.fields.items()}
    if passfield not in types:
        passfield = next((n for n, t in types.items() if t == "password"), passfield)
    if userfield not in types:
        texts = [n for n, t in types.items() if t in ("text", "email", "tel") and n != passfield]
        hinted = [n for n in texts if USER_FIELD_HINT.search(n)]
        userfield = (hinted or texts or [userfield])[0]
    return userfield, passfield


def _session_values(profile):
    """{name: value} of the cookies that look like a session."""
    return {n: v for n, v in profile.cookies() if SESSION_COOKIE.search(n)}


def make_form_login(login_url, user, password, userfield="username", passfield="password",
                    totp_secret=None):
    """Login function that fills in the site's own login form."""
    def do_login(client, profile):
        resp = _request(client, profile, "GET", login_url)
        before = {n for n, _ in profile.cookies()}
        pre_session = _session_values(profile)
        method, action = "POST", login_url
        login_pages = {_path(login_url)}
        complete = False                        # the password was sent
        # Usually one round. Some sites ask for the user name first and for the
        # password on the next page.
        for step in range(3):
            forms = parse_page(resp.url, resp.text, keep_inline_js=False).forms \
                if resp is not None and resp.is_html else []
            form = _pick_login_form(forms, userfield, passfield)
            if step and (form is None or not (form.has_password or passfield in form.fields)):
                break                           # nothing left to fill in
            if form is None:
                # No form in the HTML (built by JavaScript?): send the usual fields.
                complete, pairs = True, [(userfield, user), (passfield, password)]
            else:
                method = form.method if form.method in ("GET", "POST") else "POST"
                action = form.action or login_url
                uf, pf = _guess_fields(form, userfield, passfield)
                complete = form.has_password or pf in form.fields
                creds = {uf: user, pf: password} if complete else {uf: user}
                # Everything a browser would send: hidden fields, choices and the
                # button. Empty fields stay empty: some exist only to catch robots.
                pairs = form_pairs(form, creds, fill=False)
                if not step:                    # fields that only JavaScript would add
                    pairs += [(n, v) for n, v in creds.items() if n not in form.fields]
            login_pages.add(_path(action))
            resp = _send_form(client, profile, method, action, pairs)
            if complete:
                break
        resp = _second_factor(client, profile, resp, totp_secret)
        # -- did it work?
        gained = {n for n, _ in profile.cookies()} - before
        ok = complete and _logged_in(client, profile, resp, gained, login_pages)
        if ok:
            _check_fixation(client, profile, action, pre_session, gained)
        elif not complete:
            profile.printer(f"[login] {profile.name}: the site took the user name but showed no "
                            f"password page (single sign-on?) - try --browser-login")
        profile.printer(f"[login] {profile.name}: {method} {action} -> "
                        f"{resp.status if resp is not None else 'no answer'}   "
                        f"new cookies: {sorted(gained) or 'none'}")
        profile.printer(f"[login] {profile.name}: looks authenticated" if ok else
                        f"[login] {profile.name}: WARNING - login likely FAILED; coverage for "
                        f"this profile will be ANONYMOUS")
        return ok
    return do_login


def _second_factor(client, profile, resp, totp_secret):
    """Answer a page that asks for a one-time code; other pages pass through."""
    if resp is None or not resp.is_html:
        return resp
    text = resp.text
    for form in parse_page(resp.url, text, keep_inline_js=False).forms:
        otp = next((n for n, (_, t) in form.fields.items() if t not in ("hidden", "submit") and (
            OTP_FIELD.search(n) or (n.lower() == "code" and _CODE_PAGE.search(text)))), None)
        if otp is None:
            continue
        if not totp_secret:
            profile.printer("[login] a one-time-code step was found; pass --totp-secret, a "
                            "--login-script or --browser-login to complete it")
            return resp
        pairs = form_pairs(form, {otp: profile.one_time_code(totp_secret)}, fill=False)
        action = form.action or resp.url
        profile.printer(f"[login] {profile.name}: submitting one-time code to {action}")
        return _send_form(client, profile, form.method, action, pairs)
    return resp


def _logged_in(client, profile, resp, gained, login_pages):
    """Did the login work? The user's own text decides if there is one, else signs."""
    if profile.logged_in_rx is not None:
        if profile.check_url:
            resp = _request(client, profile, "GET", profile.check_url)
        return resp is not None and bool(profile.logged_in_rx.search(resp.text))
    if resp is None or resp.status >= 400:
        return False
    if resp.is_redirect:                        # a redirect the client did not follow
        return _path(resp.location) != _path(profile.login_url)
    if resp.is_html:
        if profile.logged_out_rx is not None and profile.logged_out_rx.search(resp.text):
            return False
        if _REFUSED.search(_NOT_VISIBLE.sub(" ", resp.text)):
            return False
        # The login page again means "no", whatever cookies came with it: many
        # frameworks store the error message for the next page in a new cookie.
        if any(f.has_password for f in parse_page(resp.url, resp.text, False).forms):
            return bool(gained) and _path(resp.url) not in login_pages
    elif "json" in resp.content_type.lower() and not gained:
        return not _JSON_REFUSED.search(resp.text[:2000])
    return True


def _check_fixation(client, profile, action, pre_session, gained):
    """Session fixation: does a cookie from before the login carry the login?

    When the login issued a NEW session cookie, the old one is sent alone to the
    logged-in page (needs --logged-in-regex). Without that proof nothing is
    reported, because an unchanged cookie may simply have another purpose.
    """
    now = _session_values(profile)
    kept = sorted(n for n, v in pre_session.items() if now.get(n) == v)
    if not kept:
        return
    names = ", ".join(kept)
    new = [n for n in gained if SESSION_COOKIE.search(n)] + \
        [n for n, v in now.items() if n in pre_session and pre_session[n] != v]
    if not new:
        profile.observations.append({
            "type": "session-fixation", "confidence": "medium", "url": action,
            "evidence": f"session cookie(s) {names} kept the same value before and after "
                        f"login and no new session cookie was issued", "detail": ",".join(kept)})
        return
    if profile.logged_in_rx is None or not profile.check_url:
        return
    old = "; ".join(f"{n}={pre_session[n]}" for n in kept)
    r = client.request("GET", profile.check_url, headers={"Cookie": old}, anonymous=True,
                       retry_auth=False, internal=True, trusted=True)
    if r is not None and r.body and profile.logged_in_rx.search(r.text):
        profile.observations.append({
            "type": "session-fixation", "confidence": "high", "url": action,
            "evidence": f"the pre-login cookie(s) {names} alone (without the new "
                        f"{', '.join(sorted(set(new)))}) are logged in after login",
            "detail": ",".join(kept)})


# -- login script: any number of requests ------------------------------------------
_VAR = re.compile(r"\{\{\s*([A-Za-z0-9_:.\-]+)\s*\}\}")
_SCRIPT_KEYS = {"steps", "step", "set_headers", "name", "description"}
_STEP_KEYS = {"name", "method", "url", "headers", "form", "json", "body", "follow_redirects",
              "expect", "expect_status", "extract", "extract_json", "extract_header"}


def _only_known(table, known, where):
    """A misspelled key would silently be ignored: name it instead."""
    unknown = sorted(k for k in table if k not in known and not str(k).startswith("_"))
    if unknown:
        raise ValueError(f"login script {where}: unknown key {', '.join(unknown)} "
                         f"(known: {', '.join(sorted(known))})")


def load_login_script(path):
    """Read and check a login script. See docs/LOGIN.md for the format."""
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8-sig")
    if str(path).lower().endswith(".toml"):
        import tomllib                          # needs Python 3.11, so only when used
        data = tomllib.loads(text)
    else:
        data = json.loads(text)
    # Every mistake found here is one the user does not have to find mid-scan.
    steps = (data.get("steps") or data.get("step")) if isinstance(data, dict) else None
    if not isinstance(steps, list) or not steps:
        raise ValueError("login script needs a non-empty 'steps' list")
    _only_known(data, _SCRIPT_KEYS, "top level")
    for i, step in enumerate(steps, 1):
        if not isinstance(step, dict) or not isinstance(step.get("url"), str):
            raise ValueError(f"login script step {i} needs a 'url'")
        _only_known(step, _STEP_KEYS, f"step {i}")
        for key in ("headers", "extract", "extract_json", "extract_header"):
            if not isinstance(step.get(key, {}), dict):
                raise ValueError(f"login script step {i}: '{key}' must be a table of names "
                                 f"and values")
        for rx in [step.get("expect", ""), *step.get("extract", {}).values()]:
            try:
                re.compile(rx)
            except (re.error, TypeError) as exc:
                raise ValueError(f"login script step {i}: bad pattern {rx!r}: {exc}") from exc
    return dict(data, steps=steps)


def _json_get(obj, path):
    """Follow a dotted path such as data.tokens.0.value."""
    for part in path.split("."):
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


def make_script_login(script, variables, totp_secret=None):
    """Login function that runs the steps of a login script in order."""
    steps = script["steps"]

    def fill(value: Any, env, profile) -> Any:
        """Replace every {{name}} inside a value, a list or a table."""
        if isinstance(value, dict):
            return {k: fill(v, env, profile) for k, v in value.items()}
        if isinstance(value, list):
            return [fill(v, env, profile) for v in value]
        if not isinstance(value, str):
            return value

        def replacement(m):
            """The value of one {{name}}: a one-time code, an environment variable, or something
            that was given or extracted before."""
            name = m.group(1)
            if name == "totp":
                if not totp_secret:
                    raise ValueError("login script uses {{totp}} but no --totp-secret was given")
                return profile.one_time_code(totp_secret)
            if name.startswith("env:"):
                if name[4:] not in os.environ:
                    raise ValueError(f"environment variable {name[4:]} is not set")
                return os.environ[name[4:]]
            if name not in env:
                raise ValueError(f"login script variable {{{{{name}}}}} is not defined")
            return str(env[name])
        return _VAR.sub(replacement, value)

    def do_login(client, profile):
        env = dict(variables)
        resp = None

        def failed(i, why):
            """Say which step went wrong. The answer (False) is the result of the login."""
            profile.printer(f"[login] {profile.name}: step {i} {why}")
            return False

        for i, step in enumerate(steps, 1):
            # -- send the request of this step
            method = str(step.get("method", "GET")).upper()
            url = fill(step["url"], env, profile)
            if resp is not None:
                url = urljoin(resp.url, url)    # "/next" continues on the same site
            kw: dict[str, Any] = {}
            if "form" in step:
                kw["data" if method != "GET" else "params"] = fill(step["form"], env, profile)
            if "json" in step:
                kw["json_body"] = fill(step["json"], env, profile)
            if "body" in step:
                kw["content"] = str(fill(step["body"], env, profile)).encode("utf-8")
            if "headers" in step:
                kw["headers"] = fill(step["headers"], env, profile)
            resp = _request(client, profile, method, url,
                            allow_redirects=step.get("follow_redirects", True), **kw)
            # -- is the answer the expected one?
            if resp is None:
                return failed(i, f"({method} {url}) got no answer")
            if "expect_status" in step and resp.status != int(step["expect_status"]):
                return failed(i, f"returned {resp.status}, expected {step['expect_status']}")
            if "expect" in step and not re.search(step["expect"], resp.text):
                return failed(i, "did not match expect")
            # -- keep values for later steps
            for name, rx in (step.get("extract") or {}).items():
                m = re.search(rx, resp.text)
                if not m:
                    return failed(i, f"could not extract {name}")
                env[name] = m.group(1) if m.groups() else m.group(0)
            for name, path in (step.get("extract_json") or {}).items():
                try:
                    env[name] = _json_get(resp.json(), path)
                except (ValueError, KeyError, IndexError, TypeError):
                    return failed(i, f"JSON has no {path}")
            for name, header in (step.get("extract_header") or {}).items():
                if header not in resp.headers:
                    return failed(i, f"answer has no {header} header")
                env[name] = resp.headers[header]
        # -- headers for the rest of the scan, e.g. the token that was extracted
        for k, v in (script.get("set_headers") or {}).items():
            profile.headers[k] = str(fill(v, env, profile))
            if k.lower() == "authorization":
                profile.token_auth = True
        if profile.logged_in_rx is not None and \
                not _logged_in(client, profile, resp, (), ()):
            profile.printer(f"[login] {profile.name}: WARNING - the script ran, but the page "
                            f"does not show the --logged-in-regex text")
            return False
        profile.printer(f"[login] {profile.name}: login script completed ({len(steps)} steps)")
        return True
    return do_login


# -- OAuth2 client credentials -------------------------------------------------------
def make_oauth_login(token_url, client_id, client_secret, scope=None, audience=None):
    """Login function that fetches a token for a program (no person involved)."""
    def do_login(client, profile):
        data = {"grant_type": "client_credentials", "client_id": client_id,
                "client_secret": client_secret}
        if scope:
            data["scope"] = scope
        if audience:
            data["audience"] = audience
        r = client.request("POST", token_url, data=data, anonymous=True, unsafe_ok=True,
                           retry_auth=False, internal=True, trusted=True)
        try:
            body = r.json() if r is not None else {}
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        if r is None or r.status != 200 or not body.get("access_token"):
            # "error" is a fixed code such as invalid_client, safe to show
            profile.printer(f"[auth] OAuth token request failed "
                            f"({r.status if r is not None else 'no answer'}"
                            f"{', ' + str(body['error'])[:60] if body.get('error') else ''})")
            return False
        kind = str(body.get("token_type") or "Bearer")
        kind = "Bearer" if kind.lower() == "bearer" else kind
        profile.headers["Authorization"] = f"{kind} {body['access_token']}"
        profile.token_auth = True
        # Renew half a minute early, so no request is sent with a dead token.
        try:
            lifetime = int(body.get("expires_in") or 0)
        except (TypeError, ValueError):
            lifetime = 0
        profile.expires_at = time.time() + max(10, lifetime - 30) if lifetime > 0 else None
        profile.printer(f"[auth] {profile.name}: OAuth token obtained"
                        + (f" (expires in {lifetime}s)" if lifetime > 0 else ""))
        return True
    return do_login


# -- token command ------------------------------------------------------------------
def make_token_command(command):
    """Login function that runs a command; it prints a bare token or 'Header: value' lines.

    The command line comes only from the user's own --token-cmd flag or config
    file (never from scanned content) and runs through the shell on purpose,
    so pipelines such as `aws ... | jq -r .token` work.
    """
    def do_login(client, profile):
        try:
            out = subprocess.run(command, shell=True, capture_output=True, text=True,
                                 errors="replace", timeout=120, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            # the message of a timeout repeats the command, which may hold a secret
            profile.printer(f"[auth] token command failed: {type(exc).__name__}")
            return False
        lines = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
        if out.returncode != 0 or not lines:
            profile.printer(f"[auth] token command exited {out.returncode}"
                            + ("" if lines else " and printed nothing"))
            return False
        headers = [ln for ln in lines if re.match(r"^[A-Za-z0-9-]+:\s", ln)]
        for ln in headers:
            k, v = ln.split(":", 1)
            profile.headers[k.strip()] = v.strip()
        if not headers:
            profile.headers["Authorization"] = f"Bearer {lines[0]}"
        profile.token_auth = True
        profile.printer(f"[auth] {profile.name}: token command supplied "
                        f"{', '.join(sorted(profile.headers))}")
        return True
    return do_login
