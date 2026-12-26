"""Weak login tokens.

* weak-token: fresh session IDs are collected without logging in
  (--token-samples, default 20) and tested for sequences, timestamps and low
  entropy (randomness, measured per character position).
* jwt: JSON Web Tokens found in the session (Authorization header or a
  cookie) are decoded and checked offline (guessable HMAC secret, no expiry,
  sensitive claims), then actively: is a token with ``alg: none`` or a broken
  signature accepted? "Accepted" means that the answer shows what only the
  logged-in user sees, while a garbage token does not show it.
"""

# Session tokens can grant access to private accounts. Keep actual token values out of
# comments, shared logs and example reports.
import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections import Counter
from typing import Any

from . import Check, register
from .compare import pieces_of
from .passive import is_deletion, parse_set_cookie
from ..auth import SESSION_COOKIE

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
SENSITIVE_CLAIM = re.compile(r"(?i)pass(word|wd)?$|^pwd$|secret|ssn|credit.?card|card.?number|cvv|"
                             r"private.?key|api.?key")
# Secrets from tutorials, framework defaults and the usual bad passwords.
WEAK_SECRETS = (
    "secret", "secretkey", "secret_key", "secret-key", "jwt_secret", "jwtsecret", "jwt-secret",
    "JWT_SECRET", "SECRET_KEY", "your-256-bit-secret", "your-384-bit-secret",
    "your-512-bit-secret", "your_jwt_secret", "your-secret-key", "your_secret_key",
    "changeme", "change_me", "changeit", "password", "Password", "password123", "123456",
    "12345678", "123456789", "1234", "admin", "key", "private", "default", "test", "testing",
    "dev", "development", "prod", "production", "qwerty", "letmein", "supersecret",
    "super-secret", "super_secret", "mysecret", "my_secret", "my-secret", "my-secret-key",
    "s3cr3t", "secret123", "jwt", "token", "auth", "authsecret", "hmac", "signingkey",
    "signing-key", "app_secret", "appsecret", "application_secret", "shhhhh", "shhhh",
    "keyboard cat", "abc123", "pass", "root", "toor", "laravel", "django-insecure", "rails",
    "flask", "node", "express", "spring", "secretOrPrivateKey", "AllYourBase", "Bearer",
    "example", "sample", "demo", "null", "none", "")
MAX_LIFETIME_DAYS = 30


# -- reading and forging a JWT ----------------------------------------------------------
def b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url(data):
    """Base64 the way tokens write it: other characters, no = at the end."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_jwt(token):
    """(header, claims, and the three encoded parts), or None if it is no JWT."""
    try:
        h, p, s = token.split(".")
        header, claims = json.loads(b64url_decode(h)), json.loads(b64url_decode(p))
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    return header, claims, h, p, s


def crack_hmac(token, words=WEAK_SECRETS):
    """The signing secret when it is one of `words`. Works offline."""
    d = decode_jwt(token)
    if d is None:
        return None
    header, _, h, p, s = d
    alg = str(header.get("alg", "")).upper()
    hfn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
    if hfn is None:
        return None                     # signed with a private key: nothing to guess
    try:
        sig = b64url_decode(s)
    except ValueError:
        return None
    msg = f"{h}.{p}".encode()
    for w in words:
        if hmac.compare_digest(hmac.new(w.encode(), msg, hfn).digest(), sig):
            return w
    return None


def forge_none(token):
    """[(description, token)] that claim to need no signature ("alg": "none")."""
    d = decode_jwt(token)
    if d is None:
        return []
    out = []
    for alg in ("none", "None", "NONE"):
        h = b64url(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
        out.append((f"alg={alg}", f"{h}.{d[3]}."))
    return out


def tamper_signature(token):
    """The token with a wrong signature, or None when it has none."""
    h, p, s = token.split(".")
    if not s:
        return None
    return f"{h}.{p}.{s[:-4]}{'AAAA' if s[-4:] != 'AAAA' else 'BBBB'}"


# -- session ID randomness -------------------------------------------------------------
# The alphabets session IDs are written in, the smallest first.
_ALPHABETS = ((10, re.compile(r"\d*")), (16, re.compile(r"[0-9a-f]*|[0-9A-F]*")),
              (36, re.compile(r"[0-9a-z]*|[0-9A-Z]*")), (64, re.compile(r"(?s).*")))
# Some frameworks keep the session itself in a signed cookie (Flask, Django, Rails, JWT).
# Such a value is data, not a random number, and may repeat without being a problem.
_SIGNED = re.compile(r"^\.?[\w-]+([.:])[\w-]{5,8}\1[\w-]{27,}$|^[\w+/=%-]+--[0-9a-f]{40,64}$|"
                     r"^eyJ[\w-]+\.")


def _random_entropy(n, size):
    """The entropy n truly random characters from an alphabet show on average.

    Few samples cannot show all of it: five samples never show more than
    log2(5) = 2.3 bits per character, although base64 holds 6.
    """
    p = 1 / size
    repeats = sum(math.comb(n, c) * p ** c * (1 - p) ** (n - c) * c * math.log2(c)
                  for c in range(2, n + 1))
    return math.log2(n) - size / n * repeats


def entropy_bits(samples):
    """Estimated bits of randomness in the IDs, summed over the characters.

    Each position is compared with what random characters would show in the
    same number of samples, so a strong ID looks strong even with 5 samples.
    """
    n = len(samples)
    if n < 2:
        return None
    text = "".join(samples)
    size = next(k for k, rx in _ALPHABETS if rx.fullmatch(text))
    best = _random_entropy(n, size)
    total = 0.0
    for chars in zip(*samples):         # the first characters, the second ones, ...
        shown = math.log2(n) - sum(c * math.log2(c) for c in Counter(chars).values()) / n
        total += math.log2(size) * min(1.0, shown / best)
    return total


def _as_numbers(samples):
    """The IDs as numbers (decimal, else hexadecimal), or [] if they are none."""
    for base, rx in ((10, r"\d{1,19}"), (16, r"[0-9a-fA-F]{1,16}")):
        if all(re.fullmatch(rx, v) for v in samples):
            return [int(v, base) for v in samples]
    return []


def analyse_tokens(samples):
    """(verdict, detail) or None when the tokens look strong."""
    uniq = set(samples)
    if len(samples) >= 3 and len(uniq) == 1:
        return "fixed", "the same session ID was issued to every new visitor"
    if len(uniq) < len(samples) * 0.8:
        return "repeats", f"only {len(uniq)} distinct IDs in {len(samples)} fresh sessions"
    # -- a clock or a counter
    nums = _as_numbers(samples)
    if len(nums) >= 3:
        now, two_days = time.time(), 172800
        if all(abs(x - now) < two_days or abs(x / 1000 - now) < two_days for x in nums):
            return "timestamp", "session IDs are the current time"
        srt = sorted(nums)
        diffs = [b - a for a, b in zip(srt, srt[1:])]
        if max(diffs) <= 1000:
            return "sequential", f"session IDs are sequential (steps {sorted(set(diffs))[:5]})"
    # -- too few possible values
    bits = entropy_bits(samples)
    if bits is not None and bits < 40:
        return "low-entropy", f"about {bits:.0f} bits of randomness measured over " \
                              f"{len(samples)} fresh sessions (64+ recommended)"
    return None


def session_cookies(resp):
    """[(name, value)] of the session cookies an answer sets."""
    out = []
    for raw in resp.set_cookies:
        name, value, attrs = parse_set_cookie(raw)
        value = value.strip().strip('"')
        if value and SESSION_COOKIE.search(name) and not is_deletion(value, attrs):
            out.append((name, value))
    return out


@register
class WeakSessionToken(Check):
    """Visits the site several times like a new visitor and compares the IDs."""
    name = "weak-token"
    kind = "site"
    order = 80
    description = "Collect fresh session IDs and test them for predictability"

    def run(self, ctx, url):
        n = ctx.opts.token_samples
        if url != ctx.opts.target or n <= 0:
            return
        # The login page often issues the session. Never sample a foreign (SSO) host.
        login = ctx.profile.login_url
        places = [url]
        if login and login != url and ctx.client.scope.allows(login):
            places.append(login)
        for place in places:
            samples, first = self._collect(ctx, place, n)
            for name, values in samples.items():
                if len(values) >= min(n, 5) and not any(map(_SIGNED.match, values)):
                    self._judge(ctx, place, name, values, first)
            if samples:
                return

    @staticmethod
    def _collect(ctx, place, n):
        """({cookie: [values]}, first answer) of n visits without any cookie."""
        def visit(_):
            """One visit without cookies: the answer and the session cookies it sets."""
            r = ctx.request("GET", place, anonymous=True, allow_redirects=False, text_only=True)
            return r, session_cookies(r) if r is not None else []
        first, found = visit(0)
        if not found:
            return {}, None             # no session for anonymous visitors here
        samples = {}
        # only the cookies of the other answers are kept, not the pages
        for pairs in [found, *ctx.map(lambda i: visit(i)[1], range(n - 1))]:
            for name, value in pairs:
                samples.setdefault(name, []).append(value)
        return samples, first

    @staticmethod
    def _judge(ctx, place, name, values, first):
        """Report a weak ID. A pattern is certain; low randomness is an estimate."""
        verdict = analyse_tokens(values)
        if verdict is None:
            return
        kind, detail = verdict
        sure = kind in ("fixed", "sequential", "timestamp")
        ctx.report("weak-token", "high" if sure else "medium", f"cookie {name}: {detail}",
                   url=place, detail=f"{name}:{kind}", resp=first,
                   proof={"cookie": name, "samples": values[:5], "sample_count": len(values)})


# -- JWT ------------------------------------------------------------------------------------
def find_jwts(profile):
    """[(header or cookie, its name, the token, the whole value)] of the session."""
    values = [("header", k, v) for k, v in profile.headers.items()] + \
        [("cookie", k, v) for k, v in profile.cookies()]
    return [(where, name, m.group(0), value) for where, name, value in values
            for m in JWT_RE.finditer(value or "")]


class LoggedInView:
    """What a page shows only while logged in.

    Learned from two visits with the session (what differs between them, like
    a clock, is not used) and one without it.
    """

    def __init__(self, ctx, url):
        self.answers = [ctx.request("GET", url, retry_auth=False) for _ in range(2)]
        self.answers.append(ctx.request("GET", url, anonymous=True))
        self.status = 0
        self.private: set[str] = set()
        self.usable = False             # can it be told whether somebody is logged in?
        if any(r is None for r in self.answers):
            return
        first, second, nobody = self.answers
        self.status = first.status
        self.private = (set(pieces_of(first)) & set(pieces_of(second))) - set(pieces_of(nobody))
        self.usable = first.status < 400 and first.status == second.status and \
            bool(self.private or first.status != nobody.status)

    def shown_in(self, r):
        """Does this answer show (nearly) everything the logged-in user sees?"""
        if r is None or r.status != self.status:
            return False
        return not self.private or \
            len(self.private & set(pieces_of(r))) >= 0.8 * len(self.private)


def _seconds(claims, key):
    """A time claim as a number, or None when it is missing or not a number."""
    v = claims.get(key)
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


@register
class JwtChecks(Check):
    """Looks into the session's own tokens, then tries to forge them."""
    name = "jwt"
    kind = "site"
    order = 85
    description = "JWT: alg=none / unsigned acceptance, guessable HMAC secret, expiry, claims"

    def run(self, ctx, url):
        """Read each token of the session, then try to forge it - when the page shows the
        difference."""
        if url != ctx.opts.target:
            return
        tokens = find_jwts(ctx.profile)
        page = ctx.profile.check_url or url
        view = None
        for token in tokens:
            decoded = decode_jwt(token[2])
            if decoded is None:
                continue
            self._read(ctx, page, token, *decoded[:2])
            if view is None:
                view = LoggedInView(ctx, page)
            if view.usable:
                self._forge(ctx, page, token, view)

    @staticmethod
    def _read(ctx, page, token, header, claims):
        """Problems that can be seen in the token itself."""
        where, name, tok, _ = token
        label = f"{where} {name}"
        secret = crack_hmac(tok)
        if secret is not None:
            ctx.report("jwt", "high", f"JWT in {label} is signed with a guessable "
                       f"{header.get('alg')} secret {secret!r} - anyone can forge tokens",
                       url=page, detail=f"weak-secret:{name}", severity="critical",
                       vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                       proof={"alg": header.get("alg"), "secret": secret})
        # -- lifetime
        expires, issued = _seconds(claims, "exp"), _seconds(claims, "iat")
        days = (expires - (issued or time.time())) / 86400 if expires is not None else None
        low = {"severity": "low", "vector": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"}
        if "exp" not in claims:
            ctx.report("jwt", "high", f"JWT in {label} has no expiry (exp claim) - a "
                       f"stolen token works forever", url=page, detail=f"no-exp:{name}", **low)
        elif days is not None and days > MAX_LIFETIME_DAYS:
            ctx.report("jwt", "high", f"JWT in {label} is valid for {days:.0f} days", url=page,
                       detail=f"long-exp:{name}", **low)
        # -- private data
        sensitive = [k for k in claims if SENSITIVE_CLAIM.search(str(k))]
        if sensitive:
            ctx.report("jwt", "high", f"JWT in {label} carries sensitive claims "
                       f"{sensitive} (JWT payloads are only base64, anyone can read them)",
                       url=page, detail=f"sensitive-claims:{name}", severity="medium",
                       vector="AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")

    @staticmethod
    def _forge(ctx, page, token, view):
        """Does the server accept a token that nobody signed?"""
        where, name, tok, full = token

        def ask(forged) -> Any:
            """The page with `forged` in place of the real token."""
            value = full.replace(tok, forged)
            if where == "header":
                return ctx.request("GET", page, headers={name: value}, retry_auth=False)
            return ctx.request("GET", page, cookie_override=(name, value), retry_auth=False)
        # A page that also shows the private parts for garbage does not use this token.
        if view.shown_in(ask("invalid")):
            return
        attempts = forge_none(tok)
        broken = tamper_signature(tok)
        if broken:
            attempts.append(("broken signature", broken))
        for how, forged in attempts:
            r = ask(forged)
            if view.shown_in(r):
                # The report describes the forged token, it does not hand out a working one.
                shown = f"{forged.split('.')[0]}.<original claims>." + \
                    ("<broken signature>" if forged == broken else "")
                ctx.report("jwt", "high", f"server accepted a JWT with {how} in {where} {name} "
                           f"(the answer shows the logged-in page; a garbage token does not)",
                           url=page, resp=r, related=[view.answers[0], view.answers[2]],
                           detail=f"accepted:{how}:{name}", severity="critical",
                           vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", payload=shown)
                break
