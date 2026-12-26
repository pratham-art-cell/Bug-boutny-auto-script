"""Cross-site request forgery.

* csrf-active (submits forms; off in --safe): for forms WITH a token, the form
  is sent once normally, once without the token and once with a wrong token -
  if the server accepts the forged versions like the real one, the token is
  not checked. For forms WITHOUT a token, the form is sent with a foreign
  Origin/Referer - if that is accepted, nothing stops a forged request.
* csrf (passive): POST forms without any anti-CSRF token while the session
  cookie is not SameSite=Lax/Strict. Skipped for forms the active test
  already judged.

Forms with password fields are never replayed (a change-password form must not
be submitted by a scanner).
"""

# CSRF means cross-site request forgery. A form can change stored data, so this module
# belongs to the active part of the program.
import re

from . import Check, register
from ..auth import SESSION_COOKIE
from ..formsubmit import form_key, form_pairs, fresh_form, submit
from ..points import CSRF_NAMES
from ..util import rand_alnum

TOKEN_VALUE = re.compile(r"^[A-Za-z0-9+/=_\-.:]{16,}$")
CSRF_ERROR = re.compile(r"(?i)csrf|xsrf|forgery|token|invalid|expired|forbidden|not allowed|"
                        r"denied|unauthori[sz]ed|bad request")
EVIL_ORIGIN = "https://evil.example"
# SameSite settings, the weakest first. "unset" and "none": the cookie travels
# with requests from other sites (Chrome alone treats "unset" like "lax").
_WEAKEST_FIRST = ("none", "unset", "unknown", "lax", "strict")


# -- reading forms and cookies ------------------------------------------------------------
def token_fields(form):
    """Names of the fields that look like an anti-CSRF token."""
    out = []
    for name, (value, ftype) in form.fields.items():
        if ftype in ("submit", "button", "file", "password"):
            continue
        named = CSRF_NAMES.search(name) and ftype in ("hidden", "text", "")
        # or a hidden field with a long mixed value, whatever its name is
        random_looking = ftype == "hidden" and value and TOKEN_VALUE.match(value) and \
            len(set(value)) >= 10
        if named or random_looking:
            out.append(name)
    return out


def session_samesite(profile):
    """The weakest SameSite setting among the session cookies.

    One of _WEAKEST_FIRST, or "no-session-cookie". "unknown" means that the
    cookie came from the command line, which does not tell its settings.
    """
    with profile.jar._cookies_lock:
        cookies = [c for c in profile.jar if SESSION_COOKIE.search(c.name)]
    found = {}
    for c in cookies:
        rest = {k.lower(): v for k, v in getattr(c, "_rest", {}).items()}
        value = str(rest.get("samesite") or "").lower()
        if value not in _WEAKEST_FIRST:
            value = "unknown" if "given" in rest else "unset"
        # When the site sent the same cookie itself, that answer counts.
        if value != "unknown" or c.name not in found:
            found[c.name] = value
    return min(found.values(), key=_WEAKEST_FIRST.index, default="no-session-cookie")


def has_session(ctx):
    """Is the scan logged in with something a browser would send by itself?"""
    o = ctx.opts
    return bool(ctx.profile.login_fn is not None or o.cookie or o.cookie_file or o.storage_state)


def accepted_like(a, b):
    """Was the forged request (answer b) handled like the genuine one (answer a)?"""
    if a is None or b is None or a.status >= 400 or b.status >= 400:
        return False
    if a.status // 100 != b.status // 100:
        return False
    if a.is_redirect and b.is_redirect:
        return (a.location or "").split("?")[0] == (b.location or "").split("?")[0]
    if abs(a.size - b.size) > max(200, int(a.size * 0.1)):
        return False
    # Similar pages: does the second one talk about a problem the first did not have?
    def errors(r):
        return {m.lower() for m in CSRF_ERROR.findall(r.text[:200000])}
    return not errors(b) - errors(a)


def csrf_forms(ctx, limit=10):
    """[(page, form)] of the POST forms that may be judged."""
    forms = ctx.crawl.forms if ctx.crawl is not None else ()
    return [(page, form) for page, form in forms
            if form.method == "POST" and form.action and not form.has_password][:limit]


# -- the checks ------------------------------------------------------------------------------
@register
class CsrfActive(Check):
    """Sends forged requests and compares them with a genuine one."""
    name = "csrf-active"
    kind = "final"
    order = 30
    needs_forms = True
    description = "Replay forms without / with a wrong token, and from a foreign Origin"

    def run(self, ctx):
        # header-token auth (no session cookie) cannot be forged cross-site
        if not has_session(ctx) or session_samesite(ctx.profile) == "no-session-cookie":
            return
        verdicts = ctx.kb.setdefault("csrf_verdict", {})
        for page, form in csrf_forms(ctx):
            f = fresh_form(ctx, page, form)
            tokens = token_fields(f)
            genuine = submit(ctx, f, form_pairs(f), allow_redirects=False)
            if genuine is None or genuine.status >= 400:
                continue                # not even the real form works: nothing to compare
            bad = self._token_ignored(ctx, page, form, tokens, genuine) if tokens else \
                self._foreign_origin(ctx, page, form, genuine)
            verdicts[form_key(form)] = "vulnerable" if bad else "protected"

    @staticmethod
    def _token_ignored(ctx, page, form, tokens, genuine):
        """A form with a token: is the token really checked?"""
        # -- the form without the token
        f = fresh_form(ctx, page, form)
        removed = submit(ctx, f, form_pairs(f, drop=tokens), allow_redirects=False)
        # -- the form with a wrong token of the same length
        f = fresh_form(ctx, page, form)
        wrong = {t: rand_alnum(max(8, len(f.fields.get(t, ("",))[0] or "x" * 32)))
                 for t in tokens}
        replaced = submit(ctx, f, form_pairs(f, overrides=wrong), allow_redirects=False)
        bad = [(how, r) for how, r in (("token removed", removed), ("wrong token", replaced))
               if accepted_like(genuine, r)]
        if bad:
            how, r = bad[0]
            ctx.report("csrf", "high", f"anti-CSRF token {tokens} is not validated: the "
                       f"request was accepted with the {how} like the genuine one",
                       url=form.action, resp=r, related=[genuine],
                       detail=f"token-not-checked:{form.action}",
                       proof={"form_page": page, "tokens": tokens, "forged": [h for h, _ in bad]})
        return bool(bad)

    @staticmethod
    def _foreign_origin(ctx, page, form, genuine):
        """A form without a token: does the server at least check the Origin header?"""
        f = fresh_form(ctx, page, form)
        cross = submit(ctx, f, form_pairs(f), allow_redirects=False,
                       headers={"Origin": EVIL_ORIGIN, "Referer": EVIL_ORIGIN + "/"})
        if not accepted_like(genuine, cross):
            return False
        ctx.report("csrf", "high", "state-changing form has no anti-CSRF token and was "
                   f"accepted from Origin {EVIL_ORIGIN}", url=form.action, resp=cross,
                   related=[genuine], detail=f"no-token-origin-ok:{form.action}",
                   proof={"form_page": page, "samesite": session_samesite(ctx.profile)})
        return True


@register
class CsrfPassive(Check):
    """Judges the remaining forms by their fields only; sends nothing."""
    name = "csrf"
    kind = "final"
    order = 31
    fast = True
    description = "POST forms without an anti-CSRF token (session cookie not SameSite)"

    def run(self, ctx):
        if not has_session(ctx):
            return
        samesite = session_samesite(ctx.profile)
        if samesite in ("lax", "strict", "no-session-cookie"):
            return                      # cross-site POSTs do not carry the session cookie
        known = samesite != "unknown"
        setting = f"is SameSite={samesite} (browsers other than Chrome send it on cross-site " \
                  f"POSTs)" if known else "was given with an option, so its SameSite setting is " \
                                          "unknown - look at the Set-Cookie header of the login"
        verdicts = ctx.kb.get("csrf_verdict", {})
        for page, form in csrf_forms(ctx, limit=50):
            if form_key(form) in verdicts or token_fields(form):
                continue
            ctx.report("csrf", "medium" if known else "low", f"POST form has no anti-CSRF token "
                       f"and the session cookie {setting}", url=form.action,
                       detail=f"no-token:{form.action}",
                       proof={"form_page": page, "fields": sorted(form.fields)})
