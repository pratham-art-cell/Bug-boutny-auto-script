"""A real browser (Playwright + Chromium) for the parts plain HTTP cannot see.

* Renderer.render_many(urls) - every crawled page (not just the first) is
  rendered, several at the same time; the requests its JavaScript makes
  (XHR/fetch), WebSockets and the frames they send become new injection points.
* DOM XSS - taint markers are planted in the URL (query and fragment); hooks
  on innerHTML / document.write / eval / insertAdjacentHTML / ... report when a
  marker reaches a sink; an executable payload then proves it runs.
* XSS confirmation - reflected/stored XSS found over HTTP is replayed in the
  browser with a context-specific payload that calls back when it executes.
* make_browser_login - a visible browser for SSO / MFA logins done by hand.

Routed requests must pass scope, exclusions and the shared budget.
Browser-originated GET forms cannot always be distinguished from navigation,
so safe mode does not start a browser.
Playwright objects are only used on the thread that created them (the main
thread: crawling and final checks).
"""

# A browser can load resources and run page scripts on its own. Its activity is separate
# from simply reading saved HTML.
import re
import secrets
import sys
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

from .http import ScanStopped
from .util import origin_of, rand_token

INSTALL_HINT = "pip install playwright && python -m playwright install chromium"
# Not needed to find DOM XSS, so these downloads are skipped while looking for it.
SKIP_IN_DOM_MODE = ("image", "media", "font")

# -- scripts that run inside the page -------------------------------------------------
# Watches the functions that turn text into HTML or code ("sinks") and reports
# every value that contains one of our markers.
TAINT_JS = r"""
(() => {
  const M = "zqxd";
  const send = (sink, value) => {
    try {
      const s = String(value);
      const i = s.indexOf(M);
      if (i >= 0 && window.__bbx_sink)
        window.__bbx_sink(sink, s.slice(Math.max(0, i - 100), i + 160));
    } catch (e) {}
  };
  // properties such as element.innerHTML = ...
  const setter = (proto, prop, name) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, {configurable: true, enumerable: d.enumerable, get: d.get,
      set: function (v) { send(name, v); return d.set.call(this, v); }});
  };
  // functions such as eval(...)
  const wrap = (obj, fn, name, test) => {
    const orig = obj && obj[fn];
    if (typeof orig !== "function") return;
    obj[fn] = function (...a) {
      if (!test || test(a)) a.forEach(x => send(name, x));
      return orig.apply(this, a);
    };
  };
  setter(Element.prototype, "innerHTML", "innerHTML");
  setter(Element.prototype, "outerHTML", "outerHTML");
  setter(window.HTMLIFrameElement && HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
  setter(window.HTMLScriptElement && HTMLScriptElement.prototype, "src", "script.src");
  setter(window.HTMLScriptElement && HTMLScriptElement.prototype, "text", "script.text");
  wrap(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML");
  wrap(Document.prototype, "write", "document.write");
  wrap(Document.prototype, "writeln", "document.writeln");
  wrap(window, "eval", "eval");
  wrap(window, "setTimeout", "setTimeout(string)", a => typeof a[0] === "string");
  wrap(window, "setInterval", "setInterval(string)", a => typeof a[0] === "string");
  wrap(Range.prototype, "createContextualFragment", "createContextualFragment");
  wrap(Element.prototype, "setAttribute", "setAttribute(on*/javascript:)",
       a => /^on/i.test(String(a[0])) || /^\s*javascript:/i.test(String(a[1])));
  const F = window.Function;
  window.Function = function (...a) {
    a.forEach(x => send("Function", x));
    return F.apply(this, a);
  };
  window.Function.prototype = F.prototype;
})();
"""

# Some payloads wait for the visitor: a javascript: link or an event handler.
# Only elements that contain OUR payload are touched.
TRIGGER_JS = r"""
() => {
  const links = 'a[href^="javascript:__bbx"], area[href^="javascript:__bbx"]';
  for (const a of document.querySelectorAll(links))
    try { a.click(); } catch (e) {}
  for (const el of document.querySelectorAll("*"))
    for (const at of Array.from(el.attributes))
      if (/^on/i.test(at.name) && at.value.includes("__bbx"))
        try { el.dispatchEvent(new Event(at.name.slice(2).toLowerCase())); } catch (e) {}
}
"""

# -- payloads that call back when they run ----------------------------------------------
# {id} becomes a number, so a payload needs no quotes for it.
IMG = "<img src=x onerror=__bbx({id})>"
# Inside a handler the page's own function comes next, e.g. remove('...').
# The exception right after our call keeps it from being executed.
_CALL = "(()=>{__bbx({id});throw 0})()"
EXEC_PAYLOADS = {
    "html": [IMG, "<svg onload=__bbx({id})>"],
    "srcdoc": [IMG],
    "comment": ["-->" + IMG],
    "rcdata": ["</textarea>" + IMG, "</title>" + IMG, "</noscript>" + IMG, "</style>" + IMG],
    "script-data": ["</script>" + IMG],
    "script-src": ["data:text/javascript,__bbx({id})"],
    "attr-double": ['">' + IMG, '" autofocus onfocus=__bbx({id}) x="'],
    "attr-single": ["'>" + IMG, "' autofocus onfocus=__bbx({id}) x='"],
    "attr-unquoted": ["x autofocus onfocus=__bbx({id}) ", ">" + IMG],
    "url": ["javascript:__bbx({id})"],
    "tag": [" autofocus onfocus=__bbx({id}) ", ">" + IMG],
    # '-f()-' fits nearly every place where a string may stand
    "js-double": ['"-__bbx({id})-"', '";__bbx({id});//', '\\"-__bbx({id})//', "</script>" + IMG],
    "js-single": ["'-__bbx({id})-'", "';__bbx({id});//", "\\'-__bbx({id})//", "</script>" + IMG],
    "js-template": ["${__bbx({id})}", "`;__bbx({id});//"],
    "js-code": ["__bbx({id})", ";__bbx({id});//", "</script>" + IMG],
    "js-comment": ["*/__bbx({id})/*", "\n__bbx({id})//", "</script>" + IMG],
    "handler-double": [f'"+{_CALL}+"', f'\\"+{_CALL}//'],
    "handler-single": [f"'+{_CALL}+'", f"\\'+{_CALL}//"],
    "handler-template": ["${" + _CALL + "}"],
    "handler-code": [_CALL, f";{_CALL};//"],
    "handler-comment": [f"*/{_CALL}/*"],
    "angularjs": ["{{constructor.constructor('__bbx({id})')()}}"],
}


def exec_payloads(context, tag="", fates=None):
    """Payload templates for one place on a page, the most promising first.

    `tag` is the element around a "rcdata" place, `fates` tells which special
    characters the page prints unchanged (see checks/xss.py)."""
    out = []
    if context.endswith("-url"):
        out += EXEC_PAYLOADS["url"]
        context = context[:-4]
    if context == "rcdata" and tag:
        out.append(f"</{tag}>{IMG}")
    else:
        out += EXEC_PAYLOADS.get(context, EXEC_PAYLOADS["html"])
    if fates:
        def spoiled(tmpl):
            """How many characters of this payload do not arrive the way it needs them?"""
            bad = sum(c in tmpl and fates.get(c, "raw") != "raw" for c in "\"'<>`\\")
            for mark in "\"'":
                if "\\" + mark in tmpl:
                    # \' is made for pages that put a backslash before each quote, but forget
                    # the backslash itself. Everywhere else it cannot work.
                    fits = fates.get(mark) == "escaped" and fates.get("\\") == "raw"
                    bad += -1 if fits else 1
            return bad
        out.sort(key=spoiled)           # those that cannot survive go to the end
    return out


def _new_ident():
    """A number that identifies one payload when it calls back."""
    return str(10 ** 9 + secrets.randbelow(9 * 10 ** 9))


def _sync_playwright():
    """The entry point of Playwright, or an error that says how to install it."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise ValueError(f"the real-browser features need Playwright: {INSTALL_HINT}") from exc
    return sync_playwright


def check_browser():
    """Start and close a browser once. ValueError with the install command when
    Playwright or its Chromium is missing: at once, not after a long crawl."""
    with _sync_playwright()() as pw:
        try:
            pw.chromium.launch(headless=True).close()
        except Exception as exc:
            reason = (str(exc).strip().splitlines() or ["unknown reason"])[0]
            raise ValueError(f"the browser does not start ({reason}). Install it with: "
                             f"{INSTALL_HINT}") from exc


# -- what a page asks the server for ----------------------------------------------------------
class Traffic:
    """Remembers what the scripts of one page do while it loads: new places to test."""

    def __init__(self, frames):
        """`frames` collects examples of WebSocket messages: {address: [text]}."""
        self.requests = []          # (method, address, headers, body, content type)
        self.websockets = []        # addresses
        self._frames = frames

    def on_request(self, r):
        """A request is sent. Only those of scripts matter, not pictures or styles."""
        if r.resource_type in ("xhr", "fetch") and len(self.requests) < 200:
            try:
                self.requests.append((r.method, r.url, dict(r.headers), r.post_data,
                                      r.headers.get("content-type", "")))
            except Exception:
                pass                # a body that is not text: nothing to learn from it

    def on_websocket(self, ws):
        """A WebSocket is opened."""
        self.websockets.append(ws.url)
        examples = self._frames.setdefault(ws.url, [])

        def sent(payload):
            """Keep up to five different messages for the WebSocket check."""
            if isinstance(payload, str) and len(payload) <= 4096 and len(examples) < 5 and \
                    payload not in examples:
                examples.append(payload)
        ws.on("framesent", sent)


# -- the browser of a scan ------------------------------------------------------------------
class Renderer:
    """One headless Chromium for the whole scan (crawl rendering, DOM XSS,
    XSS confirmation). Registered in ctx.kb['browser'] and closed by the engine."""

    def __init__(self, ctx, opts, printer=print, cache_bytes=16 * 1024 * 1024):
        self.ctx = ctx
        self.opts = opts
        self.printer = printer
        self.client = ctx.client
        if self.client.safe_mode:
            raise ValueError("Browser execution is unavailable in safe mode")
        self.dom_mode = False           # True while looking for DOM XSS
        self._executed = set()          # numbers of payloads that ran
        self._sinks = []                # (sink name, text around our marker)
        self._cache = {}                # scripts and styles that many pages share
        self._cache_left = cache_bytes
        self._pw = _sync_playwright()().start()
        try:
            self.browser = self._pw.chromium.launch(
                headless=True, proxy={"server": opts.proxy} if opts.proxy else None)
            self.context = self.browser.new_context(
                service_workers="block",
                ignore_https_errors=bool(opts.insecure),
                user_agent=str(self.client.session().headers.get("User-Agent") or "") or None)
            self._load_session()
            self.context.route("**/*", self._route)
            self.context.expose_binding("__bbx", self._on_exec)
            self.context.expose_binding("__bbx_sink", self._on_sink)
            self.context.add_init_script(TAINT_JS)
        except Exception:
            self._pw.stop()
            raise
        ctx.kb["browser"] = self

    # -- session / routing -----------------------------------------------------------
    def _load_session(self):
        """Give the browser the cookies of the scanner's login."""
        prof = self.ctx.profile
        root = origin_of(self.opts.target)
        items: list[Any] = []
        with prof.jar._cookies_lock:
            cookies = list(prof.jar)
        for c in cookies:
            value = c.value or ""
            if c.domain:
                items.append({"name": c.name, "value": value, "domain": c.domain,
                              "path": c.path or "/", "secure": bool(c.secure)})
            else:
                items.append({"name": c.name, "value": value, "url": root})
        if items:
            self.context.add_cookies(items)

    def _route(self, route, request):
        """Every request of the browser passes here: the same rules for scope,
        exclusions and budget apply as for the scanner's own requests."""
        url, method, rtype = request.url, request.method, request.resource_type
        if url.startswith(("data:", "blob:", "about:", "chrome")):
            return route.continue_()
        if self.dom_mode and rtype in SKIP_IN_DOM_MODE:
            return route.abort()
        client = self.client
        form_post = rtype == "document" and method != "GET"
        why = client.refusal(method, url, form_submission=form_post)
        if why:
            client._count("refused")
            client._log(method=method, url=url, skipped=f"{why} (browser)")
            return route.abort()
        # -- the same script on 50 pages is downloaded once
        cacheable = method == "GET" and rtype in ("script", "stylesheet")
        cached = self._cache.get(url) if cacheable else None
        if cached is not None:
            return route.fulfill(status=cached[0], headers=cached[1], body=cached[2])
        try:
            client.account(f"BROWSER {method}", url, resource=rtype)
        except ScanStopped:
            return route.abort()
        hdrs = dict(request.headers)
        hdrs.update(self.ctx.profile.headers)
        if cacheable and self._cache_left > 0:
            try:
                resp = route.fetch(headers=hdrs, max_redirects=0)
                if 300 <= resp.status < 400:
                    return route.abort()
                body = resp.body()
                if resp.status == 200 and len(body) <= min(self._cache_left, 2 * 1024 * 1024):
                    self._cache_left -= len(body)
                    self._cache[url] = (resp.status, resp.headers, body)
                return route.fulfill(response=resp, body=body)
            except Exception:
                return route.abort()
        return route.continue_(headers=hdrs)

    # -- calls that arrive from inside a page
    def _on_exec(self, source, ident):
        self._executed.add(str(ident))

    def _on_sink(self, source, sink, snippet):
        """Called by the page when our marker reaches a dangerous function such as innerHTML."""
        if len(self._sinks) < 500:
            self._sinks.append((str(sink), str(snippet)))

    # -- page visits ---------------------------------------------------------------------------
    def _attempt(self, step, *args, **kw):
        """Do one step with a page. False when it failed: a page may crash, close itself or never
        finish. Only the end of the browser itself is an error."""
        try:
            step(*args, **kw)
            return True
        except Exception:
            if not self.browser.is_connected():
                raise
            return False

    def _wait(self, page, state, ms, finished):
        """Wait until the page is in this state ("load", "networkidle"), at most `ms`."""
        step = 100 if finished else ms
        for _ in range(0, ms, step):
            if finished and finished():
                return
            if self._attempt(page.wait_for_load_state, state, timeout=step) or page.is_closed():
                return

    def _pause(self, pages, ms, finished):
        """Give late scripts some time. One pause counts for all tabs: they run side by side."""
        step = 50 if finished else ms
        for _ in range(0, ms, step):
            page = next((p for p in pages if not p.is_closed()), None)
            if page is None or (finished and finished()):
                return
            self._attempt(page.wait_for_timeout, step)

    def _visit_many(self, urls, html=None, traffic=None, finished=None, settle_ms=800):
        """Open addresses at the same time, one tab for each, and wait until all are quiet.

        html:     show this text instead of an address (a small page of our own).
        traffic:  one Traffic per tab, for the crawler. The final HTML of the pages is returned
                  then (None for a page that could not be loaded).
        finished: a function that tells whether the answer is already there, so that nobody has
                  to wait any longer. Most payloads run within a few milliseconds."""
        if self.client.stop_event.is_set():
            raise ScanStopped("stopped")
        tabs, loaded = [], []
        try:
            # -- start all downloads ...
            for i, url in enumerate(urls):
                page = self.context.new_page()
                tabs.append(page)
                if traffic:
                    page.on("request", traffic[i].on_request)
                    page.on("websocket", traffic[i].on_websocket)
                if html is not None:
                    ok = self._attempt(page.set_content, html, wait_until="commit", timeout=20000)
                else:
                    ok = self._attempt(page.goto, url, wait_until="commit", timeout=20000)
                if ok:
                    loaded.append(page)
            # -- ... then wait for each of them
            for page in loaded:
                self._wait(page, "load", 20000, finished)
                if finished and not finished():
                    self._attempt(page.evaluate, TRIGGER_JS)    # usually enough
                self._wait(page, "networkidle", 4000, finished)
                if not traffic:
                    self._attempt(page.evaluate, TRIGGER_JS)    # for parts that appeared later
            self._pause(loaded, settle_ms, finished)
            # -- what the pages look like now
            texts: dict[Any, str] = {}
            for page in loaded if traffic else ():
                self._attempt(lambda page=page: texts.update({page: page.content()}))
            return [texts.get(page) for page in tabs]
        finally:
            for page in tabs:
                self._attempt(page.close)

    def render_many(self, urls):
        """Open pages in parallel tabs. For each address: the HTML after JavaScript ran and the
        requests it made meanwhile, or None when the page could not be loaded."""
        frames = self.ctx.kb.setdefault("ws_frames", {})
        traffic = [Traffic(frames) for _ in urls]
        pages = self._visit_many(urls, traffic=traffic)
        return [None if text is None else
                SimpleNamespace(html=text, requests=seen.requests, websockets=seen.websockets)
                for text, seen in zip(pages, traffic)]

    def render(self, url):
        """render_many() for one page."""
        return self.render_many([url])[0]

    # -- DOM XSS ---------------------------------------------------------------------------------
    def dom_xss(self, url):
        """Returns findings for one page (see dom_xss_many)."""
        return self.dom_xss_many([url], tabs=1).get(url, [])

    def dom_xss_many(self, urls, tabs=1):
        """{url: [finding dicts with source, param, sink, snippet, executed, test_url]}.
        1) every page is opened once with a unique marker in each query value
           and in the fragment; the taint hooks report markers that reach a sink;
        2) each flow is then tried with executable payloads until one runs.
        `tabs` pages are loaded at the same time (same visits, overlapped waits)."""
        tabs = max(1, int(tabs))
        plans, markers = [], {}
        for url in urls:
            p = urlparse(url)
            qs = parse_qsl(p.query, keep_blank_values=True)[:5]

            def mk(kind, name, plan_idx=len(plans)):
                """A new marker, and a note of the page and the parameter it is put into."""
                m = "zqxd" + rand_token(8)
                markers[m] = (plan_idx, kind, name)
                return m
            # "bbx" is an extra parameter: some scripts print the whole query
            new_qs = [(k, mk("query", k)) for k, _ in qs] + [("bbx", mk("query", "bbx"))]
            frag = mk("fragment", "#")
            plans.append((url, p, qs, urlunparse(p._replace(query=urlencode(new_qs),
                                                            fragment=frag))))
        self._sinks = []
        self.dom_mode = True
        try:
            # -- step 1: which markers reach a sink?
            for i in range(0, len(plans), tabs):
                self._visit_many([pl[3] for pl in plans[i:i + tabs]])
            flows = {}
            for sink, snippet in self._sinks:
                for m in markers:
                    if m in snippet:
                        flows.setdefault(m, (sink, snippet))
            pending = [(markers[m], sink, snippet) for m, (sink, snippet) in flows.items()]
            # -- step 2: does a payload run at the same place?
            executed = {}
            for tmpl in EXEC_PAYLOADS["html"] + ['">' + IMG, "javascript:__bbx({id})",
                                                 "__bbx({id})"]:
                todo = [f for f in pending if f[0] not in executed]
                for i in range(0, len(todo), tabs):
                    batch, visit = todo[i:i + tabs], []
                    for (plan_idx, kind, name), _sink, _snip in batch:
                        _url, p, qs, _test = plans[plan_idx]
                        ident = _new_ident()
                        payload = tmpl.replace("{id}", ident)
                        if kind == "fragment":
                            u = urlunparse(p._replace(fragment=quote(payload, safe="<>=()/:;'\"")))
                        else:
                            q2 = [(k, payload if k == name else v) for k, v in qs]
                            if name == "bbx":
                                q2.append(("bbx", payload))
                            u = urlunparse(p._replace(query=urlencode(q2)))
                        visit.append(((plan_idx, kind, name), ident, payload, u))
                    idents = {v[1] for v in visit}
                    self._visit_many([v[3] for v in visit],
                                     finished=lambda idents=idents: idents <= self._executed)
                    for key, ident, payload, u in visit:
                        if ident in self._executed:
                            executed[key] = (payload, u)
            # -- collect the results per page
            out: dict[str, list[dict[str, Any]]] = {url: [] for url in urls}
            for (plan_idx, kind, name), sink, snippet in pending:
                url, _p, _qs, test_url = plans[plan_idx]
                out[url].append({"source": kind, "param": name, "sink": sink, "snippet": snippet,
                                 "executed": executed.get((plan_idx, kind, name)),
                                 "test_url": test_url})
            return out
        finally:
            self.dom_mode = False

    # -- confirming reflected / stored XSS -------------------------------------------------------
    def confirm_xss(self, builder, context, then_visit=None, tag="", fates=None):
        """Replay a request with executable payloads. `builder(payload)` returns
        (method, full_url, form_fields or None) or None when the request cannot
        be sent by a browser. For stored XSS `then_visit` is the page that shows
        the stored value. Returns (payload, url) once one executes."""
        for tmpl in exec_payloads(context, tag, fates):
            ident = _new_ident()
            payload = tmpl.replace("{id}", ident)
            built = builder(payload)
            if built is None:
                return None
            method, url, fields = built

            def ran(ident=ident):
                """Has this payload called back?"""
                return ident in self._executed
            if method == "GET":
                self._visit_many([url], finished=ran)
            else:
                # a small page of our own submits the form like a visitor would
                inputs = "".join(f'<input type="hidden" name="{_attr(k)}" value="{_attr(v)}">'
                                 for k, v in fields or ())
                form = f'<form id=f method="POST" action="{_attr(url)}">{inputs}</form>' \
                       f'<script>document.getElementById("f").submit()</script>'
                self._visit_many([url], html=form, finished=ran)
            if then_visit and not ran():
                self._visit_many([then_visit], finished=ran)
            if ran():
                return payload, then_visit or url
        return None

    def close(self):
        """End the browser. A step that fails (it may have crashed already) does not stop the next
        one."""
        for closer in (lambda: self.context.close(), lambda: self.browser.close(),
                       lambda: self._pw.stop()):
            try:
                closer()
            except Exception:
                pass
        self.ctx.kb.pop("browser", None)


def _attr(v):
    """Encode a value for an attribute of our own small form page."""
    return str(v).replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")


def get_browser(ctx):
    """The scan's browser; it is started when the first check needs it."""
    b = ctx.kb.get("browser")
    if b is None:
        b = Renderer(ctx, ctx.opts, ctx.printer)
    return b


# -- manual login (SSO / MFA) -----------------------------------------------------------------
def make_browser_login(login_url, done_regex=None, timeout=600):
    """Login function that opens a visible browser and waits for a person."""
    state = {"runs": 0}

    def do_login(client, profile):
        if client.safe_mode or client.refusal("GET", login_url):
            raise ValueError("Browser login refused by safety policy")
        state["runs"] += 1
        if state["runs"] > 1 and not sys.stdin.isatty():
            profile.printer("[auth] the browser login needs a person; cannot log in again "
                            "unattended")
            return False
        sync_playwright = _sync_playwright()
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=False)
            try:
                context = browser.new_context()
                page = context.new_page()
                page.goto(login_url)
                profile.printer("[auth] log in in the browser window that just opened "
                                "(SSO / MFA are fine)")
                if done_regex:
                    # finished as soon as the address matches
                    rx = re.compile(done_regex)
                    deadline = time.time() + timeout
                    while not rx.search(page.url):
                        if time.time() > deadline:
                            raise TimeoutError("browser login did not finish in time")
                        page.wait_for_timeout(500)
                else:
                    input("[auth] press Enter here once you are logged in... ")
                storage: Any = context.storage_state()
            finally:
                browser.close()
        # -- take over the session: cookies now, a hint for tokens in browser storage
        for c in storage.get("cookies", []):
            profile.set_cookie(c["name"], c["value"], domain=(c.get("domain") or "").lstrip("."),
                               path=c.get("path") or "/", secure=bool(c.get("secure")),
                               samesite=c.get("sameSite"))
        for origin in storage.get("origins", []):
            for item in origin.get("localStorage", []):
                if re.search(r"(?i)token|auth|jwt|session", item.get("name", "")):
                    profile.printer(f"[auth] token in browser storage: {origin.get('origin')} "
                                    f"localStorage[{item['name']}] - pass it with --bearer / "
                                    f"--header if the app sends it as a header")
        profile.authenticated = True
        profile.printer(f"[auth] captured {len(storage.get('cookies', []))} cookie(s) from the "
                        f"browser session")
        return True
    return do_login
