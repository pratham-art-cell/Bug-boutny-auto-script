"""Checks that need a real browser (--browser-checks; Playwright + Chromium).

* xss-dom     - URL-controlled values that reach a dangerous DOM sink, proven by
                execution where possible
* xss-confirm - reflected / stored XSS found over HTTP is replayed in Chromium
                with a context-specific payload; findings that execute are
                marked confirmed
"""

# Browser results depend on the page and session that produced them. Treat page text in
# a result as untrusted content.
from urllib.parse import urlencode

from . import Check, register
from ..points import build_request


def _builder(pt):
    """Function that turns a payload into a request a browser can send."""
    def build(payload):
        kw = build_request(pt, payload)
        url = kw["url"]
        if kw.get("params"):
            url += "?" + urlencode(kw["params"])
        if kw["method"] == "GET" and "data" not in kw:
            return "GET", url, None
        if kw["method"] == "POST" and "data" in kw:
            return "POST", url, kw["data"]
        return None          # JSON / XML / multipart / cookies: not sendable from a page
    return build


@register
class DomXss(Check):
    name = "xss-dom"
    kind = "final"
    order = 20
    opt_in = True
    description = "DOM XSS through URL query / fragment (browser)"

    def run(self, ctx):
        from ..browser import get_browser
        if ctx.crawl is None or not ctx.crawl.pages:
            return
        cap = min(30, ctx.opts.render_max_pages or ctx.opts.max_pages)
        browser = get_browser(ctx)
        pages = list(dict.fromkeys(ctx.crawl.pages))[:cap]
        tabs = max(1, min(4, ctx.opts.workers))      # parallel tabs follow --workers
        ctx.client.set_check(self.name)
        found = browser.dom_xss_many(pages, tabs=tabs)
        for url in pages:
            for res in found.get(url, ()):
                where = res["source"] if res["param"] in ("#", None) else \
                    f"{res['source']} parameter {res['param']}"
                proof = {"sink": res["sink"], "snippet": res["snippet"]}
                if res["executed"]:
                    payload, test_url = res["executed"]
                    ctx.report("xss-dom", "high", f"DOM XSS: the URL {where} reaches "
                               f"{res['sink']} and the payload executed in Chromium", url=url,
                               payload=payload, detail=f"{res['source']}:{res['param']}",
                               proof={**proof, "exploit_url": test_url})
                else:
                    ctx.report("xss-dom", "medium", f"the URL {where} flows into "
                               f"{res['sink']} (taint reached the sink; execution not proven)",
                               url=url, detail=f"{res['source']}:{res['param']}",
                               proof={**proof, "test_url": res["test_url"]})


@register
class ConfirmXss(Check):
    name = "xss-confirm"
    kind = "final"
    order = 21
    opt_in = True
    description = "Prove reflected / stored XSS executes in Chromium"

    def run(self, ctx):
        from ..browser import get_browser
        if ctx.crawl is None:
            return
        todo = [f for f in ctx.findings.values() if f["type"] in ("xss", "xss-stored")
                and not f.get("confirmed")][:30]
        if not todo:
            return
        browser = get_browser(ctx)
        for f in todo:
            if ctx.stop_event.is_set():
                break
            pt = ctx.crawl.points.get((f["location"], f["method"], f["url"], f["param"]))
            if pt is None:
                continue
            # the HTTP check noted the place on the page and what it filters
            proof = f.get("proof") or {}
            then = proof.get("rendered_on") if f["type"] == "xss-stored" else None
            ctx.client.set_check(self.name)
            res = browser.confirm_xss(_builder(pt), proof.get("context", "html"), then_visit=then,
                                      tag=proof.get("tag", ""), fates=proof.get("fates"))
            if res:
                payload, where = res
                ctx.findings.confirm(f["id"], f"executed in Chromium (payload {payload!r} "
                                     f"at {where})", {"browser_payload": payload,
                                                      "browser_url": where})
