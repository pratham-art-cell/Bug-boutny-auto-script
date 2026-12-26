"""Example mini_scanner plugin: flags debug / framework-profiler headers.

Load it with:   python mini_scanner.py https://app.example/ --authorized --plugins plugins

A plugin is any *.py file in a --plugins folder. It registers checks with the
same API the built-in checks use (see docs/PLUGINS.md), so no engine change is
needed. This one is a passive "page" check: it reads every crawled response
and sends no extra requests.
"""

# This file is Python code, not a settings file. Review its source before trusting it,
# and keep actual private header values out of reports.
import re
from urllib.parse import urljoin

from bbscan.checks import Check, register

DEBUG_HEADERS = {
    "X-Debug-Token": "Symfony profiler token (the profiler may be reachable)",
    "X-Debug-Token-Link": "link to the Symfony profiler",
    "X-Debug-Exception": "debug exception details",
    "X-AspNetMvc-Version": "ASP.NET MVC version banner",
    "X-Runtime": "request timing (Rails / Rack)",
    "X-Request-Debug": "request debug output",
}
SOURCE_MAP = re.compile(r"(?m)^//# sourceMappingURL=(\S+\.map)\s*$")


@register
class DebugHeaders(Check):
    """Reads the headers of every page and the last lines of every script."""
    name = "debug-headers"         # used by --checks / --skip-checks
    kind = "page"                  # run(ctx, resp, page) for every crawled response
    order = 500
    fast = True                    # passive: cheap enough for --fast too
    description = "Debug / profiler headers and public JavaScript source maps"

    def run(self, ctx, resp, page):
        """Called once for each answer of the crawl. `page` is the parsed HTML, or None."""
        for header, what in DEBUG_HEADERS.items():
            value = resp.headers.get(header)
            if value:
                # The server sends such a header with every page. Reported for the site
                # ("/"), it is one finding; with resp.url it would be one for each page.
                ctx.report("info", "high", f"{header}: {value[:80]} - {what}",
                           url=urljoin(resp.url, "/"), detail=f"debug-header:{header}", resp=resp,
                           severity="low" if header.startswith("X-Debug") else "info",
                           fix="Disable debug mode and profiler headers in production.")
        ctype = resp.content_type.lower()
        if resp.body and ("javascript" in ctype or resp.url.endswith(".js")):
            m = SOURCE_MAP.search(resp.text[-2000:])
            if m:
                ctx.report("info", "medium", f"JavaScript source map referenced: {m.group(1)}",
                           url=resp.url, detail="source-map", resp=resp, severity="info",
                           fix="Do not publish .map files, or restrict them to developers.")
