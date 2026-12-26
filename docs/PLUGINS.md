# Writing your own checks (plugins)

A plugin adds a check without changing the scanner. It is any `*.py` file in a folder that you
name with `--plugins DIR` (files starting with `_` are left out). The built-in checks use the
same interface, so every file in [bbscan/checks/](../bbscan/checks) is a working example. A
small one is [plugins/debug_headers.py](../plugins/debug_headers.py).

```bash
python mini_scanner.py https://app.example/ --authorized --plugins plugins
```

The scan prints what it loaded: `[plugins] debug_headers.py: debug-headers`. `--list-checks
--plugins plugins` shows the new check together with the built-in ones.

A plugin is ordinary Python code and may do anything that you may do. Only load files that you
have read. `--safe` refuses plugins, because it cannot promise what they send.

## A first check

It looks at every page the crawler downloads, and sends nothing itself:

```python
from urllib.parse import urljoin

from bbscan.checks import Check, register

@register
class ServerBanner(Check):
    name = "server-banner"        # unique; for --checks and --skip-checks
    kind = "page"                 # when it runs, see the table below
    description = "Server header with a version number"

    def run(self, ctx, resp, page):
        server = resp.headers.get("Server", "")
        if any(c.isdigit() for c in server):
            ctx.report("info", "high", f"Server: {server}", url=urljoin(resp.url, "/"),
                       detail="server-banner", resp=resp, severity="low",
                       fix="Remove version numbers from the Server header.")
```

Every page sends this header, but it is one problem of the site. Therefore the finding gets the
address of the start page (`urljoin(resp.url, "/")`): the same type, address and `detail` are one
finding. Use `url=resp.url` for a problem of a single page.

## When does a check run?

| `kind` | Called as | When |
| --- | --- | --- |
| `page` | `run(ctx, resp, page)` | for every downloaded page. `page` is the parsed HTML, or `None`. Send nothing here. |
| `point` | `run(ctx, pt, st)` | for every place that takes input: a parameter, form field, cookie, JSON value, ... |
| `site` | `run(ctx, url)` | once for each site in scope, before the crawl. With `after_crawl = True` after it. |
| `final` | `run(ctx)` | once, after all other tests |

More settings of the class:

| Setting | Meaning |
| --- | --- |
| `order` | the position among checks of the same kind, small numbers first (default 100) |
| `fast = True` | also runs with `--fast` |
| `timing = True` | measures response times: left out with `--no-time` and `--fast` |
| `needs_forms = True` | sends forms that change something: left out with `--safe` |
| `opt_in = True` | runs only when it is named in `--checks` |
| `applies(ctx, pt)` | a method of `point` checks: return `False` to skip a point |

A plugin with the name of a built-in check replaces it.

## Sending requests

| Call | What it does |
| --- | --- |
| `ctx.send(pt, value)` | the request of a point, with `value` in its place |
| `ctx.get(url)` | a GET request with the scan's login |
| `ctx.request(method, url, ...)` | any request. Options: `headers`, `params`, `data`, `json_body`, `content`, `allow_redirects`, `anonymous=True` (without the login), `cookie_override={"name": "value"}` (other cookies stay) |
| `ctx.map(function, items)` | `[function(x) for x in items]`, several at the same time with `--workers`. For requests that do not depend on each other. |

All of them return an answer, or `None` when the request was refused or failed. Never use
`requests` or sockets directly: only these calls respect the scope, the do-not-touch list, safe
mode, the speed limit, the budgets, the block detection and the request log.

An answer has `status`, `headers`, `text`, `body` (bytes), `url`, `content_type`, `is_html`,
`is_redirect`, `location`, `elapsed` (seconds) and `size`.

## Testing a point

`pt` is the point: `loc` (`param`, `path`, `cookie`, `header`, `json`, `xml`, `multipart`),
`target` (the name), `method`, `action` (the address) and `base_value()`, the site's own value.

`st` is a notebook that all checks of this point share. The scanner measures the normal answer
first and writes it into `st["base"]`:

| Key | Meaning |
| --- | --- |
| `value` | the value that was sent; payloads start with it |
| `status`, `len`, `ctype`, `html`, `location` | the normal answer: status, size, content type, is it HTML, redirect target |
| `time` | the quickest normal answer, in seconds |
| `page` | the model of the normal page, see below |
| `sqlerror`, `lfi` | `True` when the normal page already looks like a hit, for example a page about SQL errors |

`st["hits"]` is a set with the types that were found for this point. Add yours, so that later
checks do not report the same problem in other words.

Pages repeat the input, and parts of them change on every visit (a clock, a token). Comparing
texts or lengths therefore leads to false alarms. Use the model instead:

```python
from bbscan.checks import Check, register
from bbscan.checks.compare import unused_number

@register
class MathInQuery(Check):
    name = "math-in-query"
    kind = "point"
    description = "A calculation in a number field gives the same page as its result"

    def applies(self, ctx, pt):
        return pt.base_value().isdigit()

    def run(self, ctx, pt, st):
        base = st["base"]
        page = base["page"]
        if not page.comparable:             # too much changes on every visit
            return
        n = unused_number(page.text)        # a number that is not on the page
        same = ctx.send(pt, f"{base['value']}+{n}-{n}")
        other = ctx.send(pt, f"{base['value']}+{n}")
        if same is None or other is None:
            return
        # the first must be the normal page, the second must not; [n]: pieces of the page that
        # repeat our number do not count
        if page.look(same, [n])[0] and not page.look(other, [n])[0]:
            st["hits"].add("sqli")
            ctx.report("anomaly", "medium", "the server calculated the value of this field",
                       pt=pt, payload=f"{base['value']}+{n}-{n}", resp=same, related=[other])
```

More tools for judging answers:

- [compare.py](../bbscan/checks/compare.py): `delay_confirmed()` decides whether a payload really
  made the server wait, and keeps other workers from disturbing the measurement.
  `page_changed()` asks once more for the normal page.
- [xss.py](../bbscan/checks/xss.py): `best_reflection()` tells where on the page a text appears
  and which special characters survived.
- [util.py](../bbscan/util.py): `Prefiltered` searches large pages for many patterns quickly.

## Other things in `ctx`

| Name | Content |
| --- | --- |
| `ctx.opts` | the options of the command line |
| `ctx.crawl` | the pages, forms and points that were found (after the crawl) |
| `ctx.kb` | notes that checks share, such as `ctx.kb["tech"]`. Hold `ctx.kb_lock` while you change it. |
| `ctx.oast` | callback addresses, or `None` without `--oast` |
| `ctx.stop_event` | set when the scan has to stop. Look at it in long loops. |
| `ctx.printer(text)` | prints a line in the right place |

## Reporting

```python
ctx.report(type, confidence, evidence, pt=pt, payload=..., resp=..., related=[...],
           detail=..., severity=..., fix=..., proof={...})
```

| Argument | Meaning |
| --- | --- |
| `type` | the kind of problem, for example `sqli` or `info`. [kb.py](../bbscan/kb.py) knows a title, a severity and advice for each. |
| `confidence` | `low`, `medium` or `high`: how sure are you? |
| `evidence` | one sentence for the reader |
| `pt` or `url` | where it is |
| `resp`, `related` | the answers that prove it. They are stored with their requests; secrets are masked. |
| `detail` | tells findings of the same type and place apart. The same finding is only stored once. |
| `severity`, `fix` | instead of the values from `kb.py` |
| `proof` | a small dictionary for the report: what was sent, what came back |

Only report what the answers show. The built-in checks repeat every sign with a second,
different request before they say `high`.

When a check crashes, the scan goes on. The error is printed and counted, and the report says
that this check is incomplete.

## Trying it out

Use the practice shop. It only listens on your own computer:

```bash
python testapp/vulnapp.py                    # in a second terminal
python mini_scanner.py http://127.0.0.1:8899/ --authorized --speed fast \
    --plugins plugins --checks server-banner
```

For tests without a scan, call `run()` with a small stand-in for `ctx`:
[tests/test_detector_logic.py](../tests/test_detector_logic.py), class `PluginCheck`.
