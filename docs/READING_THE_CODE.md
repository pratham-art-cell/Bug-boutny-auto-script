# Reading the code

This page is for people who want to understand or change the project. You need some Python, but
no knowledge about security scanners. Every file starts with a short text about its purpose, and
every function has a line that says what it does. This page shows where to begin.

1. [Watch one scan](#1-watch-one-scan)
2. [Follow the scan through the files](#2-follow-the-scan-through-the-files)
3. [Follow a saved example without a network](#3-follow-a-saved-example-without-a-network)
4. [All files in one table](#4-all-files-in-one-table)
5. [Some Python that appears often](#5-some-python-that-appears-often)
6. [The safety and storage code](#6-the-safety-and-storage-code)
7. [Learn from a test](#7-learn-from-a-test)
8. [Change something](#8-change-something)

## 1. Watch one scan

The project has a practice shop with planted holes. It only answers on your own computer.

```bash
python testapp/vulnapp.py                       # in a second terminal
python mini_scanner.py http://127.0.0.1:8899/ --authorized --speed fast --sleep 2
```

The scan takes about ten seconds and prints the name of its report folder. Open `report.md`
there. In VS Code the task *Practice: scan the test shop* does both steps.

## 2. Follow the scan through the files

```text
command line -> cli.py -> engine.py -> crawler.py -> checks/*.py -> findings.py -> report.py
                             |             |              |
                             +-------------+--------------+--> http.py --> the website
```

| Step | File | Look for |
| --- | --- | --- |
| The program starts | [mini_scanner.py](../mini_scanner.py) | the last two lines |
| Options are read and checked | [bbscan/cli.py](../bbscan/cli.py) | `main()`, `parse_args()`, `check_numbers()` |
| The scan is prepared and runs phase by phase | [bbscan/engine.py](../bbscan/engine.py) | `Scan.setup()`, `Scan.run()`, `PHASES` |
| It logs in, if an account was given | [bbscan/auth.py](../bbscan/auth.py) | `AuthProfile`, `make_form_login()` |
| Pages are downloaded and read | [bbscan/crawler.py](../bbscan/crawler.py), [bbscan/htmlparse.py](../bbscan/htmlparse.py) | `Crawler.run()`, `parse_page()` |
| Every place that takes input becomes a point | [bbscan/points.py](../bbscan/points.py) | `Point`, `build_request()` |
| The checks test each point | [bbscan/engine.py](../bbscan/engine.py) | `test_point()` |
| For example: does a quote break the database query? | [bbscan/checks/injection.py](../bbscan/checks/injection.py) | `ErrorSqli`, `BooleanSqli` |
| Is this answer the normal page? | [bbscan/checks/compare.py](../bbscan/checks/compare.py) | `PageModel`, `delay_confirmed()` |
| All requests go through one door | [bbscan/http.py](../bbscan/http.py) | `HttpClient.request()`, `HttpClient.refusal()` |
| A problem is written down at once | [bbscan/findings.py](../bbscan/findings.py) | `FindingStore.add()` |
| It gets a title, a severity and advice | [bbscan/kb.py](../bbscan/kb.py) | `enrich()` |
| The reports are written | [bbscan/report.py](../bbscan/report.py) | `write_reports()` |

## 3. Follow a saved example without a network

This path is shorter. It reads two files and never contacts a server.

```bash
python mini_scanner.py --mcp-file examples/review/tools.json --agent-log examples/review/calls.ndjson
```

The example lists two tools of an AI agent and three calls. One tool can delete a file, and one
call to it was not approved. These are two reasons to look closer. No tool is ever executed.

| File | Look for |
| --- | --- |
| [bbscan/cli.py](../bbscan/cli.py) | `offline()` selects what to do with the files |
| [bbscan/review.py](../bbscan/review.py) | `review_inventory()` counts the reasons for a review |
| [bbscan/mcp_tools.py](../bbscan/mcp_tools.py) | `judge_tool()` decides what a tool is able to do |
| [bbscan/findings.py](../bbscan/findings.py) | `FindingStore.add()` gives each finding an ID |

Add `--report-dir reports/reading-example` to keep the result. Open `findings.json` and
`report.md` next to each other: the same ID connects the entries. Then rebuild the report from
the saved data with `python mini_scanner.py --report-only reports/reading-example`; that is
`regenerate()` in [bbscan/report.py](../bbscan/report.py).

JSON files cannot contain comments, so here is what the example files mean:

| File | Meaning |
| --- | --- |
| [tools.json](../examples/review/tools.json) | `result.tools` is the list of tools. `annotations` are the permissions that a tool claims to need. |
| [calls.ndjson](../examples/review/calls.ndjson) | One JSON object per line. `approved` must be `true` or `false`; the text `"false"` is refused. |
| [benchmark.json](../examples/metrics/benchmark.json) | `cases` are the known answers, `surface` lists the inputs, `auth` holds checks by a person. |
| [predictions.json](../examples/metrics/predictions.json) | What a scanner reported. The names (`alpha`, `fixture:one`) are invented. |

[scan_metrics.py](../scan_metrics.py) compares the last two files: `_aggregate()` counts what was
found, what was missed and what was wrong.

## 4. All files in one table

| File | Purpose |
| --- | --- |
| **Start** | |
| `mini_scanner.py` | the command for everything |
| `scanner.py` | small script: one login, one form, many payloads |
| `burtforce.py` | solves one training lab of PortSwigger |
| `scan_metrics.py` | scores saved findings, without a network |
| **The scan** (`bbscan/`) | |
| `cli.py` | options, settings files, and which mode to start |
| `engine.py` | the phases of a scan, workers, resume, exit code |
| `context.py` | the object that every check receives as `ctx` |
| `http.py` | requests, scope, speed limit, budgets, block detection, request log |
| `auth.py` | logins, one-time codes, staying logged in |
| `crawler.py`, `htmlparse.py` | finding pages, forms, scripts and links |
| `points.py`, `formsubmit.py` | places for input, and how to send a form like a browser |
| `importers.py` | recorded traffic (HAR, Burp, Postman) and API descriptions |
| `browser.py` | a real browser: rendering, and proof that a script runs |
| `oast.py`, `localserver.py` | callbacks from the target, and the small web server for them |
| `ws.py` | WebSocket connections |
| `templates.py` | the format of YAML templates |
| `findings.py`, `kb.py`, `report.py` | storing, explaining and reporting |
| `util.py` | small helpers that many files use |
| **The checks** (`bbscan/checks/`) | |
| `__init__.py` | the list of checks and the plugin interface |
| `compare.py` | "same page?" and "really slower?" |
| `injection.py` | SQL, commands, templates, files, headers, redirects |
| `xss.py`, `stored_xss.py`, `browser_checks.py` | scripts in pages |
| `ssrf_xxe.py` | requests and files that the server fetches for an attacker |
| `access.py` | can another user open this page? |
| `csrf.py`, `tokens.py` | forged forms, guessable sessions, JSON Web Tokens |
| `passive.py`, `tls.py` | settings: headers, cookies, exposed files, HTTPS |
| `upload.py`, `websocket.py`, `templates.py` | uploads, WebSockets, running the templates |
| **AI agents** (`bbscan/`) | |
| `mcp.py`, `mcp_tools.py` | reading the tools of an MCP server, and judging them |
| `honeypot.py` | a bait server: does an agent misuse its tools? |
| `agent.py`, `agent_cases.py` | asking a chat agent trick questions, and the questions |
| `review.py` | the same rules for saved tool lists |
| `standalone.py` | what these modes have in common |
| **Practice and tests** | |
| `testapp/vulnapp.py` | the practice shop with typical holes |
| `testapp/hardapp.py` | difficult holes, and harmless pages that look like holes |
| `testapp/simulators.py` | pretends to be a database, a shell, ... so that nothing real can break |
| `tests/`, `test_*.py` | the tests |
| `run_tests.py` | runs them all, several at the same time |
| `bench_scan.py`, `bench_reports.py` | measure speed, memory and accuracy |

## 5. Some Python that appears often

- `yield` hands over one item and waits. A large file can be read this way without keeping all
  of it in memory.
- `row["type"]` needs the key to exist; `row.get("detail")` gives `None` when it does not.
- `with open(...)` closes the file, and `with lock:` opens the lock, also after an error.
- `raise ValueError("...")` reports wrong input. `main()` prints the text, without the long
  Python error.
- `@register` above a class adds the check to the list. See [PLUGINS.md](PLUGINS.md).
- `# type: ignore[...]` tells the editor that a warning in this line is known and harmless.

## 6. The safety and storage code

[bbscan/http.py](../bbscan/http.py) makes several independent decisions. `Scope` checks where a
request goes. `Budget` counts requests and watches the clock. `RateLimiter` spaces them out. A
request that one rule allows can still be refused by another.

[bbscan/findings.py](../bbscan/findings.py) writes one line per finding as soon as it is made, so
a crash loses at most the last one. The requests and answers that prove a finding are in a
second file; the finding stores the position there. The reader also compares the ID, so evidence
can never end up at the wrong finding.

[bbscan/util.py](../bbscan/util.py) has `atomic_text_stream()`: it writes to a temporary file and
replaces the old one only when everything worked. A failed report never destroys the last one.

## 7. Learn from a test

Tests are small examples of how the code is used, and what must never happen again. Open
[tests/test_check_logic.py](../tests/test_check_logic.py) and find the class `PagesWithAClock`:

1. `setUp()` creates a tiny database with one article.
2. `scan()` runs the real check against a page that shows this article, a clock and a random
   token.
3. The tests say what has to come out: the hole is found, whenever the clock starts to move, and
   the same page without the hole is never reported.

## 8. Change something

```bash
python run_tests.py quick      # after every change: about ten seconds
python run_tests.py            # before you share it: about a minute
npx --yes pyright              # mistakes in all files (needs Node.js)
```

In VS Code the Problems panel shows the mistakes while you type, the Testing panel runs single
tests, and <kbd>F5</kbd> starts a scan with the debugger. The folder `.vscode/` has everything
prepared.

- A new check: write a [plugin](PLUGINS.md) first. If it proves useful, move it to
  `bbscan/checks/` and add the file name to `_BUILTINS` there.
- A hole that the scanner missed, or a false alarm: add a page to
  [testapp/hardapp.py](../testapp/hardapp.py) that shows it. `tests/test_detect_hard.py` fails
  until the scanner gets it right.
- Never commit `.env` or anything from `reports/`. Both can contain logins.
