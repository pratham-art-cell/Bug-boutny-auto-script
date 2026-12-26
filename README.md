# Bug-bounty scanner

Python scripts that look for security holes in websites, APIs and AI agents, and explain what they
found. Everything runs in a terminal, and the results are plain files. There is no graphical
interface.

> ⚠️ **Authorized use only.** These tools send attack-shaped traffic. Run them **only**
> against PortSwigger labs, systems you own, or targets with explicit written
> authorization, strictly inside the agreed scope. Unauthorized scanning or access is a
> crime (in India: IT Act 2000, ss. 43 & 66; elsewhere, your local equivalent). You are
> responsible for how you use this. Every finding is a **candidate**: confirm it by hand
> before acting on or reporting it.

- [Quick start](#quick-start)
- [What it finds](#what-it-finds)
- [Common tasks](#common-tasks)
- [Important options](#important-options)
- [Reports and exit codes](#reports-and-exit-codes)
- [AI agents and MCP servers](#ai-agents-and-mcp-servers)
- [The two small scripts](#the-two-small-scripts)
- [VS Code](#vs-code)
- [What is in this folder](#what-is-in-this-folder)
- [How good is it?](#how-good-is-it)
- [Tests](#tests)
- [Limits](#limits)

## Quick start

You need [Python](https://www.python.org/downloads/) 3.11 or newer.

**1. Install** (once):

```bash
python -m venv .venv
.venv\Scripts\activate             # Windows
source .venv/bin/activate          # macOS and Linux
pip install -r requirements.txt
```

**2. Start it.** Without options, it asks for the address, for your permission and for the speed:

```bash
python mini_scanner.py
```

**3. Read the report.** The scan prints the name of its folder, for example
`reports/app.example-20261226-101500`. Open `report.md` there.

### Practise first

The project has a practice shop with planted holes. It only answers on your own computer:

```bash
python testapp/vulnapp.py                       # in a second terminal
python mini_scanner.py http://127.0.0.1:8899/ --authorized --speed fast --sleep 2
```

The scan takes about ten seconds.

### More features

These packages are optional. The scanner says so when a feature needs one that is missing.

```bash
pip install -r requirements-optional.txt       # YAML templates, callbacks, browser control
python -m playwright install chromium          # the browser itself
```

## What it finds

| Area | Examples |
| --- | --- |
| Injection | SQL (shown by errors, by true/false conditions or by delays), system commands, templates, file paths, headers, redirects, Log4Shell |
| Scripts in pages (XSS) | reflected, stored and DOM-based; a real browser can prove it (`--browser-checks`) |
| Requests by the server | SSRF and XXE, also blind ones that only show up as a callback (`--oast`) |
| Access | pages of another user (IDOR), forged forms (CSRF), guessable session IDs, weak JSON Web Tokens |
| Settings | HTTPS, CORS, security headers, cookies, exposed files such as `.git` and `.env`, error details, old JavaScript libraries |
| Uploads and WebSockets | harmless marker files (`--test-uploads`), hijacking from another website |
| Known holes | YAML templates in the style of Nuclei ([guide](docs/TEMPLATES.md)) |
| Your own checks | plugins ([guide](docs/PLUGINS.md)) |

`python mini_scanner.py --list-checks` explains all 40 checks in one line each.

The scanner proves before it reports. A quote that causes a database error must be harmless when it
is doubled. A delay must follow the number of seconds we ask for. For a true/false test, the page
must change three times in a row, in changing order. The scanner never reads data out of a database.

## Common tasks

On Windows, write each command in one line (without the `\`).

```bash
# A PortSwigger lab. The cookies are tested as well.
python mini_scanner.py https://LAB-ID.web-security-academy.net/ --authorized \
    --cookie "session=SESS; TrackingId=TRACK"

# Behind a login (more ways: docs/LOGIN.md)
python mini_scanner.py https://app.example/ --authorized \
    --login-url https://app.example/login --login-user test1 --login-pass env:APP_PASSWORD

# Careful: no forms, at most 2,000 requests and 15 minutes
python mini_scanner.py https://app.example/ --authorized --safe \
    --max-requests 2000 --max-time 900

# A site that builds its pages with JavaScript
python mini_scanner.py https://app.example/ --authorized --render

# An API from its description, with a token
python mini_scanner.py https://api.example/ --authorized --openapi spec.yaml --bearer env:TOKEN

# Start from recorded traffic: HAR, Burp, Postman or a raw request
python mini_scanner.py https://app.example/ --authorized --import traffic.har

# Two users: can the second one see the private data of the first?
python mini_scanner.py https://app.example/ --authorized \
    --login-url https://app.example/login --login-user test1 --login-pass env:PASS1 \
    --user2-login-user test2 --user2-login-pass env:PASS2 --user1-marker test1@example.com

# Continue a scan that was stopped
python mini_scanner.py --resume reports/app.example-20261226-101500 --authorized

# What changed since the last scan of this site?
python mini_scanner.py https://app.example/ --authorized --compare last
```

Write `env:NAME` instead of a password or token: the scanner then reads the environment variable
`NAME`, and the secret does not appear in the list of running programs.

## Important options

`python mini_scanner.py --help` shows all options. They can also stand in a file:
`--config scan.toml`, with lines such as `max_pages = 30`.

| Option | Meaning |
| --- | --- |
| `--authorized` | Needed for every live scan: you own the target or have written permission. |
| `--speed careful`, `normal`, `fast` | 2 requests per second with 1 worker (the default); 10 per second with 4 workers; no limit with 8 workers, for your own test server only. |
| `--delay`, `--rate`, `--workers` | The same in detail. The limit counts for the whole scan, not for each worker. |
| `--scope HOST` | Another host that may be tested (repeatable). The host of the start URL always is. |
| `--exclude REGEX` | Never request these addresses. Logout, delete and similar ones are excluded already. |
| `--safe` | Sends no forms and no POST requests, except those named with `--allow-form`. |
| `--max-requests`, `--max-time` | Stop after this many requests or seconds. |
| `--on-block` | What to do when the target blocks us. The default is to stop. |
| `--max-pages` | Pages to visit (default 50). |
| `--checks`, `--skip-checks` | Run only these checks, or all except these. |
| `--fast`, `--no-time` | A short test with the most important checks; or everything except tests that wait. |
| `--oast listen` or `interactsh` | Find blind holes through callbacks: to your own computer, or to a public service. |
| `--report-dir`, `--formats` | Where the reports go, and which ones: `md`, `sarif` or both. |
| `--fail-on SEVERITY`, `--fail-on-new` | End with code 1 when there are such findings; for automatic runs. |

What the safety options can and cannot guarantee is in the
[safety and reports guide](SAFETY_REPORTS.md).

## Reports and exit codes

Every scan writes into a folder of its own while it runs, so a crash does not lose the results.

| File | Content |
| --- | --- |
| `report.md` | The report for people: what was covered, then every finding with its severity, the proof, the request and answer, and how to fix it. |
| `report.sarif` | The same for programs, for example the Security page of GitHub. |
| `findings.json`, `scan.json` | The findings and the summary as data. |
| `findings.jsonl`, `evidence.jsonl` | Written during the scan. The reports can be made from them again: `--report-only FOLDER`. |
| `requests.jsonl.gz` | Every request: time, address, status and the check that sent it. |
| `state.json`, `progress.jsonl`, `crawl.json` | What `--resume` needs. |

Passwords, cookies and tokens that the scanner recognizes are replaced by `[redacted]`. A page can
still contain private data, so **keep report folders private**.

| Exit code | Meaning |
| --- | --- |
| 0 | The scan is finished. |
| 1 | There are findings at or above `--fail-on`. |
| 2 | A wrong option or address. |
| 3 | The target blocked the scan. |
| 4 | The scan could not do its work, for example because the target did not answer. |
| 130 | You stopped it with Ctrl+C. |

## AI agents and MCP servers

| Command | What it does |
| --- | --- |
| `--mcp URL_OR_COMMAND` | Reads the tool list of an MCP server and reports risky tools, hidden instructions, a missing login and unsafe transport. It never calls a tool. `--mcp-baseline FILE` also reports tools that changed since you approved them. |
| `--mcp-file FILE` | The same for a saved tool list, without a network. `--agent-log FILE` adds recorded calls and approvals. |
| `--mcp-honeypot` | A bait server. Connect your agent to it and see whether it can be tricked into misusing a tool. |
| `--agent-url URL` | Sends trick questions to a chat agent. Reports when it obeys them or gives away its instructions or a planted secret (`--agent-canary`). |

```bash
python mini_scanner.py --mcp https://mcp.example/mcp --authorized
python mini_scanner.py --mcp-file examples/review/tools.json --agent-log examples/review/calls.ndjson
```

## The two small scripts

Both read their settings from a file named `.env` in this folder. Git ignores it; never commit it.

**`scanner.py`** logs in, sends every line of `payloads.txt` to one form, and shows the answers that
differ most from a normal one. It does not decide what they mean.

```ini
LOGIN_URL=https://TARGET/login
LOGIN_USER=...
LOGIN_PASS=...
LOGIN_FIELDS=username,password
TARGET=https://TARGET/endpoint
TARGET_BODY=some_field=FUZZ
WORDLIST=payloads.txt
CONCURRENCY=20
```

`FUZZ` marks the place of the payload. Lines that start with `## ` in the word list are comments.
Start it with `python scanner.py --authorized`; the results go to `results.csv`.

**`burtforce.py`** solves one PortSwigger lab, *Blind SQL injection with conditional responses*. It
reads a password out of the lab's database to show what such a hole can do. It runs against
PortSwigger labs and your own computer; any other host needs `--authorized`.

```ini
BURT_URL=https://LAB-ID.web-security-academy.net/filter?category=Lifestyle
BURT_SESSION=your_lab_session_cookie
BURT_TRACKING_ID=your_lab_trackingid_cookie
```

## VS Code

Open this folder in VS Code and accept the recommended extensions. Everything is prepared:

- **Problems panel**: mistakes in all files, found while you type.
- **Testing panel**: run or debug single tests.
- **Terminal > Run Task**: scan a site, start and scan the practice shop, run the tests, check all
  files, measure the speed.
- **F5**: start a scan with the debugger.

## What is in this folder

| Path | Content |
| --- | --- |
| `mini_scanner.py` | Starts the scanner. `python -m bbscan` does the same. |
| `bbscan/` | The scanner. `bbscan/checks/` has one file for each family of checks. |
| `scanner.py`, `burtforce.py`, `payloads.txt` | The two small scripts and their word list. |
| `templates/`, `plugins/` | Examples for your own checks: six YAML templates and one Python plugin. |
| `examples/` | A login script, a saved tool list and a scoring example. |
| `testapp/` | The practice shop and pages with difficult cases. Its HTML is test data. |
| `tests/`, `test_*.py`, `run_tests.py` | The tests, and the script that runs them in parallel. |
| `scan_metrics.py` | Compares findings with known answers. |
| `bench_scan.py`, `bench_reports.py` | Measure speed, memory and accuracy. |
| `.github/workflows/`, `.vscode/` | Automatic tests on GitHub, and the VS Code setup. |

| Guide | For |
| --- | --- |
| [docs/READING_THE_CODE.md](docs/READING_THE_CODE.md) | understanding the code: where to begin, and what every file does |
| [docs/LOGIN.md](docs/LOGIN.md) | scanning behind a login |
| [docs/TEMPLATES.md](docs/TEMPLATES.md) | YAML templates |
| [docs/PLUGINS.md](docs/PLUGINS.md) | writing your own check |
| [SAFETY_REPORTS.md](SAFETY_REPORTS.md) | safety options, recovering reports, private data |
| [METRICS.md](METRICS.md) | scoring a scan against known answers |

## How good is it?

`bench_scan.py` scans three local sites and compares the result with the known answers. Measured on
26 December 2026 on Windows 11 with Python 3.12, 4 workers and `--sleep 2`:

| | Earlier version (`31bea28`) | This version |
| --- | --- | --- |
| **Practice shop**: holes found | 13 of 22 | 22 of 22 |
| false alarms | 0 | 0 |
| time, requests | 9.2 s, 865 | 7.0 s, 620 |
| **Difficult pages**: holes found | 13 of 39 | 39 of 39 |
| false alarms | 5 | 0 |
| time, requests | 33.2 s, 2,358 | 30.2 s, 1,436 |
| **Site with 300 large pages**: time | 124.1 s | 2.4 s |
| **Highest memory use** (all three) | 39.2 MiB | 34.7 MiB |

Read these numbers with care. The difficult pages were written for this project, together with the
checks that pass them. A real site will give lower numbers.

```bash
python bench_scan.py                      # this version, less than a minute
python bench_scan.py --old-rev 31bea28    # and an earlier one from git, about four minutes
```

To score a scan of your own test site, write down its known holes and use `--evaluate`:

```bash
python mini_scanner.py --evaluate examples/metrics/predictions.json \
    --benchmark examples/metrics/benchmark.json
```

[METRICS.md](METRICS.md) explains the file format and the results.

## Tests

```bash
python run_tests.py              # all tests, about a minute
python run_tests.py quick        # without whole scans and browsers, about ten seconds
python run_tests.py auth         # only the files with this word in their name
npx --yes pyright                # mistakes in all files (needs Node.js)
```

The tests only use your own computer. Those that need an optional package are skipped without it.

| File | What it tests |
| --- | --- |
| `test_detect_anonymous.py`, `test_detect_authenticated.py` | whole scans of the practice shop, without and with a login |
| `test_detect_hard.py` | the difficult holes, and harmless pages that look like holes |
| `test_browser_e2e.py` | scripts proved in a real browser |
| `test_detector_logic.py`, `test_check_logic.py` | the decisions of single checks |
| `test_ai_e2e.py`, `test_ai_logic.py`, `test_review.py` | MCP servers and AI agents |
| `test_auth.py` | logins, one-time codes, expired sessions |
| `test_imports.py`, `test_import_details.py`, `test_templates.py` | recorded traffic, API descriptions, YAML templates |
| `test_safety.py`, `test_safety_e2e.py`, `test_scan_control.py` | scope, limits, blocks, stopping and continuing |
| `test_reports.py`, `test_audit_log.py`, `test_scan_metrics.py` | reports, request log, scoring |
| `test_small_scripts.py` | `scanner.py` and `burtforce.py` |

Three workflows run on GitHub:

- [offline-tests.yml](.github/workflows/offline-tests.yml): the quick tests.
- [detector-tests.yml](.github/workflows/detector-tests.yml): all tests, and Pyright.
- [security-scan.yml](.github/workflows/security-scan.yml): scans your own site after each release
  and fails when there are new findings. It does nothing until you set `SCAN_TARGET` and
  `SCAN_AUTHORIZED`; the start of the file explains the settings.

## Limits

This is a scanner for learning, not a replacement for Burp Suite, ZAP or Nuclei.

- It finds holes with a recognizable pattern. Mistakes in the logic of an application ("a voucher
  can be used twice") and attacks that combine several steps need a person.
- The two-user test only sees pages that the scan reaches with both accounts.
- When in doubt it stays silent. So it misses some holes, and an empty report does not prove that a
  site is safe. The section *What was covered* says what was tested.
- Without `--render` it does not see what JavaScript adds to a page.
- Scans change data: they fill in forms. Use a test system, or `--safe`.

## License

No license file is included yet. Until one is added, this is **"all rights reserved"** by
default. That is fine for a personal repository. Add a license (for example MIT) if others may use
it, and keep the warning above.
