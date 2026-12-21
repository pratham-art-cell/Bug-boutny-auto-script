# Bug-bounty auto script

A small toolkit of **detection-only** web security scripts for learning and for
**authorized** testing — a crawling vulnerability scanner, an offline accuracy-metrics
module, and two focused lab tools. Built for practising on
[PortSwigger Web Security Academy](https://portswigger.net/web-security) labs and for
testing targets you own or have **written permission** to test.

> ⚠️ **Authorized use only.** These tools send attack-shaped traffic. Run them **only**
> against PortSwigger labs, systems you own, or targets with explicit written
> authorization, strictly inside the agreed scope. Unauthorized scanning or access is a
> crime (in India: IT Act 2000, ss. 43 & 66; elsewhere, your local equivalent). You are
> responsible for how you use this. Every finding is a **candidate** — confirm it by hand
> before acting on or reporting it.

---

## What's inside

| File | What it is |
| --- | --- |
| `mini_scanner.py` | The main scanner. Crawls a host, discovers its own injection points, and runs confirmation-first detectors for many vuln classes. Detect-and-report only. |
| `scan_metrics.py` | Offline reporting: scores a saved scan against an independently labeled benchmark (precision / recall / F1 / FPR) and summarises coverage & performance. No network. |
| `METRICS.md` | How the metrics work and how to build a benchmark/label file. |
| `scanner.py` | Async authenticated fuzzer (httpx). Sends a payload wordlist at one endpoint and flags responses that deviate from a baseline. |
| `burtforce.py` | Blind-SQLi password extractor for the PortSwigger *conditional-responses* lab. **Exploitation PoC — lab/authorized use only.** |
| `payloads.txt` | Payload wordlist used by `scanner.py` (SQLi, XSS, SSTI, traversal, command-injection markers). |
| `examples/metrics/` | A tiny worked example: `benchmark.json` (labels) + `predictions.json` (findings). |
| `test_scan_metrics.py` | Unit tests for the metrics and the two reporting paths. |
| `requirements.txt` | Pinned dependencies. |

---

## Install

```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate     |     macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt

# Optional, only for mini_scanner.py --render (JavaScript crawling):
pip install playwright && playwright install chromium
```

Create a `.env` for `scanner.py` / `burtforce.py` (it is git-ignored — never commit it):

```ini
# scanner.py (async fuzzer)
LOGIN_URL=https://TARGET/login
LOGIN_USER=...
LOGIN_PASS=...
TARGET=https://TARGET/endpoint
WORDLIST=payloads.txt
CONCURRENCY=20

# burtforce.py (PortSwigger blind-SQLi lab)
BURT_URL=https://LAB-ID.web-security-academy.net/filter?category=Lifestyle
BURT_SESSION=your_lab_session_cookie
BURT_TRACKING_ID=your_lab_trackingid_cookie
```

---

## The scanner — `mini_scanner.py`

Crawls one in-scope host, discovers injection points (query params, form fields, cookies,
REST/MVC path-segment IDs, robots.txt + sitemap seeds, optional rendered JS), and probes
each one. Redirects are followed manually and stopped at the scope boundary; only safe
(non-state-changing) HTTP methods are used.

**Vulnerability classes:** SQL injection (error / boolean / time-blind), OS command
injection (time-blind), SSTI, reflected XSS, open redirect (header + client-side),
CRLF / header injection, path traversal / LFI (incl. `php://filter`), CORS reflection,
host-header reflection, exposed-file recon (`.git` / `.env` / `web.config` / …), stack-trace
& secret disclosure, directory listing, dangerous HTTP methods / XST, and security-header /
weak-CSP / cookie-flag misconfiguration.

Every active detector **confirms before it reports** (balanced-quote differential for error
SQLi, true/false differential for boolean SQLi, control-keyed timing for blind SQLi and
command injection, stability re-check for reflection). Findings carry a confidence:
`high` / `medium` / `low`.

### Usage

```bash
# PortSwigger lab (pass both cookies so the TrackingId cookie is tested too)
python mini_scanner.py https://LAB-ID.web-security-academy.net/ \
    --authorized --cookie "session=SESS; TrackingId=TRACK"

# Authorized authenticated scan, gentle, with JS rendering
python mini_scanner.py https://site/ \
    --authorized \
    --login-url https://site/login --login-user alice --login-pass s3cr3t \
    --render --delay 1.5 --max-pages 30

# Score a saved scan offline (no requests)
python mini_scanner.py --evaluate findings.json --benchmark labels.json --metrics-out metrics.json
```

### Key options

| Flag | Purpose |
| --- | --- |
| `--authorized` | Required for live scanning; confirms you own the target or have written authorization. |
| `--cookie "k=v; k2=v2"` | Cookies to send **and** test as injection points. |
| `--scope HOST` | Add an extra in-scope hostname (repeatable). Target host is always in scope. |
| `--login-url / --login-user / --login-pass` | Best-effort CSRF-aware login for authenticated coverage. Verify it worked. |
| `--render` | Use Playwright to render JS and discover links/forms/API calls. |
| `--delay` | Seconds between requests (default `0.5`; **raise to 1–2s on real targets**). |
| `--sleep` | Delay seconds for time-based probes (default `3`). |
| `--no-time` / `--fast` | Skip time-based probes / run a quick error+reflection+redirect pass. |
| `--workers N` | Parallel point testing (default 1; timing probes stay serialized). |
| `--benchmark / --metrics-out` | Score the run against labels / save a metrics report. |
| `--out` | Findings output file (default `findings.json`). |

---

## Measuring quality — `scan_metrics.py` + `METRICS.md`

A scan's findings are only meaningful against **ground truth**. `scan_metrics.py` reads a
saved findings file plus a labeled `benchmark.json` and reports:

- **Accuracy** — TP / FP / TN / FN, **Precision** `TP/(TP+FP)`, **Recall** `TP/(TP+FN)`,
  **F1**, and false-positive rate. Scored only against independently labeled cases — reviewing
  alerts alone cannot establish recall.
- **Coverage** — attack-surface points/endpoints discovered vs. tested, vuln-class breadth,
  and auth coverage. This is usually the real limiter, not payload quality.
- **Performance** — requests/sec, pages/min, requests per finding and per confirmed true
  positive, CPU seconds, peak RAM, worker concurrency.

Try the worked example (makes no requests):

```bash
python mini_scanner.py --evaluate examples/metrics/predictions.json \
    --benchmark examples/metrics/benchmark.json
# -> 2 TP, 1 FP, 3 TN, 2 FN  |  Precision 66.67%  Recall 50.00%  F1 57.14%  FPR 25.00%
```

See `METRICS.md` for the benchmark format (`cases`, `surface`, `auth`).

---

## Lab tools

- **`scanner.py`** — async authenticated fuzzer. Logs in once, baselines a "normal"
  response, fires `payloads.txt` at one endpoint concurrently, and flags status/length
  deviations to `results.csv`. Adapt the request body and login fields to your target
  (confirm them in Burp Repeater first).
- **`burtforce.py`** — solves the PortSwigger *blind SQL injection with conditional
  responses* lab: extracts the administrator password one character at a time via the
  `TrackingId` cookie. It **exploits** (extracts data), so run it **only** on that lab or a
  system you are authorized to test. Config comes from `.env`; nothing is hardcoded.

---

## Running the tests

```bash
python -m unittest -v
```

Covers the metric definitions, the streaming JSON reader, both reporting paths, and
simulated runs — all offline.

---

## Limitations & ceiling (read this)

This is a **learning** scanner, not Burp Pro / ZAP / Nuclei. Honestly:

- Automated checks find **pattern-shaped** bugs (SQLi, XSS, SSTI, LFI, misconfig). They do
  **not** establish **access control / IDOR**, **business-logic** flaws, or **chained
  multi-step** exploits — a human must review those, and those are the bugs that pay most.
- It favors **precision over recall**: it confirms before reporting, so it deliberately
  misses things rather than crying wolf. Low false positives, partial coverage.
- Without `--render` it only sees static HTML; on SPA/React apps much of the surface is
  invisible.
- Every finding is a **candidate**. Confirm each one by hand before you report it.

---

## License

No license file is included yet. Until one is added, this is **"all rights reserved"** by
default — fine for a personal/learning repo, but add a license (e.g. MIT) if you want others
to reuse it, and keep the authorized-use disclaimer above regardless.