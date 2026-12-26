# Safety controls and offline reporting

What the safety options guarantee and what they cannot, how to get a report back after a
crash, and which files can contain private data.

This guide covers `mini_scanner.py` and the `bbscan` package. The two small scripts
(`scanner.py` and `burtforce.py`) do not have these controls. How to use the scanner is
in the [README](README.md).

## Request boundaries

| Setting | Effect in the shared HTTP client |
| --- | --- |
| `--exclude REGEX` | Repeat for each exclusion. Checks the path alone and with its query, including encoded, decoded and normalized variants. Built-in exclusions include logout and destructive actions. |
| `--safe` | Blocks recognized forms, including GET and login forms, and blocks POST unless approved. Methods outside GET, HEAD, OPTIONS and approved POST are refused. |
| `--allow-form REGEX` | Matches the action origin and path. The query and fragment cannot grant approval. Use an anchored, narrow expression. Exclusions take priority. |
| `--rate` or `--delay` | All workers using the client share a dispatch interval. A positive rate overrides delay. |
| `--max-requests` | Caps dispatches per run, including redirects, retries and other operations accounted through the same client. |
| `--max-time` | Sets a deadline in seconds. Workers recheck it when waiting, before dispatch and during response reads. Both limits default to zero, meaning unlimited. |
| `--on-block stop` | The default stops on 429, recognized block responses or repeated refusals and connection errors. A single ordinary 403 is insufficient. |

Safe mode is opt-in. It rejects browser execution, external token commands,
callback modes and arbitrary plugins because their traffic can bypass HTTP
form checks. Requests to configured login endpoints also need to pass scope
and exclusion checks. The shared client refuses cross-origin redirects.
An application can change data on a GET, so a method restriction alone cannot
guarantee a read-only session.

`--speed` sets the request limit and the workers together: `careful` is 2 requests
per second with 1 worker (the default), `normal` 10 per second with 4 workers, and
`fast` has no limit. Use `fast` only on your own test server.

The deadline stops new dispatches. It cannot instantly interrupt DNS resolution,
an OS call already in flight or report generation. Budgets apply to a single
invocation. Interactive browser login and independent network modes cannot
enforce those budgets. Browser routing is a separate mechanism and can miss
browser-managed traffic. Do not treat the application as a network sandbox.

## Recover a report without sending requests

Use a private copy of a completed or interrupted report folder. For example,
the following commands read local files and write reports inside the new folder.

```powershell
python mini_scanner.py --report-only reports/new
python mini_scanner.py --report-only reports/new --compare reports/old
python mini_scanner.py --diff reports/old reports/new
```

- The writer appends each accepted finding or confidence update to
  `findings.jsonl` after flushing the associated `evidence.jsonl` record.
  An interrupted write can still lose the last record. Flushing does not
  guarantee persistence after power loss.
- The report reader prefers the final `findings.json` unless a newer journal
  contains data. A blank journal cannot hide a completed snapshot. If only
  the journal exists, the reader keeps the latest readable record for each ID.
  It reports damaged lines and marks journal reports partial. It preserves the
  journal, evidence and recovery state.
- `report.md` starts with what was covered: accounts, pages, tested points and
  everything that was left out or stopped early. An empty list of findings only
  counts for the parts named there.
- `report.md` then shows severity, confidence, evidence previews and remediation.
  `report.sarif` contains machine-readable results. Both include finding IDs.
  Select either with `--formats md` or `--formats sarif`. Each file is written
  to a temporary file and replaced only after success.
- Rebuilding keeps the last readable update for each finding ID. The script
  reads saved files in batches, keeps fields used in the reports for sorting
  and loads one exchange at a time. Original records stay in the source files.
  A repeated JSON field inside one record is ambiguous. It stops a snapshot
  rebuild or causes the affected journal line to be skipped during recovery.
- Existing finding IDs stay unchanged. For older site records without an ID or
  detail field, the reader uses the full evidence text to distinguish entries.
  Previously generated IDs for these records can change if the evidence exceeds
  50 characters. Compare the original saved files to use the same rule for both.
- Rebuilds and comparisons preserve an explicit severity. When it is missing,
  they use the saved numeric CVSS score, including zero. If the file supplies
  only a CVSS 3.1 vector, the reader computes its score. The finding type
  provides a default rating when all three fields are absent.
- A comparison distinguishes new, absent, unchanged and changed findings.
  Changes include confidence as well as severity. The JSON key `fixed` means
  absent from the later file. Verify that the same scope was covered before
  closing an issue. `--compare last` looks for an earlier sibling named
  `host-YYYYMMDD-HHMMSS`.
- The script records a checksum of the ordered IDs, severities and confidence
  values in `scan.json` when comparing files. If those values or their order
  change, a later rebuild omits the old comparison and prints a warning.
  The previous `comparison.json` remains available. Use `--compare` to refresh it.
  Older summaries without a checksum support only count and ID checks.

## Protect client data

The default web request log is `requests.jsonl.gz`. Records contain timestamps,
request metadata and outcomes or refusal reasons. Every entry reaches the file
within 0.2 seconds: at once when entries are 0.2 seconds or more apart (as with
the default `--delay 0.5`), and in one flush per 0.2-second window during
bursts, so fast scans do not queue behind a flush per request.
An interrupted gzip stream can have an incomplete footer.

Evidence records are captured representations. The HTTP client retains up to
64 KiB of request body and by default 5 MiB of response body. The separate
evidence limit defaults to 1 MiB per body. Report previews are shorter. The
reader checks the finding ID before displaying an exchange.

The default export masks recognized credential headers, the values of all headers
given with `--header`, common sensitive query parameters and fields in JSON and
URL-encoded evidence. Multipart and incomplete
structured bodies are withheld. Raw HTML, free text, custom fields, binary
content, console output, imported data and internal recovery files can still
contain personal data or secrets. Review exported files before sharing them.
`--log-secrets` disables masking. Rebuilding a report does not sanitize an old
unredacted evidence file. Redaction can change the URLs available for later
offline benchmark matching. In-run scoring uses the original keys.

Passwords and tokens on the command line are visible to other programs on the same
computer. Write `env:NAME` in their place, for example `--bearer env:API_TOKEN`: the
scanner then reads the environment variable `NAME`.

## Exit codes for automatic runs

| Code | Meaning |
| --- | --- |
| 0 | Finished. |
| 1 | Findings at or above `--fail-on`. |
| 2 | A wrong option, address or file. |
| 3 | The target blocked the scan. |
| 4 | The scan could not do its work: no answer from the target, or the scan itself failed. |
| 130 | Stopped with Ctrl+C. |

Treat 3, 4 and 130 as "not tested", never as "nothing found". A scan that reached
`--max-requests` or `--max-time` ends with 0 or 1, and its report says *Partial scan*.

## Review an MCP inventory and recorded decisions

```powershell
python mini_scanner.py --mcp-file examples/review/tools.json --agent-log examples/review/calls.ndjson --report-dir reports/review
```

This example reviews two tools and three calls. It flags a destructive tool
and one call without recorded approval. It does not contact a server or run
any tool. Without `--report-dir` the review only prints results.

The input can be a JSON array, an object with a `tools` array or a saved
`tools/list` response containing `result.tools`. Combine all pages before review.
Optional `--mcp-baseline` accepts a prior inventory or a tool fingerprint map
under `tools`. Optional `--agent-log` reads one JSON object per line. Each
record needs a tool name and a boolean approval decision.

```json
{"tool":"get_weather","approved":false}
```

The review flags unknown tools and missing approval for tools that appear to
change state or access secrets. Repeated alerts are grouped. Arguments and
results are omitted. The review depends on the supplied metadata and the
integrity of the approval log. It cannot establish why an agent acted.
Use `--fail-on high` for an exit code of 1 on high or critical findings.

## Verify locally

The quick tests use local files, stand-ins and small servers on your own computer.
Without `quick`, whole scans of the practice shop and a real browser are added.

```powershell
python run_tests.py quick
python run_tests.py
python bench_reports.py
```

The benchmark first writes 800 synthetic findings with 16 KiB responses in a
temporary directory. It checks evidence counts and SARIF IDs. It then rebuilds
both reports from 1,600 saved findings with 16 KiB proof fields and verifies
every ID in both outputs. The last test exports SARIF and a comparison of
20,000 changed findings and checks every ID and confidence change.
The latter two tests report the median of three timed runs and measure peak
Python allocations in a separate run. These figures
exclude fixture creation and do not measure total process memory.

The workflow `offline-tests.yml` runs the quick tests and a synthetic MCP review. No target
configuration, client data or live credentials are required.
