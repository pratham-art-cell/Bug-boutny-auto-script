# Scanner metrics

How to score saved findings against known answers, without sending a request. The code is in [scan_metrics.py](scan_metrics.py).

Two other questions have their own scripts: `python bench_scan.py` measures the speed, memory and accuracy of the scanner on the practice sites of this project, and `python bench_reports.py` measures the writing of reports.

## Try the offline example

From the project directory, run

```powershell
python mini_scanner.py --evaluate examples/metrics/predictions.json --benchmark examples/metrics/benchmark.json
```

The example uses fictional cases and category names. It should give 2 TP, 1 FP, 3 TN and 2 FN. One prediction has no label and is excluded from scoring. The numbers demonstrate the calculation only.

| Metric | Formula | Example |
| --- | --- | ---: |
| Precision | TP / (TP + FP) | 66.67% |
| Recall | TP / (TP + FN) | 50.00% |
| F1 | 2 TP / (2 TP + FP + FN) | 57.14% |
| False positive rate | FP / (FP + TN) | 25.00% |

`--evaluate` reads an existing findings array and makes no network requests. Add `--metrics-out metrics.json` to save the summary separately. JSON rates are fractions between 0 and 1. Undefined measurements appear as `null` in JSON and `N/A` in the terminal.

## Memory use

The offline command reads up to 65,536 characters at a time and expands the buffer for an oversized record. It discards evidence and request bodies after processing each batch. It also skips loading the HTTP and HTML packages.

Exact matching still needs memory for unique case keys, distinct unlabeled predictions and the largest record. Each benchmark case uses one byte for its match flag in addition to its key and label index. The offline reader releases the surface inventory after checking it for duplicates. No records are sampled or truncated.

## Prepare a reference file

Use [benchmark.json](examples/metrics/benchmark.json) as the template. Each section is optional.

- **cases** should include independently verified positives and negatives for the same app version, scope and user role. Give each row a Boolean `vulnerable` value. Include known issues even when there was no alert. Reviewing only alerts cannot establish recall or the false positive rate.
- **surface** lists the complete reference inventory of input points in scope. Each row has `location`, `method`, `url` and `param`. The inventory is used only for counting matches. Its entries never become scan targets.
- **auth** records reviewer observations for the run. Use `true` for passed, `false` for failed and `null` for unverified. Omit inapplicable checks. Coverage counts reviewed checks divided by all applicable checks. A login option or a supplied cookie gives no assurance that an authenticated session worked.

Use each JSON field name once per object in both the benchmark and predictions. Duplicate fields can silently change which case a record describes, so the offline reader rejects the file and preserves any previous metrics output.

The case key combines the four point fields with `type`. Use exactly the strings in the saved findings format, including the `-` placeholders for site-level findings. Only HTTP method casing is normalized. Repeated predictions for one key count once in the confusion matrix. Duplicate benchmark keys are rejected. Separate roles or business rules that share the same key into different evaluations.

Scores cover the entire labeled set. A missing alert is a false negative on a positive case and a true negative on a negative case, even when the point was never reached. Read the coverage figures alongside the scores. A high-confidence alert can still be a false positive.

The class summary counts distinct labels with a true positive divided by distinct labels on positive cases. Add optional `cwe` or `owasp` strings to positive cases for separate breakdowns. A category with one hit can still contain missed cases. The scanner's declared output labels include informational findings.

## Interpret run measurements

The existing scanner prints a summary after a run. The same `--benchmark` and `--metrics-out` options are available there. Keep the findings, reference and metrics paths distinct. Saved findings alone cannot reconstruct run telemetry.

| Measurement | What is counted |
| --- | --- |
| Point coverage | Each distinct inventory point counts once. A point counts as tested if any observation completed. A later failure cannot erase that completion. Completion does not guarantee every individual request succeeded. |
| Endpoint coverage | Distinct method and URL pairs with at least one matching inventoried point discovered or completed. Use point coverage to see partial testing within endpoints. |
| Requests per second | Python HTTP attempts including retries, divided by elapsed run time. Browser traffic is excluded. |
| Pages per minute | HTML responses processed by the crawler divided by crawl time in minutes. |
| Efficiency | Attempts per saved finding and per distinct labeled true positive. The latter requires at least one true positive. |
| Resources | Elapsed wall time, Python process CPU seconds, process lifetime peak resident memory in MiB where available, and peak simultaneous point workers. Child processes are excluded from CPU and memory. |

Compare results on the same labeled set and scope. A shift in precision or recall can reflect differences in coverage or labels. These figures cannot establish that access control, business rules or multi-step workflows are correct. Those need independent review.

Run `python run_tests.py metrics` to check the offline examples and simulated runs.
