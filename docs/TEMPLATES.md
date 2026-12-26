# Vulnerability templates

A template is a small YAML file: a request to send, and what the answer has to look like when the
hole is there. With templates you can check for a known hole in a known program without writing
Python. The format is that of [Nuclei](https://docs.projectdiscovery.io/templates/introduction),
so most of its public HTTP templates work here too.

Templates need PyYAML (`pip install -r requirements-optional.txt`). As with every other check:
use them only on targets that you may test.

- [Running templates](#running-templates)
- [Writing a template](#writing-a-template)
- [Reference](#reference): requests, matchers, extractors, functions
- [What is not supported](#what-is-not-supported)
- [Safety](#safety)
- [Testing a template](#testing-a-template)

## Running templates

```bash
# The six examples in templates/
python mini_scanner.py https://app.example/ --authorized --templates templates

# Your own folder, or a single file (the option can be repeated)
python mini_scanner.py https://app.example/ --authorized --templates my-templates

# The public collection: download it once, then call it "default"
python mini_scanner.py --update-templates
python mini_scanner.py https://app.example/ --authorized --templates default \
    --template-severity high,critical
```

| Option | Effect |
| --- | --- |
| `--templates DIR` | Runs the templates in `DIR`. `default` is the downloaded collection. |
| `--template-ids LIST` | Only the templates with these ids. |
| `--template-tags LIST` | Only templates with at least one of these tags. |
| `--template-severity LIST` | Only templates of these severities. |
| `--template-exclude-tags LIST` | Leaves out templates with one of these tags. Default: `dos,fuzz,intrusive,bruteforce`. A template named by `--template-ids` runs anyway. |
| `--update-templates` | Downloads or refreshes the collection (the HTTP templates of projectdiscovery/nuclei-templates). Nothing is downloaded when it has not changed. When the download fails, the old templates stay. A folder that this command did not create is never replaced. |
| `--templates-dir DIR` | The folder for the collection. Default: `~/.mini_scanner/templates`. |

Templates run once per scan, against the start URL and before the crawl. One template gives at
most one finding. With `--workers 4` several templates run at the same time. Many templates ask
for the same page; it is requested only once.

At the end you see a line like this. It names every reason why templates were left out:

```text
[templates] ran 412 template(s), 3 matched; {'skipped: headless block': 57, 'excluded_tag': 20}
```

## Writing a template

This template finds a downloadable `.env` file. It is one of the examples in
[templates/](../templates), where each part has a comment.

```yaml
id: dotenv-exposure                 # a unique name

info:                               # what the report says
  name: Environment file (.env) exposed
  author: you
  severity: high                    # info, low, medium, high or critical
  description: A .env file with configuration values is downloadable.
  remediation: Remove the file from the web root and rotate every secret it contained.
  classification:
    cwe-id: CWE-538
  tags: exposure,config,secrets

http:                               # what to send
  - method: GET
    path:
      - "{{BaseURL}}/.env"
    matchers-condition: and         # when it is a finding: all of these must be true
    matchers:
      - type: regex                 # a line like NAME=value
        part: body
        regex:
          - "(?m)^[A-Z][A-Z0-9_]{2,}=\\S"
      - type: word                  # not a web page
        part: header
        negative: true
        words:
          - "text/html"
      - type: status
        status:
          - 200
    extractors:                     # what to show as proof: the names, not the values
      - type: regex
        part: body
        name: keys
        regex:
          - "(?m)^([A-Z][A-Z0-9_]{2,})="
        group: 1
```

### From template to finding

| In the template | In the finding |
| --- | --- |
| `info.name` (and CVE ids) | title |
| `info.severity` | severity |
| `info.remediation` | how to fix it |
| `info.reference` | references |
| `classification.cve-id` | type `cve`; without it the type is `template` |
| `classification.cwe-id` | CWE (the first one) |
| `classification.cvss-metrics` (CVSS 3.x) | CVSS vector |

The confidence depends on how much the answer had to prove:

| Confidence | When |
| --- | --- |
| high | At least two separate facts were true: two matchers with `matchers-condition: and`, two words with `condition: and`, or a `dsl` expression with `&&`. |
| medium | One fact, for example a single word. Also templates that only extract a value. |
| medium | Every template that uses `compare_versions`: some systems repair a hole and keep the old version number. |
| high / medium | A callback over HTTP / only over DNS (see [callbacks](#callbacks-interactsh-url)). |

The full request and answer are stored as evidence, as for every other finding.

### Several requests that build on each other

Give an extractor a `name` and `internal: true`, and use the value in the next request. Cookies
that the target sets are sent along with the following requests of the same template. (The
scanner's own login is not touched.)

```yaml
http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        user=admin&password=admin&token={{token}}
    extractors:
      - type: regex
        name: token
        internal: true
        group: 1
        regex:
          - 'name="token" value="([^"]+)"'
    matchers:
      - type: dsl
        dsl:
          - 'status_code_2 == 302 && contains(tolower(header_2), "location: /admin")'
```

With several blocks, `flow` says when the next one is needed. It is not sent when the first one
did not match:

```yaml
flow: http(1) && http(2)
```

## Reference

### Requests

| Key | Meaning |
| --- | --- |
| `method`, `path`, `headers`, `body` | One request for each entry of `path`. |
| `raw` | Requests written out in full. The connection headers are set by the scanner. A `Host` header with another name is sent as it is: some holes only show that way. The notes `@timeout` and `@once` are accepted. |
| `redirects`, `host-redirects` | Follow redirects. Each step is checked against the scope. |
| `payloads`, `attack` | Lists of values for placeholders. `batteringram` (default) puts the same value everywhere, `pitchfork` goes through the lists side by side, `clusterbomb` tries every combination. At most 20 combinations. |
| `variables` | Your own placeholders. They can use others, including `{{interactsh-url}}`. |
| `stop-at-first-match` | Accepted. The scanner always stops at the first match. |
| `req-condition` | Accepted, but not needed: numbered values (`body_2`) always work. |
| `disable-cookie` | Do not send the target's cookies with the next request. |

At most 10 requests are sent per block and payload combination.

| Placeholder | For `https://shop.example/app/index.php?x=1` |
| --- | --- |
| `{{BaseURL}}` | `https://shop.example/app` (the folder of the start page) |
| `{{RootURL}}` | `https://shop.example` |
| `{{Hostname}}` | `shop.example` (with the port, if there is one) |
| `{{Host}}`, `{{Port}}`, `{{Scheme}}` | `shop.example`, `443`, `https` |
| `{{Path}}`, `{{File}}` | `/app`, `index.php` |
| `{{randstr}}` | a random text, the same in the whole template |
| `{{name}}` | a variable, payload or extracted value |
| `{{base64("x")}}` | the result of a [function](#functions-dsl) |

A template with a placeholder that has no value is skipped. Half a request is never sent.

### Matchers

| `type` | True when |
| --- | --- |
| `word` | The words appear in the `part`. |
| `regex` | The patterns match the `part`. |
| `status` | The status is in the list. |
| `size` | The length is in the list. |
| `binary` | The bytes (written as hex) appear in the body. |
| `dsl` | The expressions are true. |

| Key | Meaning |
| --- | --- |
| `part` | Where to look: `body` (default), `header`, `response` (both), `content_type`, or the name of a header or cookie, for example `x_powered_by`. |
| `condition` | `or` (default) or `and`: between the entries of one matcher. |
| `matchers-condition` | `or` (default) or `and`: between the matchers. |
| `negative` | `true` turns the answer around. |
| `case-insensitive` | `true` ignores capital letters. |
| `name` | A text for the report, for example the product that was found. |
| `internal` | The matcher is only a step of a `flow`. |

A header that is not there never matches, not even with `negative: true`: without the header
there is nothing to judge.

### Extractors

| `type` | Takes |
| --- | --- |
| `regex` | the matches of a pattern, or its `group`; at most 5 per pattern |
| `kval` | the values of headers or cookies, by name |
| `json` | values of a JSON answer: `.data[0].token`, `.users[].name` (plain paths only) |
| `dsl` | the results of expressions |

### Functions (DSL)

| Group | Functions |
| --- | --- |
| Compare | `contains`, `contains_all`, `contains_any`, `equals_any`, `starts_with`, `ends_with`, `line_starts_with`, `line_ends_with`, `regex`, `compare_versions` |
| Change text | `tolower` / `to_lower`, `toupper` / `to_upper`, `to_title`, `trim`, `trim_left`, `trim_right`, `trim_space`, `trim_prefix`, `trim_suffix`, `replace`, `replace_regex`, `remove_bad_chars`, `concat`, `join`, `repeat`, `reverse` |
| Encode | `base64`, `base64_py`, `base64_decode`, `hex_encode`, `hex_decode`, `url_encode`, `url_decode`, `html_escape`, `html_unescape` |
| Hash | `md5`, `sha1`, `sha256`, `mmh3` (for icons), `crc32` |
| Numbers | `len`, `to_number`, `to_string`, `unix_time` |
| Random | `rand_base`, `rand_char`, `rand_int`, `rand_text_alpha`, `rand_text_alphanumeric`, `rand_text_numeric` |

- Operators: `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`.
- Constants: `true`, `false`, `nil`.
- Values of the answer: `body`, `header`, `response`, `status_code`, `content_length`,
  `content_type`, `duration` (seconds), `host`, and every header and cookie in small letters with
  `_` instead of `-` (`x_powered_by`). With a number they mean one of several answers: `body_2`.
- `compare_versions("2.4.49", ">= 2.4.0", "< 2.4.51")` needs a real version number. A text such
  as "unknown" is not older than anything: the expression is false.

### Callbacks (`{{interactsh-url}}`)

Some holes only show when the target contacts another computer. For such templates start the scan
with `--oast interactsh` or `--oast listen`. Without it they are skipped.

Matchers with `part: interactsh_protocol` or `interactsh_request` look at the callback:

- If the callback is the only condition (or the conditions are joined with `or`), it is enough.
- If it is joined with others by `and`, both halves are needed. A callback counts only when the
  answer fitted as well, and an answer alone never makes a finding.

The scanner itself never contacts the callback address, so a callback always comes from the
target.

## What is not supported

These templates are skipped as a whole and counted in the last line of the run:

- blocks other than HTTP: `dns`, `network` / `tcp`, `ssl`, `file`, `headless`, `code`,
  `javascript`, `websocket`, `whois`, `workflows`, `self-contained`, `signature`;
- requests with `fuzzing`, `race`, `unsafe` (raw sockets), `digest-username` or `pre-condition`;
- `flow` with more than `http(n)`, `&&`, `||` and `!`;
- payload lists in separate files, and more than 20 combinations;
- `xpath` matchers and extractors, and `json` extractors with filters;
- functions that are not in the table above;
- placeholders that the scanner cannot fill, such as `{{username}}`;
- files larger than 2 MB.

## Safety

Templates often come from strangers, so the scanner does not trust them:

- An expression can only calculate. It is read with Python's `ast` module and evaluated over a
  fixed list of operators and functions: no code, no files, no Python objects.
- Each request goes through the scanner's own HTTP client. The scope, the do-not-touch list,
  `--safe`, the speed limit, the budgets, the block detection and the request log all apply.
  Requests to other hosts are not sent.
- `DELETE`, `PUT` and `PATCH` need `--allow-methods`. With `--safe` only `GET`, `HEAD` and
  `OPTIONS` are sent, and `POST` only to addresses that `--allow-form` names.
- A broken template ends itself and not the scan. It is named and counted.

A template still describes actions on somebody's server. Read it like code before you use it.

## Testing a template

Try it on the practice shop first. It only listens on your own computer:

```bash
python testapp/vulnapp.py                    # in a second terminal
python mini_scanner.py http://127.0.0.1:8899/ --authorized --max-pages 0 \
    --checks templates --templates my-templates --template-ids my-template-id
```

The code is in [bbscan/templates.py](../bbscan/templates.py) (the format) and
[bbscan/checks/templates.py](../bbscan/checks/templates.py) (sending and judging). The tests are
in [tests/test_templates.py](../tests/test_templates.py) and
[tests/test_detector_logic.py](../tests/test_detector_logic.py).
