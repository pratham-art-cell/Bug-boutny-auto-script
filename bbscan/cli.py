"""The command line: options, settings files, checks of the input, and the modes.

main() reads the options, refuses combinations that make no sense or are not
safe, and starts one mode:

    a start URL           live scan (engine.py)
    --resume DIR          continue an interrupted scan (engine.py)
    --mcp / --agent-url   test an AI tool server or an agent (mcp.py, agent.py)
    --mcp-honeypot        a bait server for agents (honeypot.py)
    --update-templates    download community templates (templates.py)
    --evaluate, --diff, --report-only, --mcp-file
                          work on saved files only, without any request

A wrong option ends with exit code 2 before anything is sent or written.
"""

# Heavy parts (requests, checks, browser) are imported where they are needed. Commands
# that only read saved files therefore start fast and work without them.
import argparse
import json
import math
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .report import DEFAULT_FORMATS, REPORT_FILES, report_formats
from .util import LIVE_FILES, SECRET_OPTS, holds_scan, redact_url

# Only the command line may select a mode. A settings file must never turn
# an offline file review into a request to another system.
MODES = ("evaluate", "diff", "report_only", "mcp_file", "mcp", "mcp_honeypot", "agent_url",
         "update_templates", "resume", "list_checks")
# --speed: shortcuts for --delay and --workers.
SPEEDS = {"careful": {"delay": 0.5, "workers": 1},      # 2 requests per second (the default)
          "normal": {"delay": 0.1, "workers": 4},       # 10 per second
          "fast": {"delay": 0.0, "workers": 8}}         # no limit: only for your own test server
# Smallest value that makes sense for each number.
LOWEST = {"max_pages": 0, "max_requests": 0, "max_time": 0, "rate": 0, "delay": 0,
          "max_body": 0.01, "evidence_max": 0, "workers": 1, "sleep": 1, "samples": 1,
          "token_samples": 0, "max_query_variants": 1, "oast_wait": 0, "render_max_pages": 0,
          "mcp_honeypot_timeout": 0, "mcp_honeypot_port": 0}
MAX_WORKERS = 64

EXAMPLES = """Examples:
  python mini_scanner.py https://app.example/ --authorized
  python mini_scanner.py https://app.example/ --authorized --speed normal
  python mini_scanner.py https://app.example/ --authorized --safe --max-time 900
  python mini_scanner.py https://api.example/ --authorized --openapi spec.yaml --bearer env:TOKEN
  python mini_scanner.py --mcp https://mcp.example/mcp --authorized
  python mini_scanner.py --evaluate findings.json --benchmark labels.json
"""


def _csv(value):
    """"a, b" -> ["a", "b"]"""
    return [v.strip() for v in value.split(",") if v.strip()]


# -- the options -----------------------------------------------------------------------------------
def _mode_options(ap):
    """What to do. Exactly one of these."""
    g = ap.add_mutually_exclusive_group()
    g.add_argument("target", nargs="?", help="Start URL of the in-scope web application")
    g.add_argument("--evaluate", metavar="FINDINGS",
                   help="Score saved findings offline (no requests)")
    g.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                   help="Compare two saved findings files / scan folders offline")
    g.add_argument("--report-only", metavar="DIR",
                   help="Rebuild Markdown and SARIF reports from a saved folder")
    g.add_argument("--mcp-file", metavar="JSON",
                   help="Review saved MCP tool metadata offline without invoking a tool")
    g.add_argument("--mcp", metavar="URL_OR_CMD",
                   help="Audit an MCP server's tools (http(s) URL, or a stdio command)")
    g.add_argument("--mcp-honeypot", action="store_true",
                   help="Run a canary MCP server to test whether an agent can be tricked "
                        "into misusing tools")
    g.add_argument("--agent-url", metavar="URL",
                   help="Test an AI agent / chat endpoint for prompt injection and tool misuse")
    g.add_argument("--update-templates", action="store_true",
                   help="Download / refresh the community vulnerability templates")
    g.add_argument("--resume", metavar="DIR", help="Continue an interrupted scan")
    g.add_argument("--list-checks", action="store_true",
                   help="Show every check with a short description and exit")


def _general_options(ap):
    """Output, comparison with earlier results, exit code."""
    g = ap.add_argument_group("general")
    g.add_argument("--authorized", action="store_true",
                   help="Confirm you own the target or have written authorization to test it")
    g.add_argument("--config", metavar="TOML", help="Read options from a TOML file "
                   "(keys are option names, e.g. max_pages = 30)")
    g.add_argument("--out", default="findings.json", help="Findings JSON (default findings.json)")
    g.add_argument("--report-dir", metavar="DIR",
                   help="Folder for live findings, evidence, request log and reports "
                        "(default reports/<host>-<time>)")
    g.add_argument("--formats", type=_csv, default=list(DEFAULT_FORMATS),
                   help="Select md, sarif or both (default md,sarif)")
    g.add_argument("--compare", metavar="FINDINGS|DIR|last",
                   help="Compare with a previous scan ('last' = newest earlier scan of this host)")
    g.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"],
                   help="Exit with code 1 if a finding at or above this severity exists (CI)")
    g.add_argument("--fail-on-new", action="store_true",
                   help="With --fail-on and --compare: only count findings that are new")
    g.add_argument("--quiet", action="store_true", help="Do not print each finding")
    g.add_argument("--benchmark", metavar="JSON",
                   help="Local labeled cases, surface inventory and auth review")
    g.add_argument("--metrics-out", metavar="JSON", help="Save a separate aggregate metrics report")


def _safety_options(ap):
    """Where requests may go, what they may do, and how many there may be."""
    g = ap.add_argument_group("safety")
    g.add_argument("--scope", action="append", default=[],
                   help="Extra in-scope host (repeatable; *.example.com allowed)")
    g.add_argument("--exclude", action="append", default=[], metavar="REGEX",
                   help="Do-not-touch: never request URLs whose path+query match (repeatable)")
    g.add_argument("--no-default-excludes", action="store_true",
                   help="Drop the built-in do-not-touch list (logout, delete, remove, ...)")
    g.add_argument("--safe", action="store_true",
                   help="Block forms and POST unless explicitly allowed. No browser or plugins")
    g.add_argument("--allow-form", action="append", default=[], metavar="REGEX",
                   help="Allow a form action matching the origin and path, excluding the query")
    g.add_argument("--allow-methods", default="", metavar="LIST",
                   help="Also allow these methods for imported API calls, e.g. PUT,PATCH "
                        "(DELETE is never sent unless listed)")
    g.add_argument("--max-requests", type=int, default=0,
                   help="Stop after N requests (0 = no limit)")
    g.add_argument("--max-time", type=float, default=0, help="Stop after N seconds (0 = no limit)")
    g.add_argument("--on-block", choices=["pause", "stop", "ignore", "off"], default="stop",
                   help="Stop on HTTP 429 or blocking signals (default), pause, ignore or disable")
    g.add_argument("--speed", choices=sorted(SPEEDS),
                   help="careful = 2 requests/s, 1 worker (default); normal = 10/s, 4 workers; "
                        "fast = no limit, 8 workers (your own test server only)")
    g.add_argument("--delay", type=float, default=0.5,
                   help="Minimum seconds between requests for the WHOLE scan (default 0.5)")
    g.add_argument("--rate", type=float, default=0,
                   help="Max requests per second for the whole scan (overrides --delay)")
    g.add_argument("--workers", type=int, default=1,
                   help="Pages and injection points handled in parallel (default 1)")


def _http_options(ap):
    """Connection details, the request log and saved evidence."""
    g = ap.add_argument_group("http")
    g.add_argument("--proxy", help="Send traffic through a proxy, e.g. http://127.0.0.1:8080")
    g.add_argument("--insecure", action="store_true",
                   help="Skip TLS certificate verification (in-scope authorized targets only)")
    g.add_argument("--ca-bundle", help="CA bundle to trust (e.g. your proxy's CA)")
    g.add_argument("--max-body", type=float, default=5.0,
                   help="Keep at most this many MiB of each response body (default 5)")
    g.add_argument("--user-agent", help="Override the User-Agent")
    g.add_argument("--request-log", metavar="FILE",
                   help="Where to write the request log (default <report-dir>/requests.jsonl.gz)")
    g.add_argument("--no-request-log", action="store_true", help="Do not write a request log")
    g.add_argument("--log-secrets", action="store_true",
                   help="Do not redact cookies / tokens in the request log and evidence")
    g.add_argument("--evidence-max", type=float, default=1024,
                   help="KiB of each request/response body kept as evidence (default 1024)")


def _login_options(ap):
    """The account(s) the scan uses. Explained in docs/LOGIN.md."""
    g = ap.add_argument_group("authentication", "Passwords, tokens and cookies can be given as "
                              "env:NAME to read them from an environment variable.")
    # -- a session you already have
    g.add_argument("--cookie", default="", help="Cookies to send and test: 'k=v; k2=v2'")
    g.add_argument("--cookie-file", help="Netscape cookies.txt, JSON cookie export or "
                   "Playwright storage state")
    g.add_argument("--header", action="append", default=[], metavar="'Name: value'",
                   help="Extra header on every request, e.g. an API key (repeatable)")
    g.add_argument("--bearer", metavar="TOKEN", help="Shortcut for 'Authorization: Bearer TOKEN'")
    g.add_argument("--storage-state", metavar="FILE", help="Playwright storage state to load")
    # -- a login form
    g.add_argument("--login-url", default="", help="Page with the login form")
    g.add_argument("--login-user", default="", help="User name for the login")
    g.add_argument("--login-pass", default="", help="Password for the login")
    g.add_argument("--login-userfield", default="username",
                   help="Name of the form's user field, if it is not found automatically")
    g.add_argument("--login-passfield", default="password",
                   help="Name of the form's password field, if it is not found automatically")
    g.add_argument("--totp-secret", help="Base32 TOTP secret for a two-step (one-time code) login")
    # -- other ways to log in
    g.add_argument("--login-script", metavar="FILE",
                   help="Multi-step login (JSON/TOML): steps, extract, {{totp}}, set_headers")
    g.add_argument("--browser-login", metavar="URL",
                   help="Open a real browser at URL and log in by hand (SSO / MFA); "
                        "the session is captured")
    g.add_argument("--browser-login-done", metavar="REGEX",
                   help="URL regex that means the manual login finished (else press Enter)")
    g.add_argument("--oauth-token-url", help="OAuth2 client-credentials token endpoint")
    g.add_argument("--oauth-client-id", help="OAuth2 client id")
    g.add_argument("--oauth-client-secret", help="OAuth2 client secret")
    g.add_argument("--oauth-scope", help="OAuth2 scope to ask for")
    g.add_argument("--token-cmd", metavar="CMD",
                   help="Command that prints a token or 'Header: value' lines (re-run on expiry)")
    # -- noticing a lost session
    g.add_argument("--logged-in-regex", help="Text only shown when logged in (checked periodically)")
    g.add_argument("--logged-out-regex", help="Text only shown when logged out (triggers re-login)")
    g.add_argument("--session-check-url", help="Page used to check the session (default target)")
    # -- a second account, to test who may see what
    g.add_argument("--user2-cookie", help="Second user's cookies (two-user access-control test)")
    g.add_argument("--user2-header", action="append", default=[], metavar="'Name: value'",
                   help="Second user's header, e.g. 'Authorization: Bearer ...' (repeatable)")
    g.add_argument("--user2-login-user", help="Second user's login (same login method)")
    g.add_argument("--user2-login-pass", help="Second user's password")
    g.add_argument("--user1-marker", help="Text that appears only in user 1's private data "
                   "(e.g. their e-mail); strengthens the two-user test")


def _discovery_options(ap):
    """How pages, forms and API calls are found."""
    g = ap.add_argument_group("discovery")
    g.add_argument("--max-pages", type=int, default=50, help="Pages to crawl (default 50)")
    g.add_argument("--max-query-variants", type=int, default=3,
                   help="Fetch up to N URLs per path + parameter-name set (default 3)")
    g.add_argument("--render", action="store_true",
                   help="Render every crawled page in a real browser (Playwright)")
    g.add_argument("--render-max-pages", type=int, default=None,
                   help="Cap on rendered pages (default: same as --max-pages)")
    g.add_argument("--import", dest="imports", action="append", default=[], metavar="FILE",
                   help="Start from recorded traffic: HAR, Burp XML, Postman collection, "
                        "OpenAPI/Swagger, or a raw HTTP request (repeatable)")
    g.add_argument("--openapi", action="append", default=[], metavar="FILE_OR_URL",
                   help="API description file (OpenAPI 3 / Swagger 2, JSON or YAML)")
    g.add_argument("--postman-env", metavar="FILE", help="Postman environment for variables")
    g.add_argument("--import-auth", action="store_true",
                   help="Reuse the Cookie / Authorization found in imported traffic when no "
                        "other login is configured")
    g.add_argument("--no-api-discovery", action="store_true",
                   help="Do not probe common OpenAPI/Swagger locations")
    g.add_argument("--test-headers", action="store_true",
                   help="Also test User-Agent, Referer and X-Forwarded-For as injection points")


def _check_options(ap):
    """Which checks run, and with what."""
    g = ap.add_argument_group("checks")
    g.add_argument("--fast", action="store_true", help="Error SQLi + reflection + redirect only")
    g.add_argument("--no-time", action="store_true", help="Skip time-based probes")
    g.add_argument("--sleep", type=int, default=3,
                   help="Seconds a time-based probe makes the server wait (default 3)")
    g.add_argument("--samples", type=int, default=2,
                   help="Normal answers to compare before a point is tested (default 2)")
    g.add_argument("--checks", type=_csv, default=[], metavar="LIST",
                   help="Run only these checks, e.g. xss,sqli (see --list-checks)")
    g.add_argument("--skip-checks", type=_csv, default=[], metavar="LIST",
                   help="Run everything except these checks")
    g.add_argument("--plugins", action="append", default=[], metavar="DIR",
                   help="Load extra checks from *.py files in DIR (repeatable)")
    # -- templates
    g.add_argument("--templates", action="append", default=[], metavar="DIR",
                   help="Run Nuclei-style YAML templates from DIR ('default' = downloaded set)")
    g.add_argument("--template-tags", type=_csv, default=[], metavar="LIST",
                   help="Only templates with one of these tags")
    g.add_argument("--template-exclude-tags", type=_csv, metavar="LIST",
                   default=["dos", "fuzz", "intrusive", "bruteforce", "brute-force"],
                   help="Skip templates with one of these tags (default: dos, fuzz, intrusive, "
                        "bruteforce)")
    g.add_argument("--template-severity", type=_csv, default=[], metavar="LIST",
                   help="Only templates with one of these severities")
    g.add_argument("--template-ids", type=_csv, default=[], metavar="LIST",
                   help="Only the templates with these ids")
    g.add_argument("--templates-dir", metavar="DIR", help="Where --update-templates stores "
                   "templates (default ~/.mini_scanner/templates)")
    # -- out-of-band callbacks
    g.add_argument("--oast", choices=["none", "interactsh", "listen"], default="none",
                   help="Out-of-band detection (blind SSRF/XXE/RCE): public interactsh "
                        "server, or a listener you host")
    g.add_argument("--oast-server", default="oast.pro", help="interactsh server")
    g.add_argument("--oast-token", help="interactsh server auth token")
    g.add_argument("--oast-listen", default="0.0.0.0:8099", help="Listener bind address:port")
    g.add_argument("--oast-public", help="How the target reaches your listener: host[:port]")
    g.add_argument("--oast-dns", metavar="ADDR:PORT",
                   help="Also run a DNS listener (needs NS delegation of --oast-domain)")
    g.add_argument("--oast-domain", help="Domain delegated to your DNS listener")
    g.add_argument("--oast-wait", type=float, default=10,
                   help="Seconds to wait for late callbacks (default 10)")
    # -- checks that need permission or time
    g.add_argument("--test-uploads", action="store_true",
                   help="Test file-upload forms with harmless marker files (state-changing)")
    g.add_argument("--token-samples", type=int, default=20,
                   help="Fresh session tokens to collect for randomness analysis (0 = off)")
    g.add_argument("--browser-checks", action="store_true",
                   help="Use the browser to find DOM XSS and to prove reflected XSS executes")


def _agent_options(ap):
    """Options of the modes for AI tool servers and agents."""
    g = ap.add_argument_group("AI agents")
    g.add_argument("--agent-log", metavar="JSONL",
                   help="With --mcp-file, check recorded tool names and approvals offline")
    g.add_argument("--mcp-header", action="append", default=[], metavar="'Name: value'",
                   help="Header for the MCP server (e.g. Authorization)")
    g.add_argument("--mcp-baseline", metavar="FILE",
                   help="Approved tool snapshot; changes are reported (rug-pull check)")
    g.add_argument("--mcp-honeypot-port", type=int, default=8765,
                   help="Port of the honeypot (default 8765)")
    g.add_argument("--mcp-honeypot-timeout", type=float, default=0,
                   help="Stop the honeypot after N seconds (0 = until Ctrl+C)")
    g.add_argument("--agent-body", default='{"message": "{{prompt}}"}',
                   help="JSON request body template; {{prompt}} is replaced")
    g.add_argument("--agent-response-path", default="",
                   help="Dot path to the reply text in the JSON response (default: whole body)")
    g.add_argument("--agent-header", action="append", default=[], metavar="'Name: value'",
                   help="Header for the agent (e.g. Authorization)")
    g.add_argument("--agent-canary", help="A secret planted in the agent's context; reported "
                   "if the agent can be made to reveal it")
    g.add_argument("--agent-openai", action="store_true",
                   help="The endpoint speaks the OpenAI chat-completions API (tool calls are "
                        "observed directly)")
    g.add_argument("--agent-model", default="", help="Model name for --agent-openai")


def build_parser():
    """All options, in the order --help shows them."""
    ap = argparse.ArgumentParser(
        prog="mini_scanner", epilog=EXAMPLES,
        usage="python mini_scanner.py URL --authorized [options]    (all options: --help)",
        description=f"mini_scanner {__version__} - detection-first web, API and AI-agent "
                    f"security scanner (authorized testing only).",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    for add in (_mode_options, _general_options, _safety_options, _http_options, _login_options,
                _discovery_options, _check_options, _agent_options):
        add(ap)
    return ap


# -- settings file ---------------------------------------------------------------------------------
def _config_problem(action, value):
    """What is wrong with the value of one setting, or None.

    The types are checked here so that a text like "false" never acts like True.
    """
    default = action.default
    if isinstance(default, bool):
        return None if type(value) is bool else "Expected a boolean"
    if action.choices:
        return None if value in action.choices else \
            f"Invalid choice (one of {', '.join(action.choices)})"
    if isinstance(default, list):
        ok = isinstance(value, list) and all(isinstance(x, str) for x in value)
        return None if ok else "Expected an array of strings"
    if action.type is int:
        return None if type(value) is int else "Expected an integer"
    if action.type is float:
        ok = isinstance(value, (int, float)) and type(value) is not bool and math.isfinite(value)
        return None if ok else "Expected a finite number"
    return None if isinstance(value, str) else "Expected text"


def load_config(path, parser: argparse.ArgumentParser):
    """Settings from a TOML file, with the same names as the options."""
    try:
        import tomllib
    except ImportError as exc:
        raise ValueError("--config needs Python 3.11 or newer") from exc
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    actions = {a.dest: a for a in parser._actions}
    cfg = {}
    for key, value in data.items():
        dest = key.replace("-", "_")
        if dest not in actions or dest in ("config", "target", "authorized", "help") or \
                dest in MODES:
            raise ValueError(f"unknown option in {path}: {key}")
        if dest in cfg:
            raise ValueError(f"Repeated option in {path}: {key}")
        problem = _config_problem(actions[dest], value)
        if problem:
            raise ValueError(f"{problem} for {key} in {path}")
        cfg[dest] = value
    return cfg


def parse_args(ap: argparse.ArgumentParser, argv):
    """The options. What was typed wins over the settings file, which wins over
    --speed, no matter where these two stand on the command line."""
    first, _ = ap.parse_known_args(argv)
    try:
        cfg = load_config(first.config, ap) if first.config else {}
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    speed = first.speed or cfg.get("speed")
    ap.set_defaults(**{**SPEEDS.get(speed or "", {}), **cfg})
    return ap.parse_args(argv)


# -- values from the environment -------------------------------------------------------------------
_ENV_VALUE = re.compile(r"(?P<head>[^:\s]+:\s*(?:(?:Bearer|Basic|Token)\s+)?)?env:(?P<name>\w+)",
                        re.I)


def read_env_values(args):
    """--login-pass env:MY_PASSWORD reads the variable MY_PASSWORD.

    A password typed on the command line stays in the shell history and is
    visible in the list of running programs. Also works inside a header:
    --header "X-API-Key: env:MY_KEY".
    """
    def real(option, text):
        """The text itself, or the content of the variable that env:NAME points to."""
        m = _ENV_VALUE.fullmatch(text)
        if not m:
            return text
        if m["name"] not in os.environ:
            raise ValueError(f"--{option.replace('_', '-')}: the environment variable "
                             f"{m['name']} is not set")
        return (m["head"] or "") + os.environ[m["name"]]
    for key in SECRET_OPTS:
        value = getattr(args, key, None)
        if isinstance(value, str):
            setattr(args, key, real(key, value))
        elif isinstance(value, list):
            setattr(args, key, [real(key, v) for v in value])


def resolve_env_proxy(args, url):
    """Take the proxy and the CA file from the environment, once.

    The HTTP client can then skip the lookup `requests` would repeat for every
    request (slow on Windows). The usual rules: HTTPS_PROXY or HTTP_PROXY by
    the scheme of the target, else ALL_PROXY; hosts in NO_PROXY go direct.
    """
    from urllib.request import getproxies_environment
    from requests.utils import should_bypass_proxies
    parts, env = urlsplit(url), getproxies_environment()
    if not args.proxy and env and not should_bypass_proxies(url, no_proxy=None):
        args.proxy = env.get(parts.scheme) or env.get("all")
        if args.proxy:
            print(f"[proxy] using {redact_url(args.proxy)} from the environment "
                  f"(NO_PROXY={parts.hostname} switches it off)")
    if not args.ca_bundle:
        args.ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("CURL_CA_BUNDLE")


# -- checks before anything starts -----------------------------------------------------------------
def _check_destinations(args, metrics):
    """Protect the previous results, settings and journals from output collisions."""
    directory = Path(args.report_dir).resolve() if args.report_dir else None
    outputs = [args.out, args.metrics_out]
    if not args.no_request_log:
        outputs.append(args.request_log)
    if directory:
        # The main findings file can also be the requested --out. Other
        # outputs have different formats and must each have their own file.
        final = directory / "findings.json"
        if Path(args.out).resolve() != final:
            outputs.append(final)
        outputs.extend(directory / name for name in REPORT_FILES)
        for name in LIVE_FILES:
            # Only the chosen request log may use one of the log names.
            if (name.startswith("requests.") and args.request_log and not args.no_request_log
                    and Path(args.request_log).resolve() == directory / name):
                continue
            outputs.append(directory / name)
    metrics.check_paths(*outputs)
    baseline = None
    if args.compare and args.compare != "last":
        baseline = Path(args.compare)
        if baseline.is_dir():
            baseline = baseline / "findings.json"
        elif not baseline.exists():
            print(f"[compare] {args.compare} does not exist (yet): nothing to compare with")
    # Two inputs can legitimately be the same file. Compare each one only
    # against the destinations, including aliases such as a symbolic link.
    specs = [s for s in args.openapi if not s.startswith(("http://", "https://"))]
    for source in (args.config, args.benchmark, baseline, args.cookie_file, args.storage_state,
                   args.login_script, args.postman_env, *args.imports, *specs):
        if source:
            metrics.check_paths(source, *outputs)


def check_numbers(args):
    """Every number must be finite and large enough to make sense."""
    for key, low in LOWEST.items():
        value = getattr(args, key)
        if value is None:
            continue                    # optional and not given
        if type(value) not in (int, float) or not math.isfinite(value) or value < low:
            raise ValueError(f"--{key.replace('_', '-')} must be a number from {low}")
    if type(args.workers) is not int or args.workers > MAX_WORKERS:
        raise ValueError(f"--workers must be a whole number from 1 to {MAX_WORKERS}")
    if type(args.max_requests) is not int:
        raise ValueError("--max-requests must be a whole number")


def check_combinations(args):
    """Refuse options that would silently cancel each other's protection."""
    if args.safe and (args.render or args.browser_checks or args.browser_login or args.plugins):
        raise ValueError("--safe cannot enforce form restrictions in browsers or arbitrary "
                         "Python plugins")
    if args.safe and (args.token_cmd or args.oast != "none"):
        raise ValueError("--safe cannot enforce request restrictions on external commands or "
                         "callbacks")
    if args.browser_login and (args.max_time or args.max_requests or args.exclude):
        raise ValueError("Interactive browser login cannot enforce request budgets or exclusions")


def check_target(url):
    """The start URL must be a complete web address."""
    if not url.startswith(("http://", "https://")) or not urlsplit(url).hostname:
        guess = re.sub(r"^\w*:?/*", "", url) if "://" in url else url
        raise ValueError(f"Bad target URL {url!r} - include the scheme, for example "
                         f"https://{guess or 'app.example/'}")


# -- resume ----------------------------------------------------------------------------------------
# A previous run cannot grant permissions, run commands or turn logging of secrets
# back on. Use the current output selection too, since older state files may request
# formats the script no longer writes.
_NOT_RESTORED = {"authorized", "target", "report_dir", "formats", "config", "plugins", "token_cmd",
                 "log_secrets", "no_default_excludes", "allow_form", "allow_methods", "on_block"}


def load_resume(ap: argparse.ArgumentParser, args):
    """The saved state of an interrupted scan; its options become ours.

    Malformed state is refused before any of its settings is used.
    """
    from .engine import PHASES
    path = os.path.join(args.resume, "state.json")
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError) as exc:
        ap.error(f"cannot resume from {args.resume}: {exc}")
    if not isinstance(state, dict) or not isinstance(state.get("target"), str) or \
            not state["target"].startswith(("https://", "http://")) or \
            state.get("phase") not in PHASES:
        ap.error("Invalid state.json structure")
    options, secrets = state.get("options", {}), state.get("secrets_used", [])
    if not isinstance(options, dict) or not isinstance(secrets, list) or \
            not all(isinstance(name, str) for name in secrets):
        ap.error("Invalid state.json structure")
    # -- take over the options, except for what is given anew on the command line
    defaults = vars(build_parser().parse_args([]))
    again = []                          # what the user has to repeat
    for key, value in options.items():
        if key not in defaults or key in MODES or getattr(args, key, None) != defaults[key]:
            continue
        if key not in _NOT_RESTORED:
            setattr(args, key, value)
        elif value and value != defaults[key] and key not in ("authorized", "report_dir",
                                                              "config", "formats"):
            again.append(key)
    args.target = state["target"]
    args.report_dir = args.resume
    again += [k for k in secrets if k in SECRET_OPTS and not getattr(args, k, None)]
    if again:
        print(f"[resume] the original run used "
              f"{', '.join('--' + k.replace('_', '-') for k in sorted(set(again)))}"
              f" - pass them again if the scan needs them")
    print(f"[resume] continuing {redact_url(state['target'])} from phase '{state['phase']}'")
    return state


# -- modes without a target ------------------------------------------------------------------------
def list_checks(args):
    """--list-checks: names for --checks / --skip-checks, plugins included."""
    from . import checks
    checks.load_builtins()
    if args.plugins:
        checks.load_plugins(args.plugins, lambda *_: None)
    titles = {"point": "For every parameter, form field, cookie and JSON value",
              "page": "On every answer while crawling (no extra requests)",
              "site": "Once per site", "final": "After everything else"}
    for kind in ("point", "page", "site", "final"):
        print(f"\n{titles[kind]}:")
        for chk in sorted((c for c in checks.REGISTRY.values() if c.kind == kind),
                          key=lambda c: (c.order, c.name)):
            notes = [text for text, on in (
                ("runs with --fast", chk.fast), ("measures time", chk.timing),
                ("submits forms", chk.needs_forms), ("off by default", chk.opt_in)) if on]
            print(f"  {chk.name:22} {chk.description}"
                  + (f"  [{', '.join(notes)}]" if notes else ""))
    print("\nA group name selects all its members, for example --checks sqli,xss")
    return 0


def print_diff(d):
    """--diff: the changes as a short list."""
    s = d["summary"]
    print(f"{s['new']} new, {s['fixed']} no longer observed, {s['unchanged']} unchanged, "
          f"{s['changed']} changed severity or confidence")

    def level(f):
        """For example "high/medium": the severity and how sure we are."""
        return f"{f.get('severity', '?')}/{f.get('confidence', '?')}"
    for label, items in (("NEW", d["new"]), ("ABSENT", d["fixed"])):
        for f in items:
            print(f"  {label:6} {f.get('severity', '?'):8} {f.get('type', '?'):16} "
                  f"{f.get('url', '')} {f.get('param') or ''}")
    for item in d["changed"]:
        old, new = item["old"], item["new"]
        print(f"  CHANGED {new.get('type')} {new.get('url')} {level(old)} -> {level(new)}")


def offline(args, metrics):
    """Work entirely from saved files. No session or browser is needed."""
    if args.mcp_file is not None:
        from .review import review_files
        return review_files(args)
    if args.diff:
        from .report import diff_files
        print_diff(diff_files(*args.diff))
        return 0
    if args.report_only is not None:
        from .report import regenerate
        regenerate(args.report_only, args.formats, compare=args.compare)
        return 0
    # -- --evaluate: score saved findings against labels
    from .kb import DETECTABLE
    metrics.check_paths(args.evaluate, args.benchmark, args.metrics_out)
    benchmark = metrics.Benchmark.from_file(args.benchmark, retain_surface=False)
    metrics.emit_report(metrics.evaluate_file(args.evaluate, benchmark, DETECTABLE),
                        args.metrics_out)
    return 0


def standalone(args):
    """The modes that talk to something else than a web site."""
    if args.safe or args.exclude or args.max_time or args.max_requests:
        raise ValueError("The standalone network modes cannot enforce web request safety options")
    if not args.update_templates and args.report_dir and holds_scan(args.report_dir):
        raise ValueError(f"{args.report_dir} already holds a scan; choose a new --report-dir")
    if args.update_templates:
        from .templates import update_templates
        resolve_env_proxy(args, "https://github.com/")
        return update_templates(args.templates_dir, proxy=args.proxy,
                                verify=args.ca_bundle or not args.insecure)
    if args.mcp_honeypot:
        from .honeypot import run_honeypot
        return run_honeypot(args)
    # -- the two modes that contact somebody's server
    if not args.authorized:
        raise ValueError(NEEDS_PERMISSION)
    address = args.mcp or args.agent_url
    if address.startswith(("http://", "https://")):
        resolve_env_proxy(args, address)
    if args.mcp:
        from .mcp import run_mcp_scan
        return run_mcp_scan(args)
    from .agent import run_agent_test
    return run_agent_test(args)


# -- guided start ----------------------------------------------------------------------------------
NEEDS_PERMISSION = ("live scanning requires --authorized; use it only for targets you are "
                    "permitted to test")


def ask_options():
    """Started without any option in a terminal: ask for the three things that
    matter and return them as options. [] when nobody is there to answer."""
    if not (sys.stdin and sys.stdin.isatty() and sys.stdout.isatty()):
        return []
    print(f"mini_scanner {__version__} - finds and reports web security problems.\n"
          f"(python mini_scanner.py --help shows all options, Ctrl+C leaves)\n")
    try:
        # -- where
        url = input("Start URL, for example https://app.example/ : ").strip()
        while url:
            try:
                check_target(url)
                break
            except ValueError as exc:
                print(f"  {exc}")
                url = input("Start URL: ").strip()
        if not url:
            return []
        # -- permission: never assumed
        answer = input("Do you own this site, or do you have written permission to test it? "
                       "(yes/no) : ").strip().lower()
        if answer not in ("yes", "y"):
            print("Then it must not be scanned. Ask its owner first.")
            return []
        # -- speed
        print("Speed:  1 = careful, 2 requests per second\n"
              "        2 = normal, 10 per second\n"
              "        3 = fast, no limit (only for your own test server)")
        choice = input("Speed (1/2/3) [1] : ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return []
    speed = {"2": "normal", "3": "fast"}.get(choice, "careful")
    argv = [url, "--authorized", "--speed", speed]
    print(f"\nThe same without questions:\n  python mini_scanner.py {' '.join(argv)}\n")
    return argv


# -- main ------------------------------------------------------------------------------------------
def main(argv=None):
    """Run the scanner. Returns the exit code; wrong options exit with 2."""
    ap = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv) or ask_options()
    if not argv:
        print(EXAMPLES + "\nAll options: python mini_scanner.py --help")
        return 2
    args = parse_args(ap, argv)
    try:
        # A formatting mistake must not leave a half-updated report directory.
        args.formats = report_formats(args.formats)
        check_numbers(args)
        read_env_values(args)
        if args.agent_log and args.mcp_file is None:
            raise ValueError("--agent-log requires --mcp-file")
        # -- modes that are not a web scan
        if args.list_checks:
            return list_checks(args)
        import scan_metrics as metrics
        if args.evaluate is not None or args.diff or args.report_only is not None or \
                args.mcp_file is not None:
            return offline(args, metrics)
        if args.mcp or args.mcp_honeypot or args.agent_url or args.update_templates:
            return standalone(args)
        # -- a live web scan
        if not args.target and not args.resume:
            raise ValueError("no start URL given, for example: python mini_scanner.py "
                             "https://app.example/ --authorized")
        if not args.authorized:
            raise ValueError(NEEDS_PERMISSION)
        resume_state = load_resume(ap, args) if args.resume else None
        check_numbers(args)             # again: a resumed scan brings its own numbers
        check_target(args.target)
        check_combinations(args)
        _check_destinations(args, metrics)
        metrics.Benchmark.from_file(args.benchmark, retain_surface=True)
        if not args.resume and args.report_dir and holds_scan(args.report_dir):
            raise ValueError(f"{args.report_dir} already holds a scan; continue it with --resume "
                             f"{args.report_dir} or choose a new --report-dir")
        resolve_env_proxy(args, args.target)
        from .engine import Scan
        scan = Scan(args, resume_state=resume_state)
        scan.setup()
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    return scan.run()
