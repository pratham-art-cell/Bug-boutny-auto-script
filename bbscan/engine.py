"""Runs a live scan from the first request to the finished reports.

The phases, in this order:

    auth      log in; learn what the start page normally answers
    site      checks of the whole site (HTTPS, headers, exposed files, tokens)
    discover  crawl the site, import recorded traffic and API descriptions
    test      every point check on every injection point (--workers in parallel)
    site2     site checks that need to know the crawled pages
    final     sweeps and comparisons (stored XSS, CSRF, two users, callbacks)
    done

Crash safety: findings, evidence, the request log and the finished points are
appended to files in the report folder as they happen, and the discovered
surface is saved once discovery ends. ``--resume DIR`` continues such a scan.
"""

# This file coordinates a run and owns its resources. For saved reports, the important
# boundary is finish(), where private in-memory data becomes files.
import json
import os
import queue
import re
import signal
import threading
import time
import traceback
from typing import Any
from urllib.parse import urlparse

from . import USER_AGENT, __version__, checks, kb
from .auth import (AuthProfile, apply_cookie_string, check_totp_secret, load_cookie_file,
                   load_login_script, make_form_login, make_oauth_login, make_script_login,
                   make_token_command)
from .context import ScanContext
from .crawler import CrawlResult, Crawler
from .findings import EvidenceStore, FindingStore
from .http import (BlockDetector, Budget, HttpClient, RateLimiter, RequestLog, Scope,
                   ScanStopped)
from .util import (INTERRUPTED, SECRET_OPTS, JsonlWriter, atomic_write_json, atomic_write_text,
                   iter_jsonl, now_iso, origin_of, parse_header_args, redact_url, stamped_dir)

PHASES = ("auth", "site", "discover", "test", "site2", "final", "done")
# What the program returns to the shell (2 = usage error, set by the command line).
EXIT_OK, EXIT_FINDINGS, EXIT_BLOCKED, EXIT_BROKEN, EXIT_INTERRUPTED = 0, 1, 3, 4, 130
PROGRESS_SECONDS = 30               # a line about the progress this often


# -- options -> accounts ------------------------------------------------------------
def default_report_dir(target):
    """reports/<host>-<date>-<time>"""
    host = (urlparse(target).hostname or "target").replace(":", "_")
    return stamped_dir(os.path.join("reports", host))


def _compile(pattern, option):
    """A pattern from the command line; a mistake in it is a usage error."""
    try:
        return re.compile(pattern) if pattern else None
    except re.error as exc:
        raise ValueError(f"{option}: bad pattern {pattern!r}: {exc}") from exc


def build_profile(name, o, printer):
    """The account "user1" or "user2" as described by the options `o`."""
    first = name == "user1"
    p = AuthProfile(name, printer)
    # -- a session the user already has: cookies, headers, tokens
    apply_cookie_string(p, o.cookie if first else o.user2_cookie)
    for path in (o.cookie_file, o.storage_state) if first else ():
        if path:
            count, notes = load_cookie_file(p, path)
            printer(f"[auth] {name}: loaded {count} cookie(s) from {path}")
            for note in notes:
                printer(f"[auth] {name}: {note}")
    p.headers.update(parse_header_args(o.header if first else o.user2_header))
    if first and o.bearer:
        p.headers["Authorization"] = f"Bearer {o.bearer}"
    p.token_auth = any(k.lower() == "authorization" for k in p.headers)
    # -- how to notice that the session was lost
    p.logged_in_rx = _compile(o.logged_in_regex, "--logged-in-regex")
    p.logged_out_rx = _compile(o.logged_out_regex, "--logged-out-regex")
    p.check_url = o.session_check_url or o.target
    p.login_url = o.login_url or o.browser_login
    # -- how to log in
    user, password = (o.login_user, o.login_pass) if first else \
        (o.user2_login_user, o.user2_login_pass)
    if o.totp_secret:
        check_totp_secret(o.totp_secret)
    if o.login_script and (first or user):
        p.login_fn = make_script_login(load_login_script(o.login_script),
                                       {"user": user or "", "pass": password or ""},
                                       o.totp_secret)
    elif o.login_url and user:
        p.login_fn = make_form_login(o.login_url, user, password or "", o.login_userfield,
                                     o.login_passfield, o.totp_secret)
    elif first and o.oauth_token_url:
        p.login_fn = make_oauth_login(o.oauth_token_url, o.oauth_client_id,
                                      o.oauth_client_secret, o.oauth_scope)
    elif first and o.token_cmd:
        p.login_fn = make_token_command(o.token_cmd)
    elif first and o.browser_login:
        from .browser import make_browser_login
        p.login_fn = make_browser_login(o.browser_login, o.browser_login_done)
    return p


# -- the scan -----------------------------------------------------------------------
class Scan:
    """One scan: setup() prepares it, run() performs it, finish() reports it."""

    ctx: ScanContext                    # created by setup()
    client: HttpClient

    def __init__(self, opts, printer=print, resume_state=None):
        self.opts = opts
        self.printer = printer
        self.resume: dict[str, Any] | None = resume_state   # state.json of an earlier run
        self.dir = ""
        self.phase = "auth"
        self.started = time.perf_counter()
        self.cpu_start = time.process_time()
        self.started_iso = now_iso()
        self.ready = False
        # -- how it went
        self.stop_reason: str | None = None     # why the scan ended early
        self.broken = False                     # ... because of an internal error
        self.interrupts = 0
        self.outcomes: dict[tuple, str] = {}    # point key -> completed / failed / no_baseline
        self.peak_workers = 0
        self.crawl_seconds = 0.0
        # -- parts that only some scans have
        self.oast: Any = None
        self.renderer: Any = None
        self.reqlog: RequestLog | None = None
        self.findings: Any = None
        self.progress: Any = None

    # -- setup ------------------------------------------------------------------
    def setup(self):
        """Check all options and create the parts of the scanner.

        Everything a wrong option can break comes before the first file is
        written. The corrected command can then use the same --report-dir.
        """
        o, pr = self.opts, self.printer
        if not urlparse(o.target).hostname:
            raise ValueError("Bad target URL - include the scheme, e.g. https://host/")
        try:
            # -- which checks run
            if o.plugins:
                checks.load_plugins(o.plugins, pr)
            o.checks = checks.resolve_names(o.checks, "--checks")
            o.skip_checks = checks.resolve_names(o.skip_checks, "--skip-checks")
            # opt-in checks switched on by their own flags (or by naming them in --checks)
            o.enable_upload = bool(o.test_uploads)
            o.enable_templates = bool(o.templates)
            o.enable_xss_dom = o.enable_xss_confirm = bool(o.browser_checks)
            # -- input files
            from .importers import check_files
            check_files(o)
            if o.templates:
                from .templates import resolve_dirs
                resolve_dirs(o.templates, o.templates_dir)
            if o.render or o.browser_checks or o.browser_login:
                from .browser import check_browser
                check_browser()
            # -- accounts
            self.profiles = {"user1": build_profile("user1", o, pr)}
            if o.user2_cookie or o.user2_header or o.user2_login_user:
                self.profiles["user2"] = build_profile("user2", o, pr)
            # -- the sender, the callback listener, and last of all the files
            self._create_client()
            if o.oast and o.oast != "none":
                from .oast import make_oast
                self.oast = make_oast(o, pr)
            self._open_files()
            self._create_context()
        except BaseException:
            self._close()
            raise
        self.ready = True

    def _create_client(self):
        """The HTTP client with the rules that every request has to pass."""
        o = self.opts
        self.stop_event = threading.Event()
        self.limiter = RateLimiter((1.0 / o.rate) if o.rate else o.delay, self.stop_event)
        self.budget = Budget(o.max_requests, o.max_time)
        self.blockdet = None if o.on_block == "off" else BlockDetector(
            o.on_block, self.limiter, self.stop_event, printer=self.printer, budget=self.budget)
        self.scope = Scope([urlparse(o.target).hostname, *o.scope], o.exclude,
                           not o.no_default_excludes)
        extra_methods = {m.strip().upper() for m in (o.allow_methods or "").split(",")
                         if m.strip()}
        self.client = HttpClient(
            scope=self.scope, limiter=self.limiter, budget=self.budget,
            stop_event=self.stop_event, blockdet=self.blockdet,
            safe_mode=o.safe, allow_forms=o.allow_form or (), proxy=o.proxy,
            verify=o.ca_bundle or (not o.insecure),
            allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "POST"} | extra_methods),
            user_agent=o.user_agent or USER_AGENT, max_body=int(o.max_body * 1024 * 1024),
            read_timeout=max(30, o.sleep * 2 + 15), printer=self.printer,
            pool_size=o.workers + 4, redact_log=not o.log_secrets)
        self.client.default_profile = self.profiles["user1"]

    def _open_files(self):
        """The report folder and the files that grow during the scan."""
        o = self.opts
        self.dir = o.report_dir = o.report_dir or default_report_dir(o.target)
        os.makedirs(self.dir, exist_ok=True)
        if not o.no_request_log:
            path = o.request_log or os.path.join(self.dir, "requests.jsonl.gz")
            self.reqlog = self.client.reqlog = RequestLog(path, redact=not o.log_secrets)
        evidence = EvidenceStore(os.path.join(self.dir, "evidence.jsonl"),
                                 max_body=int(o.evidence_max * 1024), redact=not o.log_secrets)
        journal = os.path.join(self.dir, "findings.jsonl")
        self.findings = FindingStore(journal, evidence, quiet=o.quiet, printer=self.printer)
        if self.resume:
            n = self.findings.restore(journal)
            self.printer(f"[resume] restored {n} finding record(s)")
        self.progress = JsonlWriter(os.path.join(self.dir, "progress.jsonl"))

    def _create_context(self):
        """The object that every check receives."""
        from .checks.stored_xss import StoredTracker
        o = self.opts
        self.ctx = ScanContext(client=self.client, profile=self.profiles["user1"],
                               findings=self.findings, opts=o, printer=self.printer,
                               profiles=self.profiles, oast=self.oast, stored=StoredTracker())
        if self.oast is not None:
            self.oast.attach(self.ctx)
        if self.blockdet is not None:
            self.blockdet.on_waf = lambda name: self.ctx.report(
                "waf", "medium", f"{name} detected - some payloads were filtered",
                url=o.target, detail=f"waf:{name}")

    # -- progress on disk ----------------------------------------------------------
    def write_state(self, phase):
        """Save the current phase and the options for --resume."""
        self.phase = phase
        if self.resume:
            # A resumed scan logs in again (phase "auth"), but must not forget
            # that the interrupted run was already further than that.
            phase = max(phase, self.resume["phase"], key=PHASES.index)
        opts = {k: v for k, v in vars(self.opts).items()
                if k not in SECRET_OPTS and not k.startswith("enable_")
                and isinstance(v, (str, int, float, bool, list, type(None)))}
        used_secrets = sorted(k for k in SECRET_OPTS if getattr(self.opts, k, None))
        atomic_write_json(os.path.join(self.dir, "state.json"), {
            "version": __version__, "target": self.opts.target, "phase": phase,
            "updated": now_iso(), "started": self.started_iso,
            "options": opts, "secrets_used": used_secrets})

    def _phase_done(self, phase):
        """Did the interrupted run finish this phase already?"""
        return self.resume is not None and \
            PHASES.index(self.resume["phase"]) > PHASES.index(phase)

    def _finished_points(self):
        """{point key: "completed"} from the interrupted run. A point whose test
        failed or had no stable normal answer gets a second chance."""
        done = {}
        path = os.path.join(self.dir, "progress.jsonl")
        if self.resume and os.path.exists(path):
            for rec in iter_jsonl(path):
                key = rec.get("key") if isinstance(rec, dict) else None
                if isinstance(key, list) and all(isinstance(k, str) for k in key) \
                        and rec.get("outcome") == "completed":
                    done[tuple(key)] = "completed"
        return done

    # -- phases -------------------------------------------------------------------
    def _phases(self):
        """All phases in order, without the ones an interrupted run finished."""
        self.phase_auth()
        if not self._phase_done("site"):
            self.write_state("site")
            self.run_site_checks(after_crawl=False)
        self.phase_discover()
        self.phase_test()
        if not self._phase_done("site2"):
            self.write_state("site2")
            self.run_site_checks(after_crawl=True)
        self.phase_final()
        self.write_state("done")

    def phase_auth(self):
        """Log every account in and look at the start page once."""
        self.write_state("auth")
        self.client.set_check("auth")
        for prof in self.profiles.values():
            prof.login(self.client)
            for obs in prof.observations:       # e.g. session fixation
                self.ctx.report(obs["type"], obs["confidence"], obs["evidence"], url=obs["url"],
                                detail=obs.get("detail"))
            prof.observations.clear()
        target = self.opts.target
        first = self.client.request("GET", target, internal=True, persist_cookies=True)
        if first is None and not self.stop_event.wait(1):       # a second chance
            first = self.client.request("GET", target, internal=True, persist_cookies=True)
        if first is None:
            # Everything else would only wait for the same server again and again.
            raise ScanStopped(f"the start URL did not answer: "
                              f"{self.client.last_error or 'check the URL and the scope'}")
        if self.blockdet is not None:
            good = first.status

            def canary():
                """Does the start page still answer as it did at the beginning?"""
                r = self.client.request("GET", target, internal=True, retry_auth=False)
                return r is not None and (r.status == good or (good < 400 and r.status < 400))
            self.blockdet.canary = canary

    def _run_check(self, chk, where, *args):
        """Run a site or final check. A crash of one check never ends the scan."""
        self.client.set_check(chk.name)
        try:
            chk.run(self.ctx, *args)
        except ScanStopped:
            raise
        except Exception as exc:
            self.ctx.check_failed(chk.name, where, exc)

    def run_site_checks(self, after_crawl):
        """Site checks for the target and for every other site in scope that was crawled."""
        target = self.opts.target
        origins = [origin_of(target)]
        for page in self.ctx.crawl.pages if self.ctx.crawl is not None else ():
            origin = origin_of(page)
            if origin not in origins and len(origins) < 10:
                origins.append(origin)
        for chk in checks.selected("site", self.opts, after_crawl=after_crawl):
            for url in [target, *origins[1:]]:
                self._run_check(chk, url, url)

    def phase_discover(self):
        """Find the pages, forms and API calls to test."""
        o = self.opts
        crawl_file = os.path.join(self.dir, "crawl.json")
        if self._phase_done("discover") and os.path.exists(crawl_file):
            try:
                with open(crawl_file, encoding="utf-8") as fh:
                    self.ctx.crawl = CrawlResult.from_dict(json.load(fh))
                self.printer(f"[resume] loaded {len(self.ctx.crawl.points)} point(s) from "
                             f"crawl.json")
                return
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                self.printer(f"[resume] crawl.json is damaged ({type(exc).__name__}) - "
                             f"crawling again")
        self.write_state("discover")
        t0 = time.perf_counter()
        if o.render:
            from .browser import Renderer
            self.renderer = Renderer(self.ctx, o, self.printer)
        crawler = Crawler(self.ctx, checks.selected("page", o), o.max_pages, o.max_query_variants,
                          renderer=self.renderer, render_max=o.render_max_pages,
                          printer=self.printer, workers=o.workers)
        # Published before the crawl ends: a budget or Ctrl+C in the middle still
        # reports (and counts as untested) what was found until then.
        self.ctx.crawl = crawler.result
        result = crawler.run(o.target)
        self.crawl_seconds = time.perf_counter() - t0
        from .importers import import_all
        import_all(self.ctx, o, result, self.printer)
        atomic_write_json(crawl_file, result.to_dict(), indent=None)

    def phase_test(self):
        """Run the point checks on every injection point."""
        o = self.opts
        self.write_state("test")
        crawl = self.ctx.crawl
        points = list(crawl.points.values()) if crawl is not None else []
        self.outcomes.update(self._finished_points())
        todo = [p for p in points if p.key() not in self.outcomes]
        already = len(points) - len(todo)
        self.printer(f"\n[*] {len(points)} injection point(s)"
                     + (f", {already} already done" if already else "")
                     + ". Probing (severity / confidence)...\n")
        workers = max(1, o.workers)
        if workers > 1:
            self.printer(f"[*] testing with {workers} parallel workers (one shared speed "
                         f"limit; timing probes stay serialized)\n")
        point_checks = checks.selected("point", o)
        waiting: queue.SimpleQueue = queue.SimpleQueue()
        for pt in todo:
            waiting.put(pt)
        lock = threading.Lock()             # guards the numbers below
        active = tested = 0
        t0 = last_line = time.monotonic()

        def worker():
            """Take points from the queue until it is empty or the scan stops."""
            nonlocal active, tested, last_line
            while not self.stop_event.is_set():
                try:
                    pt = waiting.get_nowait()
                except queue.Empty:
                    return
                with lock:
                    active += 1
                    self.peak_workers = max(self.peak_workers, active)
                try:
                    outcome = test_point(self.ctx, pt, point_checks)
                except ScanStopped as exc:
                    with lock:
                        self._note_stop(exc)
                    self.stop_event.set()
                    return
                except Exception as exc:    # one point never ends the scan
                    self.ctx.check_failed("point test", f"{pt.loc}:{pt.target} @ {pt.action}",
                                          exc)
                    outcome = "failed"
                finally:
                    with lock:
                        active -= 1
                self.outcomes[pt.key()] = outcome
                self.progress.write({"key": list(pt.key()), "outcome": outcome})
                # -- a sign of life in long scans
                with lock:
                    tested += 1
                    now = time.monotonic()
                    show = now - last_line >= PROGRESS_SECONDS and tested < len(todo)
                    if show:
                        last_line = now
                    left = (now - t0) / tested * (len(todo) - tested)
                if show:
                    self.printer(f"[*] {tested} of {len(todo)} points tested, about "
                                 f"{max(1, round(left / 60))} min left")

        if workers == 1:
            worker()
        else:
            threads = [threading.Thread(target=worker, name=f"worker-{i + 1}", daemon=True)
                       for i in range(workers)]
            for t in threads:
                t.start()
            for t in threads:
                while t.is_alive():         # short waits, so that Ctrl+C is noticed
                    t.join(0.2)
        if self.stop_reason:
            raise ScanStopped(self.stop_reason)

    def phase_final(self):
        """Checks that look back at the whole scan, then late callbacks."""
        self.write_state("final")
        for chk in checks.selected("final", self.opts):
            self._run_check(chk, "the whole site")
        if self.oast is not None:
            self.oast.wait_and_collect(self.opts.oast_wait)

    # -- run ---------------------------------------------------------------------------
    def _banner(self):
        """What is about to happen, so that a wrong option is noticed early."""
        o, pr = self.opts, self.printer
        hosts = sorted(self.scope.exact | {"*" + s for s in self.scope.suffixes})
        speed = f"{1 / self.limiter.base:.2f} req/s" if self.limiter.base else "unlimited"
        timing = "OFF" if o.no_time or o.fast else f"ON({o.sleep}s)"
        pr("=" * 78)
        pr(f" mini_scanner {__version__} - DETECT & REPORT only. "
           f"Authorized / in-scope targets only.")
        pr(f" Scope: {', '.join(hosts)}   Speed: {speed} (whole scan)   Workers: {o.workers}")
        pr(f" Mode: {'fast' if o.fast else 'full'}{' + SAFE (restricted forms)' if o.safe else ''}"
           f"   Time-based: {timing}   Render: {'ON' if o.render else 'OFF'}   "
           f"OAST: {o.oast or 'none'}")
        if o.max_requests or o.max_time:
            pr(f" Budget: {o.max_requests or 'unlimited'} requests, "
               f"{f'{o.max_time:.0f}s' if o.max_time else 'unlimited time'}")
        pr(f" Reports: {self.dir}")
        pr("=" * 78)

    def _on_ctrl_c(self, signum, frame):
        """First Ctrl+C: stop and write the reports. Second: leave at once."""
        self.interrupts += 1
        if self.interrupts > 1:
            os._exit(EXIT_INTERRUPTED)
        self.printer("\n[!] Ctrl+C - stopping cleanly and writing reports (press again to "
                     "abort immediately)")
        self.stop_reason = self.stop_reason or INTERRUPTED
        self.stop_event.set()

    def _note_stop(self, exc):
        """Remember why the scan ends early. A thread that only saw the stop signal says
        "stopped"; when the target blocked us, the block detector knows the real reason."""
        blocked = self.blockdet.blocked_reason if self.blockdet else None
        self.stop_reason = self.stop_reason or blocked or str(exc)

    def _crashed(self, exc):
        """A bug in the scanner or in a plugin: keep what was found, say where it is."""
        self.broken = True
        self.stop_reason = f"internal error in phase '{self.phase}' ({type(exc).__name__})"
        details = os.path.join(self.dir, "error.txt")
        atomic_write_text(details, "".join(traceback.format_exception(exc)))
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        self.printer(f"\n[!] {self.stop_reason}: {exc}\n"
                     f"    at {os.path.basename(frame.filename)}:{frame.lineno}, details in "
                     f"{details}\n    The report holds what was found so far. Continue with "
                     f"--resume {self.dir}")

    def run(self):
        """Perform the scan and write the reports. Returns the exit code."""
        if not self.ready:
            self.setup()
        self._banner()
        main_thread = threading.current_thread() is threading.main_thread()
        old_handler = signal.signal(signal.SIGINT, self._on_ctrl_c) if main_thread else None
        try:
            try:
                self._phases()
            except ScanStopped as exc:          # a budget, a block or Ctrl+C
                self._note_stop(exc)
                self.printer(f"\n[!] scan stopped early: {self.stop_reason}")
            except KeyboardInterrupt:
                self.stop_reason = INTERRUPTED
            except Exception as exc:
                self._crashed(exc)
            return self.finish()
        finally:
            if main_thread:
                signal.signal(signal.SIGINT, old_handler)

    # -- reports -------------------------------------------------------------------------
    def _close(self):
        """Release files, connections, browser and listener. Safe to call twice."""
        browser = self.ctx.kb.get("browser") if getattr(self, "ctx", None) else None
        for part in (browser, self.oast, self.findings, self.progress, self.reqlog,
                     getattr(self, "client", None)):
            if part is not None:
                part.close()

    def _run_numbers(self, benchmark):
        """How much was tested, how fast, and what went wrong on the way."""
        import scan_metrics as metrics
        o, stats = self.opts, self.client.stats
        crawl = self.ctx.crawl
        points = crawl.points.values() if crawl is not None else ()
        crawl_stats = crawl.stats if crawl is not None else {}
        outcomes = [self.outcomes.get(p.key(), "not_tested") for p in points]
        logins = [p.authenticated for p in self.profiles.values() if p.login_fn is not None]
        return metrics.run_summary(
            benchmark, points, outcomes, requests=stats["requests"],
            elapsed=time.perf_counter() - self.started,
            cpu_seconds=time.process_time() - self.cpu_start,
            html_pages=crawl_stats.get("html_pages", 0), crawl_seconds=self.crawl_seconds,
            workers=o.workers, peak_workers=self.peak_workers,
            login_requested=bool(logins),
            cookie_supplied=bool(o.cookie or o.cookie_file or o.storage_state),
            render_requested=o.render, max_pages=o.max_pages,
            extra={"stopped_early": self.stop_reason, "refused_requests": stats["refused"],
                   "request_errors": stats["errors"], "bytes_received": stats["bytes_in"],
                   "blocked": bool(self.blockdet and self.blockdet.blocked_reason),
                   "waf_seen": sorted(self.blockdet.waf_seen) if self.blockdet else [],
                   "relogins": sum(p.relogins for p in self.profiles.values()),
                   "login_worked": all(logins) if logins else None,
                   "check_errors": dict(self.ctx.kb.get("check_errors", {})),
                   "points_not_tested": outcomes.count("not_tested")})

    def finish(self):
        """Score the run, write every report and close all files."""
        from . import report as reporting
        import scan_metrics as metrics
        o, pr = self.opts, self.printer
        for part in (self.ctx.kb.get("browser"), self.oast):
            if part is not None:        # both can still add findings: close them first
                part.close()
        # -- a target that never answered must not look like a clean one
        silent = not any(k.startswith("status_") for k in self.client.stats)
        if silent and not self.stop_reason:
            self.stop_reason = ("the target never answered "
                                f"({self.client.last_error or 'no request was sent'})")
            pr(f"[!] nothing was tested: {self.stop_reason}")
        # -- numbers
        out = self.findings.values()
        try:
            benchmark = metrics.Benchmark.from_file(o.benchmark)
        except (OSError, ValueError) as exc:
            pr(f"[!] benchmark not loaded: {exc}")
            benchmark = metrics.Benchmark({})
        # Match exact benchmark keys before applying display redactions.
        mreport = metrics.build_report(out, benchmark, kb.DETECTABLE, self._run_numbers(benchmark))
        # -- findings.json
        self.findings.prepare_export(out)
        atomic_write_json(o.out, out)
        copy = os.path.join(self.dir, "findings.json")
        if os.path.abspath(o.out) != os.path.abspath(copy):
            atomic_write_json(copy, out)
        pr(f"\n[*] Done. {len(out)} finding(s) -> {o.out}")
        # -- summary, comparison with an earlier scan, Markdown and SARIF
        meta = {"version": __version__, "target": redact_url(o.target, not o.log_secrets),
                "started": self.started_iso, "finished": now_iso(),
                "scope": sorted(self.scope.exact), "stopped_early": self.stop_reason,
                "profiles": {n: p.describe() for n, p in self.profiles.items()},
                "options": {k: v for k, v in vars(o).items()
                            if k not in SECRET_OPTS and isinstance(v, (int, float, bool))},
                "metrics": mreport, "uploaded_files": self.ctx.kb.get("uploaded_files", []),
                "templates": self.ctx.kb.get("templates")}
        comparison = None
        if o.compare:
            comparison = reporting.compare_with(o.compare, out, self.dir, pr)
            meta["comparison"] = comparison and comparison["summary"]
        reporting.write_reports(self.dir, out, meta, comparison, o.formats, pr)
        try:
            metrics.emit_report(mreport, o.metrics_out)
        except (OSError, ValueError) as exc:
            pr(f"[!] metrics not written: {exc}")
        # -- things the user must not overlook
        for name, times in sorted(self.ctx.kb.get("check_errors", {}).items()):
            pr(f"[!] {name} crashed {times} time(s): its results are incomplete")
        self._close()
        return exit_code(o, out, comparison, self.stop_reason, self.blockdet,
                         broken=self.broken or silent)


def exit_code(opts, findings, comparison, stop_reason, blockdet, broken=False):
    """The number the shell gets. Findings (--fail-on) win over everything else."""
    if opts.fail_on:
        floor = kb.SEV_RANK[opts.fail_on]
        pool = findings
        if opts.fail_on_new and comparison is not None:
            new_ids = {f["id"] for f in comparison["new"]}
            pool = [f for f in findings if f["id"] in new_ids]
        if any(kb.SEV_RANK[f["severity"]] >= floor for f in pool):
            return EXIT_FINDINGS
    if blockdet is not None and blockdet.blocked_reason:
        return EXIT_BLOCKED
    if stop_reason == INTERRUPTED:
        return EXIT_INTERRUPTED
    return EXIT_BROKEN if broken else EXIT_OK


def test_point(ctx, pt, point_checks):
    """Run the checks on one injection point, one after the other.

    `st` is the notebook the checks of this point share: "base" is the normal
    answer (measured by the first check), "hits" the problems found so far.
    Returns "completed", "failed" (a check crashed) or "no_baseline" (the page
    has no stable normal answer, so there is nothing to compare with).
    """
    st: dict[str, Any] = {"hits": set(), "base": None}
    failed = False
    for chk in point_checks:
        if chk.name != "baseline" and st["base"] is None:
            return "no_baseline"
        if not chk.applies(ctx, pt):
            continue
        ctx.client.set_check(chk.name)
        try:
            chk.run(ctx, pt, st)
        except ScanStopped:
            raise
        except Exception as exc:
            failed = True
            ctx.check_failed(chk.name, f"{pt.loc}:{pt.target} @ {pt.action}", exc)
        if chk.name == "baseline" and st["base"] is None:
            return "no_baseline"
    return "failed" if failed else "completed"
