"""Measure the scanner: accuracy, time and peak memory, also compared with an older version.

    python bench_scan.py                              # this version, under a minute
    python bench_scan.py --old-rev 31bea28            # and the single-file version from git
    python bench_scan.py --old-rev HEAD --what app    # only the textbook holes

Three local sites are scanned with the same settings:

* testapp/vulnapp.py - textbook holes and safe twins of them
* testapp/hardapp.py - holes that are easy to miss, and traps that are safe
* a made-up site with many large pages - how does the memory grow with the site?

The old version is read from git into a temporary folder: nothing in your working folder is
changed. Everything runs on 127.0.0.1.
"""

# How it works, from top to bottom:
#
#   PEAK_WRAPPER       runs a scanner in its own process and measures its memory
#   BigSite            the made-up site
#   run()              one scan: (seconds, peak memory)
#   score()            compares the findings with the labels of vulnapp.py
#   measure_*()        one of the three sites for one version
#   main()             all versions, one table
#
# The test sites belong to this project, and so do their labels. The numbers show whether a
# change made the scanner better or worse. They do not predict results on real sites.
import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / "testapp")]
import hardapp  # noqa: E402
import vulnapp  # noqa: E402
from simulators import QuietServer  # noqa: E402

# This small program runs a scanner script in its own process and prints the largest amount
# of memory that the process used. It works with every version of the scanner, because it
# only looks at the process and not at the code.
PEAK_WRAPPER = r'''
import atexit, os, runpy, sys
def _peak():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize",
                "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        k32 = ctypes.WinDLL("kernel32")
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC),
                                                wintypes.DWORD]
        pmc = PMC(cb=ctypes.sizeof(PMC))
        k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
        peak = pmc.PeakWorkingSetSize
    else:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak *= 1 if sys.platform == "darwin" else 1024
    sys.__stderr__.write("BENCH_PEAK=%d\n" % peak)
    sys.__stderr__.flush()
atexit.register(_peak)
script = os.path.abspath(sys.argv[1])
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(script))
runpy.run_path(script, run_name="__main__")
'''


class BigSite:
    """`pages` linked pages of about `kib` KiB, each with one parameter that is shown again
    (correctly encoded, so there is nothing to find)."""

    def __init__(self, pages, kib=48):
        filler = ("<p>" + "lorem ipsum dolor sit amet " * 40 + "</p>\n") * max(1, kib)
        filler = filler[:kib * 1024]

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True     # else delayed ACKs dominate the timing

            def do_GET(self):
                """Page n links to three pages with a higher number, like a tree."""
                path, _, query = self.path.partition("?")
                try:
                    n = int(path.rsplit("/", 1)[-1]) if path.startswith("/p/") else 0
                except ValueError:
                    n = 0
                q = query.split("=", 1)[-1] if "=" in query else ""
                safe = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") \
                    .replace('"', "&quot;").replace("'", "&#39;").replace("%", "&#37;")
                links = "".join(f'<a href="/p/{m}?q=item{m}">page {m}</a> '
                                for m in (n + 1, 2 * n + 2, 3 * n + 3) if m < pages)
                body = (f"<html><head><title>Page {n}</title></head><body><h1>Page {n}</h1>"
                        f"<p>You searched: {safe}</p>{links}{filler}</body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass                            # no access log on the console

        self.httpd = QuietServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        """Stop the server and free its port."""
        self.httpd.shutdown()
        self.httpd.server_close()


# -- one scan ------------------------------------------------------------------------------
def run(script, args, cwd):
    """Run a scanner script in its own process. Returns (seconds, peak memory in MiB)."""
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(PEAK_WRAPPER)
        wrapper = fh.name
    t0 = time.perf_counter()
    try:
        p = subprocess.run([sys.executable, wrapper, str(script), *map(str, args)], cwd=cwd,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=900)
    finally:
        os.unlink(wrapper)
    secs = time.perf_counter() - t0
    peak = next((int(line.split("=", 1)[1]) for line in p.stderr.splitlines()
                 if line.startswith("BENCH_PEAK=")), None)
    if peak is None:
        raise RuntimeError(f"{script} failed (exit {p.returncode}):\n{p.stdout[-1500:]}"
                           f"\n{p.stderr[-1500:]}")
    return secs, peak / (1024 * 1024)


def case_key(c):
    """What makes two findings the same: place, method, address, parameter and type."""
    return c.get("location"), c.get("method"), c.get("url"), c.get("param"), c.get("type")


def score(findings_path, base):
    """(true positives, false positives, false negatives, all findings) for vulnapp.py."""
    findings = json.loads(Path(findings_path).read_text(encoding="utf-8"))
    got = {case_key(f) for f in findings}
    cases = vulnapp.benchmark_for(base)["cases"]
    tp = sum(1 for c in cases if c["vulnerable"] and case_key(c) in got)
    fn = sum(1 for c in cases if c["vulnerable"] and case_key(c) not in got)
    fp = sum(1 for c in cases if not c["vulnerable"] and case_key(c) in got)
    return tp, fp, fn, len(findings)


# -- the three sites -----------------------------------------------------------------------
class Version:
    """One scanner version: how to start it, and the settings all versions get."""

    def __init__(self, label, script, workers):
        self.label, self.script = label, Path(script)
        self.new = label.startswith("new")      # the single-file version has fewer options
        self.common = ["--authorized", "--delay", "0", "--workers", workers, "--sleep", "2"]

    def scan(self, url, work, *options):
        """Scan `url`. Returns (findings file, seconds, peak MiB)."""
        with tempfile.TemporaryDirectory(dir=work) as reports:
            extra = ["--quiet", "--report-dir", Path(reports) / "report"] if self.new else []
            out = work / f"{Path(reports).name}.json"
            secs, mib = run(self.script, [url, *self.common, *options, "--out", out, *extra],
                            self.script.parent)
        return out, secs, mib


def _serve(app):
    """Start a test app in the background. Returns its address."""
    threading.Thread(target=app.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{app.server_address[1]}"


def measure_app(version, work, pages):
    """The textbook holes: found, false alarms, missed."""
    app = vulnapp.serve(0)
    base = _serve(app)
    try:
        out, secs, mib = version.scan(base + "/", work)
        tp, fp, fn, _ = score(out, base)
        return {"app: found": f"{tp}/{tp + fn}", "app: false": fp,
                "app: requests": app.state.requests, "app: s": round(secs, 1),
                "app: MiB": round(mib, 1)}
    finally:
        app.shutdown()
        app.server_close()


def measure_hard(version, work, pages):
    """The hard cases and the traps."""
    app = hardapp.serve(0)
    base = _serve(app)
    try:
        out, secs, mib = version.scan(base + "/", work, "--max-pages", "100")
        findings = json.loads(out.read_text(encoding="utf-8"))
        found, missed, wrong = hardapp.score(findings)
        return {"hard: found": f"{len(found)}/{len(found) + len(missed)}",
                "hard: false": len(wrong), "hard: requests": app.requests,
                "hard: s": round(secs, 1), "hard: MiB": round(mib, 1)}
    finally:
        app.shutdown()
        app.server_close()


def measure_big(version, work, pages):
    """Many large pages: time and memory only."""
    site = BigSite(pages)
    try:
        _, secs, mib = version.scan(site.base + "/p/0?q=start", work, "--fast", "--max-pages",
                                    pages)
        return {f"{pages} pages: s": round(secs, 1), f"{pages} pages: MiB": round(mib, 1)}
    finally:
        site.close()


SITES = {"app": measure_app, "hard": measure_hard, "big": measure_big}


# -- the versions and the table --------------------------------------------------------------
def versions(old_rev, work, workers):
    """The versions to compare; the old one is copied out of git."""
    found = []
    if old_rev:
        old = work / "old"
        old.mkdir()
        # `git archive` would also work for a package; it needs a tar reader, so: file by file
        names = subprocess.run(["git", "ls-tree", "-r", "--name-only", old_rev], cwd=ROOT,
                               capture_output=True, text=True)
        if names.returncode:
            sys.exit(f"cannot read revision {old_rev}: {names.stderr.strip()}")
        for name in names.stdout.splitlines():
            if name in ("mini_scanner.py", "scan_metrics.py") or name.startswith("bbscan/"):
                target = old / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(subprocess.run(["git", "show", f"{old_rev}:{name}"], cwd=ROOT,
                                                  check=True, capture_output=True).stdout)
        found.append(Version(f"old ({old_rev})", old / "mini_scanner.py", workers))
    return found + [Version("new (this folder)", ROOT / "mini_scanner.py", workers)]


def main():
    """Measure every version on every chosen site and print one table."""
    ap = argparse.ArgumentParser(description="Measure the scanner: accuracy, time and peak "
                                             "memory.")
    ap.add_argument("--old-rev", metavar="REVISION",
                    help="also measure an older version from git; versions before 7 need minutes "
                         "for the large site")
    ap.add_argument("--what", default="app,hard,big", help="sites to scan (default: %(default)s)")
    ap.add_argument("--pages", type=int, default=300,
                    help="size of the made-up site (default: %(default)s)")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    unknown = set(a.what.split(",")) - set(SITES)
    if unknown:
        ap.error(f"--what: unknown site {', '.join(sorted(unknown))}; choose from "
                 f"{', '.join(SITES)}")

    rows = []
    with tempfile.TemporaryDirectory(prefix="bench_scan_") as tmp:
        work = Path(tmp)
        for version in versions(a.old_rev, work, a.workers):
            row = {"version": version.label}
            for name in a.what.split(","):      # one after the other: they share the processor
                row.update(SITES[name](version, work, a.pages))
            rows.append(row)
            print(json.dumps(row), flush=True)

    # -- the table ("false" = false alarms, "s" = seconds, "MiB" = peak memory)
    cols = list(rows[0])
    widths = [max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols]
    print()
    print(" | ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("-+-".join("-" * w for w in widths))
    for r in rows:
        print(" | ".join(str(r.get(c, "")).ljust(w) for c, w in zip(cols, widths)))


if __name__ == "__main__":
    main()
