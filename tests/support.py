"""Shared helpers: the deliberately vulnerable app served in-process on a free
localhost port, and a way to run the real command line and read its output."""

# These helpers manage temporary resources for integration tests. A test should release
# every file and server it owns, including on failure.
import contextlib
import gzip
import importlib.util
import io
import json
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT), str(ROOT / "testapp")):
    if p not in sys.path:
        sys.path.insert(0, p)

import vulnapp  # noqa: E402  (testapp/vulnapp.py)
from bbscan import cli  # noqa: E402
from simulators import QuietServer  # noqa: E402

HAVE_YAML = importlib.util.find_spec("yaml") is not None
HAVE_CRYPTO = importlib.util.find_spec("cryptography") is not None


def free_port():
    """A port that nobody uses at the moment."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve_in_background(httpd):
    """Answer requests in a thread. The server looks 50 times per second whether it should
    stop: with the usual twice per second, every single test would wait half a second."""
    threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True).start()


class App:
    """testapp/vulnapp.py on 127.0.0.1:<free port> in a daemon thread."""

    def __init__(self, block_after=0, session_ttl=0):
        """`block_after` and `session_ttl` make the app refuse or log out after that many
        requests."""
        self.httpd = vulnapp.serve(0, block_after, session_ttl=session_ttl)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        serve_in_background(self.httpd)

    def benchmark(self, path, needs=()):
        """Write the answer key of the app to `path`."""
        Path(path).write_text(json.dumps(vulnapp.benchmark_for(self.base, needs)),
                              encoding="utf-8")
        return path

    def close(self):
        """Stop the server and free its port."""
        self.httpd.shutdown()
        self.httpd.server_close()


class Server:
    """A web server made of one function: answer(method, path, headers, body text). It returns
    (status, headers, body); a header with the value None is left out."""

    def __init__(self, testcase, answer):
        """Start on a free port. The server ends together with the test."""
        class Handler(BaseHTTPRequestHandler):
            """Turns each request into one call of answer()."""
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def _any(self):
                """Every method ends here."""
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode("utf-8")
                status, headers, data = answer(self.command, self.path, self.headers, body)
                data = data.encode("utf-8") if isinstance(data, str) else data
                self.send_response(status)
                for name, value in {"Content-Length": str(len(data)), **headers}.items():
                    if value is not None:
                        self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = _any

            def log_message(self, format, *args):
                """Keep the test output clean."""
                pass

        httpd = QuietServer(("127.0.0.1", 0), Handler)
        serve_in_background(httpd)
        testcase.addCleanup(httpd.server_close)
        testcase.addCleanup(httpd.shutdown)
        self.url = f"http://127.0.0.1:{httpd.server_address[1]}"


def run_cli(*args):
    """Run mini_scanner's main() in-process; returns (exit code, all output)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = cli.main([str(a) for a in args])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue()


def scan(app, workdir, *extra, benchmark_needs=None):
    """A fast, deterministic scan of the test app. Returns a Result."""
    workdir = Path(workdir)
    args = [app.base + "/", "--authorized", "--delay", "0", "--workers", "4", "--sleep", "2",
            "--token-samples", "10", "--max-time", "150", "--quiet",
            "--report-dir", workdir / "report", "--out", workdir / "findings.json"]
    if benchmark_needs is not None:
        args += ["--benchmark", app.benchmark(workdir / "bench.json", benchmark_needs),
                 "--metrics-out", workdir / "metrics.json"]
    code, output = run_cli(*args, *extra)
    return Result(workdir, code, output)


class Result:
    def __init__(self, workdir, code, output):
        """Read the files that the scan wrote."""
        self.dir = Path(workdir)
        self.code = code
        self.output = output
        self.report_dir = self.dir / "report"
        out = self.dir / "findings.json"
        self.findings = json.loads(out.read_text(encoding="utf-8")) if out.exists() else []
        m = self.dir / "metrics.json"
        self.metrics = json.loads(m.read_text(encoding="utf-8")) if m.exists() else None

    def find(self, ftype, url_suffix=None, param=None, location=None, method=None):
        """The findings of one type; every other argument narrows the choice."""
        return [f for f in self.findings if f["type"] == ftype
                and (url_suffix is None or f["url"].endswith(url_suffix))
                and (param is None or f.get("param") == param)
                and (location is None or f.get("location") == location)
                and (method is None or f.get("method") == method)]

    def requests(self):
        """Every record of the request log (sent and refused)."""
        path = self.report_dir / "requests.jsonl.gz"
        if not path.exists():
            return []
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def missed_and_false(self, app, needs=()):
        """(labeled vulnerable cases not found, labeled safe cases reported)."""
        got = {(f["location"], f["method"], f["url"], f["param"], f["type"])
               for f in self.findings}
        bench = vulnapp.benchmark_for(app.base, needs)["cases"]
        key = lambda c: (c["location"], c["method"], c["url"], c["param"], c["type"])  # noqa
        missed = [key(c) for c in bench if c["vulnerable"] and key(c) not in got]
        false = [key(c) for c in bench if not c["vulnerable"] and key(c) in got]
        return missed, false


def tempdir(testcase):
    """A folder that is deleted after the test (or after the class, when given a class)."""
    d = tempfile.TemporaryDirectory()
    testcase.addClassCleanup(d.cleanup) if isinstance(testcase, type) else \
        testcase.addCleanup(d.cleanup)
    return Path(d.name)
