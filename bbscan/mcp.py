"""AI agents: auditing MCP (Model Context Protocol) servers.

``--mcp URL_OR_COMMAND`` connects like an MCP client (stdio, Streamable HTTP or
the older HTTP+SSE transport), reads the tool / prompt / resource lists and
reports:

* mcp-risky-tool       tools that can run commands, change files, query
                       databases, reach the network, send messages, move money,
                       manage users or read secrets (and read-only annotations
                       that contradict what the tool does)
* mcp-tool-poisoning   descriptions carrying hidden instructions for the model
                       (instruction overrides, "do not tell the user", requests
                       for ~/.ssh or .env, invisible Unicode, HTML comments, ...)
* mcp-unauthenticated  an HTTP server that lists its tools to anyone
* mcp-transport        plain http:// for a remote server, foreign Origin accepted
                       (DNS rebinding), wildcard CORS
* mcp-rug-pull         tools changed since the approved snapshot (--mcp-baseline)
                       or between two listings in the same session

No tool is ever called by the audit.
"""

# Parts of this file, from the wire up:
#
#   StdioTransport, HttpTransport, SseTransport   send one JSON-RPC message, wait for the reply
#   McpClient                                     initialize, notify, read a complete list
#   connect()                                     picks the transport that the server speaks
#   Audit                                         the checks; one method per group
#   run_mcp_scan()                                the --mcp mode: folder, reports, exit code
#
# How a tool is judged is in mcp_tools.py. The server is not trusted: every message can have
# an unexpected type, be endless, or never arrive.
import collections
import ipaddress
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

from . import __version__
from .mcp_tools import field, fingerprint_tool, judge_text, judge_tool, tool_texts
from .standalone import MiniRun, iter_sse, make_session, pseudo_resp
from .util import (INTERRUPTED, PUBLIC_HEADERS, atomic_write_json, origin_of,
                   parse_header_args, unique_json_object)

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "mini-scanner", "version": __version__}
MAX_ANSWER = 16 * 1024 * 1024           # bytes; far more than any honest tool list
TIMEOUT = 30.0                          # seconds for one answer
START_TIMEOUT = 120.0                   # the first answer: "npx" may download the server first


class McpError(Exception):
    """The server gave no usable answer. `status` is the HTTP status, if there was one."""

    def __init__(self, msg, status=None):
        """`status` is the HTTP status, when there was one."""
        super().__init__(msg)
        self.status = status


# What can go wrong while talking to a server: our own error, the network, broken data.
FAILURES = (McpError, OSError, ValueError)


# -- transports ------------------------------------------------------------------------
def split_command(text):
    """A command line as a list. Quotes work on every system."""
    if os.name != "nt":
        return shlex.split(text)
    # On Windows a backslash belongs to a path; it is not an escape character.
    return [re.sub(r"""(["'])(.*?)\1""", r"\2", part) for part in shlex.split(text, posix=False)]


def _reply_for(message, wanted):
    """The reply to request number `wanted` in a message, or None. A server may put
    several replies into one list."""
    for m in message if isinstance(message, list) else [message]:
        if isinstance(m, dict) and m.get("id") == wanted and ("result" in m or "error" in m):
            return m
    return None


class StdioTransport:
    """A server that runs as a program on this computer: one JSON message per line."""
    kind = "stdio"
    last: Any = None                    # (only HTTP transports keep their last answer)

    def __init__(self, command, timeout=TIMEOUT):
        argv = split_command(command)
        if not argv:
            raise McpError("empty command")
        self.label = f"stdio:{argv[0]}"
        self.timeout = timeout
        # The command comes from the user's own --mcp option, as in any MCP client.
        exe = shutil.which(argv[0]) or argv[0]
        self.proc = subprocess.Popen([exe] + argv[1:], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.stdin: Any = self.proc.stdin
        self.replies: queue.Queue = queue.Queue()
        self.errors = collections.deque(maxlen=20)      # the newest lines of its error output
        threading.Thread(target=self._read_replies, daemon=True).start()
        threading.Thread(target=self._read_errors, daemon=True).start()

    def _read_replies(self):
        """Reader thread: every line of the program that is JSON goes into the queue."""
        out: Any = self.proc.stdout
        while line := out.readline(MAX_ANSWER):
            try:
                self.replies.put(json.loads(line))
            except (ValueError, RecursionError):
                pass                            # log output on the wrong channel
        self.replies.put(None)                  # the program has ended

    def _read_errors(self):
        """Reader thread: without it a talkative program would block on a full pipe."""
        err: Any = self.proc.stderr
        while line := err.readline(4096):
            if line.strip():
                self.errors.append(line.decode("utf-8", "replace").strip()[:300])

    def _ended(self):
        """Why the program is gone, with its last words."""
        try:
            code = self.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            code = "?"
        said = f": {self.errors[-1]}" if self.errors else ""
        return McpError(f"the server program ended (exit code {code}){said}")

    def _write(self, msg):
        try:
            self.stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
            self.stdin.flush()
        except OSError:                         # the pipe is closed
            raise self._ended() from None

    def send(self, msg, expect=True):
        """Send one message. Returns the reply, or None when none is expected."""
        self._write(msg)
        if not expect:
            return None
        method = msg.get("method")
        deadline = time.monotonic() + (START_TIMEOUT if method == "initialize" else self.timeout)
        while True:
            try:
                m = self.replies.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                raise McpError(f"no answer to {method} in time") from None
            if m is None:
                raise self._ended()
            reply = _reply_for(m, msg.get("id"))
            if reply is not None:
                return reply
            # The server can ask us something too. Only a "ping" gets a real answer.
            if isinstance(m, dict) and "method" in m and "id" in m:
                answer = {"jsonrpc": "2.0", "id": m["id"]}
                if m["method"] == "ping":
                    answer["result"] = {}
                else:
                    answer["error"] = {"code": -32601, "message": "not supported by scanner"}
                self._write(answer)

    def close(self):
        """Close its input (the signal to end), and stop it if that does not help."""
        try:
            self.stdin.close()
        except OSError:
            pass
        for stop in (lambda: None, self.proc.terminate, self.proc.kill):
            stop()
            try:
                self.proc.wait(timeout=3)
                break
            except subprocess.TimeoutExpired:
                continue


class HttpTransport:
    """Streamable HTTP (MCP 2025-03-26+): one POST per message."""
    kind = "streamable-http"

    def __init__(self, url, headers, session, timeout=TIMEOUT):
        self.url = url
        self.label = url
        self.headers = dict(headers)
        self.http = session
        self.timeout = timeout
        self.session_id = None                  # given by the server, sent back every time
        self.protocol: str | None = None        # agreed on in initialize()
        self.last: Any = None                   # the newest HTTP answer

    def send(self, msg, expect=True):
        """Send one message. Returns the reply, or None when none is expected."""
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             **self.headers}
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol:
            h["MCP-Protocol-Version"] = self.protocol
        wait = START_TIMEOUT if msg.get("method") == "initialize" else self.timeout
        with self.http.post(self.url, data=json.dumps(msg), headers=h, stream=True,
                            timeout=(10, wait), allow_redirects=False) as r:
            self.last = r
            self.session_id = r.headers.get("Mcp-Session-Id") or self.session_id
            if r.is_redirect:
                raise McpError(f"redirected to {r.headers.get('Location')} - audit that address "
                               f"if it is yours", r.status_code)
            if r.status_code >= 400:
                text = _read_text(r, 2000)
                raise McpError(f"HTTP {r.status_code}: {text[:200]}", r.status_code)
            if r.status_code in (202, 204) or not expect:
                return None
            reply = self._reply(r, msg.get("id"))
        if reply is None:
            raise McpError(f"no reply to {msg.get('method')} in the answer")
        return reply

    def _reply(self, r, wanted):
        """The reply in an HTTP answer: plain JSON, or an event stream that holds it."""
        kind = r.headers.get("Content-Type", "")
        if "text/event-stream" not in kind:
            text = _read_text(r, MAX_ANSWER)
            try:
                return _reply_for(json.loads(text), wanted)
            except (ValueError, RecursionError):
                raise McpError(f"the answer is not JSON ({kind or 'no content type'}) - is this "
                               f"the address of the MCP endpoint?", r.status_code) from None
        for _, data in iter_sse(r, MAX_ANSWER):
            try:
                reply = _reply_for(json.loads(data), wanted)
            except (ValueError, RecursionError):
                continue
            if reply is not None:
                return reply
        return None

    def close(self):
        """Tell the server that the session is over, then close the connections."""
        if self.session_id:
            try:
                self.http.delete(self.url, timeout=5, headers={
                    **self.headers, "Mcp-Session-Id": self.session_id})
            except OSError:
                pass
        self.http.close()


def _read_text(r, limit):
    """The body of an answer as text, without reading more than `limit` bytes."""
    parts, size = [], 0
    for chunk in r.iter_content(65536):
        parts.append(chunk)
        size += len(chunk)
        if size > limit:
            break
    return b"".join(parts)[:limit].decode("utf-8", "replace")


class SseTransport:
    """The older HTTP+SSE transport (MCP 2024-11-05): one endless answer carries all
    replies, and messages are posted to an address that the server names first."""
    kind = "http+sse"

    def __init__(self, url, headers, session, timeout=TIMEOUT):
        self.url = url
        self.label = url
        self.headers = dict(headers)
        self.http = session
        self.timeout = timeout
        self.events: queue.Queue = queue.Queue()
        self.last = session.get(url, headers={**self.headers, "Accept": "text/event-stream"},
                                stream=True, timeout=(10, None))
        if self.last.status_code != 200 or \
                "text/event-stream" not in self.last.headers.get("Content-Type", ""):
            self.last.close()
            raise McpError(f"no SSE stream at {url} (HTTP {self.last.status_code})",
                           self.last.status_code)
        threading.Thread(target=self._reader, daemon=True).start()
        # -- the first event names the address for our messages
        try:
            first = self.events.get(timeout=10)
        except queue.Empty:
            first = None
        if not first or first[0] != "endpoint":
            self.close()
            raise McpError("the SSE stream did not start with an endpoint event")
        self.post_url = urljoin(url, first[1].strip())
        if origin_of(self.post_url) != origin_of(url):
            # Our credentials would go to another host, chosen by the server.
            self.close()
            raise McpError(f"the server wants the messages at another host: {self.post_url[:200]}")

    def _reader(self):
        """Reader thread: collects the events until the stream ends."""
        try:
            for event in iter_sse(self.last, limit=4 * MAX_ANSWER):
                self.events.put(event)
        except Exception:                       # closed by us, or by the server
            pass
        self.events.put(None)

    def send(self, msg, expect=True):
        """Post one message. Returns the reply from the stream, or None."""
        with self.http.post(self.post_url, data=json.dumps(msg), allow_redirects=False,
                            headers={**self.headers, "Content-Type": "application/json"},
                            timeout=(10, self.timeout)) as r:
            if r.status_code >= 300:
                raise McpError(f"HTTP {r.status_code}", r.status_code)
        if not expect:
            return None
        deadline = time.monotonic() + self.timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                event = self.events.get(timeout=left)
            except queue.Empty:
                break
            if event is None:
                raise McpError("the server closed the SSE stream")
            try:
                reply = _reply_for(json.loads(event[1]), msg.get("id"))
            except (ValueError, RecursionError):
                continue
            if reply is not None:
                return reply
        raise McpError(f"no answer to {msg.get('method')} in time")

    def close(self):
        """Close the endless answer and the other connections."""
        try:
            self.last.close()
        except OSError:
            pass
        self.http.close()


# -- the client ------------------------------------------------------------------------------
class McpClient:
    """The few MCP methods that the audit needs. None of them calls a tool."""

    def __init__(self, transport):
        self.t = transport
        self.info: dict[str, Any] = {}          # what the server says about itself
        self.exchanges = {}                     # method -> (request, reply): the evidence
        self._id = 0

    def call(self, method, params=None):
        """Send a request and return its result (always a dict)."""
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        reply = self.t.send(msg)
        if reply is None:
            raise McpError(f"no answer to {method}")
        self.exchanges.setdefault(method, (msg, reply))
        if "error" in reply:
            error = reply["error"]
            text = error.get("message") if isinstance(error, dict) else error
            raise McpError(f"{method}: {str(text)[:300]}")
        result = reply.get("result")
        return result if isinstance(result, dict) else {}

    def initialize(self):
        """The greeting that every MCP session starts with."""
        self.info = self.call("initialize", {"protocolVersion": PROTOCOL_VERSION,
                                             "capabilities": {}, "clientInfo": CLIENT_INFO})
        if isinstance(self.t, HttpTransport):
            self.t.protocol = str(self.info.get("protocolVersion") or PROTOCOL_VERSION)
        self.t.send({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect=False)
        return self

    def list_all(self, method, key, limit=1000):
        """All entries of a list that may come in several pages."""
        items, cursor = [], None
        for _ in range(50):
            page = self.call(method, {"cursor": cursor} if cursor else {})
            found = page.get(key)
            items += [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []
            cursor = page.get("nextCursor")
            if not cursor or len(items) >= limit:
                break
        return items[:limit]


def connect(target, headers, args):
    """A client that has said hello: the program is started, or the current HTTP transport
    is tried first and then the older one."""
    if not target.startswith(("http://", "https://")):
        return _greet(StdioTransport(target))
    try:
        return _greet(HttpTransport(target, headers, make_session(args, "MCP audit")))
    except McpError as exc:
        if exc.status not in (400, 404, 405):
            raise
        try:
            return _greet(SseTransport(target, headers, make_session(args, "MCP audit")))
        except McpError as other:
            # "This is no such server either": then the first answer explains more.
            raise (exc if other.status else other) from None


def _greet(transport):
    """initialize(), without leaving a program or a connection behind when it fails."""
    try:
        return McpClient(transport).initialize()
    except BaseException:
        transport.close()
        raise


# -- the audit -------------------------------------------------------------------------------
def _is_local(url):
    """Is the server on this computer or in a private network?"""
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _key_in_address(url):
    """Some services put the key into the address: then the address itself is the secret."""
    parts = urlsplit(url)
    if re.search(r"(?i)(?:^|&)[^=&]*(?:key|token|secret|auth|sig)[^=&]*=[^&]{8,}", parts.query):
        return True
    # a long mix of letters and digits: an identifier that nobody can guess
    return any(len(x) >= 20 and len(re.findall(r"\d", x)) >= 3 and re.search(r"[A-Za-z]", x)
               for x in re.split(r"[/=&]", parts.path + "&" + parts.query))


def load_baseline(path):
    """The approved tools as {name: fingerprint}, or None when there is no file yet.
    Accepts our own snapshot and a saved tools/list answer."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh, object_pairs_hook=unique_json_object)
    for key in ("result", "tools"):             # unwrap a complete answer
        if isinstance(data, dict) and key in data:
            data = data[key]
    if isinstance(data, list) and all(isinstance(t, dict) and isinstance(t.get("name"), str)
                                      for t in data):
        return {t["name"]: fingerprint_tool(t) for t in data}
    if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()):
        return data
    raise ValueError(f"--mcp-baseline: {path} holds no tool list")


class Audit:
    """All checks for one connected server."""

    def __init__(self, run, client, target, args, headers, baseline):
        self.run, self.client, self.target = run, client, target
        self.args, self.headers, self.baseline = args, headers, baseline
        self.tools: list[dict[str, Any]] = []
        self.risky = self.writing = 0           # risky tools, and those that change something

    def report(self, ftype, confidence, text, detail, **kw):
        """Add a finding about this server."""
        self.run.report(ftype, confidence, text, self.target, detail=detail, **kw)

    def evidence(self, method="tools/list"):
        """The recorded answer to one method, for the report."""
        request, reply = self.client.exchanges.get(method, ({}, {}))
        return pseudo_resp("MCP", self.target, request, reply)

    def perform(self):
        """Run all checks. Returns the numbers for the report."""
        info = self.client.info
        server = info.get("serverInfo")
        server = server if isinstance(server, dict) else {}
        name = f"{str(server.get('name', '?'))[:80]} {str(server.get('version', ''))[:40]}"
        # -- read the lists
        self.tools = self._listing("tools")
        prompts, resources = self._listing("prompts"), self._listing("resources")
        self.run.printer(f"[mcp] {name.strip()} via {self.client.t.kind}: "
                         f"{len(self.tools)} tool(s), {len(prompts)} prompt(s), "
                         f"{len(resources)} resource(s)")
        # -- judge them
        for tool in self.tools:
            self._check_tool(tool)
        for kind, items in (("prompt", prompts), ("resource", resources)):
            for item in items:
                self._check_text(kind, field(item, "name"), "description",
                                 field(item, "description"))
        self._check_text("server", "instructions", "text", field(info, "instructions"))
        self._check_changes()
        if self.client.t.kind != "stdio":
            self._check_transport()
            self._check_login()
            self._check_origin()
        return {"server": server, "transport": self.client.t.kind, "tools": len(self.tools),
                "risky_tools": self.risky, "prompts": len(prompts), "resources": len(resources)}

    def _listing(self, kind):
        """One of the three lists. Only a server that offers something is asked for it."""
        offers = self.client.info.get("capabilities")
        if isinstance(offers, dict) and offers and kind not in offers:
            return []
        try:
            return self.client.list_all(f"{kind}/list", kind)
        except FAILURES:
            if kind == "tools" and isinstance(offers, dict) and kind in offers:
                raise                           # without its tools there is nothing to audit
            return []

    # -- tools and texts
    def _check_tool(self, tool):
        """What the tool can do, and whether its texts are honest."""
        name = field(tool, "name") or "?"
        hints = tool.get("annotations")
        hints = hints if isinstance(hints, dict) else {}
        j = judge_tool(tool)
        if j:
            self.risky += 1
            self.writing += bool(j["writes"])
            text = f"tool '{name}' can: {', '.join(j['abilities'])} ({j['why']})"
            if j["free"]:
                text += f"; free-form parameters {j['free']}"
            if j["bulk"]:
                text += f"; bulk or irreversible ('{j['bulk']}')"
            if hints.get("destructiveHint") is True:
                text += "; annotated destructive"
            self.report("mcp-risky-tool", "high", text, f"tool:{name}", severity=j["severity"],
                        proof={"tool": name, "categories": j["abilities"], "annotations": hints,
                               "free_form": j["free"]})
            if hints.get("readOnlyHint") is True and j["writes"]:
                self.report("mcp-risky-tool", "medium",
                            f"tool '{name}' is annotated readOnlyHint=true but its name or "
                            f"description says it can {', '.join(j['writes'])} - clients may "
                            f"auto-approve it", f"annotation:{name}", severity="medium")
        for where, text in tool_texts(tool):
            self._check_text("tool", name, where, text)

    def _check_text(self, kind, name, where, text):
        """Orders to the model that are hidden in a text of the server."""
        for signal, snippet, confidence, severity in judge_text(text):
            detail = f"poison:{name}:{where}:{signal}" if kind == "tool" else \
                f"poison:{kind}:{name}:{signal}"
            self.report("mcp-tool-poisoning", confidence,
                        f"{kind} '{name}' {where}: {signal}: {snippet!r}", detail,
                        severity=severity, proof={kind: name, "where": where,
                                                  "text": text[:1500]})

    # -- changes
    def _check_changes(self):
        """Did the tools change during the session, or since they were approved?"""
        now = {field(t, "name"): fingerprint_tool(t) for t in self.tools}
        try:
            again = {field(t, "name"): fingerprint_tool(t)
                     for t in self.client.list_all("tools/list", "tools")} if now else {}
        except FAILURES:
            again = now                         # a lost connection is not a change
        if again != now:
            changed = sorted(n for n in set(now) | set(again) if now.get(n) != again.get(n))
            self.report("mcp-rug-pull", "high", f"tool list changed between two listings in one "
                        f"session: {changed[:10]}", "session-change")
        if not self.args.mcp_baseline:
            return
        base = self.baseline
        if base is None:                        # the first run: this list is the approved one
            atomic_write_json(self.args.mcp_baseline,
                              {"server": self.client.info.get("serverInfo"), "tools": now})
            self.run.printer(f"[mcp] saved the approved tool snapshot to "
                             f"{self.args.mcp_baseline}")
            return
        changed = sorted(n for n in set(now) & set(base) if now[n] != base[n])
        added, removed = sorted(set(now) - set(base)), sorted(set(base) - set(now))
        if changed:
            self.report("mcp-rug-pull", "high", f"tool definitions changed since the approved "
                        f"snapshot: {changed}", "baseline-changed", proof={"changed": changed})
        if added:
            self.report("mcp-rug-pull", "medium", f"new tools since the approved snapshot: "
                        f"{added}", "baseline-added", severity="medium")
        if removed:
            self.run.printer(f"[mcp] tools removed since the snapshot: {removed}")

    # -- the way to the server (HTTP only)
    def _check_transport(self):
        """Unencrypted connections, and web pages that may talk to the server."""
        if self.target.startswith("http://") and not _is_local(self.target):
            self.report("mcp-transport", "high", "remote MCP server uses plain http:// - tool "
                        "calls and tokens travel unencrypted", "cleartext", severity="medium")
        last = self.client.t.last
        if last is not None and last.headers.get("Access-Control-Allow-Origin") == "*":
            self.report("mcp-transport", "medium", "MCP endpoint answers with "
                        "Access-Control-Allow-Origin: * (any web page can talk to it)", "cors",
                        severity="low")

    def _check_login(self):
        """Does the server show its tools to somebody without credentials?"""
        secrets = [k for k in self.headers if k.lower() not in PUBLIC_HEADERS]
        tools = self.tools
        if secrets:
            plain = {k: v for k, v in self.headers.items() if k not in secrets}
            try:
                stranger = connect(self.target, plain, self.args)
            except FAILURES:
                return                          # refused: as it should be
            try:
                tools = stranger.list_all("tools/list", "tools")
            except FAILURES:
                return
            finally:
                stranger.t.close()
        if not tools:
            return
        if _key_in_address(self.target):
            self.run.printer("[mcp] the address seems to contain a key: everybody who knows it "
                             "can use the server")
            return
        # A public read-only server is a design choice; exposed state-changing tools are not.
        severity = "high" if self.writing else "medium" if self.risky else "low"
        self.report("mcp-unauthenticated", "high", f"anyone can connect and list {len(tools)} "
                    f"tool(s) without credentials" + (" (the supplied credentials are not "
                                                      "required)" if secrets else ""),
                    "no-auth", severity=severity, resp=self.evidence())

    def _check_origin(self):
        """DNS rebinding: a web page in the user's browser reaches a local server, unless
        the server looks at the Origin header."""
        if self.client.t.kind != HttpTransport.kind:
            return
        probe = HttpTransport(self.target, {**self.headers, "Origin": "https://evil.example"},
                              make_session(self.args, "MCP audit"))
        try:
            client = McpClient(probe).initialize()
        except FAILURES:
            return
        finally:
            probe.close()
        request, reply = client.exchanges["initialize"]
        self.report("mcp-transport", "high", "initialize accepted from Origin "
                    "https://evil.example - the server does not validate Origin (DNS "
                    "rebinding lets web pages reach it)", "origin",
                    severity="medium" if _is_local(self.target) else "low",
                    resp=pseudo_resp("MCP", self.target, request, reply, req_headers={
                        "Content-Type": "application/json", "Origin": "https://evil.example"}))


def run_mcp_scan(args):
    """The --mcp mode. Returns the exit code."""
    target = args.mcp
    # Problems with our own files come before the first connection and the first folder.
    headers = parse_header_args(args.mcp_header)
    baseline = load_baseline(args.mcp_baseline)
    host = urlsplit(target).hostname if "://" in target else None
    program = os.path.basename((split_command(target) or ["server"])[0])
    run = MiniRun(args, "mcp", host or program)
    run.banner(f"mini_scanner {__version__} - MCP server audit (no tool is called). "
               f"Authorized targets only.", f"Target: {target}   Reports: {run.dir}")
    client, summary, stopped, broken = None, {}, None, False
    try:
        client = connect(target, headers, args)
        summary = Audit(run, client, target, args, headers, baseline).perform()
    except FAILURES as exc:
        broken, stopped = True, f"the server could not be audited: {exc}"
        run.printer(f"[mcp] {stopped}")
        summary = {"error": str(exc)}
    except KeyboardInterrupt:
        stopped = INTERRUPTED
    finally:
        if client is not None:
            client.t.close()
    return run.finish(target, "mcp", {"mcp": summary}, stopped, broken)
