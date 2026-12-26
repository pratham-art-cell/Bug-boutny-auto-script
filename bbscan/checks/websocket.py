"""WebSockets found while crawling (JavaScript, rendered pages).

* cross-site WebSocket hijacking: the handshake is accepted from a foreign
  Origin while carrying the session cookie (and refused without it)
* ws:// (unencrypted) used by an https:// site
* message injection: captured frames (with --render) or simple JSON/text
  messages are sent with SQL-error and XSS probes; replies are checked
"""

# A WebSocket is a longer-lived connection. Messages on it can contain private user data
# or change application state.
import json
from urllib.parse import urlsplit, urlunsplit

from . import Check, register
from .injection import SQL_ERROR_RE
from ..points import json_leaves, json_replace
from ..util import origin_of, rand_token
from ..ws import WebSocket, WsError

EVIL_ORIGIN = "https://evil.example"
MAX_SOCKETS = 10
BREAKOUT = "'\"<>"                       # quotes for SQL, brackets for HTML
GREETINGS = ('{"message":"hello"}', "hello")    # when no real message was seen


def http_twin(ws_url):
    """The http(s) address with the same host and path: decides which cookies fit."""
    p = urlsplit(ws_url)
    return urlunsplit(("https" if p.scheme == "wss" else "http", p.netloc, p.path or "/",
                       p.query, ""))


class WsProbe:
    """Opens connections and exchanges messages under the rules of the scan."""

    def __init__(self, ctx):
        """Certificates and proxy: the same rules as for all other requests."""
        self.ctx = ctx
        self.verify = ctx.opts.ca_bundle or (not ctx.opts.insecure)
        self.proxy = ctx.opts.proxy

    def connect(self, url, origin, cookies=True, auth_headers=True):
        """(open WebSocket or None, HTTP status or None)"""
        client = self.ctx.client
        client.account("WS", url, note=f"handshake origin={origin} cookies={cookies}")
        headers = {"Origin": origin, "User-Agent": client.session().headers.get("User-Agent")}
        prof = self.ctx.profile
        if cookies:
            headers["Cookie"] = prof.cookie_header(http_twin(url))     # None is left out
        if auth_headers:
            headers.update(prof.headers)
        try:
            ws, status, _ = WebSocket.connect(url, headers, timeout=10, verify=self.verify,
                                              proxy=self.proxy, max_msg=client.max_body)
        except (OSError, WsError, ValueError):
            return None, None
        return ws, status

    def exchange(self, ws, url, message, wait=2.0, max_msgs=5):
        """The replies to one message, or None when the connection is gone."""
        self.ctx.client.account("WS-SEND", url, bytes=len(message))
        replies = []
        try:
            ws.send_text(message)
            for _ in range(max_msgs):
                m = ws.recv(timeout=wait)
                replies.append(m if isinstance(m, str) else m.decode("utf-8", "replace"))
                wait = 0.5              # further replies follow quickly
        except TimeoutError:
            pass                        # nothing more to say
        except (OSError, WsError):
            return replies or None
        return replies


def injected_messages(template, probe):
    """Messages that place `probe` into each string of a captured JSON frame
    (or replace a plain-text frame)."""
    try:
        obj = json.loads(template)
    except (ValueError, RecursionError):
        return [probe]
    out = [json.dumps(json_replace(obj, path, value + probe))
           for path, value in json_leaves(obj, limit=10) if isinstance(value, str)]
    return out or [json.dumps({"message": probe})]


def readable(replies):
    """The replies as one text, with the texts inside JSON replies decoded
    (JSON writes a quote as \\", which would hide a reflected probe)."""
    out = list(replies)
    for reply in replies:
        try:
            out += [str(v) for _, v in json_leaves(json.loads(reply))]
        except (ValueError, RecursionError):
            pass
    return "\n".join(out)


@register
class WebSocketChecks(Check):
    """Who may connect, is it encrypted, and what happens to odd messages?"""
    name = "websocket"
    kind = "final"
    order = 60
    description = "Cross-site WebSocket hijacking, ws:// on https, message injection"

    def run(self, ctx):
        probe = WsProbe(ctx)
        frames = ctx.kb.get("ws_frames", {})
        for url in sorted(ctx.crawl.ws_urls if ctx.crawl is not None else ())[:MAX_SOCKETS]:
            if ctx.client.scope.excluded(url) or not ctx.client.scope.allows(url):
                continue
            if ctx.opts.target.startswith("https://") and url.startswith("ws://"):
                ctx.report("websocket", "high", f"https site uses an unencrypted WebSocket "
                           f"{url}", url=url, detail="ws-cleartext", severity="low")
            # An Origin header has no slash at the end.
            own_origin = origin_of(ctx.opts.target).rstrip("/")
            if ctx.profile.cookies():
                self._hijack(ctx, probe, url, own_origin)
            self._inject(ctx, probe, url, own_origin,
                         list(frames.get(url, ()))[:3] or list(GREETINGS))

    @staticmethod
    def _hijack(ctx, probe, url, own_origin):
        """Can a foreign website open the connection with the visitor's cookie?"""
        ws, status = probe.connect(url, EVIL_ORIGIN, auth_headers=False)
        if ws is None:
            return
        ws.close()
        # Does the cookie matter at all? If not, anybody may connect anyway.
        nobody, refused = probe.connect(url, own_origin, cookies=False, auth_headers=False)
        if nobody is not None:
            nobody.close()
            ctx.report("websocket", "medium", f"WebSocket handshake accepted from foreign Origin "
                       f"{EVIL_ORIGIN}; it also opens without a session, so check whether it "
                       f"later relies on the cookie", url=url, detail="cswsh-any-origin",
                       severity="low")
        elif refused is not None:       # None: the network failed, that proves nothing
            ctx.report("websocket", "high", f"cross-site WebSocket hijacking: the handshake needs "
                       f"the session cookie (refused without it, HTTP {refused}) yet is accepted "
                       f"from Origin {EVIL_ORIGIN}", url=url, detail="cswsh",
                       proof={"evil_origin_status": status, "no_cookie_status": refused})

    def _inject(self, ctx, probe, url, own_origin, templates):
        """Send messages with quotes and brackets and read the replies."""
        ws, _ = probe.connect(url, own_origin)
        if ws is None:
            return
        try:
            for tmpl in templates:
                # A message that already causes a database error proves nothing.
                normal = probe.exchange(ws, url, tmpl)
                broken_anyway = bool(SQL_ERROR_RE.search(readable(normal or ())))
                text = "zqx" + rand_token(8) + BREAKOUT
                for msg in injected_messages(tmpl, text)[:5]:
                    replies = probe.exchange(ws, url, msg) if normal is not None else None
                    if replies is None:         # the server hung up: connect again
                        ws.close()
                        ws, _ = probe.connect(url, own_origin)
                        if ws is None:
                            return
                        normal = []
                        replies = probe.exchange(ws, url, msg) or []
                    if self._judge(ctx, url, msg, text, replies, broken_anyway):
                        return
        finally:
            if ws is not None:
                ws.close()

    @staticmethod
    def _judge(ctx, url, msg, text, replies, broken_anyway):
        """Report what the replies show. True when something was found."""
        said = readable(replies)
        proof = {"sent": msg, "replies": replies[:3]}
        m = SQL_ERROR_RE.search(said)
        if m and not broken_anyway:
            ctx.report("sqli", "medium", f"SQL error in a WebSocket reply after a quote in the "
                       f"message: {m.group(0)!r}", url=url, payload=msg, detail="websocket",
                       proof=proof)
            return True
        if text in said:
            ctx.report("websocket", "medium", "WebSocket reply reflects message content with "
                       "< > \" ' unencoded - if the page inserts it as HTML this is XSS", url=url,
                       payload=msg, detail="ws-reflection", severity="low", proof=proof)
            return True
        return False
