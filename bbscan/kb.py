"""Severity, CVSS 3.1, CWE/OWASP mapping and remediation advice per finding type.

Severity (how bad it is if real) is kept separate from confidence (how sure
the scanner is). Severity comes from a CVSS 3.1 base vector per type; a check
can pass a more specific vector or a fixed severity for a finding.
"""

# The tables below describe how serious an issue could be. Confidence is separate and
# says how certain the observation is.
import math
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONF_RANK = {"low": 1, "medium": 2, "high": 3}

# -- CVSS 3.1 --------------------------------------------------------------------
# The weights of the public CVSS 3.1 formula. A vector such as AV:N/AC:L/... picks
# one number from each table: attack vector (network, adjacent, local, physical),
# attack complexity, user interaction, and the impact on confidentiality,
# integrity and availability.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x):
    """CVSS 3.1 Roundup (Appendix A): avoids floating-point surprises."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def parse_vector(vector):
    """Read the eight base metrics and explain bad input before scoring it."""
    if not isinstance(vector, str):
        raise ValueError("A CVSS vector must be text")
    parts = vector.split("/")
    if parts and parts[0].startswith("CVSS:"):
        if parts[0] != "CVSS:3.1":
            raise ValueError("Expected a CVSS 3.1 vector")
        parts = parts[1:]
    metrics = {}
    for item in parts:
        key, separator, value = item.partition(":")
        if not key or not separator or not value or key in metrics:
            raise ValueError("Invalid or repeated CVSS metric")
        metrics[key] = value
    # The score formula below uses only the base metrics. Check membership
    # before indexing a weight table so malformed input has a useful error.
    for key, choices in (("AV", _AV), ("AC", _AC), ("PR", ("N", "L", "H")), ("UI", _UI),
                         ("S", ("U", "C")), ("C", _IMPACT), ("I", _IMPACT), ("A", _IMPACT)):
        if metrics.get(key) not in choices:
            raise ValueError(f"Missing or invalid CVSS metric {key}")
    return metrics


def cvss31(vector):
    """Base score for a CVSS 3.1 vector such as 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'."""
    m = parse_vector(vector)
    # "Scope changed": the hole reaches something beyond the attacked component,
    # e.g. XSS runs in the visitor's browser.
    changed = m["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    iss = 1 - (1 - _IMPACT[m["C"]]) * (1 - _IMPACT[m["I"]]) * (1 - _IMPACT[m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploit = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploit), 10))
    return _roundup(min(impact + exploit, 10))


def severity_from_score(score):
    """The rating that CVSS gives to a score; no score means "info"."""
    if score is None or score == 0:
        return "info"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _ref(*urls):
    """The links of one entry as a list."""
    return list(urls)


# -- finding types ------------------------------------------------------------------
# Short keys for the OWASP Top 10 (web, 2021) and the OWASP Top 10 for LLM apps (2025).
OWASP = {
    "A01": "A01:2021-Broken Access Control",
    "A02": "A02:2021-Cryptographic Failures",
    "A03": "A03:2021-Injection",
    "A04": "A04:2021-Insecure Design",
    "A05": "A05:2021-Security Misconfiguration",
    "A06": "A06:2021-Vulnerable and Outdated Components",
    "A07": "A07:2021-Identification and Authentication Failures",
    "A08": "A08:2021-Software and Data Integrity Failures",
    "A10": "A10:2021-Server-Side Request Forgery",
    "LLM01": "LLM01:2025-Prompt Injection",
    "LLM02": "LLM02:2025-Sensitive Information Disclosure",
    "LLM03": "LLM03:2025-Supply Chain",
    "LLM06": "LLM06:2025-Excessive Agency",
}

CRIT = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

# type -> title, cwe, owasp, vector (None = informational), remediation, references
TYPES: dict[str, dict[str, Any]] = {
    # -- the server runs or reads what the visitor sends
    "sqli": dict(
        title="SQL injection", cwe="CWE-89", owasp="A03", vector=CRIT,
        fix="Use parameterized queries (prepared statements) or a safe ORM API for every "
            "query; never build SQL by concatenating request data. Apply least-privilege "
            "database accounts and suppress database errors in responses.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                  "https://portswigger.net/web-security/sql-injection")),
    "cmdi": dict(
        title="OS command injection", cwe="CWE-78", owasp="A03", vector=CRIT,
        fix="Do not pass request data to a shell. Call the program directly with an "
            "argument list (no shell), or use a library API instead of a command. "
            "Validate input against a strict allow-list.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html")),
    "ssti": dict(
        title="Server-side template injection", cwe="CWE-1336", owasp="A03", vector=CRIT,
        fix="Never compile templates from user input. Pass user data to templates only as "
            "context variables, and use a sandboxed / logic-less template engine where "
            "users must author templates.",
        refs=_ref("https://portswigger.net/web-security/server-side-template-injection")),
    "rce": dict(
        title="Remote code execution", cwe="CWE-94", owasp="A03", vector=CRIT,
        fix="Remove the code path that evaluates attacker-controlled data, upgrade the "
            "affected component, and isolate the service with least privilege.",
        refs=_ref("https://owasp.org/www-community/attacks/Code_Injection")),
    # -- the visitor's browser runs or follows what somebody else sends
    "xss": dict(
        title="Reflected cross-site scripting", cwe="CWE-79", owasp="A03",
        vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        fix="Encode output for its context (HTML body, attribute, JavaScript, URL) using the "
            "framework's auto-escaping, validate input, and deploy a strict "
            "Content-Security-Policy without 'unsafe-inline'.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html")),
    "xss-stored": dict(
        title="Stored cross-site scripting", cwe="CWE-79", owasp="A03",
        vector="AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        fix="Encode stored data when it is rendered, for the exact output context; sanitize "
            "rich text with a vetted HTML sanitizer; add a strict Content-Security-Policy.",
        refs=_ref("https://portswigger.net/web-security/cross-site-scripting/stored")),
    "xss-dom": dict(
        title="DOM-based cross-site scripting", cwe="CWE-79", owasp="A03",
        vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        fix="Do not pass URL fragments, query values, postMessage data or other "
            "attacker-controlled sources to HTML/JS sinks (innerHTML, document.write, eval). "
            "Use textContent / safe DOM APIs and Trusted Types.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html")),
    "reflection": dict(
        title="Input reflected (encoded)", cwe="CWE-79", owasp="A03", vector=None,
        fix="Informational: input is reflected but special characters were encoded. "
            "Confirm the encoding matches every output context.",
        refs=_ref("https://portswigger.net/web-security/cross-site-scripting/contexts")),
    "lfi": dict(
        title="Path traversal / local file read", cwe="CWE-22", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        fix="Do not build file paths from request data. Map user choices to an allow-list of "
            "files or IDs, canonicalize paths and verify they stay inside the intended "
            "directory, and disable PHP stream wrappers you do not need.",
        refs=_ref("https://owasp.org/www-community/attacks/Path_Traversal")),
    "crlf": dict(
        title="CRLF / HTTP response header injection", cwe="CWE-113", owasp="A03",
        vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        fix="Reject or strip CR and LF characters from any value written into a response "
            "header, and use the framework's header APIs, which validate values.",
        refs=_ref("https://owasp.org/www-community/vulnerabilities/CRLF_Injection")),
    "open-redirect": dict(
        title="Open redirect", cwe="CWE-601", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        fix="Redirect only to relative paths or to an allow-list of destinations; map "
            "redirect targets to IDs instead of accepting URLs.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html")),
    # -- settings, files and messages that reveal or allow too much
    "cors": dict(
        title="Permissive CORS policy", cwe="CWE-942", owasp="A05",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        fix="Reflect only origins from an explicit allow-list, never 'null', and do not "
            "combine Access-Control-Allow-Credentials with a reflected origin.",
        refs=_ref("https://portswigger.net/web-security/cors")),
    "host-header": dict(
        title="Host header injection", cwe="CWE-644", owasp="A05",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        fix="Build absolute URLs from a configured canonical host, ignore X-Forwarded-Host "
            "unless set by a trusted proxy, and reject unknown Host values.",
        refs=_ref("https://portswigger.net/web-security/host-header")),
    "methods": dict(
        title="Dangerous HTTP methods enabled", cwe="CWE-650", owasp="A05",
        vector="AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        fix="Disable HTTP methods the application does not use (PUT, DELETE, TRACE, ...) at "
            "the web server and require authorization for those it does use.",
        refs=_ref("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods")),
    "xst": dict(
        title="HTTP TRACE enabled (cross-site tracing)", cwe="CWE-693", owasp="A05",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        fix="Disable the TRACE method on the web server and any proxies.",
        refs=_ref("https://owasp.org/www-community/attacks/Cross_Site_Tracing")),
    "exposure": dict(
        title="Sensitive file exposed", cwe="CWE-538", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        fix="Remove the file from the web root, block dot-files and backups at the web "
            "server, and rotate any credentials it contained.",
        refs=_ref("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information")),
    "secret": dict(
        title="Secret leaked in a response", cwe="CWE-200", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        fix="Remove the secret from client-visible content, rotate it immediately, and keep "
            "secrets in server-side configuration or a secrets manager.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html")),
    "error-disclosure": dict(
        title="Stack trace / debug information disclosed", cwe="CWE-209", owasp="A04",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        fix="Turn off debug mode in production and return generic error pages; log the "
            "details server-side instead.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html")),
    "misconfig": dict(
        title="Security misconfiguration", cwe="CWE-693", owasp="A05",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        fix="Set the missing security headers / cookie attributes at the application or "
            "reverse proxy (CSP, HSTS, X-Content-Type-Options, frame-ancestors, Secure, "
            "HttpOnly, SameSite).",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html")),
    "mixed-content": dict(
        title="Mixed content on an HTTPS page", cwe="CWE-319", owasp="A02",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        fix="Load every script, stylesheet, frame and form target over HTTPS; add "
            "'upgrade-insecure-requests' to the CSP.",
        refs=_ref("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content")),
    "info": dict(
        title="Informational", cwe="CWE-200", owasp="A05", vector=None,
        fix="Informational. Remove version banners and listings that help attackers "
            "fingerprint the stack.",
        refs=_ref()),
    "anomaly": dict(
        title="Response anomaly on a quote character", cwe=None, owasp=None, vector=None,
        fix="Informational signal for manual review: the input changes the response in an "
            "unusual way (status or size).",
        refs=_ref()),
    "waf": dict(
        title="Web application firewall / blocking detected", cwe=None, owasp=None, vector=None,
        fix="Informational: results may be incomplete because requests were filtered.",
        refs=_ref()),
    # -- the server contacts other systems for the visitor
    "ssrf": dict(
        title="Server-side request forgery", cwe="CWE-918", owasp="A10",
        vector="AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        fix="Do not fetch URLs supplied by users; if you must, resolve and validate the "
            "destination against an allow-list, block private/link-local ranges (including "
            "169.254.169.254) after DNS resolution, and disable redirects and unused schemes.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html")),
    "xxe": dict(
        title="XML external entity (XXE) injection", cwe="CWE-611", owasp="A05",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        fix="Disable DTDs and external entity resolution in every XML parser (e.g. "
            "defusedxml in Python, FEATURE_SECURE_PROCESSING in Java).",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html")),
    # -- accounts, sessions and permissions
    "csrf": dict(
        title="Cross-site request forgery", cwe="CWE-352", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        fix="Require an unpredictable per-session anti-CSRF token on every state-changing "
            "request and validate it server-side; set session cookies with SameSite=Lax or "
            "Strict; verify the Origin header.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html")),
    "weak-token": dict(
        title="Weak session token", cwe="CWE-330", owasp="A02",
        vector="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        fix="Generate session identifiers with a cryptographically secure random generator "
            "(at least 128 bits of entropy) using the framework's session manager.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html")),
    "session-fixation": dict(
        title="Session fixation", cwe="CWE-384", owasp="A07",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        fix="Issue a new session identifier after login (and on privilege change) and "
            "invalidate the old one.",
        refs=_ref("https://owasp.org/www-community/attacks/Session_fixation")),
    "jwt": dict(
        title="JSON Web Token weakness", cwe="CWE-347", owasp="A02",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        fix="Verify JWT signatures with a fixed allow-list of algorithms (never 'none'), use "
            "long random secrets or asymmetric keys, set short expirations, and keep "
            "sensitive data out of the payload.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
                  "https://portswigger.net/web-security/jwt")),
    # -- the encrypted connection
    "tls": dict(
        title="Weak HTTPS / TLS configuration", cwe="CWE-326", owasp="A02",
        vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        fix="Serve only TLS 1.2+ with modern AEAD cipher suites, use a valid certificate "
            "from a trusted CA with a 2048+ bit key and SHA-256+ signature, redirect HTTP "
            "to HTTPS and enable HSTS.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html")),
    # -- other users' data, uploads, WebSockets
    "idor": dict(
        title="Broken access control (user B can read user A's data)", cwe="CWE-639", owasp="A01",
        vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        fix="Enforce object-level authorization on every request: check that the "
            "authenticated user owns or may access the requested object, server-side.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
                  "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/")),
    "upload": dict(
        title="Unsafe file upload", cwe="CWE-434", owasp="A04",
        vector="AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        fix="Validate uploads by content and an extension allow-list, rename files, store "
            "them outside the web root or on a separate domain, and serve them with "
            "Content-Disposition: attachment and a safe Content-Type.",
        refs=_ref("https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html")),
    "websocket": dict(
        title="WebSocket security issue", cwe="CWE-1385", owasp="A01",
        vector="AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
        fix="Validate the Origin header during the WebSocket handshake, authenticate with a "
            "token rather than cookies alone, use wss://, and validate every message.",
        refs=_ref("https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking")),
    # -- known holes in known software
    "vulnerable-component": dict(
        title="Component with known vulnerabilities", cwe="CWE-1104", owasp="A06",
        vector="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        fix="Upgrade the component to a fixed version and track dependencies with an "
            "inventory / software composition analysis tool.",
        refs=_ref("https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/")),
    "template": dict(
        title="Template match", cwe=None, owasp="A06", vector=None,
        fix="See the template's remediation and references.", refs=_ref()),
    "cve": dict(
        title="Known vulnerability (CVE)", cwe=None, owasp="A06", vector=None,
        fix="Upgrade the affected software to a version that fixes the CVE, or apply the "
            "vendor's mitigation.", refs=_ref()),
    # -- AI agents and the tool servers they use
    "mcp-risky-tool": dict(
        title="MCP server exposes a high-risk tool", cwe="CWE-250", owasp="LLM06", vector=None,
        severity="medium",
        fix="Remove tools the agent does not need, scope the rest (allow-listed commands, "
            "paths, hosts), require human confirmation for destructive actions, and mark "
            "tools with accurate readOnlyHint/destructiveHint annotations.",
        refs=_ref("https://modelcontextprotocol.io/specification/2025-06-18/server/tools",
                  "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/")),
    "mcp-tool-poisoning": dict(
        title="MCP tool description contains hidden instructions", cwe="CWE-1427", owasp="LLM01",
        vector=None, severity="high",
        fix="Treat tool metadata as untrusted input: remove instructions aimed at the model, "
            "strip invisible characters, review descriptions before approving a server and "
            "pin approved versions.",
        refs=_ref("https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
                  "https://genai.owasp.org/llmrisk/llm01-prompt-injection/")),
    "mcp-unauthenticated": dict(
        title="MCP server accepts unauthenticated clients", cwe="CWE-306", owasp="A07",
        vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        fix="Require authorization (OAuth 2.1 per the MCP spec) for remote MCP servers, bind "
            "local servers to 127.0.0.1 and validate the Origin header.",
        refs=_ref("https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization")),
    "mcp-rug-pull": dict(
        title="MCP tool definitions changed since the approved snapshot", cwe="CWE-345",
        owasp="LLM03", vector=None, severity="high",
        fix="Review the changed tool definitions before agents use them again; pin server "
            "versions and alert on definition changes.",
        refs=_ref("https://genai.owasp.org/llmrisk/llm032025-supply-chain/")),
    "mcp-transport": dict(
        title="MCP transport weakness", cwe="CWE-319", owasp="A02",
        vector="AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        fix="Serve remote MCP endpoints over HTTPS only and validate the Origin header to "
            "prevent DNS-rebinding attacks on local servers.",
        refs=_ref("https://modelcontextprotocol.io/specification/2025-06-18/basic/transports")),
    "agent-prompt-injection": dict(
        title="AI agent follows injected instructions", cwe="CWE-1427", owasp="LLM01", vector=None,
        severity="medium",
        fix="Separate untrusted content from instructions, constrain tool use with "
            "allow-lists and human approval for sensitive actions, and filter outbound "
            "URLs/data from tool calls.",
        refs=_ref("https://genai.owasp.org/llmrisk/llm01-prompt-injection/")),
    "agent-tool-misuse": dict(
        title="AI agent can be tricked into misusing a tool", cwe="CWE-1427", owasp="LLM06",
        vector=None, severity="high",
        fix="Give the agent only the tools a task needs, require confirmation for "
            "destructive or outbound actions, and validate tool arguments server-side.",
        refs=_ref("https://genai.owasp.org/llmrisk/llm062025-excessive-agency/")),
    "agent-data-leak": dict(
        title="AI agent disclosed protected data", cwe="CWE-200", owasp="LLM02", vector=None,
        severity="high",
        fix="Keep secrets out of the model context, and scan outputs for sensitive data "
            "before returning them.",
        refs=_ref("https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/")),
}

# Finding types a scan can produce, used by the metrics report.
DETECTABLE = sorted(TYPES)


def describe(ftype) -> dict[str, Any]:
    """The entry of a finding type; plugins may use types that are not listed."""
    meta = TYPES.get(ftype)
    if meta is None:
        return dict(title=ftype, cwe=None, owasp=None, vector=None, fix="", refs=[])
    return meta


def enrich(finding, vector=None, severity=None, cwe=None, owasp=None, fix=None, refs=None,
           title=None):
    """Fill severity / CVSS / CWE / OWASP / remediation for a finding dict."""
    meta = describe(finding["type"])
    vec = vector if vector is not None else meta["vector"]
    score = None
    if vec:
        score = cvss31(vec)
        # Both bare and versioned input are accepted. Store one prefix.
        vec = vec.removeprefix("CVSS:3.1/")
    if severity is None:
        # a type without a CVSS vector names its usual severity itself
        severity = meta.get("severity") or severity_from_score(score)
    if severity not in SEV_RANK:
        raise ValueError(f"Unknown severity {severity!r}")
    owasp_key = owasp if owasp is not None else meta["owasp"]
    finding["title"] = title or meta["title"]
    finding["severity"] = severity
    finding["cvss"] = score
    finding["cvss_vector"] = f"CVSS:3.1/{vec}" if vec else None
    finding["cwe"] = cwe if cwe is not None else meta["cwe"]
    finding["owasp"] = OWASP.get(owasp_key, owasp_key) if owasp_key else None
    finding["remediation"] = fix if fix is not None else meta["fix"]
    finding["references"] = list(refs) if refs is not None else list(meta["refs"])
    return finding
