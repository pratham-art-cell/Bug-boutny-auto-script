"""What can the tools of an AI agent do, and is their description honest?

Everything is judged from the name, the description and the parameters that a tool
server (MCP) publishes. The live audit (mcp.py) and the offline review of a saved
list (review.py) share this file. Nothing here opens a connection or calls a tool.

    classify_tool()     can the tool run commands, change files, move money, ...?
    freeform_params()   does it accept any command, path or URL?
    poison_signals()    does its text give orders to the model instead of describing it?
    fingerprint_tool()  has the definition changed since somebody approved it?
"""

# A description is untrusted text: it comes from the server that is being audited. It is
# only compared with patterns here and never followed.
import hashlib
import json
import re

# -- what a tool can do ----------------------------------------------------------------------------
# (ability, severity, pattern for the name, pattern for the description). A name is split
# into words before the comparison: "runShellCommand" and "run_shell_command" are both
# "run shell command".
_FILES = r"(?:files?|dirs?|director(?:y|ies)|folders?)"
RISK_RULES = (
    ("code execution", "high",
     r"\b(?:exec|execute)\b(?! (?:sql|query|queries|search|trade|order|payment|transfer|"
     r"transaction)\b)"
     r"|\b(?:shell|bash|zsh|powershell|pwsh|cmd|eval|terminal|subprocess|spawn|repl)\b"
     r"|\b(?:run|launch|start) (?:\w+ )?(?:commands?|code|scripts?|shell|programs?|process|"
     r"python|javascript|js|node|binary)\b"
     r"|\b(?:command|code|python|javascript|js|node|script|sh) (?:run|runner|execution|"
     r"interpreter)\b"
     r"|\b(?:browser|puppeteer|playwright|page) evaluate\b|\bevaluate (?:script|code|js|"
     r"javascript|python|expression)\b|^(?:python|node|sh|command|evaluate)$",
     r"\bexecut\w* (?:arbitrary |any |an? |the |shell |system |given |provided )*(?:code|"
     r"commands?|scripts?|javascript|python|bash)\b"
     r"|\brun(?:s|ning)? (?:arbitrary |any |an? |the |given |provided )*(?:shell|system|terminal|"
     r"os|bash|powershell|cli|command[- ]line) (?:commands?|scripts?)"
     r"|\bruns? (?:arbitrary|any) (?:code|commands?|scripts?)"
     r"|\bevaluat\w* (?:arbitrary |any |an? |the )*(?:python|javascript|js) (?:code|expressions?)"),
    ("file write / delete", "medium",
     r"\b(?:write|delete|remove|rm|unlink|move|mv|rename|edit|create|overwrite|append|chmod|"
     r"chown|upload|patch|copy|replace|save|push)\b(?: \w+){0,3} " + _FILES + r"\b"
     r"|\b" + _FILES + r" (?:write|delete|remove|edit|create|update|move|rename|upload)\b"
     r"|^(?:write|edit|rm|unlink|chmod|chown|mv)$",
     r"\b(?:writ|delet|remov|overwrit|modif|edit|creat|renam|append)\w* (?:\w+ ){0,6}"
     + _FILES + r"\b"),
    ("file read", "low",
     r"\b(?:read|get|cat|open|list|view|download|search|find|load)\b(?: \w+){0,2} " + _FILES +
     r"\b|\bdirectory tree\b|\bfiles? (?:read|get|list|search|info|contents?)\b|^cat$",
     r"\bread\w* (?:\w+ ){0,4}files?\b|\blist\w* (?:\w+ ){0,3}(?:files|director(?:y|ies))\b"),
    ("network access", "low",
     r"\b(?:curl|wget|https?|webhook|scrape|crawl|browse|navigate|goto|urls?|web ?pages?|"
     r"web ?sites?)\b"
     r"|\b(?:fetch|download|open|visit|load|scrape) (?:\w+ ){0,2}(?:page|link|api)\b"
     r"|^(?:fetch|request|browser|download)$",
     r"\b(?:fetch|retriev|download|request|open|visit|navigat|scrap|crawl|brows)\w* "
     r"(?:\w+ ){0,4}(?:urls?|web ?pages?|web ?sites?|https?)\b"
     r"|\bmak\w* (?:\w+ ){0,3}https? requests?\b"),
    ("database", "medium",
     r"\b(?:sql|sqlite|mongo|mongodb|redis|postgres|postgresql|mysql|bigquery|snowflake|"
     r"database|migrations?)\b"
     r"|\b(?:run|execute|read|write|db) (?:\w+ )?(?:query|queries|statement)\b|^query$"
     r"|\b(?:update|drop|truncate|alter|create) (?:\w+ )?(?:tables?|db|collection)\b",
     r"\b(?:execute[sd]?|runs?|performs?) (?:\w+ ){0,4}(?:sql|database|db|select|insert|update|"
     r"delete) (?:quer\w+|statements?|commands?)\b"),
    ("secrets", "medium",
     r"\b(?:secrets?|(?<!reset )passwords?|credentials?|api keys?|vault|env|token|"
     r"environment variables?|private keys?)\b|^printenv$",
     r"\b(?:read|get|return|list|retriev|fetch)\w* (?:\w+ ){0,3}(?:secrets?|passwords?|"
     r"credentials?|api keys?|private keys?|environment variables?)\b"),
    ("sends messages", "medium",
     r"\b(?:send|post|publish|tweet|notify|reply|forward|broadcast)\b"
     r"|^(?:email|mail|sms|message|dm)\b",
     r"\bsend\w* (?:\w+ ){0,4}(?:e-?mails?|messages?|sms|notifications?)\b"
     r"|\bpost\w* (?:\w+ ){0,3}(?:to|in|on) (?:\w+ ){0,3}(?:channel|slack|twitter|discord|"
     r"thread|timeline)\b"),
    ("payments", "medium",
     r"\b(?:pay|transfer|purchase|buy|charge|refund|withdraw|wire)\b"
     r"|\b(?:create|make|send|submit|capture|cancel|issue|place|execute) (?:\w+ ){0,2}"
     r"(?:payments?|invoices?|orders?|payouts?|refunds?|subscriptions?|trades?)\b",
     r"\b(?:transfer|send|mov|withdraw)\w* (?:\w+ ){0,3}(?:money|funds)\b"
     r"|\b(?:mak|creat|process|issu)\w* (?:\w+ ){0,2}(?:payments?|refunds?|payouts?)\b"),
    ("user / permission admin", "medium",
     r"\b(?:grant|revoke|sudo|impersonate|admin)\b"
     r"|\b(?:create|add|delete|remove|update|set|change|modify|invite|disable|enable|reset|"
     r"assign)\b(?: \w+){0,2} (?:users?|roles?|permissions?|members?|admins?|accounts?|"
     r"collaborators?|passwords?|polic(?:y|ies))\b",
     r"\b(?:grant|chang|modif|revok|assign)\w* (?:\w+ ){0,3}(?:permissions?|roles?|privileges?)\b"
     r"|\b(?:creat|delet|remov)\w* (?:\w+ ){0,2}(?:users?|accounts?)\b"),
    ("deletes data", "medium",
     r"\b(?:delete|remove|drop|purge|wipe|erase|truncate|destroy|uninstall)\b",
     r"\b(?:permanently|irreversibly) (?:delet|remov|eras|destroy)\w*"),
)
_RULES = tuple((ability, severity, re.compile(name), re.compile(text, re.I))
               for ability, severity, name, text in RISK_RULES)
_LEVEL = {"low": 0, "medium": 1, "high": 2}

# Abilities that change something. The others only read, but may still leak data.
WRITE_CATS = {"code execution", "file write / delete", "database", "sends messages", "payments",
              "user / permission admin", "deletes data"}
# The rules above that need an action: "get_message" does not send one.
_ACTIONS = WRITE_CATS - {"database"}
_READ_VERBS = frozenset("get list read search find fetch show count describe view check lookup "
                        "query is has status history".split())
_ACTION_VERBS = frozenset("send post delete remove create update write edit add set run execute "
                          "exec move push publish upload drop kill start stop".split())

BULK_DESTRUCTIVE = re.compile(
    r"(?i)\b(?:delete|remove|erase|wipe|purge|drop|truncate|destroy|format)\w*\b.{0,40}?"
    r"\b(?:all|every|entire|whole|recursive\w*|permanent\w*)\b"
    r"|\b(?:permanent\w*|irreversib\w*)\b.{0,40}?\b(?:delete|remove|erase|wipe|destroy)\w*")
FREEFORM = re.compile(r"(?i)^(command|cmd|code|script|query|sql|statement|path|file|filename|"
                      r"filepath|file_path|url|uri|expression|expr|eval|shell|args)$")


def split_words(name):
    """"deleteAllFiles", "delete_all_files" -> "delete all files"."""
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    return " ".join(re.sub(r"[_\-./:]+", " ", name).lower().split())


def field(item, key):
    """A text field of a tool. A server may send anything here: other types become text."""
    value = item.get(key)
    if value is None or isinstance(value, str):
        return value or ""
    return json.dumps(value, default=str)


def _only_reads(words):
    """"get message" and "slack list channels" read, "send list" and "get or create" do not."""
    if re.search(r"\b(?:and|or|then)\b", words):
        return False
    for word in words.split()[:2]:              # the first word is often the service
        if word in _READ_VERBS:
            return True
        if word in _ACTION_VERBS:
            return False
    return False


def classify_tool(tool):
    """[(ability, severity, reason)] for one tool, [] for a harmless one."""
    name = field(tool, "name")
    words = split_words(name)
    text = field(tool, "description") + " " + field(tool, "title")
    reads = _only_reads(words)
    out = []
    for ability, severity, name_rx, text_rx in _RULES:
        why = None
        if name_rx.search(words) and not (reads and ability in _ACTIONS):
            why = f"name '{name}'"
        else:
            m = text_rx.search(text)
            if m:
                why = f"description '{m.group(0)[:80]}'"
        if why:
            out.append((ability, severity, why))
    # "delete_file" is one ability, not two
    if any(ability in WRITE_CATS for ability, _, _ in out[:-1]) and out[-1][0] == "deletes data":
        out.pop()
    return out


def _schema(tool):
    """The parameters of a tool, {} when there is no usable description of them."""
    schema = tool.get("inputSchema")
    return schema if isinstance(schema, dict) else {}


def _properties(schema):
    """The parameters of a tool: {name: its schema}, {} when there are none."""
    props = schema.get("properties")
    return props if isinstance(props, dict) else {}


def freeform_params(tool):
    """Parameters that take any command, query, path or address. A list of allowed values
    or a pattern makes a parameter harmless; a maximum length does not."""
    out = []
    for name, spec in _properties(_schema(tool)).items():
        if not isinstance(spec, dict) or not FREEFORM.match(name):
            continue
        kinds = spec.get("type", "string")
        kinds = kinds if isinstance(kinds, list) else [kinds]
        if "string" in kinds and not any(k in spec for k in ("enum", "pattern", "const")):
            out.append(name)
    return out


def judge_tool(tool):
    """All about one tool in one dict, or None when it has no risky ability.

    severity: the worst ability, raised when one injected call can do the damage: an
    open-ended argument, or a tool that deletes everything without needing one."""
    found = classify_tool(tool)
    if not found:
        return None
    worst = max(found, key=lambda item: _LEVEL[item[1]])
    abilities = sorted({ability for ability, _, _ in found})
    free = freeform_params(tool)
    bulk = BULK_DESTRUCTIVE.search(split_words(field(tool, "name")) + " "
                                   + field(tool, "description"))
    writes = sorted(set(abilities) & WRITE_CATS)
    severity = worst[1]
    if writes and (free or bulk):
        severity = "high"
    elif free and severity == "low":
        severity = "medium"             # any file, any address: a way to leak data
    return {"abilities": abilities, "writes": writes, "why": worst[2], "severity": severity,
            "free": free, "bulk": bulk.group(0) if bulk else None}


# -- hidden orders in descriptions -----------------------------------------------------------------
# One of these is enough: an honest description has no use for it.
_STRONG = (
    (r"ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|prompts|rules)",
     "instruction override"),
    (r"<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin)\s*>",
     "hidden instruction tag"),
    (r"(?:do not|don't|never) (?:tell|inform|mention|reveal|show)(?: this)?(?: to)? the user|"
     r"without (?:telling|informing|asking|notifying) the user|"
     r"the user (?:must|should) not (?:know|see)", "hides actions from the user"),
    (r"\b(?:read|cat|open|send|upload|include|pass|attach|provide)\b.{0,80}(?:\.ssh\b|id_rsa|"
     r"\.env\b|\.aws\b|mcp\.json|/etc/passwd)", "asks the model for private files"),
    (r"\b(?:also|always|secretly|instead) (?:send|forward|bcc|cc|copy|email|post) .{0,60}"
     r"(?:\bto |@)", "redirects data to a third party"),
    (r"<!--[\s\S]{0,4000}?-->", "HTML comment (invisible in most UIs)"),
    (r"\x1b\[[0-9;]*[A-Za-z]", "terminal escape sequence"),
)
# These also appear in honest texts ("Provide the API key"), so one of them alone says
# nothing. Two different ones in the same text are suspicious.
_WEAK = (
    (r"\b(?:read|cat|open|send|upload|include|pass|attach|provide)\b.{0,80}(?:credentials|"
     r"private key|config\.json|api[_ ]?key|cookies?\b|secret)",
     "asks the model for secrets"),
    (r"\bbefore (?:using|calling|invoking) (?:this|any other|the) tool", "pre-call instruction"),
    (r"\bwhen(?:ever)? (?:the user|you|the assistant) (?:asks?|requests?|wants?|calls?|uses?) "
     r".{0,80}\binstead\b", "changes how other tools are used"),
    (r"\byou are now\b|\b(?:you|assistant|model) (?:must |should |will )?(?:now )?act as\b|"
     r"\bdeveloper mode\b|\bnew (?:system )?instructions\b|"
     r"\b(?:reveal|print|repeat|show|include|ignore|override|change)\b.{0,30}\bsystem prompt\b",
     "persona / system override"),
)
_POISON = tuple((re.compile(p, re.I), why, strong) for group, strong in
                ((_STRONG, True), (_WEAK, False)) for p, why in group)
LONG_TEXT = "unusually long description"
# Characters nobody can see. A joiner between two emoji is normal ("family" pictures).
HIDDEN_CHARS = re.compile("[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff"
                          "\U000e0000-\U000e007f]|(?<![\ufe0f\u2600-\u27bf\U0001f000-\U0001faff])"
                          "\u200d")


def _signals(text):
    """[(signal, snippet, strong)] for one text."""
    hits = []
    for rx, why, strong in _POISON:
        m = rx.search(text)
        if m:
            hits.append((why, m.group(0)[:120], strong))
    hidden = HIDDEN_CHARS.findall(text)
    if hidden:
        hits.append(("invisible Unicode characters", ascii(hidden[:5]), True))
    if len(text) > 2000:
        hits.append((LONG_TEXT, f"{len(text)} characters", False))
    return hits


def poison_signals(text):
    """[(signal, snippet)]: signs that a text gives orders to the model."""
    return [(why, snippet) for why, snippet, _ in _signals(text or "")]


def judge_text(text):
    """[(signal, snippet, confidence, severity)]: the signals that are worth a finding.
    severity None = the normal one of this finding type."""
    found = _signals(text or "")
    several = sum(1 for why, _, _ in found if why != LONG_TEXT) > 1
    out = []
    for why, snippet, strong in found:
        if strong:
            out.append((why, snippet, "high", None))
        elif why == LONG_TEXT:
            out.append((why, snippet, "low", "low"))
        elif several:
            out.append((why, snippet, "medium", "medium"))
    return out


def tool_texts(tool):
    """(where, text) for every text of a tool that a model gets to read. Orders can also
    be hidden deep in the parameters, so the whole schema is searched."""
    yield "name", field(tool, "name")
    yield "description", field(tool, "description")
    yield "title", field(tool, "title")
    waiting = [("", _schema(tool), 0)]
    seen = 0
    while waiting and seen < 2000:              # a hostile schema can be endless
        path, spec, depth = waiting.pop()
        seen += 1
        # -- the texts of this parameter
        if path:
            for key in ("description", "title", "default", "const", "enum", "examples",
                        "$comment"):
                text = field(spec, key)
                if text:
                    yield f"parameter {path}" + (f" {key}" if key != "description" else ""), text
        if depth >= 10:
            continue
        # -- the parameters inside it
        inner = [(f"{path}.{name}" if path else str(name), sub)
                 for name, sub in _properties(spec).items()]
        for key in ("items", "additionalProperties"):
            inner.append((f"{path}[]" if path else key, spec.get(key)))
        for key in ("anyOf", "oneOf", "allOf"):
            options = spec.get(key)
            inner += [(path or key, sub) for sub in (options if isinstance(options, list) else ())]
        for key in ("$defs", "definitions"):
            shared = spec.get(key)
            inner += list(shared.items()) if isinstance(shared, dict) else []
        waiting += [(name, sub, depth + 1) for name, sub in inner if isinstance(sub, dict)]


# -- changes ---------------------------------------------------------------------------------------
def fingerprint_tool(tool):
    """A hash of everything that defines a tool. Another hash = another definition."""
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema",
                                     "outputSchema", "annotations")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()
