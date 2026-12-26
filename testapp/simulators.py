"""Harmless stand-ins for the dangerous half of the test applications.

The vulnerable pages need something that behaves like a real shell or a real
database server when a payload arrives, without running anything. These
simulators read the injected text by the same rules (quotes, comments,
separators) and tell what a real one would have done:

* shell_pipelines() / run_shell() - which commands would a POSIX shell start?
* sql_delay()                     - how long would a database engine wait?

Nothing here starts a process or opens a database. The only real effects are
time.sleep() and, for the out-of-band tests, HTTP requests to this computer.

QuietServer is the web server of all test applications.
"""

# Test code only: it is used by vulnapp.py and hardapp.py on 127.0.0.1.
import re
import sys
import time
from http.server import ThreadingHTTPServer

MAX_SLEEP = 10          # seconds; a payload can never block a test for longer


class QuietServer(ThreadingHTTPServer):
    """A web server that takes many connections at once and does not print a traceback when
    the scanner hangs up early (it does so whenever a scan is stopped)."""
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        """A scanner that hangs up early is no error; anything else is shown."""
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


# -- shell -------------------------------------------------------------------------
def shell_pipelines(line):
    """The commands a POSIX shell runs for `line`, or None for a syntax error.

    Returns a list of pipelines that run one after the other; each is a list
    of commands (word lists) that run at the same time. Commands inside $( )
    or backticks become pipelines of their own, because they run first.
    """
    pipelines, pipeline, words = [], [], []
    word = None                         # None = between words
    i, n = 0, len(line)

    def substitution(start, closer):
        """$( ... ) or ` ... `: run the inner text, return where it ends."""
        depth, k = 1, start
        while k < n:
            if closer == ")" and line[k] == "(":
                depth += 1
            elif line[k] == closer:
                depth -= 1
                if depth == 0:
                    inner = shell_pipelines(line[start:k])
                    if inner is None:
                        return None
                    pipelines.extend(inner)
                    return k + 1
            k += 1
        return None                     # never closed

    def end_word():
        """A space or an operator ends the current word."""
        nonlocal word
        if word is not None:
            words.append(word)
            word = None

    def end_command(also_pipeline):
        """| ends a command; ; and && end the whole pipeline."""
        nonlocal words, pipeline
        end_word()
        if words:
            pipeline.append(words)
            words = []
        if also_pipeline and pipeline:
            pipelines.append(pipeline)
            pipeline = []

    while i < n:
        c = line[i]
        if c == "\\" and i + 1 < n:                 # the next character is ordinary
            word = (word or "") + line[i + 1]
            i += 2
        elif c == "'":                              # nothing is special until the next '
            end = line.find("'", i + 1)
            if end == -1:
                return None
            word = (word or "") + line[i + 1:end]
            i = end + 1
        elif c == '"':                              # only $( ), ` ` and \ are special
            word, i = word or "", i + 1
            while True:
                if i >= n:
                    return None
                if line[i] == '"':
                    i += 1
                    break
                if line[i] == "\\" and i + 1 < n:
                    word += line[i + 1]
                    i += 2
                elif line.startswith("$(", i) or line[i] == "`":
                    step = 1 if line[i] == "`" else 2
                    end = substitution(i + step, "`" if step == 1 else ")")
                    if end is None:
                        return None
                    i = end
                else:
                    word += line[i]
                    i += 1
        elif line.startswith("$(", i) or c == "`":
            step = 1 if c == "`" else 2
            end = substitution(i + step, "`" if step == 1 else ")")
            if end is None:
                return None
            word, i = word or "", end
        elif c == "#" and word is None:             # comment until the end of the line
            end = line.find("\n", i)
            i = n if end == -1 else end
        elif c in " \t":
            end_word()
            i += 1
        elif c in ";&\n":
            end_command(True)
            i += 1
        elif c == "|":
            end_command(line.startswith("||", i))
            i += 2 if line.startswith("||", i) else 1
        else:
            word = (word or "") + c
            i += 1
    end_command(True)
    return pipelines


def run_shell(line, fetch=None):
    """Do what the injected commands would do: `sleep` really waits, and
    curl / wget / nslookup call `fetch(url)` when one is given."""
    for pipeline in shell_pipelines(line) or ():
        wait = 0.0
        for words in pipeline:
            name, args = words[0], [w for w in words[1:] if not w.startswith("-")]
            if name == "sleep" and args and re.fullmatch(r"\d+(\.\d+)?", args[0]):
                wait = max(wait, float(args[0]))    # commands of a pipeline overlap
            elif name in ("curl", "wget") and args and fetch:
                fetch(args[-1])
            elif name == "nslookup" and args and fetch:
                fetch(f"http://{args[0]}/")
        if wait:
            time.sleep(min(wait, MAX_SLEEP))


# -- database -------------------------------------------------------------------------
_SQL_TEXT = re.compile(r"'(?:[^']|'')*'|/\*.*?\*/|--[^\n]*", re.S)
_ENGINES = {
    # engine -> the function that waits, as each server writes it
    "mysql": re.compile(r"\bsleep\s*\(\s*(\d+)\s*\)", re.I),
    "postgresql": re.compile(r"\bpg_sleep\s*\(\s*(\d+)\s*\)", re.I),
    "mssql": re.compile(r"\bset\s+@(\w+)\s*=\s*(0x[0-9a-f]+)\s*;?\s*waitfor\s+delay\s+@\1\b", re.I),
    "oracle": re.compile(r"\bdbms_pipe\.receive_message\s*\([^,()]*(?:\([^()]*\))?[^,()]*,\s*(\d+)\s*\)",
                         re.I),
}


def sql_code(query, engine):
    """The query without its strings and comments, i.e. what is executed.
    None when a string or a comment is never closed (a syntax error)."""
    if engine == "mysql":                           # MySQL also has "..." strings
        rx = re.compile(_SQL_TEXT.pattern + r"|\"(?:[^\"\\]|\\.|\"\")*\"|#[^\n]*", re.S)
    else:
        rx = _SQL_TEXT
    code = rx.sub(" ", query)
    return None if re.search(r"'|/\*" + ("|\"" if engine == "mysql" else ""), code) else code


def sql_delay(query, engine):
    """Wait as long as the engine would for this query. Returns the seconds
    (0 = no delay) or None for a syntax error, for which nothing runs."""
    code = sql_code(query, engine)
    if code is None:
        return None
    total = 0
    for m in _ENGINES[engine].finditer(code):
        if engine == "mssql":                       # 0x303a303a33 is the text 0:0:3
            hours, minutes, seconds = bytes.fromhex(m.group(2)[2:]).decode().split(":")
            total += int(hours) * 3600 + int(minutes) * 60 + int(seconds)
        else:
            total += int(m.group(1))
    if total:
        time.sleep(min(total, MAX_SLEEP))
    return total
