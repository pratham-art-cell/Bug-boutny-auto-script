"""Log in once, send every payload of a word list to one form, and show the answers that
differ most from a normal one.

    python scanner.py --authorized

This is the small, older script of the project. It does not decide whether an answer proves
a hole: that is the job of mini_scanner.py. Use it to look at one form by hand.

Settings in the .env file (never commit that file):

    LOGIN_URL, LOGIN_USER, LOGIN_PASS    the login form
    LOGIN_FIELDS     names of its two fields          (default: username,password)
    TARGET           the address that gets the payloads
    TARGET_BODY      the form body, FUZZ marks the payload      (default: some_field=FUZZ)
    WORDLIST         one payload per line             (default: payloads.txt)
    CONCURRENCY      requests at the same time        (default: 20)

The results go to results.csv, which is git-ignored.
"""

# What happens, from top to bottom:
#
#   read_settings()   the values from .env; a missing one ends the script with its name
#   login()           one login, the session cookie stays in the client
#   get_baseline()    how does a harmless answer look?
#   run_all()         a few workers send the payloads and write one CSV line each
#   main()            all of the above, then the summary on the screen
#
# This is a standalone network program. It does not have the safety controls of the main
# package (request budget, speed limit, block detection, do-not-touch pages).
import argparse
import asyncio
import csv
import heapq
import os
import sys
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import httpx
from dotenv import load_dotenv

from bbscan.htmlparse import parse_page

MARKER = "FUZZ"
RESULTS = "results.csv"
TOP = 10                                # answers listed in the summary


# -- settings ----------------------------------------------------------------------------
def read_settings():
    """The settings from .env and the environment. Ends the script when one is missing."""
    load_dotenv()

    def value(name, default=""):
        """A line without a value ("CONCURRENCY=") counts as not set."""
        return (os.getenv(name) or "").strip() or default

    s = SimpleNamespace(
        login_url=value("LOGIN_URL"), user=value("LOGIN_USER"), password=value("LOGIN_PASS"),
        target=value("TARGET"), wordlist=value("WORDLIST", "payloads.txt"))
    # -- everything that has no sensible default
    missing = [name for name, v in (("LOGIN_URL", s.login_url), ("LOGIN_USER", s.user),
                                    ("LOGIN_PASS", s.password), ("TARGET", s.target)) if not v]
    if missing:
        raise SystemExit(f"Set {', '.join(missing)} in the .env file (see the top of this file).")
    # -- the form fields
    fields = [f.strip() for f in value("LOGIN_FIELDS", "username,password").split(",")]
    if len(fields) != 2 or not all(fields):
        raise SystemExit("LOGIN_FIELDS needs two names, for example: LOGIN_FIELDS=email,password")
    s.user_field, s.password_field = fields
    s.body = parse_qsl(value("TARGET_BODY", f"some_field={MARKER}"), keep_blank_values=True)
    if not any(MARKER in v for _, v in s.body):
        raise SystemExit(f"TARGET_BODY needs {MARKER} at the place of the payload, for example: "
                         f"TARGET_BODY=page=1&comment={MARKER}")
    # -- numbers
    workers = value("CONCURRENCY", "20")
    if not workers.isdigit() or not 1 <= int(workers) <= 100:
        raise SystemExit("CONCURRENCY must be a number from 1 to 100.")
    s.workers = int(workers)
    return s


def read_payloads(path):
    """The word list without empty lines. Lines that start with "## " are comments. Spaces
    at the ends of a line belong to the payload."""
    try:
        with open(path, encoding="utf-8-sig") as fh:
            lines = [line.rstrip("\r\n") for line in fh]
    except (OSError, UnicodeDecodeError) as exc:
        raise SystemExit(f"Cannot read the word list {path}: {exc}") from None
    return [line for line in lines if line.strip() and not line.startswith("## ")]


# -- requests ----------------------------------------------------------------------------
async def login(client, s):
    """Log in like a browser: open the page, keep its hidden fields (CSRF token), send it."""
    page = await client.get(s.login_url, follow_redirects=True)
    form = next((f for f in parse_page(str(page.url), page.text).forms if f.has_password), None)
    data = dict(form.items()) if form else {}
    data.update({s.user_field: s.user, s.password_field: s.password})
    url = form.action if form else s.login_url
    # -- the password only goes to the site it belongs to
    if urlsplit(url).netloc != urlsplit(s.login_url).netloc:
        raise SystemExit(f"The login form sends the password to another host "
                         f"({urlsplit(url).netloc}). Set LOGIN_URL to that page if this is right.")
    r = await client.post(url, data=data)
    if r.status_code >= 400:
        raise SystemExit(f"Login failed: HTTP {r.status_code} - check LOGIN_URL and LOGIN_FIELDS.")
    # -- a wrong password often gets "200 OK" and the same form again
    if r.status_code == 200 and any(f.has_password and s.user_field in f.fields
                                    for f in parse_page(url, r.text).forms):
        raise SystemExit("Login failed: the login form came back - check LOGIN_USER, LOGIN_PASS "
                         "and LOGIN_FIELDS.")
    # Names only: the value of a session cookie is as good as the password.
    print(f"Logged in. Cookies: {', '.join(sorted({c.name for c in client.cookies.jar})) or 'none'}")


async def send(client, s, payload):
    """Send the form with one payload. Returns (status, length of the answer, seconds)."""
    data = {name: value.replace(MARKER, payload) for name, value in s.body}
    r = await client.post(s.target, data=data)
    return r.status_code, len(r.text), r.elapsed.total_seconds()


async def get_baseline(client, s):
    """Three harmless requests: what is a normal answer, and how much does it change by
    itself? Returns (status, length, natural difference)."""
    answers = [await send(client, s, f"baseline{i}") for i in range(3)]
    lengths = sorted(length for _, length, _ in answers)
    return answers[0][0], lengths[1], lengths[2] - lengths[0]


async def run_all(client, s, payloads, normal_length, on_result):
    """Send all payloads with a few workers. Each answer goes to on_result() at once, so a
    long word list does not fill the memory."""
    waiting = iter(payloads)

    async def worker():
        for payload in waiting:         # shared by all workers: each line is taken once
            try:
                status, length, seconds = await send(client, s, payload)
                on_result((payload, status, length, abs(length - normal_length), seconds))
            except httpx.HTTPError as exc:
                on_result((payload, "ERR", type(exc).__name__, None, None))

    await asyncio.gather(*(worker() for _ in range(s.workers)))


# -- the script --------------------------------------------------------------------------
async def main():
    """Read the settings, send everything, write results.csv and print a summary."""
    s = read_settings()
    payloads = read_payloads(s.wordlist)
    count = errors = 0
    top, other_status = [], []          # the biggest differences; answers with another status

    limits = httpx.Limits(max_connections=s.workers)
    async with httpx.AsyncClient(timeout=10, limits=limits) as client:
        try:
            await login(client, s)
            normal_status, normal_length, noise = await get_baseline(client, s)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise SystemExit(f"No connection: {type(exc).__name__}: {exc}") from None
        print(f"Normal answer: status {normal_status}, {normal_length} characters "
              f"(changes by {noise} on its own)")

        with open(RESULTS, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["payload", "status", "length", "length_delta", "time"])

            def on_result(row):
                """Write one line and remember it if it is unusual."""
                nonlocal count, errors
                writer.writerow(row)
                count += 1
                _, status, _, delta, _ = row
                if status == "ERR":
                    errors += 1
                    return
                if status != normal_status and len(other_status) < 200:
                    other_status.append(row)
                if delta > noise:       # smaller differences are the page's own changes
                    heapq.heappush(top, (delta, count, row))
                    if len(top) > TOP:
                        heapq.heappop(top)

            await run_all(client, s, payloads, normal_length, on_result)

    # -- summary
    print(f"\n{count} payloads sent, {errors} without an answer. All results: {RESULTS}")
    print("\nBiggest differences in length:" if top else "\nNo answer had an unusual length.")
    for _, _, row in sorted(top, reverse=True):
        print("  ", row)
    if other_status:
        print(f"\nAnswers with another status than {normal_status}:")
        for row in other_status:
            print("  ", row)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Send a word list to one form after a login. The "
                                             "settings come from the .env file.")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm that you are allowed to test the TARGET of your .env file")
    if not ap.parse_args().authorized:
        ap.error("this sends attack payloads to your TARGET: add --authorized to confirm that "
                 "you are allowed to test it")
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit("\nStopped. The results so far are in " + RESULTS)
