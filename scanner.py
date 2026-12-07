import asyncio
import csv
import os
import httpx
from dotenv import load_dotenv
import openai

load_dotenv()  # <-- this line was missing, this is the critical fix

LOGIN_URL = os.getenv("LOGIN_URL")
LOGIN_USER = os.getenv("LOGIN_USER")
LOGIN_PASS = os.getenv("LOGIN_PASS")
TARGET = os.getenv("TARGET")
WORDLIST = os.getenv("WORDLIST", "payloads.txt")
CONCURRENCY = int(os.getenv("CONCURRENCY", 20))
PAYLOAD_MARKER = "FUZZ"

if not all([LOGIN_URL, LOGIN_USER, LOGIN_PASS, TARGET]):
    raise ValueError("One or more variables failed to load from .env — check your .env file exists and has real values")

async def login(client):
    """Logs in once, returns the authenticated client's cookies.
    Adjust field names/response check for your actual target."""
    r = await client.post(LOGIN_URL, data={"username": LOGIN_USER, "password": LOGIN_PASS})
    if r.status_code not in (200, 302):
        raise RuntimeError(f"Login failed: {r.status_code} — check credentials/field names")
    # some apps need a CSRF token read from the login page BEFORE this POST — verify
    # yours manually in Burp first (view page source / Repeater) before scripting it.
    print(f"Logged in. Session cookies: {dict(client.cookies)}")


async def send_one(client, sem, payload, results, baseline_length):
    async with sem:
        data = {"some_field": payload}  # adapt to your actual request body/params
        try:
            r = await client.post(TARGET, data=data, timeout=10)
            length = len(r.text)
            # flag anything that deviates from the "normal" response, not just long ones
            length_delta = abs(length - baseline_length)
            results.append((payload, r.status_code, length, length_delta, r.elapsed.total_seconds()))
        except Exception as e:
            results.append((payload, "ERR", str(e), None, None))


async def get_baseline(client):
    """Send one harmless request first to know what a 'normal' response looks like."""
    r = await client.post(TARGET, data={"some_field": "baseline_test_value"}, timeout=10)
    return len(r.text), r.status_code


async def main():
    with open(WORDLIST) as f:
        payloads = [line.strip() for line in f if line.strip()]

    sem = asyncio.Semaphore(CONCURRENCY)
    results = []

    async with httpx.AsyncClient() as client:
        await login(client)  # session cookie now stored in client.cookies automatically

        baseline_length, baseline_status = await get_baseline(client)
        print(f"Baseline: status={baseline_status}, length={baseline_length}")

        tasks = [send_one(client, sem, p, results, baseline_length) for p in payloads]
        await asyncio.gather(*tasks)

    with open("results.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["payload", "status", "length", "length_delta", "time"])
        writer.writerows(results)

    # anomalies: sort by how far the response deviates from baseline, not raw length
    valid = [r for r in results if isinstance(r[3], int)]
    print("\nTop anomalies (biggest deviation from baseline):")
    for row in sorted(valid, key=lambda x: x[3], reverse=True)[:10]:
        print(row)

    # also flag any status code that differs from the baseline — often more telling than length
    print(f"\nRequests with a DIFFERENT status than baseline ({baseline_status}):")
    for row in results:
        if row[1] != baseline_status and row[1] != "ERR":
            print(row)


asyncio.run(main())