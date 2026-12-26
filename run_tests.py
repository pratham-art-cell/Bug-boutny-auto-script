"""Run all tests, several parts at the same time. Shows one line for each part, and the details
of everything that failed.

  python run_tests.py                all tests (about a minute with 4 processors)
  python run_tests.py quick          without the tests that scan a whole site or start a browser
  python run_tests.py auth reports   only the test files whose name contains one of these words

The same tests one after the other: python -m unittest discover -v
"""

# Each part is a Python process of its own, so the parts cannot disturb each other. A part is
# one test file. Files with whole scans are divided once more, by class, because a single scan
# can take longer than ten of the other files together.
import argparse
import importlib
import os
import re
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Files with whole scans, browsers or other programs. The longest are named first: they start
# first, so that at the end nobody waits for one long part.
SLOW = ["test_browser_e2e", "test_detect_hard", "test_detect_authenticated", "test_safety_e2e",
        "test_scan_control", "test_detect_anonymous", "test_imports", "test_ai_e2e",
        "test_small_scripts"]


def test_files():
    """The names of all test files, as Python writes them: test_safety, tests.test_auth, ..."""
    names = [p.stem for p in sorted(HERE.glob("test_*.py"))]
    names += [f"tests.{p.stem}" for p in sorted((HERE / "tests").glob("test_*.py"))]
    return names


def short(name):
    """tests.test_auth -> test_auth"""
    return name.rpartition(".")[2]


def single_tests(suite):
    """Every test in a suite. A suite can contain other suites."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from single_tests(item)
        else:
            yield item


def classes_of(name):
    """The test classes of a file, each as "file.Class". Just the file when it cannot be loaded:
    its own process then shows the reason."""
    try:
        suite = unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name))
    except (Exception, unittest.SkipTest):
        return [name]
    found = [f"{name}.{type(test).__name__}" for test in single_tests(suite)]
    return list(dict.fromkeys(found)) or [name]         # each class once, in their order


def choose(words):
    """The parts to run, the longest first."""
    quick = words == ["quick"]
    parts = []
    for name in test_files():
        if quick and short(name) in SLOW:
            continue
        if words and not quick and not any(w.lower() in name.lower() for w in words):
            continue
        parts += classes_of(name) if short(name) in SLOW else [name]

    def place(part):
        """Position in SLOW; all other files come after them."""
        return next((i for i, slow in enumerate(SLOW) if slow in part), len(SLOW))
    return sorted(parts, key=place)


def run(part):
    """Run one part. Returns (name, did it work, number of tests, skipped tests, seconds, text)."""
    start = time.monotonic()
    done = subprocess.run([sys.executable, "-m", "unittest", part], cwd=HERE, text=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    text = done.stdout
    # the last lines look like: "Ran 12 tests in 3.1s" and "OK (skipped=2)"
    ran = re.search(r"^Ran (\d+) test", text, re.M)
    skipped = re.search(r"\bskipped=(\d+)", text)
    # exit code 5: every test was skipped (Python 3.12 and later)
    return (part, done.returncode in (0, 5), int(ran.group(1)) if ran else 0,
            int(skipped.group(1)) if skipped else 0, time.monotonic() - start, text)


def main():
    """Returns the exit code: 0 when all tests passed, 1 when one failed, 2 for a wrong word."""
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("words", nargs="*", metavar="WORD",
                    help='"quick", or parts of the names of test files')
    # The tests wait more than they calculate, so a few more parts than processors are fine.
    ap.add_argument("--jobs", type=int, default=min(6, (os.cpu_count() or 2) + 2),
                    help="parts at the same time (default: %(default)s)")
    a = ap.parse_args()
    parts = choose(a.words)
    if not parts:
        print(f"No test file has {' or '.join(a.words)} in its name. There are: "
              f"{', '.join(map(short, test_files()))}")
        return 2

    # -- run the parts, print each result as soon as it is there
    start, tests, skipped, failed = time.monotonic(), 0, 0, []
    with ThreadPoolExecutor(max(1, a.jobs)) as pool:
        for job in as_completed([pool.submit(run, part) for part in parts]):
            part, ok, count, left_out, seconds, text = job.result()
            tests, skipped = tests + count, skipped + left_out
            print(f"{'ok  ' if ok else 'FAIL'} {part.removeprefix('tests.'):55s} {count:4d} tests"
                  f" {seconds:6.1f}s" + (f"  ({left_out} skipped)" if left_out else ""), flush=True)
            if not ok:
                failed.append((part, text))

    # -- the details of the failed parts come last, where they are easy to find
    for part, text in failed:
        print(f"\n{'=' * 78}\n{part}\n{'=' * 78}\n{text}")
    print(f"\n{tests} tests in {time.monotonic() - start:.0f}s, "
          + (f"{skipped} skipped (a package is missing), " if skipped else "")
          + (f"{len(failed)} part(s) FAILED: {', '.join(p for p, _ in failed)}" if failed
             else "all passed"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
