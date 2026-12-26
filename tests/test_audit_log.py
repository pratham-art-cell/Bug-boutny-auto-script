"""The request log is the audit trail of everything sent: entries must reach
the file promptly even while the scan is still running."""

import gzip
import json
import tempfile
import time
import unittest
from pathlib import Path

from bbscan.http import RequestLog


# The test reads a file twice, first while it is open and then after close.
# A compressed file gets its final checksum only when the writer closes it.
def lines(path):
    if str(path).endswith(".gz"):
        try:
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                return [json.loads(x) for x in fh.read().splitlines() if x]
        except EOFError:        # a live gzip stream has no footer yet
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                out = []
                try:
                    for x in fh:
                        out.append(json.loads(x))
                except EOFError:
                    pass
                return out
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


class RequestLogDurability(unittest.TestCase):
    def check(self, name):
        # Reading and writing a log needs only a temporary folder. Importing the
        # integration helpers would also load the test server into this process.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / name
        log = RequestLog(path)
        self.addCleanup(log.close)
        log.write({"method": "GET", "url": "http://a.test/first"})
        self.assertEqual(len(lines(path)), 1, "an isolated entry is flushed at once")
        for i in range(200):                                     # a burst
            log.write({"method": "GET", "url": f"http://a.test/{i}"})
        time.sleep(RequestLog.FLUSH_WINDOW + 0.25)
        got = lines(path)
        self.assertEqual(len(got), 201, "a burst reaches the file within the window")
        self.assertEqual([r["seq"] for r in got], list(range(1, 202)))
        log.close()
        self.assertEqual(len(lines(path)), 201)

    def test_plain_log(self):
        """The log as a text file."""
        self.check("requests.jsonl")

    def test_gzip_log(self):
        """The compressed log."""
        self.check("requests.jsonl.gz")


if __name__ == "__main__":
    unittest.main()
