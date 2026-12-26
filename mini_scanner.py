"""mini_scanner 7 - detection-first web, API and AI-agent security scanner.

Authorized / in-scope testing only. Findings are candidates: confirm each by
hand before acting on it or reporting it.

The engine lives in the ``bbscan`` package; this file is the entry point so
existing commands keep working:

  python mini_scanner.py https://app.example/ --authorized
  python mini_scanner.py --evaluate findings.json --benchmark labels.json

Run ``python mini_scanner.py --help`` for every option and README.md for a
guided tour (safety controls, login methods, API / traffic import, out-of-band
checks, templates, plugins, reports, CI, MCP and agent testing).
"""

# This short wrapper keeps the original command name working. For local file commands,
# start with offline() in bbscan/cli.py.
import sys

from bbscan.cli import main
from bbscan.kb import DETECTABLE

__all__ = ["main", "DETECTABLE"]   # DETECTABLE kept for code that imported it from here

if __name__ == "__main__":
    sys.exit(main())
