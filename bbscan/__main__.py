"""Start file for `python -m bbscan`. It does the same as `python mini_scanner.py`."""

# The exit code of the scan is passed on to the shell, so scripts and pipelines can react to it
# (0 = fine, 1 = findings, 2 = wrong options, 3 = blocked, 4 = broken, 130 = interrupted).
import sys

from .cli import main

# Only start when this file is run. Importing it (by a test or an editor) does nothing.
if __name__ == "__main__":
    sys.exit(main())
