"""bbscan - detection-first web, API and AI-agent security scanner.

Authorized testing only. ``mini_scanner.py`` is the command-line entry point;
this package holds the engine so that each part can be tested on its own.
"""

# Importing the package only defines shared values. Starting a command is the entry
# point's job.
__version__ = "7.0.0"
USER_AGENT = f"mini-scanner/{__version__} (authorized testing only)"
