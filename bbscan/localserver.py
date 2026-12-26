"""The small web server behind the callback listener (oast.py) and the bait server
(honeypot.py). Python's own server, with three habits changed."""

import os
import sys
from http.server import ThreadingHTTPServer


class LocalServer(ThreadingHTTPServer):
    """One thread for each connection; the threads end together with the program."""
    daemon_threads = True

    # On Windows this option means "share the port with another program". The callbacks of
    # one scan would then arrive at the other. Elsewhere it only allows a quick restart.
    allow_reuse_address = os.name != "nt"

    # Many connections can arrive at the same moment (the default is 5).
    request_queue_size = 64

    def handle_error(self, request, client_address):
        """A visitor who hangs up early is normal. Anything else is a bug worth seeing."""
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)
