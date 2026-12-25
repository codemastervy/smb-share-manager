"""The WebDAV web server's connection: a time limit on receiving the request headers.

cheroot's own timeout restarts with every byte, so a client sending one byte a minute could
hold a worker thread for good, and a few dozen of them could keep everyone else out. The
limit covers the headers only: uploads and downloads may take as long as they need.
"""

from __future__ import annotations

import contextlib
import socket
import threading
from typing import Any

from cheroot.server import HTTPConnection, HTTPRequest

HEADER_TIMEOUT = 15.0


class DeadlineRequest(HTTPRequest):
    header_timeout = HEADER_TIMEOUT

    def parse_request(self) -> None:
        timer = threading.Timer(self.header_timeout, self._hang_up)
        timer.daemon = True
        timer.start()
        try:
            super().parse_request()
        finally:
            timer.cancel()

    def _hang_up(self) -> None:
        """Ends the read the worker is waiting in; it then answers 400 or closes."""
        conn: Any = self.conn
        with contextlib.suppress(OSError):
            conn.socket.shutdown(socket.SHUT_RD)


class DeadlineConnection(HTTPConnection):
    RequestHandlerClass = DeadlineRequest
