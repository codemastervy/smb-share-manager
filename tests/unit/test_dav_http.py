"""The WebDAV web server drops clients that never finish their request headers."""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Iterator

import pytest
from cheroot import wsgi
from cheroot.server import HTTPConnection

from ssm.dav.http import DeadlineConnection, DeadlineRequest

THREADS = 4


class QuickRequest(DeadlineRequest):
    header_timeout = 0.5


class QuickConnection(DeadlineConnection):
    RequestHandlerClass = QuickRequest


def app(environ, start_response):
    size = 0
    while chunk := environ["wsgi.input"].read(65536):
        size += len(chunk)
    if environ["PATH_INFO"] == "/slow":
        time.sleep(0.9)
    body = str(size).encode()
    start_response("200 OK", [("Content-Length", str(len(body)))])
    return [body]


@contextlib.contextmanager
def serve(connection: type) -> Iterator[int]:
    server = wsgi.Server(("127.0.0.1", 0), app, numthreads=THREADS, max=THREADS, timeout=30)
    server.shutdown_timeout = 0.2
    server.ConnectionClass = connection
    server.prepare()
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    try:
        yield server.bind_addr[1]
    finally:
        server.stop()
        thread.join(5)


def dial(port: int, timeout: float = 3) -> socket.socket:
    return socket.create_connection(("127.0.0.1", port), timeout=timeout)


def ask(port: int, path: str = "/", timeout: float = 3) -> bytes:
    with dial(port, timeout) as s:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        answer = b""
        while chunk := s.recv(4096):
            answer += chunk
        return answer


def drip(port: int, stop: threading.Event) -> list[socket.socket]:
    """Occupies every worker, sending a byte now and then."""
    stalled = [dial(port) for _ in range(THREADS)]
    for s in stalled:
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: ")

    def run() -> None:
        while not stop.wait(0.1):
            for s in stalled:
                with contextlib.suppress(OSError):  # already dropped
                    s.sendall(b"a")

    threading.Thread(target=run, daemon=True).start()
    return stalled


def test_dripping_clients_are_dropped_and_others_get_in():
    stop = threading.Event()
    with serve(QuickConnection) as port:
        stalled = drip(port, stop)
        try:
            assert b"200 OK" in ask(port)
        finally:
            stop.set()
            for s in stalled:
                s.close()


def test_the_stock_server_would_be_blocked():
    """Shows that the test above tests something."""
    stop = threading.Event()
    with serve(HTTPConnection) as port:
        stalled = drip(port, stop)
        try:
            with pytest.raises(TimeoutError):
                ask(port, timeout=1.5)
        finally:
            stop.set()
            for s in stalled:
                s.close()


def test_slow_uploads_and_slow_answers_are_left_alone():
    with serve(QuickConnection) as port:
        with dial(port) as s:
            s.sendall(b"PUT /a HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n")
            for _ in range(9):
                time.sleep(0.1)
                s.sendall(b"a")
            answer = b""
            while not answer.endswith(b"\r\n\r\n9"):
                chunk = s.recv(4096)
                assert chunk, answer
                answer += chunk
        assert b"200 OK" in ask(port, "/slow")


def read_answer(s: socket.socket) -> bytes:
    answer = b""
    while not answer.endswith(b"\r\n\r\n0"):
        chunk = s.recv(4096)
        assert chunk, answer
        answer += chunk
    return answer


def test_a_kept_connection_serves_again_after_a_pause():
    request = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    with serve(QuickConnection) as port, dial(port) as s:
        s.sendall(request)
        assert b"200 OK" in read_answer(s)
        time.sleep(0.8)
        s.sendall(request)
        assert b"200 OK" in read_answer(s)


def test_the_service_uses_it():
    import inspect

    from ssm.dav import main

    assert "server.ConnectionClass = DeadlineConnection" in inspect.getsource(main.main)
