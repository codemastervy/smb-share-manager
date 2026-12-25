"""The portal's web server drops clients that never finish their request headers."""

from __future__ import annotations

import asyncio
import contextlib

import uvicorn

from ssm.portal.http import DeadlineH11Protocol


class Quick(DeadlineH11Protocol):
    header_timeout = 0.4


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    size = 0
    while True:
        message = await receive()
        size += len(message.get("body", b""))
        if not message.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": []})
    if scope["path"] == "/slow":
        await asyncio.sleep(0.9)
    await send({"type": "http.response.body", "body": str(size).encode()})


def serve(test, http=Quick):
    async def run():
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            http=http,
            limit_concurrency=8,
            lifespan="off",
            log_level="error",
        )
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        while not server.started:
            await asyncio.sleep(0.01)
        try:
            await test(server.servers[0].sockets[0].getsockname()[1])
        finally:
            server.should_exit = True
            await task

    asyncio.run(asyncio.wait_for(run(), 20))


async def ask(port, request=b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    answer = await reader.read()
    writer.close()
    return answer


def test_stalled_clients_are_dropped_and_others_get_in():
    async def check(port):
        stalled = [await asyncio.open_connection("127.0.0.1", port) for _ in range(20)]
        for _, writer in stalled[:10]:
            writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: ")
        await asyncio.sleep(0.1)
        assert b" 503 " in await ask(port)
        for _ in range(8):  # dripping bytes doesn't buy more time
            for _, writer in stalled[:10]:
                with contextlib.suppress(ConnectionError):  # already dropped
                    writer.write(b"a")
            await asyncio.sleep(0.1)
        assert b" 200 " in await ask(port)
        for reader, writer in stalled:
            with contextlib.suppress(ConnectionError):
                assert await reader.read() == b""
            writer.close()

    serve(check)


def test_slow_upload_and_slow_answer_are_left_alone():
    async def check(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\n")
        for _ in range(6):
            await asyncio.sleep(0.2)
            writer.write(b"x")
        assert (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
        assert b"6" in await reader.readuntil(b"0\r\n\r\n")
        # the same connection serves another request, whose answer takes longer than the deadline
        writer.write(b"GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert b" 200 " in await reader.read()
        writer.close()

    serve(check)


def test_second_request_has_the_deadline_too():
    async def check(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        await reader.readuntil(b"0\r\n\r\n")
        writer.write(b"GET / HTTP/1.1\r\nHos")
        assert await asyncio.wait_for(reader.read(), 2) == b""
        writer.close()

    serve(check)
