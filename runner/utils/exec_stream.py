"""``POST /v1/exec/stream`` — the same call as ``/v1/exec``, its output live.

The body is NDJSON, one object per line:

* ``{"stream": "stdout" | "stderr", "data": "<text>"}`` — a piece of output as
  the box writes it: within the same caps as the final streams, decoded and
  stripped of unsafe characters exactly like them (``StreamDecoder``);
* then exactly one last line: ``{"result": <the /v1/exec response>}`` — the
  same body, files included — or ``{"error": {"status": 503 | 500, "detail"}}``
  when the box could not be run after all.

Every refusal (timeout above the ceiling, bad files, too large, busy) happens
**before** the response starts (``open_exec_stream``), so it is the same HTTP
status as ``/v1/exec``; only a failure that comes after the call was admitted
is an ``error`` line. A client that goes away cancels the call, and the
runner's own ``finally`` removes the box — as when ``/v1/exec`` is dropped.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator

from core.logging import get_logger
from schema import ExecRequest
from utils.exec_service import execute
from utils.output import StreamDecoder
from utils.runner import DaemonUnavailable

logger = get_logger("sandbox_runner.exec_stream")

# Marks the end of the queue: the call is over (whatever its outcome).
_DONE = object()


def _line(payload: dict) -> bytes:
    return (json.dumps(payload, ensure_ascii=False) + "\n").encode()


async def open_exec_stream(request: ExecRequest) -> AsyncIterator[bytes]:
    """Start the call and wait until it is admitted; return its NDJSON lines.

    Raises the same typed errors as ``execute`` when the call is refused, so
    the router maps them to the same statuses. Output is bounded by the
    runner's caps, so the queue between the box and the client is too.
    """
    queue: asyncio.Queue = asyncio.Queue()
    admitted = asyncio.Event()

    async def run():
        try:
            return await execute(
                request, on_output=lambda stream, data: queue.put_nowait((stream, data)), on_admitted=admitted.set
            )
        finally:
            queue.put_nowait(_DONE)

    task = asyncio.ensure_future(run())
    gate = asyncio.ensure_future(admitted.wait())
    try:
        await asyncio.wait({task, gate}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        gate.cancel()
    if not admitted.is_set():
        # Refused before anything ran: raise its typed error for the router.
        await task
    return _lines(task, queue)


async def _lines(task: asyncio.Future, queue: asyncio.Queue) -> AsyncIterator[bytes]:
    """The output lines as they come, then the result (or error) line."""
    decoders = {"stdout": StreamDecoder(), "stderr": StreamDecoder()}
    try:
        while True:
            item = await queue.get()
            if item is _DONE:
                break
            stream, data = item
            text = decoders[stream].feed(data)
            if text:
                yield _line({"stream": stream, "data": text})
        for stream, decoder in decoders.items():
            tail = decoder.flush()
            if tail:
                yield _line({"stream": stream, "data": tail})
        try:
            result = task.result()
        except DaemonUnavailable:
            yield _line({"error": {"status": 503, "detail": "The sandbox is unavailable."}})
            return
        except Exception as exc:  # noqa: BLE001 — audited by execute(); the client gets a status, never the trace
            logger.error("sandbox_stream_failed", "A streamed exec call failed", error_type=exc.__class__.__name__)
            yield _line({"error": {"status": 500, "detail": "The sandbox failed."}})
            return
        yield _line({"result": result.model_dump()})
    finally:
        if not task.done():
            # The client went away mid-call: stop the box (its finally removes it).
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
