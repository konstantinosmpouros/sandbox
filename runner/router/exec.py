"""``POST /v1/exec`` and ``POST /v1/exec/stream`` — thin: validate, call
``utils.exec_service`` / ``utils.exec_stream``, map errors to HTTP."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse

from core.security import require_internal_caller
from schema import ExecRequest, ExecResponse
from utils.exec_service import RunnerBusy, TimeoutTooLong, execute
from utils.exec_stream import open_exec_stream
from utils.runner import DaemonUnavailable
from utils.workspace import InputTooLarge, InvalidFiles

router = APIRouter(prefix="/v1", tags=["exec"], dependencies=[Depends(require_internal_caller)])


@router.post("/exec", response_model=ExecResponse)
async def exec_command(body: ExecRequest) -> ExecResponse:
    """Run one command in a fresh gVisor box over the files sent with it.

    A command that fails or is killed is still 200 — the body says so. 4xx is
    for bad requests only; 503 when no box can be started at all.
    """
    try:
        return await execute(body)
    except (TimeoutTooLong, InvalidFiles, InputTooLarge, RunnerBusy, DaemonUnavailable) as exc:
        raise _http_error(exc) from exc


@router.post("/exec/stream")
async def exec_command_stream(body: ExecRequest) -> StreamingResponse:
    """The same call with its output live: NDJSON ``{"stream", "data"}`` lines
    as the box writes, then one ``{"result": …}`` line (the ``/v1/exec``
    body). A refusal is the same status as ``/v1/exec``, before any line."""
    try:
        lines = await open_exec_stream(body)
    except (TimeoutTooLong, InvalidFiles, InputTooLarge, RunnerBusy, DaemonUnavailable) as exc:
        raise _http_error(exc) from exc
    return StreamingResponse(lines, media_type="application/x-ndjson", headers={"Cache-Control": "no-store"})


def _http_error(exc: Exception) -> HTTPException:
    """The status a refused call answers with, on either endpoint."""
    if isinstance(exc, TimeoutTooLong):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "timeout_seconds exceeds the server maximum.")
    if isinstance(exc, InvalidFiles):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "files could not be placed (bad base64 or clashing paths).")
    if isinstance(exc, InputTooLarge):
        return HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "files exceed the server input limit.")
    if isinstance(exc, RunnerBusy):
        return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "The sandbox runner is busy; try again.")
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "The sandbox is unavailable.")
