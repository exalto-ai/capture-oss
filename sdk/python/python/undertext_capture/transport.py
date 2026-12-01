"""``httpx2`` transports that capture every request they send.

Pass one to the ``http_client`` of an OpenAI (3.0 or later) or Anthropic (1.0
or later) client and use the client as usual. Both send requests with
``httpx2``; Anthropic's client refuses a client from the older ``httpx``
package::

    import httpx2
    from anthropic import Anthropic
    from undertext_capture import Client, Notary
    from undertext_capture.transport import CaptureTransport

    def keep(artifact):
        bucket.put_object(Key=f"{artifact.trace_id}.{artifact.extension}", Body=artifact.data)

    client = Client(Notary.undertext(api_key=UNDERTEXT_CAPTURE_API_KEY))
    http = httpx2.Client(transport=CaptureTransport(client, mode="witnessed", on_artifact=keep))
    anthropic = Anthropic(http_client=http)

``on_artifact`` receives each ``Artifact`` once its response body has been
read to the end. A provider error response is passed through but never
sealed. A response whose body is never read produces no artifact. Closing an SSE stream after its complete ``[DONE]``
event finishes collecting its artifact; closing earlier cancels it.

The provider has already answered by the time an artifact is ready, so a
failure to produce or keep one never fails the model call, which a client
would otherwise retry as a new, paid request. The optional
``on_attempt_complete`` callback receives the local outcome.

The client's read timeout bounds the wait for the response headers and for
each body chunk; when it passes, the transport raises ``httpx2.ReadTimeout``.

``capture_context`` ties each artifact to the call that made it: the fields
of the blocks a request is sent in arrive as ``artifact.context``::

    with capture_context(conversation_id=conversation.id):
        anthropic.messages.create(...)

``should_capture`` picks which requests to capture. A request it declines goes
to the provider through ``forward`` instead, unrecorded, as it would without
the SDK; by default ``forward`` is a plain ``httpx2.HTTPTransport``. The choice
is made before anything is sent: a request the transport tries to capture and
can't is never sent unrecorded.
"""

from __future__ import annotations

import inspect
import logging
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, AsyncIterator, Awaitable, Callable, Iterator, Literal, Optional, Union
from uuid import uuid4

import anyio
import httpx2

from ._native import Artifact, CaptureKey, CaptureTimeout, Client, Response

Mode = Literal["witnessed", "notarized"]
ShouldCapture = Callable[[httpx2.Request], bool]

__all__ = ["AttemptResult", "AsyncCaptureTransport", "CaptureTransport", "Mode", "ShouldCapture", "capture_context"]

_log = logging.getLogger("undertext_capture")

# Each in-flight call holds a worker thread while the native side waits. A
# limiter of its own keeps those calls from exhausting the thread pool that
# the rest of an async application shares.
_ASYNC_CALLS = 256


_context: ContextVar[Optional[dict[str, Any]]] = ContextVar("undertext_capture_context", default=None)


@contextmanager
def capture_context(**fields: Any) -> Iterator[None]:
    """Hands ``fields`` to ``on_artifact``, as ``artifact.context``, with the
    artifact of every request sent inside the block. Nested blocks merge, the
    inner one winning. The fields are read when a request is sent and stay in
    your process: they are never sent anywhere or written into the evidence.
    """
    token = _context.set({**(_context.get() or {}), **fields})
    try:
        yield
    finally:
        _context.reset(token)


Outcome = Literal[
    "artifact_accepted", "handler_error", "artifact_error", "provider_error", "transport_error", "cancelled"
]


@dataclass(frozen=True)
class AttemptResult:
    """Local observations for one HTTP attempt selected for capture."""

    attempt_id: str
    context: dict[str, Any]
    outcome: Outcome
    http_status: Optional[int]
    trace_id: Optional[str]
    artifact_kind: Optional[str]
    error: Optional[BaseException]


def _log_attempt(result: AttemptResult) -> None:
    if result.outcome in ("artifact_error", "handler_error"):
        _log.error("Undertext Capture attempt %s: %s", result.attempt_id, result.outcome)


class _Attempt:
    def __init__(self, callback: Callable[[AttemptResult], Any]) -> None:
        self.id = str(uuid4())
        self.context = dict(_context.get() or {})
        self.callback = callback
        self.response: Optional[Response] = None
        self.reported = False

    def _result(
        self, outcome: Outcome, error: Optional[BaseException], artifact_kind: Optional[str]
    ) -> Optional[AttemptResult]:
        if self.reported:
            return None
        self.reported = True
        return AttemptResult(
            attempt_id=self.id,
            context=self.context,
            outcome=outcome,
            http_status=self.response.status if self.response is not None else None,
            trace_id=self.response.trace_id if self.response is not None else None,
            artifact_kind=artifact_kind,
            error=error,
        )

    def report(
        self, outcome: Outcome, error: Optional[BaseException] = None, artifact_kind: Optional[str] = None
    ) -> None:
        result = self._result(outcome, error, artifact_kind)
        if result is not None:
            try:
                _require_sync_result(self.callback(result))
            except Exception:
                _log.error("Undertext Capture completion callback failed for attempt %s", self.id)

    async def report_async(
        self, outcome: Outcome, error: Optional[BaseException] = None, artifact_kind: Optional[str] = None
    ) -> None:
        result = self._result(outcome, error, artifact_kind)
        if result is not None:
            with anyio.CancelScope(shield=True):
                try:
                    pending = self.callback(result)
                    if inspect.isawaitable(pending):
                        await pending
                except Exception:
                    _log.error("Undertext Capture completion callback failed for attempt %s", self.id)


def _require_sync_result(value: Any) -> None:
    if inspect.isawaitable(value):
        if inspect.iscoroutine(value):
            value.close()
        raise TypeError("Use AsyncCaptureTransport for callbacks that return an awaitable")


def _checked(mode: str, key: Optional[CaptureKey]) -> None:
    if mode == "witnessed":
        if key is not None:
            raise ValueError("Witnessed capture produces a Sealed trace and takes no key")
    elif mode == "notarized":
        if key is None:
            raise ValueError("Notarized capture needs the CaptureKey that encrypts its .llmcapture")
    else:
        raise ValueError('mode must be "witnessed" or "notarized"')


def _read_timeout(request: httpx2.Request) -> Optional[float]:
    return request.extensions.get("timeout", {}).get("read")


def _send(
    client: Client,
    mode: str,
    key: Optional[CaptureKey],
    request: httpx2.Request,
    body: bytes,
    timeout: Optional[float],
) -> Response:
    headers = list(request.headers.raw)
    try:
        if mode == "witnessed":
            return client.witness(request.method, str(request.url), headers, body, timeout)
        return client.capture(request.method, str(request.url), headers, body, key, timeout)
    except CaptureTimeout as error:
        raise httpx2.ReadTimeout(str(error), request=request) from error


def _next_chunk(response: Response, request: httpx2.Request, timeout: Optional[float]) -> Optional[bytes]:
    try:
        return response.next_chunk(timeout)
    except CaptureTimeout as error:
        raise httpx2.ReadTimeout(str(error), request=request) from error


def _sealable(response: Response) -> bool:
    return 200 <= response.status < 300


class _SSECompletion:
    """Recognize a complete [DONE] SSE event without buffering model output."""

    def __init__(self, response: Response) -> None:
        self.done = False
        self._enabled = any(
            name.lower() == b"content-type" and value.split(b";", 1)[0].strip().lower() == b"text/event-stream"
            for name, value in response.headers
        )
        self._line = bytearray()
        self._overflow = False
        self._cr = False
        self._data_count = 0
        self._done_data = False

    def feed(self, chunk: bytes) -> None:
        if not self._enabled or self.done:
            return
        for byte in chunk:
            if byte == 10 and self._cr:
                self._cr = False
                continue
            self._cr = byte == 13
            if byte in (10, 13):
                line = bytes(self._line)
                if not line and not self._overflow:
                    self.done = self._data_count == 1 and self._done_data
                    self._data_count = 0
                    self._done_data = False
                elif line == b"data" or line.startswith(b"data:"):
                    self._data_count = min(2, self._data_count + 1)
                    self._done_data = not self._overflow and line in (b"data:[DONE]", b"data: [DONE]")
                self._line.clear()
                self._overflow = False
                if self.done:
                    return
            elif len(self._line) < 16:
                self._line.append(byte)
            else:
                self._overflow = True


class _Stream(httpx2.SyncByteStream):
    def __init__(
        self,
        response: Response,
        request: httpx2.Request,
        timeout: Optional[float],
        attempt: _Attempt,
        on_artifact: Callable[[Artifact], Any],
    ) -> None:
        self._response = response
        self._request = request
        self._timeout = timeout
        self._attempt = attempt
        self._on_artifact = on_artifact
        self._completion = _SSECompletion(response)
        self._finished = False

    def __iter__(self) -> Iterator[bytes]:
        while True:
            try:
                chunk = _next_chunk(self._response, self._request, self._timeout)
            except Exception as error:
                self._attempt.report("transport_error", error)
                raise
            if chunk is None:
                break
            self._completion.feed(chunk)
            yield chunk
        self._finish(drain=False)

    def _finish(self, drain: bool = True) -> None:
        if self._finished or self._attempt.reported:
            return
        self._finished = True
        try:
            if drain:
                while _next_chunk(self._response, self._request, self._timeout) is not None:
                    pass
            artifact = self._response.artifact(dict(self._attempt.context))
        except Exception as error:
            self._attempt.report("artifact_error", error)
            return
        try:
            _require_sync_result(self._on_artifact(artifact))
        except Exception as error:
            self._attempt.report("handler_error", error, artifact.kind)
            return
        self._attempt.report("artifact_accepted", artifact_kind=artifact.kind)

    def close(self) -> None:
        try:
            # OpenAI closes at [DONE], before asking the byte stream for EOF.
            if self._completion.done:
                self._finish()
            elif not self._finished:
                self._attempt.report("cancelled")
        finally:
            self._response.close()


class _AsyncStream(httpx2.AsyncByteStream):
    def __init__(
        self,
        response: Response,
        request: httpx2.Request,
        timeout: Optional[float],
        attempt: _Attempt,
        on_artifact: Callable[[Artifact], Union[Any, Awaitable[Any]]],
        limiter: anyio.CapacityLimiter,
    ) -> None:
        self._response = response
        self._request = request
        self._timeout = timeout
        self._attempt = attempt
        self._on_artifact = on_artifact
        self._completion = _SSECompletion(response)
        self._finished = False
        self._limiter = limiter

    async def _run(self, function: Callable[[], Any]) -> Any:
        return await anyio.to_thread.run_sync(function, abandon_on_cancel=True, limiter=self._limiter)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            try:
                chunk = await self._run(lambda: _next_chunk(self._response, self._request, self._timeout))
            except anyio.get_cancelled_exc_class() as error:
                await self._attempt.report_async("cancelled", error)
                raise
            except Exception as error:
                await self._attempt.report_async("transport_error", error)
                raise
            if chunk is None:
                break
            self._completion.feed(chunk)
            yield chunk
        await self._finish(drain=False)

    async def _finish(self, drain: bool = True) -> None:
        if self._finished or self._attempt.reported:
            return
        self._finished = True
        # OpenAI's async HTTP/1.1 cleanup cancels its drain after 100 ms.
        # Once the exchange is complete, keep that cleanup deadline from
        # abandoning artifact collection (and its callback) in a worker thread.
        with anyio.CancelScope(shield=True):
            try:
                if drain:
                    while (
                        await self._run(lambda: _next_chunk(self._response, self._request, self._timeout))
                    ) is not None:
                        pass
                artifact = await self._run(lambda: self._response.artifact(dict(self._attempt.context)))
            except anyio.get_cancelled_exc_class() as error:
                await self._attempt.report_async("cancelled", error)
                raise
            except Exception as error:
                await self._attempt.report_async("artifact_error", error)
                return
            try:
                result = self._on_artifact(artifact)
                if inspect.isawaitable(result):
                    await result
            except anyio.get_cancelled_exc_class() as error:
                await self._attempt.report_async("handler_error", error, artifact.kind)
                raise
            except Exception as error:
                await self._attempt.report_async("handler_error", error, artifact.kind)
                return
            await self._attempt.report_async("artifact_accepted", artifact_kind=artifact.kind)

    async def aclose(self) -> None:
        try:
            if self._completion.done:
                await self._finish()
            elif not self._finished:
                await self._attempt.report_async("cancelled")
        finally:
            with anyio.CancelScope(shield=True):
                await self._run(self._response.close)


class CaptureTransport(httpx2.BaseTransport):
    """Sends every request through ``client`` in ``mode``, or with
    ``should_capture``, every request it accepts.

    ``"witnessed"`` hands ``on_artifact`` a Sealed ``.llmtrace``;
    ``"notarized"`` hands it a ``.llmcapture`` encrypted under ``key``.
    """

    def __init__(
        self,
        client: Client,
        *,
        mode: Mode,
        on_artifact: Callable[[Artifact], Any],
        key: Optional[CaptureKey] = None,
        on_attempt_complete: Callable[[AttemptResult], Any] = _log_attempt,
        should_capture: Optional[ShouldCapture] = None,
        forward: Optional[httpx2.BaseTransport] = None,
    ) -> None:
        if inspect.iscoroutinefunction(on_artifact) or inspect.iscoroutinefunction(on_attempt_complete):
            raise TypeError("Use AsyncCaptureTransport for async callbacks")
        _checked(mode, key)
        self._client = client
        self._mode = mode
        self._key = key
        self._on_artifact = on_artifact
        self._on_attempt_complete = on_attempt_complete
        self._should_capture = should_capture
        self._forward = forward or (httpx2.HTTPTransport() if should_capture else None)

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        if self._should_capture is not None and not self._should_capture(request):
            return self._forward.handle_request(request)
        timeout = _read_timeout(request)
        attempt = _Attempt(self._on_attempt_complete)
        try:
            response = _send(self._client, self._mode, self._key, request, request.read(), timeout)
        except Exception as error:
            attempt.report("transport_error", error)
            raise
        attempt.response = response
        if not _sealable(response):
            attempt.report("provider_error")
        return httpx2.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_Stream(response, request, timeout, attempt, self._on_artifact),
        )

    def close(self) -> None:
        if self._forward is not None:
            self._forward.close()


class AsyncCaptureTransport(httpx2.AsyncBaseTransport):
    """The async counterpart of ``CaptureTransport``. ``on_artifact`` and
    ``on_attempt_complete`` may be coroutine functions."""

    def __init__(
        self,
        client: Client,
        *,
        mode: Mode,
        on_artifact: Callable[[Artifact], Union[Any, Awaitable[Any]]],
        key: Optional[CaptureKey] = None,
        on_attempt_complete: Callable[[AttemptResult], Union[Any, Awaitable[Any]]] = _log_attempt,
        should_capture: Optional[ShouldCapture] = None,
        forward: Optional[httpx2.AsyncBaseTransport] = None,
    ) -> None:
        _checked(mode, key)
        self._client = client
        self._mode = mode
        self._key = key
        self._on_artifact = on_artifact
        self._on_attempt_complete = on_attempt_complete
        self._should_capture = should_capture
        self._forward = forward or (httpx2.AsyncHTTPTransport() if should_capture else None)
        self._limiter: Optional[anyio.CapacityLimiter] = None

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if self._should_capture is not None and not self._should_capture(request):
            return await self._forward.handle_async_request(request)
        if self._limiter is None:
            self._limiter = anyio.CapacityLimiter(_ASYNC_CALLS)
        attempt = _Attempt(self._on_attempt_complete)
        timeout = _read_timeout(request)
        try:
            body = await request.aread()
            response = await anyio.to_thread.run_sync(
                lambda: _send(self._client, self._mode, self._key, request, body, timeout),
                abandon_on_cancel=True,
                limiter=self._limiter,
            )
        except anyio.get_cancelled_exc_class() as error:
            await attempt.report_async("cancelled", error)
            raise
        except Exception as error:
            await attempt.report_async("transport_error", error)
            raise
        attempt.response = response
        if not _sealable(response):
            await attempt.report_async("provider_error")
        return httpx2.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_AsyncStream(
                response,
                request,
                timeout,
                attempt,
                self._on_artifact,
                self._limiter,
            ),
        )

    async def aclose(self) -> None:
        if self._forward is not None:
            await self._forward.aclose()
