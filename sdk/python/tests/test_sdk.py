"""Offline tests: the native module's local behavior and the httpx2 transports."""

import asyncio
import importlib.util
import json
import unittest
from types import SimpleNamespace

import httpx2

import undertext_capture
from undertext_capture import (
    CaptureError,
    CaptureKey,
    CaptureTimeout,
    Client,
    NotCapturable,
    Notary,
    Unavailable,
)
from undertext_capture.transport import AsyncCaptureTransport, CaptureTransport, capture_context

# The public key of secp256k1 secret key 1, a valid SEC1 point.
NOTARY_KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


class NativeTest(unittest.TestCase):
    def test_capture_keys_round_trip_and_never_print(self):
        key = CaptureKey.generate()
        self.assertEqual(len(key.to_bytes()), 32)
        self.assertEqual(CaptureKey.from_bytes(key.to_bytes()).to_bytes(), key.to_bytes())
        self.assertEqual(repr(key), "CaptureKey(<redacted>)")
        with self.assertRaises(CaptureError):
            CaptureKey.from_bytes(b"short")

    def test_notary_configuration_is_validated(self):
        Notary("tls://notary.example:443", NOTARY_KEY)
        with self.assertRaises(CaptureError):
            Notary("https://notary.example", NOTARY_KEY)
        with self.assertRaises(CaptureError):
            Notary("tls://notary.example:443", "not-a-key")

    def test_self_hosted_policy_is_authoritative_without_local_opt_in(self):
        client = Client(Notary("tcp://127.0.0.1:1", NOTARY_KEY))
        self.assertIsNone(client.allowed_provider_hosts())
        with self.assertRaises(Unavailable):
            client.witness("POST", "https://gateway.example/prefix/v1/messages", [], b"{}")

    def test_only_post_to_a_valid_https_provider_url_is_sent(self):
        client = Client(Notary("tls://notary.example:443", NOTARY_KEY))
        for method, url in [
            ("GET", "https://api.openai.com/v1/models"),
            ("POST", "https://127.0.0.1/v1/responses"),
        ]:
            with self.assertRaises(NotCapturable):
                client.witness(method, url, [], b"{}")

    def test_a_notary_that_cannot_be_reached_is_unavailable(self):
        # Nothing listens on port 1 of the loopback address.
        client = Client(Notary("tcp://127.0.0.1:1", NOTARY_KEY))
        with self.assertRaises(Unavailable) as raised:
            client.witness("POST", "https://api.openai.com/v1/responses", [], b"{}")
        self.assertIsInstance(raised.exception, CaptureError)

    def test_verify_rejects_bytes_that_are_not_a_trace(self):
        with self.assertRaises(CaptureError):
            undertext_capture.verify(b"not a trace", NOTARY_KEY)


ARTIFACT = SimpleNamespace(kind="trace", trace_id="trc-1")


class FakeResponse:
    def __init__(self, status, chunks, artifact=ARTIFACT, content_type=b"text/event-stream"):
        self.status = status
        self.trace_id = "trc-1"
        self.headers = [(b"content-type", content_type)]
        self._chunks = list(chunks)
        self._artifact = artifact
        self.artifacts_taken = 0
        self.closed = False
        self.timeouts = []

    def next_chunk(self, timeout=None):
        self.timeouts.append(timeout)
        if self._chunks and self._chunks[0] is TIMEOUT:
            raise CaptureTimeout("too slow")
        return self._chunks.pop(0) if self._chunks else None

    def artifact(self, context=None):
        self.artifacts_taken += 1
        self.context = context
        if isinstance(self._artifact, Exception):
            raise self._artifact
        return self._artifact

    def close(self):
        self.closed = True


TIMEOUT = object()


class FakeClient:
    def __init__(self, response):
        self.response = response
        self.sent = None

    def witness(self, method, url, headers, body, timeout=None):
        self.sent = ("witness", method, url, dict(headers), body)
        return self.response

    def capture(self, method, url, headers, body, key, timeout=None):
        self.sent = ("capture", method, url, dict(headers), body, key)
        return self.response


class TransportTest(unittest.TestCase):
    def test_streams_the_body_then_hands_over_the_artifact(self):
        fake = FakeClient(FakeResponse(200, [b"data: 1\n\n", b"data: 2\n\n"]))
        artifacts = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)
        with httpx2.Client(transport=transport) as http:
            response = http.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": "secret"},
                content=b'{"stream":true}',
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"data: 1\n\ndata: 2\n\n")
        self.assertEqual(artifacts, [ARTIFACT])
        kind, method, url, headers, body = fake.sent
        self.assertEqual((kind, method, url, body), ("witness", "POST", "https://api.anthropic.com/v1/messages", b'{"stream":true}'))
        self.assertEqual(headers[b"x-api-key"], b"secret")

    def test_a_provider_error_passes_through_unsealed(self):
        fake = FakeClient(FakeResponse(429, [b'{"error":"rate"}']))
        artifacts = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)
        with httpx2.Client(transport=transport) as http:
            response = http.post("https://api.openai.com/v1/responses", content=b"{}")
        self.assertEqual(response.status_code, 429)
        self.assertEqual(artifacts, [])
        self.assertEqual(fake.response.artifacts_taken, 0)

    def test_async_fallback_reports_each_attempt_in_its_original_context(self):
        outcomes = []

        async def record(result):
            await asyncio.sleep(0)
            outcomes.append(result)

        async def run():
            fake = FakeClient(FakeResponse(429, [b"rate limited"]))
            transport = AsyncCaptureTransport(
                fake, mode="witnessed", on_artifact=lambda _: None, on_attempt_complete=record
            )
            url = "https://api.openai.com/v1/responses"
            async with httpx2.AsyncClient(transport=transport) as http:
                with capture_context(request_id="r42"):
                    async with http.stream("POST", url):
                        self.assertEqual(len(outcomes), 1)
                    fake.response = FakeResponse(200, [b"ok"])
                    response = await http.send(http.build_request("POST", url), stream=True)
                await response.aread()
                await response.aclose()

        asyncio.run(run())
        self.assertEqual(
            [(r.context["request_id"], r.http_status, r.outcome) for r in outcomes],
            [("r42", 429, "provider_error"), ("r42", 200, "artifact_accepted")],
        )
        self.assertNotEqual(outcomes[0].attempt_id, outcomes[1].attempt_id)
        self.assertEqual((outcomes[1].trace_id, outcomes[1].artifact_kind), ("trc-1", "trace"))

    def test_notarized_needs_a_key_and_witnessed_takes_none(self):
        fake = FakeClient(FakeResponse(200, []))
        with self.assertRaises(ValueError):
            CaptureTransport(fake, mode="notarized", on_artifact=print)
        with self.assertRaises(ValueError):
            CaptureTransport(fake, mode="witnessed", on_artifact=print, key=CaptureKey.generate())
        key = CaptureKey.generate()
        transport = CaptureTransport(fake, mode="notarized", on_artifact=lambda _: None, key=key)
        with httpx2.Client(transport=transport) as http:
            http.post("https://api.openai.com/v1/responses", content=b"{}")
        self.assertEqual(fake.sent[0], "capture")
        self.assertIs(fake.sent[5], key)

    def test_an_artifact_failure_never_fails_the_model_call(self):
        # The provider already answered: raising would make the OpenAI and
        # Anthropic clients send the request again.
        fake = FakeClient(FakeResponse(200, [b"{}"], artifact=CaptureError("no receipt")))
        errors = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=print, on_attempt_complete=errors.append)
        with httpx2.Client(transport=transport) as http:
            response = http.post("https://api.openai.com/v1/responses", content=b"{}")
        self.assertEqual(response.content, b"{}")
        self.assertEqual([(r.outcome, str(r.error)) for r in errors], [("artifact_error", "no receipt")])

        def fail(_):
            raise OSError("bucket unavailable")

        fake = FakeClient(FakeResponse(200, [b"{}"]))
        errors = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=fail, on_attempt_complete=errors.append)
        with httpx2.Client(transport=transport) as http:
            self.assertEqual(http.post("https://api.openai.com/v1/responses", content=b"{}").status_code, 200)
        self.assertEqual([(r.outcome, str(r.error)) for r in errors], [("handler_error", "bucket unavailable")])

    def test_a_request_should_capture_declines_goes_to_forward_unrecorded(self):
        fake = FakeClient(FakeResponse(200, [b"{}"]))
        forwarded = []

        def provider(request):
            forwarded.append((request.method, request.url.path))
            return httpx2.Response(200, json={"data": []})

        artifacts = []
        transport = CaptureTransport(
            fake,
            mode="witnessed",
            on_artifact=artifacts.append,
            should_capture=lambda request: request.method == "POST",
            forward=httpx2.MockTransport(provider),
        )
        with httpx2.Client(transport=transport) as http:
            self.assertEqual(http.get("https://api.openai.com/v1/models").json(), {"data": []})
            http.post("https://api.openai.com/v1/responses", content=b"{}")
        self.assertEqual(forwarded, [("GET", "/v1/models")])
        self.assertEqual(fake.sent[:3], ("witness", "POST", "https://api.openai.com/v1/responses"))
        self.assertEqual(artifacts, [ARTIFACT])

    def test_the_async_transport_forwards_what_should_capture_declines(self):
        fake = FakeClient(FakeResponse(200, [b"{}"]))

        async def provider(request):
            return httpx2.Response(200, json={"forwarded": request.url.path})

        async def run():
            transport = AsyncCaptureTransport(
                fake,
                mode="witnessed",
                on_artifact=lambda _: None,
                should_capture=lambda request: not request.url.path.endswith("/count_tokens"),
                forward=httpx2.MockTransport(provider),
            )
            async with httpx2.AsyncClient(transport=transport) as http:
                response = await http.post("https://api.anthropic.com/v1/messages/count_tokens", content=b"{}")
                return response.json()

        self.assertEqual(asyncio.run(run()), {"forwarded": "/v1/messages/count_tokens"})
        self.assertIsNone(fake.sent)

    def test_an_artifact_carries_the_context_its_request_was_sent_in(self):
        fake = FakeClient(FakeResponse(200, [b"a", b"b"]))
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=lambda _: None)
        with httpx2.Client(transport=transport) as http:
            with capture_context(user="u1", conversation="c1"):
                with capture_context(conversation="c2"):
                    stream = http.stream("POST", "https://api.openai.com/v1/responses", content=b"{}")
                    response = stream.__enter__()
            # The body is read after both blocks have exited.
            self.assertEqual(response.read(), b"ab")
            stream.__exit__(None, None, None)
            self.assertEqual(fake.response.context, {"user": "u1", "conversation": "c2"})

            fake.response = FakeResponse(200, [b"{}"])
            http.post("https://api.openai.com/v1/responses", content=b"{}")
            self.assertEqual(fake.response.context, {})

    def test_the_async_transport_reads_the_context_when_it_sends(self):
        fake = FakeClient(FakeResponse(200, [b"{}"]))

        async def run():
            transport = AsyncCaptureTransport(fake, mode="witnessed", on_artifact=lambda _: None)
            async with httpx2.AsyncClient(transport=transport) as http:
                with capture_context(user="u2"):
                    await http.post("https://api.openai.com/v1/responses", content=b"{}")

        asyncio.run(run())
        self.assertEqual(fake.response.context, {"user": "u2"})

    def test_the_read_timeout_bounds_each_wait(self):
        fake = FakeClient(FakeResponse(200, [b"a", TIMEOUT]))
        outcomes = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=print, on_attempt_complete=outcomes.append)
        with httpx2.Client(transport=transport, timeout=httpx2.Timeout(5.0, read=7.0)) as http:
            with self.assertRaises(httpx2.ReadTimeout):
                http.post("https://api.openai.com/v1/responses", content=b"{}")
        self.assertEqual([r.outcome for r in outcomes], ["transport_error"])
        self.assertEqual(fake.response.timeouts, [7.0, 7.0])

    def test_closing_a_stream_early_releases_the_response(self):
        fake = FakeClient(FakeResponse(200, [b"a", b"b"]))
        artifacts = []
        outcomes = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append, on_attempt_complete=outcomes.append)
        with httpx2.Client(transport=transport) as http:
            with http.stream("POST", "https://api.openai.com/v1/responses", content=b"{}") as response:
                next(response.iter_raw())
        self.assertTrue(fake.response.closed)
        self.assertEqual(artifacts, [])
        self.assertEqual([r.outcome for r in outcomes], ["cancelled"])

    def test_sync_transport_reports_an_unawaited_artifact_handler(self):
        async def save(artifact):
            pass

        fake = FakeClient(FakeResponse(200, [b"ok"]))
        with self.assertRaisesRegex(TypeError, "AsyncCaptureTransport"):
            CaptureTransport(fake, mode="witnessed", on_artifact=save)

        outcomes = []
        transport = CaptureTransport(
            fake, mode="witnessed", on_artifact=lambda artifact: save(artifact),
            on_attempt_complete=outcomes.append,
        )
        with httpx2.Client(transport=transport) as http:
            self.assertEqual(http.post("https://api.openai.com/v1/responses").content, b"ok")
        self.assertEqual([result.outcome for result in outcomes], ["handler_error"])
        self.assertIn("AsyncCaptureTransport", str(outcomes[0].error))

    def test_the_async_transport_awaits_a_coroutine_callback(self):
        fake = FakeClient(FakeResponse(200, [b"a", b"b"]))
        artifacts = []

        async def keep(artifact):
            artifacts.append(artifact)

        async def run():
            transport = AsyncCaptureTransport(fake, mode="witnessed", on_artifact=keep)
            async with httpx2.AsyncClient(transport=transport) as http:
                response = await http.post("https://api.openai.com/v1/responses", content=b"{}")
                return response.content

        self.assertEqual(asyncio.run(run()), b"ab")
        self.assertEqual(artifacts, [ARTIFACT])



def json_response(body):
    return FakeResponse(200, [json.dumps(body).encode()], content_type=b"application/json")


# The provider clients the SDK docs name. CI installs both; a local run
# without them skips these tests.
@unittest.skipUnless(
    importlib.util.find_spec("anthropic") and importlib.util.find_spec("openai"),
    "needs the anthropic and openai packages",
)
class ProviderClientTest(unittest.TestCase):
    def test_anthropic_sends_through_the_transport(self):
        from anthropic import Anthropic

        fake = FakeClient(
            json_response(
                {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-test",
                    "content": [{"type": "text", "text": "hello"}],
                    "stop_reason": "end_turn",
                    "stop_sequence": None,
                    "usage": {"input_tokens": 1, "output_tokens": 1},
                }
            )
        )
        artifacts = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)
        anthropic = Anthropic(api_key="test", max_retries=0, http_client=httpx2.Client(transport=transport))
        message = anthropic.messages.create(
            model="claude-test", max_tokens=8, messages=[{"role": "user", "content": "hi"}]
        )
        self.assertEqual(message.content[0].text, "hello")
        self.assertEqual(fake.sent[2], "https://api.anthropic.com/v1/messages")
        self.assertEqual(artifacts, [ARTIFACT])

    def test_openai_sends_through_the_transport(self):
        from openai import OpenAI

        fake = FakeClient(
            json_response(
                {
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "created": 0,
                    "model": "gpt-test",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "hello"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            )
        )
        artifacts = []
        transport = CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)
        openai = OpenAI(api_key="test", max_retries=0, http_client=httpx2.Client(transport=transport))
        completion = openai.chat.completions.create(
            model="gpt-test", messages=[{"role": "user", "content": "hi"}]
        )
        self.assertEqual(completion.choices[0].message.content, "hello")
        self.assertEqual(fake.sent[2], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(artifacts, [ARTIFACT])


@unittest.skipUnless(importlib.util.find_spec("openai"), "install openai to test its streaming client")
class StreamingCompletionTest(unittest.TestCase):
    frame = b'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"test","choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}\n\n'

    def test_openai_completion_keeps_exactly_one_artifact_sync_and_async(self):
        from openai import OpenAI, AsyncOpenAI

        for asynchronous in (False, True):
            for mode in ("witnessed", "notarized"):
                for ending in (b"data: [DONE]\n\n", b"data:[DONE]\r\n\r\n", b"data: [DONE]\r\r"):
                    for split in range(1, len(ending)):
                        with self.subTest(asynchronous=asynchronous, mode=mode, ending=ending, split=split):
                            fake = FakeClient(FakeResponse(200, [self.frame, ending[:split], ending[split:], b": trailing\n\n"]))
                            artifacts = []
                            options = dict(mode=mode, on_artifact=artifacts.append)
                            if mode == "notarized":
                                options["key"] = CaptureKey.generate()
                            if asynchronous:
                                async def run():
                                    transport = AsyncCaptureTransport(fake, **options)
                                    async with AsyncOpenAI(api_key="test", max_retries=0, http_client=httpx2.AsyncClient(transport=transport)) as api:
                                        async with await api.chat.completions.create(model="test", messages=[], stream=True) as stream:
                                            return "".join([chunk.choices[0].delta.content or "" async for chunk in stream])
                                text = asyncio.run(run())
                            else:
                                transport = CaptureTransport(fake, **options)
                                with OpenAI(api_key="test", max_retries=0, http_client=httpx2.Client(transport=transport)) as api:
                                    with api.chat.completions.create(model="test", messages=[], stream=True) as stream:
                                        text = "".join(chunk.choices[0].delta.content or "" for chunk in stream)
                            self.assertEqual(text, "hello")
                            self.assertEqual(artifacts, [ARTIFACT])
                            self.assertEqual(fake.response.artifacts_taken, 1)
                            self.assertEqual(fake.response._chunks, [])
                            self.assertTrue(fake.response.closed)

    def test_async_openai_cleanup_deadline_does_not_abandon_artifact(self):
        import time
        from openai import AsyncOpenAI

        class SlowArtifact(FakeResponse):
            def artifact(self, context=None):
                time.sleep(0.2)  # Longer than OpenAI's 100 ms cleanup deadline.
                return super().artifact(context)

        async def run():
            fake = FakeClient(SlowArtifact(200, [self.frame + b"data: [DONE]\n\n"]))
            artifacts = []
            transport = AsyncCaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)
            async with AsyncOpenAI(api_key="test", max_retries=0, http_client=httpx2.AsyncClient(transport=transport)) as api:
                async with await api.chat.completions.create(model="test", messages=[], stream=True) as stream:
                    text = "".join([chunk.choices[0].delta.content or "" async for chunk in stream])
            self.assertEqual(text, "hello")
            self.assertEqual(artifacts, [ARTIFACT])
            self.assertEqual(fake.response.artifacts_taken, 1)

        asyncio.run(run())

    def test_close_only_finishes_a_complete_sse_sentinel(self):
        for content_type, payload in [
            (b"application/json", b"data: [DONE]\n\n"),
            (b"text/event-stream", b'data: {"content":"[DONE]"}\n\n'),
            (b"text/event-stream", b"data: [DONE]\n"),
            (b"text/event-stream", b"data: other\ndata: [DONE]\n\n"),
            (b"text/event-stream", b"data: [DONE]" + b" " * 10000 + b"\n\n"),
        ]:
            with self.subTest(payload=payload[:60], content_type=content_type):
                fake = FakeClient(FakeResponse(200, [payload, b"unread"], content_type=content_type))
                artifacts = []
                with httpx2.Client(transport=CaptureTransport(fake, mode="witnessed", on_artifact=artifacts.append)) as http:
                    with http.stream("POST", "https://api.openai.com/v1/chat/completions") as response:
                        self.assertEqual(next(response.iter_bytes()), payload)
                self.assertEqual(artifacts, [])
                self.assertEqual(fake.response._chunks, [b"unread"])
                self.assertTrue(fake.response.closed)

    def test_completion_timeout_and_callback_failures_do_not_fail_or_retry_model_call(self):
        for chunks, artifact in [([b"data: [DONE]\n\n", TIMEOUT], "unused"), ([b"data: [DONE]\n\n"], CaptureError("no receipt"))]:
            errors = []
            fake = FakeClient(FakeResponse(200, chunks, artifact=artifact))
            def failed_error_handler(error):
                errors.append(error)
                raise RuntimeError("handler failed too")
            transport = CaptureTransport(fake, mode="witnessed", on_artifact=lambda _: None, on_attempt_complete=failed_error_handler)
            with httpx2.Client(transport=transport, timeout=7) as http:
                with http.stream("POST", "https://api.openai.com/v1/chat/completions") as response:
                    next(response.iter_bytes())
            self.assertEqual(len(errors), 1)
            self.assertTrue(fake.response.closed)
            self.assertTrue(all(t == 7 for t in fake.response.timeouts))


if __name__ == "__main__":
    unittest.main()
