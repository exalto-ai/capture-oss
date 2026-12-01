'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');

const { CaptureKey, Client, Notary, captureContext, createFetch, verify } = require('..');

// The public key of secp256k1 secret key 1, a valid SEC1 point.
const NOTARY_KEY = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

test('capture keys are exactly 32 bytes', () => {
  const key = CaptureKey.generate();
  assert.equal(key.toBytes().length, 32);
  assert.deepEqual(CaptureKey.fromBytes(key.toBytes()).toBytes(), key.toBytes());
  assert.throws(() => CaptureKey.fromBytes(Buffer.alloc(31)));
});

test('notary configuration is validated', () => {
  new Notary('tls://notary.example:443', NOTARY_KEY);
  assert.throws(() => new Notary('https://notary.example', NOTARY_KEY));
  assert.throws(() => new Notary('tls://notary.example:443', 'not-a-key'));
});

test('self-hosted policy is authoritative without local opt-in', async () => {
  const client = new Client(new Notary('tcp://127.0.0.1:1', NOTARY_KEY));
  assert.equal(await client.allowedProviderHosts(), null);
  const request = { method: 'POST', url: 'https://gateway.example/prefix/v1/messages', headers: [], body: Buffer.from('{}') };
  await assert.rejects(client.witness(request), { code: 'unavailable' });
  await assert.rejects(client.capture(request, CaptureKey.generate()), { code: 'unavailable' });
});

test('only POST to a valid HTTPS provider URL is sent', async () => {
  const client = new Client(new Notary('tls://notary.example:443', NOTARY_KEY));
  for (const [method, url] of [
    ['GET', 'https://api.openai.com/v1/models'],
    ['POST', 'https://127.0.0.1/v1/responses'],
  ]) {
    await assert.rejects(client.witness({ method, url, headers: [], body: Buffer.from('{}') }), (error) => {
      assert.equal(error.code, 'not_capturable');
      assert.match(error.message, /^this request can't be captured: /);
      return true;
    });
  }
});

test('a notary that cannot be reached is unavailable', async () => {
  // Nothing listens on port 1 of the loopback address.
  const client = new Client(new Notary('tcp://127.0.0.1:1', NOTARY_KEY));
  const request = { method: 'POST', url: 'https://api.openai.com/v1/responses', headers: [], body: Buffer.from('{}') };
  await assert.rejects(client.witness(request), { code: 'unavailable' });
  await assert.rejects(client.capture(request, CaptureKey.generate()), { code: 'unavailable' });
});

test('an ES module can import every export by name', async () => {
  const esm = await import('../index.js');
  for (const name of ['CaptureKey', 'Client', 'Notary', 'createFetch', 'undertextNotary', 'verify']) {
    assert.equal(typeof esm[name], 'function', name);
    assert.equal(esm[name], esm.default[name], name);
  }
});

test('verify rejects bytes that are not a trace', async () => {
  await assert.rejects(verify(Buffer.from('not a trace'), NOTARY_KEY));
});

function fakeClient(status, chunks, { artifact = { traceId: 'trc-1', kind: 'trace' }, headersAfter } = {}) {
  const sent = [];
  let artifactsTaken = 0;
  let closed = 0;
  const response = async () => {
    if (headersAfter) await headersAfter;
    const remaining = chunks.map((chunk) => Buffer.from(chunk));
    return {
      status,
      traceId: 'trc-1',
      headers: [['content-type', 'text/event-stream']],
      nextChunk: async () => remaining.shift() ?? null,
      artifact: async () => {
        artifactsTaken += 1;
        if (artifact instanceof Error) throw artifact;
        return artifact;
      },
      close: async () => {
        closed += 1;
      },
    };
  };
  return {
    sent,
    artifactsTaken: () => artifactsTaken,
    closed: () => closed,
    witness: async (request) => {
      sent.push(['witness', request]);
      return response();
    },
    capture: async (request, key) => {
      sent.push(['capture', request, key]);
      return response();
    },
  };
}

test('createFetch streams the body, then hands over the artifact', async () => {
  const client = fakeClient(200, ['data: 1\n\n', 'data: 2\n\n']);
  const artifacts = [];
  const captureFetch = createFetch(client, { mode: 'witnessed', onArtifact: (a) => artifacts.push(a) });
  const response = await captureFetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'x-api-key': 'secret' },
    body: '{"stream":true}',
  });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'data: 1\n\ndata: 2\n\n');
  assert.deepEqual(artifacts, [{ traceId: 'trc-1', kind: 'trace', context: {} }]);
  const [kind, request] = client.sent[0];
  assert.equal(kind, 'witness');
  assert.equal(request.method, 'POST');
  assert.equal(request.url, 'https://api.anthropic.com/v1/messages');
  assert.deepEqual(request.headers.find(([name]) => name === 'x-api-key'), ['x-api-key', 'secret']);
  assert.equal(request.body.toString(), '{"stream":true}');
});

test('a request shouldCapture declines goes to forward, unrecorded', async () => {
  const client = fakeClient(200, ['{}']);
  const forwarded = [];
  const forward = async (request) => {
    forwarded.push([request.method, new URL(request.url).pathname]);
    return new Response('{"data":[]}', { status: 200 });
  };
  const artifacts = [];
  const captureFetch = createFetch(client, {
    mode: 'witnessed',
    onArtifact: (a) => artifacts.push(a),
    shouldCapture: (request) => request.method === 'POST',
    forward,
  });
  assert.deepEqual(await (await captureFetch('https://api.openai.com/v1/models')).json(), { data: [] });
  await (await captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' })).text();
  assert.deepEqual(forwarded, [['GET', '/v1/models']]);
  assert.deepEqual(
    client.sent.map(([kind, request]) => [kind, request.url]),
    [['witness', 'https://api.openai.com/v1/responses']],
  );
  assert.deepEqual(artifacts, [{ traceId: 'trc-1', kind: 'trace', context: {} }]);
  assert.throws(() => createFetch(client, { mode: 'witnessed', onArtifact() {}, shouldCapture: true }), TypeError);
});

test('an artifact carries the context its request was sent in', async () => {
  const client = fakeClient(200, ['a', 'b']);
  const artifacts = [];
  const captureFetch = createFetch(client, { mode: 'witnessed', onArtifact: (a) => artifacts.push(a) });
  const response = await captureContext({ user: 'u1', conversation: 'c1' }, () =>
    captureContext({ conversation: 'c2' }, () =>
      captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' }),
    ),
  );
  // The body is read after both calls have returned.
  assert.equal(await response.text(), 'ab');
  assert.deepEqual(artifacts.map((a) => a.context), [{ user: 'u1', conversation: 'c2' }]);
});

test('a provider error passes through unsealed', async () => {
  const client = fakeClient(429, ['{"error":"rate"}']);
  const artifacts = [];
  const captureFetch = createFetch(client, { mode: 'witnessed', onArtifact: (a) => artifacts.push(a) });
  const response = await captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' });
  assert.equal(response.status, 429);
  assert.equal(await response.text(), '{"error":"rate"}');
  assert.deepEqual(artifacts, []);
  assert.equal(client.artifactsTaken(), 0);
});

test('the retired error handler cannot silently miss attempt outcomes', () => {
  assert.throws(
    () => createFetch(fakeClient(200, []), { mode: 'witnessed', onArtifact() {}, onError() {} }),
    /onError was replaced by onAttemptComplete/,
  );
});

test('a fallback keeps one local outcome per attempt under the same request ID', async () => {
  const outcomes = [];
  const options = {
    mode: 'witnessed',
    onArtifact() {},
    onAttemptComplete(result) { outcomes.push(result); },
  };
  const send = (status) => createFetch(fakeClient(status, ['body']), options)(
    'https://api.openai.com/v1/responses', { method: 'POST' },
  );
  const success = await captureContext({ requestId: 'r42' }, async () => {
    const limited = await send(429);
    assert.equal(outcomes.length, 1); // The status alone determines the evidence outcome.
    await limited.body.cancel();
    return send(200);
  });
  await success.text(); // Outside the request context.
  assert.deepEqual(outcomes.map((r) => [r.context.requestId, r.httpStatus, r.outcome]), [
    ['r42', 429, 'provider_error'], ['r42', 200, 'artifact_accepted'],
  ]);
  assert.notEqual(outcomes[0].attemptId, outcomes[1].attemptId);
  assert.equal(outcomes[1].artifactKind, 'trace');
  assert.equal(outcomes[1].traceId, 'trc-1');
});

test('a failed admission reports the original error without inventing a response', async () => {
  const error = new Error('unavailable');
  const outcomes = [];
  const send = createFetch({ async witness() { throw error; } }, {
    mode: 'witnessed', onArtifact() {}, onAttemptComplete: (r) => outcomes.push(r),
  });
  await assert.rejects(send('https://api.openai.com/v1/responses', { method: 'POST' }), error);
  assert.equal(outcomes.length, 1);
  assert.equal(outcomes[0].outcome, 'transport_error');
  assert.equal(outcomes[0].error, error);
  assert.equal(outcomes[0].httpStatus, undefined);
  assert.equal(outcomes[0].traceId, undefined);
});

test('notarized needs a key and witnessed takes none', async () => {
  const client = fakeClient(200, []);
  assert.throws(() => createFetch(client, { mode: 'notarized', onArtifact() {} }));
  assert.throws(() => createFetch(client, { mode: 'witnessed', key: CaptureKey.generate(), onArtifact() {} }));
  const key = CaptureKey.generate();
  const captureFetch = createFetch(client, { mode: 'notarized', key, onArtifact() {} });
  await (await captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' })).text();
  assert.equal(client.sent[0][0], 'capture');
  assert.equal(client.sent[0][2], key);
});

test('an artifact failure never fails the model call', async () => {
  const client = fakeClient(200, ['{}'], { artifact: new Error('no receipt') });
  const errors = [];
  const captureFetch = createFetch(client, {
    mode: 'witnessed',
    onArtifact() {},
    onAttemptComplete: ({ outcome, error }) => errors.push([outcome, error.message]),
  });
  const response = await captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' });
  assert.equal(await response.text(), '{}');
  assert.deepEqual(errors, [['artifact_error', 'no receipt']]);

  const failing = createFetch(fakeClient(200, ['{}']), {
    mode: 'witnessed',
    onArtifact() {
      throw new Error('bucket unavailable');
    },
    onAttemptComplete: ({ outcome, error }) => errors.push([outcome, error.message]),
  });
  await (await failing('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' })).text();
  assert.deepEqual(errors, [['artifact_error', 'no receipt'], ['handler_error', 'bucket unavailable']]);
});

test('cancelling the body releases the response', async () => {
  const client = fakeClient(200, ['a', 'b']);
  const artifacts = [];
  const outcomes = [];
  const captureFetch = createFetch(client, {
    mode: 'witnessed', onArtifact: (a) => artifacts.push(a), onAttemptComplete: (r) => outcomes.push(r.outcome),
  });
  const response = await captureFetch('https://api.openai.com/v1/responses', { method: 'POST', body: '{}' });
  const reader = response.body.getReader();
  await reader.read();
  await reader.cancel();
  assert.equal(client.closed(), 1);
  assert.deepEqual(artifacts, []);
  assert.deepEqual(outcomes, ['cancelled']);
});

test('aborting the signal rejects and releases a late response', async () => {
  let arrive;
  const headersAfter = new Promise((resolve) => {
    arrive = resolve;
  });
  const client = fakeClient(200, ['a'], { headersAfter });
  const captureFetch = createFetch(client, { mode: 'witnessed', onArtifact() {} });
  const controller = new AbortController();
  const pending = captureFetch('https://api.openai.com/v1/responses', {
    method: 'POST',
    body: '{}',
    signal: controller.signal,
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(client.sent.length, 1);
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  arrive();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(client.closed(), 1);
});

const OpenAI = require('openai').default;
const completionFrame = 'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"test","choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}\n\n';

test('OpenAI completion keeps one artifact across split sentinels and delayed HTTP EOF', { timeout: 5000 }, async () => {
  for (const mode of ['witnessed', 'notarized']) {
    for (const ending of ['data: [DONE]\n\n', 'data:[DONE]\r\n\r\n', 'data: [DONE]\r\r']) {
      for (let split = 1; split < ending.length; split++) {
        let taken = 0, closed = false;
        const remaining = [completionFrame, ending.slice(0, split), ending.slice(split), ': trailing\n\n'];
        const response = {
          status: 200, headers: [['content-type', 'text/event-stream; charset=utf-8']],
          async nextChunk() {
            // Give the OpenAI client time to cancel at [DONE], before HTTP EOF.
            await new Promise((resolve) => setImmediate(resolve));
            return remaining.length ? Buffer.from(remaining.shift()) : null;
          },
          async artifact() {
            assert.equal(closed, false);
            taken++;
            while (await this.nextChunk()) { /* drain the completed exchange */ }
            return { traceId: 'trc-stream' };
          },
          async close() { closed = true; },
        };
        const client = { witness: async () => response, capture: async () => response };
        const artifacts = [];
        let keep;
        const kept = new Promise((resolve) => { keep = resolve; });
        const api = new OpenAI({ apiKey: 'test', maxRetries: 0, fetch: createFetch(client, {
          mode, ...(mode === 'notarized' ? { key: CaptureKey.generate() } : {}),
          onArtifact(a) { artifacts.push(a); keep(); },
        }) });
        const stream = await api.chat.completions.create({ model: 'test', messages: [], stream: true });
        let text = '';
        for await (const chunk of stream) text += chunk.choices[0].delta.content ?? '';
        // OpenAI can resolve its iterator before its reader.cancel() has settled.
        await kept;
        assert.equal(text, 'hello');
        assert.equal(taken, 1);
        assert.equal(artifacts.length, 1);
        assert.deepEqual(remaining, []);
      }
    }
  }
});

test('only a complete SSE sentinel finishes a cancelled body', async () => {
  for (const [type, payload] of [
    ['application/json', 'data: [DONE]\n\n'],
    ['text/event-stream', 'data: {"content":"[DONE]"}\n\n'],
    ['text/event-stream', 'data: [DONE]\n'],
    ['text/event-stream', 'data: other\ndata: [DONE]\n\n'],
    ['text/event-stream', 'data: [DONE]' + ' '.repeat(10000) + '\n\n'],
  ]) {
    const client = fakeClient(200, [payload, 'unread']);
    const witness = client.witness;
    client.witness = async (...args) => {
      const response = await witness(...args);
      response.headers = [['content-type', type]];
      return response;
    };
    const response = await createFetch(client, { mode: 'witnessed', onArtifact() { assert.fail('unexpected artifact'); } })(
      'https://api.openai.com/v1/chat/completions', { method: 'POST' },
    );
    const reader = response.body.getReader();
    await reader.read();
    await reader.cancel();
    assert.equal(client.artifactsTaken(), 0);
    assert.equal(client.closed(), 1);
  }
});

test('a completion artifact failure is reported even when its handler throws', async () => {
  const client = fakeClient(200, ['data: [DONE]\n\n', 'tail'], { artifact: new Error('no receipt') });
  const errors = [];
  const response = await createFetch(client, {
    mode: 'witnessed', onArtifact() { assert.fail('unexpected artifact'); },
    onAttemptComplete({ outcome, error }) { errors.push([outcome, error.message]); throw new Error('handler failed too'); },
  })('https://api.openai.com/v1/chat/completions', { method: 'POST' });
  const reader = response.body.getReader();
  await reader.read();
  await reader.cancel();
  assert.deepEqual(errors, [['artifact_error', 'no receipt']]);
  assert.equal(client.artifactsTaken(), 1);
});


test('breaking out of the real OpenAI stream releases the exchange without an artifact', async () => {
  const client = fakeClient(200, [completionFrame, completionFrame, completionFrame]);
  const api = new OpenAI({ apiKey: 'test', maxRetries: 0, fetch: createFetch(client, {
    mode: 'witnessed', onArtifact() { assert.fail('unexpected artifact'); },
  }) });
  const stream = await api.chat.completions.create({ model: 'test', messages: [], stream: true });
  for await (const chunk of stream) {
    assert.equal(chunk.choices[0].delta.content, 'hello');
    break;
  }
  assert.equal(client.closed(), 1);
  assert.equal(client.artifactsTaken(), 0);
  assert.equal(client.sent.length, 1);
});
