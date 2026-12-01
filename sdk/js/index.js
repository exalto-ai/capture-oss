'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');

const { randomUUID } = require('node:crypto');
const native = require('./binding.js');

const SEALABLE = (status) => status >= 200 && status < 300;
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

const CODE_TAG = /^\[(not_capturable|allowance_exhausted|unauthorized|unavailable)\] /;

/** Moves the binding's code tag from the start of `error.message` to `error.code`. */
function coded(error) {
  const tag = error instanceof Error ? CODE_TAG.exec(error.message) : null;
  if (tag) {
    error.message = error.message.slice(tag[0].length);
    if (typeof error.stack === 'string') error.stack = error.stack.replace(tag[0], '');
    error.code = tag[1];
  }
  return error;
}

function rethrowCoded(error) {
  throw coded(error);
}

for (const name of ['witness', 'capture', 'notarize', 'allowedProviderHosts']) {
  const call = native.Client.prototype[name];
  native.Client.prototype[name] = function (...args) {
    return call.apply(this, args).catch(rethrowCoded);
  };
}

/** Undertext's notary, found through Undertext's Registry. */
function undertextNotary(apiKey, apiOrigin) {
  return native.undertextNotary(apiKey, apiOrigin).catch(rethrowCoded);
}

const contextStorage = new AsyncLocalStorage();

/**
 * Runs `fn`, handing `fields` to `onArtifact`, as `artifact.context`, with the
 * artifact of every request sent while it runs. Nested calls merge, the inner
 * one winning. The fields are read when a request is sent and stay in your
 * process: they are never sent anywhere or written into the evidence.
 */
function captureContext(fields, fn) {
  return contextStorage.run({ ...contextStorage.getStore(), ...fields }, fn);
}

function logAttempt({ outcome, attemptId }) {
  if (outcome === 'artifact_error' || outcome === 'handler_error') {
    console.error('Undertext Capture attempt', attemptId, outcome);
  }
}

/** Settles with `promise`, or rejects when `signal` aborts first; a late result is passed to `onLate`. */
function abortable(promise, signal, onLate) {
  return new Promise((resolve, reject) => {
    const abort = () => {
      reject(signal.reason);
      promise.then(onLate, () => {});
    };
    if (signal.aborted) {
      abort();
      return;
    }
    signal.addEventListener('abort', abort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', abort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener('abort', abort);
        reject(error);
      },
    );
  });
}

// Track complete SSE events, retaining at most a short prefix of each line.
function sseCompletion(headers) {
  const enabled = headers.some(([name, value]) => name.toLowerCase() === 'content-type'
    && value.split(';', 1)[0].trim().toLowerCase() === 'text/event-stream');
  let line = '', overflow = false, cr = false, dataCount = 0, doneData = false;
  return {
    done: false,
    feed(chunk) {
      if (!enabled || this.done) return;
      for (const byte of chunk) {
        if (byte === 10 && cr) { cr = false; continue; }
        cr = byte === 13;
        if (byte === 10 || byte === 13) {
          if (!line && !overflow) {
            this.done = dataCount === 1 && doneData;
            dataCount = 0;
            doneData = false;
          } else if (line === 'data' || line.startsWith('data:')) {
            dataCount = Math.min(2, dataCount + 1);
            doneData = !overflow && (line === 'data:[DONE]' || line === 'data: [DONE]');
          }
          line = ''; overflow = false;
          if (this.done) return;
        } else if (line.length < 16) {
          line += String.fromCharCode(byte);
        } else {
          overflow = true;
        }
      }
    },
  };
}

/**
 * A `fetch` that sends every request through `client` in `mode`. Pass it as the
 * `fetch` option of an OpenAI or Anthropic client. `onArtifact` receives each
 * Artifact once its response body has been read to the end. A provider error
 * response is passed through but never sealed, and a body that is never read
 * produces no artifact. Closing an SSE stream after its complete `[DONE]` event
 * finishes collecting its artifact; closing earlier cancels it.
 *
 * The provider has already answered by the time an artifact is ready, so a
 * failure to produce or keep one never fails the model call.
 * `onAttemptComplete` receives the local outcome of each observed capture attempt. Aborting the request's signal, or
 * cancelling its body, releases the provider connection and notary session.
 *
 * `shouldCapture` picks which requests to capture. A request it declines goes
 * to the provider through `forward` instead, by default the global `fetch`,
 * unrecorded, as it would without the SDK. The choice is made before anything
 * is sent: a request this fetch tries to capture and can't is never sent
 * unrecorded.
 */
function createFetch(client, options) {
  if (options && Object.hasOwn(options, 'onError')) {
    throw new TypeError('onError was replaced by onAttemptComplete, which receives an attempt result');
  }
  const { mode, key, onArtifact, onAttemptComplete = logAttempt, shouldCapture, forward = globalThis.fetch } = options ?? {};
  if (mode === 'witnessed') {
    if (key !== undefined) throw new TypeError('Witnessed capture produces a Sealed trace and takes no key');
  } else if (mode === 'notarized') {
    if (key === undefined) throw new TypeError('Notarized capture needs the CaptureKey that encrypts its .llmcapture');
  } else {
    throw new TypeError('mode must be "witnessed" or "notarized"');
  }
  if (typeof onArtifact !== 'function') throw new TypeError('onArtifact must be a function');
  if (typeof onAttemptComplete !== 'function') throw new TypeError('onAttemptComplete must be a function');
  if (shouldCapture !== undefined && typeof shouldCapture !== 'function') {
    throw new TypeError('shouldCapture must be a function');
  }
  if (typeof forward !== 'function') throw new TypeError('forward must be a function');

  return async function captureFetch(input, init) {
    const context = { ...contextStorage.getStore() };
    const request = new Request(input, init);
    const { signal } = request;
    if (shouldCapture && !shouldCapture(request)) {
      signal.throwIfAborted();
      return forward(request);
    }
    const attemptId = randomUUID();
    let response;
    let reported = false;
    async function report(outcome, details = {}) {
      if (reported) return;
      reported = true;
      try {
        await onAttemptComplete({
          attemptId, context, outcome, httpStatus: response?.status, traceId: response?.traceId, ...details,
        });
      } catch {
        console.error('Undertext Capture completion callback failed for attempt', attemptId);
      }
    }

    try {
      signal.throwIfAborted();
      const call = {
        method: request.method,
        url: request.url,
        headers: [...request.headers],
        body: Buffer.from(await request.arrayBuffer()),
      };
      signal.throwIfAborted();
      const pending = mode === 'witnessed' ? client.witness(call) : client.capture(call, key);
      response = await abortable(pending, signal, (late) => late.close().catch(() => {}));
    } catch (error) {
      await report(signal.aborted ? 'cancelled' : 'transport_error', { error });
      throw error;
    }

    let open = true;
    const release = () => {
      if (!open) return;
      open = false;
      response.close().catch(() => {});
    };
    if (!SEALABLE(response.status)) await report('provider_error');
    const completion = sseCompletion(response.headers);
    let finishing;
    async function deliverArtifact() {
      if (reported) return;
      let artifact;
      try {
        artifact = await response.artifact();
      } catch (error) {
        await report('artifact_error', { error });
        return;
      }
      try {
        await onArtifact({ ...artifact, context: { ...context } });
      } catch (error) {
        await report('handler_error', { error, artifactKind: artifact.kind });
        return;
      }
      await report('artifact_accepted', { artifactKind: artifact.kind });
    }
    const finish = () => finishing ??= deliverArtifact();
    if (NULL_BODY_STATUSES.has(response.status)) {
      try {
        await finish();
        return new Response(null, { status: response.status, headers: response.headers });
      } finally {
        release();
      }
    }
    let cancelled = false;
    let onAbort;
    const body = new ReadableStream({
      start(controller) {
        onAbort = () => {
          cancelled = true;
          controller.error(signal.reason);
          release();
          if (!finishing) void report('cancelled', { error: signal.reason });
        };
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
      },
      async pull(controller) {
        try {
          const chunk = await response.nextChunk();
          if (cancelled) return;
          if (chunk) {
            completion.feed(chunk);
            controller.enqueue(new Uint8Array(chunk));
            return;
          }
          signal.removeEventListener('abort', onAbort);
          open = false;
          await finish();
          if (cancelled) return;
          controller.close();
        } catch (error) {
          signal.removeEventListener('abort', onAbort);
          release();
          if (!cancelled) {
            controller.error(error);
            await report('transport_error', { error });
          }
        }
      },
      async cancel() {
        cancelled = true;
        signal.removeEventListener('abort', onAbort);
        if (!completion.done && !finishing) {
          release();
          await report('cancelled');
          return;
        }
        try {
          // OpenAI cancels at [DONE] without requiring HTTP EOF. Finish that
          // completed exchange; a genuine early cancellation still releases it.
          await finish();
        } finally {
          release();
        }
      },
    });
    return new Response(body, { status: response.status, headers: response.headers });
  };
}

// Spreading `require(...)` directly, rather than a variable holding it, is what
// lets Node's ESM loader see the binding's names, so that
// `import { Client } from '@undertext/capture'` works as well as the default import.
module.exports = { ...require('./binding.js'), undertextNotary, createFetch, captureContext };
