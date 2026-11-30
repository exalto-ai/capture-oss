# Undertext Capture SDKs

Send a model-provider request through a notary from your own code, and get the
provider's response back together with its evidence as bytes. Where those
bytes go (S3, a database, a file) is up to you.

| Package | Tree | |
| --- | --- | --- |
| Rust | [`rust`](rust) | `undertext-capture`, the only implementation |
| Python | [`python`](python) | `undertext_capture`: PyO3 bindings plus `httpx2` transports |
| Node.js | [`js`](js) | `@undertext/capture`: napi-rs bindings plus a `fetch` for SDK clients |
| CLI | [`cli`](cli) | `undertext-capture`: a loopback proxy over the Rust SDK, for agents you can't change |

No packages are published yet; build them from this tree (below).

## Trust boundary

Your process is the capture service: it holds the prompt, the response and the
provider credential. Choose a mode per call:

- **Witnessed** (`witness`): your process sends the request, credential
  included, to the notary over TLS. The notary relays the exchange and signs a
  receipt over the redacted request and response. The artifact is a Sealed
  `.llmtrace` straight away. This is trust in the notary operator, not a
  cryptographic proof.
- **Notarized** (`capture`): Proxy-TLS. The notary relays encrypted TLS records
  and never receives plaintext or credentials. The artifact is a `.llmcapture`:
  the private checkpoint, encrypted under a 32-byte `CaptureKey` you keep. It
  can rebuild the original request, credential included, so store it like the
  credential itself. No proof runs during the call.
- **Sealing** (`notarize`): turns a `.llmcapture` into a Notarized `.llmtrace`
  whenever you need to prove that exchange. It runs the TLSNotary proof with
  the notary, so it takes far longer than the call and uses much more CPU and
  memory.

`verify` checks a `.llmtrace` offline against the notary's key, without
contacting the provider or the notary. By default, only `POST` requests to
`api.openai.com`, `chatgpt.com`, `api.anthropic.com`, `api.deepseek.com`,
`openrouter.ai` and `generativelanguage.googleapis.com` (Gemini's
OpenAI-compatible chat endpoint) can be captured, and only a successful (2xx)
response can be sealed.

Organization owners manage exact domains in **Settings → Allowed endpoints**.
Default domains can be disabled, including all of them. Paid organizations can
add custom HTTPS gateways on port 443; buying sealing credits alone does not
qualify. The SDK fetches the organization policy automatically before each new
hosted capture, and the notary independently enforces the current policy at
admission. Inspect it with `client.allowed_provider_hosts()` in Python,
`await client.allowedProviderHosts()` in Node.js, or
`client.allowed_provider_hosts().await?` in Rust. Self-hosted notaries return no
discovery list (`None`/`null`); their operator's allowlist is authoritative.

Set your provider client's base URL to the gateway, including any path prefix.
No SDK host opt-in is needed. Hosted endpoints must resolve only to public IPs
and present a publicly trusted certificate. Evidence identifies the gateway's
authenticated hostname, not its claimed upstream provider or model. Custom hosts
receive no provider-specific public-package credential-check exemptions.
Capture-server routes remain fixed, but the organization policy also restricts
their new Witnessed and Notarized sessions. Existing captures remain sealable.

## Notaries

- `Notary.undertext(api_key)` uses Undertext's notary, found through Undertext's
  Registry, which it reads again when a notary signs with a key the copy
  doesn't list yet and before every seal. Each session is charged
  to the organization that owns the API key (scopes `capture:request` and
  `notarization:request`), or to a small allowance for your network address
  without one.
- `Notary(endpoint, public_key)` uses a notary you run (see
  [self-hosting](../docs/self-hosting.md)): `tls://host:port`, or `tcp://` on
  loopback, and its hex public key. A Trace your own notary signs is only as
  trustworthy to others as that key is.

## Use

Python, with any client that accepts an `httpx2` client:

```python
import os

import httpx2
from anthropic import Anthropic
from undertext_capture import Client, Notary
from undertext_capture.transport import CaptureTransport

def keep(artifact):  # artifact.trace_id, .kind, .extension, .data
    bucket.put_object(Key=f"traces/{artifact.trace_id}.{artifact.extension}", Body=artifact.data)

client = Client(Notary.undertext(api_key=os.environ["UNDERTEXT_CAPTURE_API_KEY"]))
anthropic = Anthropic(http_client=httpx2.Client(
    transport=CaptureTransport(client, mode="witnessed", on_artifact=keep),
))
```

Node.js (an ES module), with any client that accepts a `fetch`:

```js
import OpenAI from 'openai';
import { CaptureKey, Client, createFetch, undertextNotary } from '@undertext/capture';

const client = new Client(await undertextNotary(process.env.UNDERTEXT_CAPTURE_API_KEY));
const key = CaptureKey.fromBytes(Buffer.from(process.env.CAPTURE_KEY, 'base64'));
const openai = new OpenAI({
  fetch: createFetch(client, { mode: 'notarized', key, onArtifact: (a) => save(a) }),
});

// Later, when you need to prove one exchange:
const trace = await client.notarize(captureBytes, key);
```

Rust:

```rust
let client = undertext_capture::Client::new(undertext_capture::Notary::undertext(Some(&api_key)).await?);
let response = client.witness(undertext_capture::Request::post(url, headers, body)).await?;
let (body, artifact) = response.finish().await?;
```

The artifact arrives once the response body has been read to the end. A
provider error response reaches your code unchanged but produces no artifact.
A failure to produce or keep an artifact never fails the model call, which a
client would retry as a new, paid request: the Python transports and
`createFetch` pass it to `on_error` / `onError`, which logs it by default.

The failures a caller can act on carry a code: `not_capturable`,
`allowance_exhausted`, `unauthorized` or `unavailable`. Python raises a
`CaptureError` subclass for each, Node.js sets `error.code`, and Rust returns it
from `ErrorCode::of`.

## Local proxy

`undertext-capture proxy` runs the Rust SDK behind a loopback server, so an
agent you can't change, such as Claude Code or Codex, records through it. It
serves the same fixed routes as `capture-server` and writes each call's
artifact to `--dir` once the response ends.

```bash
cargo install --locked --path cli
undertext-capture proxy --dir captures
ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude
```

The default is Notarized: the notary never receives plaintext or credentials,
and each `.llmcapture` is encrypted under a capture key the CLI creates at
`~/.config/undertext-capture/capture.key` (or `--key-file`). `--witnessed`
writes Sealed `.llmtrace` files instead, and the notary then receives each
request, credential included. `undertext-capture seal` turns a capture into a
`.llmtrace`, and `undertext-capture verify` checks one.

## Build and test

```bash
cargo test --manifest-path ../Cargo.toml -p undertext-capture -p undertext-capture-cli
```

```bash
cd python
python3 -m venv .venv && .venv/bin/pip install maturin httpx2
VIRTUAL_ENV="$PWD/.venv" .venv/bin/maturin develop
.venv/bin/python -m unittest discover -s tests
```

```bash
cd js
npm ci && npm run build && npm test
```

The Python and Node packages are separate Cargo workspaces, so building the
runtime never needs Python or Node.
