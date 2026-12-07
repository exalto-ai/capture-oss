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

Python and Node.js packages are published as `0.0.2`. Install them in your project:

```sh
pip install 'undertext-capture[httpx2]==0.0.2'
npm install @undertext/capture@0.0.2
```

Prebuilt packages support Linux x64/ARM64 (glibc 2.28 or later) and Apple
Silicon macOS 11 or later. Python requires 3.11 or later; Node.js requires 22
or later. Rust applications use the pinned Git dependency [below](#use).
For development and source builds, see [Build and test](#build-and-test).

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
client would retry as a new, paid request: the adapters report that failure separately.

### Observe an attempt

Pass `on_attempt_complete` to either Python transport or `onAttemptComplete`
to Node's `createFetch`. Since `0.0.2` it replaces the error-only callback,
`on_error` or `onError`. Each selected HTTP attempt gets a fresh attempt ID, including retries
inside the provider client. In Python, use `AsyncCaptureTransport` for callbacks
that return awaitables. Requests declined by the capture predicate are
forwarded without an attempt record.

| Outcome | When it is reported |
| --- | --- |
| `provider_error` | A non-2xx status arrives, even if the caller never reads the body. |
| `transport_error` | Sending the request or reading the response failed. The original error still reaches the caller. |
| `cancelled` | The adapter observes cancellation before it collects the artifact. |
| `artifact_error` | The adapter failed to collect evidence for a completed exchange. |
| `handler_error` | The application’s artifact handler raised or rejected. |
| `artifact_accepted` | The artifact handler returned successfully, including any awaited storage operation. |

The callback receives `attempt_id`, the request’s local `context`, and
`outcome`, plus `http_status` and `trace_id` once a response exists,
`artifact_kind` once an artifact exists, and the original `error` when
available. Node uses camelCase field names. For example, group results by an
application request ID in `context` and distinguish retries by `attempt_id`.

These are unsigned local observations. A Trace ID alone does not establish that
evidence was saved. The callback runs once when the evidence outcome becomes
known. An abandoned stream or a process exit can leave the outcome unknown.
The default handler logs artifact and handler failures by attempt ID. A failing
completion callback is logged without retrying the provider call.

The failures a caller can act on carry a code: `not_capturable`,
`allowance_exhausted`, `unauthorized` or `unavailable`. Python raises a
`CaptureError` subclass for each, Node.js sets `error.code`, and Rust returns it
from `ErrorCode::of`.

Rust applications currently use a pinned Git dependency. Put both entries in
the **application's workspace-root** `Cargo.toml`; Cargo ignores patches in a
dependency's manifest. The parser patch prevents stack exhaustion while
reading transcripts and must use the same public revision as the SDK:

```toml
[dependencies]
undertext-capture = { git = "https://github.com/exalto-ai/capture-oss", rev = "dd71dbc565dbc005da9059e0038022ad01874af1" }

[patch."https://github.com/tlsnotary/tlsn-utils"]
spansy = { git = "https://github.com/exalto-ai/capture-oss", rev = "dd71dbc565dbc005da9059e0038022ad01874af1" }
```

The independent [`git-consumer`](rust/examples/git-consumer) application
checks this configuration without contacting a provider or notary:

```sh
cargo run --locked --release --manifest-path rust/examples/git-consumer/Cargo.toml
```

## Local proxy

`undertext-capture proxy` runs the Rust SDK behind a loopback server, so an
agent you can't change, such as Claude Code or Codex, records through it. It
serves the same fixed routes as `capture-server` and writes each call's
artifact to `--dir` once the response ends.

Download the CLI archive for your platform from the [0.0.2 release](https://github.com/exalto-ai/capture-oss/releases/tag/v0.0.2),
extract it, and put `undertext-capture` on your `PATH`.

```bash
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

## Package preparation

The current package version is `0.0.2`. The **SDK packages** GitHub Actions
workflow builds Python wheels, npm tarballs, and CLI archives for Linux
x64/ARM64 (glibc 2.28 or later) and macOS Apple Silicon. It runs on packaging
pull requests and manual dispatch, and uploads build artifacts without
publishing. It builds Python wheels from the source archive and tests
installed packages outside the checkout. Other platforms require a source
build. CLI archives include the executable and license notices; extract one
and put `undertext-capture` on your `PATH`.

For a local Python packaging check, run in `python/`:

```sh
cargo install cargo-about --version 0.9.2 --locked --features cli --bin cargo-about
../../tooling/licenses/generate.sh Cargo.toml LICENSES/THIRD-PARTY-NOTICES.txt
maturin build --sdist --release --locked --out dist
python -m twine check dist/*
```

For npm, collect each target's release `.node` file and the generated
`binding.js`/`binding.d.ts` into one directory, then run in `js/`:

```sh
../../tooling/licenses/generate.sh Cargo.toml /absolute/path/to/native-artifacts/THIRD-PARTY-NOTICES.txt
npm run pack:platforms -- /absolute/path/to/native-artifacts /absolute/path/to/tarballs
```

This requires every configured target, produces a small root package with
exact-version optional platform dependencies, and never publishes. Publish
the platform tarballs before the root tarball when the release is ready.
The source npm manifest is marked private; publish the assembled tarballs.

The notice generator scans the locked dependencies for all supported targets.
Its checksummed license clarifications live in `tooling/licenses/about.toml`;
review and update them when dependency licensing changes. The generated
notices are included in each wheel, npm platform package, and CLI archive.

Registry uploads use `NPM_TOKEN` and `PYPI_API_TOKEN` in the development
repository's Actions secrets. The first release uses the `exalto-ai` PyPI
account and the `undertext` npm organization. The Rust SDK remains a Git
dependency; the CLI is distributed as binaries and can also be built from
the public source. No crates.io upload is needed for this release.

Before an upload, tag the corresponding public `capture-oss` revision. The
public mirror rewrites commits, so its commit IDs differ from the development
repository. Each release `X.Y.Z` uses the public `vX.Y.Z` tag.
