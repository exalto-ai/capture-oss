# Undertext Capture, open source

[![Public Runtime CI](https://github.com/exalto-ai/capture-oss/actions/workflows/ci.yml/badge.svg)](https://github.com/exalto-ai/capture-oss/actions/workflows/ci.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE-MIT)

The open-source foundation of **Undertext Capture** and the **Undertext Capture Protocol (UCP)**.
Capture model-provider HTTP exchanges, seal them with Undertext's notary or a
compatible self-hosted notary, and verify portable Traces.

The public source includes the capture SDKs for Rust, Python and Node.js, the
capture server and its dashboard, the generic remote notary, and protocol and
verification code. Undertext’s hosted accounts, billing, uploads, and sharing
implementation are proprietary and maintained separately. The capture engine
keeps optional clients for hosted admission and the notary Registry, and hosted
notary admission integrates through the notary
server's admission-policy seam. Self-hosting does not require an Undertext account.

## Get started

- [Capture from your own code with the SDKs](sdk/README.md)
- [Build the capture server](#build-from-source)
- [Run your own notary](docs/self-hosting.md)
- [Read the architecture and trust model](docs/architecture.md)
- [Understand Trace formats and verification](docs/artifact-formats.md)

This is pre-release software. Compatibility and artifact formats may change.

Undertext's notary, gateway and web app are a hosted service with their own
[terms](https://capture.undertext.sh/terms) and
[privacy policy](https://capture.undertext.sh/privacy), which apply when this
software talks to them. The software itself is under the [license below](#license).

## Trust boundary

The capture service (an SDK in your process, or a capture server) sees
plaintext model traffic and provider credentials. The remote notary resolves
and connects to allowlisted provider hosts. In Notarized mode it must not
receive plaintext or credentials. In the optional Witnessed mode it receives
both over TLS, relays the exchange, and signs a receipt over the redacted
request and response: trust in the notary operator, not a proof. A
`.llmcapture` is sensitive, vault-encrypted retry state capable of
reconstructing the original request; a Sealed `.llmtrace` contains selectively
disclosed evidence. Never treat the two as interchangeable. See the
[trust model](docs/architecture.md) before sharing a Trace.

## Build from source

The capture server requires Rust 1.100.0 and a C toolchain:

```bash
git clone https://github.com/exalto-ai/capture-oss.git
cd capture-oss
cargo install --locked --path crates/capture-server --bin capture-server
```

`capture-server` runs only as a replicated server on PostgreSQL and S3; see
[cluster operations](docs/cluster-operations.md).

Dashboard development additionally requires Node.js 24 and npm:

```bash
npm --prefix apps/admin-dashboard ci
npm --prefix apps/admin-dashboard run build
```

[Public CI](https://github.com/exalto-ai/capture-oss/actions/workflows/ci.yml)
runs Rust formatting, linting, and tests and builds the dashboard from this
repository. Run the Runtime tests locally with:

```bash
cargo test --locked --workspace --all-targets --all-features
```

## Development and feedback

Use [public issues](https://github.com/exalto-ai/capture-oss/issues) for bugs
and suggestions. Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

Development happens in Undertext’s private monorepo, and every change to this
tree is published here, with its history, once it passes validation there.
Public pull requests are welcome; an accepted change is applied in the monorepo
and arrives here through that sync.

The [0.0.2 release](https://github.com/exalto-ai/capture-oss/releases/tag/v0.0.2) provides CLI binaries for Linux x64/ARM64 and Apple Silicon macOS. Python and Node.js packages are also available; see the [SDKs](sdk/README.md). The capture server and notary build from source as above.

## License

Exalto-authored runtime source is [MIT licensed](LICENSE-MIT).
Vendored components retain their original licenses and notices; see
[third-party notices](THIRD-PARTY-NOTICES.md).
