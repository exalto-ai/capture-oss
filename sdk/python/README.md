# Undertext Capture for Python

Capture model-provider calls and receive their evidence as bytes. Requires
Python 3.11 or later. This is early software; APIs and artifact formats may change.

```sh
pip install 'undertext-capture[httpx2]==0.0.2'
```

Witnessed calls send plaintext and credentials to the notary operator and
produce a signed receipt. Notarized calls keep them private from the notary
and produce an encrypted capture; sealing it later runs the TLSNotary proof.

See the [Python SDK guide](https://capture.undertext.sh/docs/sdk-python) for usage and
trust boundaries, and the [source tree](https://github.com/exalto-ai/capture-oss/tree/main/sdk)
for build instructions. Installation from a source archive requires Rust and
network access to the pinned Rust dependencies.
