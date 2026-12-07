# Undertext Capture for Node.js

Capture model-provider calls and receive their evidence as bytes. Requires
Node.js 22 or later. This is early software; APIs and artifact formats may change.

```sh
npm install @undertext/capture@0.0.2
```

Witnessed calls send plaintext and credentials to the notary operator and
produce a signed receipt. Notarized calls keep them private from the notary
and produce an encrypted capture; sealing it later runs the TLSNotary proof.

See the [Node.js SDK guide](https://capture.undertext.sh/docs/sdk-node) for usage and
trust boundaries, and the [source tree](https://github.com/exalto-ai/capture-oss/tree/main/sdk)
for build instructions. This package uses native bindings, with platform
packages installed through npm's optional dependencies.
