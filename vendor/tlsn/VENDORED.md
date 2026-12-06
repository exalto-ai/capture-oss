# Vendored TLSNotary

This directory is <https://github.com/tlsnotary/tlsn> at release
`v0.1.0-beta.1`, commit `40a069565a2eaecbb5e691dbc634be20e8498daf`
(2026-11-14), plus the local patches below. `LICENSE-APACHE` and
`LICENSE-MIT` are added here to credit TLSNotary.

Upstream files that repository ignore rules exclude are absent: the test
private keys (`*.key`) under `crates/server-fixture/` and
`crates/tls-server-fixture/`, and `crates/harness/static/index.html`.

## Local patches

1. **Bounded private transcript proofs.** Chunked private hash commitments,
   each proved in an independent child VM bound to the session keys, so
   prover and verifier memory stays bounded for large transcripts.
   `core/src/config/{prove,verifier}.rs`, and in `tlsn/src/`: `deps*`,
   `map.rs`, `tag.rs`, `proxy*`, `prover*`, `verifier*`, and
   `transcript_internal/commit/{binding,hash}.rs`.
2. **Deferred proof finalization.** The client keeps
   `DeferredProverState` after the Proxy-TLS session ends and later proves
   to a fresh verifier. `tlsn/src/deferred.rs`, `session.rs`, `prover*`,
   `verifier*`. Deferred finalization does not run tlsn's version handshake.
3. **Finalization progress.** `DeferredProofProgress` reports authenticated
   bytes and commitments. `tlsn/src/deferred.rs`, `prover/prove.rs`.
4. **Out-of-bounds commitment check in batched verification.** Upstream
   bounds commitment ranges in `verify_plaintext`, but
   `verify_plaintext_batched` clips ranges to each batch before calling it.
   It now rejects ranges past the transcript itself.
   `tlsn/src/verifier/verify.rs`.
5. **Package version suffix.** The verifier rejects a prover whose `tlsn`
   package version differs from its own. `crates/tlsn/Cargo.toml` carries an
   `.undertext.N` suffix; increment `N` whenever a rebase or patch changes the
   wire protocol. The check runs inside the tlsn session, so it only helps
   while upstream's session and mux framing still interoperate. Deferred
   finalization does not run it.
6. **RustCrypto curve crates 0.14.** `k256` and `p256` 0.13 depend on
   `crypto-bigint` 0.5, whose supposedly constant-time arithmetic can take
   secret-dependent branches (RUSTSEC-2026-0387). The notary's attestation
   signer and the MPC key exchange now use 0.14, with its renamed SEC1 point
   API and `Generate` trait. SEC1 points, signatures and serialized public
   keys keep their encodings, so the wire protocol is unchanged.
   `Cargo.toml`, `attestation/src/signing.rs`, `components/key-exchange/`,
   `mpc-tls/src/leader.rs`.
7. **Bounded Proxy-TLS relay.** `Verifier::run_bounded` gives the notary a
   shared wire-byte limit across both relay directions. `InspectReader`
   rejects excess traffic before forwarding or recording it, so an admitted
   client cannot fill transcript buffers before Capture checks authenticated
   application bytes. `tlsn/src/{proxy,verifier}.rs`. This is a local policy
   check and does not change the wire format. Budget exhaustion is fatal in
   either direction, even while waiting for the prover to finish.

## Client and notary compatibility

A protocol-changing rebase must also give TLSNotary sessions new mode numbers
in `capture-core`'s notary prelude (`NOTARY_MODE_CAPTURE` and
`NOTARY_MODE_NOTARIZATION`). The notary then refuses a mismatched client at
the prelude. Otherwise both sides wait inside an incompatible session, and
each stalled client holds a notary session slot until the session timeout.
The rebase onto `v0.1.0-beta.1` changed the mpz GHASH byte order, so it
retired modes 5 and 6 (an earlier rebase retired 2 and 3).

## Rebasing

In a clone of upstream, commit this tree (with the files above restored or
deleted to match upstream) onto the base commit, merge the new upstream
commit, resolve conflicts, and copy the result back. Drop any patch upstream
has absorbed, update the base commit above, increment the version suffix and
the prelude modes, and run the vendored `tlsn` and `tlsn-core` tests: CI runs
only the `oss` workspace, not these crates' own tests.

## Deferred HTTP header predicate

Capture's deferred prover and verifier can run a private CR/LF check over
specified sent and received positions. Each bounded child VM authenticates
its plaintext references against the original ciphertext and root key binding.
It opens a Boolean for at most 1,024 bytes at a time. The application signs
the exact directional ranges only after every check succeeds. See
`tlsn/src/transcript_internal/commit/delimiter.rs`. Revision
`.undertext.2` uses Capture prelude modes 9 and 10.
