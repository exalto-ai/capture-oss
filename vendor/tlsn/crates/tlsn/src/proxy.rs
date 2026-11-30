//! Proxy-specific proving and verifying logic.

use crate::Error as TlsnError;
use cipher::{Cipher, Keystream, aes::Aes128};
use futures::{AsyncRead, ready};
use hmac::{Hmac, Mac};
use hmac_sha256::Prf;
use mpc_tls::SessionKeys;
use mpz_core::bitvec::BitVec;
use mpz_memory_core::{
    Array, DecodeFutureTyped, MemoryExt, Vector, ViewExt,
    binary::{Binary, U8},
};
use mpz_vm_core::Vm;
use sha2::Sha256;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
};

mod prover;
pub(crate) use prover::ProxyProver;

mod verifier;
pub(crate) use verifier::ProxyVerifier;

const AES_GCM_START_COUNTER: u32 = 2;

/// TLS traffic secrets retained only by the prover for private chunk proofs.
/// Deferred proof callers may serialize them into a client-held encrypted
/// checkpoint; they are never sent to the verifier or decoded from the ZK VM.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PlainSessionKeys {
    pub(crate) client_write_key: [u8; 16],
    pub(crate) client_write_iv: [u8; 4],
    pub(crate) server_write_key: [u8; 16],
    pub(crate) server_write_iv: [u8; 4],
}

opaque_debug::implement!(PlainSessionKeys);

/// Derives the AES-128-GCM TLS 1.2 key block used by Proxy-TLS.
///
/// The ZK PRF already derives the same values for the proof. This native copy
/// stays local to the prover and lets an ephemeral child VM take the traffic
/// key as a new private input without disclosing it to the verifier.
pub(crate) fn derive_tls12_session_keys(
    master_secret: [u8; 48],
    client_random: [u8; 32],
    server_random: [u8; 32],
) -> PlainSessionKeys {
    fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .expect("HMAC-SHA256 accepts a TLS master secret of any length");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    let mut seed = b"key expansion".to_vec();
    seed.extend_from_slice(&server_random);
    seed.extend_from_slice(&client_random);

    let mut a = hmac(&master_secret, &seed);
    let mut key_block = Vec::with_capacity(40);
    while key_block.len() < 40 {
        let mut input = a.to_vec();
        input.extend_from_slice(&seed);
        key_block.extend_from_slice(&hmac(&master_secret, &input));
        a = hmac(&master_secret, &a);
    }

    PlainSessionKeys {
        client_write_key: key_block[..16]
            .try_into()
            .expect("TLS key block has a client write key"),
        server_write_key: key_block[16..32]
            .try_into()
            .expect("TLS key block has a server write key"),
        client_write_iv: key_block[32..36]
            .try_into()
            .expect("TLS key block has a client write IV"),
        server_write_iv: key_block[36..40]
            .try_into()
            .expect("TLS key block has a server write IV"),
    }
}

fn alloc_ghash_key(
    vm: &mut dyn Vm<Binary>,
    cipher: &mut Aes128,
) -> Result<Array<U8, 16>, TlsnError> {
    let zero_block: Array<U8, 16> = vm
        .alloc()
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.mark_public(zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.assign(zero_block, [0u8; 16])
        .map_err(|e| TlsnError::internal().with_source(e))?;
    vm.commit(zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    let ghash_key = cipher
        .alloc_block(vm, zero_block)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    Ok(ghash_key)
}

/// Controls how the master secret is marked in the VM during allocation.
enum MsVisibility {
    /// Prover knows the master secret value.
    Private,
    /// Verifier is blind to the master secret value.
    Blind,
}

/// Allocates all proxy-mode resources in the VM: master secret, PRF-derived
/// keys, ciphers, GHASH key, verify-data decode futures, and verify-data
/// checks.
fn alloc_proxy_refs<V: Vm<Binary>>(
    vm: &mut V,
    prf: &mut Prf,
    cf_vd_check: &mut VerifyDataCheck,
    sf_vd_check: &mut VerifyDataCheck,
    ms_visibility: MsVisibility,
) -> Result<References, TlsnError> {
    let ms: Array<U8, 48> = vm.alloc().map_err(|e| {
        TlsnError::internal()
            .with_msg("ms allocation failed")
            .with_source(e)
    })?;

    match ms_visibility {
        MsVisibility::Private => vm.mark_private(ms),
        MsVisibility::Blind => vm.mark_blind(ms),
    }
    .map_err(|e| TlsnError::internal().with_source(e))?;

    let prf_output = prf.alloc_ms(vm, ms).map_err(|e| {
        TlsnError::internal()
            .with_msg("prf allocation failed")
            .with_source(e)
    })?;

    let mut encrypt = Aes128::default();
    encrypt.set_key(prf_output.keys.client_write_key);
    encrypt.set_iv(prf_output.keys.client_iv);

    let mut decrypt = Aes128::default();
    decrypt.set_key(prf_output.keys.server_write_key);
    decrypt.set_iv(prf_output.keys.server_iv);

    let server_write_mac_key = alloc_ghash_key(vm, &mut decrypt)?;

    let keys = SessionKeys {
        client_write_key: prf_output.keys.client_write_key,
        client_write_iv: prf_output.keys.client_iv,
        server_write_key: prf_output.keys.server_write_key,
        server_write_iv: prf_output.keys.server_iv,
        server_write_mac_key,
    };

    let cf_vd = vm
        .decode(prf_output.cf_vd)
        .map_err(|e| TlsnError::internal().with_source(e))?;
    _ = vm
        .decode(prf_output.sf_vd)
        .map_err(|e| TlsnError::internal().with_source(e))?;

    cf_vd_check.alloc(vm, &mut encrypt, prf_output.cf_vd)?;
    sf_vd_check.alloc(vm, &mut decrypt, prf_output.sf_vd)?;

    Ok(References { ms, keys, cf_vd })
}

#[derive(Debug)]
struct References {
    pub(crate) ms: Array<U8, 48>,
    pub(crate) keys: SessionKeys,
    pub(crate) cf_vd: DecodeFutureTyped<BitVec, [u8; 12]>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TlsBytes {
    pub(crate) tls_sent: Vec<u8>,
    pub(crate) tls_recv: Vec<u8>,
    pub(crate) app_sent: Vec<u8>,
    pub(crate) app_recv: Vec<u8>,
}

/// An [`AsyncRead`] adapter that records all bytes read into a buffer.
///
/// Used to intercept TLS traffic as it flows through the proxy,
/// extending the parser's transcript buffers on the fly.
pub(crate) struct InspectReader<'a, R> {
    inner: R,
    buf: &'a mut Vec<u8>,
    first_read: Option<u64>,
    remaining_wire_bytes: Option<Arc<AtomicUsize>>,
}

#[derive(Debug, thiserror::Error)]
#[error("Proxy-TLS wire traffic exceeds the verifier limit")]
pub(crate) struct WireLimitExceeded;

pub(crate) fn is_wire_limit_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<WireLimitExceeded>())
}

impl<'a, R> InspectReader<'a, R> {
    pub(crate) fn new(
        inner: R,
        buf: &'a mut Vec<u8>,
        remaining_wire_bytes: Option<Arc<AtomicUsize>>,
    ) -> Self {
        Self {
            inner,
            buf,
            first_read: None,
            remaining_wire_bytes,
        }
    }

    pub(crate) fn first_read(&self) -> Option<u64> {
        self.first_read
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for InspectReader<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if let Some(remaining) = &this.remaining_wire_bytes
            && remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                    value.checked_sub(n)
                })
                .is_err()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                WireLimitExceeded,
            )));
        }
        if this.first_read.is_none() && n > 0 {
            let now = web_time::UNIX_EPOCH
                .elapsed()
                .expect("system time is available")
                .as_secs();
            this.first_read = Some(now);
        }
        this.buf.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod inspect_reader_tests {
    use std::io::Cursor;

    use futures::{AsyncReadExt, executor::block_on, io::AllowStdIo};

    use super::*;

    #[test]
    fn wire_budget_is_shared_across_directions_before_buffering() {
        let remaining = Arc::new(AtomicUsize::new(5));
        let mut sent = Vec::new();
        let mut received = Vec::new();
        let mut sent_reader = InspectReader::new(
            AllowStdIo::new(Cursor::new(b"abc")),
            &mut sent,
            Some(remaining.clone()),
        );
        let mut received_reader = InspectReader::new(
            AllowStdIo::new(Cursor::new(b"def")),
            &mut received,
            Some(remaining),
        );
        block_on(async {
            sent_reader.read_to_end(&mut Vec::new()).await.unwrap();
            let error = received_reader
                .read_to_end(&mut Vec::new())
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        });
        assert_eq!(sent, b"abc");
        assert!(received.is_empty());
    }
}

#[derive(Debug, Default)]
pub(crate) struct VerifyDataCheck {
    state: InnerState,
}

#[derive(Default)]
enum InnerState {
    #[default]
    Init,
    Alloc {
        keystream: Keystream<Array<U8, 8>, Array<U8, 4>, Array<U8, 16>>,
        ciphertext_vd: Array<U8, 16>,
        expected_vd: Array<U8, 12>,
        actual_vd: Vector<U8>,
    },
    Assigned {
        expected_vd: Array<U8, 12>,
        actual_vd: Array<U8, 12>,
    },
}

opaque_debug::implement!(InnerState);

impl VerifyDataCheck {
    pub(crate) fn alloc(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        cipher: &mut Aes128,
        expected_vd: Array<U8, 12>,
    ) -> Result<(), TlsnError> {
        let InnerState::Init = self.state else {
            return Err(TlsnError::internal().with_msg("unable to alloc verify data check"));
        };

        let ciphertext_vd: Array<U8, 16> = vm
            .alloc()
            .map_err(|e| TlsnError::internal().with_source(e))?;
        vm.mark_public(ciphertext_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?;

        let keystream = cipher
            .alloc_keystream(vm, 16)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        let actual_vd = keystream
            .apply(vm, Vector::from(ciphertext_vd))
            .map_err(|e| TlsnError::internal().with_source(e))?;

        drop(
            vm.decode(actual_vd)
                .map_err(|e| TlsnError::internal().with_source(e))?,
        );

        self.state = InnerState::Alloc {
            keystream,
            ciphertext_vd,
            expected_vd,
            actual_vd,
        };
        Ok(())
    }

    pub(crate) fn assign(
        &mut self,
        vm: &mut dyn Vm<Binary>,
        explicit_nonce: &[u8],
        ciphertext_vd: &[u8],
    ) -> Result<(), TlsnError> {
        let InnerState::Alloc {
            expected_vd,
            ciphertext_vd: ciphertext_vd_ref,
            actual_vd,
            keystream,
        } = &mut self.state
        else {
            return Err(TlsnError::internal().with_msg("unable to assign verify data check"));
        };
        let explicit_nonce = explicit_nonce
            .try_into()
            .map_err(|e| TlsnError::internal().with_source(e))?;
        let ciphertext_vd: [u8; 16] = ciphertext_vd
            .try_into()
            .map_err(|e| TlsnError::internal().with_source(e))?;

        keystream
            .assign(vm, explicit_nonce, || AES_GCM_START_COUNTER.to_be_bytes())
            .map_err(|e| TlsnError::internal().with_source(e))?;

        vm.assign(*ciphertext_vd_ref, ciphertext_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?;
        vm.commit(*ciphertext_vd_ref)
            .map_err(|e| TlsnError::internal().with_source(e))?;

        // split off the handshake header first.
        let actual_vd = actual_vd.split_off(4);
        let actual_vd =
            Array::try_from(actual_vd).map_err(|e| TlsnError::internal().with_source(e))?;

        self.state = InnerState::Assigned {
            expected_vd: *expected_vd,
            actual_vd,
        };

        Ok(())
    }

    pub(crate) fn check(self, vm: &mut dyn Vm<Binary>) -> Result<(), TlsnError> {
        let InnerState::Assigned {
            expected_vd,
            actual_vd,
        } = self.state
        else {
            return Err(TlsnError::internal().with_msg("unable to check verify data"));
        };

        let expected_vd = vm
            .get(expected_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?
            .ok_or(TlsnError::internal().with_msg("could not retrieve expected verify data"))?;

        let actual_vd = vm
            .get(actual_vd)
            .map_err(|e| TlsnError::internal().with_source(e))?
            .ok_or(TlsnError::internal().with_msg("could not retrieve actual verify data"))?;

        if expected_vd != actual_vd {
            return Err(TlsnError::user().with_msg("verify data check failed"));
        }

        Ok(())
    }
}
