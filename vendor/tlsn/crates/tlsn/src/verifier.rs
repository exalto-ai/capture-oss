//! Verifier.

pub mod state;
pub(crate) mod verify;

pub use tlsn_core::{VerifierOutput, webpki::ServerCertVerifier};

use crate::{
    Error, Mpc, PROXY_STREAM_PREFIX, Proxy, Result,
    deps::{VerifierDeps, VerifierMpcDeps, VerifierProxyDeps},
    msg::{ProveRequestMsg, Response, TlsCommitRequestMsg},
    proxy::{InspectReader, is_wire_limit_error},
    session::SessionClosure,
    tag::verify_tags_streaming,
    transcript_internal::commit::hash::supports_streaming_hash_alg,
    transport::is_transport_gone,
};
use futures::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt,
    future::{Either, select},
};
use mpz_common::Context;
use rangeset::{ops::Set, set::RangeSet};
use serio::{SinkExt, stream::IoStreamExt};
use std::{
    marker::PhantomData,
    sync::{Arc, atomic::AtomicUsize},
};
use tlsn_core::{
    config::{
        prove::ProveRequest,
        tls_commit::{TlsCommitConfig, mpc::MpcTlsConfig, proxy::ProxyTlsConfig},
        verifier::VerifierConfig,
    },
    connection::{ConnectionInfo, ServerName},
    transcript::{ContentType, Direction, Record, TlsTranscript},
};
use tlsn_mux::Handle;
use tracing::{Span, debug, info, info_span, instrument, warn};

/// Information about the TLS session.
#[derive(Debug)]
pub struct SessionInfo {
    /// Server's name.
    pub server_name: ServerName,
    /// Connection information.
    pub connection_info: ConnectionInfo,
}

fn application_data_len(records: &[Record]) -> usize {
    records
        .iter()
        .filter(|record| record.typ == ContentType::ApplicationData)
        .map(|record| record.ciphertext.len())
        .sum()
}

fn validate_private_chunk_request(
    request: &ProveRequest,
    config: &VerifierConfig,
    sent_len: usize,
    recv_len: usize,
) -> Result<()> {
    let tlsn_core::config::prove::TranscriptProofMode::ChunkedPrivate { max_chunk_bytes } =
        request.transcript_proof_mode()
    else {
        return Ok(());
    };

    if max_chunk_bytes == 0 {
        return Err(Error::user().with_msg("private chunk size must be non-zero"));
    }
    if max_chunk_bytes > config.max_chunked_private_bytes() {
        return Err(Error::user().with_msg(format!(
            "private proof chunk ({max_chunk_bytes} bytes) exceeds verifier limit ({} bytes)",
            config.max_chunked_private_bytes()
        )));
    }
    if request
        .reveal()
        .is_some_and(|(sent, recv)| !sent.is_empty() || !recv.is_empty())
    {
        return Err(Error::user().with_msg("private chunk proofs cannot reveal transcript bytes"));
    }

    let Some(commitments) = request.transcript_commit() else {
        return Err(Error::user().with_msg("private chunk proofs require hash commitments"));
    };
    let mut total = 0usize;
    let mut sent_seen = RangeSet::default();
    let mut recv_seen = RangeSet::default();
    let mut count = 0usize;
    for (direction, index, alg) in commitments.iter_hash() {
        if index.is_empty() {
            return Err(Error::user().with_msg("private chunk commitment must not be empty"));
        }
        count += 1;
        if count > config.max_chunked_private_commitments() {
            return Err(Error::user().with_msg(format!(
                "private chunk commitment count ({count}) exceeds verifier limit ({})",
                config.max_chunked_private_commitments()
            )));
        }
        if !supports_streaming_hash_alg(*alg) {
            return Err(Error::user().with_msg(format!(
                "private chunk proofs do not support hash algorithm {alg:?}"
            )));
        }
        if index.len() > max_chunk_bytes {
            return Err(Error::user().with_msg("private chunk exceeds configured size"));
        }
        let transcript_len = match direction {
            Direction::Sent => sent_len,
            Direction::Received => recv_len,
        };
        if index.end().unwrap_or(0) > transcript_len {
            return Err(Error::user().with_msg("private chunk exceeds transcript bounds"));
        }
        total = total.checked_add(index.len()).ok_or_else(|| {
            Error::user().with_msg("private chunk commitment bytes overflow verifier policy")
        })?;
        if total > config.max_total_chunked_private_bytes() {
            return Err(Error::user().with_msg(format!(
                "private chunk commitments ({total} bytes) exceed verifier total limit ({} bytes)",
                config.max_total_chunked_private_bytes()
            )));
        }
        let seen = match direction {
            Direction::Sent => &mut sent_seen,
            Direction::Received => &mut recv_seen,
        };
        if seen.intersection(index).next().is_some() {
            return Err(Error::user().with_msg("private chunk commitments must not overlap"));
        }
        seen.union_mut(index);
    }
    if count == 0 {
        return Err(Error::user().with_msg("private chunk proofs require hash commitments"));
    }

    Ok(())
}

/// A Verifier instance.
pub struct Verifier<T: state::VerifierState = state::Initialized> {
    config: VerifierConfig,
    span: Span,
    ctx: Option<Context>,
    mux_handle: Handle,
    closure: Arc<SessionClosure>,
    state: T,
}

impl Verifier<state::Initialized> {
    /// Creates a new verifier.
    ///
    /// # Arguments
    ///
    /// * `ctx` - A thread context.
    /// * `mux_handle` - A handle for the multiplexer.
    /// * `config` - The configuration for the verifier.
    pub(crate) fn new(
        ctx: Context,
        mux_handle: Handle,
        config: VerifierConfig,
        closure: Arc<SessionClosure>,
    ) -> Self {
        let span = info_span!("verifier");
        Self {
            config,
            span,
            ctx: Some(ctx),
            mux_handle,
            closure,
            state: state::Initialized,
        }
    }

    /// Starts the TLS commitment protocol.
    ///
    /// This initiates the TLS commitment protocol, receiving the prover's
    /// configuration and providing the opportunity to accept or reject it.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn commit(mut self) -> Result<VerifierCommitStart> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("commitment protocol context was dropped"))?;

        // Receives protocol configuration from prover to perform compatibility
        // check.
        let TlsCommitRequestMsg { config, version } =
            ctx.io_mut().expect_next().await.map_err(|e| {
                Error::io()
                    .with_msg("commitment protocol failed to receive request")
                    .with_source(e)
            })?;

        if version != *crate::VERSION {
            let msg = format!(
                "prover version does not match with verifier: {version} != {}",
                *crate::VERSION
            );
            ctx.io_mut()
                .send(Response::err(Some(msg.clone())))
                .await
                .map_err(|e| {
                    Error::io()
                        .with_msg("commitment protocol failed to send version mismatch response")
                        .with_source(e)
                })?;

            return Err(Error::config().with_msg(msg));
        }

        let verifier = match &config {
            TlsCommitConfig::Mpc(_) => VerifierCommitStart::Mpc(Verifier {
                config: self.config,
                span: self.span,
                ctx: Some(ctx),
                mux_handle: self.mux_handle,
                closure: self.closure,
                state: state::CommitStart {
                    config,
                    _pd: PhantomData,
                },
            }),
            TlsCommitConfig::Proxy(_) => VerifierCommitStart::Proxy(Verifier {
                config: self.config,
                span: self.span,
                ctx: Some(ctx),
                mux_handle: self.mux_handle,
                closure: self.closure,
                state: state::CommitStart {
                    config,
                    _pd: PhantomData,
                },
            }),
            _ => return Err(Error::config().with_msg("unknown protocol requested")),
        };

        Ok(verifier)
    }
}

/// Commit started verifiers for different protocols.
pub enum VerifierCommitStart {
    /// Verifier for MPC protocol.
    Mpc(Verifier<state::CommitStart<Mpc>>),
    /// Verifier for Proxy protocol.
    Proxy(Verifier<state::CommitStart<Proxy>>),
}

impl<P> Verifier<state::CommitStart<P>> {
    /// Accepts the proposed protocol configuration.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn accept(mut self) -> Result<Verifier<state::CommitAccepted<P>>> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("commitment protocol context was dropped"))?;

        ctx.io_mut().send(Response::ok()).await.map_err(|e| {
            Error::io()
                .with_msg("commitment protocol failed to send acceptance")
                .with_source(e)
        })?;

        let mut deps = VerifierDeps::new(&self.state.config, ctx);
        deps.setup().await?;

        debug!("setup complete");

        let verifier = Verifier {
            config: self.config,
            span: self.span,
            ctx: None,
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::CommitAccepted {
                deps,
                _pd: PhantomData,
            },
        };

        Ok(verifier)
    }

    /// Rejects the proposed protocol configuration.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn reject(mut self, msg: Option<&str>) -> Result<()> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("commitment protocol context was dropped"))?;

        ctx.io_mut().send(Response::err(msg)).await.map_err(|e| {
            Error::io()
                .with_msg("commitment protocol failed to send rejection")
                .with_source(e)
        })?;

        Ok(())
    }
}

impl Verifier<state::CommitStart<Mpc>> {
    /// Returns the commit config.
    pub fn config(&self) -> &MpcTlsConfig {
        let TlsCommitConfig::Mpc(config) = &self.state.config else {
            unreachable!("mpc-tls received incorrect config")
        };
        config
    }
}

impl Verifier<state::CommitStart<Proxy>> {
    /// Returns the commit config.
    pub fn config(&self) -> &ProxyTlsConfig {
        let TlsCommitConfig::Proxy(config) = &self.state.config else {
            unreachable!("proxy-tls received incorrect config")
        };
        config
    }
}

impl Verifier<state::CommitAccepted<Mpc>> {
    /// Runs the verifier until the TLS connection is closed.
    ///
    /// This method is used for MPC mode only.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn run(self) -> Result<Verifier<state::Committed>> {
        let closure = self.closure.clone();
        match select(Box::pin(self.run_inner()), Box::pin(closure.closed())).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => {
                Err(Error::io().with_msg("session closed while the verifier was running"))
            }
        }
    }

    async fn run_inner(self) -> Result<Verifier<state::Committed>> {
        let VerifierDeps::Mpc(VerifierMpcDeps { vm, mpc_tls, keys }) = self.state.deps else {
            unreachable!("mpc-tls received incorrect deps")
        };

        info!("starting MPC-TLS");
        let (mut ctx, tls_transcript) = mpc_tls.run().await.map_err(|e| {
            Error::internal()
                .with_msg("mpc-tls execution failed")
                .with_source(e)
        })?;

        info!("finished MPC-TLS");

        {
            let mut vm = vm.try_lock().expect("VM should not be locked");

            debug!("finalizing mpc");

            vm.finalize(&mut ctx).await.map_err(|e| {
                Error::internal()
                    .with_msg("mpc finalization failed")
                    .with_source(e)
            })?;

            debug!("mpc finalized");
        }

        // Pull out ZK VM.
        let (_, mut vm) = Arc::into_inner(vm)
            .expect("vm should have only 1 reference")
            .into_inner()
            .into_inner();
        let keys = keys.expect("keys should be available");

        // Authenticate received records in bounded batches before accepting
        // any transcript proof from the prover.
        verify_tags_streaming(
            &mut ctx,
            &mut vm,
            (keys.server_write_key, keys.server_write_iv),
            keys.server_write_mac_key,
            tls_transcript.version(),
            tls_transcript.recv(),
        )
        .await
        .map_err(|e| {
            Error::internal()
                .with_msg("tag verification failed")
                .with_source(e)
        })?;

        debug!("verified tags successfully");

        Ok(Verifier {
            config: self.config,
            span: self.span,
            ctx: Some(ctx),
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::Committed {
                vm,
                keys,
                tls_transcript,
            },
        })
    }
}

type ProxyForwardFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>>;
type FusedProxyForward<'a> = futures::future::Fuse<ProxyForwardFuture<'a>>;

/// The first event observed while forwarding proxy traffic.
enum FirstProxyEvent<'a, T> {
    /// The prover signalled that the server read side is finished.
    Finished(Result<T>, FusedProxyForward<'a>, FusedProxyForward<'a>),
    /// p2s completed first; s2p remains.
    ProverToServer(std::io::Result<()>, FusedProxyForward<'a>),
    /// s2p completed first; p2s remains.
    ServerToProver(std::io::Result<()>, FusedProxyForward<'a>),
}

// A closed response channel may still have a valid, complete TLS transcript.
fn check_server_forward_result(result: std::io::Result<()>) -> Result<()> {
    match result {
        Err(err) if !is_transport_gone(&err) => Err(Error::io()
            .with_msg("proxy traffic forwarding failed")
            .with_source(err)),
        _ => Ok(()),
    }
}

/// Count each successful upstream write, including short writes. The reader
/// records the TLS stream for the final length and record-boundary checks.
async fn forward_to_server(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    forwarded: &mut usize,
) -> std::io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut pending = &buf[..n];
        while !pending.is_empty() {
            match writer.write(pending).await {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    *forwarded += n;
                    pending = &pending[n..];
                }
                Err(e) if is_transport_gone(&e) => {
                    // TLS 1.2 AES-GCM close_notify occupies 31 wire bytes:
                    // record header, explicit nonce, two alert bytes, tag.
                    const ALERT_BYTES: usize = 5 + 8 + 2 + 16;
                    let allowance = (ALERT_BYTES + 1).saturating_sub(pending.len());
                    let rest = futures::io::copy(
                        &mut reader.take(allowance as u64),
                        &mut futures::io::sink(),
                    )
                    .await?;
                    if pending.len() + rest as usize > ALERT_BYTES {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "TLS data after provider close exceeds a shutdown alert",
                        ));
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }
    if let Err(e) = writer.close().await {
        log_proxy_close_error("server", &e);
    }
    Ok(())
}

/// A peer can close after its final response, before the client's TLS alert
/// arrives. Allow only a terminal TLS 1.2 alert to be partially or wholly
/// unwritten. Locate it from the start of the TLS stream so payload bytes
/// cannot be mistaken for a record header. Alerts contribute no application
/// bytes to the receipt or deferred proof.
fn validate_forwarded_prefix(sent: &[u8], forwarded: usize) -> Result<()> {
    if sent.len() == forwarded {
        return Ok(());
    }
    let mut start = 0;
    while let Some(header) = sent.get(start..).and_then(|rest| rest.get(..5)) {
        let end = start + 5 + u16::from_be_bytes([header[3], header[4]]) as usize;
        if end > forwarded {
            if header[..3] == [21, 3, 3] && end == sent.len() {
                return Ok(());
            }
            break;
        }
        start = end;
    }
    Err(Error::user().with_msg("provider closed before the TLS request was forwarded"))
}

async fn finish_proxy<T>(
    finished: impl std::future::Future<Output = Result<T>>,
    p2s: ProxyForwardFuture<'_>,
    s2p: ProxyForwardFuture<'_>,
) -> Result<T> {
    let mut finished = Box::pin(finished);
    let first = {
        let mut p2s = p2s.fuse();
        let mut s2p = s2p.fuse();
        let mut finished = finished.as_mut().fuse();

        futures::select_biased! {
            res = &mut finished => FirstProxyEvent::Finished(res, p2s, s2p),
            res = &mut p2s => FirstProxyEvent::ProverToServer(res, s2p),
            res = &mut s2p => FirstProxyEvent::ServerToProver(res, p2s),
        }
    };

    match first {
        FirstProxyEvent::Finished(finished_result, p2s, _s2p) => {
            let finished_msg = finished_result?;

            // The prover signalled that the server read side is
            // finished. s2p is no longer needed, but p2s may still
            // contain queued prover data that must be drained.
            let p2s = async {
                p2s.await.map_err(|err| {
                    Error::io()
                        .with_msg("proxy traffic forwarding failed")
                        .with_source(err)
                })
            };
            p2s.await?;
            Ok(finished_msg)
        }
        FirstProxyEvent::ProverToServer(result, s2p) => {
            // p2s completed first; a p2s failure is fatal.
            result.map_err(|err| {
                Error::io()
                    .with_msg("proxy traffic forwarding failed")
                    .with_source(err)
            })?;

            // Keep forwarding server data until the prover
            // signals that the server read side is finished.
            match select(finished, s2p).await {
                Either::Left((result, _s2p)) => result,
                Either::Right((result, finished)) => {
                    check_server_forward_result(result)?;
                    finished.await
                }
            }
        }
        FirstProxyEvent::ServerToProver(result, p2s) => {
            // s2p completed first. Its error does not imply the
            // server is closed, so leave p2s running.
            check_server_forward_result(result)?;

            // Both the completion signal and p2s EOF are required.
            let p2s = async {
                p2s.await.map_err(|err| {
                    Error::io()
                        .with_msg("proxy traffic forwarding failed")
                        .with_source(err)
                })
            };
            let (finished_result, ()) = futures::try_join!(finished, p2s)?;
            Ok(finished_result)
        }
    }
}

impl Verifier<state::CommitAccepted<Proxy>> {
    /// Runs the verifier until the TLS connection is closed.
    ///
    /// This method is used for proxy mode only.
    ///
    /// # Arguments
    ///
    /// * `server_socket` - The connection to the server. On TCP transports,
    ///   disable Nagle's algorithm; see [Performance](crate#performance).
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn run<T>(self, server_socket: T) -> Result<Verifier<state::Committed>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin,
    {
        self.run_with_wire_limit(server_socket, None).await
    }

    /// Runs Proxy-TLS with a shared upper bound on relayed bytes in both
    /// directions. The limit is checked before traffic is buffered or forwarded.
    pub async fn run_bounded<T>(
        self,
        server_socket: T,
        max_wire_bytes: usize,
    ) -> Result<Verifier<state::Committed>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin,
    {
        if max_wire_bytes == 0 {
            return Err(Error::user().with_msg("Proxy-TLS wire limit must be non-zero"));
        }
        self.run_with_wire_limit(server_socket, Some(max_wire_bytes))
            .await
    }

    async fn run_with_wire_limit<T>(
        self,
        server_socket: T,
        max_wire_bytes: Option<usize>,
    ) -> Result<Verifier<state::Committed>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin,
    {
        let closure = self.closure.clone();
        match select(
            Box::pin(self.run_inner(server_socket, max_wire_bytes)),
            Box::pin(closure.closed()),
        )
        .await
        {
            Either::Left((result, _)) => result,
            Either::Right(_) => {
                Err(Error::io().with_msg("session closed while the verifier was running"))
            }
        }
    }

    async fn run_inner<T>(
        self,
        server_socket: T,
        max_wire_bytes: Option<usize>,
    ) -> Result<Verifier<state::Committed>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin,
    {
        let VerifierDeps::Proxy(deps) = self.state.deps else {
            unreachable!("proxy-tls received incorrect deps")
        };
        let VerifierProxyDeps { mut verifier, id } = deps;

        let mut sent_buf = Vec::new();
        let mut forwarded = 0;
        let mut recv_buf = Vec::new();
        let remaining_wire_bytes = max_wire_bytes.map(|limit| Arc::new(AtomicUsize::new(limit)));

        info!("starting Proxy-TLS");

        let mut proxy_id = PROXY_STREAM_PREFIX.to_vec();
        proxy_id.extend_from_slice(id.as_bytes());

        let prover_socket = self.mux_handle.new_stream(&proxy_id)?;

        let (prover_read, prover_write) = prover_socket.split();
        let (server_read, server_write) = server_socket.split();

        let finished_msg;
        let conn_time = {
            let mut prover_write = prover_write;
            let mut server_write = server_write;
            let mut prover_reader =
                InspectReader::new(prover_read, &mut sent_buf, remaining_wire_bytes.clone());
            let mut server_reader =
                InspectReader::new(server_read, &mut recv_buf, remaining_wire_bytes);

            let p2s: ProxyForwardFuture<'_> = Box::pin(forward_to_server(
                &mut prover_reader,
                &mut server_write,
                &mut forwarded,
            ));
            let s2p: ProxyForwardFuture<'_> = Box::pin(async {
                let result = futures::io::copy(&mut server_reader, &mut prover_write).await;
                if result.as_ref().is_err_and(is_wire_limit_error) {
                    return result.map(|_| ());
                }
                if let Err(err) = prover_write.close().await {
                    log_proxy_close_error("prover", &err);
                }
                result.map(|_| ())
            });

            finished_msg = finish_proxy(verifier.wait_finished(), p2s, s2p).await?;

            prover_reader.first_read()
        };

        validate_forwarded_prefix(&sent_buf, forwarded)?;
        info!("proxying TLS traffic finished");

        // If the prover goes away before forwarding a single byte there is no
        // connection time and no transcript to verify. This is a peer failure,
        // not an internal invariant, so surface it as an error.
        let conn_time = conn_time
            .ok_or_else(|| Error::io().with_msg("prover closed before sending any data"))?;

        let (mut ctx, mut vm, output, cf_vd_check, sf_vd_check) = verifier
            .finalize(&sent_buf, &recv_buf, conn_time, &finished_msg)
            .await?;

        let keys = output.keys;
        let tls_transcript = output.tls_transcript;

        // Prepare for the prover to prove tag verification of the received
        // records.
        verify_tags_streaming(
            &mut ctx,
            &mut vm,
            (keys.server_write_key, keys.server_write_iv),
            keys.server_write_mac_key,
            tls_transcript.version(),
            tls_transcript.recv(),
        )
        .await
        .map_err(|e| {
            Error::internal()
                .with_msg("tag verification failed")
                .with_source(e)
        })?;
        debug!("verified tags successfully");

        // Verify finished records
        cf_vd_check.check(&mut vm)?;
        sf_vd_check.check(&mut vm)?;
        debug!("verified finished records successfully");

        Ok(Verifier {
            config: self.config,
            span: self.span,
            ctx: Some(ctx),
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::Committed {
                vm,
                keys,
                tls_transcript,
            },
        })
    }
}

impl Verifier<state::Committed> {
    /// Returns the TLS transcript.
    pub fn tls_transcript(&self) -> &TlsTranscript {
        &self.state.tls_transcript
    }

    /// Reduces a completed Proxy-TLS session to the verifier state needed to
    /// issue a deferred-proof receipt.
    ///
    /// This state is intentionally short-lived. A stateless verifier can
    /// authenticate its root binding and record digest in a receipt, discard
    /// the state, and reconstruct proof state later from the client-supplied
    /// encrypted records after validating that receipt.
    pub async fn into_deferred(mut self) -> Result<crate::deferred::DeferredVerifierState> {
        let ctx = self
            .ctx
            .as_mut()
            .ok_or_else(|| Error::internal().with_msg("verification context was dropped"))?;
        let state::Committed {
            vm,
            keys,
            tls_transcript,
        } = &mut self.state;
        let root_binding =
            crate::transcript_internal::commit::binding::verify_root_binding(ctx, vm, keys).await?;

        Ok(crate::deferred::DeferredVerifierState {
            root_binding,
            records: crate::deferred::DeferredRecordTranscript::from_tls_transcript(tls_transcript),
        })
    }

    /// Begins verification of statements from the prover.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn verify(mut self) -> Result<Verifier<state::Verify>> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("verification context was dropped"))?;
        let state::Committed {
            vm,
            keys,
            tls_transcript,
        } = self.state;

        let ProveRequestMsg {
            request,
            handshake,
            transcript,
        } = ctx.io_mut().expect_next().await.map_err(|e| {
            Error::io()
                .with_msg("verification failed to receive prove request")
                .with_source(e)
        })?;

        Ok(Verifier {
            config: self.config,
            span: self.span,
            ctx: Some(ctx),
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::Verify {
                vm,
                keys,
                tls_transcript,
                request,
                handshake,
                transcript,
            },
        })
    }

    /// Closes the connection with the prover.
    #[instrument(parent = &self.span, level = "info", skip_all, err)]
    pub async fn close(self) -> Result<()> {
        Ok(())
    }
}

impl Verifier<state::Verify> {
    /// Returns the proving request.
    pub fn request(&self) -> &ProveRequest {
        &self.state.request
    }

    /// Accepts the proving request.
    pub async fn accept(mut self) -> Result<(VerifierOutput, Verifier<state::Committed>)> {
        let sent_len = application_data_len(self.state.tls_transcript.sent());
        let recv_len = application_data_len(self.state.tls_transcript.recv());
        if let Err(error) =
            validate_private_chunk_request(self.request(), &self.config, sent_len, recv_len)
        {
            self.reject(Some("private proof request violates verifier policy"))
                .await?;
            return Err(error);
        }

        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("verification context was dropped"))?;
        let state::Verify {
            mut vm,
            keys,
            tls_transcript,
            request,
            handshake,
            transcript,
        } = self.state;

        ctx.io_mut().send(Response::ok()).await.map_err(|e| {
            Error::io()
                .with_msg("verification failed to send acceptance")
                .with_source(e)
        })?;

        let cert_verifier = ServerCertVerifier::new(self.config.root_store()).map_err(|e| {
            Error::config()
                .with_msg("failed to create certificate verifier")
                .with_source(e)
        })?;

        let output = verify::verify(
            &mut ctx,
            &mut vm,
            &keys,
            &cert_verifier,
            &tls_transcript,
            request,
            handshake,
            transcript,
        )
        .await?;

        Ok((
            output,
            Verifier {
                config: self.config,
                span: self.span,
                ctx: Some(ctx),
                mux_handle: self.mux_handle,
                closure: self.closure,
                state: state::Committed {
                    vm,
                    keys,
                    tls_transcript,
                },
            },
        ))
    }

    /// Rejects the proving request.
    pub async fn reject(mut self, msg: Option<&str>) -> Result<Verifier<state::Committed>> {
        let mut ctx = self
            .ctx
            .take()
            .ok_or_else(|| Error::internal().with_msg("verification context was dropped"))?;
        let state::Verify {
            vm,
            keys,
            tls_transcript,
            ..
        } = self.state;

        ctx.io_mut().send(Response::err(msg)).await.map_err(|e| {
            Error::io()
                .with_msg("verification failed to send rejection")
                .with_source(e)
        })?;

        Ok(Verifier {
            config: self.config,
            span: self.span,
            ctx: Some(ctx),
            mux_handle: self.mux_handle,
            closure: self.closure,
            state: state::Committed {
                vm,
                keys,
                tls_transcript,
            },
        })
    }
}

fn log_proxy_close_error(peer: &str, err: &std::io::Error) {
    if is_transport_gone(err) {
        debug!(
            "failed to close {peer} transport write half: {err}; \
             the peer may already be gone and the transport FIN may not have been delivered"
        );
    } else {
        warn!(
            "failed to close {peer} transport write half: {err}; \
             the transport FIN may not have been delivered"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tlsn_core::{
        hash::HashAlgId,
        transcript::{Transcript, TranscriptCommitConfig, TranscriptCommitmentKind},
        webpki::RootCertStore,
    };

    #[test]
    fn wire_limit_cancels_relay_without_prover_completion() {
        use futures::{future, io::Cursor};
        use std::sync::{Arc, atomic::AtomicUsize};

        // Exercise both directions, including a response that exceeds the
        // budget after the request direction has already reached EOF.
        for (server_exceeds, request_eof) in [(false, false), (true, false), (true, true)] {
            let budget = Arc::new(AtomicUsize::new(2));
            let mut transcript = Vec::new();
            let mut forwarded = Vec::new();
            let mut reader = InspectReader::new(Cursor::new(b"abc"), &mut transcript, Some(budget));
            let overflowing: ProxyForwardFuture<'_> = Box::pin(async {
                futures::io::copy(&mut reader, &mut forwarded)
                    .await
                    .map(|_| ())
            });
            let other: ProxyForwardFuture<'_> = if request_eof {
                Box::pin(future::ready(Ok(())))
            } else {
                Box::pin(future::pending())
            };
            let (p2s, s2p) = if server_exceeds {
                (other, overflowing)
            } else {
                (overflowing, other)
            };
            let error = finish_proxy(future::pending::<Result<()>>(), p2s, s2p)
                .now_or_never()
                .expect("budget exhaustion must not wait for the prover")
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("proxy traffic forwarding failed")
            );
            assert!(transcript.is_empty());
            assert!(forwarded.is_empty());
        }
    }

    #[test]
    fn sent_transcript_ends_at_the_last_successful_upstream_write() {
        use futures::io::{AllowStdIo, Cursor};
        struct ShortWriter(Vec<u8>);
        impl std::io::Write for ShortWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if !self.0.is_empty() {
                    return Err(std::io::ErrorKind::BrokenPipe.into());
                }
                let n = 3.min(buf.len());
                self.0.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut forwarded = 0;
        let mut writer = AllowStdIo::new(ShortWriter(Vec::new()));
        futures::executor::block_on(forward_to_server(
            &mut Cursor::new(b"ordinary test bytes"),
            &mut writer,
            &mut forwarded,
        ))
        .unwrap();
        assert_eq!(forwarded, writer.get_ref().0.len());
        assert_eq!(forwarded, 3);
    }

    #[test]
    fn only_a_terminal_alert_may_be_undelivered() {
        let app = [23, 3, 3, 0, 5, 21, 3, 3, 0, 0];
        let alert = [21, 3, 3, 0, 2, 1, 0];
        let stream = [app.as_slice(), &alert].concat();
        for n in 0..=stream.len() {
            assert_eq!(
                validate_forwarded_prefix(&stream, n).is_ok(),
                n >= app.len()
            );
        }
        assert!(validate_forwarded_prefix(&stream[..stream.len() - 1], app.len()).is_err());
    }

    #[test]
    fn ordinary_server_disconnect_still_allows_prover_completion() {
        use futures::{channel::oneshot, future};
        for request_eof in [false, true] {
            let (finished_tx, finished_rx) = oneshot::channel();
            let p2s: ProxyForwardFuture<'_> = if request_eof {
                Box::pin(future::ready(Ok(())))
            } else {
                Box::pin(future::pending())
            };
            let s2p: ProxyForwardFuture<'_> = Box::pin(async move {
                finished_tx.send(()).unwrap();
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            });
            let finished = async {
                finished_rx.await.unwrap();
                Ok(())
            };
            let relay = finish_proxy(finished, p2s, s2p).now_or_never();
            if request_eof {
                assert!(relay.unwrap().is_ok());
            } else {
                // Server EOF alone must not discard the unfinished request.
                assert!(relay.is_none());
            }
        }
    }

    fn request_with_hashes(alg: HashAlgId, ranges: &[std::ops::Range<usize>]) -> ProveRequest {
        let transcript = Transcript::new(b"request!".to_vec(), b"response".to_vec());
        let mut commitments = TranscriptCommitConfig::builder(&transcript);
        for range in ranges {
            commitments
                .commit_with_kind(
                    range.clone(),
                    Direction::Sent,
                    TranscriptCommitmentKind::Hash { alg },
                )
                .unwrap();
        }
        let mut config = tlsn_core::config::prove::ProveConfig::builder(&transcript);
        config.transcript_commit(commitments.build().unwrap());
        config.chunked_private_commitments(1024).unwrap();
        config.build().unwrap().to_request()
    }

    fn verifier_config() -> VerifierConfig {
        VerifierConfig::builder()
            .root_store(RootCertStore { roots: Vec::new() })
            .build()
            .unwrap()
    }

    #[test]
    fn rejects_unsupported_private_chunk_hash_before_acceptance() {
        let error = validate_private_chunk_request(
            &request_with_hashes(HashAlgId::KECCAK256, &[0..7]),
            &verifier_config(),
            7,
            8,
        )
        .unwrap_err();
        assert!(error.to_string().contains("do not support hash algorithm"));
    }

    #[test]
    fn rejects_private_chunk_outside_the_tls_transcript() {
        let error = validate_private_chunk_request(
            &request_with_hashes(HashAlgId::SHA256, &[7..8]),
            &verifier_config(),
            7,
            8,
        )
        .unwrap_err();
        assert!(error.to_string().contains("exceeds transcript bounds"));
    }

    #[test]
    fn rejects_too_many_private_chunks_before_acceptance() {
        let config = VerifierConfig::builder()
            .root_store(RootCertStore { roots: Vec::new() })
            .max_chunked_private_commitments(1)
            .build()
            .unwrap();
        let error = validate_private_chunk_request(
            &request_with_hashes(HashAlgId::SHA256, &[0..1, 2..3]),
            &config,
            8,
            8,
        )
        .unwrap_err();
        assert!(error.to_string().contains("commitment count"));
    }
}
