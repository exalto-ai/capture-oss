use std::{sync::Arc, time::Duration};

use capture_core::{
    NotarySessionLimits, NotarySessionMode, run_notary_session_with_limits_after_prelude,
};
use k256::ecdsa::SigningKey;
use tlsn::{
    Session,
    config::{prover::ProverConfig, tls_commit::proxy::ProxyTlsConfig},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::compat::TokioAsyncReadCompatExt;

fn limits() -> NotarySessionLimits {
    NotarySessionLimits {
        public_upstream_only: false,
        expected_record_digest: None,
        expected_transcript_bytes: None,
        session_timeout: Duration::from_millis(100),
        max_total_private_chunk_bytes: 1024,
        max_witness_bytes: 1024,
        max_frame_bytes: 1024,
    }
}

#[tokio::test]
async fn rejected_provider_closes_capture_driver() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let server_task = tokio::spawn(run_notary_session_with_limits_after_prelude(
        server,
        NotarySessionMode::Capture,
        Arc::new(SigningKey::from_slice(&[1u8; 32]).unwrap()),
        Arc::new(vec!["api.openai.com".to_owned()]),
        limits(),
        None,
        None,
    ));
    let mut client_session = Session::new(client.compat());
    let prover = client_session
        .new_prover(ProverConfig::builder().build().unwrap())
        .unwrap();
    let (driver, handle) = client_session.split();
    let mut client_driver = tokio::spawn(driver);
    let result = timeout(
        Duration::from_secs(2),
        prover.commit(
            ProxyTlsConfig::builder()
                .server_name("forbidden.example".try_into().unwrap())
                .build()
                .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    assert!(
        timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(
        timeout(Duration::from_secs(1), &mut client_driver)
            .await
            .is_ok(),
        "rejected capture left its transport open"
    );
    handle.close();
}

#[tokio::test]
async fn capture_driver_stops_on_session_cancellation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let result = timeout(
        Duration::from_millis(100),
        run_notary_session_with_limits_after_prelude(
            server,
            NotarySessionMode::Capture,
            Arc::new(SigningKey::from_slice(&[1u8; 32]).unwrap()),
            Arc::new(vec!["api.openai.com".to_owned()]),
            NotarySessionLimits {
                public_upstream_only: false,
                expected_record_digest: None,
                expected_transcript_bytes: None,
                session_timeout: Duration::from_millis(100),
                max_total_private_chunk_bytes: 1024,
                max_witness_bytes: 1024,
                max_frame_bytes: 1024,
            },
            None,
            None,
        ),
    )
    .await;
    assert!(result.is_err(), "the idle capture must reach its timeout");
    let mut received = [0u8; 4096];
    let wait_for_close = async {
        loop {
            if client.read(&mut received).await.unwrap() == 0 {
                break;
            }
        }
    };
    assert!(
        timeout(Duration::from_secs(1), wait_for_close)
            .await
            .is_ok(),
        "session cancellation left the server socket open"
    );
}
