use std::{sync::Arc, time::Duration};

use capture_core::{
    NotarySessionLimits, NotarySessionMode, run_notary_session_with_limits_after_prelude,
};
use k256::ecdsa::SigningKey;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[tokio::test]
async fn idle_notarization_client_releases_its_socket_before_the_session_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let result = timeout(
        Duration::from_secs(1),
        run_notary_session_with_limits_after_prelude(
            server,
            NotarySessionMode::Notarization,
            Arc::new(SigningKey::from_slice(&[1u8; 32]).unwrap()),
            Arc::new(Vec::new()),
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
    .await
    .expect("the request deadline must fire");
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("notarization request timed out")
    );
    assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
}
