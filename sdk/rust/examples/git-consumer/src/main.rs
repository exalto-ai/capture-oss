use undertext_capture::{CaptureKey, Client, Notary};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Local configuration only: no provider or notary is contacted.
    let key = CaptureKey::generate();
    let restored = CaptureKey::from_bytes(&key.to_bytes())?;
    assert_eq!(key.to_bytes(), restored.to_bytes());
    let _client = Client::new(Notary::new(
        "tcp://127.0.0.1:7047",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )?);
    Ok(())
}
