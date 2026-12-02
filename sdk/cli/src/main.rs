//! `undertext-capture`: a loopback proxy that records each model-provider call
//! with the Undertext Capture SDK and writes its evidence to a directory.
//!
//! Point an agent you can't change, such as Claude Code or Codex, at a local
//! route. Each request goes to the provider through the SDK, exactly as an SDK
//! caller's would; the response streams straight back, and the artifact lands
//! in the directory once the response ends. In the default Notarized mode the
//! notary never receives plaintext or credentials, and each `.llmcapture` is
//! encrypted under a capture key kept outside that directory.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, Result, bail};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Request as IncomingRequest, State},
    response::{IntoResponse, Response as OutgoingResponse},
};
use bytes::Bytes;
use clap::{Args, Parser, Subcommand};
use http::{HeaderMap, Method, StatusCode, header};
use tokio::sync::mpsc;
use undertext_capture::{CaptureKey, Client, EvidenceKind, Notary, Request, Response};

/// The largest request body the proxy reads.
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// A local route and the provider origin it reaches. The SDK still refuses any
/// host or path outside its allowlist, so a route can never reach anything else.
struct Route {
    prefix: &'static str,
    origin: &'static str,
    upstream_prefix: &'static str,
    /// The base URL a client configures, after the proxy's origin.
    client_base: &'static str,
    label: &'static str,
}

/// The same fixed routes capture-server and Undertext's gateway serve.
const ROUTES: [Route; 6] = [
    Route {
        prefix: "/openai",
        origin: "api.openai.com",
        upstream_prefix: "",
        client_base: "/openai/v1",
        label: "OpenAI clients and Codex with an API key",
    },
    Route {
        prefix: "/codex",
        origin: "chatgpt.com",
        upstream_prefix: "/backend-api/codex",
        client_base: "/codex",
        label: "Codex with a ChatGPT login",
    },
    Route {
        prefix: "/anthropic",
        origin: "api.anthropic.com",
        upstream_prefix: "",
        client_base: "/anthropic",
        label: "Claude Code and Anthropic clients",
    },
    Route {
        prefix: "/gemini",
        origin: "generativelanguage.googleapis.com",
        upstream_prefix: "",
        client_base: "/gemini/v1beta/openai",
        label: "Gemini through the OpenAI client",
    },
    Route {
        prefix: "/openrouter",
        origin: "openrouter.ai",
        upstream_prefix: "",
        client_base: "/openrouter/api/v1",
        label: "OpenRouter",
    },
    Route {
        prefix: "/deepseek",
        origin: "api.deepseek.com",
        upstream_prefix: "",
        client_base: "/deepseek",
        label: "DeepSeek",
    },
];

#[derive(Parser)]
#[command(name = "undertext-capture", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a loopback proxy that records each provider call into a directory.
    Proxy(ProxyArgs),
    /// Seal a .llmcapture into a .llmtrace that anyone can verify.
    Seal(SealArgs),
    /// Verify a .llmtrace against the notary's key, without contacting the
    /// provider.
    Verify(VerifyArgs),
}

#[derive(Args)]
struct ProxyArgs {
    /// Where each call's evidence is written.
    #[arg(long, default_value = "captures")]
    dir: PathBuf,
    /// The loopback port to listen on.
    #[arg(long, default_value_t = 8787)]
    port: u16,
    /// Seal each call at once with the notary's signed receipt. The notary then
    /// receives the request, credential included; that is trust in the notary
    /// operator, not a proof.
    #[arg(long)]
    witnessed: bool,
    #[command(flatten)]
    key: KeyArgs,
    #[command(flatten)]
    notary: NotaryArgs,
}

#[derive(Args)]
struct SealArgs {
    /// The .llmcapture to seal. The .llmtrace is written beside it.
    capture: PathBuf,
    #[command(flatten)]
    key: KeyArgs,
    #[command(flatten)]
    notary: NotaryArgs,
}

#[derive(Args)]
struct VerifyArgs {
    /// The .llmtrace to verify.
    trace: PathBuf,
    #[command(flatten)]
    notary: NotaryArgs,
}

#[derive(Args)]
struct KeyArgs {
    /// The capture key that encrypts each .llmcapture. Created on first use;
    /// without it a capture can never be sealed.
    #[arg(long)]
    key_file: Option<PathBuf>,
}

#[derive(Args)]
struct NotaryArgs {
    /// A self-hosted notary's endpoint, such as tls://notary.example.com:443.
    /// Without one, Undertext's notary is used.
    #[arg(long, requires = "notary_public_key")]
    notary_endpoint: Option<String>,
    /// The self-hosted notary's compressed secp256k1 public key, in hex.
    #[arg(long, requires = "notary_endpoint")]
    notary_public_key: Option<String>,
    /// An Undertext API key. Without one, Undertext's notary draws on a small
    /// monthly allowance for your network address.
    #[arg(long, env = "UNDERTEXT_CAPTURE_API_KEY", hide_env_values = true)]
    api_key: Option<String>,
}

impl NotaryArgs {
    async fn notary(&self) -> Result<Notary> {
        match (&self.notary_endpoint, &self.notary_public_key) {
            (Some(endpoint), Some(public_key)) => Notary::new(endpoint, public_key),
            _ => Notary::undertext(self.api_key.as_deref()).await,
        }
    }
}

impl KeyArgs {
    fn path(&self) -> Result<PathBuf> {
        match &self.key_file {
            Some(path) => Ok(path.clone()),
            None => default_key_file(),
        }
    }
}

/// `$XDG_CONFIG_HOME/undertext-capture/capture.key`, or under `~/.config`.
fn default_key_file() -> Result<PathBuf> {
    Ok(config_dir()?.join("capture.key"))
}

fn config_dir() -> Result<PathBuf> {
    let config = match std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        Some(config) => PathBuf::from(config),
        None => {
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set; pass --key-file")?)
                .join(".config")
        }
    };
    Ok(config.join("undertext-capture"))
}

fn show_terms_notice() {
    // This records only that the notice was shown, not acceptance. A missing
    // or unwritable config directory must not prevent the CLI from running.
    let first_run = (|| -> Result<bool> {
        let dir = config_dir()?;
        create_private_dir(&dir)?;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("terms-notice-shown"))
        {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error.into()),
        }
    })();
    if first_run.unwrap_or(true) {
        say(
            "Using Undertext's notary or gateway means you accept the Undertext Capture terms: https://capture.undertext.sh/terms",
        );
    }
}

/// Reads the hex capture key at `path`, creating one there if none exists.
fn load_or_create_key(path: &Path) -> Result<(CaptureKey, bool)> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let bytes = hex::decode(text.trim())
                .with_context(|| format!("{} is not a hex capture key", path.display()))?;
            Ok((CaptureKey::from_bytes(&bytes)?, false))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                create_private_dir(parent)?;
            }
            let key = CaptureKey::generate();
            write_private_file(path, hex::encode(key.to_bytes()).as_bytes())?;
            Ok((key, true))
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Writes a new file readable only by its owner; never replaces one.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

/// The provider URL for a local path, or `None` if no route serves it.
fn upstream_url(path: &str, query: Option<&str>) -> Option<String> {
    ROUTES.iter().find_map(|route| {
        let rest = path.strip_prefix(route.prefix)?;
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        let mut url = format!("https://{}{}{rest}", route.origin, route.upstream_prefix);
        if let Some(query) = query {
            url.push('?');
            url.push_str(query);
        }
        Some(url)
    })
}

/// Every line the CLI prints. Header values, bodies and keys never reach it.
#[expect(clippy::print_stderr, reason = "the CLI reports each call on stderr")]
fn say(line: &str) {
    eprintln!("{line}");
}

struct Proxy {
    client: Client,
    /// `None` in Witnessed mode, which needs no key.
    key: Option<CaptureKey>,
    dir: PathBuf,
}

/// The JSON error clients show when the proxy itself refuses a request.
fn refusal(status: StatusCode, message: &str) -> OutgoingResponse {
    let body = format!(
        r#"{{"type":"error","error":{{"type":"undertext_capture","message":{}}}}}"#,
        quote_json(message)
    );
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn quote_json(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            character if character.is_control() => {
                quoted.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

async fn handle(State(proxy): State<Arc<Proxy>>, request: IncomingRequest) -> OutgoingResponse {
    let path = request.uri().path().to_owned();
    let Some(url) = upstream_url(&path, request.uri().query()) else {
        let routes = ROUTES.map(|route| route.prefix).join(", ");
        return refusal(
            StatusCode::NOT_FOUND,
            &format!("{path} is not a capture route; use one of {routes}"),
        );
    };
    if request.method() != Method::POST {
        return refusal(
            StatusCode::METHOD_NOT_ALLOWED,
            "only POST provider requests can be captured",
        );
    }
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(_) => {
            return refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body is too large to capture",
            );
        }
    };
    let request = Request::post(url, parts.headers, body);
    let response = match &proxy.key {
        Some(key) => proxy.client.capture(request, key).await,
        None => proxy.client.witness(request).await,
    };
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            say(&format!("refused POST {path}: {error:#}"));
            return refusal(StatusCode::BAD_GATEWAY, &format!("{error:#}"));
        }
    };
    relay(proxy, path, response)
}

/// Streams the provider's response to the client while a task keeps reading it,
/// so the artifact is written even if the client stops listening.
fn relay(proxy: Arc<Proxy>, path: String, mut response: Response) -> OutgoingResponse {
    let status = response.status;
    let mut headers = HeaderMap::new();
    for (name, value) in &response.headers {
        if !matches!(
            name.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
        ) {
            headers.append(name, value.clone());
        }
    }
    let (sender, receiver) = mpsc::channel::<io::Result<Bytes>>(32);
    tokio::spawn(async move {
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    // A client that stopped listening must not stop the capture.
                    let _ = sender.send(Ok(chunk)).await;
                }
                Ok(None) => break,
                Err(error) => {
                    say(&format!(
                        "POST {path}: the provider response failed: {error:#}"
                    ));
                    let _ = sender.send(Err(io::Error::other(error))).await;
                    return;
                }
            }
        }
        drop(sender);
        record(&proxy, &path, status, response).await;
    });
    let body = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|chunk| (chunk, receiver))
    });
    let mut outgoing = OutgoingResponse::new(Body::from_stream(body));
    *outgoing.status_mut() = status;
    *outgoing.headers_mut() = headers;
    outgoing
}

async fn record(proxy: &Proxy, path: &str, status: StatusCode, response: Response) {
    if !status.is_success() {
        say(&format!(
            "POST {path} -> {status}: not recorded, only a successful response can be sealed"
        ));
        return;
    }
    let artifact = match response.artifact().await {
        Ok(artifact) => artifact,
        Err(error) => {
            say(&format!("POST {path} -> {status}: not recorded: {error:#}"));
            return;
        }
    };
    let file = proxy.dir.join(format!(
        "{}.{}",
        artifact.trace_id,
        artifact.kind.extension()
    ));
    let written = tokio::task::spawn_blocking({
        let file = file.clone();
        move || write_private_file(&file, &artifact.bytes)
    })
    .await;
    match written {
        Ok(Ok(())) => say(&format!("POST {path} -> {status}: {}", file.display())),
        Ok(Err(error)) => say(&format!("POST {path} -> {status}: not written: {error:#}")),
        Err(error) => say(&format!("POST {path} -> {status}: not written: {error}")),
    }
}

async fn run_proxy(args: ProxyArgs) -> Result<()> {
    let notary = args.notary.notary().await?;
    let key = if args.witnessed {
        None
    } else {
        let path = args.key.path()?;
        let (key, created) = load_or_create_key(&path)?;
        if created {
            say(&format!(
                "created capture key {}; keep it, or these captures can never be sealed",
                path.display()
            ));
        }
        Some(key)
    };
    create_private_dir(&args.dir)?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, args.port));
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("listening on {address}"))?;
    let origin = format!("http://{address}");
    say(&if key.is_some() {
        format!(
            "Recording Notarized captures to {}. The notary never receives plaintext or credentials; seal a capture with `undertext-capture seal`.",
            args.dir.display()
        )
    } else {
        format!(
            "Recording Witnessed traces to {}. The notary receives each request, credential included, and signs a receipt: trust in the notary operator, not a proof.",
            args.dir.display()
        )
    });
    for route in &ROUTES {
        say(&format!(
            "  {origin}{:<24} {}",
            route.client_base, route.label
        ));
    }
    let proxy = Arc::new(Proxy {
        client: Client::new(notary),
        key,
        dir: args.dir,
    });
    let app = Router::new()
        .fallback(handle)
        .layer(DefaultBodyLimit::disable())
        .with_state(proxy);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("serving the capture proxy")
}

async fn run_seal(args: SealArgs) -> Result<()> {
    if args
        .capture
        .extension()
        .and_then(|extension| extension.to_str())
        != Some("llmcapture")
    {
        bail!("{} is not a .llmcapture", args.capture.display());
    }
    let path = args.key.path()?;
    let bytes = std::fs::read(&path).with_context(|| {
        format!(
            "reading the capture key {}; a capture can only be sealed with the key that encrypted it",
            path.display()
        )
    })?;
    let key = CaptureKey::from_bytes(
        &hex::decode(String::from_utf8_lossy(&bytes).trim())
            .with_context(|| format!("{} is not a hex capture key", path.display()))?,
    )?;
    let capture = std::fs::read(&args.capture)
        .with_context(|| format!("reading {}", args.capture.display()))?;
    let client = Client::new(args.notary.notary().await?);
    let trace = client.notarize(&capture, &key).await?;
    let out = args.capture.with_extension("llmtrace");
    write_private_file(&out, &trace)?;
    say(&format!("sealed {}", out.display()));
    Ok(())
}

async fn run_verify(args: VerifyArgs) -> Result<()> {
    let trace =
        std::fs::read(&args.trace).with_context(|| format!("reading {}", args.trace.display()))?;
    let verification = args.notary.notary().await?.verify(&trace)?;
    // The evidence kind always sits beside Sealed: a Witnessed receipt is the
    // notary operator's word, not a proof.
    let kind = match verification.evidence_kind {
        EvidenceKind::Notarized => "Notarized (a TLSNotary proof)",
        EvidenceKind::Witnessed => "Witnessed (the notary operator's signed receipt)",
    };
    say(&format!(
        "verified {}: Sealed, {kind}, POST {}{} at {} ms since the Unix epoch",
        verification.trace_id,
        verification.provider_host,
        verification.request_path,
        verification.created_at_unix_ms
    ));
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    show_terms_notice();
    match cli.command {
        Command::Proxy(args) => run_proxy(args).await,
        Command::Seal(args) => run_seal(args).await,
        Command::Verify(args) => run_verify(args).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn routes_reach_their_fixed_provider_origins() {
        let cases = [
            (
                "/openai/v1/responses",
                Some("stream=true"),
                "https://api.openai.com/v1/responses?stream=true",
            ),
            (
                "/codex/responses",
                None,
                "https://chatgpt.com/backend-api/codex/responses",
            ),
            (
                "/anthropic/v1/messages",
                Some("beta=true"),
                "https://api.anthropic.com/v1/messages?beta=true",
            ),
            (
                "/gemini/v1beta/openai/chat/completions",
                None,
                "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            ),
            (
                "/openrouter/api/v1/chat/completions",
                None,
                "https://openrouter.ai/api/v1/chat/completions",
            ),
            (
                "/deepseek/chat/completions",
                None,
                "https://api.deepseek.com/chat/completions",
            ),
        ];
        for (path, query, url) in cases {
            assert_eq!(upstream_url(path, query).as_deref(), Some(url), "{path}");
        }
    }

    #[test]
    fn other_paths_have_no_route() {
        for path in [
            "/",
            "/openaiv1/responses",
            "/anthropicx",
            "/v1/messages",
            "/example.com/v1",
        ] {
            assert_eq!(upstream_url(path, None), None, "{path}");
        }
    }

    #[test]
    fn a_capture_key_is_created_private_and_then_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config/undertext-capture/capture.key");
        let (first, created) = load_or_create_key(&path).unwrap();
        assert!(created);
        let (second, created) = load_or_create_key(&path).unwrap();
        assert!(!created);
        assert_eq!(first.to_bytes(), second.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "not hex").unwrap();
        assert!(load_or_create_key(&path).is_err());
    }

    #[test]
    fn artifacts_never_replace_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("trc-1.llmcapture");
        write_private_file(&file, b"first").unwrap();
        assert!(write_private_file(&file, b"second").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"first");
    }

    #[test]
    fn refusals_are_json_clients_can_show() {
        assert_eq!(quote_json("a \"b\"\n\\"), r#""a \"b\"\u000a\\""#);
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
        assert!(
            Cli::try_parse_from([
                "undertext-capture",
                "proxy",
                "--notary-endpoint",
                "tls://n:443"
            ])
            .is_err()
        );
        let cli = Cli::try_parse_from([
            "undertext-capture",
            "proxy",
            "--port",
            "9000",
            "--witnessed",
        ])
        .unwrap();
        let Command::Proxy(args) = cli.command else {
            panic!("expected proxy");
        };
        assert_eq!(args.port, 9000);
        assert!(args.witnessed);
        assert_eq!(args.dir, PathBuf::from("captures"));
    }
}
