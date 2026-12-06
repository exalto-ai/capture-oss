//! Fail-closed validation for a `.llmtrace` that will be made public.
//!
//! Cryptographic verification proves where disclosed bytes came from. This
//! validator answers a different question: whether the exact portable archive
//! is safe to make reachable. Errors intentionally expose only a bounded rule
//! and location class, never the value that matched.

use std::{collections::BTreeSet, fmt};

use serde::Serialize;

use crate::{archive::read_trace_package_archive, validate_disclosed_http_redactions};

/// The admission record stores this value so an older share is never silently
/// claimed to satisfy a newer public-package contract.
pub const PUBLIC_PACKAGE_SAFETY_VERSION: &str = "ucp/public-package-safety/v1";

/// Authenticated provider context for narrow, provider-defined public values.
///
/// Callers must construct this only from a fully verified trace package. An
/// unverified manifest or request target must never select an exemption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicPackageSafetyContext<'a> {
    pub provider_host: &'a str,
    pub request_path: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicPackageLocation {
    Archive,
    Manifest,
    Evidence,
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    Trace,
}

impl PublicPackageLocation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Manifest => "manifest",
            Self::Evidence => "evidence",
            Self::RequestHeaders => "request_headers",
            Self::RequestBody => "request_body",
            Self::ResponseHeaders => "response_headers",
            Self::ResponseBody => "response_body",
            Self::Trace => "trace",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PublicPackageSafetyError {
    pub code: &'static str,
    pub location: PublicPackageLocation,
}

impl PublicPackageSafetyError {
    const fn new(code: &'static str, location: PublicPackageLocation) -> Self {
        Self { code, location }
    }

    /// A bounded admission code suitable for a database row or API response.
    pub fn admission_code(self) -> String {
        format!("{}_{}", self.code, self.location.as_str())
    }
}

impl fmt::Display for PublicPackageSafetyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "public package rejected by {} in {}",
            self.code,
            self.location.as_str()
        )
    }
}

impl std::error::Error for PublicPackageSafetyError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PublicPackageSafetyResult {
    pub version: &'static str,
    /// Whether an explicit sharing override accepted at least one
    /// otherwise unexplained high-entropy value.
    pub high_entropy_override_applied: bool,
}

#[derive(Default)]
struct ScanState {
    allow_high_entropy: bool,
    high_entropy_override_applied: bool,
}

/// Validates the exact canonical archive that admission intends to retain,
/// using provider context authenticated by package verification.
///
/// The archive parser provides the entry, format, size, encoding, and hash
/// allowlist. The checks below then enforce header redaction, inspect structured
/// bodies (including nested JSON strings), scan every entry, and finally scan
/// the serialized ZIP bytes as defense in depth.
///
/// `force` records an explicit sharing decision that overrides only
/// unexplained high-entropy values. Concrete secret patterns, credential
/// fields and headers, signed credential queries, malformed archives, and
/// every other safety error remain fatal.
pub fn validate_public_trace_package_with_context_and_force(
    bytes: &[u8],
    context: PublicPackageSafetyContext<'_>,
    force: bool,
) -> Result<PublicPackageSafetyResult, PublicPackageSafetyError> {
    let mut scan = ScanState {
        allow_high_entropy: force,
        ..ScanState::default()
    };
    let archive = read_trace_package_archive(bytes).map_err(|_| {
        PublicPackageSafetyError::new("archive_invalid", PublicPackageLocation::Archive)
    })?;
    let request = archive.file("request.disclosed.http").map_err(|_| {
        PublicPackageSafetyError::new("archive_invalid", PublicPackageLocation::Archive)
    })?;
    let response = archive.file("response.disclosed.http").map_err(|_| {
        PublicPackageSafetyError::new("archive_invalid", PublicPackageLocation::Archive)
    })?;
    validate_disclosed_http_redactions(request, b"HTTP/1.1 200 OK\r\n\r\n").map_err(|_| {
        PublicPackageSafetyError::new(
            "credential_header_disclosed",
            PublicPackageLocation::RequestHeaders,
        )
    })?;
    validate_disclosed_http_redactions(b"GET / HTTP/1.1\r\n\r\n", response).map_err(|_| {
        PublicPackageSafetyError::new(
            "credential_header_disclosed",
            PublicPackageLocation::ResponseHeaders,
        )
    })?;

    for (message, name, headers, body) in [
        (
            request,
            "request",
            PublicPackageLocation::RequestHeaders,
            PublicPackageLocation::RequestBody,
        ),
        (
            response,
            "response",
            PublicPackageLocation::ResponseHeaders,
            PublicPackageLocation::ResponseBody,
        ),
    ] {
        let (head, entity) = crate::normalize::http_body(message, name, |metadata| {
            // Chunk extensions and trailers remain visible in the downloadable archive.
            scan_public_bytes(metadata, body)?;
            Ok(scan_entropy_tokens(metadata, None, false, body, &mut scan)?)
        })
        .map_err(|error| {
            error
                .downcast::<PublicPackageSafetyError>()
                .unwrap_or_else(|_| PublicPackageSafetyError::new("http_invalid", body))
        })?;
        if headers == PublicPackageLocation::RequestHeaders {
            scan_request_target(head)?;
        }
        scan_public_bytes(head, headers)?;
        scan_body(&entity, body, context, &mut scan)?;
    }

    let archive_manifest = serde_json::to_vec(&archive.manifest).map_err(|_| {
        PublicPackageSafetyError::new("archive_invalid", PublicPackageLocation::Archive)
    })?;
    scan_json(
        &archive_manifest,
        PublicPackageLocation::Manifest,
        &mut scan,
    )?;
    for (name, location) in [
        ("manifest.json", PublicPackageLocation::Manifest),
        (
            archive.evidence_kind().evidence_entry(),
            PublicPackageLocation::Evidence,
        ),
        ("trace.otlp.json", PublicPackageLocation::Trace),
    ] {
        let entry = archive.file(name).map_err(|_| {
            PublicPackageSafetyError::new("archive_invalid", PublicPackageLocation::Archive)
        })?;
        if name.ends_with(".json") {
            scan_json(entry, location, &mut scan)?;
        } else {
            scan_public_bytes(entry, location)?;
        }
    }

    // The canonical archive uses stored ZIP entries. Scanning the final bytes
    // catches patterns that cross read buffers and remains useful if the entry
    // inspection above changes in a later validator version.
    scan_public_bytes(bytes, PublicPackageLocation::Archive)?;

    Ok(PublicPackageSafetyResult {
        version: PUBLIC_PACKAGE_SAFETY_VERSION,
        high_entropy_override_applied: scan.high_entropy_override_applied,
    })
}

fn scan_request_target(head: &[u8]) -> Result<(), PublicPackageSafetyError> {
    let first_line = head
        .split(|byte| *byte == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .ok_or_else(|| {
            PublicPackageSafetyError::new("http_invalid", PublicPackageLocation::RequestHeaders)
        })?;
    let target = first_line.split_ascii_whitespace().nth(1).ok_or_else(|| {
        PublicPackageSafetyError::new("http_invalid", PublicPackageLocation::RequestHeaders)
    })?;
    let Some((_, query)) = target.split_once('?') else {
        return Ok(());
    };
    for pair in query.split('&') {
        let key = pair.split_once('=').map_or(pair, |(key, _)| key);
        if is_credential_key(key) || is_signed_query_key(key) {
            return Err(PublicPackageSafetyError::new(
                "credential_query_value",
                PublicPackageLocation::RequestHeaders,
            ));
        }
    }
    Ok(())
}

fn scan_body(
    bytes: &[u8],
    location: PublicPackageLocation,
    context: PublicPackageSafetyContext<'_>,
    scan: &mut ScanState,
) -> Result<(), PublicPackageSafetyError> {
    if bytes
        .iter()
        .all(|byte| byte.is_ascii_whitespace() || *byte == 0)
    {
        return Ok(());
    }
    scan_public_bytes(bytes, location)?;
    if let Ok(value) = serde_json::from_slice(bytes) {
        scan_json_with_context(&value, location, Some(context), scan)
    } else if scan_sse_json(bytes, location, context, scan)? {
        Ok(())
    } else {
        scan_entropy_tokens(bytes, None, false, location, scan)
    }
}

/// Scans a complete Server-Sent Events body one structured `data:` value at a
/// time. Returning `false` makes the caller fall back to the ordinary opaque
/// body entropy scan, so malformed or unfamiliar event streams fail closed.
fn scan_sse_json(
    bytes: &[u8],
    location: PublicPackageLocation,
    context: PublicPackageSafetyContext<'_>,
    scan: &mut ScanState,
) -> Result<bool, PublicPackageSafetyError> {
    let Ok(body) = std::str::from_utf8(bytes) else {
        return Ok(false);
    };
    let mut saw_json = false;
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':')
            || line.starts_with("event:")
            || line.starts_with("id:")
            || line.starts_with("retry:")
        {
            scan_entropy_tokens(line.as_bytes(), None, false, location, scan)?;
            continue;
        }
        let Some(data) = line.strip_prefix("data:") else {
            return Ok(false);
        };
        let data = data.trim_start();
        if data == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str(data) else {
            return Ok(false);
        };
        scan_json_with_context(&value, location, Some(context), scan)?;
        saw_json = true;
    }
    Ok(saw_json)
}

fn scan_json(
    bytes: &[u8],
    location: PublicPackageLocation,
    scan: &mut ScanState,
) -> Result<(), PublicPackageSafetyError> {
    let value = serde_json::from_slice(bytes)
        .map_err(|_| PublicPackageSafetyError::new("public_json_invalid", location))?;
    scan_json_with_context(&value, location, None, scan)
}

fn scan_json_with_context(
    value: &serde_json::Value,
    location: PublicPackageLocation,
    context: Option<PublicPackageSafetyContext<'_>>,
    scan: &mut ScanState,
) -> Result<(), PublicPackageSafetyError> {
    let mut traversal = JsonTraversal::default();
    scan_json_value(value, None, location, context, true, &mut traversal, scan)
}

#[derive(Debug, PartialEq, Eq)]
enum JsonPathSegment {
    Key(String),
    Index(usize),
}

#[derive(Default)]
struct JsonTraversal {
    path: Vec<JsonPathSegment>,
    nested: BTreeSet<String>,
}

fn scan_json_value(
    value: &serde_json::Value,
    key: Option<&str>,
    location: PublicPackageLocation,
    context: Option<PublicPackageSafetyContext<'_>>,
    provider_exemptions_allowed: bool,
    traversal: &mut JsonTraversal,
    scan: &mut ScanState,
) -> Result<(), PublicPackageSafetyError> {
    if key.is_some_and(is_credential_key) && has_public_value(value) {
        return Err(PublicPackageSafetyError::new("credential_field", location));
    }
    match value {
        serde_json::Value::Object(values) => {
            let semantic_key = values
                .get("key")
                .and_then(serde_json::Value::as_str)
                .filter(|_| values.contains_key("value"));
            for (child_key, value) in values {
                let child_key_context = if child_key == "value" {
                    semantic_key.or(key).or(Some(child_key.as_str()))
                } else if matches!(
                    child_key.as_str(),
                    "stringValue" | "intValue" | "doubleValue" | "boolValue" | "arrayValue"
                ) {
                    key.or(Some(child_key.as_str()))
                } else {
                    Some(child_key.as_str())
                };
                traversal
                    .path
                    .push(JsonPathSegment::Key(child_key.to_owned()));
                scan_json_value(
                    value,
                    child_key_context,
                    location,
                    context,
                    provider_exemptions_allowed,
                    traversal,
                    scan,
                )?;
                traversal.path.pop();
            }
        }
        serde_json::Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                traversal.path.push(JsonPathSegment::Index(index));
                scan_json_value(
                    value,
                    key,
                    location,
                    context,
                    provider_exemptions_allowed,
                    traversal,
                    scan,
                )?;
                traversal.path.pop();
            }
        }
        serde_json::Value::String(value) => {
            scan_public_bytes(value.as_bytes(), location)?;
            scan_entropy_tokens(
                value.as_bytes(),
                key,
                provider_exemptions_allowed
                    && is_documented_public_protocol_id(value, context, location, &traversal.path),
                location,
                scan,
            )?;
            let trimmed = value.trim();
            if trimmed.len() <= 1_048_576
                && matches!(trimmed.as_bytes().first(), Some(b'{') | Some(b'['))
                && traversal.nested.insert(trimmed.to_owned())
                && let Ok(inner) = serde_json::from_str::<serde_json::Value>(trimmed)
            {
                scan_json_value(&inner, key, location, context, false, traversal, scan)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_documented_public_protocol_id(
    value: &str,
    context: Option<PublicPackageSafetyContext<'_>>,
    location: PublicPackageLocation,
    path: &[JsonPathSegment],
) -> bool {
    let Some(context) = context else {
        return false;
    };
    if context.provider_host == "api.anthropic.com" && context.request_path == "/v1/messages" {
        if location == PublicPackageLocation::ResponseBody
            && (matches!(
                path,
                [JsonPathSegment::Key(id)] if id == "id"
            ) || matches!(
                path,
                [JsonPathSegment::Key(message), JsonPathSegment::Key(id)]
                    if message == "message" && id == "id"
            ))
        {
            return has_public_id_format(value, "msg_");
        }
        if is_anthropic_tool_use_id_path(location, path) {
            return has_public_id_format(value, "toolu_");
        }
    }
    if matches!(context.provider_host, "api.openai.com" | "chatgpt.com")
        && location == PublicPackageLocation::ResponseBody
        && path.len() == 1
        && matches!(&path[0], JsonPathSegment::Key(key) if key == "id")
    {
        return match context.request_path {
            "/v1/chat/completions" => has_public_id_format(value, "chatcmpl-"),
            "/v1/responses" => has_public_id_format(value, "resp_"),
            path if crate::providers::CODEX_PATHS.contains(&path) => {
                has_public_id_format(value, "resp_")
            }
            _ => false,
        };
    }
    let chat_completions = matches!(
        (context.provider_host, context.request_path),
        ("api.openai.com", "/v1/chat/completions") | ("openrouter.ai", "/api/v1/chat/completions")
    );
    if !chat_completions {
        return false;
    }
    if location == PublicPackageLocation::ResponseBody
        && path.len() == 1
        && matches!(&path[0], JsonPathSegment::Key(key) if key == "id")
    {
        return (context.provider_host == "api.openai.com"
            && has_public_id_format(value, "chatcmpl-"))
            || (context.provider_host == "openrouter.ai"
                && (has_public_id_format(value, "gen-")
                    || has_public_id_format(value, "chatcmpl-")));
    }
    is_chat_completion_tool_call_id_path(location, path) && has_public_id_format(value, "call_")
}

fn is_anthropic_tool_use_id_path(
    location: PublicPackageLocation,
    path: &[JsonPathSegment],
) -> bool {
    match location {
        PublicPackageLocation::RequestBody => {
            matches!(
                path,
                [
                    JsonPathSegment::Key(messages),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(content),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(id),
                ] if messages == "messages" && content == "content" && id == "id"
            ) || matches!(
                path,
                [
                    JsonPathSegment::Key(messages),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(content),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(tool_use_id),
                ] if messages == "messages" && content == "content" && tool_use_id == "tool_use_id"
            )
        }
        PublicPackageLocation::ResponseBody => {
            matches!(
                path,
                [
                    JsonPathSegment::Key(content),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(id),
                ] if content == "content" && id == "id"
            ) || matches!(
                path,
                [JsonPathSegment::Key(content_block), JsonPathSegment::Key(id)]
                    if content_block == "content_block" && id == "id"
            )
        }
        _ => false,
    }
}

fn is_chat_completion_tool_call_id_path(
    location: PublicPackageLocation,
    path: &[JsonPathSegment],
) -> bool {
    match location {
        PublicPackageLocation::RequestBody => {
            matches!(
                path,
                [
                    JsonPathSegment::Key(messages),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(tool_calls),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(id),
                ] if messages == "messages" && tool_calls == "tool_calls" && id == "id"
            ) || matches!(
                path,
                [
                    JsonPathSegment::Key(messages),
                    JsonPathSegment::Index(_),
                    JsonPathSegment::Key(tool_call_id),
                ] if messages == "messages" && tool_call_id == "tool_call_id"
            )
        }
        PublicPackageLocation::ResponseBody => matches!(
            path,
            [
                JsonPathSegment::Key(choices),
                JsonPathSegment::Index(_),
                JsonPathSegment::Key(message_or_delta),
                JsonPathSegment::Key(tool_calls),
                JsonPathSegment::Index(_),
                JsonPathSegment::Key(id),
            ] if choices == "choices"
                && matches!(message_or_delta.as_str(), "message" | "delta")
                && tool_calls == "tool_calls"
                && id == "id"
        ),
        _ => false,
    }
}

fn has_public_id_format(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.len() <= 128
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    })
}

fn has_public_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(value) => *value,
        serde_json::Value::Number(_) => true,
        serde_json::Value::String(value) => !value.trim().is_empty(),
        serde_json::Value::Array(values) => !values.is_empty(),
        serde_json::Value::Object(values) => !values.is_empty(),
    }
}

fn normalized_key(value: &str) -> String {
    value
        .bytes()
        .filter(|byte| byte.is_ascii_alphanumeric())
        .map(|byte| byte.to_ascii_lowercase() as char)
        .collect()
}

fn is_credential_key(value: &str) -> bool {
    matches!(
        normalized_key(value).as_str(),
        "authorization"
            | "proxyauthorization"
            | "apikey"
            | "xapikey"
            | "accesskey"
            | "accesskeyid"
            | "secretaccesskey"
            | "clientsecret"
            | "secret"
            | "password"
            | "passwd"
            | "cookie"
            | "setcookie"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "sessiontoken"
            | "privatekey"
            | "credential"
            | "credentials"
    )
}

fn is_signed_query_key(value: &str) -> bool {
    matches!(
        normalized_key(value).as_str(),
        "signature"
            | "sig"
            | "xamzsignature"
            | "xgoogsignature"
            | "googlesignature"
            | "signedtoken"
    )
}

fn is_intentionally_public_crypto_key(value: &str) -> bool {
    let key = normalized_key(value);
    key.contains("sha256")
        || key.ends_with("hash")
        || key.contains("signature")
        || key.contains("publickey")
        || key.ends_with("keyid")
        || key == "digest"
}

/// Entropy is only a defense-in-depth signal. It runs on structured string
/// values (and non-JSON public bodies), while documented hashes, signatures,
/// public keys, and key identifiers are exempt by field name.
fn scan_entropy_tokens(
    bytes: &[u8],
    key: Option<&str>,
    exempt: bool,
    location: PublicPackageLocation,
    scan: &mut ScanState,
) -> Result<(), PublicPackageSafetyError> {
    if exempt || key.is_some_and(is_intentionally_public_crypto_key) {
        return Ok(());
    }
    let suspicious = bytes
        .split(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+' | b'/' | b'='))
        })
        .any(|token| {
            (32..=512).contains(&token.len())
                && !looks_like_public_hex(token)
                && character_classes(token) >= 3
                && shannon_entropy(token) >= 4.35
        });
    if suspicious {
        if scan.allow_high_entropy {
            scan.high_entropy_override_applied = true;
            return Ok(());
        }
        return Err(PublicPackageSafetyError::new(
            "high_entropy_value",
            location,
        ));
    }
    Ok(())
}

fn looks_like_public_hex(value: &[u8]) -> bool {
    matches!(value.len(), 40 | 64 | 96 | 128) && value.iter().all(u8::is_ascii_hexdigit)
}

fn character_classes(value: &[u8]) -> usize {
    [
        value.iter().any(u8::is_ascii_lowercase),
        value.iter().any(u8::is_ascii_uppercase),
        value.iter().any(u8::is_ascii_digit),
        value
            .iter()
            .any(|byte| matches!(byte, b'_' | b'-' | b'+' | b'/' | b'=')),
    ]
    .into_iter()
    .filter(|present| *present)
    .count()
}

fn shannon_entropy(value: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for byte in value {
        counts[*byte as usize] += 1;
    }
    let length = value.len() as f64;
    counts
        .into_iter()
        .filter(|count| *count != 0)
        .map(|count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn scan_public_bytes(
    bytes: &[u8],
    location: PublicPackageLocation,
) -> Result<(), PublicPackageSafetyError> {
    let lower = bytes
        .iter()
        .map(|byte| byte.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let patterns: &[&[u8]] = &[
        b"authorization: bearer ",
        b"authorization: basic ",
        b"proxy-authorization:",
        b"-----begin private key-----",
        b"-----begin rsa private key-----",
        b"-----begin ec private key-----",
        b"aws_secret_access_key",
    ];
    if patterns.iter().any(|pattern| contains(&lower, pattern))
        || has_unsafe_api_key_header(&lower, location)
        || contains_prefixed_token(bytes, b"sk-ant-")
        || contains_prefixed_token(bytes, b"sk-or-v1-")
        || contains_prefixed_token(bytes, b"sk-proj-")
        || contains_prefixed_token(bytes, b"sk-")
        || contains_aws_access_key(bytes)
        || contains_jwt(bytes)
    {
        return Err(PublicPackageSafetyError::new("secret_pattern", location));
    }
    Ok(())
}

fn has_unsafe_api_key_header(lower: &[u8], location: PublicPackageLocation) -> bool {
    const NAME: &[u8] = b"x-api-key:";
    let contains_wire_headers = matches!(
        location,
        PublicPackageLocation::RequestHeaders
            | PublicPackageLocation::ResponseHeaders
            | PublicPackageLocation::Evidence
            | PublicPackageLocation::Archive
    );
    lower.windows(NAME.len()).enumerate().any(|(start, name)| {
        if name != NAME {
            return false;
        }
        if !contains_wire_headers || !lower[..start].ends_with(b"\r\n") {
            return true;
        }
        // The HTTP disclosure masks hidden bytes with NULs. The TLSNotary
        // presentation omits them. Both retain the field's CRLF boundaries.
        let mut rest = lower[start + NAME.len()..]
            .iter()
            .copied()
            .skip_while(|byte| matches!(byte, 0 | b' ' | b'\t'));
        rest.next() != Some(b'\r')
            || rest.next() != Some(b'\n')
            || matches!(rest.next(), Some(b' ' | b'\t'))
    })
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn contains_prefixed_token(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .windows(prefix.len())
        .enumerate()
        .any(|(index, window)| {
            if !window.eq_ignore_ascii_case(prefix) {
                return false;
            }
            bytes[index + prefix.len()..]
                .iter()
                .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                .take(20)
                .count()
                >= 20
        })
}

fn contains_aws_access_key(bytes: &[u8]) -> bool {
    bytes.windows(20).any(|window| {
        matches!(&window[..4], b"AKIA" | b"ASIA")
            && window[4..].iter().all(u8::is_ascii_alphanumeric)
    })
}

fn contains_jwt(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| byte.is_ascii_whitespace() || matches!(byte, b'"' | b'\'' | b',' | b';'))
        .any(|token| {
            let mut segments = token.split(|byte| *byte == b'.');
            let parts = [segments.next(), segments.next(), segments.next()];
            segments.next().is_none()
                && parts.iter().all(|part| {
                    part.is_some_and(|part| {
                        part.len() >= 16
                            && part.iter().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'=')
                            })
                    })
                })
        })
}

#[cfg(test)]
mod tests {
    use crate::archive::{
        EvidenceKind, TracePackageArchiveEntries, build_trace_package_archive_from_entries,
    };

    use super::*;

    fn package_of(manifest: &[u8], request: &[u8], response: &[u8], trace: &[u8]) -> Vec<u8> {
        build_trace_package_archive_from_entries(TracePackageArchiveEntries {
            kind: EvidenceKind::Notarized,
            evidence: b"public TLSNotary evidence",
            manifest_json: manifest,
            request_disclosed_http: request,
            response_disclosed_http: response,
            trace_otlp_json: trace,
        })
        .unwrap()
    }

    fn validate_with(
        bytes: &[u8],
        context: PublicPackageSafetyContext<'_>,
    ) -> Result<PublicPackageSafetyResult, PublicPackageSafetyError> {
        validate_public_trace_package_with_context_and_force(bytes, context, false)
    }

    /// Validates under a provider context that earns no protocol-ID exemption.
    fn validate(bytes: &[u8]) -> Result<PublicPackageSafetyResult, PublicPackageSafetyError> {
        validate_with(
            bytes,
            PublicPackageSafetyContext {
                provider_host: "provider.example",
                request_path: "/",
            },
        )
    }

    fn package_with(request_body: &str, response_body: &str, trace: serde_json::Value) -> Vec<u8> {
        package_with_path("/v1/responses", request_body, response_body, trace)
    }

    fn package_with_path(
        request_path: &str,
        request_body: &str,
        response_body: &str,
        trace: serde_json::Value,
    ) -> Vec<u8> {
        package_of(
            br#"{"format":"ucp/trace-evidence/v1","notary_public_key":"04cafe"}"#,
            format!(
                "POST {request_path} HTTP/1.1\r\nAuthorization: \0\0\0\0\r\nContent-Type: \0\0\0\r\n\r\n{request_body}"
            )
            .as_bytes(),
            format!("HTTP/1.1 200 OK\r\nContent-Type: \0\0\0\r\n\r\n{response_body}").as_bytes(),
            &serde_json::to_vec(&trace).unwrap(),
        )
    }

    fn openai_context(request_path: &str) -> PublicPackageSafetyContext<'_> {
        PublicPackageSafetyContext {
            provider_host: "api.openai.com",
            request_path,
        }
    }

    fn codex_context(request_path: &str) -> PublicPackageSafetyContext<'_> {
        PublicPackageSafetyContext {
            provider_host: "chatgpt.com",
            request_path,
        }
    }

    fn openrouter_chat_context() -> PublicPackageSafetyContext<'static> {
        PublicPackageSafetyContext {
            provider_host: "openrouter.ai",
            request_path: "/api/v1/chat/completions",
        }
    }

    fn anthropic_messages_context() -> PublicPackageSafetyContext<'static> {
        PublicPackageSafetyContext {
            provider_host: "api.anthropic.com",
            request_path: "/v1/messages",
        }
    }

    fn safe_trace() -> serde_json::Value {
        serde_json::json!({
            "resourceSpans": [{"scopeSpans": [{"spans": [{
                "attributes": [
                    {"key": "gen_ai.input.messages", "value": {"stringValue": "[{\"role\":\"user\",\"parts\":[{\"type\":\"text\",\"content\":\"Explain reproducible evaluation.\"}]}]"}},
                    {"key": "notary.trace.sha256", "value": {"stringValue": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
                    {"key": "notary.notary.signature", "value": {"stringValue": "MEUCIQDXm8Kq2u3W7bcCNSYo97vaB8DxDwIdXfW1hT60pAIgB0iYzTt9Ez"}}
                ]
            }]}]}]
        })
    }

    #[test]
    fn accepts_public_hashes_signatures_and_ordinary_model_content() {
        let archive = package_with(
            r#"{"model":"gpt-test","messages":[{"role":"user","content":"Explain reproducible evaluation."}]}"#,
            r#"{"output":[{"content":"Use a fixed dataset and report the full digest."}]}"#,
            safe_trace(),
        );
        assert_eq!(
            validate(&archive).unwrap().version,
            PUBLIC_PACKAGE_SAFETY_VERSION
        );
    }

    #[test]
    fn rejects_hostile_secret_categories_without_echoing_the_value() {
        let fixtures = [
            ("openai", "sk-proj-1234567890abcdefghijklmnop"),
            ("openrouter", "sk-or-v1-1234567890abcdefghijklmnop"),
            ("anthropic", "sk-ant-1234567890abcdefghijklmnop"),
            ("aws", "AKIA1234567890ABCDEF"),
            (
                "jwt",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.signaturevalue1234",
            ),
            ("pem", "-----BEGIN PRIVATE KEY-----"),
        ];
        for (name, secret) in fixtures {
            let archive = package_with(
                &serde_json::json!({"messages": [{"content": secret}]}).to_string(),
                r#"{"ok":true}"#,
                safe_trace(),
            );
            let error = validate(&archive).unwrap_err();
            let rendered = error.to_string();
            assert!(
                !rendered.contains(secret),
                "{name} leaked through the error"
            );
            assert_eq!(error.code, "secret_pattern", "{name}");
        }
    }

    #[test]
    fn rejects_nested_tool_credentials_and_signed_queries() {
        let nested = serde_json::json!({
            "messages": [{"role": "tool", "content": "{\"api_key\":\"fixture-value\"}"}]
        });
        let archive = package_with(&nested.to_string(), r#"{"ok":true}"#, safe_trace());
        assert_eq!(validate(&archive).unwrap_err().code, "credential_field");

        let signed = package_of(
            br#"{"format":"ucp/trace-evidence/v1"}"#,
            b"POST /v1?X-Amz-Signature=fixture HTTP/1.1\r\nAuthorization: \0\0\0\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n\r\n{}",
            &serde_json::to_vec(&safe_trace()).unwrap(),
        );
        assert_eq!(
            validate(&signed).unwrap_err().code,
            "credential_query_value"
        );
    }

    #[test]
    fn entropy_scanner_exempts_named_public_crypto_and_rejects_opaque_values() {
        let public = serde_json::json!({
            "signature": "MEUCIQDXm8Kq2u3W7bcCNSYo97vaB8DxDwIdXfW1hT60pAIgB0iYzTt9Ez",
            "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        });
        let archive = package_with(&public.to_string(), r#"{"ok":true}"#, safe_trace());
        validate(&archive).unwrap();

        let opaque = "Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY=";
        let archive = package_with(
            &serde_json::json!({"tool_result": opaque}).to_string(),
            r#"{"ok":true}"#,
            safe_trace(),
        );
        let error = validate(&archive).unwrap_err();
        assert_eq!(error.code, "high_entropy_value");
        assert!(!error.to_string().contains(opaque));
    }

    #[test]
    fn accepts_verified_openai_root_response_ids() {
        let fixtures = [
            (
                "/v1/chat/completions",
                "chatcmpl-7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np",
            ),
            ("/v1/responses", "resp_7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np"),
        ];
        for (request_path, id) in fixtures {
            let archive = package_with_path(
                request_path,
                r#"{"model":"gpt-test"}"#,
                &serde_json::json!({"id": id, "output": []}).to_string(),
                safe_trace(),
            );
            assert_eq!(
                validate(&archive).unwrap_err().code,
                "high_entropy_value",
                "the exemption must require verified context for {request_path}"
            );
            validate_with(&archive, openai_context(request_path)).unwrap();
        }
    }

    #[test]
    fn accepts_verified_codex_response_ids_only_at_the_pinned_paths() {
        for request_path in [
            "/backend-api/codex/responses",
            "/backend-api/codex/responses/compact",
        ] {
            let archive = package_with_path(
                request_path,
                r#"{"model":"gpt-test","input":"ordinary prompt"}"#,
                r#"{"id":"resp_7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np","output":[]}"#,
                safe_trace(),
            );
            validate_with(&archive, codex_context(request_path)).unwrap();
        }

        let wrong_path = package_with_path(
            "/backend-api/codex/unrelated",
            r#"{"model":"gpt-test","input":"ordinary prompt"}"#,
            r#"{"id":"resp_7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np","output":[]}"#,
            safe_trace(),
        );
        assert_eq!(
            validate_with(&wrong_path, codex_context("/backend-api/codex/unrelated"),)
                .unwrap_err()
                .code,
            "high_entropy_value"
        );
    }

    #[test]
    fn accepts_verified_chat_completion_protocol_ids_at_exact_paths() {
        let tool_id = "call_Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY";
        let generation_id = "gen-Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY";
        let request = serde_json::json!({
            "model": "openai/gpt-oss-20b:free",
            "messages": [
                {"role": "assistant", "tool_calls": [{"id": tool_id, "type": "function"}]},
                {"role": "tool", "tool_call_id": tool_id, "content": "ordinary result"}
            ]
        });
        let response = serde_json::json!({
            "id": generation_id,
            "choices": [{"message": {"tool_calls": [{"id": tool_id, "type": "function"}]}}]
        });
        let archive = package_with_path(
            "/api/v1/chat/completions",
            &request.to_string(),
            &response.to_string(),
            safe_trace(),
        );
        assert_eq!(validate(&archive).unwrap_err().code, "high_entropy_value");
        validate_with(&archive, openrouter_chat_context()).unwrap();
    }

    #[test]
    fn accepts_verified_anthropic_message_and_tool_ids_at_exact_paths() {
        let message_id = "msg_01A2b3C4d5E6f7G8h9J0k1L2m3N4p5Q6";
        let tool_id = "toolu_01Q2w3E4r5T6y7U8i9O0p1A2s3D4f5G6";
        let request = serde_json::json!({
            "model": "claude-test",
            "messages": [
                {"role": "assistant", "content": [{"type": "tool_use", "id": tool_id, "name": "weather", "input": {"city": "SF"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tool_id, "content": "sunny"}]}
            ]
        });
        let response = serde_json::json!({
            "id": message_id,
            "model": "claude-test",
            "content": [{"type": "tool_use", "id": tool_id, "name": "weather", "input": {"city": "SF"}}]
        });
        let archive = package_with_path(
            "/v1/messages",
            &request.to_string(),
            &response.to_string(),
            safe_trace(),
        );
        assert_eq!(validate(&archive).unwrap_err().code, "high_entropy_value");
        validate_with(&archive, anthropic_messages_context()).unwrap();

        let wrong_path = package_with_path(
            "/v1/unrelated",
            r#"{"model":"claude-test","messages":[]}"#,
            &serde_json::json!({"id": message_id, "content": []}).to_string(),
            safe_trace(),
        );
        assert_eq!(
            validate_with(
                &wrong_path,
                PublicPackageSafetyContext {
                    provider_host: "api.anthropic.com",
                    request_path: "/v1/unrelated",
                },
            )
            .unwrap_err()
            .code,
            "high_entropy_value"
        );
    }

    #[test]
    fn accepts_verified_anthropic_sse_ids_and_rejects_secret_shaped_values() {
        let response = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01A2b3C4d5E6f7G8h9J0k1L2m3N4p5Q6\",\"model\":\"claude-test\"}}\n\n",
            "event: ping\n",
            "data: {\"type\":\"ping\"}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01Q2w3E4r5T6y7U8i9O0p1A2s3D4f5G6\",\"name\":\"weather\"}}\n\n"
        );
        let archive = package_with_path(
            "/v1/messages",
            r#"{"model":"claude-test","messages":[],"stream":true}"#,
            response,
            safe_trace(),
        );
        validate_with(&archive, anthropic_messages_context()).unwrap();

        let secret = package_with_path(
            "/v1/messages",
            r#"{"model":"claude-test","messages":[]}"#,
            r#"{"id":"msg_sk-ant-api03-secretvalue1234567890","content":[]}"#,
            safe_trace(),
        );
        assert_eq!(
            validate_with(&secret, anthropic_messages_context())
                .unwrap_err()
                .code,
            "secret_pattern"
        );
    }

    #[test]
    fn chat_completion_protocol_id_exemptions_reject_wrong_paths_and_secrets() {
        let opaque = "call_Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY";
        let wrong_path = package_with_path(
            "/api/v1/chat/completions",
            &serde_json::json!({"messages": [{"content": opaque}]}).to_string(),
            r#"{"choices": []}"#,
            safe_trace(),
        );
        assert_eq!(
            validate_with(&wrong_path, openrouter_chat_context())
                .unwrap_err()
                .code,
            "high_entropy_value"
        );

        let secret = "call_sk-proj-1234567890abcdefghijklmnop";
        let credential_shaped = package_with_path(
            "/api/v1/chat/completions",
            r#"{"messages": []}"#,
            &serde_json::json!({
                "choices": [{"message": {"tool_calls": [{"id": secret}]}}]
            })
            .to_string(),
            safe_trace(),
        );
        assert_eq!(
            validate_with(&credential_shaped, openrouter_chat_context())
                .unwrap_err()
                .code,
            "secret_pattern"
        );
    }

    #[test]
    fn force_overrides_only_high_entropy_and_continues_scanning() {
        let opaque = "Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY=";
        let false_positive = package_with_path(
            "/api/v1/chat/completions",
            &serde_json::json!({"messages": [{"content": opaque}]}).to_string(),
            r#"{"choices": []}"#,
            safe_trace(),
        );
        let accepted = validate_public_trace_package_with_context_and_force(
            &false_positive,
            openrouter_chat_context(),
            true,
        )
        .unwrap();
        assert!(accepted.high_entropy_override_applied);

        let secret_after_false_positive = package_with_path(
            "/api/v1/chat/completions",
            &serde_json::json!({"messages": [{"content": opaque}]}).to_string(),
            r#"{"choices":[{"message":{"content":"sk-proj-1234567890abcdefghijklmnop"}}]}"#,
            safe_trace(),
        );
        assert_eq!(
            validate_public_trace_package_with_context_and_force(
                &secret_after_false_positive,
                openrouter_chat_context(),
                true,
            )
            .unwrap_err()
            .code,
            "secret_pattern"
        );
    }

    #[test]
    fn scans_openrouter_sse_data_as_structured_chat_completion_events() {
        let tool_id = "call_Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY";
        let generation_id = "gen-Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY";
        let event = serde_json::json!({
            "id": generation_id,
            "choices": [{"delta": {"tool_calls": [{"id": tool_id}]}}]
        });
        let response = format!(": OPENROUTER PROCESSING\n\ndata: {event}\n\ndata: [DONE]\n\n");
        let archive = package_with_path(
            "/api/v1/chat/completions",
            r#"{"model":"openai/gpt-oss-20b:free","messages":[]}"#,
            &response,
            safe_trace(),
        );
        validate_with(&archive, openrouter_chat_context()).unwrap();

        let opaque = "Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY=";
        let hostile_event = serde_json::json!({"choices": [{"delta": {"content": opaque}}]});
        let hostile = package_with_path(
            "/api/v1/chat/completions",
            r#"{"model":"openai/gpt-oss-20b:free","messages":[]}"#,
            &format!("data: {hostile_event}\n\n"),
            safe_trace(),
        );
        assert_eq!(
            validate_with(&hostile, openrouter_chat_context())
                .unwrap_err()
                .code,
            "high_entropy_value"
        );

        let hostile_metadata = package_with_path(
            "/api/v1/chat/completions",
            r#"{"model":"openai/gpt-oss-20b:free","messages":[]}"#,
            &format!("id: {opaque}\ndata: {{\"choices\": []}}\n\n"),
            safe_trace(),
        );
        assert_eq!(
            validate_with(&hostile_metadata, openrouter_chat_context())
                .unwrap_err()
                .code,
            "high_entropy_value"
        );
    }

    #[test]
    fn openai_response_id_exemption_is_path_and_format_specific() {
        let id = "chatcmpl-7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np";
        let fixtures = [
            (
                "/v1/chat/completions",
                serde_json::json!({"nested": {"id": id}}),
                openai_context("/v1/chat/completions"),
            ),
            (
                "/v1/chat/completions",
                serde_json::json!({"id": id}),
                PublicPackageSafetyContext {
                    provider_host: "openrouter.ai",
                    request_path: "/v1/chat/completions",
                },
            ),
            (
                "/v1/embeddings",
                serde_json::json!({"id": id}),
                openai_context("/v1/embeddings"),
            ),
        ];
        for (request_path, response, context) in fixtures {
            let archive = package_with_path(
                request_path,
                r#"{"model":"gpt-test"}"#,
                &response.to_string(),
                safe_trace(),
            );
            assert_eq!(
                validate_with(&archive, context).unwrap_err().code,
                "high_entropy_value"
            );
        }

        let wrong_format = package_with_path(
            "/v1/responses",
            r#"{"model":"gpt-test"}"#,
            &serde_json::json!({"id": id}).to_string(),
            safe_trace(),
        );
        assert_eq!(
            validate_with(&wrong_format, openai_context("/v1/responses"),)
                .unwrap_err()
                .code,
            "high_entropy_value"
        );
    }

    #[test]
    fn openai_response_id_exemption_preserves_secret_and_nested_content_checks() {
        let credential_id = package_with_path(
            "/v1/chat/completions",
            r#"{"model":"gpt-test"}"#,
            r#"{"id":"chatcmpl-sk-proj-1234567890abcdefghijklmnop"}"#,
            safe_trace(),
        );
        assert_eq!(
            validate_with(&credential_id, openai_context("/v1/chat/completions"),)
                .unwrap_err()
                .code,
            "secret_pattern"
        );

        let opaque = "Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY=";
        let fixtures = [
            serde_json::json!({"choices": [{"message": {"content": opaque}}]}),
            serde_json::json!({"tool_call": {"arguments": {"value": opaque}}}),
            serde_json::json!({"tool_result": opaque}),
        ];
        for response in fixtures {
            let archive = package_with_path(
                "/v1/chat/completions",
                r#"{"model":"gpt-test"}"#,
                &response.to_string(),
                safe_trace(),
            );
            assert_eq!(
                validate_with(&archive, openai_context("/v1/chat/completions"),)
                    .unwrap_err()
                    .code,
                "high_entropy_value"
            );
        }
    }

    fn wire_package(request: &[u8], response: &[u8]) -> Vec<u8> {
        package_of(
            br#"{"format":"ucp/trace-evidence/v1"}"#,
            request,
            response,
            b"{}",
        )
    }

    fn chunked_message(head: &str, body: &str) -> Vec<u8> {
        let mut wire = format!("{head}\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
        for chunk in body.as_bytes().chunks(7) {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        wire
    }

    #[test]
    fn chunked_json_and_sse_keep_provider_id_context() {
        let id = "chatcmpl-7Qx9Za2Bc4De6Fg8Hi0Jk3Lm5Np";
        let json = serde_json::json!({"id": id}).to_string();
        for (context, body) in [
            (
                openai_context("/v1/chat/completions"),
                format!("data: {json}\n\ndata: [DONE]\n\n"),
            ),
            (openrouter_chat_context(), json),
        ] {
            let request = chunked_message(&format!("POST {} HTTP/1.1", context.request_path), "{}");
            let response =
                chunked_message("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK", &body);
            let package = wire_package(&request, &response);
            assert!(
                !validate_with(&package, context)
                    .unwrap()
                    .high_entropy_override_applied
            );
            assert_eq!(validate(&package).unwrap_err().code, "high_entropy_value");
        }
    }

    #[test]
    fn chunked_credential_fields_still_block_reviewed_sharing() {
        let credential = r#"{"password":"example"}"#;
        for (request_body, response_body, location) in [
            (credential, "{}", PublicPackageLocation::RequestBody),
            ("{}", credential, PublicPackageLocation::ResponseBody),
        ] {
            let request = chunked_message("POST /v1/responses HTTP/1.1", request_body);
            let response = chunked_message("HTTP/1.1 200 OK", response_body);
            let package = wire_package(&request, &response);
            let error = validate_public_trace_package_with_context_and_force(
                &package,
                openai_context("/v1/responses"),
                true,
            )
            .unwrap_err();
            assert_eq!(
                error,
                PublicPackageSafetyError::new("credential_field", location)
            );
        }
    }

    #[test]
    fn chunk_metadata_is_scanned_and_invalid_framing_is_rejected() {
        let opaque = "Q2xvdWRDcmVkZW50aWFsX0ZpeHR1cmVfMTIzNDU2Nzg5MC1hYmNkZWY=";
        for (wire_body, expected) in [
            (
                format!("2;extra={opaque}\r\n{{}}\r\n0\r\n\r\n"),
                "high_entropy_value",
            ),
            (
                format!("2\r\n{{}}\r\n0\r\nExample: {opaque}\r\n\r\n"),
                "high_entropy_value",
            ),
            ("2\r\n{".to_owned(), "http_invalid"),
        ] {
            let response =
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{wire_body}");
            let package = wire_package(b"POST / HTTP/1.1\r\n\r\n{}", response.as_bytes());
            assert_eq!(
                validate(&package).unwrap_err(),
                PublicPackageSafetyError::new(expected, PublicPackageLocation::ResponseBody)
            );
        }
    }

    #[test]
    fn accepts_the_redacted_api_key_in_both_evidence_kinds() {
        for (kind, evidence) in [
            (EvidenceKind::Witnessed, b"signed receipt".as_slice()),
            // The TLSNotary presentation omits the hidden bytes entirely.
            (
                EvidenceKind::Notarized,
                b"HTTP/1.1\r\nX-Api-Key: \r\n\r\n".as_slice(),
            ),
        ] {
            let manifest = serde_json::json!({"format": kind.evidence_format()}).to_string();
            let package = build_trace_package_archive_from_entries(TracePackageArchiveEntries {
                kind,
                evidence,
                manifest_json: manifest.as_bytes(),
                request_disclosed_http:
                    b"POST /v1/messages HTTP/1.1\r\nx-api-key: \0\0\0\r\n\r\n{}",
                response_disclosed_http: b"HTTP/1.1 200 OK\r\n\r\n{}",
                trace_otlp_json: b"{}",
            })
            .unwrap();
            validate_with(&package, anthropic_messages_context()).unwrap();
        }
    }

    #[test]
    fn api_key_values_remain_private() {
        let package = package_of(
            br#"{"format":"ucp/trace-evidence/v1"}"#,
            b"POST / HTTP/1.1\r\nX-API-Key: \0visible\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\n\r\n{}",
            b"{}",
        );
        let error = validate_public_trace_package_with_context_and_force(
            &package,
            anthropic_messages_context(),
            true,
        )
        .unwrap_err();
        assert_eq!(error.code, "credential_header_disclosed");

        let unsafe_headers: &[&[u8]] = &[
            b"\r\nx-api-key: ordinary-value\r\n",
            b"\r\nx-api-key: \0\r\n continued",
            b"\r\nx-api-key: \0",
            b"\r\nx-api-key: \0\r\nX-API-KEY: visible\r\n",
        ];
        for bytes in unsafe_headers {
            assert!(scan_public_bytes(bytes, PublicPackageLocation::Evidence).is_err());
        }
        let quoted = package_with(r#"{"text":"\r\nx-api-key: \r\n"}"#, "{}", safe_trace());
        assert_eq!(validate(&quoted).unwrap_err().code, "secret_pattern");
    }

    #[test]
    fn rejects_visible_header_values_and_split_buffer_patterns() {
        let visible = package_with(r#"{"ok":true}"#, r#"{"ok":true}"#, safe_trace());
        let archive = read_trace_package_archive(&visible).unwrap();
        assert!(archive.file("request.disclosed.http").unwrap().contains(&0));

        let mut split = b"prefix sk-proj-1234567890".to_vec();
        split.extend_from_slice(b"abcdefghijklmnop suffix");
        let error = scan_public_bytes(&split, PublicPackageLocation::Archive).unwrap_err();
        assert_eq!(error.code, "secret_pattern");
    }
}
