//! The deterministic canonical trace contract.
//!
//! A bare trace is a normalized view, not portable evidence. Independent
//! verification requires the corresponding `.llmtrace` package.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;

pub const PUBLIC_TRACE_FORMAT: &str = "ucp/otlp-trace/v1";
pub const NORMALIZER_VERSION: &str = "ucp/normalizer/v1";
/// The instrumentation scope that emits every public span.
pub const NORMALIZER_SCOPE: &str = "ucp.normalizer";
/// The OpenTelemetry semantic conventions the spans follow.
pub const OTEL_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.37.0";
pub const SERVICE_NAME: &str = "undertext-capture";

/// The span name OpenTelemetry's GenAI conventions give an inference:
/// `{gen_ai.operation.name} {gen_ai.request.model}`.
pub fn span_name(operation: &str, request_model: &str) -> String {
    format!("{operation} {request_model}")
}
/// Serializes `value` with the JSON Canonicalization Scheme (RFC 8785).
///
/// JCS writes every number as an IEEE 754 double, so an integer beyond 2^53
/// would come out as a different number. A trace must never show a value the
/// provider did not send, so such integers are refused instead, as I-JSON
/// (RFC 7493) requires.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>> {
    ensure_exact_numbers(value)?;
    serde_json_canonicalizer::to_vec(value).context("canonicalizing JSON")
}

fn ensure_exact_numbers(value: &Value) -> Result<()> {
    const MAX_EXACT_INTEGER: u64 = 1 << 53;
    match value {
        Value::Number(number) => {
            let exact = if let Some(integer) = number.as_u64() {
                integer <= MAX_EXACT_INTEGER
            } else if let Some(integer) = number.as_i64() {
                integer.unsigned_abs() <= MAX_EXACT_INTEGER
            } else {
                // A float is already a double. serde_json also parses an
                // integer beyond 64 bits as one, so that rare case was
                // rounded on input and cannot be detected here.
                true
            };
            ensure!(
                exact,
                "JSON number {number} is outside the range RFC 8785 represents exactly"
            );
        }
        Value::Array(values) => values.iter().try_for_each(ensure_exact_numbers)?,
        Value::Object(values) => values.values().try_for_each(ensure_exact_numbers)?,
        Value::Null | Value::Bool(_) | Value::String(_) => {}
    }
    Ok(())
}

/// Check the canonical bytes and the supported provider-inference OTLP shape.
/// This is useful for unsigned local previews before a disclosure is admitted.
pub fn validate_public_trace_bytes(bytes: &[u8]) -> Result<()> {
    let value: Value = serde_json::from_slice(bytes).context("parsing public trace JSON")?;
    ensure!(
        canonical_json(&value)? == bytes,
        "public trace is not RFC 8785 canonical JSON"
    );
    validate_trace_shape(&value)
}

fn validate_trace_shape(value: &Value) -> Result<()> {
    let root = object_with_fields(value, &["resourceSpans"], "trace")?;
    let resource_spans = array(root["resourceSpans"].clone(), "trace.resourceSpans")?;
    ensure!(
        resource_spans.len() == 1,
        "a public trace must contain exactly one resource span"
    );
    let resource_span = object_with_fields(
        &resource_spans[0],
        &["resource", "schemaUrl", "scopeSpans"],
        "resource span",
    )?;
    ensure!(
        resource_span["schemaUrl"] == OTEL_SCHEMA_URL,
        "public trace OpenTelemetry schema is unsupported"
    );
    let resource = object_with_fields(&resource_span["resource"], &["attributes"], "resource")?;
    let resource_attributes = attributes(&resource["attributes"], "resource attributes")?;
    ensure!(
        string_attribute(&resource_attributes, "ucp.trace.format")? == PUBLIC_TRACE_FORMAT,
        "public trace format is unsupported"
    );
    ensure!(
        string_attribute(&resource_attributes, "service.name")? == SERVICE_NAME,
        "public trace service.name must be {SERVICE_NAME}"
    );
    ensure!(
        resource_attributes.len() == 2,
        "public trace resource has unsupported attributes"
    );

    let scope_spans = array(
        resource_span["scopeSpans"].clone(),
        "resource span scopeSpans",
    )?;
    ensure!(
        scope_spans.len() == 1,
        "a public trace must contain exactly one scope span"
    );
    let scope_span = object_with_fields(&scope_spans[0], &["scope", "spans"], "scope span")?;
    let scope = object_with_fields(
        &scope_span["scope"],
        &["name", "version"],
        "instrumentation scope",
    )?;
    ensure!(
        scope["name"] == NORMALIZER_SCOPE,
        "unexpected instrumentation scope"
    );
    ensure!(
        scope["version"] == NORMALIZER_VERSION,
        "unexpected instrumentation scope version"
    );
    let spans = array(scope_span["spans"].clone(), "scope span spans")?;
    ensure!(
        !spans.is_empty(),
        "a public trace must contain an inference span"
    );
    let mut trace_id = None;
    let mut span_ids = std::collections::BTreeSet::new();
    let mut provider = None;
    for span in &spans {
        let span = object_with_fields(
            span,
            &[
                "attributes",
                "endTimeUnixNano",
                "kind",
                "name",
                "spanId",
                "startTimeUnixNano",
                "traceId",
            ],
            "inference span",
        )?;
        ensure!(
            span["kind"] == 3,
            "public span must use OpenTelemetry CLIENT kind"
        );
        hexadecimal_id(&span["traceId"], 32, "traceId")?;
        hexadecimal_id(&span["spanId"], 16, "spanId")?;
        let span_trace_id = span["traceId"].as_str().expect("validated trace ID");
        if let Some(trace_id) = trace_id {
            ensure!(
                trace_id == span_trace_id,
                "all inference spans must share a traceId"
            );
        } else {
            trace_id = Some(span_trace_id);
        }
        ensure!(
            span_ids.insert(span["spanId"].as_str().expect("validated span ID")),
            "public trace has duplicate spanId"
        );
        let start = unix_nanos(&span["startTimeUnixNano"], "startTimeUnixNano")?;
        let end = unix_nanos(&span["endTimeUnixNano"], "endTimeUnixNano")?;
        ensure!(end >= start, "span end time precedes start time");

        let span_attributes = attributes(&span["attributes"], "inference span attributes")?;
        let span_provider = string_attribute(&span_attributes, "gen_ai.provider.name")?;
        let operation = string_attribute(&span_attributes, "gen_ai.operation.name")?;
        let request_model = string_attribute(&span_attributes, "gen_ai.request.model")?;
        ensure!(
            span["name"] == span_name(&operation, &request_model),
            "public span name must be its operation and request model"
        );
        if let Some(value) = span_attributes.get("gen_ai.response.model") {
            string_value(value, "gen_ai.response.model")?;
        }
        for key in ["gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"] {
            if let Some(value) = span_attributes.get(key) {
                integer_value(value, key)?;
            }
        }
        for key in ["gen_ai.input.messages", "gen_ai.output.messages"] {
            if let Some(value) = span_attributes.get(key) {
                let messages = string_value(value, key)?;
                let parsed: Value = serde_json::from_str(&messages)
                    .map_err(|_| anyhow!("attribute {key} must contain JSON messages"))?;
                ensure!(
                    parsed.is_array(),
                    "attribute {key} must contain a JSON array"
                );
            }
        }
        if let Some(value) = span_attributes.get("gen_ai.response.finish_reasons") {
            string_array_value(value, "gen_ai.response.finish_reasons")?;
        }
        if let Some(value) = span_attributes.get("server.address") {
            string_value(value, "server.address")?;
        }
        let supported = [
            "gen_ai.provider.name",
            "gen_ai.operation.name",
            "gen_ai.request.model",
            "gen_ai.response.model",
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.output_tokens",
            "gen_ai.input.messages",
            "gen_ai.output.messages",
            "gen_ai.response.finish_reasons",
            "server.address",
        ];
        ensure!(
            span_attributes.keys().all(|key| supported.contains(key)),
            "public trace has unsupported inference attributes"
        );
        if let Some(provider) = &provider {
            ensure!(
                provider == &span_provider,
                "all inference spans must use the same provider"
            );
        } else {
            provider = Some(span_provider);
        }
    }
    Ok(())
}

fn object_with_fields<'a>(
    value: &'a Value,
    fields: &[&str],
    name: &str,
) -> Result<&'a serde_json::Map<String, Value>> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("{name} must be a JSON object"))?;
    ensure!(
        object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field)),
        "{name} has unsupported or missing fields"
    );
    Ok(object)
}

fn array(value: Value, name: &str) -> Result<Vec<Value>> {
    value
        .as_array()
        .cloned()
        .ok_or_else(|| anyhow!("{name} must be a JSON array"))
}

fn attributes<'a>(value: &'a Value, name: &str) -> Result<BTreeMap<&'a str, &'a Value>> {
    let values = value
        .as_array()
        .ok_or_else(|| anyhow!("{name} must be a JSON array"))?;
    let mut result = BTreeMap::new();
    for attribute in values {
        let attribute = object_with_fields(attribute, &["key", "value"], "attribute")?;
        let key = attribute["key"]
            .as_str()
            .ok_or_else(|| anyhow!("attribute key must be a string"))?;
        ensure!(
            result.insert(key, &attribute["value"]).is_none(),
            "duplicate attribute {key}"
        );
    }
    Ok(result)
}

fn string_attribute(attributes: &BTreeMap<&str, &Value>, key: &str) -> Result<String> {
    string_value(
        attributes
            .get(key)
            .ok_or_else(|| anyhow!("missing required attribute {key}"))?,
        key,
    )
}

fn string_value(value: &Value, key: &str) -> Result<String> {
    let object = object_with_fields(value, &["stringValue"], &format!("attribute {key} value"))?;
    let value = object["stringValue"]
        .as_str()
        .ok_or_else(|| anyhow!("attribute {key} must have a stringValue"))?;
    ensure!(!value.is_empty(), "attribute {key} must not be empty");
    Ok(value.to_owned())
}

fn integer_value(value: &Value, key: &str) -> Result<()> {
    let object = object_with_fields(value, &["intValue"], &format!("attribute {key} value"))?;
    let value = object["intValue"]
        .as_str()
        .ok_or_else(|| anyhow!("attribute {key} must have an intValue string"))?;
    ensure!(
        value.parse::<u64>().is_ok(),
        "attribute {key} must be a non-negative integer"
    );
    Ok(())
}

fn string_array_value(value: &Value, key: &str) -> Result<()> {
    let object = object_with_fields(value, &["arrayValue"], &format!("attribute {key} value"))?;
    let values = object["arrayValue"]
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("attribute {key} must have an arrayValue.values array"))?;
    for value in values {
        string_value(value, key)?;
    }
    Ok(())
}

fn hexadecimal_id(value: &Value, length: usize, name: &str) -> Result<()> {
    let value = value
        .as_str()
        .ok_or_else(|| anyhow!("{name} must be a string"))?;
    ensure!(
        value.len() == length
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "{name} must be {length} lowercase hexadecimal characters"
    );
    Ok(())
}

fn unix_nanos(value: &Value, name: &str) -> Result<u64> {
    let value = value
        .as_str()
        .ok_or_else(|| anyhow!("{name} must be a decimal string"))?;
    let value = value
        .parse::<u64>()
        .map_err(|_| anyhow!("{name} must be an unsigned decimal string"))?;
    ensure!(value != 0, "{name} must not be zero");
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_TRACE: &[u8] = include_bytes!("../tests/fixtures/public-trace/trace.otlp.json");
    #[test]
    fn trace_requires_canonical_bytes_and_explicit_versions() {
        validate_public_trace_bytes(FIXTURE_TRACE).unwrap();
        let mut noncanonical = FIXTURE_TRACE.to_vec();
        noncanonical.push(b'\n');
        assert!(validate_public_trace_bytes(&noncanonical).is_err());
        let mut without_version: Value = serde_json::from_slice(FIXTURE_TRACE).expect("trace JSON");
        without_version["resourceSpans"][0]["resource"]["attributes"]
            .as_array_mut()
            .expect("resource attributes")
            .retain(|attribute| attribute["key"] != "ucp.trace.format");
        assert!(validate_trace_shape(&without_version).is_err());
    }

    #[test]
    fn canonical_json_is_rfc_8785() {
        // RFC 8785 sorts keys by UTF-16 code units and writes numbers the way
        // ECMAScript does.
        let value: Value = serde_json::from_str(
            r#"{"\ufb01":3,"\ud83d\ude00":2,"b":[1.0,1e21,0.000001,1e-7,-0.0],"a":"\u001f/é"}"#,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(canonical_json(&value).unwrap()).unwrap(),
            "{\"a\":\"\\u001f/é\",\"b\":[1,1e+21,0.000001,1e-7,0],\"😀\":2,\"ﬁ\":3}"
        );
    }

    #[test]
    fn canonical_json_refuses_integers_it_would_change() {
        for exact in ["9007199254740992", "-9007199254740992", "1.5e300"] {
            let value: Value = serde_json::from_str(exact).unwrap();
            canonical_json(&value).unwrap();
        }
        for inexact in [
            "9007199254740993",
            "-9007199254740993",
            "18446744073709551615",
        ] {
            let value: Value = serde_json::from_str(&format!("[{{\"id\":{inexact}}}]")).unwrap();
            assert!(canonical_json(&value).is_err(), "{inexact}");
        }
    }
}
