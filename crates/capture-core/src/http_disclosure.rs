//! Checks which HTTP wire positions a Notarized presentation must authenticate.
//! Only private header values may be omitted. The signed delimiter proof covers
//! the contents of those omissions.

use std::ops::Range;

use anyhow::{Context, Result, ensure};
use tlsn::rangeset::{ops::Set, set::RangeSet};

use crate::{final_http_response, normalize::visit_chunked_body};

pub(super) fn validate_request(bytes: &[u8], authenticated: &RangeSet<usize>) -> Result<()> {
    validate_message(bytes, authenticated, 0, Message::Request)
}

pub(super) fn validate_response(bytes: &[u8], authenticated: &RangeSet<usize>) -> Result<()> {
    let mut offset = 0;
    let final_response = final_http_response(bytes, |head| {
        validate_message(head, authenticated, offset, Message::Informational)?;
        offset += head.len();
        Ok(())
    })?;
    validate_message(final_response, authenticated, offset, Message::Response)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Message {
    Request,
    Informational,
    Response,
}

impl Message {
    fn validate_start_line(self, line: &[u8]) -> Result<()> {
        let mut fields = std::str::from_utf8(line)?.split_ascii_whitespace();
        if self == Self::Request {
            ensure!(fields.next() == Some("POST"), "request method must be POST");
            ensure!(
                fields.next().is_some_and(|path| path.starts_with('/')),
                "request target must be origin-form"
            );
            ensure!(
                fields.next() == Some("HTTP/1.1") && fields.next().is_none(),
                "invalid request start line"
            );
            return Ok(());
        }
        ensure!(
            fields.next() == Some("HTTP/1.1"),
            "invalid response HTTP version"
        );
        let status = fields.next().context("response has no status")?;
        ensure!(
            status.len() == 3 && status.as_bytes().iter().all(u8::is_ascii_digit),
            "invalid response status"
        );
        let allowed = if self == Self::Informational {
            100..=199
        } else {
            200..=299
        };
        ensure!(
            allowed.contains(&status.parse::<u16>()?),
            "response status is not successful"
        );
        Ok(())
    }
}

/// A line range in message-local coordinates, excluding its CRLF.
fn line_range(bytes: &[u8], start: usize, label: &str) -> Result<Range<usize>> {
    let end = bytes[start..]
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .with_context(|| format!("{label} has an incomplete HTTP header block"))?
        + start;
    let line = &bytes[start..end];
    ensure!(
        !line.contains(&b'\r') && !line.contains(&b'\n'),
        "{label} contains a bare HTTP line break"
    );
    Ok(start..end)
}

enum BodyFraming {
    ContentLength(usize),
    Chunked,
}

fn validate_message(
    bytes: &[u8],
    authenticated: &RangeSet<usize>,
    offset: usize,
    kind: Message,
) -> Result<()> {
    let label = if kind == Message::Request {
        "request"
    } else {
        "response"
    };
    // Authentication ranges cover the entire direction, including any earlier 1xx heads.
    let require = |range: Range<usize>| -> Result<()> {
        ensure!(
            authenticated.is_superset(offset + range.start..offset + range.end)
                && !bytes[range].contains(&0),
            "{label} contains unauthenticated HTTP structure or body"
        );
        Ok(())
    };
    let start_line = line_range(bytes, 0, label)?;
    let mut cursor = start_line.end + 2;
    require(0..cursor)?;
    kind.validate_start_line(&bytes[start_line])?;

    let mut framing = None;
    loop {
        let line = line_range(bytes, cursor, label)?;
        cursor = line.end + 2;
        require(line.end..cursor)?;
        if line.is_empty() {
            break;
        }
        let colon = bytes[line.clone()]
            .iter()
            .position(|&byte| byte == b':')
            .with_context(|| format!("{label} has a malformed header"))?
            + line.start;
        let value_start = colon + 1;
        require(line.start..value_start)?;
        let name = http::HeaderName::from_bytes(&bytes[line.start..colon])
            .context("invalid HTTP header name")?;
        let value = &bytes[value_start..line.end];
        let field = match name.as_str() {
            "content-length" => {
                require(value_start..line.end)?;
                let value = value.trim_ascii();
                ensure!(
                    !value.is_empty() && value.iter().all(u8::is_ascii_digit),
                    "invalid content length"
                );
                BodyFraming::ContentLength(std::str::from_utf8(value)?.parse()?)
            }
            "transfer-encoding" => {
                require(value_start..line.end)?;
                ensure!(
                    value.trim_ascii().eq_ignore_ascii_case(b"chunked"),
                    "unsupported transfer encoding"
                );
                BodyFraming::Chunked
            }
            _ => {
                ensure!(
                    value
                        .iter()
                        .all(|byte| byte.is_ascii_whitespace() || *byte == 0),
                    "{label} discloses a private header value"
                );
                continue;
            }
        };
        ensure!(framing.is_none(), "ambiguous HTTP body framing");
        framing = Some(field);
    }

    require(cursor..bytes.len())?;
    let body = &bytes[cursor..];
    ensure!(
        kind != Message::Informational || framing.is_none(),
        "informational response contains body framing"
    );
    match framing {
        Some(BodyFraming::ContentLength(length)) => ensure!(
            body.len() == length,
            "{label} content length does not match the body"
        ),
        Some(BodyFraming::Chunked) => {
            visit_chunked_body(body, label, |_| {}, |_| Ok(()))?;
        }
        None if kind == Message::Request => {
            ensure!(body.is_empty(), "request body has no HTTP framing")
        }
        None => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_header_values_may_be_unrevealed() {
        let request = b"POST /v1/responses HTTP/1.1\r\nAuthorization: \0\0\0\0\r\nContent-Length: 2\r\n\r\n{}";
        let hidden = request
            .windows(4)
            .position(|bytes| bytes == b"\0\0\0\0")
            .unwrap();
        let mut authenticated = RangeSet::from([0..hidden, hidden + 4..request.len()]);
        assert!(validate_request(request, &authenticated).is_ok());
        for needle in [b"POST".as_slice(), b"Authorization", b"\r\n\r\n", b"{}"] {
            let offset = request
                .windows(needle.len())
                .position(|bytes| bytes == needle)
                .unwrap();
            authenticated = RangeSet::from([0..offset, offset + 1..request.len()]);
            assert!(validate_request(request, &authenticated).is_err());
        }
    }

    #[test]
    fn response_body_and_framing_must_be_authenticated() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ndata:\r\n0\r\n\r\n";
        let full = RangeSet::from(0..response.len());
        assert!(validate_response(response, &full).is_ok());
        for needle in [b"200".as_slice(), b"chunked", b"data:"] {
            let offset = response
                .windows(needle.len())
                .position(|bytes| bytes == needle)
                .unwrap();
            let missing = RangeSet::from([0..offset, offset + 1..response.len()]);
            assert!(validate_response(response, &missing).is_err());
        }
    }

    #[test]
    fn rejects_hidden_first_request_and_unframed_extra_bytes() {
        let forged = b"\0\0\0\0POST /v1/responses HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
        let authenticated = RangeSet::from(4..forged.len());
        assert!(validate_request(forged, &authenticated).is_err());
        let trailing = b"POST /v1/responses HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}extra";
        assert!(validate_request(trailing, &RangeSet::from(0..trailing.len())).is_err());
    }
}
