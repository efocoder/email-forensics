//! Byte-oriented structured header formatting and conservative MIME inspection.
//! This library never writes source data, performs network access or logs content.

pub mod analysis;
pub mod content_analysis;
pub mod domain_analysis;
pub mod evidence;
pub mod html_examination;
pub mod identity_auth;
pub mod investigation;
pub mod routing_temporal;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::Md5;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_INPUT: usize = 64 * 1024 * 1024;
const MAX_HEADER_BLOCK: usize = 1024 * 1024;
const MAX_HEADERS: usize = 4096;
const MAX_PARTS: usize = 4096;
const MAX_DEPTH: usize = 12;
const MAX_BOUNDARY: usize = 70;
const MAX_ATTACHMENT: usize = 16 * 1024 * 1024;
const MAX_ATTACHMENTS_TOTAL: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    InputTooLarge,
    InvalidUtf8,
    InvalidFraming,
    PartLimit,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceFormat {
    InternetMessage,
    AppleMailEmlx,
    Mbox,
}

/// Detects only framing formats implemented by the core; other valid UTF-8
/// inputs remain individual Internet-message candidates and are parsed normally.
pub fn detect_evidence_format(input: &[u8]) -> EvidenceFormat {
    if emlx_bounds(input).is_some() {
        EvidenceFormat::AppleMailEmlx
    } else if mbox_ranges(input).is_some() {
        EvidenceFormat::Mbox
    } else {
        EvidenceFormat::InternetMessage
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SourceMap {
    pub value: String,
    pub entity_start: usize,
    pub header: String,
    pub source_start: usize,
    pub source_end: usize,
    pub output_start: usize,
    pub output_end: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub code: String,
    pub message: String,
    pub source_start: usize,
    pub source_end: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttachmentInfo {
    pub index: usize,
    pub filename: String,
    pub media_type: String,
    pub transfer_encoding: String,
    pub decoded_size: usize,
    pub sha256: String,
    pub source_start: usize,
    pub source_end: usize,
    #[serde(skip)]
    pub decoded: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormattedEmail {
    pub output: Vec<u8>,
    pub source_sha256: String,
    pub source_maps: Vec<SourceMap>,
    pub parts: Vec<MimePart>,
    pub delimiters: Vec<MimeDelimiter>,
    pub observations: Vec<Observation>,
    pub attachments: Vec<AttachmentInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MimePart {
    pub start: usize,
    pub end: usize,
    pub body_start: Option<usize>,
    pub parent: Option<usize>,
    pub message: usize,
    pub media_type: Option<String>,
    /// A syntactically valid declaration accepted by the MIME parser.
    pub boundary: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MimeDelimiter {
    /// Exact byte interval covering the delimiter token, excluding line ending.
    pub start: usize,
    pub end: usize,
    pub closing: bool,
    /// Corresponding byte interval in the structured derivative.
    pub structured_start: usize,
    pub structured_end: usize,
}

#[derive(Debug, Clone)]
struct Header {
    name: String,
    start: usize,
    end: usize,
    name_end: usize,
    raw: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Debug, Clone)]
struct EntityHeaders {
    headers: Vec<Header>,
    body_start: Option<usize>,
}

#[derive(Default)]
struct Context {
    maps: Vec<SourceMap>,
    parts: Vec<MimePart>,
    delimiters: Vec<MimeDelimiter>,
    ancestry: Vec<usize>,
    observations: Vec<Observation>,
    attachments: Vec<AttachmentInfo>,
    header_count: usize,
    decoded_total: usize,
}

/// Formats supported structured fields into a derivative byte stream.
/// The input slice is immutable and the original SHA-256 is returned.
pub fn format_email(input: &[u8]) -> Result<FormattedEmail, FormatError> {
    if input.len() > MAX_INPUT {
        return Err(FormatError::InputTooLarge);
    }
    let mut ctx = Context::default();
    let output = format_document(input, &mut ctx)?;
    ctx.delimiters.sort_by_key(|item| item.start);
    Ok(FormattedEmail {
        output,
        source_sha256: hex(&Sha256::digest(input)),
        source_maps: ctx.maps,
        parts: ctx.parts,
        delimiters: ctx.delimiters,
        observations: ctx.observations,
        attachments: ctx.attachments,
    })
}

/// Returns the lowercase SHA-256 digest of the supplied exact bytes.
pub fn sha256_hex(input: &[u8]) -> String {
    hex(&Sha256::digest(input))
}

/// Returns the lowercase MD5 digest of the exact supplied bytes.
///
/// MD5 is exposed only for legacy forensic compatibility; use SHA-256 as the
/// primary integrity hash.
pub fn md5_hex(input: &[u8]) -> String {
    hex(&Md5::digest(input))
}

/// Formats one structured value for hover without changing or normalising its bytes.
pub fn format_header_value(name: &str, value: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?;
    let breaks = structural_semicolons(value);
    if !should_format(name, value, &breaks) {
        return None;
    }
    format_components(value, &breaks, "\n    ")
}

pub fn header_explanation(name: &str) -> &'static str {
    match name.to_ascii_lowercase().as_str() {
        "dkim-signature" => {
            "Reported DKIM signature parameters. This header is untrusted text; the signature is not verified here."
        }
        "authentication-results" | "authentication-results-original" => {
            "Authentication results reported by the named receiving system. They are not independently verified and may be forged."
        }
        "received-spf" => {
            "SPF result and properties reported by a receiving system. This is not an independent SPF check."
        }
        "arc-seal" | "arc-message-signature" | "arc-authentication-results" => {
            "ARC chain metadata as reported in the message. This extension does not verify the chain or signature."
        }
        "content-type" | "content-disposition" => {
            "MIME metadata describing a part. It does not prove the payload's actual type or safety."
        }
        "x-microsoft-antispam" | "x-forefront-antispam-report" => {
            "Vendor-specific security metadata reported in the message; it is not a verdict by this extension."
        }
        _ => "Structured header value. Treat the field and its claims as untrusted evidence.",
    }
}

/// Returns a portable basename suitable for explicit extraction; never a path.
pub fn safe_attachment_name(name: &str, fallback_index: usize) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut out = String::new();
    for c in leaf.chars() {
        if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    // Keep the final path component below common filesystem NAME_MAX limits.
    // Truncate only at UTF-8 boundaries; source metadata remains untouched.
    if out.len() > 180 {
        let mut end = 180;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
    }
    while out.starts_with('.') {
        out.remove(0);
    }
    out = out.trim().trim_end_matches([' ', '.']).to_string();
    if out.is_empty()
        || matches!(
            out.split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    {
        format!("attachment-{fallback_index}")
    } else {
        out.chars().take(180).collect()
    }
}

fn format_document(input: &[u8], ctx: &mut Context) -> Result<Vec<u8>, FormatError> {
    if let Some((prefix_end, payload_end)) = emlx_bounds(input) {
        let mut out = input[..prefix_end].to_vec();
        let payload = format_entity(
            &input[prefix_end..payload_end],
            prefix_end,
            0,
            prefix_end,
            ctx,
        )?;
        out.extend_from_slice(&payload);
        out.extend_from_slice(&input[payload_end..]);
        return Ok(out);
    }
    if let Some(messages) = mbox_ranges(input) {
        let mut out = Vec::with_capacity(input.len());
        let mut previous = 0;
        for (separator_start, message_start, message_end) in messages {
            out.extend_from_slice(&input[previous..separator_start]);
            out.extend_from_slice(&input[separator_start..message_start]);
            let output_base = out.len();
            out.extend_from_slice(&format_entity(
                &input[message_start..message_end],
                message_start,
                0,
                output_base,
                ctx,
            )?);
            previous = message_end;
        }
        out.extend_from_slice(&input[previous..]);
        return Ok(out);
    }
    format_entity(input, 0, 0, 0, ctx)
}

fn format_entity(
    input: &[u8],
    base: usize,
    depth: usize,
    output_base: usize,
    ctx: &mut Context,
) -> Result<Vec<u8>, FormatError> {
    if ctx.parts.len() >= MAX_PARTS {
        return Err(FormatError::PartLimit);
    }
    let parsed = parse_headers(input, base, ctx)?;
    ctx.ancestry.truncate(depth);
    let parent = ctx.ancestry.last().map(|&i| &ctx.parts[i]);
    let message = parent
        .filter(|part| {
            !matches!(
                part.media_type.as_deref(),
                Some("message/rfc822" | "message/global")
            )
        })
        .map_or(base, |part| part.message);
    let ctype = header_value(&parsed.headers, "content-type");
    let media_type = ctype
        .as_deref()
        .and_then(|s| s.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase());
    let declared_boundary = ctype.as_deref().and_then(multipart_boundary);
    ctx.parts.push(MimePart {
        start: base,
        end: base + input.len(),
        body_start: parsed.body_start.map(|n| base + n),
        parent: parent.map(|p| p.start),
        message,
        media_type,
        boundary: declared_boundary.clone(),
    });
    ctx.ancestry.push(ctx.parts.len() - 1);
    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0;
    for header in &parsed.headers {
        out.extend_from_slice(&input[cursor..header.start]);
        let output_start = output_base + out.len();
        if let Some(rendered) = formatted_header(header, base, ctx) {
            out.extend_from_slice(&rendered);
        } else {
            out.extend_from_slice(&header.raw);
        }
        let output_end = output_base + out.len();
        ctx.maps.push(SourceMap {
            value: String::from_utf8_lossy(&header.value).into_owned(),
            entity_start: base,
            header: header.name.clone(),
            source_start: base + header.start,
            source_end: base + header.end,
            output_start,
            output_end,
        });
        cursor = header.end;
    }
    let Some(body_start) = parsed.body_start else {
        out.extend_from_slice(&input[cursor..]);
        return Ok(out);
    };
    out.extend_from_slice(&input[cursor..body_start]);
    let body = &input[body_start..];
    if depth >= MAX_DEPTH {
        if !body.is_empty() {
            ctx.observations.push(Observation { code: "mime-depth-limit".into(),
            message: "Nested MIME formatting stopped at the configured depth limit; remaining bytes are unchanged.".into(),
            source_start: base + body_start, source_end: base + input.len() });
        }
        out.extend_from_slice(body);
        return Ok(out);
    }
    let cte = header_value(&parsed.headers, "content-transfer-encoding").unwrap_or_default();
    let disposition = header_value(&parsed.headers, "content-disposition").unwrap_or_default();
    let part_filename = parameter(&disposition, "filename")
        .or_else(|| ctype.as_deref().and_then(|v| parameter(v, "name")));
    let media = ctype
        .as_deref()
        .and_then(|v| v.split(';').next())
        .unwrap_or("application/octet-stream")
        .trim()
        .to_ascii_lowercase();
    let attach =
        disposition.to_ascii_lowercase().starts_with("attachment") || part_filename.is_some();

    if let Some(filename) = part_filename.filter(|_| attach) {
        collect_attachment(body, base + body_start, &filename, &media, &cte, ctx);
    }
    let unencoded = !matches!(
        cte.trim().to_ascii_lowercase().as_str(),
        "base64" | "quoted-printable"
    );
    let is_multipart = ctype
        .as_deref()
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| media.trim().to_ascii_lowercase().starts_with("multipart/"));
    let boundary = declared_boundary;
    if is_multipart && unencoded && boundary.is_none() {
        ctx.observations.push(Observation {
            code: "malformed-mime-boundary-declaration".into(),
            message: "Multipart Content-Type has a missing or malformed boundary declaration; its body was preserved.".into(),
            source_start: base + body_start,
            source_end: base + input.len(),
        });
    }
    if let Some(boundary) = boundary.filter(|_| unencoded) {
        let nested_output_base = output_base + out.len();
        out.extend_from_slice(&format_multipart(
            body,
            base + body_start,
            depth + 1,
            nested_output_base,
            &boundary,
            ctx,
        )?);
        return Ok(out);
    }
    if matches!(media.as_str(), "message/rfc822" | "message/global")
        && !matches!(
            cte.trim().to_ascii_lowercase().as_str(),
            "base64" | "quoted-printable"
        )
    {
        let nested_output_base = output_base + out.len();
        out.extend_from_slice(&format_entity(
            body,
            base + body_start,
            depth + 1,
            nested_output_base,
            ctx,
        )?);
    } else {
        out.extend_from_slice(body);
    }
    Ok(out)
}

fn parse_headers(
    input: &[u8],
    base: usize,
    ctx: &mut Context,
) -> Result<EntityHeaders, FormatError> {
    let mut lines = Vec::new();
    let mut pos = 0;
    let mut block_bytes = 0;
    while pos < input.len() {
        let (line_end, next) = physical_line(input, pos);
        let content = strip_eol(&input[pos..line_end]);
        block_bytes += next - pos;
        if block_bytes > MAX_HEADER_BLOCK {
            ctx.observations.push(Observation { code: "header-size-limit".into(), message: "Header block exceeds the safe parsing limit; it was preserved without formatting.".into(), source_start: base + pos, source_end: base + next });
            return Ok(EntityHeaders {
                headers: Vec::new(),
                body_start: None,
            });
        }
        if content.is_empty() {
            let mut headers = Vec::new();
            collect_fields(input, &lines, base, &mut headers, ctx)?;
            return Ok(EntityHeaders {
                headers,
                body_start: Some(next),
            });
        }
        lines.push((pos, line_end, next));
        pos = next;
    }
    let mut headers = Vec::new();
    collect_fields(input, &lines, base, &mut headers, ctx)?;
    Ok(EntityHeaders {
        headers,
        body_start: None,
    })
}

fn collect_fields(
    input: &[u8],
    lines: &[(usize, usize, usize)],
    base: usize,
    out: &mut Vec<Header>,
    ctx: &mut Context,
) -> Result<(), FormatError> {
    let mut i = 0;
    while i < lines.len() {
        let start_i = i;
        i += 1;
        while i < lines.len() && matches!(input[lines[i].0], b' ' | b'\t') {
            i += 1;
        }
        let start = lines[start_i].0;
        let end = lines[i - 1].2;
        let first = strip_eol(&input[lines[start_i].0..lines[start_i].1]);
        let Some(colon) = first.iter().position(|b| *b == b':') else {
            continue;
        };
        if colon == 0
            || !first[..colon]
                .iter()
                .all(|b| (33..=126).contains(b) && *b != b':')
        {
            continue;
        }
        ctx.header_count += 1;
        if ctx.header_count > MAX_HEADERS {
            ctx.observations.push(Observation {
                code: "header-count-limit".into(),
                message:
                    "Header count exceeds the safe parsing limit; remaining fields are preserved."
                        .into(),
                source_start: base + start,
                source_end: base + end,
            });
            break;
        }
        let name = String::from_utf8_lossy(&first[..colon]).to_string();
        let name_end = start + colon;
        let mut value = Vec::new();
        value.extend_from_slice(trim_ows(&first[colon + 1..]));
        for line in &lines[start_i + 1..i] {
            value.push(b' ');
            value.extend_from_slice(trim_ows(strip_eol(&input[line.0..line.1])));
        }
        out.push(Header {
            name,
            start,
            end,
            name_end,
            raw: input[start..end].to_vec(),
            value,
        });
    }
    Ok(())
}

fn formatted_header(header: &Header, base: usize, ctx: &mut Context) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(&header.value).ok()?;
    let semicolons = structural_semicolons(text);
    if !should_format(&header.name, text, &semicolons) {
        if known_structured_header(&header.name) && !semicolons.is_empty() {
            ctx.observations.push(Observation {
                code: "structured-header-ambiguous".into(),
                message: "Structured value was retained verbatim because its delimiters or protected syntax are ambiguous.".into(),
                source_start: base + header.start,
                source_end: base + header.end,
            });
        }
        return None;
    }
    let eol = if header.raw.windows(2).any(|w| w == b"\r\n") {
        b"\r\n".as_slice()
    } else {
        b"\n".as_slice()
    };
    let components = split_components(text, &semicolons)?;
    if components.len() < 2 {
        return None;
    }
    if components.iter().any(|(a, b)| {
        let component = trim_ows(&header.value[*a..*b]);
        component.is_empty() || component == b";"
    }) {
        ctx.observations.push(Observation {
            code: "structured-header-empty-component".into(),
            message: "Structured value contains an empty component; original bytes were retained."
                .into(),
            source_start: base + header.start,
            source_end: base + header.end,
        });
        return None;
    }
    let colon_relative = header.name_end - header.start + 1;
    if colon_relative > header.raw.len() {
        return None;
    }
    let mut rendered = header.raw[..colon_relative].to_vec();
    rendered.extend_from_slice(eol);
    for (i, (a, b)) in components.iter().enumerate() {
        let item = trim_ows(&header.value[*a..*b]);
        if item.is_empty() {
            continue;
        }
        rendered.extend_from_slice(b"    ");
        rendered.extend_from_slice(item);
        if (i + 1 < components.len() || semicolons.last().is_some_and(|p| *p >= *b))
            && !item.ends_with(b";")
        {
            rendered.push(b';');
        }
        if i + 1 < components.len() || has_final_eol(&header.raw) {
            rendered.extend_from_slice(eol);
        }
    }
    if rendered.ends_with(eol) && !has_final_eol(&header.raw) {
        rendered.truncate(rendered.len() - eol.len());
    }
    Some(rendered)
}

fn known_structured_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "dkim-signature"
            | "authentication-results"
            | "authentication-results-original"
            | "received-spf"
            | "arc-seal"
            | "arc-message-signature"
            | "arc-authentication-results"
            | "content-type"
            | "content-disposition"
            | "x-microsoft-antispam"
            | "x-forefront-antispam-report"
    )
}

fn should_format(name: &str, value: &str, semicolons: &[usize]) -> bool {
    if semicolons.is_empty() || !syntax_balanced(value) || contains_ambiguous_url_semicolon(value) {
        return false;
    }
    let n = name.to_ascii_lowercase();
    let known = known_structured_header(&n);
    if matches!(
        n.as_str(),
        "subject" | "comments" | "content-description" | "keywords"
    ) {
        return false;
    }
    if known {
        return !semicolons.is_empty();
    }
    if !(n.starts_with("x-") || n.contains("-security") || n.contains("-auth")) {
        return false;
    }
    let parts = split_components(value, semicolons).unwrap_or_default();
    parts.len() >= 2
        && parts.iter().skip(1).all(|(a, b)| {
            let s = value[*a..*b].trim();
            s.find('=')
                .is_some_and(|eq| eq > 0 && s[..eq].trim().bytes().all(is_token_byte))
        })
}

fn syntax_balanced(value: &str) -> bool {
    let b = value.as_bytes();
    let mut quote = false;
    let mut comments = 0usize;
    let mut angle = 0usize;
    let mut i = 0;
    while i < b.len() {
        if (quote || comments > 0) && b[i] == b'\\' {
            if i + 1 >= b.len() {
                return false;
            }
            i += 2;
            continue;
        }
        if !quote && comments == 0 && i + 1 < b.len() && b[i] == b'=' && b[i + 1] == b'?' {
            if let Some(end) = value[i + 2..].find("?=") {
                i += 2 + end + 2;
                continue;
            }
            return false;
        }
        if quote {
            if b[i] == b'"' {
                quote = false;
            }
            i += 1;
            continue;
        }
        if comments > 0 {
            if b[i] == b'(' {
                comments += 1;
            } else if b[i] == b')' {
                comments -= 1;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' => quote = true,
            b'(' => comments = 1,
            b')' => return false,
            b'<' => angle += 1,
            b'>' if angle > 0 => angle -= 1,
            b'>' => return false,
            _ => {}
        }
        i += 1;
    }
    !quote && comments == 0 && angle == 0
}

fn contains_ambiguous_url_semicolon(value: &str) -> bool {
    let b = value.as_bytes();
    let mut i = 0;
    let mut quote = false;
    let mut comments = 0usize;
    let mut angle = 0usize;
    while i < b.len() {
        if (quote || comments > 0) && b[i] == b'\\' {
            i = (i + 2).min(b.len());
            continue;
        }
        if quote {
            if b[i] == b'"' {
                quote = false;
            }
            i += 1;
            continue;
        }
        if comments > 0 {
            if b[i] == b'(' {
                comments += 1;
            } else if b[i] == b')' {
                comments -= 1;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            quote = true;
            i += 1;
            continue;
        }
        if b[i] == b'(' {
            comments = 1;
            i += 1;
            continue;
        }
        if b[i] == b'<' {
            angle += 1;
            i += 1;
            continue;
        }
        if b[i] == b'>' && angle > 0 {
            angle -= 1;
            i += 1;
            continue;
        }
        if angle == 0 && (b[i..].starts_with(b"http://") || b[i..].starts_with(b"https://")) {
            let end = value[i..]
                .find(char::is_whitespace)
                .map(|p| i + p)
                .unwrap_or(b.len());
            if b[i..end].contains(&b';') {
                return true;
            }
            i = end;
            continue;
        }
        i += 1;
    }
    false
}

fn structural_semicolons(value: &str) -> Vec<usize> {
    let b = value.as_bytes();
    let mut out = Vec::new();
    let mut quote = false;
    let mut comment_depth = 0usize;
    let mut angle = 0usize;
    let mut url = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i = (i + 2).min(b.len());
            continue;
        }
        if !quote
            && comment_depth == 0
            && i + 1 < b.len()
            && b[i] == b'='
            && b[i + 1] == b'?'
            && let Some(end) = value[i + 2..].find("?=")
        {
            i += 2 + end + 2;
            continue;
        }
        if comment_depth > 0 {
            if b[i] == b'(' {
                comment_depth += 1;
            }
            if b[i] == b')' {
                comment_depth -= 1;
            }
            i += 1;
            continue;
        }
        if !quote && b[i] == b'(' {
            comment_depth = 1;
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            quote = !quote;
            i += 1;
            continue;
        }
        if !quote {
            if b[i] == b'<' {
                angle += 1;
            }
            if b[i] == b'>' && angle > 0 {
                angle -= 1;
                url = false;
            }
            if angle == 0
                && !url
                && (b[i..].starts_with(b"http://") || b[i..].starts_with(b"https://"))
            {
                url = true;
            }
            if url && (b[i].is_ascii_whitespace() || b[i] == b')' || b[i] == b'>') {
                url = false;
            }
            if b[i] == b';' && angle == 0 && !url {
                out.push(i);
            }
        }
        i += 1;
    }
    out
}

fn split_components(value: &str, semicolons: &[usize]) -> Option<Vec<(usize, usize)>> {
    let mut parts = Vec::new();
    let mut start = 0;
    for p in semicolons {
        parts.push((start, p + 1));
        start = p + 1;
        while value
            .as_bytes()
            .get(start)
            .is_some_and(u8::is_ascii_whitespace)
        {
            start += 1;
        }
    }
    if start < value.len() {
        parts.push((start, value.len()));
    }
    if parts.iter().any(|(a, b)| a > b || *b > value.len()) {
        None
    } else {
        Some(parts)
    }
}

fn format_components(value: &str, semicolons: &[usize], indent: &str) -> Option<String> {
    let parts = split_components(value, semicolons)?;
    if parts.len() < 2 {
        return None;
    }
    let indent = indent.strip_prefix('\n').unwrap_or(indent);
    Some(
        parts
            .into_iter()
            .filter_map(|(a, b)| {
                let component = value[a..b].trim();
                (!component.is_empty()).then(|| format!("{indent}{component}"))
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

fn format_multipart(
    body: &[u8],
    base: usize,
    depth: usize,
    output_base: usize,
    boundary: &str,
    ctx: &mut Context,
) -> Result<Vec<u8>, FormatError> {
    if boundary.is_empty() || boundary.len() > MAX_BOUNDARY || !boundary.is_ascii() {
        ctx.observations.push(Observation {
            code: "invalid-mime-boundary".into(),
            message: "Multipart boundary is malformed; this body was preserved.".into(),
            source_start: base,
            source_end: base + body.len(),
        });
        return Ok(body.to_vec());
    }
    let mut found = Vec::new();
    let mut unexpected = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let (line_end, next) = physical_line(body, pos);
        if let Some(closing) = boundary_line(strip_eol(&body[pos..line_end]), boundary) {
            if found.len() > MAX_PARTS {
                return Err(FormatError::PartLimit);
            }
            ctx.delimiters.push(MimeDelimiter {
                start: base + pos,
                end: base + line_end,
                closing,
                structured_start: 0,
                structured_end: 0,
            });
            found.push((pos, line_end, next));
        } else if strip_eol(&body[pos..line_end]).starts_with(b"--") {
            unexpected.push((pos, line_end));
        }
        pos = next;
    }
    let first_open = found
        .iter()
        .find(|(start, end, _)| {
            boundary_line(strip_eol(&body[*start..*end]), boundary) == Some(false)
        })
        .map(|(start, _, _)| *start);
    let first_close = found
        .iter()
        .find(|(start, end, _)| {
            boundary_line(strip_eol(&body[*start..*end]), boundary) == Some(true)
        })
        .map(|(start, _, _)| *start);
    if let Some(open) = first_open {
        for (start, end) in unexpected
            .into_iter()
            .filter(|(start, _)| *start > open && first_close.is_none_or(|close| *start < close))
        {
            ctx.observations.push(Observation {
                code: "unexpected-mime-boundary-delimiter".into(),
                message: "A boundary-like line inside the multipart body does not match the active declaration; it was retained as content.".into(),
                source_start: base + start,
                source_end: base + end,
            });
        }
    }
    if found.is_empty() {
        if !body.is_empty() {
            ctx.observations.push(Observation {
                code: "missing-mime-boundary-delimiter".into(),
                message: "No delimiter matching the declared multipart boundary was found; the body was preserved.".into(),
                source_start: base,
                source_end: base + body.len(),
            });
        }
        return Ok(body.to_vec());
    }
    let has_open = found.iter().any(|(start, end, _)| {
        boundary_line(strip_eol(&body[*start..*end]), boundary) == Some(false)
    });
    if !has_open {
        ctx.observations.push(Observation {
            code: "missing-mime-boundary-delimiter".into(),
            message: "No opening delimiter matching the declared multipart boundary was found; the body was preserved.".into(),
            source_start: base,
            source_end: base + body.len(),
        });
    }
    let has_close = found.iter().any(|(start, end, _)| {
        boundary_line(strip_eol(&body[*start..*end]), boundary) == Some(true)
    });
    if !has_close {
        ctx.observations.push(Observation {
            code: "missing-mime-closing-delimiter".into(),
            message: "The multipart entity has no matching closing delimiter; its final part may be truncated.".into(),
            source_start: base + found.last().map(|(_, _, next)| *next).unwrap_or(0),
            source_end: base + body.len(),
        });
    }
    let mut out = Vec::with_capacity(body.len());
    let mut cursor = 0;
    for (idx, (start, line_end, next)) in found.iter().enumerate() {
        out.extend_from_slice(&body[cursor..*start]);
        let structured_start = output_base + out.len();
        out.extend_from_slice(&body[*start..*next]);
        if let Some(delimiter) = ctx
            .delimiters
            .iter_mut()
            .find(|item| item.start == base + *start)
        {
            delimiter.structured_start = structured_start;
            delimiter.structured_end = structured_start + (*line_end - *start);
        }
        let close = boundary_line(strip_eol(&body[*start..*line_end]), boundary).unwrap_or(false);
        cursor = *next;
        if close {
            continue;
        }
        let part_end = found.get(idx + 1).map(|(p, _, _)| *p).unwrap_or(body.len());
        let part = &body[cursor..part_end];
        let part_output_base = output_base + out.len();
        out.extend_from_slice(&format_entity(
            part,
            base + cursor,
            depth,
            part_output_base,
            ctx,
        )?);
        cursor = part_end;
    }
    out.extend_from_slice(&body[cursor..]);
    Ok(out)
}

fn boundary_line(line: &[u8], boundary: &str) -> Option<bool> {
    let token = format!("--{boundary}");
    let s = std::str::from_utf8(line).ok()?;
    let rest = s.strip_prefix(&token)?;
    let (closing, rest) = if let Some(rest) = rest.strip_prefix("--") {
        (true, rest)
    } else {
        (false, rest)
    };
    if rest.bytes().all(|b| b == b' ' || b == b'\t') {
        Some(closing)
    } else {
        None
    }
}

fn multipart_boundary(value: &str) -> Option<String> {
    let media = value.split(';').next()?.trim();
    if !media.to_ascii_lowercase().starts_with("multipart/") {
        return None;
    }
    let params = parse_parameters(value);
    let values = params.get("boundary")?;
    if values.len() != 1 {
        return None;
    }
    let b = values[0].as_str();
    (!b.is_empty()
        && b.len() <= MAX_BOUNDARY
        && b.is_ascii()
        && !b.ends_with(' ')
        && b.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&c)))
    .then(|| b.to_string())
}

fn header_value(headers: &[Header], name: &str) -> Option<String> {
    let mut found = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let h = found.next()?;
    if found.next().is_some() {
        return None;
    }
    String::from_utf8(h.value.clone()).ok()
}

fn parameter(value: &str, wanted: &str) -> Option<String> {
    parse_parameters(value)
        .get(&wanted.to_ascii_lowercase())?
        .first()
        .cloned()
}

fn parse_parameters(value: &str) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    let mut pieces = Vec::new();
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' && quoted {
            escaped = true;
            continue;
        }
        if c == '"' {
            quoted = !quoted;
        }
        if c == ';' && !quoted {
            pieces.push(&value[start..i]);
            start = i + 1;
        }
    }
    pieces.push(&value[start..]);
    for p in pieces.into_iter().skip(1) {
        let Some(eq) = p.find('=') else {
            continue;
        };
        let key = p[..eq].trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        let raw = p[eq + 1..].trim();
        let decoded = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
            let mut v = String::new();
            let mut chars = raw[1..raw.len() - 1].chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        v.push(n);
                    }
                } else {
                    v.push(c);
                }
            }
            v
        } else {
            raw.to_string()
        };
        map.entry(key).or_insert_with(Vec::new).push(decoded);
    }
    map
}

fn collect_attachment(
    body: &[u8],
    base: usize,
    filename: &str,
    media: &str,
    cte: &str,
    ctx: &mut Context,
) {
    let encoded = trim_boundary_eol(body);
    let decoded = match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let compact: Vec<u8> = encoded
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if compact.len() > MAX_ATTACHMENT.saturating_mul(2) {
                return;
            }
            STANDARD.decode(compact).ok()
        }
        "quoted-printable" => decode_quoted_printable(encoded),
        "7bit" | "8bit" | "binary" | "" => Some(encoded.to_vec()),
        _ => None,
    };
    let Some(decoded) = decoded else {
        return;
    };
    if decoded.len() > MAX_ATTACHMENT
        || ctx.decoded_total.saturating_add(decoded.len()) > MAX_ATTACHMENTS_TOTAL
    {
        return;
    }
    ctx.decoded_total += decoded.len();
    let idx = ctx.attachments.len();
    let hash = Sha256::digest(&decoded);
    ctx.attachments.push(AttachmentInfo {
        index: idx,
        filename: filename.to_string(),
        media_type: media.to_string(),
        transfer_encoding: cte.trim().to_ascii_lowercase(),
        decoded_size: decoded.len(),
        sha256: hex(&hash),
        source_start: base,
        source_end: base + body.len(),
        decoded,
    });
}

fn decode_quoted_printable(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'=' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if input.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if input.get(i + 1..i + 3) == Some(b"\r\n") {
            i += 3;
            continue;
        }
        let hi = hex_digit(*input.get(i + 1)?)?;
        let lo = hex_digit(*input.get(i + 2)?)?;
        out.push((hi << 4) | lo);
        i += 3;
        if out.len() > MAX_ATTACHMENT {
            return None;
        }
    }
    Some(out)
}

fn emlx_bounds(input: &[u8]) -> Option<(usize, usize)> {
    let (line_end, next) = physical_line(input, 0);
    if next == 0 || line_end == 0 {
        return None;
    }
    let digits = strip_eol(&input[..line_end]);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let end = next.checked_add(n)?;
    if end > input.len() {
        return None;
    }
    if !input[next..end].windows(2).any(|w| w == b"\n\n")
        && !input[next..end].windows(4).any(|w| w == b"\r\n\r\n")
    {
        return None;
    }
    Some((next, end))
}

fn mbox_ranges(input: &[u8]) -> Option<Vec<(usize, usize, usize)>> {
    let mut envs = Vec::new();
    let mut pos = 0;
    let mut prev_blank = true;
    while pos < input.len() {
        let (line_end, next) = physical_line(input, pos);
        let line = strip_eol(&input[pos..line_end]);
        let first = pos == 0 && mbox_envelope(line) && next_has_header(input, next);
        let later = prev_blank && mbox_envelope(line) && next_has_header(input, next);
        if first || later {
            envs.push((pos, next));
        }
        prev_blank = line.is_empty();
        pos = next;
    }
    if envs.len() < 2 {
        return None;
    }
    let mut result = Vec::new();
    for i in 0..envs.len() {
        result.push((
            envs[i].0,
            envs[i].1,
            envs.get(i + 1).map(|x| x.0).unwrap_or(input.len()),
        ));
    }
    Some(result)
}

fn mbox_envelope(line: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let Some(rest) = s.strip_prefix("From ") else {
        return false;
    };
    let t: Vec<&str> = rest.split_ascii_whitespace().collect();
    if !(t.len() == 6 || t.len() == 7) || t[0].is_empty() {
        return false;
    }
    let week = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    week.contains(&t[1])
        && month.contains(&t[2])
        && (1..=31).contains(&t[3].parse::<u8>().unwrap_or(0))
        && valid_clock(t[4])
        && t.last()
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
}

fn valid_clock(s: &str) -> bool {
    let parts: Vec<_> = s.split(':').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|x| x.len() == 2 && x.bytes().all(|b| b.is_ascii_digit()))
        && parts[0].parse::<u8>().is_ok_and(|x| x <= 23)
        && parts[1].parse::<u8>().is_ok_and(|x| x <= 59)
        && parts[2].parse::<u8>().is_ok_and(|x| x <= 60)
}

fn next_has_header(input: &[u8], pos: usize) -> bool {
    if pos >= input.len() {
        return false;
    }
    let (end, _) = physical_line(input, pos);
    let row = strip_eol(&input[pos..end]);
    row.iter()
        .position(|b| *b == b':')
        .is_some_and(|i| i > 0 && row[..i].iter().all(|b| (33..=126).contains(b)))
}

fn physical_line(input: &[u8], start: usize) -> (usize, usize) {
    let end = input[start..]
        .iter()
        .position(|b| *b == b'\n')
        .map(|p| start + p + 1)
        .unwrap_or(input.len());
    let content_end = if end > start && input[end - 1] == b'\n' {
        end - 1
    } else {
        end
    };
    let content_end = if content_end > start && input[content_end - 1] == b'\r' {
        content_end - 1
    } else {
        content_end
    };
    (content_end, end)
}

fn strip_eol(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    if end > 0 && line[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && line[end - 1] == b'\r' {
        end -= 1;
    }
    &line[..end]
}
fn trim_ows(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map(|x| x + 1)
        .unwrap_or(start);
    &value[start..end]
}
fn has_final_eol(value: &[u8]) -> bool {
    value.ends_with(b"\n")
}
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}
fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn trim_boundary_eol(body: &[u8]) -> &[u8] {
    if body.ends_with(b"\r\n") {
        &body[..body.len() - 2]
    } else if body.ends_with(b"\n") {
        &body[..body.len() - 1]
    } else {
        body
    }
}
fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}
