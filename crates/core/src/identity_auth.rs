//! Conservative, offline identity and reported-authentication observations.
//! These parsers retain the original header and expose their limited grammar.
use crate::{evidence::EvidenceReference, investigation::HeaderField};
use base64::Engine as _;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRole {
    From,
    Sender,
    ReplyTo,
    ReturnPath,
    To,
    Cc,
    Bcc,
    MessageId,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Parsed,
    EmptyReversePath,
    PartiallyParsed,
    Malformed,
    Unsupported,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainValue {
    pub observed: String,
    pub normalized_ascii: Option<String>,
    pub unicode: Option<String>,
    pub status: ParseStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityValue {
    pub observed: String,
    pub display_name: Option<String>,
    pub decoded_display_name: Option<String>,
    pub email_address: Option<String>,
    pub local_part: Option<String>,
    pub domain: Option<DomainValue>,
    pub status: ParseStatus,
    pub limitation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentityObservation {
    pub role: IdentityRole,
    pub header_name: String,
    pub header_occurrence: Option<usize>,
    pub original_value: String,
    pub values: Vec<IdentityValue>,
    pub status: ParseStatus,
    pub evidence_id: String,
    pub message_id: String,
    pub source_reference: EvidenceReference,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationMechanism {
    Spf,
    Dkim,
    Dmarc,
    Arc,
    DkimSignature,
    ArcSeal,
    ArcMessageSignature,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportedAuthenticationResult {
    Pass,
    Fail,
    Softfail,
    Neutral,
    None,
    Temperror,
    Permerror,
    Policy,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticationProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticationObservation {
    pub header_name: String,
    pub header_occurrence: Option<usize>,
    pub reporting_service: Option<String>,
    pub arc_instance: Option<String>,
    pub mechanism: AuthenticationMechanism,
    pub mechanism_name: String,
    pub reported_result: Option<String>,
    pub result_class: Option<ReportedAuthenticationResult>,
    pub properties: Vec<AuthenticationProperty>,
    /// ASCII-normalized domain of the mechanism's evaluated identity, when the
    /// reported properties identify one. This is derived from the reported
    /// value and is not an independently verified domain.
    pub evaluated_domain_ascii: Option<String>,
    pub raw_component: String,
    pub status: ParseStatus,
    pub evidence_id: String,
    pub message_id: String,
    pub source_reference: EvidenceReference,
    pub reported_not_independently_verified: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlignmentState {
    Aligned,
    NotAligned,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlignmentObservation {
    pub mechanism: AuthenticationMechanism,
    pub identity_property: String,
    pub reporting_service: Option<String>,
    pub reported_result: Option<String>,
    pub authentication_identity: String,
    pub claimed_from_domain: String,
    pub strict_alignment: AlignmentState,
    pub relaxed_alignment: AlignmentState,
    pub evidence_id: String,
    pub message_id: String,
    pub source_references: Vec<EvidenceReference>,
    pub limitation: String,
}

const ADDRESS_LIMIT: usize = 128;
const COMPONENT_LIMIT: usize = 256;

pub fn identity_observations(
    headers: &[&HeaderField],
    evidence_id: &str,
    message_id: &str,
) -> Vec<IdentityObservation> {
    headers
        .iter()
        .filter_map(|header| {
            let role = match header.name.to_ascii_lowercase().as_str() {
                "from" => IdentityRole::From,
                "sender" => IdentityRole::Sender,
                "reply-to" => IdentityRole::ReplyTo,
                "return-path" => IdentityRole::ReturnPath,
                "to" => IdentityRole::To,
                "cc" => IdentityRole::Cc,
                "bcc" => IdentityRole::Bcc,
                "message-id" => IdentityRole::MessageId,
                _ => return None,
            };
            let (values, status) = if role == IdentityRole::MessageId {
                parse_message_id(&header.value)
            } else if role == IdentityRole::ReturnPath && header.value.trim() == "<>" {
                (Vec::new(), ParseStatus::EmptyReversePath)
            } else {
                parse_address_list(&header.value)
            };
            Some(IdentityObservation {
                role,
                header_name: header.name.clone(),
                header_occurrence: header.reference.context.occurrence,
                original_value: header.value.clone(),
                values,
                status,
                evidence_id: evidence_id.to_owned(),
                message_id: message_id.to_owned(),
                source_reference: header.reference.clone(),
            })
        })
        .collect()
}

pub fn authentication_observations(
    headers: &[&HeaderField],
    evidence_id: &str,
    message_id: &str,
) -> Vec<AuthenticationObservation> {
    let mut out = Vec::new();
    for header in headers {
        let name = header.name.to_ascii_lowercase();
        let base = |mechanism: AuthenticationMechanism,
                    mechanism_name: String,
                    result: Option<String>,
                    properties: Vec<AuthenticationProperty>,
                    raw: String,
                    status: ParseStatus| {
            let identity_property = match mechanism {
                AuthenticationMechanism::Spf => properties
                    .iter()
                    .find(|property| property.name.eq_ignore_ascii_case("smtp.mailfrom"))
                    .or_else(|| {
                        properties
                            .iter()
                            .find(|property| property.name.eq_ignore_ascii_case("smtp.helo"))
                    }),
                AuthenticationMechanism::Dkim => properties
                    .iter()
                    .find(|property| property.name.eq_ignore_ascii_case("header.d")),
                AuthenticationMechanism::Dmarc | AuthenticationMechanism::Arc => properties
                    .iter()
                    .find(|property| property.name.eq_ignore_ascii_case("header.from"))
                    .or_else(|| {
                        properties
                            .iter()
                            .find(|property| property.name.eq_ignore_ascii_case("header.d"))
                    }),
                _ => None,
            };
            let evaluated_domain_ascii =
                identity_property.and_then(|property| identity_domain(&property.value));
            AuthenticationObservation {
                header_name: header.name.clone(),
                header_occurrence: header.reference.context.occurrence,
                reporting_service: None,
                arc_instance: None,
                mechanism,
                mechanism_name,
                result_class: result.as_deref().map(classify_result),
                reported_result: result,
                properties,
                evaluated_domain_ascii,
                raw_component: raw,
                status,
                evidence_id: evidence_id.to_owned(),
                message_id: message_id.to_owned(),
                source_reference: header.reference.clone(),
                reported_not_independently_verified: true,
            }
        };
        match name.as_str() {
            "authentication-results"
            | "authentication-results-original"
            | "arc-authentication-results" => {
                let clauses = split_aware(&header.value, ';');
                if clauses.is_empty() {
                    out.push(base(
                        AuthenticationMechanism::Other,
                        "unknown".into(),
                        None,
                        Vec::new(),
                        header.value.clone(),
                        ParseStatus::Malformed,
                    ));
                    continue;
                }
                let mut index = 0usize;
                let mut instance = None;
                if name == "arc-authentication-results"
                    && let Some((key, value)) = parse_assignment(clauses[0].trim())
                    && key.eq_ignore_ascii_case("i")
                {
                    instance = Some(value);
                    index = 1;
                }
                let service = clauses
                    .get(index)
                    .map(|v| clean_comment(v).trim().to_owned())
                    .filter(|v| !v.is_empty() && !v.contains('='));
                if service.is_some() {
                    index += 1;
                }
                for clause in clauses.iter().skip(index).take(COMPONENT_LIMIT) {
                    if let Some((key, value, remainder)) = parse_leading_result(clause) {
                        let mechanism = auth_mechanism(&key);
                        let mut observation = base(
                            mechanism,
                            key.clone(),
                            Some(value),
                            parse_properties(&remainder),
                            clause.trim().into(),
                            ParseStatus::Parsed,
                        );
                        observation.reporting_service = service.clone();
                        observation.arc_instance = instance.clone();
                        out.push(observation);
                    } else if !clause.trim().is_empty() {
                        let mut observation = base(
                            AuthenticationMechanism::Other,
                            "unknown".into(),
                            None,
                            parse_properties(clause),
                            clause.trim().into(),
                            ParseStatus::PartiallyParsed,
                        );
                        observation.reporting_service = service.clone();
                        observation.arc_instance = instance.clone();
                        out.push(observation);
                    }
                }
                if out
                    .last()
                    .is_none_or(|item| item.source_reference.id != header.reference.id)
                {
                    let mut observation = base(
                        AuthenticationMechanism::Other,
                        "unknown".into(),
                        None,
                        Vec::new(),
                        header.value.clone(),
                        ParseStatus::Malformed,
                    );
                    observation.reporting_service = service;
                    observation.arc_instance = instance;
                    out.push(observation);
                }
            }
            "received-spf" => {
                let value = header.value.trim();
                let mut tokens = value.splitn(2, char::is_whitespace);
                let result = tokens
                    .next()
                    .filter(|token| !token.is_empty())
                    .map(str::to_owned);
                let properties = parse_properties(tokens.next().unwrap_or_default());
                out.push(base(
                    AuthenticationMechanism::Spf,
                    "spf".into(),
                    result,
                    properties,
                    value.into(),
                    ParseStatus::Parsed,
                ));
            }
            "dkim-signature" | "arc-seal" | "arc-message-signature" => {
                let (mechanism, label) = match name.as_str() {
                    "dkim-signature" => (AuthenticationMechanism::DkimSignature, "dkim_signature"),
                    "arc-seal" => (AuthenticationMechanism::ArcSeal, "arc_seal"),
                    _ => (
                        AuthenticationMechanism::ArcMessageSignature,
                        "arc_message_signature",
                    ),
                };
                let clauses = split_aware(&header.value, ';');
                let properties: Vec<_> = clauses
                    .iter()
                    .filter_map(|clause| parse_assignment(clause.trim()))
                    .map(|(key, value)| AuthenticationProperty { name: key, value })
                    .collect();
                let status = if properties.is_empty() {
                    ParseStatus::Malformed
                } else {
                    ParseStatus::Parsed
                };
                let mut observation = base(
                    mechanism,
                    label.into(),
                    None,
                    properties,
                    header.value.clone(),
                    status,
                );
                if mechanism != AuthenticationMechanism::DkimSignature {
                    observation.arc_instance = observation
                        .properties
                        .iter()
                        .find(|property| property.name.eq_ignore_ascii_case("i"))
                        .map(|property| property.value.trim_matches('"').to_owned());
                }
                out.push(observation);
            }
            _ => {}
        }
    }
    out
}

pub fn alignment_observations(
    identities: &[IdentityObservation],
    authentication: &[AuthenticationObservation],
    evidence_id: &str,
    message_id: &str,
) -> Vec<AlignmentObservation> {
    let from_domains: Vec<_> = identities
        .iter()
        .filter(|item| item.role == IdentityRole::From)
        .flat_map(|item| {
            item.values.iter().filter_map(|value| {
                value.domain.as_ref().and_then(|domain| {
                    domain
                        .normalized_ascii
                        .as_ref()
                        .map(|normalized| (normalized, &item.source_reference))
                })
            })
        })
        .collect();
    let mut result = Vec::new();
    for observation in authentication {
        if !matches!(
            observation.mechanism,
            AuthenticationMechanism::Spf | AuthenticationMechanism::Dkim
        ) {
            continue;
        }
        let identity = if observation.mechanism == AuthenticationMechanism::Spf {
            observation
                .properties
                .iter()
                .find(|property| property.name.eq_ignore_ascii_case("smtp.mailfrom"))
                .or_else(|| {
                    observation
                        .properties
                        .iter()
                        .find(|property| property.name.eq_ignore_ascii_case("smtp.helo"))
                })
        } else {
            observation
                .properties
                .iter()
                .find(|property| property.name.eq_ignore_ascii_case("header.d"))
        };
        let Some(identity) = identity else {
            continue;
        };
        let Some(identity_domain) = identity_domain(&identity.value) else {
            continue;
        };
        for (from_domain, from_reference) in &from_domains {
            let strict = if identity_domain.eq_ignore_ascii_case(from_domain) {
                AlignmentState::Aligned
            } else {
                AlignmentState::NotAligned
            };
            let relaxed = if strict == AlignmentState::Aligned {
                AlignmentState::Aligned
            } else {
                AlignmentState::Indeterminate
            };
            result.push(AlignmentObservation {
                mechanism: observation.mechanism,
                identity_property: identity.name.clone(),
                reporting_service: observation.reporting_service.clone(),
                reported_result: observation.reported_result.clone(),
                authentication_identity: identity.value.clone(),
                claimed_from_domain: (*from_domain).clone(),
                strict_alignment: strict,
                relaxed_alignment: relaxed,
                evidence_id: evidence_id.to_owned(),
                message_id: message_id.to_owned(),
                source_references: vec![(*from_reference).clone(), observation.source_reference.clone()],
                limitation: "This compares reported identities only. Relaxed organisational-domain alignment is indeterminate without a versioned public-suffix reference; no authentication verification is performed.".into(),
            });
        }
    }
    result.sort_by(|a, b| {
        (
            &a.mechanism,
            &a.authentication_identity,
            &a.claimed_from_domain,
            a.source_references[1].id.as_str(),
        )
            .cmp(&(
                &b.mechanism,
                &b.authentication_identity,
                &b.claimed_from_domain,
                b.source_references[1].id.as_str(),
            ))
    });
    result
}

fn parse_address_list(value: &str) -> (Vec<IdentityValue>, ParseStatus) {
    let mut values = Vec::new();
    let mut malformed = false;
    for item in split_addresses(value).into_iter().take(ADDRESS_LIMIT) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let segments = if let Some((_, group)) = split_group(item) {
            split_addresses(&group)
        } else {
            vec![item.to_owned()]
        };
        for segment in segments {
            let (parsed, status) = parse_mailbox(&segment);
            malformed |= status == ParseStatus::Malformed;
            values.push(parsed);
        }
    }
    let malformed_count = values
        .iter()
        .filter(|value| value.status == ParseStatus::Malformed)
        .count();
    let partial_count = values
        .iter()
        .filter(|value| value.status == ParseStatus::PartiallyParsed)
        .count();
    let status = if values.is_empty() || malformed_count == values.len() {
        ParseStatus::Malformed
    } else if malformed || malformed_count > 0 || partial_count > 0 {
        ParseStatus::PartiallyParsed
    } else {
        ParseStatus::Parsed
    };
    (values, status)
}

fn split_addresses(value: &str) -> Vec<String> {
    split_aware(value, ',')
}

fn split_group(value: &str) -> Option<(String, String)> {
    let colon = find_unquoted(value, ':')?;
    let end = find_unquoted(&value[colon + 1..], ';')? + colon + 1;
    if value[end + 1..].trim().is_empty() {
        Some((value[..colon].trim().into(), value[colon + 1..end].into()))
    } else {
        None
    }
}

fn parse_mailbox(raw: &str) -> (IdentityValue, ParseStatus) {
    let observed = raw.trim().to_owned();
    let stripped = remove_comments(&observed);
    if stripped.malformed {
        return (invalid_identity(observed), ParseStatus::Malformed);
    }
    let clean = stripped.text.trim();
    let (display, addr) = if let Some(open) = clean.find('<') {
        let Some(close_rel) = clean[open + 1..].find('>') else {
            return (invalid_identity(observed), ParseStatus::Malformed);
        };
        let close = open + 1 + close_rel;
        if !clean[close + 1..].trim().is_empty() || clean[close + 1..].contains('<') {
            return (invalid_identity(observed), ParseStatus::Malformed);
        }
        let name = clean[..open].trim();
        let name = name
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(name)
            .trim();
        (
            (!name.is_empty()).then(|| name.to_owned()),
            clean[open + 1..close].trim(),
        )
    } else {
        (None, clean)
    };
    let addr = addr.trim();
    let Some(at) = find_unquoted(addr, '@') else {
        return (invalid_identity(observed), ParseStatus::Malformed);
    };
    let local = addr[..at].trim();
    let domain_text = addr[at + 1..].trim();
    if local.is_empty()
        || domain_text.is_empty()
        || local.contains(char::is_whitespace)
        || domain_text.contains([' ', '\t', '[', ']'])
    {
        return (invalid_identity(observed), ParseStatus::Malformed);
    }
    let domain = normalize_domain(domain_text);
    let decoded = display.as_deref().map(decode_encoded_words);
    let status = if domain.normalized_ascii.is_some() {
        ParseStatus::Parsed
    } else {
        ParseStatus::PartiallyParsed
    };
    (IdentityValue {
        observed: observed.clone(),
        display_name: display,
        decoded_display_name: decoded,
        email_address: Some(addr.to_owned()),
        local_part: Some(local.to_owned()),
        domain: Some(domain),
        status,
        limitation: Some("Address parsing is conservative RFC 5322 subset handling. Address existence, ownership and authentication are not established; source reference maps to the full header occurrence.".into()),
    }, status)
}

fn parse_message_id(value: &str) -> (Vec<IdentityValue>, ParseStatus) {
    let trimmed = value.trim();
    let inside = trimmed.strip_prefix('<').and_then(|v| v.strip_suffix('>'));
    let Some(identifier) = inside else {
        return (
            vec![invalid_identity(trimmed.to_owned())],
            ParseStatus::Malformed,
        );
    };
    let Some(at) = identifier.rfind('@') else {
        return (
            vec![invalid_identity(trimmed.to_owned())],
            ParseStatus::Malformed,
        );
    };
    let domain = normalize_domain(&identifier[at + 1..]);
    let status = if domain.normalized_ascii.is_some() {
        ParseStatus::Parsed
    } else {
        ParseStatus::PartiallyParsed
    };
    (
        vec![IdentityValue {
            observed: trimmed.to_owned(),
            display_name: None,
            decoded_display_name: None,
            email_address: None,
            local_part: Some(identifier[..at].to_owned()),
            domain: Some(domain),
            status,
            limitation: Some(
                "Message-ID is an observed identifier, not proof of origin or sender identity."
                    .into(),
            ),
        }],
        status,
    )
}

fn normalize_domain(domain: &str) -> DomainValue {
    let (unicode, unicode_status) = idna::domain_to_unicode(domain);
    let ascii = idna::domain_to_ascii_strict(domain)
        .ok()
        .map(|value| value.to_ascii_lowercase());
    DomainValue {
        observed: domain.to_owned(),
        normalized_ascii: ascii.clone(),
        unicode: (unicode_status.is_ok()).then_some(unicode),
        status: if ascii.is_some() {
            ParseStatus::Parsed
        } else {
            ParseStatus::Malformed
        },
    }
}

pub(crate) fn identity_domain(value: &str) -> Option<String> {
    let candidate = value.trim().trim_matches('<').trim_matches('>');
    if candidate.is_empty() {
        return None;
    }
    let domain = if let Some(at) = candidate.rfind('@') {
        &candidate[at + 1..]
    } else {
        candidate
    };
    normalize_domain(domain).normalized_ascii
}

fn invalid_identity(value: String) -> IdentityValue {
    IdentityValue { observed: value, display_name: None, decoded_display_name: None, email_address: None, local_part: None, domain: None, status: ParseStatus::Malformed, limitation: Some("The component was retained as observed text but could not be safely parsed as one mailbox.".into()) }
}

fn split_aware(value: &str, delimiter: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote = false;
    let mut escaped = false;
    let mut comments = 0u8;
    let mut angle = 0u8;
    let mut group = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (quote || comments > 0) {
            escaped = true;
            continue;
        }
        if comments > 0 {
            if ch == '(' {
                comments = comments.saturating_add(1);
            } else if ch == ')' {
                comments -= 1;
            }
            continue;
        }
        if ch == '(' && !quote {
            comments = 1;
            continue;
        }
        if ch == '"' {
            quote = !quote;
            continue;
        }
        if !quote {
            if ch == '<' {
                angle = angle.saturating_add(1);
            } else if ch == '>' {
                angle = angle.saturating_sub(1);
            }
            if delimiter == ',' && angle == 0 {
                if ch == ':' {
                    group = true;
                } else if ch == ';' {
                    group = false;
                }
            }
        }
        if ch == delimiter && !quote && comments == 0 && angle == 0 && !(delimiter == ',' && group)
        {
            out.push(value[start..index].to_owned());
            start = index + ch.len_utf8();
        }
    }
    out.push(value[start..].to_owned());
    out
}

fn find_unquoted(value: &str, wanted: char) -> Option<usize> {
    let mut quote = false;
    let mut escaped = false;
    let mut comments = 0u8;
    let mut angle = 0u8;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (quote || comments > 0) {
            escaped = true;
            continue;
        }
        if comments > 0 {
            if ch == '(' {
                comments = comments.saturating_add(1);
            } else if ch == ')' {
                comments -= 1;
            }
            continue;
        }
        if ch == '(' && !quote {
            comments = 1;
            continue;
        }
        if ch == '"' {
            quote = !quote;
            continue;
        }
        if !quote {
            if ch == '<' {
                angle = angle.saturating_add(1);
            } else if ch == '>' {
                angle = angle.saturating_sub(1);
            }
        }
        if ch == wanted && !quote && comments == 0 && (wanted == '@' || angle == 0) {
            return Some(index);
        }
    }
    None
}

struct CommentRemoval {
    text: String,
    malformed: bool,
}
fn remove_comments(value: &str) -> CommentRemoval {
    let mut out = String::new();
    let mut quote = false;
    let mut escaped = false;
    let mut depth = 0u8;
    let mut malformed = false;
    for ch in value.chars() {
        if escaped {
            if depth == 0 {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' && (quote || depth > 0) {
            escaped = true;
            if depth == 0 {
                out.push(ch);
            }
            continue;
        }
        if depth > 0 {
            if ch == '(' {
                depth = depth.saturating_add(1);
            } else if ch == ')' {
                depth -= 1;
            }
            continue;
        }
        if ch == '"' {
            quote = !quote;
            out.push(ch);
            continue;
        }
        if ch == '(' && !quote {
            depth = 1;
            out.push(' ');
            continue;
        }
        if ch == ')' && !quote {
            malformed = true;
            continue;
        }
        out.push(ch);
    }
    malformed |= depth != 0 || quote || escaped;
    CommentRemoval {
        text: out,
        malformed,
    }
}

fn decode_encoded_words(value: &str) -> String {
    let mut output = String::new();
    let mut rest = value;
    while let Some(start) = rest.find("=?") {
        output.push_str(&rest[..start]);
        let Some(end_rel) = rest[start + 2..].find("?=") else {
            output.push_str(&rest[start..]);
            return output;
        };
        let end = start + 2 + end_rel;
        let body = &rest[start + 2..end];
        let fields: Vec<_> = body.splitn(3, '?').collect();
        if fields.len() == 3 {
            let decoded = if fields[1].eq_ignore_ascii_case("b") {
                base64::engine::general_purpose::STANDARD
                    .decode(fields[2])
                    .ok()
            } else if fields[1].eq_ignore_ascii_case("q") {
                decode_q_word(fields[2])
            } else {
                None
            };
            if let Some(bytes) = decoded {
                match fields[0].to_ascii_lowercase().as_str() {
                    "utf-8" | "us-ascii" | "ascii" => {
                        if let Ok(text) = String::from_utf8(bytes) {
                            output.push_str(&text);
                        } else {
                            output.push_str(&rest[start..end + 2]);
                        }
                    }
                    "iso-8859-1" | "latin1" => output.extend(bytes.into_iter().map(char::from)),
                    _ => output.push_str(&rest[start..end + 2]),
                }
            } else {
                output.push_str(&rest[start..end + 2]);
            }
        } else {
            output.push_str(&rest[start..end + 2]);
        }
        rest = &rest[end + 2..];
    }
    output.push_str(rest);
    output
}

fn decode_q_word(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'=' => return None,
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    Some(out)
}

fn parse_leading_result(value: &str) -> Option<(String, String, String)> {
    let value = value.trim_start();
    let eq = value.find('=')?;
    let key = value[..eq].trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let tail = value[eq + 1..].trim_start();
    let end = tail
        .find(|character: char| character.is_whitespace() || character == '(')
        .unwrap_or(tail.len());
    let result = tail[..end].trim_matches(['(', ')']).to_owned();
    if result.is_empty() {
        return None;
    }
    Some((key.to_ascii_lowercase(), result, tail[end..].to_owned()))
}

fn parse_properties(value: &str) -> Vec<AuthenticationProperty> {
    let mut out = Vec::new();
    let mut index = 0usize;
    let chars: Vec<_> = value.char_indices().collect();
    while index < chars.len() && out.len() < COMPONENT_LIMIT {
        while index < chars.len()
            && (chars[index].1.is_whitespace() || chars[index].1 == ';' || chars[index].1 == ',')
        {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        if chars[index].1 == '(' {
            let mut depth = 1u8;
            index += 1;
            while index < chars.len() && depth > 0 {
                if chars[index].1 == '(' {
                    depth = depth.saturating_add(1)
                } else if chars[index].1 == ')' {
                    depth -= 1
                }
                index += 1;
            }
            continue;
        }
        let start = index;
        while index < chars.len()
            && !chars[index].1.is_whitespace()
            && !matches!(chars[index].1, '=' | ';' | ',')
        {
            index += 1;
        }
        if index >= chars.len() || chars[index].1 != '=' {
            while index < chars.len() && !chars[index].1.is_whitespace() {
                index += 1;
            }
            continue;
        }
        let key = value[chars[start].0..chars[index].0]
            .trim()
            .to_ascii_lowercase();
        index += 1;
        while index < chars.len() && chars[index].1.is_whitespace() {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        let value_start = chars[index].0;
        if chars[index].1 == '"' {
            index += 1;
            let mut escaped = false;
            while index < chars.len() {
                let ch = chars[index].1;
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    index += 1;
                    break;
                }
                index += 1;
            }
            let end = if index > start && value[chars[index - 1].0..].starts_with('"') {
                chars[index - 1].0 + 1
            } else if index < chars.len() {
                chars[index].0
            } else {
                value.len()
            };
            if !key.is_empty() {
                out.push(AuthenticationProperty {
                    name: key,
                    value: value[value_start..end].to_owned(),
                });
            }
        } else {
            while index < chars.len() && !chars[index].1.is_whitespace() && chars[index].1 != ';' {
                index += 1;
            }
            let end = if index < chars.len() {
                chars[index].0
            } else {
                value.len()
            };
            if !key.is_empty() {
                out.push(AuthenticationProperty {
                    name: key,
                    value: value[value_start..end].trim_end_matches(',').to_owned(),
                });
            }
        }
    }
    out
}

fn parse_assignment(value: &str) -> Option<(String, String)> {
    let (key, value) = value.split_once('=')?;
    let key = key.trim();
    let value = value.trim().trim_matches(';');
    (!key.is_empty() && !value.is_empty())
        .then(|| (key.to_ascii_lowercase(), value.trim_matches('"').to_owned()))
}

fn clean_comment(value: &str) -> String {
    remove_comments(value).text
}
fn auth_mechanism(value: &str) -> AuthenticationMechanism {
    match value {
        "spf" => AuthenticationMechanism::Spf,
        "dkim" => AuthenticationMechanism::Dkim,
        "dmarc" => AuthenticationMechanism::Dmarc,
        "arc" => AuthenticationMechanism::Arc,
        _ => AuthenticationMechanism::Other,
    }
}
fn classify_result(value: &str) -> ReportedAuthenticationResult {
    match value.to_ascii_lowercase().as_str() {
        "pass" => ReportedAuthenticationResult::Pass,
        "fail" => ReportedAuthenticationResult::Fail,
        "softfail" => ReportedAuthenticationResult::Softfail,
        "neutral" => ReportedAuthenticationResult::Neutral,
        "none" => ReportedAuthenticationResult::None,
        "temperror" => ReportedAuthenticationResult::Temperror,
        "permerror" => ReportedAuthenticationResult::Permerror,
        "policy" => ReportedAuthenticationResult::Policy,
        _ => ReportedAuthenticationResult::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> HeaderField {
        HeaderField {
            name: name.into(),
            value: value.into(),
            message_header: true,
            reference: crate::evidence::EvidenceIndex::email(
                "case",
                "ev",
                format!("{name}: {value}\r\n\r\n").as_bytes(),
            )
            .unwrap()
            .references()
            .next()
            .unwrap()
            .clone(),
        }
    }

    #[test]
    fn address_lists_preserve_quotes_comments_groups_and_encoded_names() {
        let (values, status) = parse_address_list(
            "\"Doe, Jane\" <jane@exämple.test> (preferred), Team: a@example.test, b@example.test;",
        );
        assert_eq!(status, ParseStatus::Parsed);
        assert_eq!(values.len(), 3);
        assert_eq!(values[0].display_name.as_deref(), Some("Doe, Jane"));
        assert_eq!(
            values[0]
                .domain
                .as_ref()
                .unwrap()
                .normalized_ascii
                .as_deref(),
            Some("xn--exmple-cua.test")
        );
        assert_eq!(decode_encoded_words("=?UTF-8?Q?J=C3=B6rg?="), "Jörg");
    }

    #[test]
    fn malformed_and_empty_reverse_path_are_distinguished() {
        assert_eq!(parse_address_list("broken value").1, ParseStatus::Malformed);
        let h = header("Return-Path", "<>");
        let observations = identity_observations(&[&h], "ev", "message-0");
        assert_eq!(observations[0].status, ParseStatus::EmptyReversePath);
    }

    #[test]
    fn identity_roles_repeats_and_unicode_domains_are_preserved() {
        let fields = [
            header("From", "=?UTF-8?Q?J=C3=B6rg?= <author@exämple.test>"),
            header("From", "second@other.test"),
            header("Sender", "agent@mailer.test"),
            header("Reply-To", "reply@example.test"),
            header("Return-Path", "<>"),
            header("Message-ID", "<id@xn--exmple-cua.test>"),
        ];
        let observed = identity_observations(&fields.iter().collect::<Vec<_>>(), "ev", "m0");
        assert_eq!(
            observed
                .iter()
                .filter(|item| item.role == IdentityRole::From)
                .count(),
            2
        );
        assert_eq!(
            observed[0].values[0].display_name.as_deref(),
            Some("=?UTF-8?Q?J=C3=B6rg?=")
        );
        assert_eq!(
            observed[0].values[0].decoded_display_name.as_deref(),
            Some("Jörg")
        );
        assert_eq!(
            observed[0].values[0]
                .domain
                .as_ref()
                .unwrap()
                .normalized_ascii
                .as_deref(),
            Some("xn--exmple-cua.test")
        );
        assert_eq!(observed[2].role, IdentityRole::Sender);
        assert_eq!(observed[4].status, ParseStatus::EmptyReversePath);
        assert_eq!(observed[5].role, IdentityRole::MessageId);
        assert_eq!(
            observed[5].values[0]
                .domain
                .as_ref()
                .unwrap()
                .normalized_ascii
                .as_deref(),
            Some("xn--exmple-cua.test")
        );
    }

    #[test]
    fn authentication_results_keep_service_mechanisms_properties_and_conflicts() {
        let h = header(
            "Authentication-Results",
            "mx.example; spf=fail smtp.mailfrom=sender@example.test; dkim=none header.d=example.test; dmarc=pass header.from=example.test",
        );
        let observations = authentication_observations(&[&h], "ev", "message-0");
        assert_eq!(observations.len(), 3);
        assert_eq!(
            observations[0].reporting_service.as_deref(),
            Some("mx.example")
        );
        assert_eq!(observations[0].reported_result.as_deref(), Some("fail"));
        assert_eq!(
            observations[0].evaluated_domain_ascii.as_deref(),
            Some("example.test")
        );
        assert_eq!(
            observations[1].evaluated_domain_ascii.as_deref(),
            Some("example.test")
        );
        assert_eq!(
            observations[2].evaluated_domain_ascii.as_deref(),
            Some("example.test")
        );
        assert!(
            observations[0]
                .properties
                .iter()
                .any(|p| p.name == "smtp.mailfrom" && p.value == "sender@example.test")
        );
        assert!(
            observations
                .iter()
                .all(|item| item.reported_not_independently_verified)
        );
    }

    #[test]
    fn received_spf_result_is_parsed_before_its_properties() {
        let h = header(
            "Received-SPF",
            "pass (mx.example: domain of sender@example.test designates 192.0.2.1) client-ip=192.0.2.1; envelope-from=sender@example.test; helo=mx.example",
        );
        let observations = authentication_observations(&[&h], "ev", "message-0");
        assert_eq!(observations[0].reported_result.as_deref(), Some("pass"));
        assert!(
            observations[0]
                .properties
                .iter()
                .any(|p| p.name == "client-ip" && p.value == "192.0.2.1")
        );
    }

    #[test]
    fn adjacent_authentication_comments_and_arc_instance_are_retained() {
        let auth = header(
            "Authentication-Results",
            "mx.example; spf=fail(comment) smtp.mailfrom=a@example.test",
        );
        let arc = header(
            "ARC-Seal",
            "i=2; a=rsa-sha256; d=example.test; cv=pass; b=signature",
        );
        let observations = authentication_observations(&[&auth, &arc], "ev", "m0");
        assert_eq!(
            observations[0].result_class,
            Some(ReportedAuthenticationResult::Fail)
        );
        assert!(observations[0].raw_component.contains("(comment)"));
        assert_eq!(observations[1].arc_instance.as_deref(), Some("2"));
        assert_eq!(
            observations[1].reported_result, None,
            "ARC cv is a reported chain claim, not independent verification"
        );
    }

    #[test]
    fn recognized_and_unknown_authentication_results_keep_mechanism_specific_tokens() {
        let expected = [
            ("pass", ReportedAuthenticationResult::Pass),
            ("fail", ReportedAuthenticationResult::Fail),
            ("softfail", ReportedAuthenticationResult::Softfail),
            ("neutral", ReportedAuthenticationResult::Neutral),
            ("none", ReportedAuthenticationResult::None),
            ("temperror", ReportedAuthenticationResult::Temperror),
            ("permerror", ReportedAuthenticationResult::Permerror),
            ("policy", ReportedAuthenticationResult::Policy),
            ("vendor-result", ReportedAuthenticationResult::Other),
        ];
        for (token, result_class) in expected {
            assert_eq!(classify_result(token), result_class);
        }
        let field = header(
            "Authentication-Results",
            "mx.example; spf=vendor-result smtp.mailfrom=user@example.test",
        );
        let observations = authentication_observations(&[&field], "ev", "m0");
        assert_eq!(
            observations[0].reported_result.as_deref(),
            Some("vendor-result")
        );
        assert_eq!(
            observations[0].result_class,
            Some(ReportedAuthenticationResult::Other)
        );
    }

    #[test]
    fn signature_declarations_are_not_reported_as_verified_results() {
        let h = header(
            "DKIM-Signature",
            "v=1; a=rsa-sha256; d=example.test; s=mail",
        );
        let observation = authentication_observations(&[&h], "ev", "message-0").remove(0);
        assert_eq!(
            observation.mechanism,
            AuthenticationMechanism::DkimSignature
        );
        assert_eq!(observation.reported_result, None);
        assert!(observation.reported_not_independently_verified);
    }
}
