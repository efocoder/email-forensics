//! Bounded, offline extraction of readable body representations and URL/content observations.
//! This module never executes HTML or contacts an observed destination.
use crate::{MimePart, evidence::EvidenceReference, investigation::Investigation};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use serde::Serialize;
use url::Url;

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_TEXT_SEGMENTS_PER_REPRESENTATION: usize = 2_048;
const MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE: usize = 2_048;
const MAX_TRANSFER_MAPPING_SEGMENTS: usize = 65_536;

#[derive(Debug, Clone, Serialize)]
pub struct BodyRepresentation {
    /// Stable identity scoped to this evidence, message, MIME part and decoded media.
    pub representation_id: String,
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub media_type: String,
    pub charset: Option<String>,
    pub transfer_encoding: String,
    pub representation: String,
    /// Direct decoded bodies have no parent representation. Derived static HTML
    /// text names the decoded HTML representation from which it was produced.
    pub derived_from_representation_id: Option<String>,
    /// Ordered transforms that produced `text`; mappings are only claimed where separately exposed.
    pub transformations: Vec<String>,
    pub text: Option<String>,
    pub decoding_status: String,
    /// Original absolute evidence byte range containing the transfer-encoded body.
    /// This is a supporting range, not a character-to-byte mapping.
    pub encoded_source_range: Option<std::ops::Range<usize>>,
    pub coordinate_system: String,
    /// Compact transfer-decoding map. Source ranges are absolute original evidence
    /// bytes; target ranges are transfer-decoded bytes. This is not a charset map.
    pub transfer_mappings: Vec<TransferMapping>,
    pub transfer_mapping_status: String,
    pub text_range_mapping: String,
    pub source_reference: EvidenceReference,
    pub limitation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferMapping {
    pub source_ranges: Vec<std::ops::Range<usize>>,
    pub target_range: std::ops::Range<usize>,
    pub precision: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UrlObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    /// Decoded UTF-8 byte range captured at extraction time. This is not an
    /// original-evidence range; use `original_supporting_ranges` for transfer
    /// encoded contributors when the mapping is available.
    pub representation_id: Option<String>,
    pub decoded_range_utf8_bytes: Option<std::ops::Range<usize>>,
    /// Component ranges are byte offsets in `representation_id`, and are present
    /// only when the source occurrence is an absolute URL whose source components
    /// can be validated against the standards-aware parsed URL.
    pub component_source_ranges_utf8_bytes:
        std::collections::BTreeMap<String, std::ops::Range<usize>>,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub source_reference_precision: String,
    pub context: String,
    pub original_value: String,
    /// Value after HTML5 attribute/character-reference processing when applicable.
    pub decoded_value: Option<String>,
    pub normalized_value: Option<String>,
    pub scheme: Option<String>,
    pub scheme_classification: String,
    pub username_present: bool,
    pub password_present: bool,
    pub userinfo_hostname_like: bool,
    pub host: Option<String>,
    pub normalized_host: Option<String>,
    pub ascii_host: Option<String>,
    pub unicode_host: Option<String>,
    pub ip_literal: bool,
    pub ip_classification: Option<crate::routing_temporal::IpClassification>,
    pub port: Option<u16>,
    pub effective_port: Option<u16>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub fragment: Option<String>,
    pub relative: bool,
    pub relative_classification: String,
    pub resolved_destination: Option<String>,
    pub resolution_status: String,
    pub base_declaration: Option<String>,
    pub base_source_reference: Option<EvidenceReference>,
    pub parsing_status: String,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    pub representation_id: Option<String>,
    pub decoded_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub source_reference_precision: String,
    pub context: String,
    pub observed_host: String,
    pub normalized_ascii: String,
    pub unicode_host: String,
    pub idna_status: String,
    pub registrable_domain: Option<String>,
    pub public_suffix: Option<String>,
    pub registrable_domain_status: String,
    pub private_suffix_rule_applied: bool,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContentObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    pub observation_type: String,
    pub original_value: String,
    /// Exact local context around the matched value in the named representation.
    pub supporting_excerpt: String,
    pub context: String,
    pub representation_id: Option<String>,
    pub decoded_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub source_reference_precision: String,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

/// A bounded sentence-like unit in one original or derived decoded representation.
/// Offsets are UTF-8 byte ranges in `representation_id`, never original evidence offsets.
#[derive(Debug, Clone, Serialize)]
pub struct TextSegment {
    pub id: String,
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub representation_id: String,
    pub sequence: usize,
    pub paragraph: usize,
    pub text: String,
    pub start_utf8_byte: usize,
    pub end_utf8_byte: usize,
    pub offset_unit: String,
    /// `exact_decoded_text_range` applies only to this representation; the paired
    /// EvidenceReference remains MIME/header precision until a reversible map exists.
    pub source_reference_precision: String,
    pub context_classification: String,
    pub truncated: bool,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextualObservation {
    pub id: String,
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub representation_id: String,
    pub text_segment_id: Option<String>,
    pub paragraph_id: String,
    pub category: String,
    pub subtype: String,
    pub original_excerpt: String,
    pub excerpt_truncated: bool,
    pub matched_text: Option<String>,
    pub occurrence: usize,
    pub request_classification: String,
    pub context_classification: String,
    pub source_range_start_utf8_byte: Option<usize>,
    pub source_range_end_utf8_byte: Option<usize>,
    /// Exact match span, when extraction identifies a distinct artefact within
    /// the broader contextual excerpt range.
    pub matched_range_start_utf8_byte: Option<usize>,
    pub matched_range_end_utf8_byte: Option<usize>,
    pub offset_unit: Option<String>,
    pub source_reference_precision: String,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub matched_original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub supporting_pattern_ids: Vec<String>,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextualRelationship {
    pub id: String,
    pub evidence_id: String,
    pub message_id: String,
    pub from_observation_id: String,
    pub to_observation_id: String,
    pub related_observation_ids: Vec<String>,
    pub relationship_type: String,
    pub confidence: String,
    pub source_references: Vec<EvidenceReference>,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HyperlinkObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    pub element: String,
    pub display_text: String,
    pub original_href: String,
    pub decoded_href: String,
    pub resolved_destination: Option<String>,
    pub destination_host: Option<String>,
    pub destination_registrable_domain: Option<String>,
    pub displayed_host: Option<String>,
    pub displayed_registrable_domain: Option<String>,
    pub registrable_domain_relationship: String,
    pub resolution_status: String,
    pub comparison: String,
    /// Exact href attribute value range in the decoded HTML representation, where
    /// the source-location adapter was able to align it with html5ever's token.
    pub href_range_utf8_bytes: Option<std::ops::Range<usize>>,
    /// Link-label range in the derived HTML text representation, when the
    /// tokenizer observed text descendants. This is not an original HTML span.
    pub display_text_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub display_text_representation_id: Option<String>,
    pub representation_id: Option<String>,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    pub action: Option<String>,
    pub resolved_action: Option<String>,
    pub resolution_status: String,
    pub method: Option<String>,
    pub inputs: Vec<FormInputObservation>,
    pub password_input_present: bool,
    pub labels: Vec<FormLabelObservation>,
    pub submit_controls: Vec<String>,
    pub action_overrides: Vec<String>,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormInputObservation {
    pub input_type: Option<String>,
    pub name: Option<String>,
    pub password_input: bool,
    pub value_attribute_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormLabelObservation {
    pub for_attribute: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceObservation {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub occurrence: usize,
    pub resource_type: String,
    pub observed_value: String,
    pub resolved_url: Option<String>,
    pub representation_id: Option<String>,
    /// Exact full attribute value range where supported; for srcset candidates
    /// this is the containing attribute range, not a candidate-only range.
    pub source_range_utf8_bytes: Option<std::ops::Range<usize>>,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
    pub source_reference_precision: String,
    pub source_reference: EvidenceReference,
    pub limitation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HtmlParseStatus {
    pub evidence_id: String,
    pub message_id: String,
    pub mime_part_id: String,
    pub complete: bool,
    pub diagnostics: Vec<String>,
    pub omitted_diagnostic_count: usize,
    pub limitations: Vec<String>,
    pub source_reference: EvidenceReference,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ContentExamination {
    pub body_representations: Vec<BodyRepresentation>,
    pub urls: Vec<UrlObservation>,
    pub observations: Vec<ContentObservation>,
    pub hyperlinks: Vec<HyperlinkObservation>,
    pub domains: Vec<DomainObservation>,
    pub forms: Vec<FormObservation>,
    pub resources: Vec<ResourceObservation>,
    pub html_status: Vec<HtmlParseStatus>,
    pub diagnostics: Vec<String>,
    pub text_segments: Vec<TextSegment>,
    pub contextual_observations: Vec<ContextualObservation>,
    pub contextual_relationships: Vec<ContextualRelationship>,
    pub contextual_analysis_incomplete: bool,
}

pub fn examine(inv: &Investigation, message_id: &str) -> ContentExamination {
    let mut result = ContentExamination::default();
    if let Some(subject) = inv.headers.iter().find(|header| {
        header.message_header
            && header.reference.context.message_id.as_deref() == Some(message_id)
            && header.name.eq_ignore_ascii_case("subject")
    }) {
        contextualize_text(
            &subject.value,
            &inv.metadata.id,
            message_id,
            "message-header",
            "message-subject",
            "subject",
            &subject.reference,
            &mut result,
        );
    }
    let message_parts: Vec<_> = inv
        .parts
        .iter()
        .filter(|p| format!("message-{}", p.message) == message_id)
        .collect();
    for part in message_parts {
        let media = part
            .media_type
            .as_deref()
            .unwrap_or("text/plain")
            .to_ascii_lowercase();
        if media != "text/plain" && media != "text/html" {
            continue;
        }
        let Some(body_start) = part.body_start else {
            continue;
        };
        let Some(reference) = part_reference(inv, part, message_id) else {
            continue;
        };
        let mime_part_id = format!("part-{}", part.start);
        let fields: Vec<_> = inv
            .headers
            .iter()
            .filter(|h| h.reference.context.mime_part_id.as_deref() == Some(&mime_part_id))
            .collect();
        let ctype = fields
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.as_str())
            .unwrap_or(&media);
        let encoding = fields
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-transfer-encoding"))
            .map(|h| h.value.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "7bit".into());
        let charset = parameter(ctype, "charset");
        let end = inv
            .delimiters
            .iter()
            .filter(|d| d.start >= body_start && d.start < part.end)
            .map(|d| d.start)
            .min()
            .unwrap_or(part.end);
        if end < body_start || end - body_start > MAX_BODY {
            result.contextual_analysis_incomplete = true;
            result
                .diagnostics
                .push(format!("decoded_body_size_limit:{mime_part_id}"));
            result.body_representations.push(BodyRepresentation {
                representation_id: format!("{}:{mime_part_id}:{}", inv.metadata.id, if media == "text/html" { "html" } else { "plain_text" }),
                evidence_id: inv.metadata.id.clone(), message_id: message_id.into(), mime_part_id: mime_part_id.clone(),
                media_type: media.clone(), charset: parameter(ctype, "charset"), transfer_encoding: encoding.clone(),
                representation: if media == "text/html" { "html" } else { "plain_text" }.into(),
                derived_from_representation_id: None,
                transformations: vec![format!("transfer_decode:{}", encoding), format!("charset_decode:{}", charset.as_deref().unwrap_or("us-ascii-default"))],
                text: None, decoding_status: "not_examined_size_limit".into(), source_reference: reference.clone(),
                encoded_source_range: Some(body_start..end), coordinate_system: "original_evidence_byte_offsets_end_exclusive".into(),
                transfer_mappings: Vec::new(), transfer_mapping_status: "not_attempted_size_limit".into(), text_range_mapping: "unavailable_size_limit".into(),
                limitation: Some(format!("Decoded content exceeds the configured {MAX_BODY}-byte per-part analysis limit; no contextual negative result can be inferred.")),
            });
            continue;
        }
        let mut bytes = inv.original[body_start..end].to_vec();
        trim_payload_eol(&mut bytes);
        let transfer_mapping_result = transfer_mapping(&bytes, body_start, &encoding);
        let transfer_mapping_status = if transfer_mapping_result.is_some() {
            "complete"
        } else {
            "unavailable_or_resource_limit"
        };
        let transfer_mappings = transfer_mapping_result.unwrap_or_default();
        let encoded_end = body_start + bytes.len();
        let decoded = decode_transfer(&bytes, &encoding);
        let (text, status, limitation) = match decoded {
            Ok(bytes) => decode_charset(&bytes, charset.as_deref()),
            Err(why) => (None, "malformed".into(), Some(why)),
        };
        if status != "decoded" {
            result.contextual_analysis_incomplete = true;
            result
                .diagnostics
                .push(format!("body_decoding_incomplete:{mime_part_id}:{status}"));
        }
        let text_mapping = if text.as_ref().is_some_and(|_| status == "decoded")
            && charset
                .as_deref()
                .unwrap_or("utf-8")
                .eq_ignore_ascii_case("utf-8")
        {
            "exact_utf8_byte_identity_after_transfer_decode"
        } else {
            "not_exact_charset_conversion_mapping"
        };
        let representation = BodyRepresentation {
            representation_id: format!(
                "{}:{mime_part_id}:{}",
                inv.metadata.id,
                if media == "text/html" {
                    "html"
                } else {
                    "plain_text"
                }
            ),
            evidence_id: inv.metadata.id.clone(),
            message_id: message_id.into(),
            mime_part_id: mime_part_id.clone(),
            media_type: media.clone(),
            charset: charset.clone(),
            transfer_encoding: encoding.clone(),
            representation: if media == "text/html" {
                "html"
            } else {
                "plain_text"
            }
            .into(),
            derived_from_representation_id: None,
            transformations: vec![
                format!("transfer_decode:{}", encoding),
                format!(
                    "charset_decode:{}",
                    charset.as_deref().unwrap_or("utf-8-default")
                ),
            ],
            text: text.clone(),
            decoding_status: status,
            source_reference: reference.clone(),
            encoded_source_range: Some(body_start..encoded_end),
            coordinate_system: "original_evidence_byte_offsets_end_exclusive".into(),
            transfer_mappings,
            transfer_mapping_status: transfer_mapping_status.into(),
            text_range_mapping: text_mapping.into(),
            limitation,
        };
        if let Some(body) = text {
            if media == "text/html" {
                let derived_representation_id =
                    format!("{}:derived_html_text", representation.representation_id);
                let (text_nodes, current_text_nodes, quoted_text_nodes) = extract_html(
                    &body,
                    inv,
                    message_id,
                    part,
                    &reference,
                    &mime_part_id,
                    &representation.representation_id,
                    &representation.transfer_mappings,
                    &representation.text_range_mapping,
                    &mut result,
                );
                extract_text_observations(
                    &text_nodes,
                    inv,
                    message_id,
                    part,
                    &reference,
                    &mime_part_id,
                    &derived_representation_id,
                    &[],
                    "derived_html_text_without_source_map",
                    &mut result,
                );
                let current_representation_id = format!(
                    "{}:derived_html_current_text",
                    representation.representation_id
                );
                contextualize_text(
                    &current_text_nodes,
                    &inv.metadata.id,
                    message_id,
                    &mime_part_id,
                    &current_representation_id,
                    "html_text",
                    &reference,
                    &mut result,
                );
                let quoted_representation_id = format!(
                    "{}:derived_html_quoted_text",
                    representation.representation_id
                );
                if !quoted_text_nodes.is_empty() {
                    contextualize_text(
                        &quoted_text_nodes,
                        &inv.metadata.id,
                        message_id,
                        &mime_part_id,
                        &quoted_representation_id,
                        "html_quoted_text",
                        &reference,
                        &mut result,
                    );
                }
                let html_complete = result
                    .html_status
                    .iter()
                    .find(|status| status.mime_part_id == mime_part_id)
                    .is_some_and(|status| status.complete);
                result
                    .body_representations
                    .push(derived_html_body_representation(
                        &inv.metadata.id,
                        message_id,
                        &mime_part_id,
                        "derived_html_text",
                        &derived_representation_id,
                        &representation.representation_id,
                        text_nodes,
                        html_complete,
                        &reference,
                    ));
                result
                    .body_representations
                    .push(derived_html_body_representation(
                        &inv.metadata.id,
                        message_id,
                        &mime_part_id,
                        "derived_html_current_text",
                        &current_representation_id,
                        &representation.representation_id,
                        current_text_nodes,
                        html_complete,
                        &reference,
                    ));
                if !quoted_text_nodes.is_empty() {
                    result
                        .body_representations
                        .push(derived_html_body_representation(
                            &inv.metadata.id,
                            message_id,
                            &mime_part_id,
                            "derived_html_quoted_text",
                            &quoted_representation_id,
                            &representation.representation_id,
                            quoted_text_nodes,
                            html_complete,
                            &reference,
                        ));
                }
            } else {
                extract_plain_urls(
                    &body,
                    inv,
                    message_id,
                    part,
                    &reference,
                    &mime_part_id,
                    &representation.representation_id,
                    &representation.transfer_mappings,
                    &representation.text_range_mapping,
                    &mut result,
                );
            }
            if media != "text/html" {
                extract_text_observations(
                    &body,
                    inv,
                    message_id,
                    part,
                    &reference,
                    &mime_part_id,
                    &representation.representation_id,
                    &representation.transfer_mappings,
                    &representation.text_range_mapping,
                    &mut result,
                );
                let first_observation = result.contextual_observations.len();
                contextualize_text(
                    &body,
                    &inv.metadata.id,
                    message_id,
                    &mime_part_id,
                    &representation.representation_id,
                    "plain_text",
                    &reference,
                    &mut result,
                );
                if text_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
                    map_contextual_ranges(
                        &mut result.contextual_observations[first_observation..],
                        &representation.representation_id,
                        &representation.transfer_mappings,
                    );
                }
            }
        }
        result.body_representations.push(representation);
    }
    build_contextual_relationships(&mut result);
    result
}

fn part_reference(
    inv: &Investigation,
    part: &MimePart,
    message_id: &str,
) -> Option<EvidenceReference> {
    inv.headers
        .iter()
        .find(|h| {
            h.reference.context.mime_part_id.as_deref()
                == Some(format!("part-{}", part.start).as_str())
                && h.name.eq_ignore_ascii_case("content-type")
        })
        .or_else(|| {
            inv.headers.iter().find(|h| {
                h.reference.context.message_id.as_deref() == Some(message_id) && h.message_header
            })
        })
        .map(|h| h.reference.clone())
}

#[allow(clippy::too_many_arguments)]
fn derived_html_body_representation(
    evidence_id: &str,
    message_id: &str,
    mime_part_id: &str,
    representation: &str,
    representation_id: &str,
    parent_representation_id: &str,
    text: String,
    complete: bool,
    source_reference: &EvidenceReference,
) -> BodyRepresentation {
    BodyRepresentation {
        representation_id: representation_id.into(),
        evidence_id: evidence_id.into(),
        message_id: message_id.into(),
        mime_part_id: mime_part_id.into(),
        media_type: "text/x-email-forensics-derived-html-text".into(),
        charset: Some("utf-8-derived".into()),
        transfer_encoding: "not_applicable_derived".into(),
        representation: representation.into(),
        derived_from_representation_id: Some(parent_representation_id.into()),
        transformations: vec!["html5_tokenized_text_extraction".into()],
        text: Some(text),
        decoding_status: if complete { "derived" } else { "derived_incomplete" }.into(),
        encoded_source_range: None,
        coordinate_system: "utf8_byte_offsets_in_derived_html_text_end_exclusive".into(),
        transfer_mappings: Vec::new(),
        transfer_mapping_status: "not_applicable_derived_representation".into(),
        text_range_mapping: "exact_within_derived_representation_original_html_mapping_unavailable".into(),
        source_reference: source_reference.clone(),
        limitation: Some("Offsets identify this derived HTML text representation only. html5ever text-token source spans are unavailable, so no original HTML byte mapping is claimed.".into()),
    }
}

fn parameter(value: &str, name: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let needle = format!("{name}=");
    let i = lower.find(&needle)? + needle.len();
    let tail = value[i..].trim_start();
    if let Some(rest) = tail.strip_prefix('"') {
        Some(rest.split('"').next()?.to_string())
    } else {
        Some(tail.split(';').next()?.trim().to_string())
    }
}
fn trim_payload_eol(b: &mut Vec<u8>) {
    if b.ends_with(b"\r\n") {
        b.truncate(b.len() - 2)
    } else if b.ends_with(b"\n") {
        b.pop();
    }
}
fn decode_transfer(input: &[u8], encoding: &str) -> Result<Vec<u8>, String> {
    match encoding {
        "" | "7bit" | "8bit" | "binary" => Ok(input.to_vec()),
        "base64" => {
            let compact: Vec<_> = input
                .iter()
                .copied()
                .filter(|b| !b" \t\r\n".contains(b))
                .collect();
            STANDARD.decode(compact).map_err(|_| {
                "Base64 body could not be decoded; original encoded source is retained.".into()
            })
        }
        "quoted-printable" => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < input.len() {
                if input[i] == b'='
                    && input.get(i + 1) == Some(&b'\r')
                    && input.get(i + 2) == Some(&b'\n')
                {
                    i += 3;
                    continue;
                }
                if input[i] == b'=' && input.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                if input[i] == b'=' {
                    if i + 2 >= input.len() {
                        return Err("Incomplete quoted-printable escape; original encoded source is retained.".into());
                    }
                    let pair = &input[i + 1..i + 3];
                    if pair.iter().all(u8::is_ascii_hexdigit) {
                        out.push(
                            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap(),
                        );
                        i += 3;
                        continue;
                    }
                    return Err(
                        "Malformed quoted-printable body; original encoded source is retained."
                            .into(),
                    );
                }
                out.push(input[i]);
                i += 1;
            }
            Ok(out)
        }
        _ => Err(format!(
            "Unsupported transfer encoding {encoding}; original source is retained."
        )),
    }
}

/// Builds bounded, compact mappings from transfer-decoded bytes to original
/// encoded content. Base64 groups are supporting ranges; quoted-printable
/// escapes and literal runs retain their contributing encoded ranges.
#[allow(clippy::single_range_in_vec_init)]
fn transfer_mapping(
    input: &[u8],
    absolute_start: usize,
    encoding: &str,
) -> Option<Vec<TransferMapping>> {
    if (encoding == "base64" && input.len() / 4 > MAX_TRANSFER_MAPPING_SEGMENTS)
        || (encoding == "quoted-printable" && input.len() / 2 > MAX_TRANSFER_MAPPING_SEGMENTS)
    {
        return None;
    }
    let mut maps = Vec::new();
    match encoding {
        "" | "7bit" | "8bit" | "binary" => {
            if !input.is_empty() {
                maps.push(TransferMapping {
                    source_ranges: vec![absolute_start..absolute_start + input.len()],
                    target_range: 0..input.len(),
                    precision: "exact_identity".into(),
                });
            }
        }
        "quoted-printable" => {
            let mut i = 0;
            let mut target = 0;
            let mut literal_start = None;
            while i < input.len() {
                if input[i] == b'='
                    && (input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n')
                        || input.get(i + 1) == Some(&b'\n'))
                {
                    if let Some(start) = literal_start.take() {
                        maps.push(TransferMapping {
                            source_ranges: vec![absolute_start + start..absolute_start + i],
                            target_range: target - (i - start)..target,
                            precision: "exact_literal_run".into(),
                        });
                    }
                    i += if input.get(i + 1) == Some(&b'\r') {
                        3
                    } else {
                        2
                    };
                    continue;
                }
                if input[i] == b'='
                    && i + 2 < input.len()
                    && input[i + 1].is_ascii_hexdigit()
                    && input[i + 2].is_ascii_hexdigit()
                {
                    if let Some(start) = literal_start.take() {
                        let len = i - start;
                        maps.push(TransferMapping {
                            source_ranges: vec![absolute_start + start..absolute_start + i],
                            target_range: target - len..target,
                            precision: "exact_literal_run".into(),
                        });
                    }
                    maps.push(TransferMapping {
                        source_ranges: vec![absolute_start + i..absolute_start + i + 3],
                        target_range: target..target + 1,
                        precision: "exact_encoded_octet_contributor".into(),
                    });
                    target += 1;
                    i += 3;
                    continue;
                }
                if input[i] == b'=' {
                    return None;
                }
                literal_start.get_or_insert(i);
                target += 1;
                i += 1;
            }
            if let Some(start) = literal_start {
                let len = i - start;
                maps.push(TransferMapping {
                    source_ranges: vec![absolute_start + start..absolute_start + i],
                    target_range: target - len..target,
                    precision: "exact_literal_run".into(),
                });
            }
        }
        "base64" => {
            let significant: Vec<usize> = input
                .iter()
                .enumerate()
                .filter_map(|(i, b)| {
                    if b" \t\r\n".contains(b) {
                        None
                    } else {
                        Some(i)
                    }
                })
                .collect();
            if !significant.len().is_multiple_of(4) {
                return None;
            }
            let mut target = 0;
            for group in significant.chunks(4) {
                let bytes = &input[group[0]..=group[3]];
                let decoded = STANDARD.decode(bytes).ok()?;
                if !decoded.is_empty() {
                    maps.push(TransferMapping {
                        source_ranges: vec![
                            absolute_start + group[0]..absolute_start + group[3] + 1,
                        ],
                        target_range: target..target + decoded.len(),
                        precision: "supporting_base64_group".into(),
                    });
                    target += decoded.len();
                }
            }
        }
        _ => return None,
    }
    Some(maps)
}

fn decode_charset(bytes: &[u8], charset: Option<&str>) -> (Option<String>, String, Option<String>) {
    let label = charset.unwrap_or("utf-8");
    let Some(enc) = encoding_rs::Encoding::for_label(label.trim().as_bytes()) else {
        return (
            None,
            "unsupported_charset".into(),
            Some(format!(
                "Unsupported character set {label}; inspect original evidence."
            )),
        );
    };
    let (text, _, errors) = enc.decode(bytes);
    (Some(text.into_owned()),if errors{"decoded_with_replacement"}else{"decoded"}.into(),errors.then(||"Invalid character sequences were replaced for display; original bytes remain available.".into()))
}

fn map_contextual_ranges(
    items: &mut [ContextualObservation],
    representation_id: &str,
    maps: &[TransferMapping],
) {
    for item in items
        .iter_mut()
        .filter(|item| item.representation_id == representation_id)
    {
        let (Some(start), Some(end)) = (
            item.source_range_start_utf8_byte,
            item.source_range_end_utf8_byte,
        ) else {
            continue;
        };
        if start >= end {
            continue;
        }
        let mut ranges = Vec::new();
        let mut cursor = start;
        for mapping in maps
            .iter()
            .filter(|mapping| mapping.target_range.end > start && mapping.target_range.start < end)
        {
            let overlap_start = start.max(mapping.target_range.start);
            let overlap_end = end.min(mapping.target_range.end);
            if overlap_start > cursor {
                break;
            }
            if matches!(
                mapping.precision.as_str(),
                "exact_identity" | "exact_literal_run"
            ) {
                let delta_start = overlap_start - mapping.target_range.start;
                let delta_end = overlap_end - mapping.target_range.start;
                if let Some(source) = mapping.source_ranges.first() {
                    ranges.push(source.start + delta_start..source.start + delta_end);
                }
            } else {
                ranges.extend(mapping.source_ranges.iter().cloned());
            }
            cursor = overlap_end;
        }
        if cursor == end && !ranges.is_empty() {
            item.original_supporting_ranges = ranges;
            item.source_reference_precision = "exact decoded UTF-8 range; original encoded contributor ranges separately identified".into();
        }
        if let (Some(match_start), Some(match_end)) = (
            item.matched_range_start_utf8_byte,
            item.matched_range_end_utf8_byte,
        ) {
            item.matched_original_supporting_ranges =
                map_decoded_range_to_source(&(match_start..match_end), maps).unwrap_or_default();
        }
    }
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod provenance_mapping_tests {
    use super::*;

    #[test]
    fn quoted_printable_maps_literals_escapes_and_soft_breaks() {
        let input = b"Pay=20now=\r\nplease";
        let map = transfer_mapping(input, 100, "quoted-printable").unwrap();
        let decoded = decode_transfer(input, "quoted-printable").unwrap();
        assert_eq!(decoded, b"Pay nowplease");
        assert!(
            map.iter()
                .any(|item| item.precision == "exact_encoded_octet_contributor"
                    && item.source_ranges == vec![103..106])
        );
        assert!(!map.iter().any(|item| {
            item.source_ranges
                .iter()
                .any(|range| range.start <= 109 && range.end > 109)
        }));
        assert_eq!(map.last().unwrap().target_range.end, decoded.len());
    }

    #[test]
    fn base64_maps_decoded_bytes_to_supporting_quartets() {
        let input = b"UGF5\r\nIG5vdw==";
        let map = transfer_mapping(input, 50, "base64").unwrap();
        assert_eq!(decode_transfer(input, "base64").unwrap(), b"Pay now");
        assert_eq!(
            map.iter()
                .map(|item| item.target_range.end - item.target_range.start)
                .sum::<usize>(),
            7
        );
        assert!(
            map.iter()
                .all(|item| item.precision == "supporting_base64_group")
        );
        assert_eq!(map[1].source_ranges[0], 56..60);
    }

    #[test]
    fn quoted_printable_context_observation_keeps_noncontiguous_original_ranges() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPlease send your pass=\r\nword today.\r\n".to_vec();
        let investigation = Investigation::examine("case", "qp-map", "qp.eml", bytes).unwrap();
        let report = investigation.analyse();
        let request = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "credential_submission_request")
            .unwrap();
        assert!(request.original_excerpt.contains("password"));
        assert!(request.original_supporting_ranges.len() >= 2);
        assert!(
            request
                .original_supporting_ranges
                .iter()
                .all(|range| range.start < range.end && range.end <= investigation.original.len())
        );
        assert!(
            request
                .original_supporting_ranges
                .windows(2)
                .all(|pair| pair[0].end <= pair[1].start)
        );
    }

    #[test]
    fn base64_context_observation_uses_supporting_encoded_groups() {
        let decoded = b"Please send your password today.";
        let payload = STANDARD.encode(decoded);
        let bytes=format!("From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{payload}\r\n").into_bytes();
        let investigation = Investigation::examine("case", "b64-map", "b64.eml", bytes).unwrap();
        let report = investigation.analyse();
        let request = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "credential_submission_request")
            .unwrap();
        assert!(!request.original_supporting_ranges.is_empty());
        assert!(
            request
                .original_supporting_ranges
                .iter()
                .all(|range| range.start < range.end && range.end <= investigation.original.len())
        );
        let body = report
            .body_representations
            .iter()
            .find(|body| body.mime_part_id == request.mime_part_id)
            .unwrap();
        assert!(
            body.transfer_mappings
                .iter()
                .all(|mapping| mapping.precision == "supporting_base64_group")
        );
        assert_eq!(body.transfer_mapping_status, "complete");
    }

    #[test]
    fn transfer_mapping_segment_limit_fails_closed() {
        let oversized = b"=41".repeat(MAX_TRANSFER_MAPPING_SEGMENTS + 1);
        assert!(transfer_mapping(&oversized, 0, "quoted-printable").is_none());
    }

    #[test]
    fn incomplete_quoted_printable_escape_is_not_presented_as_decoded_text() {
        assert!(decode_transfer(b"body=", "quoted-printable").is_err());
        assert!(decode_transfer(b"body=A", "quoted-printable").is_err());
        assert!(transfer_mapping(b"body=", 0, "quoted-printable").is_none());
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_plain_urls(
    text: &str,
    inv: &Investigation,
    message_id: &str,
    part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    representation_id: &str,
    transfer_mappings: &[TransferMapping],
    text_range_mapping: &str,
    out: &mut ContentExamination,
) {
    let re = Regex::new(r#"(?i)(?:https?|ftp|mailto|data|file|javascript):[^\s<>\"']+"#).unwrap();
    for found in re.find_iter(text).take(2048) {
        let value = found.as_str().trim_end_matches(['.', ',', ')', ']', '}']);
        let value_end = found.start() + value.len();
        let decoded_range = found.start()..value_end;
        let original_ranges =
            if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
                map_decoded_range_to_source(&decoded_range, transfer_mappings).unwrap_or_default()
            } else {
                Vec::new()
            };
        let before = out.urls.len();
        let domain_before = out.domains.len();
        let observation_before = out.observations.len();
        push_url(
            value,
            "plain_text",
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            out,
            None,
            None,
            None,
        );
        if out.urls.len() > before
            && let Some(observation) = out.urls.last_mut()
        {
            observation.representation_id = Some(representation_id.to_owned());
            observation.decoded_range_utf8_bytes = Some(decoded_range);
            observation.component_source_ranges_utf8_bytes = url_component_ranges(value)
                .into_iter()
                .map(|(key, range)| {
                    (
                        key,
                        (found.start() + range.start)..(found.start() + range.end),
                    )
                })
                .collect();
            observation.original_supporting_ranges = original_ranges;
            observation.source_reference_precision =
                if observation.original_supporting_ranges.is_empty() {
                    "exact decoded UTF-8 text range; original mapping unavailable".into()
                } else {
                    "exact decoded UTF-8 text range with original contributing ranges".into()
                };
            observation.limitation = if observation.original_supporting_ranges.is_empty() {
                "Extracted from a named decoded plain-text representation; source range is exact in that representation, while original-byte mapping is unavailable for this charset or transfer transform. Destination was not visited.".into()
            } else {
                "Extracted at the observed decoded occurrence. Original ranges identify exact or supporting transfer contributors according to the mapping precision; destination was not visited.".into()
            };
        }
        let host_range = url_component_ranges(value)
            .remove("host")
            .map(|host| (found.start() + host.start)..(found.start() + host.end));
        attach_plain_occurrence_ranges(
            out,
            domain_before,
            observation_before,
            representation_id,
            host_range,
            transfer_mappings,
            text_range_mapping,
        );
    }
    let bare = Regex::new(
        r#"(?i)\bwww\.[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?(?::[0-9]{1,5})?(?:/[^\s<>\"']*)?"#,
    )
    .unwrap();
    for found in bare.find_iter(text).take(512) {
        let decoded_range = found.start()..found.end();
        let original_ranges =
            if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
                map_decoded_range_to_source(&decoded_range, transfer_mappings).unwrap_or_default()
            } else {
                Vec::new()
            };
        let before = out.urls.len();
        let domain_before = out.domains.len();
        let observation_before = out.observations.len();
        push_url(
            found.as_str(),
            "plain_text_url_like",
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            out,
            None,
            None,
            None,
        );
        if out.urls.len() > before
            && let Some(observation) = out.urls.last_mut()
        {
            observation.representation_id = Some(representation_id.to_owned());
            observation.decoded_range_utf8_bytes = Some(decoded_range);
            observation.component_source_ranges_utf8_bytes = url_component_ranges(found.as_str())
                .into_iter()
                .map(|(key, range)| {
                    (
                        key,
                        (found.start() + range.start)..(found.start() + range.end),
                    )
                })
                .collect();
            observation.original_supporting_ranges = original_ranges;
            observation.source_reference_precision =
                if observation.original_supporting_ranges.is_empty() {
                    "exact decoded UTF-8 text range; original mapping unavailable".into()
                } else {
                    "exact decoded UTF-8 text range with original contributing ranges".into()
                };
        }
        let host_range = url_component_ranges(found.as_str())
            .remove("host")
            .map(|host| (found.start() + host.start)..(found.start() + host.end));
        attach_plain_occurrence_ranges(
            out,
            domain_before,
            observation_before,
            representation_id,
            host_range,
            transfer_mappings,
            text_range_mapping,
        );
    }
}

fn attach_plain_occurrence_ranges(
    out: &mut ContentExamination,
    domain_start: usize,
    observation_start: usize,
    representation_id: &str,
    range: Option<std::ops::Range<usize>>,
    transfer_mappings: &[TransferMapping],
    text_range_mapping: &str,
) {
    let Some(range) = range else {
        return;
    };
    let original = if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
        map_decoded_range_to_source(&range, transfer_mappings).unwrap_or_default()
    } else {
        Vec::new()
    };
    for domain in out.domains.iter_mut().skip(domain_start) {
        domain.representation_id = Some(representation_id.into());
        domain.decoded_range_utf8_bytes = Some(range.clone());
        domain.original_supporting_ranges = original.clone();
        domain.source_reference_precision = if original.is_empty() {
            "exact decoded hostname range; original mapping unavailable".into()
        } else {
            "exact decoded hostname range with original contributing ranges".into()
        };
    }
    for observation in out
        .observations
        .iter_mut()
        .skip(observation_start)
        .filter(|item| item.observation_type == "domain")
    {
        observation.representation_id = Some(representation_id.into());
        observation.decoded_range_utf8_bytes = Some(range.clone());
        observation.original_supporting_ranges = original.clone();
        observation.source_reference_precision = if original.is_empty() {
            "exact decoded hostname range; original mapping unavailable".into()
        } else {
            "exact decoded hostname range with original contributing ranges".into()
        };
    }
}

fn map_decoded_range_to_source(
    target: &std::ops::Range<usize>,
    mappings: &[TransferMapping],
) -> Option<Vec<std::ops::Range<usize>>> {
    if target.start >= target.end {
        return None;
    }
    let mut ranges = Vec::new();
    let mut cursor = target.start;
    for mapping in mappings.iter().filter(|mapping| {
        mapping.target_range.end > target.start && mapping.target_range.start < target.end
    }) {
        let start = target.start.max(mapping.target_range.start);
        let end = target.end.min(mapping.target_range.end);
        if start > cursor {
            return None;
        }
        match mapping.precision.as_str() {
            "exact_identity" | "exact_literal_run" => {
                let source = mapping.source_ranges.first()?;
                ranges.push(
                    source.start + (start - mapping.target_range.start)
                        ..source.start + (end - mapping.target_range.start),
                );
            }
            "exact_encoded_octet_contributor" | "supporting_base64_group" => {
                ranges.extend(mapping.source_ranges.iter().cloned());
            }
            _ => return None,
        }
        cursor = end;
    }
    (cursor == target.end && !ranges.is_empty()).then_some(ranges)
}
#[allow(clippy::too_many_arguments)]
fn extract_html(
    html: &str,
    inv: &Investigation,
    message_id: &str,
    part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    representation_id: &str,
    transfer_mappings: &[TransferMapping],
    text_range_mapping: &str,
    out: &mut ContentExamination,
) -> (String, String, String) {
    let parsed = crate::html_examination::parse(html);
    if !parsed.complete {
        out.contextual_analysis_incomplete = true;
        out.diagnostics
            .push(format!("html_tokenization_incomplete:{mime_part_id}"));
    }
    let base_value = parsed.base_href.as_deref();
    let base = base_value.and_then(|value| Url::parse(value).ok());
    let base_status = match (base_value, base.as_ref()) {
        (None, _) => "not_declared",
        (Some(_), Some(_)) => "absolute_base_parsed",
        (Some(_), None) => "base_unresolved_or_invalid",
    };
    for item in &parsed.urls {
        let item_base = if item.context == "html_base_href" {
            None
        } else {
            base.as_ref()
        };
        let item_base_value = if item.context == "html_base_href" {
            None
        } else {
            base_value.map(str::to_owned)
        };
        let url_index = out.urls.len();
        let domain_index = out.domains.len();
        let content_index = out.observations.len();
        push_url(
            &item.value,
            &item.context,
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            out,
            item_base,
            Some(item.value.clone()),
            item_base_value,
        );
        if out.urls.len() > url_index {
            let observation = &mut out.urls[url_index];
            observation.representation_id = Some(representation_id.to_owned());
            observation.decoded_range_utf8_bytes = item.source_attribute_range_utf8_bytes.clone();
            if item.source_attribute_name.as_deref() != Some("srcset")
                && let Some(raw_value) = &item.source_attribute_raw_value
            {
                observation.original_value = raw_value.clone();
            }
            if let Some(range) = &item.source_attribute_range_utf8_bytes
                && text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode"
            {
                observation.original_supporting_ranges =
                    map_decoded_range_to_source(range, transfer_mappings).unwrap_or_default();
            }
            observation.source_reference_precision = if item.source_attribute_name.as_deref()
                == Some("srcset")
            {
                if observation.decoded_range_utf8_bytes.is_some() {
                    "supporting decoded srcset attribute range; individual candidate range unavailable".into()
                } else {
                    "supporting MIME part; srcset candidate range unavailable".into()
                }
            } else if observation.decoded_range_utf8_bytes.is_some() {
                "exact decoded HTML attribute value range; URL value is parser-decoded; original contributors listed separately where supported".into()
            } else {
                "supporting MIME part; exact HTML attribute source range unavailable".into()
            };
            observation.limitation = format!(
                "Static {} attribute observation; no resource was loaded. The highlighted source range is the original attribute value in decoded HTML, which may contain character references.{}",
                item.source_attribute_name.as_deref().unwrap_or("HTML"),
                if item.source_attribute_name.as_deref() == Some("srcset") {
                    " The individual candidate location within srcset is unavailable."
                } else {
                    ""
                }
            );
            if let Some(range) = &item.source_attribute_range_utf8_bytes {
                let original =
                    if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
                        map_decoded_range_to_source(range, transfer_mappings).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                let precision = if item.source_attribute_name.as_deref() == Some("srcset") {
                    "supporting decoded srcset attribute range; individual candidate location unavailable"
                } else if original.is_empty() {
                    "exact decoded HTML attribute value range; original mapping unavailable"
                } else {
                    "exact decoded HTML attribute value range with original contributing ranges"
                };
                for domain in out.domains.iter_mut().skip(domain_index) {
                    domain.representation_id = Some(representation_id.to_owned());
                    domain.decoded_range_utf8_bytes = Some(range.clone());
                    domain.original_supporting_ranges = original.clone();
                    domain.source_reference_precision = precision.into();
                    domain.limitation = "The hostname was parsed from this specific HTML attribute occurrence. The reference identifies the complete attribute value, not a hostname-only subrange; no resource was loaded.".into();
                }
                for observation in out
                    .observations
                    .iter_mut()
                    .skip(content_index)
                    .filter(|value| value.observation_type == "domain")
                {
                    observation.representation_id = Some(representation_id.to_owned());
                    observation.decoded_range_utf8_bytes = Some(range.clone());
                    observation.original_supporting_ranges = original.clone();
                    observation.source_reference_precision = precision.into();
                    observation.limitation = "The hostname candidate is supported by this specific HTML attribute occurrence. The range identifies the full attribute value, not a hostname-only subrange.".into();
                }
            }
        }
        if let Some(resource_type) = &item.resource_type {
            let resolved = resolve_url(&item.value, item_base);
            out.resources.push(ResourceObservation {
                evidence_id: inv.metadata.id.clone(),
                message_id: message_id.into(),
                mime_part_id: mime_part_id.into(),
                occurrence: out.resources.len() + 1,
                resource_type: resource_type.clone(),
                observed_value: item.value.clone(),
                resolved_url: resolved.url.map(|url| url.to_string()),
                representation_id: Some(representation_id.to_owned()),
                source_range_utf8_bytes: item.source_attribute_range_utf8_bytes.clone(),
                original_supporting_ranges: item.source_attribute_range_utf8_bytes.as_ref().and_then(|range| (text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode").then(|| map_decoded_range_to_source(range, transfer_mappings).unwrap_or_default())).unwrap_or_default(),
                source_reference_precision: if item.source_attribute_name.as_deref() == Some("srcset") { "supporting decoded srcset attribute range; candidate source range unavailable".into() } else if item.source_attribute_range_utf8_bytes.is_some() { "exact decoded HTML resource attribute value range; original contributors listed separately where supported".into() } else { "supporting HTML MIME part; precise attribute range unavailable".into() },
                source_reference: reference.clone(),
                limitation: "Static HTML resource reference only. It was not loaded, resolved by DNS or independently verified; source reference is MIME-entity precision.".into(),
            });
        }
    }
    for link in parsed.links {
        let destination = resolve_url(&link.href, base.as_ref());
        let display = resolve_url(&link.display_text, None);
        let destination_host = destination.url.as_ref().and_then(url_host);
        let displayed_host = display.url.as_ref().and_then(url_host);
        let destination_reg = destination_host
            .as_deref()
            .and_then(|host| crate::domain_analysis::registrable_domain(host).ascii_domain);
        let displayed_reg = displayed_host
            .as_deref()
            .and_then(|host| crate::domain_analysis::registrable_domain(host).ascii_domain);
        let comparison = match (
            &destination_host,
            &displayed_host,
            destination.url.is_some(),
        ) {
            (Some(actual), Some(shown), true) if actual.eq_ignore_ascii_case(shown) => {
                "displayed_host_matches_destination"
            }
            (Some(_), Some(_), true) => "displayed_host_differs_from_destination",
            (_, _, false) => "destination_unresolved",
            (_, _, true) if link.display_text.trim().is_empty() => "no_display_text",
            _ => "display_text_is_not_a_comparable_absolute_url",
        };
        let registrable_relation = match (&destination_reg, &displayed_reg) {
            (Some(actual), Some(shown)) if actual.eq_ignore_ascii_case(shown) => {
                "same_registrable_domain"
            }
            (Some(_), Some(_)) => "different_registrable_domains",
            _ => "indeterminate_registrable_domain_relationship",
        };
        out.hyperlinks.push(HyperlinkObservation {
            evidence_id: inv.metadata.id.clone(),
            message_id: message_id.into(),
            mime_part_id: mime_part_id.into(),
            occurrence: out.hyperlinks.len() + 1,
            element: link.element,
            display_text: link.display_text,
            original_href: link.raw_href_value.clone().unwrap_or_else(|| link.href.clone()),
            decoded_href: link.href,
            resolved_destination: destination.url.as_ref().map(ToString::to_string),
            destination_host,
            destination_registrable_domain: destination_reg,
            displayed_host,
            displayed_registrable_domain: displayed_reg,
            registrable_domain_relationship: registrable_relation.into(),
            resolution_status: match (base_status, destination.status.as_str()) {
                ("absolute_base_parsed", "resolved_against_base") => "resolved_against_observed_base",
                (_, status) => status,
            }.into(),
            comparison: comparison.into(),
            source_reference: reference.clone(),
            href_range_utf8_bytes: link.href_source_range_utf8_bytes,
            display_text_range_utf8_bytes: link.display_text_range_utf8_bytes.clone(),
            display_text_representation_id: link
                .display_text_range_utf8_bytes
                .as_ref()
                .map(|_| format!("{representation_id}:derived_html_text")),
            representation_id: Some(representation_id.to_owned()),
            limitation: "HTML5 token values are authoritative. The href attribute range is exact in the decoded HTML source only when the bounded source-tag alignment succeeds; displayed text remains a derived value without exact HTML source-token mapping. No resource is loaded.".into(),
        });
    }
    for (index, form) in parsed.forms.iter().enumerate() {
        let resolved_action = form
            .action
            .as_deref()
            .and_then(|value| resolve_url(value, base.as_ref()).url)
            .map(|url| url.to_string());
        let resolution_status = match form.action.as_deref() {
            None => "no_action_observed",
            Some(value) if Url::parse(value).is_ok() => "absolute_action_parsed",
            Some(_) if resolved_action.is_some() => "resolved_against_observed_base",
            Some(_) => "action_unresolved",
        };
        out.forms.push(FormObservation {
            evidence_id: inv.metadata.id.clone(),
            message_id: message_id.into(),
            mime_part_id: mime_part_id.into(),
            occurrence: index + 1,
            action: form.action.clone(),
            resolved_action,
            resolution_status: resolution_status.into(),
            method: form.method.clone(),
            password_input_present: form.inputs.iter().any(|input| input.input_type.as_deref().is_some_and(|value| value.eq_ignore_ascii_case("password"))),
            inputs: form.inputs.iter().map(|input| FormInputObservation {
                input_type: input.input_type.clone(),
                name: input.name.clone(),
                password_input: input.input_type.as_deref().is_some_and(|value| value.eq_ignore_ascii_case("password")),
                value_attribute_present: input.has_value_attribute,
            }).collect(),
            labels: form.labels.iter().map(|label| FormLabelObservation { for_attribute: label.for_attribute.clone(), text: label.text.clone() }).collect(),
            submit_controls: form.submit_controls.clone(),
            action_overrides: form.action_overrides.clone(),
            source_reference: reference.clone(),
            limitation: "Static HTML control association is conservative. Form submission, script behavior, external stylesheet effects and computed labels/visibility are not evaluated.".into(),
        });
        if form.inputs.iter().any(|input| {
            input
                .input_type
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case("password"))
        }) && out.contextual_observations.len() < MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE
        {
            let id = format!("{mime_part_id}:html_form:{}:password_input", index + 1);
            let label_text = form
                .labels
                .iter()
                .map(|label| label.text.trim())
                .filter(|text| !text.is_empty())
                .collect::<Vec<_>>()
                .join("; ");
            out.contextual_observations.push(ContextualObservation {
                id, evidence_id: inv.metadata.id.clone(), message_id: message_id.into(), mime_part_id: mime_part_id.into(),
                representation_id: format!("{mime_part_id}:html_structure"), text_segment_id: None,
                paragraph_id: format!("{mime_part_id}:form:{}", index + 1), category: "credential".into(), subtype: "password_input_form_structure".into(),
                original_excerpt: if label_text.is_empty() { "Static HTML form contains a password input field.".into() } else { format!("Static HTML password input field; associated token label text: {label_text}") },
                excerpt_truncated: false,
                matched_text: None, occurrence: 1, request_classification: "static_form_structure_not_submission_evidence".into(),
                context_classification: "html_form_structure_visibility_indeterminate".into(), source_range_start_utf8_byte: None,
                source_range_end_utf8_byte: None, matched_range_start_utf8_byte: None,
                matched_range_end_utf8_byte: None, offset_unit: None,
                source_reference_precision: "supporting_mime_part; exact HTML token range unavailable".into(),
                original_supporting_ranges: Vec::new(),
                matched_original_supporting_ranges: Vec::new(),
                supporting_pattern_ids: vec!["password_input_field".into()],
                source_reference: reference.clone(), limitation: "Static form properties only. This does not establish that a recipient saw, submitted or disclosed credentials; the reference is MIME-part precision.".into(),
            });
        }
    }
    let mut observation_occurrence = 1;
    for observation in parsed.observations {
        out.observations.push(ContentObservation {
            evidence_id: inv.metadata.id.clone(),
            message_id: message_id.into(),
            mime_part_id: mime_part_id.into(),
            occurrence: observation_occurrence,
            observation_type: observation.kind,
            original_value: observation.value,
            supporting_excerpt: String::new(),
            context: observation.context,
            representation_id: None,
            decoded_range_utf8_bytes: None,
            source_reference_precision: "supporting MIME part".into(),
            original_supporting_ranges: Vec::new(),
            source_reference: reference.clone(),
            limitation: "Static token observation from the decoded HTML MIME part; no browser rendering or exact source-span mapping.".into(),
        });
        observation_occurrence += 1;
    }
    if !parsed.complete {
        out.observations.push(ContentObservation {
            evidence_id: inv.metadata.id.clone(), message_id: message_id.into(), mime_part_id: mime_part_id.into(),
            occurrence: observation_occurrence, observation_type: "html_examination_incomplete".into(),
            original_value: format!("{} parse diagnostic(s); {} omitted", parsed.diagnostics.len(), parsed.diagnostics_omitted),
            supporting_excerpt: String::new(),
            context: "HTML token/element/text processing reached a documented bound".into(),
            representation_id: Some(representation_id.into()),
            decoded_range_utf8_bytes: None,
            source_reference_precision: "supporting decoded HTML representation; incomplete examination".into(),
            original_supporting_ranges: Vec::new(),
            source_reference: reference.clone(),
            limitation: "The HTML body remains available, but extracted observations are incomplete and must not be treated as exhaustive.".into(),
        });
    }
    out.html_status.push(HtmlParseStatus {
        evidence_id: inv.metadata.id.clone(), message_id: message_id.into(), mime_part_id: mime_part_id.into(),
        complete: parsed.complete, diagnostics: parsed.diagnostics, omitted_diagnostic_count: parsed.diagnostics_omitted,
        limitations: vec!["HTML5 tokenization is used, but this implementation does not construct a browser DOM or compute CSS visibility.".into(),
            "No script, event handler, active scheme, form or remote resource is executed.".into(),
            "A bounded lexical location pass supplies attribute-value spans only while its source-tag sequence agrees with html5ever; ambiguous alignments emit html_source_location_alignment_unavailable. Derived text-token spans are not mapped to HTML source.".into()],
        source_reference: reference.clone(),
    });
    let text_url_pattern = Regex::new(r#"(?i)(?:https?|ftp|mailto|data|file|javascript):[^\s<>\"']+|\bwww\.[a-z0-9][a-z0-9.-]{0,250}[a-z0-9]?(?:/[^\s<>\"']*)?"#).unwrap();
    for found in text_url_pattern.find_iter(&parsed.text_nodes).take(2048) {
        let value = found
            .as_str()
            .trim_end_matches(['.', ',', ')', ']', '}'])
            .to_owned();
        let decoded_range = found.start()..found.start() + value.len();
        let url_index = out.urls.len();
        let domain_index = out.domains.len();
        let observation_index = out.observations.len();
        push_url(
            &value,
            "html_text_node",
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            out,
            base.as_ref(),
            Some(value.clone()),
            base_value.map(str::to_owned),
        );
        if out.urls.len() > url_index {
            let url = &mut out.urls[url_index];
            url.representation_id = Some(format!("{representation_id}:derived_html_text"));
            url.decoded_range_utf8_bytes = Some(decoded_range.clone());
            url.component_source_ranges_utf8_bytes = url_component_ranges(&value)
                .into_iter()
                .map(|(key, range)| (key, found.start() + range.start..found.start() + range.end))
                .collect();
            url.source_reference_precision =
                "exact derived HTML text URL range; source HTML text-token mapping unavailable"
                    .into();
            url.limitation = "The occurrence is exact in the derived HTML text representation. Its contributing HTML text-token ranges are unavailable; no original HTML span is claimed and no destination was visited.".into();
            if let Some(host_range) = url.component_source_ranges_utf8_bytes.get("host").cloned() {
                for domain in out.domains.iter_mut().skip(domain_index) {
                    domain.representation_id =
                        Some(format!("{representation_id}:derived_html_text"));
                    domain.decoded_range_utf8_bytes = Some(host_range.clone());
                    domain.source_reference_precision = "exact derived HTML text hostname range; source HTML text-token mapping unavailable".into();
                    domain.limitation = "Hostname is parsed from this exact derived HTML text occurrence. Original HTML token source mapping is unavailable; no destination was visited.".into();
                }
                for observation in out
                    .observations
                    .iter_mut()
                    .skip(observation_index)
                    .filter(|item| item.observation_type == "domain")
                {
                    observation.representation_id =
                        Some(format!("{representation_id}:derived_html_text"));
                    observation.decoded_range_utf8_bytes = Some(host_range.clone());
                    observation.source_reference_precision = "exact derived HTML text hostname range; source HTML text-token mapping unavailable".into();
                    observation.limitation = "Hostname candidate is from this exact derived HTML text occurrence; original HTML token mapping is unavailable.".into();
                }
            }
        }
    }
    let invisible: String = html
        .chars()
        .filter(|ch| {
            matches!(
                *ch,
                '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}'
            )
        })
        .collect();
    if !invisible.is_empty() {
        out.observations.push(ContentObservation {
            evidence_id: inv.metadata.id.clone(),
            message_id: message_id.into(),
            mime_part_id: mime_part_id.into(),
            occurrence: observation_occurrence + 1,
            observation_type: "invisible_unicode_format_character".into(),
            original_value: invisible,
            supporting_excerpt: String::new(),
            context: "decoded HTML source contains selected zero-width/format characters".into(),
            representation_id: Some(representation_id.into()),
            decoded_range_utf8_bytes: None,
            source_reference_precision:
                "supporting decoded HTML representation; exact character positions unavailable"
                    .into(),
            original_supporting_ranges: Vec::new(),
            source_reference: reference.clone(),
            limitation:
                "Static code-point observation only; no visual or semantic intent is inferred."
                    .into(),
        });
    }
    (
        parsed.text_nodes,
        parsed.current_text_nodes,
        parsed.quoted_text_nodes,
    )
}

struct ResolvedUrl {
    url: Option<Url>,
    status: String,
    classification: String,
}

fn resolve_url(value: &str, base: Option<&Url>) -> ResolvedUrl {
    if let Ok(url) = Url::parse(value) {
        return ResolvedUrl {
            url: Some(url),
            status: "absolute_parsed".into(),
            classification: "absolute".into(),
        };
    }
    let trimmed = value.trim();
    let classification = if trimmed.starts_with("//") {
        "scheme_relative"
    } else if trimmed.starts_with('#') {
        "fragment_only"
    } else if trimmed.starts_with('?') {
        "query_only"
    } else if trimmed.starts_with('/') {
        "root_relative"
    } else if trimmed.contains(':') {
        "invalid"
    } else {
        "relative_path"
    };
    if let Some(base) = base
        && let Ok(url) = base.join(trimmed)
    {
        return ResolvedUrl {
            url: Some(url),
            status: "resolved_against_base".into(),
            classification: classification.into(),
        };
    }
    ResolvedUrl {
        url: None,
        status: if classification == "invalid" {
            "invalid"
        } else {
            "unresolved"
        }
        .into(),
        classification: classification.into(),
    }
}

fn url_host(url: &Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(domain) => Some(domain.to_ascii_lowercase()),
        url::Host::Ipv4(address) => Some(address.to_string()),
        url::Host::Ipv6(address) => Some(address.to_string()),
    }
}

/// Returns exact source-component coordinates only for absolute URLs where each
/// sliced source component agrees with the standards-aware URL parser. Parsed or
/// normalised components that cannot be mapped unambiguously are omitted.
fn url_component_ranges(value: &str) -> std::collections::BTreeMap<String, std::ops::Range<usize>> {
    let mut ranges = std::collections::BTreeMap::new();
    let Ok(parsed) = Url::parse(value) else {
        return ranges;
    };
    let Some(colon) = value.find(':') else {
        return ranges;
    };
    if value[..colon].eq_ignore_ascii_case(parsed.scheme()) {
        ranges.insert("scheme".into(), 0..colon);
    }
    if !value[colon + 1..].starts_with("//") {
        return ranges;
    }
    let authority_start = colon + 3;
    let authority_end = value[authority_start..]
        .find(['/', '?', '#'])
        .map_or(value.len(), |n| authority_start + n);
    let authority = &value[authority_start..authority_end];
    if let Some(at) = authority.rfind('@') {
        ranges.insert("userinfo".into(), authority_start..authority_start + at);
    }
    let host_start = authority_start + authority.rfind('@').map_or(0, |at| at + 1);
    let host_port = &value[host_start..authority_end];
    let (host_end, port_range) = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => (
                end + 1,
                (host_port.as_bytes().get(end + 1) == Some(&b':'))
                    .then_some((end + 2)..host_port.len()),
            ),
            None => (host_port.len(), None),
        }
    } else if let Some(colon) = host_port.rfind(':') {
        if host_port[colon + 1..].bytes().all(|b| b.is_ascii_digit()) {
            (colon, Some((colon + 1)..host_port.len()))
        } else {
            (host_port.len(), None)
        }
    } else {
        (host_port.len(), None)
    };
    let host_text = &host_port[..host_end];
    if let Some(parsed_host) = parsed.host_str()
        && (host_text.eq_ignore_ascii_case(parsed_host)
            || idna::domain_to_ascii(host_text.trim_matches(['[', ']']))
                .is_ok_and(|ascii| ascii.eq_ignore_ascii_case(parsed_host)))
    {
        ranges.insert("host".into(), host_start..host_start + host_end);
    }
    if let Some(port) = port_range
        && parsed
            .port()
            .is_some_and(|p| value[host_start + port.start..host_start + port.end] == p.to_string())
    {
        ranges.insert(
            "port".into(),
            (host_start + port.start)..(host_start + port.end),
        );
    }
    if authority_end < value.len() {
        let path_end = value[authority_end..]
            .find(['?', '#'])
            .map_or(value.len(), |n| authority_end + n);
        if path_end > authority_end && &value[authority_end..path_end] == parsed.path() {
            ranges.insert("path".into(), authority_end..path_end);
        }
        if value.as_bytes().get(path_end) == Some(&b'?') {
            let query_end = value[path_end + 1..]
                .find('#')
                .map_or(value.len(), |n| path_end + 1 + n);
            let raw = &value[path_end + 1..query_end];
            if parsed.query().is_some_and(|q| q == raw) {
                ranges.insert("query".into(), (path_end + 1)..query_end);
            }
        }
        if let Some(hash) = value[authority_end..].find('#').map(|n| authority_end + n) {
            let raw = &value[hash + 1..];
            if parsed.fragment().is_some_and(|fragment| fragment == raw) {
                ranges.insert("fragment".into(), (hash + 1)..value.len());
            }
        }
    }
    ranges
}

#[allow(clippy::too_many_arguments)]
fn push_url(
    value: &str,
    context: &str,
    inv: &Investigation,
    message_id: &str,
    part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    out: &mut ContentExamination,
    base: Option<&Url>,
    decoded_value: Option<String>,
    base_declaration: Option<String>,
) {
    if value.is_empty() {
        return;
    }
    if value.len() > 8192 || out.urls.len() >= 4096 {
        if !out
            .diagnostics
            .iter()
            .any(|item| item.starts_with("URL extraction bound"))
        {
            out.diagnostics.push(
                "URL extraction bound reached; additional occurrences were not examined.".into(),
            );
        }
        return;
    }
    let resolved = resolve_url(value, base);
    let url = resolved.url.as_ref();
    let host = url.and_then(url_host);
    let is_ip = host
        .as_deref()
        .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok());
    let ascii_host = host.as_deref().filter(|_| !is_ip).map(str::to_owned);
    let unicode_host = ascii_host.as_deref().map(|h| idna::domain_to_unicode(h).0);
    let registrable = host
        .as_deref()
        .map(crate::domain_analysis::registrable_domain);
    let username = url.is_some_and(|item| !item.username().is_empty());
    let password = url.is_some_and(|item| item.password().is_some());
    let userinfo_hostlike = url.is_some_and(|item| {
        hostname_like(item.username())
            && !item
                .username()
                .eq_ignore_ascii_case(item.host_str().unwrap_or_default())
    });
    let occurrence = out
        .urls
        .iter()
        .filter(|u| u.mime_part_id == mime_part_id)
        .count()
        + 1;
    out.urls.push(UrlObservation {
        evidence_id:inv.metadata.id.clone(), message_id:message_id.into(), mime_part_id:mime_part_id.into(), occurrence, context:context.into(), original_value:value.into(), decoded_value,
        representation_id: None, decoded_range_utf8_bytes: None, component_source_ranges_utf8_bytes: std::collections::BTreeMap::new(), original_supporting_ranges: Vec::new(), source_reference_precision: "supporting MIME part".into(),
        normalized_value:url.map(ToString::to_string), scheme:url.map(|u|u.scheme().into()), scheme_classification:url.map(|u|match u.scheme() { "http"|"https"=>"web", "ftp"=>"ftp", "mailto"=>"mailto", "data"=>"data", "file"=>"file", "javascript"=>"javascript", _=>"other"}.to_owned()).unwrap_or_else(||"none_or_unparsed".into()), username_present:username, password_present:password, userinfo_hostname_like:userinfo_hostlike,
        host:host.clone(), normalized_host:ascii_host.clone(), ascii_host:ascii_host.clone(), unicode_host:unicode_host.clone(), ip_literal:is_ip,
        ip_classification:host.as_deref().filter(|_|is_ip).map(crate::routing_temporal::ip_classification),
        port:url.and_then(Url::port), effective_port:url.and_then(Url::port_or_known_default), path:url.map(|u|u.path().into()), query:url.and_then(|u|u.query().map(str::to_owned)), fragment:url.and_then(|u|u.fragment().map(str::to_owned)),
        relative:url.is_none(), relative_classification:resolved.classification, resolved_destination:url.map(ToString::to_string), resolution_status:resolved.status,
        base_declaration:base_declaration.clone(), base_source_reference:base_declaration.as_ref().map(|_|reference.clone()), parsing_status:if url.is_some(){"parsed".into()}else{"unresolved_or_invalid".into()}, source_reference:reference.clone(),
        limitation:"Parsed offline; destination was not visited. Source reference is MIME-entity precision and does not identify the exact decoded HTML or body span.".into(),
    });
    if let Some(host) = host.as_deref() {
        if let Some(ascii) = ascii_host.as_deref() {
            let idna_status = if idna::domain_to_ascii(host).is_ok() {
                "converted"
            } else {
                "conversion_error"
            };
            let registrable =
                registrable.unwrap_or_else(|| crate::domain_analysis::registrable_domain(host));
            out.domains.push(DomainObservation {
                evidence_id:inv.metadata.id.clone(), message_id:message_id.into(), mime_part_id:mime_part_id.into(), occurrence, representation_id:None, decoded_range_utf8_bytes:None, original_supporting_ranges:Vec::new(), source_reference_precision:"supporting MIME part".into(), context:context.into(), observed_host:host.into(), normalized_ascii:ascii.into(), unicode_host:unicode_host.unwrap_or_else(||ascii.into()), idna_status:idna_status.into(),
                registrable_domain:registrable.ascii_domain, public_suffix:registrable.public_suffix, registrable_domain_status:registrable.status, private_suffix_rule_applied:registrable.private_rule_applied,
                source_reference:reference.clone(), limitation:format!("Bundled Public Suffix List {} is a grouping aid only; it does not establish common ownership. No live lookups were performed.",crate::domain_analysis::PSL_VERSION),
            });
        }
        out.observations.push(content_obs(
            "domain",
            host,
            context,
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            occurrence,
        ));
    }
}

fn hostname_like(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.contains('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && idna::domain_to_ascii(value).is_ok()
}
#[allow(clippy::too_many_arguments)]
fn content_obs(
    kind: &str,
    value: &str,
    context: &str,
    inv: &Investigation,
    message_id: &str,
    _part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    occurrence: usize,
) -> ContentObservation {
    ContentObservation{evidence_id:inv.metadata.id.clone(),message_id:message_id.into(),mime_part_id:mime_part_id.into(),occurrence,observation_type:kind.into(),original_value:value.chars().take(2048).collect(),supporting_excerpt:String::new(),context:context.into(),representation_id:None,decoded_range_utf8_bytes:None,source_reference_precision:"supporting MIME part".into(),original_supporting_ranges:Vec::new(),source_reference:reference.clone(),limitation:"Supporting MIME entity reference; decoded text/HTML token offsets are not mapped to original encoded byte offsets.".into()}
}
#[allow(clippy::too_many_arguments)]
fn extract_text_observations(
    text: &str,
    inv: &Investigation,
    message_id: &str,
    part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    representation_id: &str,
    transfer_mappings: &[TransferMapping],
    text_range_mapping: &str,
    out: &mut ContentExamination,
) {
    let patterns = [
        (
            "financial_term",
            r"(?i)\b(pay|payment|wire|transfer|invoice|bank details|account number|remittance)\b",
        ),
        (
            "credential_term",
            r"(?i)\b(password|passcode|one[- ]time code|verification code|login credentials|sign in)\b",
        ),
        (
            "urgency_term",
            r"(?i)\b(urgent|immediately|within \d+ hours|today only|account will be suspended)\b",
        ),
        (
            "verification_avoidance",
            r"(?i)\b(do not call|don't call|keep (this|it) confidential|bypass (the )?usual|do not verify)\b",
        ),
    ];
    for (kind, pattern) in patterns {
        let re = Regex::new(pattern).unwrap();
        for m in re.find_iter(text).take(100) {
            let desired_lo = m.start().saturating_sub(100);
            let desired_hi = (m.end() + 100).min(text.len());
            let lo = preceding_char_boundary(text, desired_lo);
            let hi = following_char_boundary(text, desired_hi);
            let excerpt = &text[lo..hi];
            let occurrence = out
                .observations
                .iter()
                .filter(|item| item.mime_part_id == mime_part_id && item.observation_type == kind)
                .count()
                + 1;
            let mut observation = content_obs(
                kind,
                m.as_str(),
                "plain-text pattern observation; context and negation are not fully interpreted",
                inv,
                message_id,
                part,
                reference,
                mime_part_id,
                occurrence,
            );
            observation.supporting_excerpt = excerpt.to_owned();
            observation.representation_id = Some(representation_id.into());
            observation.decoded_range_utf8_bytes = Some(m.start()..m.end());
            let mapped = if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
                map_decoded_range_to_source(&(m.start()..m.end()), transfer_mappings)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            observation.original_supporting_ranges = mapped;
            observation.source_reference_precision = if text_range_mapping
                == "derived_html_text_without_source_map"
            {
                "exact derived HTML text range; supporting HTML MIME part; original HTML mapping unavailable".into()
            } else if observation.original_supporting_ranges.is_empty() {
                "exact decoded UTF-8 text range; original mapping unavailable".into()
            } else {
                "exact decoded UTF-8 text range with original contributing ranges".into()
            };
            observation.limitation = if text_range_mapping == "derived_html_text_without_source_map"
            {
                "The exact range is in derived HTML text. Its source HTML token span is unavailable; the MIME-part reference is broader supporting provenance.".into()
            } else if observation.original_supporting_ranges.is_empty() {
                "The exact range is in the named decoded text representation; no exact original-byte mapping is available for this transformation.".into()
            } else {
                "The exact range is in the named decoded text representation; original ranges are transfer-decoding contributors with the precision stated by the representation map.".into()
            };
            out.observations.push(observation);
        }
    }
    // Preserve each supported email and IPv4 occurrence as an independently
    // navigable textual candidate. These are extraction observations only.
    let email = Regex::new(r"(?i)\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+\b").unwrap();
    for found in email.find_iter(text).take(256) {
        push_exact_text_observation(
            "email_address",
            found.as_str(),
            found.range(),
            text,
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            representation_id,
            transfer_mappings,
            text_range_mapping,
            out,
        );
    }
    let ipv4 = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    for found in ipv4.find_iter(text).take(256) {
        if found.as_str().parse::<std::net::Ipv4Addr>().is_ok() {
            push_exact_text_observation(
                "ip_address",
                found.as_str(),
                found.range(),
                text,
                inv,
                message_id,
                part,
                reference,
                mime_part_id,
                representation_id,
                transfer_mappings,
                text_range_mapping,
                out,
            );
        }
    }
    let token = Regex::new(r"\S+").unwrap();
    for found in token.find_iter(text).take(1024) {
        let raw = found.as_str();
        let candidate = raw.trim_matches(|ch: char| {
            matches!(
                ch,
                '[' | ']' | '(' | ')' | '{' | '}' | '<' | '>' | '\'' | '"' | ',' | ';' | '.'
            )
        });
        let Some(offset) = raw.find(candidate) else {
            continue;
        };
        if !candidate.contains(':') || candidate.parse::<std::net::Ipv6Addr>().is_err() {
            continue;
        }
        let range = found.start() + offset..found.start() + offset + candidate.len();
        push_exact_text_observation(
            "ip_address",
            candidate,
            range,
            text,
            inv,
            message_id,
            part,
            reference,
            mime_part_id,
            representation_id,
            transfer_mappings,
            text_range_mapping,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_exact_text_observation(
    kind: &str,
    value: &str,
    range: std::ops::Range<usize>,
    text: &str,
    inv: &Investigation,
    message_id: &str,
    part: &MimePart,
    reference: &EvidenceReference,
    mime_part_id: &str,
    representation_id: &str,
    transfer_mappings: &[TransferMapping],
    text_range_mapping: &str,
    out: &mut ContentExamination,
) {
    let occurrence = out
        .observations
        .iter()
        .filter(|item| item.mime_part_id == mime_part_id && item.observation_type == kind)
        .count()
        + 1;
    let mut observation = content_obs(
        kind,
        value,
        "bounded textual artefact candidate; not independently verified",
        inv,
        message_id,
        part,
        reference,
        mime_part_id,
        occurrence,
    );
    let excerpt_start = preceding_char_boundary(text, range.start.saturating_sub(80));
    let excerpt_end = following_char_boundary(text, (range.end + 80).min(text.len()));
    observation.supporting_excerpt = text[excerpt_start..excerpt_end].to_owned();
    observation.representation_id = Some(representation_id.to_owned());
    observation.decoded_range_utf8_bytes = Some(range.clone());
    observation.original_supporting_ranges =
        if text_range_mapping == "exact_utf8_byte_identity_after_transfer_decode" {
            map_decoded_range_to_source(&range, transfer_mappings).unwrap_or_default()
        } else {
            Vec::new()
        };
    observation.source_reference_precision = if observation.original_supporting_ranges.is_empty() {
        "exact decoded UTF-8 occurrence range; original mapping unavailable".into()
    } else {
        "exact decoded UTF-8 occurrence range with original contributing ranges".into()
    };
    observation.limitation = "The value is a textual candidate from the named representation; it was not validated or contacted. Original contributors are included only when the transfer map supports them.".into();
    out.observations.push(observation);
}

fn preceding_char_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn following_char_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

struct ContextPatterns {
    payment_action: Regex,
    financial_context: Regex,
    invoice_reference: Regex,
    payment_destination: Regex,
    money_amount: Regex,
    payment_change: Regex,
    explicit_change: Regex,
    payment_request_negation: Regex,
    payment_change_negation: Regex,
    credential_request: Regex,
    credential_warning: Regex,
    urgency: Regex,
    verification_avoidance: Regex,
    verification_target: Regex,
    verification_payment_context: Regex,
    secrecy: Regex,
    authority: Regex,
    conditional_consequence: Regex,
    alternative_channel: Regex,
}

static CONTEXT_PATTERNS: std::sync::LazyLock<ContextPatterns> = std::sync::LazyLock::new(|| {
    ContextPatterns {
        payment_action: Regex::new(r"(?i)\b(?:please\s+)?(?:pay|transfer|wire|remit|send|make\s+(?:a\s+)?payment)\b").unwrap(),
        financial_context: Regex::new(r"(?i)\b(?:invoice|inv[-\s:#]|payment|bank|account|remittance|wire|transfer|funds|amount|bill)\b|(?:USD|EUR|GBP|CAD|AUD|GHS|KES|NGN)\s*\d|[$€£]\s*\d").unwrap(),
        invoice_reference: Regex::new(r"(?i)\b(?:INV|INVOICE)[-:#][A-Z0-9][A-Z0-9-]{2,}\b").unwrap(),
        payment_destination: Regex::new(r"(?i)\b(?:to|account(?:\s+(?:number|details?))?|IBAN)\s*[:#]?\s*((?:\+[0-9][0-9 ().-]{5,}[0-9]|[A-Z]{2}\s?\d{2}(?:[ -]?[A-Z0-9]){10,30}|[A-Z0-9][A-Z0-9-]{3,}))\b").unwrap(),
        money_amount: Regex::new(r"(?i)(?:\b(?:USD|EUR|GBP|CAD|AUD|GHS|KES|NGN)\s*\d[\d,.]*|[$€£]\s*\d[\d,.]*|\d[\d,.]*\s*(?:USD|EUR|GBP|CAD|AUD|GHS|KES|NGN)\b)").unwrap(),
        payment_change: Regex::new(r"(?i)\b(?:(?:new|updated|changed|replacement)\s+(?:bank|payment|account|wire|remittance)\s+(?:details?|instructions?|information|destination|account)?|(?:use|replace|disregard|ignore)\s+(?:the\s+)?(?:(?:previous|old|new|updated)\s+)?(?:bank|payment|account|remittance)\s*(?:details?|instructions?|information|destination)?)\b").unwrap(),
        explicit_change: Regex::new(r"(?i)\b(?:please\s+)?(?:use|replace|disregard|ignore|update|change)\b.{0,40}\b(?:new|updated|changed|bank|payment|account|remittance|details?|instructions?)\b").unwrap(),
        payment_request_negation: Regex::new(r"(?i)\b(?:do not|don't|never|must not)\s+(?:pay|transfer|wire|remit|send|make\s+(?:a\s+)?payment)\b").unwrap(),
        payment_change_negation: Regex::new(r"(?i)\b(?:do not|don't|never|must not)\s+(?:use|replace|disregard|ignore|update|change|follow|act on)\b.{0,80}\b(?:new|updated|changed|bank|payment|account|remittance|details?|instructions?)\b").unwrap(),
        credential_request: Regex::new(r"(?i)\b(?:send|email|share|disclose|provide|give|submit|enter|type|supply)\b.{0,45}\b(?:your\s+)?(?:password|passcode|one[- ]time\s+(?:password|code)|otp|verification\s+code|authentication\s+code|security\s+code|recovery\s+(?:code|information)|security\s+answer|login\s+credentials|credentials)\b").unwrap(),
        credential_warning: Regex::new(r"(?i)\b(?:never|do\s+not|don't|must\s+not|must\s+never|will\s+not|won't)\s+(?:(?:ask|request)(?:\s+you)?\s+for\s+|(?:ask\s+you\s+to\s+)?)?(?:send|email|share|disclose|provide|give|submit|enter|type|supply|ask|request)\b.{0,60}\b(?:password|passcode|one[- ]time\s+(?:password|code)|otp|verification\s+code|authentication\s+code|security\s+code|recovery\s+(?:code|information)|security\s+answer|credentials?)\b|\b(?:we|i)\s+(?:will|would)\s+never\s+(?:ask|request)(?:\s+you)?\s+for\b.{0,40}\b(?:password|passcode|one[- ]time\s+(?:password|code)|otp|verification\s+code|credentials?)\b").unwrap(),
        urgency: Regex::new(r"(?i)\b(?:urgent(?:ly)?|immediately|today|today only|by (?:close of business|end of day)|within \d+ (?:hours?|minutes?)|deadline|before (?:the )?(?:account|service|deadline)|account will be suspended)\b").unwrap(),
        verification_avoidance: Regex::new(r"(?i)\b(?:do not|don't|never|avoid|bypass|without)\s+(?:call|contact|verify|confirm|check|seek|use|follow)\b.{0,80}\b(?:usual|normal|usual|accounts?|representative|manager|independent|verification|confirmation|approval|contact|person|channel)\b|\b(?:do not|don't|avoid|bypass)\s+(?:the\s+)?(?:usual|normal|independent)?\s*(?:verification|confirmation|approval|accounts? contact|representative)\b").unwrap(),
        verification_target: Regex::new(r"(?i)\b(?:usual|normal|accounts?|representative|manager|independent|verification|confirmation|approval|contact|person)\b").unwrap(),
        verification_payment_context: Regex::new(r"(?i)\b(?:payment|invoice|transfer|wire|transaction|change|bank details)\b").unwrap(),
        secrecy: Regex::new(r"(?i)\b(?:keep\s+(?:this|it|the\s+(?:payment|transfer|transaction))\s+(?:secret|confidential|between\s+us)|do\s+not\s+tell\s+(?:anyone|the\s+usual|your\s+team)|don't\s+tell\s+(?:anyone|your\s+team)|keep\s+this\s+between\s+us)\b").unwrap(),
        authority: Regex::new(r"(?i)\b(?:i am|i'm|as your|on behalf of)\s+(?:the\s+)?(?:ceo|chief executive|chief financial officer|cfo|director|manager|executive|supplier|vendor)\b").unwrap(),
        conditional_consequence: Regex::new(r"(?i)\b(?:if|unless)\b.{0,100}\b(?:suspend(?:ed)?|terminat(?:e|ed)|close(?:d)?\s+(?:the\s+)?account|penalt(?:y|ies)|block(?:ed)?)\b|\b(?:suspend|terminate|close)\b.{0,50}\b(?:unless|if)\b").unwrap(),
        alternative_channel: Regex::new(r"(?i)\b(?:contact|reach|message|call|write to)\s+(?:me|us)\s+(?:at|on|via)\s+(?:my\s+)?(?:personal\s+)?(?:email|number|phone|whatsapp|signal|telegram)\b").unwrap(),
    }
});

#[allow(clippy::too_many_arguments)]
fn trim_destination_context(value: &str) -> &str {
    let lower = value.to_ascii_lowercase();
    [
        " for invoice",
        " for payment",
        " for account",
        " and invoice",
        " by today",
    ]
    .iter()
    .filter_map(|marker| lower.find(marker))
    .min()
    .map_or(value.trim_end(), |end| value[..end].trim_end())
}

#[allow(clippy::too_many_arguments)]
fn contextualize_text(
    text: &str,
    evidence_id: &str,
    message_id: &str,
    mime_part_id: &str,
    representation_id: &str,
    representation: &str,
    source_reference: &EvidenceReference,
    out: &mut ContentExamination,
) {
    if text.is_empty() {
        return;
    }
    let mut paragraph_start = 0usize;
    let mut paragraph_index = 0usize;
    let mut forwarded_section = false;
    let mut signature_section = false;
    let mut disclaimer_section = false;
    let bytes = text.as_bytes();
    while paragraph_start < bytes.len() {
        let start = paragraph_start;
        let mut paragraph_end = bytes.len();
        let mut next_start = bytes.len();
        let mut cursor = start;
        while cursor < bytes.len() {
            if bytes[cursor] == b'\n' {
                let mut next = cursor + 1;
                while next < bytes.len() && matches!(bytes[next], b' ' | b'\t' | b'\r') {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == b'\n' {
                    paragraph_end = cursor;
                    while next < bytes.len() && bytes[next] == b'\n' {
                        next += 1;
                    }
                    next_start = next;
                    break;
                }
            }
            cursor += 1;
        }
        let paragraph = &text[start..paragraph_end];
        if paragraph.trim().is_empty() {
            paragraph_start = next_start;
            paragraph_index += 1;
            continue;
        }
        let paragraph_trimmed = paragraph.trim();
        let starts_forwarded = is_forwarded_boundary(paragraph_trimmed);
        let starts_quoted = paragraph_trimmed.starts_with('>');
        let first_line = paragraph_trimmed
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let starts_signature = first_line == "--"
            || first_line.starts_with("-- ")
            || paragraph_trimmed
                .to_ascii_lowercase()
                .starts_with("sent from my ")
            || [
                "regards,",
                "best regards,",
                "kind regards,",
                "sincerely,",
                "thank you,",
                "thanks,",
            ]
            .contains(&first_line.as_str());
        let starts_disclaimer = is_disclaimer_text(paragraph_trimmed);
        if starts_forwarded {
            forwarded_section = true;
        }
        if starts_signature {
            signature_section = true;
        }
        if starts_disclaimer {
            disclaimer_section = true;
        }
        let mut sentence_start = 0usize;
        let mut sentence_ends = Vec::new();
        for (offset, ch) in paragraph.char_indices() {
            if matches!(ch, '.' | '!' | '?') {
                let after = offset + ch.len_utf8();
                if after == paragraph.len()
                    || paragraph[after..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                {
                    sentence_ends.push(after);
                }
            }
        }
        sentence_ends.push(paragraph.len());
        let mut sequence = 0usize;
        for end in sentence_ends {
            if end <= sentence_start {
                continue;
            }
            let raw = &paragraph[sentence_start..end];
            let leading = raw.len() - raw.trim_start().len();
            let trailing_end = raw.trim_end().len();
            if raw.trim().is_empty() {
                sentence_start = end;
                continue;
            }
            let local_start = sentence_start + leading;
            let local_end = sentence_start + trailing_end;
            let content = &paragraph[local_start..local_end];
            sequence += 1;
            let context = if forwarded_section || starts_quoted {
                "quoted_or_forwarded"
            } else if starts_disclaimer || (disclaimer_section && !signature_section) {
                "disclaimer_like"
            } else if signature_section {
                "signature_like"
            } else {
                classify_text_context(content, representation)
            };
            let segment_id =
                format!("{mime_part_id}:{representation}:p{paragraph_index}:s{sequence}");
            let retained_text: String = content.chars().take(2048).collect();
            let segment_truncated = retained_text.len() < content.len();
            let segment_start = start + local_start;
            let segment_end = segment_start + retained_text.len();
            let segment = TextSegment {
                id: segment_id.clone(), evidence_id: evidence_id.into(), message_id: message_id.into(),
                mime_part_id: mime_part_id.into(), representation_id: representation_id.into(),
                sequence, paragraph: paragraph_index, text: retained_text,
                start_utf8_byte: segment_start, end_utf8_byte: segment_end,
                offset_unit: "utf8_byte_in_decoded_representation".into(),
                source_reference_precision: "exact_decoded_text_range; supporting MIME/header reference for original evidence".into(),
                context_classification: context.into(), truncated: segment_truncated,
                source_reference: source_reference.clone(),
                limitation: "Range is in the decoded text representation; it is not an original encoded evidence byte range. Sentence boundaries use punctuation followed by whitespace and do not perform complete linguistic or HTML block segmentation.".into(),
            };
            if segment.truncated {
                out.contextual_analysis_incomplete = true;
                out.diagnostics.push(format!("contextual_sentence_excerpt_limit:{mime_part_id}:{representation_id}:p{paragraph_index}:s{sequence}"));
            }
            classify_contextual_segment(&segment.text, &segment, out);
            sentence_start = end;
            if sequence >= MAX_TEXT_SEGMENTS_PER_REPRESENTATION
                || out.contextual_observations.len() >= MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE
            {
                out.contextual_analysis_incomplete = true;
                out.diagnostics.push(format!(
                    "contextual_text_limit:{mime_part_id}:{representation_id}"
                ));
                return;
            }
        }
        paragraph_start = next_start;
        paragraph_index += 1;
    }
}

fn is_forwarded_boundary(paragraph: &str) -> bool {
    let lower = paragraph.trim().to_ascii_lowercase();
    lower.contains("-----original message-----")
        || lower.contains("begin forwarded message:")
        || lower.contains("---------- forwarded message")
        || lower.contains("----- forwarded message")
        || lower.starts_with("from:")
            && lower.contains("\nsubject:")
            && (lower.contains("\nsent:") || lower.contains("\ndate:") || lower.contains("\nto:"))
}

fn is_disclaimer_text(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    lower.contains("confidentiality notice")
        || lower.starts_with("this email is confidential")
        || lower.starts_with("this message is confidential")
        || lower.starts_with("this email and any attachments are confidential")
        || lower.starts_with("the information contained in this email is confidential")
        || lower.starts_with("if you received this email in error")
        || lower.starts_with("this message is intended only for")
}

fn classify_text_context(text: &str, representation: &str) -> &'static str {
    let trimmed = text.trim_start();
    if representation == "html_quoted_text"
        || trimmed.starts_with('>')
        || trimmed.starts_with("-----Original Message-----")
    {
        "quoted_or_forwarded"
    } else if trimmed.starts_with("-- ")
        || trimmed.to_ascii_lowercase().starts_with("sent from my ")
    {
        "signature_like"
    } else if is_disclaimer_text(trimmed) {
        "disclaimer_like"
    } else if representation == "subject" {
        "current_message_subject"
    } else if representation == "html_text" {
        "html_text_static_visibility_indeterminate"
    } else {
        "current_message_text"
    }
}

struct ContextualObservationCandidate {
    category: &'static str,
    subtype: &'static str,
    request_classification: &'static str,
    matched_text: Option<String>,
    matched_range: Option<std::ops::Range<usize>>,
    supporting_pattern_ids: Vec<String>,
}

fn classify_contextual_segment(text: &str, segment: &TextSegment, out: &mut ContentExamination) {
    if out.contextual_observations.len() >= MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE {
        out.contextual_analysis_incomplete = true;
        return;
    }
    let p = &*CONTEXT_PATTERNS;
    let financial_context = p.financial_context.is_match(text);
    let mut kinds = Vec::<ContextualObservationCandidate>::new();
    if segment.context_classification == "disclaimer_like" && is_disclaimer_text(text) {
        kinds.push(ContextualObservationCandidate {
            category: "message_context",
            subtype: "confidentiality_disclaimer",
            request_classification: "descriptive_notice",
            matched_text: Some(text.to_owned()),
            matched_range: Some(0..text.len()),
            supporting_pattern_ids: vec!["common_confidentiality_notice_boundary".into()],
        });
    }
    let mut push_matches = |category: &'static str,
                            subtype: &'static str,
                            classification: &'static str,
                            pattern: &Regex,
                            supporting_id: &'static str| {
        for found in pattern.find_iter(text).take(128) {
            kinds.push(ContextualObservationCandidate {
                category,
                subtype,
                request_classification: classification,
                matched_text: Some(found.as_str().into()),
                matched_range: Some(found.start()..found.end()),
                supporting_pattern_ids: vec![supporting_id.into()],
            });
        }
    };

    let request_is_negated = p.payment_request_negation.is_match(text);
    let financial_request = p.payment_action.is_match(text) && !request_is_negated;
    if financial_context && request_is_negated {
        push_matches(
            "financial",
            "payment_request_prohibition",
            "warning_or_prohibition",
            &p.payment_request_negation,
            "payment_action_negated",
        );
    } else if financial_context {
        push_matches(
            "financial",
            "payment_request",
            "direct_or_conditional_request",
            &p.payment_action,
            "payment_action",
        );
    }
    drop(push_matches);

    for found in p.payment_change.find_iter(text).take(128) {
        let negated = p
            .payment_change_negation
            .find_iter(text)
            .any(|negative| negative.start() < found.end() && negative.end() > found.start());
        let explicit = !negated
            && p.explicit_change
                .find_iter(text)
                .any(|change| change.start() < found.end() && change.end() > found.start());
        kinds.push(ContextualObservationCandidate {
            category: "financial",
            subtype: if negated {
                "payment_change_prohibition"
            } else {
                "payment_instruction_change"
            },
            request_classification: if negated {
                "warning_or_prohibition"
            } else if explicit {
                "explicit_change_instruction"
            } else {
                "reported_change_statement"
            },
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec![
                if negated {
                    "payment_change_negated"
                } else if explicit {
                    "explicit_change"
                } else {
                    "change_reported"
                }
                .into(),
            ],
        });
    }

    if financial_request || financial_context {
        for found in p.invoice_reference.find_iter(text).take(128) {
            kinds.push(ContextualObservationCandidate {
                category: "financial",
                subtype: "invoice_reference",
                request_classification: "descriptive_reference",
                matched_text: Some(found.as_str().into()),
                matched_range: Some(found.start()..found.end()),
                supporting_pattern_ids: vec!["invoice_like_reference_not_verified".into()],
            });
        }
    }

    if financial_request {
        for captures in p.payment_destination.captures_iter(text).take(128) {
            let Some(found) = captures.get(1) else {
                continue;
            };
            let value = trim_destination_context(found.as_str());
            if matches!(
                value.to_ascii_lowercase().as_str(),
                "invoice" | "payment" | "account" | "details" | "today"
            ) || value.to_ascii_uppercase().starts_with("INV-")
            {
                continue;
            }
            let end = found.start() + value.len();
            kinds.push(ContextualObservationCandidate {
                category: "financial",
                subtype: "payment_destination_reference",
                request_classification: "reported_destination_not_verified",
                matched_text: Some(value.into()),
                matched_range: Some(found.start()..end),
                supporting_pattern_ids: vec!["payment_destination_candidate".into()],
            });
        }
    }

    for found in p
        .money_amount
        .find_iter(text)
        .take(if financial_request { 128 } else { 0 })
    {
        kinds.push(ContextualObservationCandidate {
            category: "financial",
            subtype: "currency_amount",
            request_classification: "reported_amount_not_validated",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["amount_not_validated".into()],
        });
    }

    let warnings: Vec<_> = p.credential_warning.find_iter(text).take(128).collect();
    for found in &warnings {
        kinds.push(ContextualObservationCandidate {
            category: "credential",
            subtype: "credential_security_warning",
            request_classification: "warning_or_prohibition",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["credential_warning".into()],
        });
    }
    for found in p.credential_request.find_iter(text).take(128) {
        if warnings
            .iter()
            .any(|warning| warning.start() <= found.start() && warning.end() >= found.end())
        {
            continue;
        }
        kinds.push(ContextualObservationCandidate {
            category: "credential",
            subtype: "credential_submission_request",
            request_classification: "explicit_request",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["credential_disclosure_or_entry_request".into()],
        });
    }

    for found in p.urgency.find_iter(text).take(128) {
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "urgency_or_time_pressure",
            request_classification: if financial_request {
                "request_with_time_pressure"
            } else {
                "descriptive_time_pressure"
            },
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["time_pressure_observed".into()],
        });
    }
    for found in p.verification_avoidance.find_iter(text).take(128) {
        if !p.verification_target.is_match(text) {
            continue;
        }
        let mut ids = vec!["verification_targeted".into()];
        if p.verification_payment_context.is_match(text) {
            ids.push("verification_payment_context".into());
        }
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "verification_avoidance",
            request_classification: "explicit_instruction_to_avoid_verification",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: ids,
        });
    }
    for found in p.secrecy.find_iter(text).take(128) {
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "secrecy_request",
            request_classification: "explicit_secrecy_instruction",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["secrecy_instruction".into()],
        });
    }
    for found in p.authority.find_iter(text).take(128) {
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "claimed_authority",
            request_classification: "unverified_role_claim",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["authority_claim_unverified".into()],
        });
    }
    for found in p.conditional_consequence.find_iter(text).take(128) {
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "conditional_consequence",
            request_classification: "reported_conditional_consequence",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["consequence_unverified".into()],
        });
    }
    for found in p.alternative_channel.find_iter(text).take(128) {
        kinds.push(ContextualObservationCandidate {
            category: "social_engineering",
            subtype: "alternative_contact_channel",
            request_classification: "reported_alternative_channel",
            matched_text: Some(found.as_str().into()),
            matched_range: Some(found.start()..found.end()),
            supporting_pattern_ids: vec!["channel_not_verified".into()],
        });
    }

    if segment.context_classification == "quoted_or_forwarded" {
        for kind in &mut kinds {
            kind.request_classification = "quoted_or_forwarded_content";
        }
    }
    if kinds.is_empty() {
        return;
    }
    out.text_segments.push(segment.clone());
    for kind in kinds {
        if out.contextual_observations.len() >= MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE {
            out.contextual_analysis_incomplete = true;
            break;
        }
        let occurrence = out
            .contextual_observations
            .iter()
            .filter(|item| {
                item.evidence_id == segment.evidence_id
                    && item.message_id == segment.message_id
                    && item.mime_part_id == segment.mime_part_id
                    && item.subtype == kind.subtype
            })
            .count()
            + 1;
        let id = format!("{}:{}:{}", segment.id, kind.subtype, occurrence);
        let matched_start = kind
            .matched_range
            .as_ref()
            .map(|range| segment.start_utf8_byte + range.start);
        let matched_end = kind
            .matched_range
            .as_ref()
            .map(|range| segment.start_utf8_byte + range.end);
        out.contextual_observations.push(ContextualObservation {
            id, evidence_id: segment.evidence_id.clone(), message_id: segment.message_id.clone(),
            mime_part_id: segment.mime_part_id.clone(), representation_id: segment.representation_id.clone(),
            text_segment_id: Some(segment.id.clone()), paragraph_id: format!("{}:p{}", segment.representation_id, segment.paragraph),
            category: kind.category.into(), subtype: kind.subtype.into(), original_excerpt: segment.text.clone(),
            excerpt_truncated: segment.truncated, matched_text: kind.matched_text, occurrence,
            request_classification: kind.request_classification.into(), context_classification: segment.context_classification.clone(),
            source_range_start_utf8_byte: Some(segment.start_utf8_byte), source_range_end_utf8_byte: Some(segment.end_utf8_byte),
            matched_range_start_utf8_byte: matched_start, matched_range_end_utf8_byte: matched_end,
            offset_unit: Some(segment.offset_unit.clone()), supporting_pattern_ids: kind.supporting_pattern_ids,
            source_reference_precision: if segment.representation_id.contains(":derived_html_") {
                "exact derived HTML excerpt and match ranges; supporting HTML MIME part; original HTML mapping unavailable".into()
            } else {
                "exact decoded UTF-8 excerpt and match ranges; supporting MIME/header reference for original evidence".into()
            },
            original_supporting_ranges: Vec::new(), matched_original_supporting_ranges: Vec::new(),
            source_reference: segment.source_reference.clone(),
            limitation: "Deterministic English pattern and local context rule only. Range is UTF-8 bytes in the named decoded or derived representation, not original MIME evidence bytes.".into(),
        });
    }
}

fn build_contextual_relationships(out: &mut ContentExamination) {
    let mut relationships = Vec::new();
    let financial: Vec<_> = out
        .contextual_observations
        .iter()
        .filter(|item| {
            item.subtype == "payment_request"
                && item.context_classification != "quoted_or_forwarded"
        })
        .collect();
    let verification: Vec<_> = out
        .contextual_observations
        .iter()
        .filter(|item| {
            item.subtype == "verification_avoidance"
                && item.context_classification != "quoted_or_forwarded"
                && item
                    .supporting_pattern_ids
                    .iter()
                    .any(|id| id == "verification_targeted")
        })
        .collect();
    let has_subject_payment_change = out.contextual_observations.iter().any(|item| {
        item.subtype == "payment_instruction_change"
            && item.context_classification == "current_message_subject"
    });
    let mut relationship_checks = 0usize;
    'payment_verification: for request in &financial {
        for avoidance in &verification {
            relationship_checks += 1;
            if relationship_checks > 16_384 {
                out.contextual_analysis_incomplete = true;
                break 'payment_verification;
            }
            let explicitly_related = request.text_segment_id == avoidance.text_segment_id
                || has_subject_payment_change
                || avoidance
                    .supporting_pattern_ids
                    .iter()
                    .any(|id| id == "verification_payment_context");
            if explicitly_related
                && request.mime_part_id == avoidance.mime_part_id
                && request.paragraph_id == avoidance.paragraph_id
            {
                relationships.push(ContextualRelationship {
                    id: format!("ctx-rel:{}:{}:payment_verification", request.id, avoidance.id), evidence_id: request.evidence_id.clone(), message_id: request.message_id.clone(),
                    from_observation_id: request.id.clone(), to_observation_id: avoidance.id.clone(), relationship_type: "financial_request_with_verification_avoidance_same_paragraph".into(), confidence: "moderate".into(),
                    related_observation_ids: vec![request.id.clone(), avoidance.id.clone()],
                    source_references: vec![request.source_reference.clone(), avoidance.source_reference.clone()],
                    limitation: "Same MIME paragraph plus an explicit verification-targeted instruction; paragraph association does not establish shared intent.".into(),
                });
                if relationships.len() >= 512 {
                    out.contextual_analysis_incomplete = true;
                    break 'payment_verification;
                }
            }
        }
    }
    let changes: Vec<_> = out
        .contextual_observations
        .iter()
        .filter(|item| {
            item.subtype == "payment_instruction_change"
                && item.context_classification != "quoted_or_forwarded"
        })
        .collect();
    let destinations: Vec<_> = out
        .contextual_observations
        .iter()
        .filter(|item| item.subtype == "payment_destination_reference")
        .collect();
    'payment_change: for change in &changes {
        for request in &financial {
            relationship_checks += 1;
            if relationship_checks > 16_384 {
                out.contextual_analysis_incomplete = true;
                break 'payment_change;
            }
            let subject_change = change.context_classification == "current_message_subject";
            let associated = if subject_change {
                change.message_id == request.message_id
            } else {
                change.mime_part_id == request.mime_part_id
                    && change.paragraph_id == request.paragraph_id
                    && change.request_classification == "explicit_change_instruction"
            };
            if !associated {
                continue;
            }
            let mut destination_match = None;
            for destination in &destinations {
                relationship_checks += 1;
                if relationship_checks > 16_384 {
                    out.contextual_analysis_incomplete = true;
                    break 'payment_change;
                }
                if destination.message_id == request.message_id
                    && destination.mime_part_id == request.mime_part_id
                    && (subject_change || destination.paragraph_id == request.paragraph_id)
                {
                    destination_match = Some(*destination);
                    break;
                }
            }
            if let Some(destination) = destination_match {
                let relation_type = if subject_change {
                    "subject_reported_payment_change_with_body_request_and_destination"
                } else {
                    "body_payment_change_request_with_destination"
                };
                relationships.push(ContextualRelationship {
                    id: format!("ctx-rel:{}:{}:{}:payment_change", change.id, request.id, destination.id), evidence_id: change.evidence_id.clone(), message_id: change.message_id.clone(),
                    from_observation_id: change.id.clone(), to_observation_id: request.id.clone(), relationship_type: relation_type.into(), confidence: "moderate".into(),
                    related_observation_ids: vec![change.id.clone(), request.id.clone(), destination.id.clone()],
                    source_references: vec![change.source_reference.clone(), request.source_reference.clone(), destination.source_reference.clone()],
                    limitation: if subject_change {"Associates a subject change statement with a body payment request and destination in the same message; prior authorised instructions are not available."} else {"Associates an explicit payment-change request, payment action and destination in one MIME paragraph; prior authorised instructions are not available."}.into(),
                });
                if relationships.len() >= 512 {
                    out.contextual_analysis_incomplete = true;
                    break 'payment_change;
                }
            }
        }
    }
    relationships.sort_by(|a, b| a.id.cmp(&b.id));
    relationships.dedup_by(|a, b| a.id == b.id);
    if relationships.len() > 512 {
        relationships.truncate(512);
        out.contextual_analysis_incomplete = true;
    }
    out.contextual_relationships = relationships;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::Investigation;

    #[test]
    fn decodes_plain_text_and_extracts_urls_offline() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPay invoice at https://billing.example.test/a=3Fb=3D1\r\n".to_vec();
        let inv = Investigation::examine("case", "plain-content", "mail.eml", bytes).unwrap();
        let result = examine(&inv, "message-0");
        assert_eq!(result.body_representations.len(), 1);
        assert!(
            result.body_representations[0]
                .text
                .as_deref()
                .unwrap()
                .contains("https://billing.example.test/a?b=1")
        );
        let url = result
            .urls
            .iter()
            .find(|u| {
                u.host.as_deref() == Some("billing.example.test") && u.context == "plain_text"
            })
            .unwrap();
        assert_eq!(
            url.representation_id.as_deref(),
            Some(result.body_representations[0].representation_id.as_str())
        );
        let host_range = url.component_source_ranges_utf8_bytes.get("host").unwrap();
        assert_eq!(
            &result.body_representations[0].text.as_deref().unwrap()[host_range.clone()],
            "billing.example.test"
        );
        let range = url.decoded_range_utf8_bytes.clone().unwrap();
        assert_eq!(
            &result.body_representations[0].text.as_ref().unwrap()[range],
            url.original_value
        );
        assert!(!url.original_supporting_ranges.is_empty());
        assert!(
            url.original_supporting_ranges
                .iter()
                .all(|range| range.start < range.end)
        );
    }

    #[test]
    fn repeated_plain_urls_keep_distinct_decoded_and_encoded_occurrences() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhttps://same.example.test/a and https://same.example.test/a\r\n".to_vec();
        let inv = Investigation::examine("case", "repeated", "mail.eml", bytes).unwrap();
        let report = examine(&inv, "message-0");
        let matches: Vec<_> = report
            .urls
            .iter()
            .filter(|url| url.original_value == "https://same.example.test/a")
            .collect();
        assert_eq!(
            matches.len(),
            2,
            "body reps: {:?}",
            report
                .body_representations
                .iter()
                .map(|body| (&body.message_id, &body.text))
                .collect::<Vec<_>>()
        );
        assert_ne!(
            matches[0].decoded_range_utf8_bytes,
            matches[1].decoded_range_utf8_bytes
        );
        assert_ne!(
            matches[0].original_supporting_ranges,
            matches[1].original_supporting_ranges
        );
    }

    #[test]
    fn absolute_plain_url_components_have_validated_occurrence_ranges() {
        let raw = "https://user@billing.example.test:8443/a?x=1#part";
        let spans = url_component_ranges(raw);
        for (name, range) in &spans {
            assert!(range.start < range.end, "{name}");
            assert!(range.end <= raw.len(), "{name}");
        }
        assert_eq!(&raw[spans["scheme"].clone()], "https");
        assert_eq!(&raw[spans["userinfo"].clone()], "user");
        assert_eq!(&raw[spans["host"].clone()], "billing.example.test");
        assert_eq!(&raw[spans["port"].clone()], "8443");
        assert_eq!(&raw[spans["path"].clone()], "/a");
        assert_eq!(&raw[spans["query"].clone()], "x=1");
        assert_eq!(&raw[spans["fragment"].clone()], "part");
        assert!(url_component_ranges("../relative").is_empty());
    }

    #[test]
    fn extracts_static_html_links_forms_resources_and_never_runs_content() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<a href=\"https://login.attacker.test/auth\">https://accounts.example.test</a><img src='https://img.example.test/pixel' srcset='https://img.example.test/a 1x, https://img.example.test/b 2x'><form action=\"https://post.example.test\"><input type=password></form><script>window.location='https://evil.test'</script>".to_vec();
        let inv = Investigation::examine("case", "html-content", "mail.eml", bytes).unwrap();
        let result = examine(&inv, "message-0");
        assert_eq!(result.hyperlinks.len(), 1);
        assert_eq!(
            result.hyperlinks[0].comparison,
            "displayed_host_differs_from_destination"
        );
        let html_body = result
            .body_representations
            .iter()
            .find(|body| body.representation == "html")
            .unwrap();
        let href_range = result.hyperlinks[0]
            .href_range_utf8_bytes
            .clone()
            .expect("exact href attribute range");
        assert_eq!(
            &html_body.text.as_deref().unwrap()[href_range],
            "https://login.attacker.test/auth"
        );
        let image = result
            .urls
            .iter()
            .find(|url| url.context == "html_image_src")
            .unwrap();
        let image_range = image
            .decoded_range_utf8_bytes
            .clone()
            .expect("exact src attribute value range");
        assert_eq!(
            &html_body.text.as_deref().unwrap()[image_range],
            "https://img.example.test/pixel"
        );
        assert!(result.urls.iter().any(|u| u.context == "html_image_src"));
        let srcset_candidate = result
            .urls
            .iter()
            .find(|url| url.context == "html_image_srcset")
            .unwrap();
        assert!(
            srcset_candidate
                .source_reference_precision
                .contains("individual candidate range unavailable")
        );
        assert!(
            srcset_candidate
                .limitation
                .contains("individual candidate location within srcset is unavailable")
        );
        assert!(result.urls.iter().any(|u| u.context == "html_form_action"));
        assert!(
            result
                .observations
                .iter()
                .any(|o| o.observation_type == "password_input_field")
        );
        assert!(
            result
                .observations
                .iter()
                .any(|o| o.observation_type == "active_content_declaration")
        );
        let report = inv.analyse();
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "EF-0009")
            .unwrap();
        let href_support = finding
            .supporting_artefacts
            .iter()
            .find(|item| item.artefact_type == "hyperlink_href_attribute")
            .unwrap();
        let href_start = href_support.source_range_start_utf8_byte.unwrap();
        let href_end = href_support.source_range_end_utf8_byte.unwrap();
        assert_eq!(
            &html_body.text.as_deref().unwrap()[href_start..href_end],
            "https://login.attacker.test/auth"
        );
        assert_eq!(finding.source_references.len(), 1);
        assert!(finding.observation.contains("accounts.example.test"));
        assert!(result.forms[0].password_input_present);
        assert!(result.contextual_observations.iter().any(|item| {
            item.subtype == "password_input_form_structure"
                && item.request_classification == "static_form_structure_not_submission_evidence"
        }));
        assert!(
            result
                .resources
                .iter()
                .any(|resource| resource.resource_type == "image")
        );
    }

    #[test]
    fn supported_contextual_excerpts_slice_their_named_representation() {
        let body = "Please pay invoice INV-88 to ACCT-7788 today.\n\n-- \nWe will never ask for your password.\n";
        let bytes = format!(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}"
        )
        .into_bytes();
        let report = Investigation::examine("case", "excerpt-scope", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let segment_by_id: std::collections::HashMap<_, _> = report
            .text_segments
            .iter()
            .map(|segment| (segment.id.as_str(), segment))
            .collect();
        let bodies: std::collections::HashMap<_, _> = report
            .body_representations
            .iter()
            .filter_map(|rep| {
                rep.text
                    .as_deref()
                    .map(|text| (rep.representation_id.as_str(), text))
            })
            .collect();
        for observation in &report.contextual_observations {
            if let (Some(segment_id), Some(start), Some(end)) = (
                &observation.text_segment_id,
                observation.source_range_start_utf8_byte,
                observation.source_range_end_utf8_byte,
            ) {
                let segment = segment_by_id[segment_id.as_str()];
                let text = bodies[segment.representation_id.as_str()];
                assert_eq!(&text[start..end], segment.text);
                assert!(observation.original_excerpt.contains(&segment.text));
            }
        }
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_security_warning"
                    && item.context_classification == "signature_like")
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0011")
        );
    }

    #[test]
    fn html_contextual_excerpts_have_a_named_derived_representation() {
        let bytes = b"From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Please pay invoice INV-7788 to TRAINING-7788 today.</p><p>Do not call the usual accounts contact.</p>".to_vec();
        let report = Investigation::examine("case", "html-context", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let observation = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "payment_request")
            .unwrap();
        let derived = report
            .body_representations
            .iter()
            .find(|body| body.representation_id == observation.representation_id)
            .expect("the referenced derived representation is exposed by the backend");
        let (start, end) = (
            observation.source_range_start_utf8_byte.unwrap(),
            observation.source_range_end_utf8_byte.unwrap(),
        );
        assert_eq!(observation.mime_part_id, derived.mime_part_id);
        assert_eq!(derived.representation, "derived_html_current_text");
        assert!(derived.derived_from_representation_id.is_some());
        assert_eq!(
            &derived.text.as_deref().unwrap()[start..end],
            observation.original_excerpt
        );
        assert!(observation.source_reference_precision.contains("derived"));
        assert!(observation.original_supporting_ranges.is_empty());
    }

    #[test]
    fn repeated_invoice_and_destination_references_keep_distinct_occurrence_ranges() {
        let body = "Please pay invoice INV-2027-101 to TRAINING-1101 and invoice INV-2027-102 to TRAINING-1102 today.";
        let bytes = format!(
            "From: finance@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes();
        let report = Investigation::examine("case", "repeated-financial", "mail.eml", bytes)
            .unwrap()
            .analyse();
        for (kind, expected) in [
            ("invoice_reference", vec!["INV-2027-101", "INV-2027-102"]),
            (
                "payment_destination_reference",
                vec!["TRAINING-1101", "TRAINING-1102"],
            ),
        ] {
            let matches: Vec<_> = report
                .contextual_observations
                .iter()
                .filter(|item| item.subtype == kind)
                .collect();
            assert_eq!(matches.len(), expected.len(), "{kind}");
            for (item, expected_value) in matches.iter().zip(expected) {
                assert_eq!(item.matched_text.as_deref(), Some(expected_value));
                let (matched_start, matched_end) = (
                    item.matched_range_start_utf8_byte.unwrap(),
                    item.matched_range_end_utf8_byte.unwrap(),
                );
                let (start, end) = (
                    item.source_range_start_utf8_byte.unwrap(),
                    item.source_range_end_utf8_byte.unwrap(),
                );
                let body_rep = report
                    .body_representations
                    .iter()
                    .find(|body| body.representation_id == item.representation_id)
                    .unwrap();
                assert_eq!(
                    &body_rep.text.as_deref().unwrap()[start..end],
                    item.original_excerpt
                );
                assert!(item.original_excerpt.contains(expected_value));
                assert_eq!(
                    &body_rep.text.as_deref().unwrap()[matched_start..matched_end],
                    expected_value
                );
                assert!(!item.matched_original_supporting_ranges.is_empty());
            }
            assert_ne!(matches[0].id, matches[1].id);
        }
    }

    #[test]
    fn repeated_literal_content_observations_keep_exact_body_occurrences() {
        let body = "Please pay today; do not pay twice. Payment is due today.";
        let bytes = format!(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes();
        let original = bytes.clone();
        let report = Investigation::examine("case", "repeated-content", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let matches: Vec<_> = report
            .content_observations
            .iter()
            .filter(|item| {
                item.observation_type == "financial_term"
                    && item.original_value.eq_ignore_ascii_case("pay")
            })
            .collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].occurrence, matches[1].occurrence);
        for item in matches {
            let range = item.decoded_range_utf8_bytes.clone().unwrap();
            let representation = report
                .body_representations
                .iter()
                .find(|body| body.representation_id == item.representation_id.as_deref().unwrap())
                .unwrap();
            assert_eq!(
                &representation.text.as_deref().unwrap()[range],
                item.original_value
            );
            assert!(item.supporting_excerpt.contains(&item.original_value));
            let source: String = item
                .original_supporting_ranges
                .iter()
                .flat_map(|range| original[range.clone()].iter().copied())
                .map(char::from)
                .collect();
            assert_eq!(source, item.original_value);
        }
    }

    #[test]
    fn repeated_email_and_ip_candidates_keep_individual_decoded_ranges() {
        let body = "Contact ops@example.test or ops@example.test; reported hosts 192.0.2.10 and 192.0.2.10; IPv6 2001:db8::1 and 2001:db8::1.";
        let original = format!(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes();
        let report =
            Investigation::examine("case", "repeated-artefacts", "mail.eml", original.clone())
                .unwrap()
                .analyse();
        for (kind, expected) in [
            ("email_address", "ops@example.test"),
            ("ip_address", "192.0.2.10"),
            ("ip_address", "2001:db8::1"),
        ] {
            let matches: Vec<_> = report
                .content_observations
                .iter()
                .filter(|item| item.observation_type == kind && item.original_value == expected)
                .collect();
            assert_eq!(matches.len(), 2, "{kind}");
            let mut ranges = Vec::new();
            for item in matches {
                let range = item.decoded_range_utf8_bytes.clone().unwrap();
                let body = report
                    .body_representations
                    .iter()
                    .find(|body| {
                        body.representation_id == item.representation_id.as_deref().unwrap()
                    })
                    .unwrap();
                assert_eq!(&body.text.as_deref().unwrap()[range.clone()], expected);
                assert_eq!(
                    item.original_supporting_ranges
                        .iter()
                        .map(|r| String::from_utf8(original[r.clone()].to_vec()).unwrap())
                        .collect::<String>(),
                    expected
                );
                ranges.push(range);
            }
            assert_ne!(ranges[0], ranges[1]);
        }
    }

    #[test]
    fn repeated_mbox_body_values_keep_container_absolute_source_ranges() {
        let message = "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\ninvoice INV-2027-333\r\n";
        let raw = format!(
            "From first@example.test Tue Dec 1 12:00:00 2026\n{message}\nFrom second@example.test Tue Dec 1 12:01:00 2026\n{message}"
        );
        let original = raw.as_bytes().to_vec();
        let report = Investigation::examine("case", "mbox-repeat", "mail.mbox", original.clone())
            .unwrap()
            .analyse();
        let matches: Vec<_> = report
            .contextual_observations
            .iter()
            .filter(|item| {
                item.subtype == "invoice_reference"
                    && item.matched_text.as_deref() == Some("INV-2027-333")
            })
            .collect();
        assert_eq!(
            matches.len(),
            2,
            "body reps: {:?}",
            report
                .body_representations
                .iter()
                .map(|body| (&body.message_id, &body.text))
                .collect::<Vec<_>>()
        );
        assert_ne!(matches[0].message_id, matches[1].message_id);
        let mut original_ranges = Vec::new();
        for item in matches {
            let body = report
                .body_representations
                .iter()
                .find(|body| body.representation_id == item.representation_id)
                .unwrap();
            let range = item.matched_range_start_utf8_byte.unwrap()
                ..item.matched_range_end_utf8_byte.unwrap();
            assert_eq!(&body.text.as_deref().unwrap()[range], "INV-2027-333");
            let source = item
                .matched_original_supporting_ranges
                .iter()
                .map(|range| String::from_utf8(original[range.clone()].to_vec()).unwrap())
                .collect::<String>();
            assert_eq!(source, "INV-2027-333");
            original_ranges.push(item.matched_original_supporting_ranges[0].clone());
        }
        assert_ne!(original_ranges[0], original_ranges[1]);
    }

    #[test]
    fn embedded_message_content_keeps_its_own_message_and_original_scope() {
        let raw = b"From: outer@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOuter note.\r\n--x\r\nContent-Type: message/rfc822\r\n\r\nFrom: inner@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease pay invoice INV-2027-444 today.\r\n--x--\r\n".to_vec();
        let original = raw.clone();
        let report = Investigation::examine("case", "embedded-scope", "mail.eml", raw)
            .unwrap()
            .analyse();
        let item = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "invoice_reference")
            .unwrap();
        assert_ne!(
            item.message_id,
            report
                .body_representations
                .iter()
                .find(|body| body.representation == "plain_text")
                .unwrap()
                .message_id
        );
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation_id == item.representation_id)
            .unwrap();
        let range =
            item.matched_range_start_utf8_byte.unwrap()..item.matched_range_end_utf8_byte.unwrap();
        assert_eq!(&body.text.as_deref().unwrap()[range], "INV-2027-444");
        assert!(!item.matched_original_supporting_ranges.is_empty());
        let source = item
            .matched_original_supporting_ranges
            .iter()
            .map(|range| String::from_utf8(original[range.clone()].to_vec()).unwrap())
            .collect::<String>();
        assert_eq!(source, "INV-2027-444");
    }

    #[test]
    fn quoted_html_financial_and_current_verification_text_do_not_combine() {
        let html = "<p>Please transfer invoice INV-2027-200 to TRAINING-200.</p><blockquote>Do not call the usual accounts contact.</blockquote>";
        let bytes =
            format!("From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}")
                .into_bytes();
        let report = Investigation::examine("case", "html-quote-scope", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let quoted = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "verification_avoidance")
            .unwrap();
        assert_eq!(quoted.context_classification, "quoted_or_forwarded");
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation_id == quoted.representation_id)
            .unwrap();
        assert_eq!(
            &body.text.as_deref().unwrap()[quoted.source_range_start_utf8_byte.unwrap()
                ..quoted.source_range_end_utf8_byte.unwrap()],
            quoted.original_excerpt
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0013")
        );
    }

    #[test]
    fn confidentiality_footer_and_security_warning_are_not_secrecy_or_disclosure_requests() {
        let body = "Please review the account notice.\n\nThis email is confidential. If received in error, delete it.\n\n--\nAlice Example, Chief Financial Officer\nWe will never ask for your password.";
        let bytes = format!(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes();
        let report = Investigation::examine("case", "footer-context", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.context_classification == "disclaimer_like")
        );
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.context_classification == "signature_like"
                    && item.subtype == "credential_security_warning")
        );
        assert!(
            !report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "secrecy_request")
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| matches!(finding.rule_id.as_str(), "EF-0011" | "EF-0013"))
        );
    }

    #[test]
    fn quotation_context_inherits_across_sentences_in_a_quoted_paragraph() {
        let body = "> Please pay invoice INV-2027-90 to TRAINING-90. Do not call the usual accounts contact.";
        let bytes = format!(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        )
        .into_bytes();
        let report = Investigation::examine("case", "quoted-paragraph", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(report.contextual_observations.iter().any(|item| {
            item.subtype == "verification_avoidance"
                && item.context_classification == "quoted_or_forwarded"
        }));
        assert!(!report.findings.iter().any(|item| item.rule_id == "EF-0013"));
    }

    #[test]
    fn supported_single_byte_charset_is_decoded_without_claiming_original_byte_identity() {
        let mut bytes =
            b"From: a@example.test\r\nContent-Type: text/plain; charset=windows-1252\r\n\r\nCaf"
                .to_vec();
        bytes.push(0xe9);
        bytes.extend_from_slice(b" invoice INV-777\r\n");
        let report = Investigation::examine("case", "cp1252-body", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation == "plain_text")
            .unwrap();
        assert_eq!(body.decoding_status, "decoded");
        assert!(
            body.text
                .as_deref()
                .unwrap()
                .contains("Café invoice INV-777")
        );
        assert_eq!(
            body.text_range_mapping,
            "not_exact_charset_conversion_mapping"
        );
        let invoice = report
            .contextual_observations
            .iter()
            .find(|item| {
                item.subtype == "invoice_reference"
                    && item.matched_text.as_deref() == Some("INV-777")
            })
            .unwrap();
        let decoded_range = invoice.matched_range_start_utf8_byte.unwrap()
            ..invoice.matched_range_end_utf8_byte.unwrap();
        assert_eq!(&body.text.as_deref().unwrap()[decoded_range], "INV-777");
        assert!(invoice.matched_original_supporting_ranges.is_empty());
        assert!(
            invoice
                .source_reference_precision
                .contains("exact decoded UTF-8")
        );
    }

    #[test]
    fn malformed_transfer_and_invalid_utf8_are_explicit_incomplete_evidence() {
        let malformed = b"From: a@example.test\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nbody=\r\n".to_vec();
        let report = Investigation::examine("case", "bad-transfer", "mail.eml", malformed)
            .unwrap()
            .analyse();
        assert_eq!(report.body_representations[0].decoding_status, "malformed");
        assert!(report.body_representations[0].text.is_none());
        assert!(report.contextual_analysis_incomplete);

        let mut invalid =
            b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n".to_vec();
        invalid.extend_from_slice(b"before \xff after");
        let report = Investigation::examine("case", "bad-utf8", "mail.eml", invalid)
            .unwrap()
            .analyse();
        assert_eq!(
            report.body_representations[0].decoding_status,
            "decoded_with_replacement"
        );
        assert!(
            report.body_representations[0]
                .text
                .as_deref()
                .unwrap()
                .contains('\u{fffd}')
        );
        assert!(
            report.body_representations[0]
                .limitation
                .as_deref()
                .unwrap()
                .contains("replaced")
        );
    }

    #[test]
    fn repeated_html_links_keep_distinct_attribute_ranges_in_their_representation() {
        let html = "<a href='https://same.example.test/a'>https://other.example.test</a><a href='https://same.example.test/a'>https://third.example.test</a>";
        let bytes =
            format!("From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}")
                .into_bytes();
        let report = Investigation::examine("case", "repeat-html", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation == "html")
            .unwrap();
        let hrefs: Vec<_> = report
            .url_observations
            .iter()
            .filter(|url| url.context == "html_href")
            .collect();
        assert_eq!(hrefs.len(), 2);
        let ranges: Vec<_> = hrefs
            .iter()
            .map(|url| url.decoded_range_utf8_bytes.clone().unwrap())
            .collect();
        assert_ne!(ranges[0], ranges[1]);
        for range in &ranges {
            assert_eq!(
                &body.text.as_deref().unwrap()[range.clone()],
                "https://same.example.test/a"
            );
        }
        let domains: Vec<_> = report
            .domain_observations
            .iter()
            .filter(|item| item.observed_host == "same.example.test")
            .collect();
        assert_eq!(domains.len(), 2);
        assert_ne!(domains[0].occurrence, domains[1].occurrence);
        for (domain, range) in domains.iter().zip(&ranges) {
            assert_eq!(
                domain.representation_id.as_deref(),
                Some(body.representation_id.as_str())
            );
            assert_eq!(domain.decoded_range_utf8_bytes.as_ref(), Some(range));
            assert!(
                domain
                    .source_reference_precision
                    .contains("attribute value range")
            );
        }
        assert!(
            hrefs.iter().all(
                |url| url.representation_id.as_deref() == Some(body.representation_id.as_str())
            )
        );
        let labels: Vec<_> = report.hyperlink_observations.iter().collect();
        assert_eq!(labels.len(), 2);
        let derived = report
            .body_representations
            .iter()
            .find(|item| {
                item.representation_id
                    == labels[0].display_text_representation_id.as_deref().unwrap()
            })
            .unwrap();
        let label_ranges: Vec<_> = labels
            .iter()
            .map(|link| link.display_text_range_utf8_bytes.clone().unwrap())
            .collect();
        assert_ne!(label_ranges[0], label_ranges[1]);
        for (link, range) in labels.iter().zip(label_ranges) {
            assert_eq!(
                &derived.text.as_deref().unwrap()[range.clone()],
                link.display_text
            );
            assert_eq!(
                link.representation_id.as_deref(),
                Some(body.representation_id.as_str())
            );
        }
    }

    #[test]
    fn repeated_html_text_urls_keep_distinct_derived_ranges_and_host_observations() {
        let html = "<p>https://same.example.test/a and https://same.example.test/a</p>";
        let raw =
            format!("From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}")
                .into_bytes();
        let report = Investigation::examine("case", "html-text-repeats", "mail.eml", raw)
            .unwrap()
            .analyse();
        let urls: Vec<_> = report
            .url_observations
            .iter()
            .filter(|item| item.context == "html_text_node")
            .collect();
        assert_eq!(urls.len(), 2);
        assert_ne!(
            urls[0].decoded_range_utf8_bytes,
            urls[1].decoded_range_utf8_bytes
        );
        let derived = report
            .body_representations
            .iter()
            .find(|body| body.representation_id == urls[0].representation_id.as_deref().unwrap())
            .unwrap();
        for url in &urls {
            let range = url.decoded_range_utf8_bytes.clone().unwrap();
            assert_eq!(
                &derived.text.as_deref().unwrap()[range],
                "https://same.example.test/a"
            );
            assert!(url.source_reference_precision.contains("derived HTML text"));
        }
        let domains: Vec<_> = report
            .domain_observations
            .iter()
            .filter(|item| item.observed_host == "same.example.test")
            .collect();
        assert_eq!(domains.len(), 2);
        assert_ne!(
            domains[0].decoded_range_utf8_bytes,
            domains[1].decoded_range_utf8_bytes
        );
        for domain in domains {
            let range = domain.decoded_range_utf8_bytes.clone().unwrap();
            assert_eq!(
                &derived.text.as_deref().unwrap()[range],
                "same.example.test"
            );
            assert!(
                domain
                    .source_reference_precision
                    .contains("derived HTML text")
            );
        }
    }

    #[test]
    fn repeated_remote_resources_keep_individual_attribute_provenance() {
        let html = "<img src=\"https://images.example.test/pixel.png\"><img src=\"https://images.example.test/pixel.png\">";
        let original =
            format!("From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}")
                .into_bytes();
        let report =
            Investigation::examine("case", "repeat-resources", "mail.eml", original.clone())
                .unwrap()
                .analyse();
        assert_eq!(report.resource_observations.len(), 2);
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation == "html")
            .unwrap();
        let mut ranges = Vec::new();
        for resource in &report.resource_observations {
            let range = resource.source_range_utf8_bytes.clone().unwrap();
            assert_eq!(
                &body.text.as_deref().unwrap()[range.clone()],
                "https://images.example.test/pixel.png"
            );
            assert_eq!(
                resource.representation_id.as_deref(),
                Some(body.representation_id.as_str())
            );
            assert!(!resource.original_supporting_ranges.is_empty());
            let mapped = resource
                .original_supporting_ranges
                .iter()
                .map(|r| String::from_utf8(original[r.clone()].to_vec()).unwrap())
                .collect::<String>();
            assert_eq!(mapped, "https://images.example.test/pixel.png");
            ranges.push(range);
        }
        assert_ne!(ranges[0], ranges[1]);
    }

    #[test]
    fn html_entity_attribute_preserves_raw_and_parser_decoded_url_values() {
        let html = "<a href=\"https://example.test/x?a=1&amp;b=2\">label</a>";
        let bytes =
            format!("From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}")
                .into_bytes();
        let report = Investigation::examine("case", "entity-attr", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let body = report
            .body_representations
            .iter()
            .find(|body| body.representation == "html")
            .unwrap();
        let link = &report.hyperlink_observations[0];
        assert_eq!(link.original_href, "https://example.test/x?a=1&amp;b=2");
        assert_eq!(link.decoded_href, "https://example.test/x?a=1&b=2");
        let range = link.href_range_utf8_bytes.clone().unwrap();
        assert_eq!(&body.text.as_deref().unwrap()[range], link.original_href);
        let url = report
            .url_observations
            .iter()
            .find(|url| url.context == "html_href")
            .unwrap();
        assert_eq!(url.original_value, link.original_href);
        assert_eq!(
            url.decoded_value.as_deref(),
            Some(link.decoded_href.as_str())
        );
    }

    #[test]
    fn resolves_relative_urls_from_the_first_observed_absolute_base_and_preserves_context() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<base href=\"https://portal.example.co.uk/dir/\"><a href=../pay?x=1>https://portal.example.co.uk/pay</a><img src=\"//cdn.example.net/p.png\"><base href=\"https://ignored.example/\">".to_vec();
        let inv = Investigation::examine("case", "base-content", "mail.eml", bytes).unwrap();
        let result = examine(&inv, "message-0");
        let relative = result
            .urls
            .iter()
            .find(|url| url.original_value == "../pay?x=1")
            .unwrap();
        assert_eq!(relative.relative_classification, "relative_path");
        assert_eq!(
            relative.resolved_destination.as_deref(),
            Some("https://portal.example.co.uk/pay?x=1")
        );
        assert_eq!(
            relative.base_declaration.as_deref(),
            Some("https://portal.example.co.uk/dir/")
        );
        let second_base = result
            .urls
            .iter()
            .filter(|url| url.context == "html_base_href")
            .nth(1)
            .unwrap();
        assert_eq!(second_base.resolution_status, "absolute_parsed");
        let link = &result.hyperlinks[0];
        assert_eq!(link.resolution_status, "resolved_against_observed_base");
        assert_eq!(
            link.registrable_domain_relationship,
            "same_registrable_domain"
        );
        assert_eq!(
            result
                .domains
                .iter()
                .find(|domain| domain.observed_host == "portal.example.co.uk")
                .unwrap()
                .registrable_domain
                .as_deref(),
            Some("example.co.uk")
        );
    }

    #[test]
    fn query_fragment_and_scheme_relative_references_resolve_only_from_observed_base() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n<base href=\"https://example.test/a/b\"><a href=\"?q=1\">query</a><a href=\"#part\">fragment</a><img src=\"//cdn.example.test/i.png\">".to_vec();
        let inv = Investigation::examine("case", "relative-forms", "mail.eml", bytes).unwrap();
        let report = examine(&inv, "message-0");
        let by_value = |value: &str| {
            report
                .urls
                .iter()
                .find(|url| url.original_value == value)
                .unwrap()
        };
        assert_eq!(by_value("?q=1").relative_classification, "query_only");
        assert_eq!(
            by_value("?q=1").resolved_destination.as_deref(),
            Some("https://example.test/a/b?q=1")
        );
        assert_eq!(by_value("#part").relative_classification, "fragment_only");
        assert_eq!(
            by_value("#part").resolved_destination.as_deref(),
            Some("https://example.test/a/b#part")
        );
        assert_eq!(
            by_value("//cdn.example.test/i.png")
                .resolved_destination
                .as_deref(),
            Some("https://cdn.example.test/i.png")
        );
    }

    #[test]
    fn malformed_first_base_does_not_fall_through_to_a_later_base() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n<base href=\"not a valid base\"><base href=\"https://later.example.test/\"><a href=\"/path\">link</a>".to_vec();
        let inv = Investigation::examine("case", "invalid-base", "mail.eml", bytes).unwrap();
        let report = examine(&inv, "message-0");
        let relative = report
            .urls
            .iter()
            .find(|url| url.original_value == "/path")
            .unwrap();
        assert_eq!(relative.relative_classification, "root_relative");
        assert!(relative.resolved_destination.is_none());
        assert_eq!(relative.resolution_status, "unresolved");
    }

    #[test]
    fn hyperlink_rule_does_not_trigger_on_matching_hosts_or_ordinary_labels() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n<a href=\"https://portal.example.test/a\">https://portal.example.test/b</a><a href=\"https://billing.example.test/invoice\">View invoice</a>".to_vec();
        let report = Investigation::examine("case", "safe-links", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0009")
        );
        let evaluation = report
            .evaluations
            .iter()
            .find(|item| item.rule_id == "EF-0009")
            .unwrap();
        assert_eq!(
            evaluation.state,
            crate::analysis::EvaluationState::NotTriggered
        );
    }

    #[test]
    fn unresolved_relative_hyperlink_does_not_establish_a_host_mismatch() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n<a href=\"/redirect\">https://portal.example.test/login</a>".to_vec();
        let report = Investigation::examine("case", "unresolved-link", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0009")
        );
        let evaluation = report
            .evaluations
            .iter()
            .find(|item| item.rule_id == "EF-0009")
            .unwrap();
        assert_eq!(
            evaluation.state,
            crate::analysis::EvaluationState::InsufficientEvidence
        );
    }

    #[test]
    fn non_hostname_user_information_does_not_trigger_ef0010() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain\r\n\r\nhttps://user:secret@example.test/path".to_vec();
        let report = Investigation::examine("case", "ordinary-userinfo", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0010")
        );
        let url = report
            .url_observations
            .iter()
            .find(|url| url.host.as_deref() == Some("example.test"))
            .unwrap();
        assert!(url.username_present);
        assert!(url.password_present);
        assert!(!url.userinfo_hostname_like);
    }

    #[test]
    fn operation_false_invoice_has_supported_financial_and_verification_observations() {
        let bytes =
            include_bytes!("../../../tests/fixtures/operation-false-invoice-highlighting.eml")
                .to_vec();
        let investigation = Investigation::examine(
            "case",
            "operation-false-invoice",
            "invoice.eml",
            bytes.clone(),
        )
        .unwrap();
        let report = investigation.analyse();
        let observations = &report.contextual_observations;
        assert!(
            observations
                .iter()
                .any(|item| item.subtype == "payment_request"
                    && item.original_excerpt.contains("Please pay INV-2026-17"))
        );
        assert!(
            observations
                .iter()
                .any(|item| item.subtype == "invoice_reference"
                    && item.matched_text.as_deref() == Some("INV-2026-17"))
        );
        assert!(
            observations
                .iter()
                .any(|item| item.subtype == "payment_destination_reference"
                    && item.matched_text.as_deref() == Some("TRAINING-0099"))
        );
        assert!(observations.iter().any(|item| {
            item.subtype == "verification_avoidance"
                && item
                    .original_excerpt
                    .contains("Do not call the usual accounts contact")
        }));
        assert!(
            report
                .contextual_relationships
                .iter()
                .any(|item| item.relationship_type
                    == "financial_request_with_verification_avoidance_same_paragraph")
        );
        assert!(report.findings.iter().any(|item| item.rule_id == "EF-0012"));
        assert!(report.findings.iter().any(|item| item.rule_id == "EF-0013"));
        let confirmation = report
            .url_observations
            .iter()
            .find(|url| url.host.as_deref() == Some("supplier-pay.example.net"))
            .unwrap();
        assert!(confirmation.decoded_range_utf8_bytes.is_some());
        assert_eq!(
            confirmation.representation_id.as_deref(),
            report
                .body_representations
                .iter()
                .find(|body| body.mime_part_id == confirmation.mime_part_id)
                .map(|body| body.representation_id.as_str())
        );
        assert!(!confirmation.original_supporting_ranges.is_empty());
        assert!(confirmation.original_supporting_ranges.len() > 1);
        let encoded_contributors = confirmation
            .original_supporting_ranges
            .iter()
            .map(|range| std::str::from_utf8(&bytes[range.clone()]).unwrap())
            .collect::<String>();
        assert_eq!(
            encoded_contributors,
            "https://supplier-pay.example.net/confirm"
        );
        assert!(
            observations
                .iter()
                .all(|item| item.offset_unit.as_deref()
                    == Some("utf8_byte_in_decoded_representation"))
        );
        let payment = observations
            .iter()
            .find(|item| item.subtype == "payment_request")
            .unwrap();
        assert_eq!(
            payment.source_reference_precision,
            "exact decoded UTF-8 range; original encoded contributor ranges separately identified"
        );
        assert_eq!(
            payment.representation_id,
            report
                .body_representations
                .iter()
                .find(|body| body.mime_part_id == payment.mime_part_id)
                .unwrap()
                .representation_id
        );
        assert!(!payment.original_supporting_ranges.is_empty());
        assert!(
            payment
                .original_supporting_ranges
                .iter()
                .all(|range| range.start < range.end && range.end <= investigation.original.len())
        );
    }

    #[test]
    fn explicit_credential_request_triggers_but_security_warnings_do_not() {
        let request =
            include_bytes!("../../../tests/fixtures/task-004d3/credential-request.eml").to_vec();
        let requested =
            Investigation::examine("case", "credential-request", "request.eml", request)
                .unwrap()
                .analyse();
        assert!(
            requested
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_submission_request")
        );
        assert!(
            requested
                .findings
                .iter()
                .any(|item| item.rule_id == "EF-0011")
        );
        let warning =
            include_bytes!("../../../tests/fixtures/task-004d3/credential-warning.eml").to_vec();
        let warned = Investigation::examine("case", "credential-warning", "warning.eml", warning)
            .unwrap()
            .analyse();
        assert!(
            warned
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_security_warning")
        );
        assert!(
            !warned
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_submission_request")
        );
        assert!(!warned.findings.iter().any(|item| item.rule_id == "EF-0011"));
        assert_eq!(
            warned
                .evaluations
                .iter()
                .find(|item| item.rule_id == "EF-0011")
                .unwrap()
                .state,
            crate::analysis::EvaluationState::NotTriggered
        );
    }

    #[test]
    fn independent_payment_example_triggers_context_rule_but_ordinary_receipt_does_not() {
        let bytes =
            include_bytes!("../../../tests/fixtures/task-004d3/payment-verification-avoidance.eml")
                .to_vec();
        let report = Investigation::examine("case", "payment-avoidance", "payment.eml", bytes)
            .unwrap()
            .analyse();
        assert!(report.findings.iter().any(|item| item.rule_id == "EF-0013"));
        let ordinary =
            include_bytes!("../../../tests/fixtures/task-004d3/ordinary-invoice.eml").to_vec();
        let receipt = Investigation::examine("case", "ordinary-invoice", "receipt.eml", ordinary)
            .unwrap()
            .analyse();
        assert!(
            receipt
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "invoice_reference")
        );
        assert!(
            !receipt
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "payment_request")
        );
        assert!(
            !receipt
                .findings
                .iter()
                .any(|item| matches!(item.rule_id.as_str(), "EF-0012" | "EF-0013"))
        );
    }

    #[test]
    fn explicit_body_payment_change_is_supported_independently_of_subject() {
        let bytes =
            include_bytes!("../../../tests/fixtures/task-004d3/payment-change.eml").to_vec();
        let report = Investigation::examine("case", "payment-change", "payment.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            report.contextual_relationships.iter().any(
                |item| item.relationship_type == "body_payment_change_request_with_destination"
            )
        );
        assert!(report.findings.iter().any(|item| item.rule_id == "EF-0012"));
    }

    #[test]
    fn supported_currency_amount_is_preserved_as_a_reported_value() {
        let bytes = b"From: finance@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease transfer USD 1,200 to ACME-TRAINING-9000 for invoice INV-2026-92.\r\n".to_vec();
        let report = Investigation::examine("case", "reported-amount", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let amount = report
            .contextual_observations
            .iter()
            .find(|item| item.subtype == "currency_amount")
            .unwrap();
        assert_eq!(amount.matched_text.as_deref(), Some("USD 1,200"));
        assert_eq!(
            amount.request_classification,
            "reported_amount_not_validated"
        );
        for (evidence_id, destination) in [
            ("reported-iban", "GB82 WEST 1234 5698 7654 32"),
            ("reported-mobile", "+233 20 123 4567"),
        ] {
            let text = format!(
                "From: finance@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease transfer GHS 50 to {destination} for invoice INV-2026-92.\r\n"
            );
            let parsed = Investigation::examine("case", evidence_id, "mail.eml", text.into_bytes())
                .unwrap()
                .analyse();
            assert!(
                parsed.contextual_observations.iter().any(|item| {
                    item.subtype == "payment_destination_reference"
                        && item.matched_text.as_deref() == Some(destination)
                }),
                "destination not extracted: {destination:?}; observations: {:?}",
                parsed
                    .contextual_observations
                    .iter()
                    .map(|item| (&item.subtype, &item.matched_text))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn negated_payment_instructions_do_not_trigger_change_or_verification_findings() {
        let bytes = b"From: security@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDo not pay invoice INV-2026-93 to ACME-TRAINING-9930. Do not use the new bank details. Do not call the accounts contact.\r\n".to_vec();
        let report = Investigation::examine("case", "negated-payment", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "payment_request_prohibition")
        );
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "payment_change_prohibition")
        );
        assert!(!report.contextual_observations.iter().any(|item| {
            matches!(
                item.subtype.as_str(),
                "payment_request" | "payment_instruction_change" | "payment_destination_reference"
            )
        }));
        assert!(
            !report
                .findings
                .iter()
                .any(|item| matches!(item.rule_id.as_str(), "EF-0012" | "EF-0013"))
        );
    }

    #[test]
    fn unrelated_paragraphs_and_quoted_requests_do_not_form_financial_combinations() {
        let bytes = b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease pay invoice INV-2026-10 to TRAINING-1200.\r\nDo not call the usual accounts contact.\r\n\r\n> Please pay invoice INV-2026-11 to TRAINING-1201.\r\n".to_vec();
        let report = Investigation::examine("case", "separated-context", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            !report
                .contextual_relationships
                .iter()
                .any(|item| item.relationship_type
                    == "financial_request_with_verification_avoidance_same_paragraph")
        );
        assert!(!report.findings.iter().any(|item| item.rule_id == "EF-0013"));
        assert!(report.contextual_observations.iter().any(|item| {
            item.subtype == "payment_request"
                && item.context_classification == "quoted_or_forwarded"
        }));
    }

    #[test]
    fn forwarded_sections_are_retained_as_historical_context_and_do_not_trigger_change_rules() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlease review the attached document.\r\n\r\nBegin forwarded message:\r\nFrom: supplier@example.test\r\nSubject: Payment update\r\n\r\nPlease pay invoice INV-2026-44 to TRAINING-2200. Do not call the usual accounts contact.\r\n".to_vec();
        let report = Investigation::examine("case", "forwarded-section", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "payment_request"
                    && item.context_classification == "quoted_or_forwarded")
        );
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "verification_avoidance"
                    && item.context_classification == "quoted_or_forwarded")
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0013")
        );
    }

    #[test]
    fn credential_prohibitions_and_awareness_warnings_do_not_trigger_disclosure_rule() {
        let bytes = b"From: security@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nNever share your password. Do not disclose your OTP. We will never ask for your password.\r\n".to_vec();
        let report = Investigation::examine("case", "credential-warning-inline", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(!report.findings.iter().any(|item| item.rule_id == "EF-0011"));
        assert!(
            !report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_submission_request")
        );
        assert!(
            report
                .contextual_observations
                .iter()
                .any(|item| item.subtype == "credential_security_warning")
        );
    }

    #[test]
    fn contextual_segment_limit_marks_examination_incomplete() {
        let mut bytes =
            b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n".to_vec();
        for _ in 0..2_100 {
            bytes.extend_from_slice(b"Send your password. ");
        }
        let report = Investigation::examine("case", "bounded-context", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(report.contextual_analysis_incomplete);
        assert!(report.text_segments.len() <= MAX_TEXT_SEGMENTS_PER_REPRESENTATION);
        assert!(report.contextual_observations.len() <= MAX_CONTEXTUAL_OBSERVATIONS_PER_MESSAGE);
        assert!(
            report
                .evaluations
                .iter()
                .find(|item| item.rule_id == "EF-0011")
                .is_some_and(|item| item.state == crate::analysis::EvaluationState::Triggered)
        );
    }

    #[test]
    fn identifies_hostname_like_user_information_without_reproducing_it_in_findings() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nReview https://accounts.example.test@signin.attacker.test/login".to_vec();
        let inv = Investigation::examine("case", "userinfo-content", "mail.eml", bytes).unwrap();
        let report = inv.analyse();
        let url = report
            .url_observations
            .iter()
            .find(|url| url.userinfo_hostname_like)
            .unwrap();
        assert_eq!(url.host.as_deref(), Some("signin.attacker.test"));
        assert!(url.username_present);
        assert!(!url.password_present);
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "EF-0010")
            .unwrap();
        assert!(
            finding
                .observation
                .contains("hostname-like user information")
        );
        assert!(!finding.observation.contains("accounts.example.test"));
    }

    #[test]
    fn unresolved_relative_and_scheme_relative_urls_are_not_given_invented_hosts() {
        let bytes=b"From: a@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<a href=\"/reset\">Reset</a><img src=\"//images.example.test/pixel\"><a href=\"javascript:alert(1)\">Run</a>".to_vec();
        let inv = Investigation::examine("case", "relative-content", "mail.eml", bytes).unwrap();
        let result = examine(&inv, "message-0");
        let root = result
            .urls
            .iter()
            .find(|url| url.original_value == "/reset")
            .unwrap();
        assert_eq!(root.relative_classification, "root_relative");
        assert!(root.host.is_none());
        assert!(root.resolved_destination.is_none());
        let scheme_relative = result
            .urls
            .iter()
            .find(|url| url.original_value.starts_with("//images"))
            .unwrap();
        assert_eq!(scheme_relative.relative_classification, "scheme_relative");
        assert!(scheme_relative.host.is_none());
        let js = result
            .urls
            .iter()
            .find(|url| url.scheme.as_deref() == Some("javascript"))
            .unwrap();
        assert_eq!(js.relative_classification, "absolute");
        assert!(result.html_status[0].complete);
    }
}
