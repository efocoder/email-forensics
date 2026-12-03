//! Read models for an immutable acquisition. All offsets come from the formatter.
use crate::{
    AttachmentInfo, EvidenceFormat, FormatError, MimeDelimiter, MimePart, Observation,
    detect_evidence_format,
    evidence::{EvidenceIndex, EvidenceReference},
    format_email,
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Serialize)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
    pub message_header: bool,
    pub reference: EvidenceReference,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutingHop {
    pub id: String,
    pub message_id: String,
    pub header_position: usize,
    pub occurrence: usize,
    pub value: String,
    pub from: Option<String>,
    pub by: Option<String>,
    pub reported_ip: Option<String>,
    pub reported_by_ip: Option<String>,
    pub reported_ips: Vec<String>,
    pub reported_by_ips: Vec<String>,
    pub reported_ip_classification: Option<crate::routing_temporal::IpClassification>,
    pub reported_by_ip_classification: Option<crate::routing_temporal::IpClassification>,
    pub ip_attribution: String,
    pub by_ip_attribution: String,
    pub parse_status: String,
    pub via: Option<String>,
    pub protocol: Option<String>,
    pub queue_id: Option<String>,
    pub recipient: Option<String>,
    pub original_timestamp: Option<String>,
    pub reference: EvidenceReference,
}
impl HeaderField {
    pub fn authentication(&self) -> bool {
        self.message_header
            && matches!(
                self.name.to_ascii_lowercase().as_str(),
                "authentication-results"
                    | "authentication-results-original"
                    | "received-spf"
                    | "dkim-signature"
                    | "arc-authentication-results"
                    | "arc-message-signature"
                    | "arc-seal"
            )
    }
    pub fn routing(&self) -> bool {
        self.message_header && self.name.eq_ignore_ascii_case("received")
    }
    pub fn relevant(&self) -> bool {
        self.authentication()
            || self.routing()
            || self.message_header
                && matches!(
                    self.name.to_ascii_lowercase().as_str(),
                    "from"
                        | "sender"
                        | "reply-to"
                        | "return-path"
                        | "to"
                        | "cc"
                        | "date"
                        | "subject"
                        | "message-id"
                )
    }
}

#[derive(Serialize)]
pub struct Attachment {
    #[serde(flatten)]
    pub info: AttachmentInfo,
    pub reference: EvidenceReference,
}

#[derive(Clone, Serialize)]
pub struct Metadata {
    pub id: String,
    pub name: String,
    pub sha256: String,
    pub md5: String,
    pub size: usize,
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub date: Option<String>,
    pub message_count: usize,
    pub format: EvidenceFormat,
}

pub struct Investigation {
    pub metadata: Metadata,
    pub original: Vec<u8>,
    pub structured: String,
    pub headers: Vec<HeaderField>,
    pub parts: Vec<MimePart>,
    pub delimiters: Vec<MimeDelimiter>,
    pub attachments: Vec<Attachment>,
    pub references: BTreeMap<String, EvidenceReference>,
    pub(crate) parser_observations: Vec<Observation>,
}

impl Investigation {
    pub fn examine(case: &str, id: &str, name: &str, source: Vec<u8>) -> Result<Self, FormatError> {
        let parsed = format_email(&source)?;
        if parsed.source_maps.is_empty() {
            return Err(FormatError::InvalidFraming);
        }
        let index = EvidenceIndex::from_report(case, id, &source, &parsed)?;
        let artefacts: BTreeMap<_, _> = index
            .references()
            .filter_map(|r| Some((r.context.artefact_id.as_deref()?, r)))
            .collect();
        let parts: BTreeMap<_, _> = parsed.parts.iter().map(|p| (p.start, p)).collect();
        let mut headers = Vec::new();
        for h in parsed.source_maps {
            let part = parts[&h.entity_start];
            headers.push(HeaderField {
                name: h.header,
                value: h.value,
                message_header: part.start == part.message,
                reference: artefacts[format!("header-{}", h.source_start).as_str()].clone(),
            });
        }
        let first = parsed.parts.first().ok_or(FormatError::InvalidFraming)?;
        let first_id = format!("message-{}", first.message);
        let field = |name: &str| {
            headers
                .iter()
                .find(|h| {
                    h.message_header
                        && h.reference.context.message_id.as_ref() == Some(&first_id)
                        && h.name.eq_ignore_ascii_case(name)
                })
                .map(|h| h.value.clone())
        };
        let metadata = Metadata {
            id: id.into(),
            name: name.into(),
            sha256: parsed.source_sha256,
            md5: crate::md5_hex(&source),
            size: source.len(),
            subject: field("subject"),
            sender: field("from"),
            recipient: field("to"),
            date: field("date"),
            message_count: parsed.parts.iter().filter(|p| p.start == p.message).count(),
            format: detect_evidence_format(&source),
        };
        let attachments = parsed
            .attachments
            .into_iter()
            .map(|info| Attachment {
                reference: artefacts[format!("payload-{}", info.source_start).as_str()].clone(),
                info,
            })
            .collect();
        let parser_observations = parsed.observations;
        let references = index
            .references()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        Ok(Self {
            metadata,
            original: source,
            // `structured` is a readable derivative. The exact original bytes remain
            // in `original`; lossy UTF-8 presentation must never be used as evidence.
            structured: String::from_utf8_lossy(&parsed.output).into_owned(),
            parts: parsed.parts,
            delimiters: parsed.delimiters,
            headers,
            attachments,
            parser_observations,
            references,
        })
    }

    /// Conservatively extracts reported Received components while retaining
    /// the exact header occurrence reference. It does not validate the claim.
    pub fn routing(&self) -> Vec<RoutingHop> {
        let headers = self
            .headers
            .iter()
            .filter(|header| header.routing())
            .collect::<Vec<_>>();
        crate::routing_temporal::parse_received_headers(&headers)
    }

    pub fn temporal_observations(
        &self,
        message_id: &str,
    ) -> Vec<crate::routing_temporal::TemporalObservation> {
        crate::routing_temporal::temporal_observations(self, message_id)
    }
}
