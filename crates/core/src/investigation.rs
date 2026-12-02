//! Read models for an immutable acquisition. All offsets come from the formatter.
use crate::{
    AttachmentInfo, FormatError, MimeDelimiter, MimePart,
    evidence::{EvidenceIndex, EvidenceReference},
    format_email, structural_semicolons,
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
pub struct Finding {
    pub title: String,
    pub detail: String,
    pub category: &'static str,
    pub refs: Vec<EvidenceReference>,
}

#[derive(Clone, Serialize)]
pub struct Metadata {
    pub id: String,
    pub name: String,
    pub sha256: String,
    pub size: usize,
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub recipient: Option<String>,
    pub date: Option<String>,
    pub message_count: usize,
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
    observations: Vec<Finding>,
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
            size: source.len(),
            subject: field("subject"),
            sender: field("from"),
            recipient: field("to"),
            date: field("date"),
            message_count: parsed.parts.iter().filter(|p| p.start == p.message).count(),
        };
        let attachments = parsed
            .attachments
            .into_iter()
            .map(|info| Attachment {
                reference: artefacts[format!("payload-{}", info.source_start).as_str()].clone(),
                info,
            })
            .collect();
        let observations = parsed
            .observations
            .into_iter()
            .map(|o| Finding {
                refs: vec![artefacts[format!("{}-{}", o.code, o.source_start).as_str()].clone()],
                title: o.code,
                detail: o.message,
                category: "Structure",
            })
            .collect();
        let references = index
            .references()
            .map(|r| (r.id.clone(), r.clone()))
            .collect();
        Ok(Self {
            metadata,
            original: source,
            structured: String::from_utf8(parsed.output).map_err(|_| FormatError::InvalidUtf8)?,
            parts: parsed.parts,
            delimiters: parsed.delimiters,
            headers,
            attachments,
            observations,
            references,
        })
    }

    pub fn analyse(&self) -> Vec<Finding> {
        let mut findings = self.observations.clone();
        let mut identities = BTreeMap::<&str, (Vec<&HeaderField>, Vec<&HeaderField>)>::new();
        for h in self.headers.iter().filter(|h| h.message_header) {
            if let Some(message) = h.reference.context.message_id.as_deref() {
                let pair = identities.entry(message).or_default();
                if h.name.eq_ignore_ascii_case("from") {
                    pair.0.push(h);
                }
                if h.name.eq_ignore_ascii_case("reply-to") {
                    pair.1.push(h);
                }
            }
            if matches!(
                h.name.to_ascii_lowercase().as_str(),
                "authentication-results" | "authentication-results-original" | "received-spf"
            ) {
                let failures: Vec<_> = structural_semicolons(&h.value)
                    .into_iter()
                    .filter_map(|at| {
                        let clause = h.value[at + 1..].trim_start();
                        let (method, result) = clause.split_once('=')?;
                        let method = method.trim().to_ascii_lowercase();
                        let result = result
                            .trim_start()
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .next()?;
                        (matches!(method.as_str(), "spf" | "dkim" | "dmarc")
                            && result.eq_ignore_ascii_case("fail"))
                        .then_some(method)
                    })
                    .collect();
                if !failures.is_empty() {
                    findings.push(Finding { title:"Reported authentication failure".into(),
                    detail:format!("The receiving header reports failure for {}. These claims have not been independently verified.", failures.join(", ")),
                    category:"Authentication", refs:vec![h.reference.clone()] });
                }
            }
        }
        for (from, replies) in identities.values() {
            if let ([from], [reply]) = (from.as_slice(), replies.as_slice())
                && let (Some(sender), Some(destination)) =
                    (mailbox_domain(&from.value), mailbox_domain(&reply.value))
                && !sender.eq_ignore_ascii_case(destination)
            {
                findings.push(Finding { title:"Reply-To domain mismatch".into(),detail:"The reply destination and claimed sender use different domains. Confirm the destination independently.".into(),category:"Sender Identity",
                    refs:vec![from.reference.clone(),reply.reference.clone()] });
            }
        }
        findings
    }
}

// Deliberately skip complex or multiple mailboxes rather than guessing an identity.
fn mailbox_domain(value: &str) -> Option<&str> {
    if value.contains([',', ';', '(', ')']) {
        return None;
    }
    let value = value.trim();
    let mailbox = if let Some((_, address)) = value.rsplit_once('<') {
        address.strip_suffix('>')?
    } else {
        value
    };
    let (local, domain) = mailbox.split_once('@')?;
    (!local.is_empty()
        && !local.contains(char::is_whitespace)
        && !domain.is_empty()
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    .then_some(domain)
}
