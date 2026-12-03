//! Investigation-scoped, immutable evidence navigation. The caller supplies
//! trusted acquisition IDs. Resolution never accepts paths or URLs.
use crate::{FormatError, FormattedEmail, format_email, sha256_hex};
use serde::Serialize;
use std::{collections::BTreeMap, ops::Range};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum Representation {
    Original,
    Structured,
    Decoded,
    Binary,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Context {
    pub message_id: Option<String>,
    pub parent_mailbox_id: Option<String>,
    pub parent_embedded_message_id: Option<String>,
    pub artefact_id: Option<String>,
    pub attachment_id: Option<String>,
    pub mime_part_id: Option<String>,
    pub header_name: Option<String>,
    /// One-based within the containing entity.
    pub occurrence: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Serialize)]
pub enum Location {
    /// Offsets in the original byte stream. Positions use zero-based Unicode
    /// scalar columns. End offsets and positions are exclusive.
    Exact {
        bytes: Range<usize>,
        start: Position,
        end: Position,
    },
    Logical {
        object: String,
        limitation: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceReference {
    pub id: String,
    pub investigation_id: String,
    pub evidence_id: String,
    pub original_sha256: String,
    pub description: String,
    pub representation: Representation,
    pub context: Context,
    pub location: Location,
    /// Present for a header in the structured examination copy.
    pub structured_bytes: Option<Range<usize>>,
}

pub struct EvidenceIndex<'a> {
    investigation: String,
    evidence: String,
    source: &'a [u8],
    digest: String,
    references: BTreeMap<String, EvidenceReference>,
}

impl<'a> EvidenceIndex<'a> {
    pub fn new(investigation: &str, evidence: &str, source: &'a [u8]) -> Self {
        Self {
            investigation: investigation.into(),
            evidence: evidence.into(),
            source,
            digest: sha256_hex(source),
            references: BTreeMap::new(),
        }
    }

    /// Build references from the same parse that produces the structured view.
    pub fn email(
        investigation: &str,
        evidence: &str,
        source: &'a [u8],
    ) -> Result<Self, FormatError> {
        let report = format_email(source)?;
        Self::from_report(investigation, evidence, source, &report)
    }

    pub(crate) fn from_report(
        investigation: &str,
        evidence: &str,
        source: &'a [u8],
        report: &FormattedEmail,
    ) -> Result<Self, FormatError> {
        let mut index = Self::new(investigation, evidence, source);
        let parts: BTreeMap<_, _> = report.parts.iter().map(|p| (p.start, p)).collect();
        let payloads: BTreeMap<_, _> = report
            .parts
            .iter()
            .filter_map(|p| Some((p.body_start?, p)))
            .collect();
        let context = |part: Option<&crate::MimePart>| Context {
            message_id: part.map(|p| format!("message-{}", p.message)),
            mime_part_id: part.map(|p| format!("part-{}", p.start)),
            ..Context::default()
        };
        let mut counts = BTreeMap::new();
        let mut entries = Vec::new();
        for header in &report.source_maps {
            let count = counts
                .entry((header.entity_start, header.header.to_ascii_lowercase()))
                .or_insert(0);
            *count += 1;
            let context = Context {
                header_name: Some(header.header.clone()),
                occurrence: Some(*count),
                artefact_id: Some(format!("header-{}", header.source_start)),
                ..context(parts.get(&header.entity_start).copied())
            };
            entries.push((
                header.source_start..header.source_end,
                context,
                format!("{} occurrence {}", header.header, count),
                Some(header.output_start..header.output_end),
            ));
        }
        for item in &report.observations {
            let containing_part = report
                .parts
                .iter()
                .filter(|part| part.start <= item.source_start && item.source_end <= part.end)
                .min_by_key(|part| part.end.saturating_sub(part.start));
            entries.push((
                item.source_start..item.source_end,
                Context {
                    artefact_id: Some(format!("{}-{}", item.code, item.source_start)),
                    ..context(containing_part)
                },
                item.message.clone(),
                None,
            ));
        }
        for item in &report.attachments {
            entries.push((
                item.source_start..item.source_end,
                Context {
                    attachment_id: Some(format!("payload-{}", item.source_start)),
                    artefact_id: Some(format!("payload-{}", item.source_start)),
                    ..context(payloads.get(&item.source_start).copied())
                },
                format!(
                    "Encoded payload for {} (decoded SHA-256 {})",
                    item.filename, item.sha256
                ),
                None,
            ));
        }
        // Walk UTF-8 once, even for thousands of references on a long line.
        let mut positions = BTreeMap::new();
        for (range, ..) in &entries {
            positions.insert(range.start, Position { line: 0, column: 0 });
            positions.insert(range.end, Position { line: 0, column: 0 });
        }
        let mut previous = 0;
        let mut pos = Position { line: 0, column: 0 };
        for (offset, target) in &mut positions {
            let segment = source
                .get(previous..*offset)
                .and_then(|b| std::str::from_utf8(b).ok())
                .ok_or(FormatError::InvalidFraming)?;
            for c in segment.chars() {
                if c == '\n' {
                    pos.line += 1;
                    pos.column = 0;
                } else {
                    pos.column += 1;
                }
            }
            *target = pos;
            previous = *offset;
        }
        for (range, context, label, structured) in entries {
            let location = Location::Exact {
                start: positions[&range.start],
                end: positions[&range.end],
                bytes: range,
            };
            index.insert(
                context,
                label,
                Representation::Original,
                location,
                structured,
            );
        }
        Ok(index)
    }

    /// Register a decoder-supported object for which original offsets cannot
    /// be established. No line or byte location is inferred.
    pub fn logical(
        &mut self,
        context: Context,
        representation: Representation,
        object: &str,
        limitation: &str,
    ) -> Option<String> {
        if object.trim().is_empty() || limitation.trim().is_empty() {
            return None;
        }
        Some(self.insert(
            context,
            object.into(),
            representation,
            Location::Logical {
                object: object.into(),
                limitation: limitation.into(),
            },
            None,
        ))
    }

    fn insert(
        &mut self,
        context: Context,
        description: String,
        representation: Representation,
        location: Location,
        structured_bytes: Option<Range<usize>>,
    ) -> String {
        let key = serde_json::to_vec(&(
            "email-reference-v1",
            &self.investigation,
            &self.evidence,
            &self.digest,
            &context,
            &representation,
            &location,
        ))
        .expect("serialisable reference identity");
        let id = sha256_hex(&key);
        self.references.insert(
            id.clone(),
            EvidenceReference {
                id: id.clone(),
                investigation_id: self.investigation.clone(),
                evidence_id: self.evidence.clone(),
                original_sha256: self.digest.clone(),
                context,
                description,
                representation,
                location,
                structured_bytes,
            },
        );
        id
    }

    pub fn references(&self) -> impl Iterator<Item = &EvidenceReference> {
        self.references.values()
    }

    /// The application must select this index from the authenticated case.
    pub fn resolve(&self, id: &str) -> Option<(&EvidenceReference, Option<&'a [u8]>)> {
        let reference = self.references.get(id)?;
        let bytes = match &reference.location {
            Location::Exact { bytes, .. } => Some(self.source.get(bytes.clone())?),
            Location::Logical { .. } => None,
        };
        Some((reference, bytes))
    }
}
