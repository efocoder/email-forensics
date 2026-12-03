//! Deterministic, evidence-scoped forensic rule contract and compiled registry.
use crate::{
    evidence::{EvidenceReference, Location},
    identity_auth::{
        AlignmentObservation, AuthenticationMechanism, AuthenticationObservation,
        IdentityObservation, IdentityRole, ParseStatus, ReportedAuthenticationResult,
        alignment_observations, authentication_observations, identity_domain,
        identity_observations,
    },
    investigation::{HeaderField, Investigation, Metadata, RoutingHop},
    routing_temporal::{
        Comparability, ReportedInterval, RoutingContinuityObservation, TemporalObservation,
        TemporalSource, continuity_observations, parse_received_headers, reported_intervals,
        temporal_observations,
    },
    sha256_hex,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const ANALYSIS_CONTRACT_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    Authentication,
    Identity,
    Routing,
    Temporal,
    Url,
    Content,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleMetadata {
    pub rule_id: &'static str,
    pub version: u16,
    pub title: &'static str,
    pub category: RuleCategory,
    pub description: &'static str,
    pub supported_evidence_scope: &'static [&'static str],
    pub required_inputs: &'static [&'static str],
    pub known_limitations: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationState {
    Triggered,
    NotTriggered,
    NotApplicable,
    InsufficientEvidence,
    EvaluationError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigativePriority {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Moderate,
    Low,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigatorAssessment {
    Unreviewed,
    RequiresVerification,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingScope {
    pub evidence_id: String,
    pub message_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportingArtefact {
    pub artefact_type: String,
    pub original_value: String,
    pub normalized_value: Option<String>,
    pub evidence_id: String,
    pub message_id: String,
    pub occurrence_id: Option<usize>,
    pub mime_part_id: Option<String>,
    pub source_reference: EvidenceReference,
    pub source_representation_id: Option<String>,
    pub source_range_start_utf8_byte: Option<usize>,
    pub source_range_end_utf8_byte: Option<usize>,
    pub source_reference_precision: String,
    pub original_supporting_ranges: Vec<std::ops::Range<usize>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvestigativeRecommendation {
    pub recommendation_id: String,
    pub associated_finding_id: String,
    pub objective: String,
    pub action: String,
    pub required_information: Vec<String>,
    pub expected_verification_purpose: String,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForensicFinding {
    pub finding_id: String,
    pub rule_id: String,
    pub rule_version: u16,
    pub title: String,
    pub category: RuleCategory,
    pub priority: InvestigativePriority,
    pub priority_rationale: String,
    pub observation_confidence: Confidence,
    pub interpretation_confidence: Confidence,
    pub scope: FindingScope,
    pub observation: String,
    pub supporting_artefacts: Vec<SupportingArtefact>,
    pub source_references: Vec<EvidenceReference>,
    pub interpretation: String,
    pub alternative_explanations: Vec<String>,
    pub limitations: Vec<String>,
    pub recommendations: Vec<InvestigativeRecommendation>,
    pub assessment: InvestigatorAssessment,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleEvaluationRecord {
    pub rule_id: String,
    pub rule_version: u16,
    pub evidence_id: String,
    pub message_id: String,
    pub state: EvaluationState,
    pub reason: Option<String>,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StructuralObservation {
    pub code: String,
    pub message: String,
    pub evidence_id: String,
    pub message_id: Option<String>,
    pub source_reference: EvidenceReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserDiagnosticCategory {
    InputLimit,
    MalformedStructure,
    Unclassified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservationClass {
    Structural,
    Diagnostic(ParserDiagnosticCategory),
}

#[derive(Debug, Clone, Serialize)]
pub struct ParserDiagnostic {
    pub code: String,
    pub message: String,
    pub category: ParserDiagnosticCategory,
    pub evidence_id: String,
    pub message_id: Option<String>,
    pub source_reference: EvidenceReference,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub contract_version: u16,
    pub registered_rules: Vec<RuleMetadata>,
    pub evaluations: Vec<RuleEvaluationRecord>,
    pub findings: Vec<ForensicFinding>,
    pub identity_observations: Vec<IdentityObservation>,
    pub authentication_observations: Vec<AuthenticationObservation>,
    pub alignment_observations: Vec<AlignmentObservation>,
    pub routing_observations: Vec<RoutingHop>,
    pub routing_continuity: Vec<RoutingContinuityObservation>,
    pub temporal_observations: Vec<TemporalObservation>,
    pub reported_intervals: Vec<ReportedInterval>,
    pub body_representations: Vec<crate::content_analysis::BodyRepresentation>,
    pub url_observations: Vec<crate::content_analysis::UrlObservation>,
    pub content_observations: Vec<crate::content_analysis::ContentObservation>,
    pub hyperlink_observations: Vec<crate::content_analysis::HyperlinkObservation>,
    pub domain_observations: Vec<crate::content_analysis::DomainObservation>,
    pub form_observations: Vec<crate::content_analysis::FormObservation>,
    pub resource_observations: Vec<crate::content_analysis::ResourceObservation>,
    pub html_parse_status: Vec<crate::content_analysis::HtmlParseStatus>,
    pub content_analysis_diagnostics: Vec<String>,
    pub text_segments: Vec<crate::content_analysis::TextSegment>,
    pub contextual_observations: Vec<crate::content_analysis::ContextualObservation>,
    pub contextual_relationships: Vec<crate::content_analysis::ContextualRelationship>,
    pub contextual_analysis_incomplete: bool,
    pub structural_observations: Vec<StructuralObservation>,
    pub parser_diagnostics: Vec<ParserDiagnostic>,
}

/// A read-only, single-message view of the investigation. Large evidence bytes
/// and decoded attachment content are deliberately not copied into contexts.
pub struct AnalysisContext<'a> {
    pub evidence_id: &'a str,
    pub metadata: &'a Metadata,
    pub message_id: &'a str,
    pub headers: Vec<&'a HeaderField>,
    pub identity_observations: Vec<IdentityObservation>,
    pub authentication_observations: Vec<AuthenticationObservation>,
    pub routing_observations: Vec<RoutingHop>,
    pub temporal_observations: Vec<TemporalObservation>,
    pub reported_intervals: Vec<ReportedInterval>,
    pub hyperlink_observations: Vec<crate::content_analysis::HyperlinkObservation>,
    pub url_observations: Vec<crate::content_analysis::UrlObservation>,
    pub html_body_present: bool,
    pub text_analysis_available: bool,
    pub content_analysis_incomplete: bool,
    pub text_segments: Vec<crate::content_analysis::TextSegment>,
    pub contextual_observations: Vec<crate::content_analysis::ContextualObservation>,
    pub contextual_relationships: Vec<crate::content_analysis::ContextualRelationship>,
}

pub struct RuleEvaluationOutcome {
    pub state: EvaluationState,
    pub reason: Option<String>,
    pub findings: Vec<ForensicFinding>,
}

impl RuleEvaluationOutcome {
    fn state(state: EvaluationState, reason: Option<&str>) -> Self {
        Self {
            state,
            reason: reason.map(str::to_owned),
            findings: Vec::new(),
        }
    }

    fn triggered(findings: Vec<ForensicFinding>) -> Self {
        Self {
            state: EvaluationState::Triggered,
            reason: None,
            findings,
        }
    }
}

pub trait ForensicRule: Send + Sync {
    fn metadata(&self) -> &'static RuleMetadata;
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome;
}

pub struct RuleRegistry {
    rules: Vec<Box<dyn ForensicRule>>,
}

impl RuleRegistry {
    pub fn try_new(mut rules: Vec<Box<dyn ForensicRule>>) -> Result<Self, String> {
        let mut identifiers = BTreeSet::new();
        for rule in &rules {
            let id = rule.metadata().rule_id;
            if !identifiers.insert(id) {
                return Err(format!("Duplicate forensic rule identifier: {id}"));
            }
        }
        rules.sort_by(|left, right| left.metadata().rule_id.cmp(right.metadata().rule_id));
        Ok(Self { rules })
    }

    pub fn metadata(&self) -> Vec<RuleMetadata> {
        self.rules
            .iter()
            .map(|rule| rule.metadata().clone())
            .collect()
    }

    fn evaluate(&self, investigation: &Investigation) -> AnalysisReport {
        let mut by_message = BTreeMap::<String, Vec<&HeaderField>>::new();
        for part in investigation
            .parts
            .iter()
            .filter(|part| part.start == part.message)
        {
            by_message
                .entry(format!("message-{}", part.message))
                .or_default();
        }
        for header in investigation
            .headers
            .iter()
            .filter(|header| header.message_header)
        {
            if let Some(message_id) = header.reference.context.message_id.as_ref() {
                by_message
                    .entry(message_id.clone())
                    .or_default()
                    .push(header);
            }
        }

        let mut evaluations = Vec::new();
        let mut findings = BTreeMap::<String, ForensicFinding>::new();
        let mut all_identities = Vec::new();
        let mut all_authentication = Vec::new();
        let mut all_alignments = Vec::new();
        let mut all_routing = Vec::new();
        let mut all_continuity = Vec::new();
        let mut all_temporal = Vec::new();
        let mut all_intervals = Vec::new();
        let mut all_body_representations = Vec::new();
        let mut all_urls = Vec::new();
        let mut all_content_observations = Vec::new();
        let mut all_hyperlinks = Vec::new();
        let mut all_domains = Vec::new();
        let mut all_forms = Vec::new();
        let mut all_resources = Vec::new();
        let mut all_html_status = Vec::new();
        let mut all_content_diagnostics = Vec::new();
        let mut all_text_segments = Vec::new();
        let mut all_contextual_observations = Vec::new();
        let mut all_contextual_relationships = Vec::new();
        let mut content_analysis_incomplete = false;
        for (message_id, headers) in by_message {
            let identities =
                identity_observations(&headers, &investigation.metadata.id, &message_id);
            let authentication =
                authentication_observations(&headers, &investigation.metadata.id, &message_id);
            let alignments = alignment_observations(
                &identities,
                &authentication,
                &investigation.metadata.id,
                &message_id,
            );
            let routing = parse_received_headers(&headers);
            let temporal = temporal_observations(investigation, &message_id);
            let continuity = continuity_observations(&routing);
            let intervals = reported_intervals(&routing, &temporal);
            let content = crate::content_analysis::examine(investigation, &message_id);
            let context = AnalysisContext {
                evidence_id: &investigation.metadata.id,
                metadata: &investigation.metadata,
                message_id: &message_id,
                headers,
                identity_observations: identities.clone(),
                authentication_observations: authentication.clone(),
                routing_observations: routing.clone(),
                temporal_observations: temporal.clone(),
                reported_intervals: intervals.clone(),
                hyperlink_observations: content.hyperlinks.clone(),
                url_observations: content.urls.clone(),
                html_body_present: content
                    .body_representations
                    .iter()
                    .any(|body| body.media_type.eq_ignore_ascii_case("text/html")),
                text_analysis_available: content
                    .body_representations
                    .iter()
                    .any(|body| body.text.is_some()),
                content_analysis_incomplete: content.contextual_analysis_incomplete,
                text_segments: content.text_segments.clone(),
                contextual_observations: content.contextual_observations.clone(),
                contextual_relationships: content.contextual_relationships.clone(),
            };
            for rule in &self.rules {
                let metadata = rule.metadata();
                let mut outcome = rule.evaluate(&context);
                if outcome.state == EvaluationState::Triggered && outcome.findings.is_empty() {
                    outcome = RuleEvaluationOutcome::state(
                        EvaluationState::EvaluationError,
                        Some("Rule returned a triggered state without a supported finding."),
                    );
                }
                if outcome.state != EvaluationState::Triggered && !outcome.findings.is_empty() {
                    outcome = RuleEvaluationOutcome::state(
                        EvaluationState::EvaluationError,
                        Some("Rule returned findings without a triggered state."),
                    );
                }
                outcome
                    .findings
                    .sort_by(|left, right| left.finding_id.cmp(&right.finding_id));
                if outcome.findings.iter().any(|finding| {
                    finding.rule_id != metadata.rule_id
                        || finding.scope.evidence_id != context.evidence_id
                        || finding.scope.message_id != context.message_id
                }) {
                    outcome.state = EvaluationState::EvaluationError;
                    outcome.reason =
                        Some("Rule output did not match its registered evidence scope.".into());
                    outcome.findings.clear();
                }
                let mut finding_ids = Vec::new();
                for finding in outcome.findings {
                    finding_ids.push(finding.finding_id.clone());
                    findings
                        .entry(finding.finding_id.clone())
                        .or_insert(finding);
                }
                evaluations.push(RuleEvaluationRecord {
                    rule_id: metadata.rule_id.into(),
                    rule_version: metadata.version,
                    evidence_id: context.evidence_id.into(),
                    message_id: context.message_id.into(),
                    state: outcome.state,
                    reason: outcome.reason,
                    finding_ids,
                });
            }
            all_identities.extend(identities);
            all_authentication.extend(authentication);
            all_alignments.extend(alignments);
            all_routing.extend(routing);
            all_continuity.extend(continuity);
            all_temporal.extend(temporal);
            all_intervals.extend(intervals);
            all_body_representations.extend(content.body_representations);
            all_urls.extend(content.urls);
            all_content_observations.extend(content.observations);
            all_hyperlinks.extend(content.hyperlinks);
            all_domains.extend(content.domains);
            all_forms.extend(content.forms);
            all_resources.extend(content.resources);
            all_html_status.extend(content.html_status);
            all_content_diagnostics.extend(content.diagnostics);
            all_text_segments.extend(content.text_segments);
            all_contextual_observations.extend(content.contextual_observations);
            all_contextual_relationships.extend(content.contextual_relationships);
            content_analysis_incomplete |= content.contextual_analysis_incomplete;
        }
        let mut findings: Vec<_> = findings.into_values().collect();
        findings.sort_by(|left, right| {
            (
                &left.scope.evidence_id,
                &left.scope.message_id,
                left.category,
                first_offset(left),
                &left.rule_id,
                &left.finding_id,
            )
                .cmp(&(
                    &right.scope.evidence_id,
                    &right.scope.message_id,
                    right.category,
                    first_offset(right),
                    &right.rule_id,
                    &right.finding_id,
                ))
        });
        all_identities.sort_by(|a, b| {
            (
                &a.evidence_id,
                &a.message_id,
                first_ref_offset(&a.source_reference),
                a.source_reference.id.as_str(),
            )
                .cmp(&(
                    &b.evidence_id,
                    &b.message_id,
                    first_ref_offset(&b.source_reference),
                    b.source_reference.id.as_str(),
                ))
        });
        all_authentication.sort_by(|a, b| {
            (
                &a.evidence_id,
                &a.message_id,
                first_ref_offset(&a.source_reference),
            )
                .cmp(&(
                    &b.evidence_id,
                    &b.message_id,
                    first_ref_offset(&b.source_reference),
                ))
        });
        let (structural_observations, parser_diagnostics) = classify_observations(investigation);
        AnalysisReport {
            contract_version: ANALYSIS_CONTRACT_VERSION,
            registered_rules: self.metadata(),
            evaluations,
            findings,
            identity_observations: all_identities,
            authentication_observations: all_authentication,
            alignment_observations: all_alignments,
            routing_observations: all_routing,
            routing_continuity: all_continuity,
            temporal_observations: all_temporal,
            reported_intervals: all_intervals,
            body_representations: all_body_representations,
            url_observations: all_urls,
            content_observations: all_content_observations,
            hyperlink_observations: all_hyperlinks,
            domain_observations: all_domains,
            form_observations: all_forms,
            resource_observations: all_resources,
            html_parse_status: all_html_status,
            content_analysis_diagnostics: all_content_diagnostics,
            text_segments: all_text_segments,
            contextual_observations: all_contextual_observations,
            contextual_relationships: all_contextual_relationships,
            contextual_analysis_incomplete: content_analysis_incomplete,
            structural_observations,
            parser_diagnostics,
        }
    }
}

fn first_offset(finding: &ForensicFinding) -> usize {
    finding
        .source_references
        .iter()
        .filter_map(|reference| match &reference.location {
            Location::Exact { bytes, .. } => Some(bytes.start),
            Location::Logical { .. } => None,
        })
        .min()
        .unwrap_or(usize::MAX)
}

fn classify_observations(
    investigation: &Investigation,
) -> (Vec<StructuralObservation>, Vec<ParserDiagnostic>) {
    let mut structural = Vec::new();
    let mut diagnostics = Vec::new();
    for item in &investigation.parser_observations {
        let artefact_id = format!("{}-{}", item.code, item.source_start);
        let reference = match investigation.references.values().find(|reference| {
            reference.context.artefact_id.as_deref() == Some(artefact_id.as_str())
        }) {
            Some(reference) => reference.clone(),
            None => continue,
        };
        let message_id = reference.context.message_id.clone();
        match observation_class(&item.code) {
            ObservationClass::Structural => structural.push(StructuralObservation {
                code: item.code.clone(),
                message: item.message.clone(),
                evidence_id: investigation.metadata.id.clone(),
                message_id,
                source_reference: reference,
            }),
            ObservationClass::Diagnostic(category) => diagnostics.push(ParserDiagnostic {
                code: item.code.clone(),
                message: item.message.clone(),
                category,
                evidence_id: investigation.metadata.id.clone(),
                message_id,
                source_reference: reference,
            }),
        }
    }
    structural.sort_by(|a, b| {
        (
            &a.evidence_id,
            &a.message_id,
            &a.code,
            first_ref_offset(&a.source_reference),
        )
            .cmp(&(
                &b.evidence_id,
                &b.message_id,
                &b.code,
                first_ref_offset(&b.source_reference),
            ))
    });
    diagnostics.sort_by(|a, b| {
        (
            &a.evidence_id,
            &a.message_id,
            &a.code,
            first_ref_offset(&a.source_reference),
        )
            .cmp(&(
                &b.evidence_id,
                &b.message_id,
                &b.code,
                first_ref_offset(&b.source_reference),
            ))
    });
    (structural, diagnostics)
}

fn observation_class(code: &str) -> ObservationClass {
    match code {
        "structured-header-ambiguous" | "structured-header-empty-component" => {
            ObservationClass::Structural
        }
        "mime-depth-limit" | "header-size-limit" | "header-count-limit" => {
            ObservationClass::Diagnostic(ParserDiagnosticCategory::InputLimit)
        }
        "malformed-mime-boundary-declaration"
        | "invalid-mime-boundary"
        | "unexpected-mime-boundary-delimiter"
        | "missing-mime-boundary-delimiter"
        | "missing-mime-closing-delimiter" => {
            ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure)
        }
        _ => ObservationClass::Diagnostic(ParserDiagnosticCategory::Unclassified),
    }
}

fn first_ref_offset(reference: &EvidenceReference) -> usize {
    match &reference.location {
        Location::Exact { bytes, .. } => bytes.start,
        Location::Logical { .. } => usize::MAX,
    }
}

static AUTH_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0001",
    version: 2,
    title: "Reported authentication failure",
    category: RuleCategory::Authentication,
    description: "Identifies explicit SPF, DKIM or DMARC fail outcomes reported in supported authentication headers.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "Authentication-Results",
        "Authentication-Results-Original",
        "Received-SPF",
    ],
    known_limitations: &[
        "The header report is not independently verified.",
        "Authentication-Results and Received-SPF parsing is a conservative RFC-style subset, not a complete grammar.",
        "Results are reported header content, not independent authentication verification.",
    ],
};

struct ReportedAuthenticationFailure;
impl ForensicRule for ReportedAuthenticationFailure {
    fn metadata(&self) -> &'static RuleMetadata {
        &AUTH_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let headers: Vec<_> = context
            .headers
            .iter()
            .copied()
            .filter(|header| {
                matches!(
                    header.name.to_ascii_lowercase().as_str(),
                    "authentication-results" | "authentication-results-original" | "received-spf"
                )
            })
            .collect();
        if headers.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No supported authentication result header was reported for this message."),
            );
        }
        if headers.iter().any(|header| header.value.trim().is_empty()) {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("At least one supported authentication result header is empty."),
            );
        }
        let supported_reference_ids: BTreeSet<_> = headers
            .iter()
            .map(|header| header.reference.id.clone())
            .collect();
        let mut findings = Vec::new();
        for header in headers {
            let observations: Vec<_> = context
                .authentication_observations
                .iter()
                .filter(|item| {
                    item.source_reference.id == header.reference.id
                        && matches!(
                            item.mechanism,
                            AuthenticationMechanism::Spf
                                | AuthenticationMechanism::Dkim
                                | AuthenticationMechanism::Dmarc
                        )
                })
                .collect();
            let failures: Vec<_> = observations
                .iter()
                .filter(|item| item.result_class == Some(ReportedAuthenticationResult::Fail))
                .collect();
            if failures.is_empty() {
                continue;
            }
            for failure in failures {
                let mechanism = failure.mechanism_name.to_ascii_uppercase();
                let identity = failure
                    .properties
                    .iter()
                    .find(|property| {
                        matches!(
                            property.name.as_str(),
                            "smtp.mailfrom" | "smtp.helo" | "header.d" | "header.i" | "header.from"
                        )
                    })
                    .map(|property| format!(" for {}", property.value))
                    .unwrap_or_default();
                findings.push(make_finding(
                    context, &AUTH_METADATA, format!("Reported {mechanism} failure"),
                    format!("The {} occurrence reports {}=fail{}.", header.name, failure.mechanism_name, identity),
                    InvestigativePriority::Medium,
                    "An explicit reported fail result may warrant review; priority does not represent a probability of maliciousness.",
                    Confidence::High, Confidence::Low,
                    "The message contains a receiving-system report of an authentication method failure. This report has not been independently verified.",
                    vec!["The reporting system may be observing a forwarded, relayed or modified message.".into(), "The header is untrusted message content and could be incomplete or altered before acquisition.".into()],
                    vec!["The result is a reported claim, not independent SPF, DKIM or DMARC verification.".into(), "This parser uses a conservative grammar subset and cannot establish the reporting service's trust boundary.".into()],
                    vec![header],
                    "Establish the reporting system and compare this message with trusted receiving-system records or an independently acquired original.",
                    vec!["Trusted receiving-system record or independently acquired original message".into()],
                    "Determine whether the reported failure is consistent with independent system records.",
                ));
            }
        }
        if findings.is_empty() {
            if context.authentication_observations.iter().any(|item| {
                supported_reference_ids.contains(&item.source_reference.id)
                    && matches!(
                        item.status,
                        ParseStatus::Malformed
                            | ParseStatus::PartiallyParsed
                            | ParseStatus::Unsupported
                    )
            }) {
                RuleEvaluationOutcome::state(
                    EvaluationState::InsufficientEvidence,
                    Some(
                        "A supported authentication header was malformed or only partially parsed; no negative result is inferred.",
                    ),
                )
            } else {
                RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
            }
        } else {
            RuleEvaluationOutcome::triggered(findings)
        }
    }
}

static REPLY_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0002",
    version: 2,
    title: "Reply-To domain mismatch",
    category: RuleCategory::Identity,
    description: "Compares one parsed claimed From mailbox with one parsed Reply-To mailbox in the same message using IDNA-normalized domains.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "one From header occurrence with one parsed mailbox",
        "one Reply-To header occurrence with one parsed mailbox",
    ],
    known_limitations: &[
        "Complex or malformed address forms beyond the conservative RFC 5322 subset are not interpreted.",
        "Comparison uses strict normalized domain equality; no organizational-domain or public-suffix matching is performed.",
        "Different domains alone do not establish impersonation or malicious intent.",
    ],
};

struct ReplyToDomainMismatch;
impl ForensicRule for ReplyToDomainMismatch {
    fn metadata(&self) -> &'static RuleMetadata {
        &REPLY_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let from: Vec<_> = context
            .identity_observations
            .iter()
            .filter(|item| item.role == IdentityRole::From)
            .collect();
        let reply: Vec<_> = context
            .identity_observations
            .iter()
            .filter(|item| item.role == IdentityRole::ReplyTo)
            .collect();
        if from.is_empty() || reply.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "Both a claimed From identity and a Reply-To identity are required for comparison.",
                ),
            );
        }
        if from.len() != 1
            || reply.len() != 1
            || from[0].values.len() != 1
            || reply[0].values.len() != 1
        {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "A single From and Reply-To header occurrence with one mailbox each is required; multiple identities are retained but not paired speculatively.",
                ),
            );
        }
        let (Some(from_domain), Some(reply_domain)) = (
            from[0].values[0]
                .domain
                .as_ref()
                .and_then(|domain| domain.normalized_ascii.as_deref()),
            reply[0].values[0]
                .domain
                .as_ref()
                .and_then(|domain| domain.normalized_ascii.as_deref()),
        ) else {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "The sender or reply destination could not be conservatively parsed as one mailbox.",
                ),
            );
        };
        if from_domain.eq_ignore_ascii_case(reply_domain) {
            return RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None);
        }
        let source_headers = headers_for_references(
            context,
            &[&from[0].source_reference, &reply[0].source_reference],
        );
        RuleEvaluationOutcome::triggered(vec![make_finding(
            context, &REPLY_METADATA, "Reply-To domain mismatch".into(),
            format!("The observed From domain `{from_domain}` differs from the observed Reply-To domain `{reply_domain}`."),
            InvestigativePriority::Low,
            "A domain discrepancy is a low-priority observation unless independent case context establishes greater significance.",
            Confidence::High, Confidence::Low,
            "Replies may be directed to a domain different from the claimed sender domain.",
            vec!["An authorised third-party mail platform, mailing list, support desk or CRM may use a separate reply domain.".into()],
            vec!["Domain difference alone does not establish deception, sender identity or malicious intent.".into(), "Only one simple mailbox per field is supported by this comparison.".into()],
            source_headers,
            "Compare the reply destination with independently established contact details or the sender organisation's approved mail configuration.",
            vec!["Independently established contact information or authorised mail configuration".into()],
            "Determine whether the separate reply destination is authorised for this sender.",
        )])
    }
}

static RETURN_PATH_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0003",
    version: 1,
    title: "From and Return-Path domain discrepancy",
    category: RuleCategory::Identity,
    description: "Reports a strict domain difference between one parsed From mailbox and one non-empty Return-Path mailbox.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "one From header with one parsed mailbox",
        "one non-empty Return-Path header with one parsed mailbox",
    ],
    known_limitations: &[
        "Return-Path is observed message content and is not independently verified SMTP envelope information.",
        "Differences are common with forwarding, gateways, bounce handling and third-party mail services.",
        "Only strict normalized domain comparison is used; organizational-domain comparison is unavailable.",
    ],
};
struct FromReturnPathDiscrepancy;
impl ForensicRule for FromReturnPathDiscrepancy {
    fn metadata(&self) -> &'static RuleMetadata {
        &RETURN_PATH_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let from: Vec<_> = context
            .identity_observations
            .iter()
            .filter(|item| item.role == IdentityRole::From)
            .collect();
        let paths: Vec<_> = context
            .identity_observations
            .iter()
            .filter(|item| item.role == IdentityRole::ReturnPath)
            .collect();
        if paths.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No Return-Path observation was reported."),
            );
        }
        if paths.len() != 1 || from.len() != 1 {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "One From and one Return-Path occurrence are required; repeated fields are retained without speculative pairing.",
                ),
            );
        }
        if paths[0].status == ParseStatus::EmptyReversePath {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some(
                    "The observed Return-Path is the legitimate empty reverse path <>; no domain comparison applies.",
                ),
            );
        }
        if from[0].values.len() != 1 || paths[0].values.len() != 1 {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("A single parsed mailbox in each identity role is required."),
            );
        }
        let (Some(from_value), Some(path_value)) =
            (&from[0].values[0].domain, &paths[0].values[0].domain)
        else {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("A From or Return-Path domain could not be parsed."),
            );
        };
        let (Some(from_domain), Some(path_domain)) =
            (&from_value.normalized_ascii, &path_value.normalized_ascii)
        else {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("A domain could not be normalized for comparison."),
            );
        };
        if from_domain.eq_ignore_ascii_case(path_domain) {
            return RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None);
        }
        let refs = headers_for_references(
            context,
            &[&from[0].source_reference, &paths[0].source_reference],
        );
        let mut finding=make_finding(context,&RETURN_PATH_METADATA,"From and Return-Path domain discrepancy".into(),format!("The observed From domain `{}` differs from the observed Return-Path domain `{}`.",from_value.observed,path_value.observed),InvestigativePriority::Low,"A domain discrepancy alone is a limited review cue and not proof of sender identity or impersonation.",Confidence::High,Confidence::Low,"The recorded reverse-path address uses a domain different from the claimed From address.",vec!["A mail gateway, forwarder, mailing system, bounce processor or authorised sending service can use another reverse-path domain.".into()],vec!["Return-Path is an observed header and does not establish the SMTP envelope or server-side sender identity.".into(),"No organisational-domain relationship or trust boundary is inferred.".into()],refs,"Compare the observed addresses with independently established mail configuration or original receiving-system records.",vec!["Trusted mail configuration or independently acquired receiving-system records".into()],"Determine whether the separate reverse-path domain is expected for this message.");
        finding.supporting_artefacts[0].normalized_value = Some(from_domain.clone());
        finding.supporting_artefacts[1].normalized_value = Some(path_domain.clone());
        RuleEvaluationOutcome::triggered(vec![finding])
    }
}

static DMARC_IDENTITY_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0004",
    version: 1,
    title: "Reported DMARC From identity discrepancy",
    category: RuleCategory::Authentication,
    description: "Compares a reported DMARC header.from property with the parsed claimed From domain in the same message.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "one parsed From mailbox",
        "reported DMARC header.from property",
    ],
    known_limitations: &[
        "The DMARC identity is an untrusted reported property, not independently verified.",
        "Only strict IDNA-normalized equality is established; no relaxed organizational-domain comparison is attempted.",
    ],
};
struct ReportedDmarcFromDiscrepancy;
impl ForensicRule for ReportedDmarcFromDiscrepancy {
    fn metadata(&self) -> &'static RuleMetadata {
        &DMARC_IDENTITY_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let from: Vec<_> = context
            .identity_observations
            .iter()
            .filter(|item| item.role == IdentityRole::From)
            .collect();
        let reports: Vec<_> = context
            .authentication_observations
            .iter()
            .filter(|item| item.mechanism == AuthenticationMechanism::Dmarc)
            .collect();
        if reports.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No DMARC result was reported."),
            );
        }
        if from.len() != 1 || from[0].values.len() != 1 {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "A single parsed From mailbox is needed to compare the reported DMARC identity.",
                ),
            );
        }
        let Some(from_domain) = from[0].values[0]
            .domain
            .as_ref()
            .and_then(|d| d.normalized_ascii.as_ref())
        else {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("The claimed From domain could not be normalized."),
            );
        };
        let relevant: Vec<_> = reports
            .iter()
            .filter_map(|report| {
                report
                    .properties
                    .iter()
                    .find(|p| p.name.eq_ignore_ascii_case("header.from"))
                    .map(|property| (*report, property))
            })
            .collect();
        if relevant.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("DMARC was reported without a parseable header.from property."),
            );
        }
        let mut findings = Vec::new();
        let mut comparable = 0;
        for (report, property) in relevant {
            let Some(reported_domain) = identity_domain(&property.value) else {
                continue;
            };
            comparable += 1;
            if reported_domain.eq_ignore_ascii_case(from_domain) {
                continue;
            }
            let Some(from_header) = context
                .identity_observations
                .iter()
                .find(|item| item.role == IdentityRole::From)
                .and_then(|item| {
                    context
                        .headers
                        .iter()
                        .copied()
                        .find(|h| h.reference.id == item.source_reference.id)
                })
            else {
                continue;
            };
            let Some(report_header) = context
                .headers
                .iter()
                .copied()
                .find(|h| h.reference.id == report.source_reference.id)
            else {
                continue;
            };
            let finding=make_finding(context,&DMARC_IDENTITY_METADATA,"Reported DMARC From identity discrepancy".into(),format!("The reported DMARC header.from domain `{}` differs from the parsed From domain `{}`.",property.value,from_domain),InvestigativePriority::Low,"A reported identity mismatch is a narrow consistency observation; it does not establish which identity is authoritative.",Confidence::High,Confidence::Low,"The DMARC result header reports a From identity that differs from the message's parsed From field.",vec!["The header may be forged, transformed in transit, malformed, or associated with a different original message at a reporting system.".into()],vec!["Both the Authentication-Results header and From field are message evidence, and the reporting service's trust boundary is not independently established.".into(),"No external policy or identity lookup is performed.".into()],vec![from_header,report_header],"Compare the original message and trusted receiving-system authentication records to determine which From identity was evaluated.",vec!["Original message and trusted receiving-system authentication record".into()],"Determine whether the reported DMARC identity corresponds to the message presented to the receiving system.");
            findings.push(finding);
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else if comparable == 0 {
            RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("Reported DMARC header.from properties could not be normalized."),
            )
        } else {
            RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
        }
    }
}

static AUTH_CONFLICT_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0005",
    version: 1,
    title: "Conflicting results within one authentication report",
    category: RuleCategory::Authentication,
    description: "Identifies differing reported results for the same mechanism and evaluated identity inside a single Authentication-Results occurrence.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "one Authentication-Results occurrence with repeated comparable mechanism results",
    ],
    known_limitations: &[
        "Results across different services, message stages, identities or header occurrences are not compared.",
        "One reporting header remains untrusted message content.",
    ],
};

static NEGATIVE_HOP_INTERVAL_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0006",
    version: 1,
    title: "Negative reported hop timestamp interval",
    category: RuleCategory::Temporal,
    description: "Identifies a negative difference between comparable timestamps on adjacent Received occurrences in original header order.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "at least two Received occurrences with parseable timestamps and known numeric or UTC offsets",
    ],
    known_limitations: &[
        "A negative reported interval does not prove trace manipulation or malicious intent.",
        "Clock skew, server configuration and inaccurate reporting are plausible alternatives.",
        "Offsets are only normalized for the supported RFC-style timestamp subset; unknown -0000 offsets are not compared.",
    ],
};

struct NegativeReportedHopInterval;
impl ForensicRule for NegativeReportedHopInterval {
    fn metadata(&self) -> &'static RuleMetadata {
        &NEGATIVE_HOP_INTERVAL_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        if context.routing_observations.len() < 2 {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("Fewer than two reported Received hops are available."),
            );
        }
        let comparable = context
            .reported_intervals
            .iter()
            .filter(|item| item.comparability == Comparability::Comparable)
            .collect::<Vec<_>>();
        let negatives = comparable
            .iter()
            .filter(|item| item.signed_seconds.is_some_and(|v| v < 0))
            .collect::<Vec<_>>();
        let mut findings = Vec::new();
        for interval in negatives {
            let refs = &interval.source_references;
            let headers = context
                .headers
                .iter()
                .copied()
                .filter(|h| refs.iter().any(|r| r.id == h.reference.id))
                .collect::<Vec<_>>();
            if headers.len() < 2 {
                continue;
            }
            let seconds = interval.signed_seconds.unwrap();
            findings.push(make_finding(
                context, &NEGATIVE_HOP_INTERVAL_METADATA, "Negative reported hop timestamp interval".into(),
                format!("Adjacent reported Received timestamps are ordered inconsistently: the later structural hop's timestamp is {seconds} seconds earlier than the preceding reported hop."),
                InvestigativePriority::Medium, "A directly calculated chronological inconsistency may warrant checking the reported trace and clock context; it is not a measure of network latency.",
                Confidence::High, Confidence::Low, "The parsed reported timestamps conflict with the original Received-header sequence.",
                vec!["Mail-server clock skew or incorrect time-zone configuration.".into(), "Queueing, server-specific trace semantics, inaccurate timestamps, or incomplete headers.".into(), "A trace header may have been modified, without this observation establishing that it was.".into()],
                vec!["Only the timestamps reported in the examined message are available; server logs and a trusted trace boundary are not established.".into(), "Timestamp precision and parsing are limited to the reported source values.".into()],
                headers, "Compare both original Received occurrences with authorised server logs and review time synchronisation settings.",
                vec!["Original message and independently obtained mail-server logs".into(), "Relevant server clock and time-zone configuration".into()],
                "Determine whether the reported chronology reflects clock configuration, trace semantics, incomplete evidence or an alteration."));
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else if comparable.is_empty() {
            RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "No adjacent Received timestamps could be compared using a supported, known offset.",
                ),
            )
        } else if comparable.len() < context.reported_intervals.len() {
            RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "Some adjacent timestamp pairs were unavailable or not comparable; the comparable pairs did not show a negative interval.",
                ),
            )
        } else {
            RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
        }
    }
}
static MESSAGE_DATE_TRACE_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0008",
    version: 1,
    title: "Message Date follows latest-positioned trace timestamp",
    category: RuleCategory::Temporal,
    description: "Compares a single parseable claimed Date header with the timestamp in the first Received occurrence in original header order.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "one parseable Date header",
        "a parseable timestamp in the first Received occurrence",
    ],
    known_limitations: &[
        "Both timestamps are reported header values and are not independently verified event times.",
        "Clock skew, queued or drafted messages and incomplete trace records are plausible alternatives.",
    ],
};
struct MessageDateAfterLatestTrace;
impl ForensicRule for MessageDateAfterLatestTrace {
    fn metadata(&self) -> &'static RuleMetadata {
        &MESSAGE_DATE_TRACE_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let dates = context
            .temporal_observations
            .iter()
            .filter(|t| t.source == TemporalSource::MessageDate)
            .collect::<Vec<_>>();
        if dates.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No Date header was reported."),
            );
        }
        if dates.len() != 1 {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "Repeated Date occurrences are preserved but a single claimed value is required for this comparison.",
                ),
            );
        }
        let date = dates[0];
        if date.comparability != Comparability::Comparable {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("The Date header has no supported, known time-zone basis."),
            );
        }
        let first_received = context
            .routing_observations
            .iter()
            .min_by_key(|hop| hop.header_position);
        let Some(first_received) = first_received else {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No Received trace occurrence is present."),
            );
        };
        let Some(received) = context.temporal_observations.iter().find(|t| {
            t.source == TemporalSource::Received
                && t.source_reference.id == first_received.reference.id
        }) else {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some("The first Received occurrence has no parseable timestamp."),
            );
        };
        if received.comparability != Comparability::Comparable {
            return RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "The first Received timestamp does not have a supported, known time-zone basis.",
                ),
            );
        }
        if date.unix_seconds.unwrap_or(i64::MIN) <= received.unix_seconds.unwrap_or(i64::MAX) {
            return RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None);
        }
        let header = context
            .headers
            .iter()
            .copied()
            .find(|h| h.reference.id == date.source_reference.id);
        let trace = context
            .headers
            .iter()
            .copied()
            .find(|h| h.reference.id == received.source_reference.id);
        let (Some(header), Some(trace)) = (header, trace) else {
            return RuleEvaluationOutcome::state(
                EvaluationState::EvaluationError,
                Some("Comparable timestamp source headers could not be resolved."),
            );
        };
        RuleEvaluationOutcome::triggered(vec![make_finding(context,&MESSAGE_DATE_TRACE_METADATA,"Claimed Message Date is later than the latest-positioned reported trace timestamp".into(),format!("The claimed Date timestamp ({}) is later than the timestamp in Received occurrence {} ({}).",date.normalized_utc.as_deref().unwrap_or("unknown"),received.header_occurrence.unwrap_or(1),received.normalized_utc.as_deref().unwrap_or("unknown")),InvestigativePriority::Low,"This is a directly supported timestamp relationship that may warrant contextual review; it does not establish a false date or altered trace.",Confidence::High,Confidence::Low,"The claimed message date is later than the timestamp reported in the first Received header occurrence.",vec!["Sender or relay clock skew or incorrect time-zone settings.".into(),"A queued, drafted, resent or otherwise delayed message, or incomplete trace information.".into()],vec!["Message Date and Received are reported claims and do not establish actual event times.".into(),"The first Received occurrence is interpreted structurally as latest-positioned; the trace trust boundary is not independently established.".into()],vec![header,trace],"Compare the original message with authorised receiving-system records and review time synchronisation for relevant systems.",vec!["Original message and independently obtained mail-server records".into(),"Relevant system clock and time-zone configuration".into()],"Determine whether the reported relationship is explained by clock configuration, message handling or incomplete evidence." )])
    }
}

static DKIM_TEMPORAL_ORDER_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0007",
    version: 1,
    title: "DKIM signature expiration precedes creation",
    category: RuleCategory::Temporal,
    description: "Identifies a DKIM-Signature occurrence whose reported expiration timestamp is earlier than its reported creation timestamp.",
    supported_evidence_scope: &[
        "parsed individual email message",
        "MBOX-contained parsed message",
    ],
    required_inputs: &["one DKIM-Signature occurrence with numeric t and x parameters"],
    known_limitations: &[
        "Both values are unverified parameters in message evidence; no signature verification is performed.",
        "The finding does not establish whether a signature was valid at transmission or examination time.",
    ],
};
struct DkimTemporalOrder;
impl ForensicRule for DkimTemporalOrder {
    fn metadata(&self) -> &'static RuleMetadata {
        &DKIM_TEMPORAL_ORDER_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let signatures = context
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("dkim-signature"))
            .collect::<Vec<_>>();
        if signatures.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No DKIM-Signature occurrence is present."),
            );
        }
        let mut findings = Vec::new();
        let mut complete = 0;
        for header in signatures {
            let created = context.temporal_observations.iter().find(|t| {
                t.source == TemporalSource::DkimSignatureCreated
                    && t.source_reference.id == header.reference.id
            });
            let expires = context.temporal_observations.iter().find(|t| {
                t.source == TemporalSource::DkimSignatureExpires
                    && t.source_reference.id == header.reference.id
            });
            let (Some(created), Some(expires)) = (created, expires) else {
                continue;
            };
            complete += 1;
            if expires.unix_seconds.unwrap_or(i64::MAX) >= created.unix_seconds.unwrap_or(i64::MIN)
            {
                continue;
            }
            findings.push(make_finding(context,&DKIM_TEMPORAL_ORDER_METADATA,"DKIM signature expiration precedes creation".into(),format!("This DKIM-Signature reports t={} and x={}, so its expiration timestamp precedes its creation timestamp.",created.original_value,expires.original_value),InvestigativePriority::Low,"An internally inconsistent reported signature time range warrants review, but does not establish a valid or invalid cryptographic signature.",Confidence::High,Confidence::Low,"The signature's reported temporal parameters are chronologically inconsistent.",vec!["The signature header may be malformed, transformed or generated by software with incorrect clock settings.".into()],vec!["The signature is not cryptographically verified, and these timestamps are untrusted header values.".into()],vec![*header],"Review the original signature header and compare it with trusted message-generation or receiving-system records.",vec!["Original message and trusted mail-system records".into()],"Determine whether the reported parameter order reflects malformed signature metadata or a broader processing issue."));
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else if complete == 0 {
            RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "No DKIM-Signature occurrence contained both parseable numeric t and x parameters.",
                ),
            )
        } else {
            RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
        }
    }
}

struct IntraReportAuthenticationConflict;
impl ForensicRule for IntraReportAuthenticationConflict {
    fn metadata(&self) -> &'static RuleMetadata {
        &AUTH_CONFLICT_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let mut groups =
            BTreeMap::<(String, String, String), Vec<&AuthenticationObservation>>::new();
        let mut missing_identity = false;
        for item in &context.authentication_observations {
            if !matches!(
                item.header_name.to_ascii_lowercase().as_str(),
                "authentication-results" | "authentication-results-original"
            ) {
                continue;
            }
            let Some(result) = item.reported_result.as_ref() else {
                continue;
            };
            let identity = item
                .properties
                .iter()
                .find(|p| {
                    matches!(
                        p.name.as_str(),
                        "smtp.mailfrom" | "smtp.helo" | "header.d" | "header.i" | "header.from"
                    )
                })
                .map(|p| p.value.to_ascii_lowercase());
            let Some(identity) = identity else {
                missing_identity = true;
                continue;
            };
            groups
                .entry((
                    item.source_reference.id.clone(),
                    item.mechanism_name.to_ascii_lowercase(),
                    identity,
                ))
                .or_default()
                .push(item);
            let _ = result;
        }
        let mut findings = Vec::new();
        for items in groups.values() {
            let mut results: BTreeSet<String> = items
                .iter()
                .filter_map(|item| {
                    item.reported_result
                        .as_ref()
                        .map(|result| result.to_ascii_lowercase())
                })
                .collect();
            if results.len() < 2 {
                continue;
            }
            let first = items[0];
            let Some(header) = context
                .headers
                .iter()
                .copied()
                .find(|header| header.reference.id == first.source_reference.id)
            else {
                continue;
            };
            let result_list = results.iter().cloned().collect::<Vec<_>>().join(" and ");
            findings.push(make_finding(context,&AUTH_CONFLICT_METADATA,"Conflicting reported authentication results".into(),format!("One {} occurrence reports different {} results ({result_list}) for the same parsed identity context.",first.header_name,first.mechanism_name),InvestigativePriority::Low,"Conflicting tokens within one reported header merit verification but do not establish an authentication failure.",Confidence::High,Confidence::Low,"The same authentication header occurrence contains multiple different results for one mechanism and identity context.",vec!["The header may be malformed, modified, or use syntax whose grouping the conservative parser does not fully understand.".into()],vec!["The reporting service and header integrity are not independently verified.".into(),"Results in other headers or reporting contexts are intentionally not compared.".into()],vec![header],"Review the complete original Authentication-Results occurrence and compare it with trusted receiving-system records.",vec!["Original header and trusted receiving-system record".into()],"Determine whether the differing tokens reflect malformed evidence or different intended evaluations."));
            results.clear();
        }
        if findings.is_empty() {
            if missing_identity {
                return RuleEvaluationOutcome::state(
                    EvaluationState::InsufficientEvidence,
                    Some("Comparable authentication results lacked a parsed evaluation identity."),
                );
            }
            if context.authentication_observations.iter().any(|item| {
                matches!(
                    item.header_name.to_ascii_lowercase().as_str(),
                    "authentication-results" | "authentication-results-original"
                ) && item.status == ParseStatus::Malformed
            }) {
                RuleEvaluationOutcome::state(
                    EvaluationState::InsufficientEvidence,
                    Some(
                        "An Authentication-Results occurrence was malformed and cannot be compared safely.",
                    ),
                )
            } else {
                RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
            }
        } else {
            RuleEvaluationOutcome::triggered(findings)
        }
    }
}

fn headers_for_references<'a>(
    context: &'a AnalysisContext<'_>,
    references: &[&EvidenceReference],
) -> Vec<&'a HeaderField> {
    references
        .iter()
        .filter_map(|reference| {
            context
                .headers
                .iter()
                .copied()
                .find(|header| header.reference.id == reference.id)
        })
        .collect()
}

// The explicit arguments keep evidence, interpretation and recommendation
// provenance visible at each compiled rule call site.
#[allow(clippy::too_many_arguments)]
fn make_finding(
    context: &AnalysisContext<'_>,
    metadata: &RuleMetadata,
    title: String,
    observation: String,
    priority: InvestigativePriority,
    priority_rationale: &str,
    observation_confidence: Confidence,
    interpretation_confidence: Confidence,
    interpretation: &str,
    alternatives: Vec<String>,
    limitations: Vec<String>,
    headers: Vec<&HeaderField>,
    action: &str,
    required: Vec<String>,
    purpose: &str,
) -> ForensicFinding {
    let mut refs: Vec<_> = headers
        .iter()
        .map(|header| header.reference.clone())
        .collect();
    refs.sort_by(|a, b| a.id.cmp(&b.id));
    refs.dedup_by(|a, b| a.id == b.id);
    let identity = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        metadata.rule_id,
        metadata.version,
        context.evidence_id,
        context.message_id,
        title,
        observation,
        refs.iter()
            .map(|reference| reference.id.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    let finding_id = format!("EF-F-{}", &sha256_hex(identity.as_bytes())[..24]);
    let supporting_artefacts = headers
        .iter()
        .map(|header| SupportingArtefact {
            artefact_type: format!("header:{}", header.name.to_ascii_lowercase()),
            original_value: header.value.clone(),
            normalized_value: None,
            evidence_id: context.evidence_id.into(),
            message_id: context.message_id.into(),
            occurrence_id: header.reference.context.occurrence,
            mime_part_id: header.reference.context.mime_part_id.clone(),
            source_reference: header.reference.clone(),
            source_representation_id: None,
            source_range_start_utf8_byte: None,
            source_range_end_utf8_byte: None,
            source_reference_precision: "exact original header occurrence or broader reference according to EvidenceReference".into(),
            original_supporting_ranges: Vec::new(),
        })
        .collect();
    let recommendation_id = format!(
        "EF-R-{}",
        &sha256_hex(format!("{finding_id}|verification-1").as_bytes())[..24]
    );
    ForensicFinding {
        finding_id: finding_id.clone(), rule_id: metadata.rule_id.into(), rule_version: metadata.version,
        title, category: metadata.category, priority, priority_rationale: priority_rationale.into(),
        observation_confidence, interpretation_confidence,
        scope: FindingScope { evidence_id: context.evidence_id.into(), message_id: context.message_id.into() },
        observation, supporting_artefacts, source_references: refs,
        interpretation: interpretation.into(), alternative_explanations: alternatives, limitations,
        recommendations: vec![InvestigativeRecommendation {
            recommendation_id, associated_finding_id: finding_id,
            objective: "Verify the observation's possible significance using independent information.".into(),
            action: action.into(), required_information: required,
            expected_verification_purpose: purpose.into(),
            limitations: vec!["This is an investigator-led suggestion; the engine performs no external lookup or action.".into()],
        }],
        assessment: InvestigatorAssessment::Unreviewed,
    }
}

static HYPERLINK_HOST_MISMATCH_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0009",
    version: 2,
    title: "Displayed hyperlink host differs from destination",
    category: RuleCategory::Url,
    description: "Identifies an HTML anchor or area whose displayed absolute URL host differs from its absolute or base-resolved destination host.",
    supported_evidence_scope: &["decoded HTML MIME part", "MBOX-contained message"],
    required_inputs: &[
        "decoded HTML body",
        "absolute URL-like display text",
        "absolute hyperlink destination or valid absolute observed base declaration",
    ],
    known_limitations: &[
        "Only static anchor or area text and href values are compared; CSS-rendered text and script-generated links are not evaluated.",
        "Relative destinations are comparable only when an absolute observed base declaration resolves them.",
        "Legitimate link tracking and redirection services can produce a different destination host.",
        "The supporting reference identifies the containing MIME entity, not exact decoded text offsets.",
    ],
};
struct DisplayedHyperlinkHostMismatch;
impl ForensicRule for DisplayedHyperlinkHostMismatch {
    fn metadata(&self) -> &'static RuleMetadata {
        &HYPERLINK_HOST_MISMATCH_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        if !context.html_body_present {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No decoded HTML representation is available."),
            );
        }
        let mismatches: Vec<_> = context
            .hyperlink_observations
            .iter()
            .filter(|link| link.comparison == "displayed_host_differs_from_destination")
            .collect();
        let uncertain = context.hyperlink_observations.iter().any(|link| {
            link.display_text
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("http")
                && matches!(
                    link.comparison.as_str(),
                    "display_text_is_not_a_comparable_absolute_url" | "destination_unresolved"
                )
        });
        let mut findings = Vec::new();
        for link in mismatches {
            let Some(header) = context
                .headers
                .iter()
                .copied()
                .find(|h| h.reference.id == link.source_reference.id)
            else {
                return RuleEvaluationOutcome::state(
                    EvaluationState::EvaluationError,
                    Some("The supporting HTML MIME reference could not be resolved."),
                );
            };
            let mut finding = make_finding(context,&HYPERLINK_HOST_MISMATCH_METADATA,
                "Displayed hyperlink host differs from destination".into(),
                format!("HTML link occurrence {} displays a URL with host '{}' while its destination resolves to host '{}'.",link.occurrence,link.displayed_host.as_deref().unwrap_or("unknown"),link.destination_host.as_deref().unwrap_or("unknown")),
                InvestigativePriority::Medium,"A displayed/destination host difference may merit inspection; it is not by itself proof of deception.",Confidence::High,Confidence::Low,
                "The examined HTML contains a displayed URL host that differs from the parsed hyperlink destination host.",
                vec!["Legitimate click tracking, redirection, link shorteners or third-party service arrangements may explain the difference.".into()],
                vec!["The parser examines static HTML only; CSS, scripts and actual browser rendering are not executed.".into(),"The href attribute location is exact in the decoded HTML representation when source-token alignment succeeds; displayed-text token mapping remains unavailable.".into()],
                vec![header],"Compare the displayed URL and actual destination with independently established organisational links and authorised service arrangements.",
                vec!["Original HTML MIME part".into(),"Independently established link/service configuration".into()],"Determine whether the destination difference is an authorised service or requires further examination.");
            finding.supporting_artefacts.push(SupportingArtefact {
                artefact_type: "displayed_hyperlink_text".into(),
                original_value: link.display_text.clone(),
                normalized_value: None,
                evidence_id: link.evidence_id.clone(),
                message_id: link.message_id.clone(),
                occurrence_id: Some(link.occurrence),
                mime_part_id: Some(link.mime_part_id.clone()),
                source_reference: link.source_reference.clone(),
                source_representation_id: link.representation_id.clone(),
                source_range_start_utf8_byte: None,
                source_range_end_utf8_byte: None,
                source_reference_precision:
                    "supporting HTML link structure; exact displayed-text token mapping unavailable"
                        .into(),
                original_supporting_ranges: Vec::new(),
            });
            finding.supporting_artefacts.push(SupportingArtefact {
                artefact_type: "hyperlink_href_attribute".into(), original_value: link.original_href.clone(), normalized_value: link.resolved_destination.clone(),
                evidence_id: link.evidence_id.clone(), message_id: link.message_id.clone(), occurrence_id: Some(link.occurrence), mime_part_id: Some(link.mime_part_id.clone()),
                source_reference: link.source_reference.clone(), source_representation_id: link.representation_id.clone(),
                source_range_start_utf8_byte: link.href_range_utf8_bytes.as_ref().map(|range| range.start), source_range_end_utf8_byte: link.href_range_utf8_bytes.as_ref().map(|range| range.end),
                source_reference_precision: if link.href_range_utf8_bytes.is_some() { "exact decoded HTML attribute value range; original byte contributors are represented separately when available" } else { "supporting MIME part; exact attribute source range unavailable" }.into(),
                original_supporting_ranges: Vec::new(),
            });
            findings.push(finding);
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else if uncertain {
            RuleEvaluationOutcome::state(
                EvaluationState::InsufficientEvidence,
                Some(
                    "At least one displayed URL-like value could not be compared with a parsed absolute destination.",
                ),
            )
        } else {
            RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
        }
    }
}

static URL_USERINFO_HOSTLIKE_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0010",
    version: 1,
    title: "URL user information contains hostname-like text",
    category: RuleCategory::Url,
    description: "Identifies a parsed URL whose user-information component is hostname-like and differs from the actual destination hostname.",
    supported_evidence_scope: &[
        "decoded message body",
        "decoded HTML MIME part",
        "MBOX-contained message",
    ],
    required_inputs: &[
        "URL parsed with user information",
        "hostname-like user-information component",
        "actual parsed destination host",
    ],
    known_limitations: &[
        "The rule does not expose or verify the user-information value and does not establish deliberate deception.",
        "The hostname-like test is syntactic and can match legitimate URL credentials or unusual but valid user information.",
        "Supporting references identify the MIME entity, not the exact URL token span.",
    ],
};

struct UrlUserinfoHostnameLike;
impl ForensicRule for UrlUserinfoHostnameLike {
    fn metadata(&self) -> &'static RuleMetadata {
        &URL_USERINFO_HOSTLIKE_METADATA
    }

    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        if !context.html_body_present && context.url_observations.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotApplicable,
                Some("No supported decoded body URL observations are available."),
            );
        }
        let candidates: Vec<_> = context
            .url_observations
            .iter()
            .filter(|url| url.userinfo_hostname_like && url.host.is_some())
            .collect();
        if candidates.is_empty() {
            return RuleEvaluationOutcome::state(
                EvaluationState::NotTriggered,
                Some(
                    "No examined URL had hostname-like user information followed by a distinct parsed destination host.",
                ),
            );
        }
        let mut findings = Vec::new();
        for url in candidates {
            let Some(header) = context
                .headers
                .iter()
                .copied()
                .find(|header| header.reference.id == url.source_reference.id)
            else {
                return RuleEvaluationOutcome::state(
                    EvaluationState::EvaluationError,
                    Some("The supporting URL MIME reference could not be resolved."),
                );
            };
            findings.push(make_finding(
                context,
                &URL_USERINFO_HOSTLIKE_METADATA,
                "URL user information contains hostname-like text".into(),
                format!("URL occurrence {} in {} contains hostname-like user information before `@`; the parsed destination host is '{}'. The user-information value is not reproduced in this finding.", url.occurrence, url.context, url.host.as_deref().unwrap_or("unknown")),
                InvestigativePriority::Medium,
                "A hostname-like user-information component may create destination confusion in some displays.",
                Confidence::High,
                Confidence::Low,
                "The parsed URL structure places hostname-like text in user information and a different hostname in the destination field.",
                vec!["URL user information may be intentional authentication or application data; display behavior differs across clients.".into()],
                vec!["No client-specific rendering, navigation or network behavior is evaluated.".into(), "The comparison is syntactic and does not establish that a recipient saw or misunderstood the URL.".into()],
                vec![header],
                "Review the exact URL in the original message and compare its parsed destination with independently established expected links.",
                vec!["Original HTML or text MIME part".into(), "Expected link information from an independent source".into()],
                "Determine whether the user-information syntax is expected and whether the destination is authorised.",
            ));
        }
        RuleEvaluationOutcome::triggered(findings)
    }
}

#[allow(clippy::too_many_arguments)]
fn make_contextual_finding(
    context: &AnalysisContext<'_>,
    metadata: &RuleMetadata,
    observations: &[&crate::content_analysis::ContextualObservation],
    title: &str,
    priority: InvestigativePriority,
    priority_rationale: &str,
    interpretation_confidence: Confidence,
    interpretation: &str,
    alternatives: Vec<String>,
    limitations: Vec<String>,
    action: &str,
) -> Option<ForensicFinding> {
    if observations.is_empty()
        || observations.iter().any(|item| {
            item.evidence_id != context.evidence_id || item.message_id != context.message_id
        })
    {
        return None;
    }
    let excerpt = observations
        .iter()
        .map(|item| {
            format!(
                "{}: {}",
                item.subtype,
                item.matched_text
                    .as_deref()
                    .unwrap_or(&item.original_excerpt)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let observation = format!("Supported contextual observation(s): {excerpt}");
    let mut source_references: Vec<_> = observations
        .iter()
        .map(|item| item.source_reference.clone())
        .collect();
    source_references.sort_by(|a, b| a.id.cmp(&b.id));
    source_references.dedup_by(|a, b| a.id == b.id);
    let identity = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        metadata.rule_id,
        metadata.version,
        context.evidence_id,
        context.message_id,
        title,
        observation,
        observations
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    let finding_id = format!("EF-F-{}", &sha256_hex(identity.as_bytes())[..24]);
    let supporting_artefacts: Vec<_> = observations
        .iter()
        .map(|item| SupportingArtefact {
            artefact_type: format!("content_observation:{}", item.subtype),
            original_value: item
                .matched_text
                .clone()
                .unwrap_or_else(|| item.original_excerpt.clone()),
            normalized_value: item.matched_text.clone(),
            evidence_id: item.evidence_id.clone(),
            message_id: item.message_id.clone(),
            occurrence_id: Some(item.occurrence),
            mime_part_id: Some(item.mime_part_id.clone()),
            source_reference: item.source_reference.clone(),
            source_representation_id: Some(item.representation_id.clone()),
            source_range_start_utf8_byte: item
                .matched_range_start_utf8_byte
                .or(item.source_range_start_utf8_byte),
            source_range_end_utf8_byte: item
                .matched_range_end_utf8_byte
                .or(item.source_range_end_utf8_byte),
            source_reference_precision: item.source_reference_precision.clone(),
            original_supporting_ranges: if item.matched_range_start_utf8_byte.is_some() {
                item.matched_original_supporting_ranges.clone()
            } else {
                item.original_supporting_ranges.clone()
            },
        })
        .collect();
    let recommendation_id = format!(
        "EF-R-{}",
        &sha256_hex(format!("{finding_id}|verification-1").as_bytes())[..24]
    );
    Some(ForensicFinding {
        finding_id: finding_id.clone(), rule_id: metadata.rule_id.into(), rule_version: metadata.version,
        title: title.into(), category: metadata.category, priority, priority_rationale: priority_rationale.into(),
        observation_confidence: Confidence::High, interpretation_confidence, scope: FindingScope { evidence_id: context.evidence_id.into(), message_id: context.message_id.into() },
        observation, supporting_artefacts, source_references, interpretation: interpretation.into(), alternative_explanations: alternatives,
        limitations, recommendations: vec![InvestigativeRecommendation {
            recommendation_id, associated_finding_id: finding_id, objective: "Verify the observation's possible significance using independent information.".into(),
            action: action.into(), required_information: vec!["Original message and decoded representation".into(), "Independently established procedures where available".into()],
            expected_verification_purpose: "Determine whether the request is authorised using information independent of this message.".into(),
            limitations: vec!["This investigator-led recommendation performs no external lookup or action.".into()],
        }], assessment: InvestigatorAssessment::Unreviewed,
    })
}

fn unique_context_groups<'a>(
    observations: impl Iterator<Item = &'a crate::content_analysis::ContextualObservation>,
) -> Vec<Vec<&'a crate::content_analysis::ContextualObservation>> {
    let mut groups =
        BTreeMap::<String, Vec<&crate::content_analysis::ContextualObservation>>::new();
    for item in observations {
        let text = item
            .original_excerpt
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        groups
            .entry(format!("{}|{text}", item.subtype))
            .or_default()
            .push(item);
    }
    groups.into_values().collect()
}

fn unique_relationship_groups<'a>(
    groups: impl Iterator<Item = Vec<&'a crate::content_analysis::ContextualObservation>>,
) -> Vec<Vec<&'a crate::content_analysis::ContextualObservation>> {
    let mut combined = BTreeMap::<
        String,
        BTreeMap<String, &'a crate::content_analysis::ContextualObservation>,
    >::new();
    for group in groups {
        let mut parts: Vec<_> = group
            .iter()
            .map(|item| {
                format!(
                    "{}:{}",
                    item.subtype,
                    item.matched_text
                        .as_deref()
                        .unwrap_or(&item.original_excerpt)
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_lowercase()
                )
            })
            .collect();
        parts.sort();
        parts.dedup();
        let entry = combined.entry(parts.join("|")).or_default();
        for item in group {
            entry.insert(item.id.clone(), item);
        }
    }
    combined
        .into_values()
        .map(|items| items.into_values().collect())
        .collect()
}

fn content_absence_state(
    context: &AnalysisContext<'_>,
    no_body_reason: &str,
) -> RuleEvaluationOutcome {
    if context.content_analysis_incomplete {
        RuleEvaluationOutcome::state(
            EvaluationState::InsufficientEvidence,
            Some(
                "Decoded content or bounded contextual examination was incomplete; absence of a pattern is not a negative result.",
            ),
        )
    } else if !context.text_analysis_available {
        RuleEvaluationOutcome::state(EvaluationState::NotApplicable, Some(no_body_reason))
    } else {
        RuleEvaluationOutcome::state(
            EvaluationState::NotTriggered,
            Some(
                "The documented English pattern criteria were not observed; this is not a legitimacy assessment.",
            ),
        )
    }
}

static CREDENTIAL_REQUEST_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0011",
    version: 1,
    title: "Explicit credential submission request",
    category: RuleCategory::Content,
    description: "Identifies supported English requests to send, disclose, provide, enter or submit credentials, excluding matched warnings and prohibitions.",
    supported_evidence_scope: &[
        "decoded individual message text",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "successfully decoded supported body representation",
        "explicit credential action and credential object in one text segment",
        "non-quoted, non-warning context",
    ],
    known_limitations: &[
        "English patterns only; no complete semantic, negation-scope or language understanding.",
        "Does not establish credential disclosure, collection, compromise or malicious intent.",
        "Ranges are decoded UTF-8 representation coordinates, not original evidence bytes.",
    ],
};
struct ExplicitCredentialSubmissionRequest;
impl ForensicRule for ExplicitCredentialSubmissionRequest {
    fn metadata(&self) -> &'static RuleMetadata {
        &CREDENTIAL_REQUEST_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let groups = unique_context_groups(context.contextual_observations.iter().filter(|item| {
            item.subtype == "credential_submission_request"
                && item.context_classification != "quoted_or_forwarded"
        }));
        if groups.is_empty() {
            return content_absence_state(
                context,
                "No successfully decoded supported body representation is available.",
            );
        }
        let mut findings = Vec::new();
        for group in groups {
            let Some(finding) = make_contextual_finding(context, &CREDENTIAL_REQUEST_METADATA, &group,
                "Explicit credential submission request", InvestigativePriority::Medium,
                "An explicit request involving credential disclosure or entry merits verification; it does not show that credentials were supplied.", Confidence::Low,
                "A supported text segment requests an action involving a credential-related value. The sender and destination are not independently verified.",
                vec!["A legitimate identity-verification or password-reset process may request secure entry through an authorised service.".into(), "The phrase may be non-operative instructional context.".into()],
                vec!["English pattern coverage is limited and does not fully resolve linguistic scope or intent.".into(), "A credential mention or static password field alone does not trigger the rule.".into()],
                "Verify the request through independently established organisational contact and authentication procedures.") else {
                return RuleEvaluationOutcome::state(EvaluationState::EvaluationError, Some("A credential observation could not be resolved to its message-scoped source reference."));
            };
            findings.push(finding);
        }
        RuleEvaluationOutcome::triggered(findings)
    }
}

static PAYMENT_CHANGE_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0012",
    version: 1,
    title: "Reported payment instruction change with destination",
    category: RuleCategory::Content,
    description: "Identifies a payment-instruction change statement associated with a same-message payment request and reported destination.",
    supported_evidence_scope: &[
        "decoded individual message subject and body",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "payment-change statement",
        "payment request",
        "reported payment destination",
        "explicit subject/body association or same segment",
    ],
    known_limitations: &[
        "Does not establish previous authorised instructions, destination ownership or fraud.",
        "Subject/body association is single-message and English-pattern based.",
        "Original encoded source ranges are not mapped.",
    ],
};
struct ReportedPaymentInstructionChange;
impl ForensicRule for ReportedPaymentInstructionChange {
    fn metadata(&self) -> &'static RuleMetadata {
        &PAYMENT_CHANGE_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let groups = unique_relationship_groups(
            context
                .contextual_relationships
                .iter()
                .filter(|item| {
                    matches!(
                        item.relationship_type.as_str(),
                        "subject_reported_payment_change_with_body_request_and_destination"
                            | "body_payment_change_request_with_destination"
                    )
                })
                .map(|relationship| {
                    context
                        .contextual_observations
                        .iter()
                        .filter(|item| relationship.related_observation_ids.contains(&item.id))
                        .collect()
                }),
        );
        let mut findings = Vec::new();
        for observations in groups {
            let Some(finding) = make_contextual_finding(context, &PAYMENT_CHANGE_METADATA, &observations,
                "Reported payment instruction change with destination", InvestigativePriority::High,
                "A reported change is associated with a payment request and destination, warranting independent verification.", Confidence::Low,
                "The message reports changed payment information and requests payment to an observed destination. Prior instructions and destination ownership are not established.",
                vec!["The change may be an authorised supplier or accounting update.".into(), "The destination may be an authorised payment service.".into()],
                vec!["No comparison with previous legitimate instructions is available in this single-message analysis.".into(), "Destination strings are unverified and are not validated account identifiers.".into()],
                "Compare the request with previously authorised instructions and verify it using independently established contact details.") else {
                return RuleEvaluationOutcome::state(EvaluationState::EvaluationError, Some("The payment-change observations could not be resolved to their message-scoped references."));
            };
            findings.push(finding);
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else {
            content_absence_state(
                context,
                "No decoded supported payment request is available.",
            )
        }
    }
}

static PAYMENT_VERIFICATION_METADATA: RuleMetadata = RuleMetadata {
    rule_id: "EF-0013",
    version: 1,
    title: "Financial request with verification avoidance",
    category: RuleCategory::Content,
    description: "Identifies a payment request and verification-targeted contact avoidance within one decoded paragraph when the same sentence, an explicit payment/change reference, or a reported subject payment change supplies a contextual relationship.",
    supported_evidence_scope: &[
        "decoded individual message text",
        "MBOX-contained parsed message",
    ],
    required_inputs: &[
        "payment request observation",
        "verification-avoidance observation",
        "same MIME paragraph and sentence, explicit payment/change reference, or same-message subject payment-change relationship",
    ],
    known_limitations: &[
        "Same-paragraph association plus limited relationship cues does not establish shared intent or maliciousness.",
        "The engine cannot establish which contact or approval procedure is authoritative.",
        "Original encoded byte mapping is unavailable.",
    ],
};
struct FinancialRequestWithVerificationAvoidance;
impl ForensicRule for FinancialRequestWithVerificationAvoidance {
    fn metadata(&self) -> &'static RuleMetadata {
        &PAYMENT_VERIFICATION_METADATA
    }
    fn evaluate(&self, context: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
        let groups = unique_relationship_groups(
            context
                .contextual_relationships
                .iter()
                .filter(|item| {
                    item.relationship_type
                        == "financial_request_with_verification_avoidance_same_paragraph"
                })
                .map(|relationship| {
                    context
                        .contextual_observations
                        .iter()
                        .filter(|item| relationship.related_observation_ids.contains(&item.id))
                        .collect()
                }),
        );
        let mut findings = Vec::new();
        for observations in groups {
            let Some(finding) = make_contextual_finding(context, &PAYMENT_VERIFICATION_METADATA, &observations,
                "Financial request with verification avoidance", InvestigativePriority::High,
                "A payment request and verification-targeted avoidance instruction share a paragraph and warrant independent review.", Confidence::Low,
                "The message contains a payment request and an explicit instruction to avoid a usual or independent verification contact. This is not an established payment-redirection incident.",
                vec!["A legitimate urgent transaction or temporary staff unavailability may explain the instructions.".into(), "An authorised process may use another approval route.".into()],
                vec!["Paragraph-level association does not establish common intent.".into(), "The engine cannot establish which contact or process is authoritative.".into()],
                "Verify the payment request and contact instructions using independently established organisational procedures.") else {
                return RuleEvaluationOutcome::state(EvaluationState::EvaluationError, Some("The financial and verification observations could not be resolved to their source references."));
            };
            findings.push(finding);
        }
        if !findings.is_empty() {
            RuleEvaluationOutcome::triggered(findings)
        } else {
            content_absence_state(
                context,
                "No decoded supported financial request is available.",
            )
        }
    }
}

fn registered_rules() -> RuleRegistry {
    RuleRegistry::try_new(vec![
        Box::new(ReportedAuthenticationFailure),
        Box::new(ReplyToDomainMismatch),
        Box::new(FromReturnPathDiscrepancy),
        Box::new(ReportedDmarcFromDiscrepancy),
        Box::new(IntraReportAuthenticationConflict),
        Box::new(NegativeReportedHopInterval),
        Box::new(DkimTemporalOrder),
        Box::new(MessageDateAfterLatestTrace),
        Box::new(DisplayedHyperlinkHostMismatch),
        Box::new(UrlUserinfoHostnameLike),
        Box::new(ExplicitCredentialSubmissionRequest),
        Box::new(ReportedPaymentInstructionChange),
        Box::new(FinancialRequestWithVerificationAvoidance),
    ])
    .expect("built-in rule identifiers are unique")
}

pub fn analyse(investigation: &Investigation) -> AnalysisReport {
    registered_rules().evaluate(investigation)
}

impl Investigation {
    pub fn analyse(&self) -> AnalysisReport {
        analyse(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::Investigation;

    static TEST_META: RuleMetadata = RuleMetadata {
        rule_id: "EF-TEST",
        version: 1,
        title: "test",
        category: RuleCategory::Identity,
        description: "test",
        supported_evidence_scope: &[],
        required_inputs: &[],
        known_limitations: &[],
    };
    struct TestRule;
    impl ForensicRule for TestRule {
        fn metadata(&self) -> &'static RuleMetadata {
            &TEST_META
        }
        fn evaluate(&self, _: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
            RuleEvaluationOutcome::state(EvaluationState::NotTriggered, None)
        }
    }

    static BROKEN_META: RuleMetadata = RuleMetadata {
        rule_id: "EF-TEST-BROKEN",
        version: 1,
        title: "broken",
        category: RuleCategory::Identity,
        description: "test",
        supported_evidence_scope: &[],
        required_inputs: &[],
        known_limitations: &[],
    };
    struct BrokenTriggeredRule;
    impl ForensicRule for BrokenTriggeredRule {
        fn metadata(&self) -> &'static RuleMetadata {
            &BROKEN_META
        }
        fn evaluate(&self, _: &AnalysisContext<'_>) -> RuleEvaluationOutcome {
            RuleEvaluationOutcome::triggered(Vec::new())
        }
    }

    #[test]
    fn registry_rejects_duplicate_ids_and_sorts_deterministically() {
        assert!(RuleRegistry::try_new(vec![Box::new(TestRule), Box::new(TestRule)]).is_err());
        let rules = RuleRegistry::try_new(vec![
            Box::new(ReplyToDomainMismatch),
            Box::new(ReportedAuthenticationFailure),
        ])
        .unwrap();
        assert_eq!(
            rules
                .metadata()
                .iter()
                .map(|item| item.rule_id)
                .collect::<Vec<_>>(),
            ["EF-0001", "EF-0002"]
        );
    }

    #[test]
    fn analysis_contract_separates_findings_and_emits_explicit_states() {
        let bytes = b"From: Person <person@example.org>\r\nReply-To: billing@other.example\r\nAuthentication-Results: mx.example; spf=fail\r\n\r\nbody".to_vec();
        let investigation =
            Investigation::examine("case", "evidence-1", "mail.eml", bytes).unwrap();
        let report = investigation.analyse();
        assert_eq!(report.contract_version, 1);
        assert_eq!(report.registered_rules.len(), 13);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].rule_id, "EF-0001");
        assert_eq!(report.findings[1].rule_id, "EF-0002");
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.observation_confidence == Confidence::High)
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.interpretation_confidence == Confidence::Low)
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| !finding.source_references.is_empty())
        );
        assert_eq!(
            report
                .evaluations
                .iter()
                .map(|evaluation| evaluation.state)
                .collect::<Vec<_>>(),
            [
                EvaluationState::Triggered,
                EvaluationState::Triggered,
                EvaluationState::NotApplicable,
                EvaluationState::NotApplicable,
                EvaluationState::InsufficientEvidence,
                EvaluationState::NotApplicable,
                EvaluationState::NotApplicable,
                EvaluationState::NotApplicable,
                EvaluationState::NotApplicable,
                EvaluationState::NotApplicable,
                EvaluationState::NotTriggered,
                EvaluationState::NotTriggered,
                EvaluationState::NotTriggered
            ]
        );
        assert_eq!(
            report.findings[0].finding_id,
            investigation.analyse().findings[0].finding_id
        );
    }

    #[test]
    fn missing_and_ambiguous_inputs_are_not_reported_as_negative_results() {
        let missing = Investigation::examine(
            "case",
            "evidence-2",
            "mail.eml",
            b"Subject: no auth\r\n\r\nbody".to_vec(),
        )
        .unwrap()
        .analyse();
        assert!(missing.findings.is_empty());
        assert_eq!(
            missing
                .evaluations
                .iter()
                .find(|e| e.rule_id == "EF-0001")
                .unwrap()
                .state,
            EvaluationState::NotApplicable
        );
        assert_eq!(
            missing
                .evaluations
                .iter()
                .find(|e| e.rule_id == "EF-0002")
                .unwrap()
                .state,
            EvaluationState::InsufficientEvidence
        );

        let ambiguous = Investigation::examine(
            "case",
            "evidence-3",
            "mail.eml",
            b"From: a@example.org\r\nFrom: b@example.org\r\nReply-To: c@other.example\r\n\r\nbody"
                .to_vec(),
        )
        .unwrap()
        .analyse();
        assert_eq!(
            ambiguous
                .evaluations
                .iter()
                .find(|e| e.rule_id == "EF-0002")
                .unwrap()
                .state,
            EvaluationState::InsufficientEvidence
        );
    }

    #[test]
    fn reported_auth_failure_does_not_treat_body_text_as_a_result() {
        let investigation = Investigation::examine(
            "case",
            "evidence-4",
            "mail.eml",
            b"Subject: pass fail\r\n\r\nspf=fail dkim=fail".to_vec(),
        )
        .unwrap();
        let report = investigation.analyse();
        assert_eq!(
            report
                .evaluations
                .iter()
                .find(|e| e.rule_id == "EF-0001")
                .unwrap()
                .state,
            EvaluationState::NotApplicable
        );
    }

    #[test]
    fn all_ten_existing_non_analytic_trigger_codes_have_explicit_classifications() {
        let cases = [
            (
                "mime-depth-limit",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::InputLimit),
            ),
            (
                "malformed-mime-boundary-declaration",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure),
            ),
            (
                "header-size-limit",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::InputLimit),
            ),
            (
                "header-count-limit",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::InputLimit),
            ),
            ("structured-header-ambiguous", ObservationClass::Structural),
            (
                "structured-header-empty-component",
                ObservationClass::Structural,
            ),
            (
                "invalid-mime-boundary",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure),
            ),
            (
                "unexpected-mime-boundary-delimiter",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure),
            ),
            (
                "missing-mime-boundary-delimiter",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure),
            ),
            (
                "missing-mime-closing-delimiter",
                ObservationClass::Diagnostic(ParserDiagnosticCategory::MalformedStructure),
            ),
        ];
        assert_eq!(
            cases
                .iter()
                .map(|(code, _)| *code)
                .collect::<BTreeSet<_>>()
                .len(),
            10
        );
        for (code, expected) in cases {
            assert_eq!(observation_class(code), expected, "{code}");
        }
        assert_eq!(
            observation_class("future-unknown-code"),
            ObservationClass::Diagnostic(ParserDiagnosticCategory::Unclassified)
        );
    }

    #[test]
    fn operational_catalogue_matches_the_compiled_registry() {
        let documented: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/task-004d3/operational-rule-catalogue.json"
        ))
        .unwrap();
        let actual = serde_json::json!({
            "contract_version": ANALYSIS_CONTRACT_VERSION,
            "rules": registered_rules().metadata(),
        });
        assert_eq!(documented, actual);
    }

    #[test]
    fn dkim_temporal_order_finding_is_scoped_to_one_signature_occurrence() {
        let bytes=b"DKIM-Signature: v=1; a=rsa-sha256; d=example.test; t=2000000000; x=1000000000\r\n\r\nbody".to_vec();
        let report = Investigation::examine("case", "evidence-dkim-time", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "EF-0007")
            .unwrap();
        assert_eq!(finding.source_references.len(), 1);
        assert!(
            finding
                .observation
                .contains("t=2000000000 and x=1000000000")
        );
        assert_eq!(finding.interpretation_confidence, Confidence::Low);
        assert!(
            report
                .temporal_observations
                .iter()
                .any(|value| value.source == TemporalSource::DkimSignatureCreated)
        );
        assert!(
            report
                .temporal_observations
                .iter()
                .any(|value| value.source == TemporalSource::DkimSignatureExpires)
        );
    }

    #[test]
    fn message_date_comparison_uses_latest_positioned_received_occurrence() {
        let bytes=b"Date: Fri, 20 Nov 2026 10:20:00 +0000\r\nReceived: from relay.example (192.0.2.2) by mx.example with ESMTP; Fri, 20 Nov 2026 10:15:00 +0000\r\nReceived: from origin.example (192.0.2.1) by relay.example with ESMTP; Fri, 20 Nov 2026 10:10:00 +0000\r\n\r\nbody".to_vec();
        let report = Investigation::examine("case", "evidence-date-route", "mail.eml", bytes)
            .unwrap()
            .analyse();
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "EF-0008")
            .unwrap();
        assert_eq!(finding.source_references.len(), 2);
        assert!(finding.observation.contains("Received occurrence 1"));
        assert_eq!(report.routing_observations[0].occurrence, 1);
    }

    #[test]
    fn malformed_mime_is_a_diagnostic_not_an_analytic_finding() {
        let bytes = b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n\r\nbody\r\n".to_vec();
        let report = Investigation::examine("case", "evidence-5", "mail.eml", bytes)
            .unwrap()
            .analyse();
        assert!(report.findings.is_empty());
        assert!(report.parser_diagnostics.iter().any(|item| {
            item.code == "malformed-mime-boundary-declaration"
                && matches!(item.category, ParserDiagnosticCategory::MalformedStructure)
                && matches!(item.source_reference.location, Location::Exact { .. })
        }));
    }

    #[test]
    fn a_rule_error_is_recorded_without_creating_a_finding() {
        let investigation = Investigation::examine(
            "case",
            "evidence-6",
            "mail.eml",
            b"Subject: test\r\n\r\nbody".to_vec(),
        )
        .unwrap();
        let registry = RuleRegistry::try_new(vec![Box::new(BrokenTriggeredRule)]).unwrap();
        let report = registry.evaluate(&investigation);
        assert_eq!(report.findings.len(), 0);
        assert_eq!(
            report.evaluations[0].state,
            EvaluationState::EvaluationError
        );
        assert!(
            report.evaluations[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("without a supported finding")
        );
    }

    #[test]
    fn repeated_authentication_headers_keep_distinct_findings_and_references() {
        let message = b"Authentication-Results: mx.one; spf=fail\r\nAuthentication-Results: mx.two; dkim=fail\r\n\r\nbody".to_vec();
        let report = Investigation::examine("case", "evidence-7", "mail.eml", message)
            .unwrap()
            .analyse();
        let authentication = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "EF-0001")
            .collect::<Vec<_>>();
        assert_eq!(authentication.len(), 2);
        assert_ne!(authentication[0].finding_id, authentication[1].finding_id);
        assert_ne!(
            authentication[0].source_references[0].id,
            authentication[1].source_references[0].id
        );
        let evaluation = report
            .evaluations
            .iter()
            .find(|item| item.rule_id == "EF-0001")
            .unwrap();
        assert_eq!(evaluation.finding_ids.len(), 2);
    }

    #[test]
    fn mailbox_message_scopes_are_evaluated_independently() {
        let mailbox = b"From a@example.test Fri Nov 20 10:00:00 2026\nFrom: a@example.test\nReply-To: other@different.example\nAuthentication-Results: mx.one; spf=fail\n\nfirst\n\nFrom b@example.test Fri Nov 20 10:01:00 2026\nFrom: b@example.test\nReply-To: b@example.test\nAuthentication-Results: mx.two; spf=pass\n\nsecond\n".to_vec();
        let investigation =
            Investigation::examine("case", "evidence-8", "mail.mbox", mailbox).unwrap();
        let report = investigation.analyse();
        assert_eq!(report.evaluations.len(), 26);
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.scope.evidence_id == "evidence-8")
        );
        let identities = report
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "EF-0002")
            .collect::<Vec<_>>();
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].scope.message_id, "message-45");
    }

    #[test]
    fn return_path_and_reported_dmarc_rules_preserve_scope_and_uncertainty() {
        let empty = Investigation::examine(
            "case",
            "rp-empty",
            "message.eml",
            b"From: author@example.test\r\nReturn-Path: <>\r\n\r\nbody".to_vec(),
        )
        .unwrap()
        .analyse();
        assert_eq!(
            empty
                .evaluations
                .iter()
                .find(|item| item.rule_id == "EF-0003")
                .unwrap()
                .state,
            EvaluationState::NotApplicable
        );
        assert!(
            empty
                .findings
                .iter()
                .all(|finding| finding.rule_id != "EF-0003")
        );

        let discrepancy = Investigation::examine(
            "case", "dmarc-identity", "message.eml",
            b"From: author@example.test\r\nAuthentication-Results: mx.example; dmarc=pass header.from=other.test\r\n\r\nbody".to_vec(),
        ).unwrap().analyse();
        let finding = discrepancy
            .findings
            .iter()
            .find(|finding| finding.rule_id == "EF-0004")
            .unwrap();
        assert_eq!(finding.priority, InvestigativePriority::Low);
        assert_eq!(finding.interpretation_confidence, Confidence::Low);
        assert_eq!(finding.source_references.len(), 2);
        assert!(
            finding
                .alternative_explanations
                .iter()
                .any(|text| text.contains("forged") || text.contains("transformed"))
        );
    }

    #[test]
    fn authentication_conflicts_are_limited_to_same_header_and_identity() {
        let same_header = Investigation::examine(
            "case", "auth-conflict", "message.eml",
            b"Authentication-Results: mx.example; spf=pass smtp.mailfrom=a@example.test; spf=fail smtp.mailfrom=a@example.test\r\n\r\nbody".to_vec(),
        ).unwrap().analyse();
        assert!(
            same_header
                .findings
                .iter()
                .any(|finding| finding.rule_id == "EF-0005")
        );
        assert_eq!(
            same_header
                .findings
                .iter()
                .find(|finding| finding.rule_id == "EF-0005")
                .unwrap()
                .source_references
                .len(),
            1
        );

        let distinct_reports = Investigation::examine(
            "case", "auth-independent", "message.eml",
            b"Authentication-Results: mx.one; spf=pass smtp.mailfrom=a@example.test\r\nAuthentication-Results: mx.two; spf=fail smtp.mailfrom=a@example.test\r\n\r\nbody".to_vec(),
        ).unwrap().analyse();
        assert!(
            distinct_reports
                .findings
                .iter()
                .all(|finding| finding.rule_id != "EF-0005")
        );
        assert_eq!(
            distinct_reports
                .findings
                .iter()
                .filter(|finding| finding.rule_id == "EF-0001")
                .count(),
            1
        );
    }

    #[test]
    fn identity_alignment_uses_exact_domains_and_marks_relaxed_comparison_indeterminate() {
        let report = Investigation::examine(
            "case", "alignment", "message.eml",
            b"From: author@example.test\r\nAuthentication-Results: mx.example; spf=pass smtp.helo=mail.example.test; dkim=pass header.d=example.test\r\n\r\nbody".to_vec(),
        ).unwrap().analyse();
        let spf = report
            .alignment_observations
            .iter()
            .find(|item| item.mechanism == AuthenticationMechanism::Spf)
            .unwrap();
        assert_eq!(spf.identity_property, "smtp.helo");
        assert_eq!(
            spf.strict_alignment,
            crate::identity_auth::AlignmentState::NotAligned
        );
        assert_eq!(
            spf.relaxed_alignment,
            crate::identity_auth::AlignmentState::Indeterminate
        );
        let dkim = report
            .alignment_observations
            .iter()
            .find(|item| item.mechanism == AuthenticationMechanism::Dkim)
            .unwrap();
        assert_eq!(
            dkim.strict_alignment,
            crate::identity_auth::AlignmentState::Aligned
        );
        assert_eq!(
            dkim.relaxed_alignment,
            crate::identity_auth::AlignmentState::Aligned
        );
    }

    #[test]
    fn authentication_observations_keep_original_mechanism_order() {
        let report = Investigation::examine(
            "case", "auth-order", "message.eml",
            b"From: author@example.test\r\nAuthentication-Results: mx.example; dmarc=pass header.from=example.test; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test\r\n\r\nbody".to_vec(),
        ).unwrap().analyse();
        let order = report
            .authentication_observations
            .iter()
            .filter(|item| item.header_name == "Authentication-Results")
            .map(|item| item.mechanism_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(order, ["dmarc", "spf", "dkim"]);
    }
}
