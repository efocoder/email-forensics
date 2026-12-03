//! Bounded, offline parsing of reported trace properties and mail timestamps.
//! All values remain claims from the examined message, not verified events.
use crate::{
    evidence::EvidenceReference,
    investigation::{HeaderField, Investigation, RoutingHop},
};
use regex::Regex;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_TRACE_VALUE: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalSource {
    MessageDate,
    Received,
    DkimSignatureCreated,
    DkimSignatureExpires,
    Arc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalStatus {
    Parsed,
    UnknownOffset,
    Malformed,
    Unsupported,
}

#[derive(Debug, Clone, Serialize)]
pub struct TemporalObservation {
    pub id: String,
    pub evidence_id: String,
    pub message_id: String,
    pub source: TemporalSource,
    pub header_name: String,
    pub header_occurrence: Option<usize>,
    pub original_value: String,
    pub normalized_utc: Option<String>,
    pub unix_seconds: Option<i64>,
    pub original_offset: Option<String>,
    pub precision: String,
    pub status: TemporalStatus,
    pub comparability: Comparability,
    pub limitation: Option<String>,
    pub source_reference: EvidenceReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuityState {
    ReportedEndpointMatch,
    Discontinuous,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutingContinuityObservation {
    pub earlier_hop_id: String,
    pub later_hop_id: String,
    pub state: ContinuityState,
    pub explanation: String,
    pub source_references: Vec<EvidenceReference>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparability {
    Comparable,
    PartiallyComparable,
    Indeterminate,
    Invalid,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportedInterval {
    pub earlier_hop_id: String,
    pub later_hop_id: String,
    pub signed_seconds: Option<i64>,
    pub comparability: Comparability,
    pub explanation: String,
    pub source_references: Vec<EvidenceReference>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClassification {
    PrivateUse,
    Loopback,
    LinkLocal,
    Unspecified,
    Multicast,
    Documentation,
    SharedAddressSpace,
    UniqueLocal,
    OtherOrUnclassified,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportedIpObservation {
    pub address: String,
    pub classification: IpClassification,
    pub attribution: String,
}

pub fn parse_received_headers(headers: &[&HeaderField]) -> Vec<RoutingHop> {
    let mut received = headers
        .iter()
        .copied()
        .filter(|h| h.routing())
        .collect::<Vec<_>>();
    received.sort_by_key(|h| h.reference.context.occurrence.unwrap_or(usize::MAX));
    received
        .into_iter()
        .enumerate()
        .map(|(i, header)| {
            let value = header.value.trim();
            let timestamp_at = final_top_level_semicolon(value);
            let (clauses, timestamp) = timestamp_at.map_or((value, None), |at| {
                (&value[..at], nonempty(&value[at + 1..]))
            });
            let words = top_level_words(clauses)
                .into_iter()
                .filter(|(word, _, _)| {
                    matches!(
                        word.to_ascii_lowercase().as_str(),
                        "from" | "by" | "via" | "with" | "id" | "for"
                    )
                })
                .collect::<Vec<_>>();
            let mut from = None;
            let mut by = None;
            let mut protocol = None;
            let mut via = None;
            let mut queue = None;
            let mut recipient = None;
            let mut from_ips = Vec::new();
            let mut by_ips = Vec::new();
            for (idx, (word, start, end)) in words.iter().enumerate() {
                let next = words
                    .get(idx + 1)
                    .map(|(_, s, _)| *s)
                    .unwrap_or(clauses.len());
                let value_start = *end;
                match word.to_ascii_lowercase().as_str() {
                    "from" if from.is_none() => {
                        let (host, ips) = endpoint(&clauses[value_start..next]);
                        from = host;
                        from_ips = ips;
                    }
                    "by" if by.is_none() => {
                        let (host, ips) = endpoint(&clauses[value_start..next]);
                        by = host;
                        by_ips = ips;
                    }
                    "with" if protocol.is_none() => {
                        protocol = first_atom(&clauses[value_start..next])
                    }
                    "via" if via.is_none() => via = first_atom(&clauses[value_start..next]),
                    "id" if queue.is_none() => queue = first_atom(&clauses[value_start..next]),
                    "for" if recipient.is_none() => {
                        recipient = first_atom(&clauses[value_start..next])
                    }
                    _ => {
                        let _ = start;
                    }
                }
            }
            let timestamp = timestamp
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            let occurrence = header.reference.context.occurrence.unwrap_or(i + 1);
            let message_id = header
                .reference
                .context
                .message_id
                .clone()
                .unwrap_or_default();
            let reported_ip = (from_ips.len() == 1).then(|| from_ips[0].clone());
            let reported_by_ip = (by_ips.len() == 1).then(|| by_ips[0].clone());
            let parse_status = if value.len() > MAX_TRACE_VALUE {
                "unsupported_limit"
            } else if from.is_some() && by.is_some() {
                "parsed"
            } else if from.is_some() || by.is_some() {
                "partially_parsed"
            } else {
                "malformed"
            };
            let ip_attribution = match from_ips.len() {
                0 => "unavailable",
                1 => "reported_in_from_clause",
                _ => "multiple_reported_values_in_from_clause",
            };
            let by_ip_attribution = match by_ips.len() {
                0 => "unavailable",
                1 => "reported_in_by_clause",
                _ => "multiple_reported_values_in_by_clause",
            };
            RoutingHop {
                id: format!("{message_id}:received:{occurrence}"),
                message_id,
                header_position: occurrence,
                occurrence,
                value: header.value.clone(),
                from: from.clone(),
                by: by.clone(),
                reported_ip: reported_ip.clone(),
                reported_by_ip: reported_by_ip.clone(),
                reported_ips: from_ips,
                reported_by_ips: by_ips,
                reported_ip_classification: reported_ip.as_deref().map(ip_classification),
                reported_by_ip_classification: reported_by_ip.as_deref().map(ip_classification),
                ip_attribution: ip_attribution.into(),
                by_ip_attribution: by_ip_attribution.into(),
                parse_status: parse_status.into(),
                via,
                protocol,
                queue_id: queue,
                recipient,
                original_timestamp: timestamp,
                reference: header.reference.clone(),
            }
        })
        .collect()
}

fn nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

/// Finds Received's timestamp separator without treating a quoted/commented semicolon as syntax.
fn final_top_level_semicolon(value: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut last = None;
    for (i, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (quoted || depth > 0) {
            escaped = true;
            continue;
        }
        if ch == '"' && depth == 0 {
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' if depth > 0 => depth -= 1,
            ';' if depth == 0 => last = Some(i),
            _ => {}
        }
    }
    last
}

/// Returns syntax words outside quoted strings and nested comments, bounded by input length.
fn top_level_words(value: &str) -> Vec<(String, usize, usize)> {
    if value.len() > MAX_TRACE_VALUE {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = None;
    for (i, ch) in value
        .char_indices()
        .chain(std::iter::once((value.len(), ' ')))
    {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (quoted || depth > 0) {
            escaped = true;
            continue;
        }
        if ch == '"' && depth == 0 {
            quoted = !quoted;
            continue;
        }
        if quoted {
            continue;
        }
        if ch == '(' {
            if depth == 0
                && let Some(s) = start.take()
            {
                out.push((value[s..i].to_string(), s, i));
            }
            depth = depth.saturating_add(1);
            continue;
        }
        if ch == ')' && depth > 0 {
            depth -= 1;
            continue;
        }
        if depth > 0 {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            out.push((value[s..i].to_string(), s, i));
        }
    }
    out
}

fn endpoint(value: &str) -> (Option<String>, Vec<String>) {
    let value = value.trim_start();
    let end = value
        .find(char::is_whitespace)
        .or_else(|| value.find('('))
        .unwrap_or(value.len());
    if end == 0 {
        return (None, vec![]);
    }
    let host = value[..end].trim_matches(['<', '>']).to_string();
    let tail = &value[end..];
    let mut ips = Vec::new();
    let mut pos = 0;
    while let Some(open) = tail[pos..].find('(') {
        let from = pos + open;
        let Some(close_rel) = tail[from + 1..].find(')') else {
            break;
        };
        let close = from + 1 + close_rel;
        let comment = &tail[from + 1..close];
        for candidate in ip_candidates(comment) {
            if !ips.contains(&candidate) {
                ips.push(candidate);
            }
        }
        pos = close + 1;
    }
    let host_value = host.trim_matches(['[', ']']);
    let host_value = host_value
        .strip_prefix("IPv6:")
        .or_else(|| host_value.strip_prefix("ipv6:"))
        .unwrap_or(host_value);
    let host_ip = host_value.parse::<IpAddr>().ok().map(|v| v.to_string());
    if let Some(ip) = host_ip {
        ips.insert(0, ip);
    }
    (Some(host), ips)
}

fn first_atom(value: &str) -> Option<String> {
    let value = value.trim_start();
    let end = value
        .find(char::is_whitespace)
        .or_else(|| value.find('('))
        .unwrap_or(value.len());
    let s = value[..end].trim_matches(['(', ')', '"']);
    (!s.is_empty()).then(|| s.to_string())
}

fn ip_candidates(value: &str) -> Vec<String> {
    let re = Regex::new(
        r"(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|IPv6:[0-9a-f:.]+|\[(?:IPv6:)?[0-9a-f:.]+\])",
    )
    .expect("constant IP pattern");
    re.find_iter(value)
        .filter_map(|m| {
            let raw = m.as_str();
            let inner = raw.trim_matches(['[', ']']);
            let inner = inner
                .strip_prefix("IPv6:")
                .or_else(|| inner.strip_prefix("ipv6:"))
                .unwrap_or(inner);
            inner.parse::<IpAddr>().ok().map(|ip| {
                if ip.is_ipv6() && raw.starts_with('[') {
                    raw.to_string()
                } else {
                    ip.to_string()
                }
            })
        })
        .collect()
}

pub fn parse_temporal(
    value: &str,
) -> (
    Option<i64>,
    Option<String>,
    Option<String>,
    String,
    TemporalStatus,
    Option<String>,
) {
    if value.len() > 2048 {
        return (
            None,
            None,
            None,
            "unknown".into(),
            TemporalStatus::Unsupported,
            Some("Timestamp exceeds the parser limit.".into()),
        );
    }
    let clean = strip_comments(value).trim().to_string();
    let re=Regex::new(r"(?i)^(?:[a-z]{3,9},\s*)?(\d{1,2})\s+([a-z]{3})\s+(\d{4})\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d+))?\s+([+-]\d{2}:?\d{2}|UT|UTC|GMT)$").expect("constant mail date pattern");
    let Some(c) = re.captures(&clean) else {
        let unknown = Regex::new(r"(?i)\s-0000$").unwrap().is_match(&clean);
        return (
            None,
            None,
            None,
            "unknown".into(),
            if unknown {
                TemporalStatus::UnknownOffset
            } else {
                TemporalStatus::Malformed
            },
            Some(if unknown {
                "The -0000 offset does not establish a known local time zone.".into()
            } else {
                "Timestamp is outside the supported RFC-style date subset.".into()
            }),
        );
    };
    let n = |i| {
        c.get(i)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(-1)
    };
    let (day, year, hour, minute, second) = (n(1), n(3), n(4), n(5), n(6));
    let month = match c.get(2).unwrap().as_str().to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => 0,
    };
    if !(1..=31).contains(&day)
        || month == 0
        || !(1601..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || day > days_in_month(year, month)
    {
        return (
            None,
            None,
            None,
            "second".into(),
            TemporalStatus::Malformed,
            Some("Date or time component is invalid or unsupported.".into()),
        );
    }
    let offset = c.get(8).unwrap().as_str();
    if offset == "-0000" || offset == "-00:00" {
        return (
            None,
            None,
            Some(offset.to_string()),
            "unknown".into(),
            TemporalStatus::UnknownOffset,
            Some("The -0000 offset does not establish a known local time zone.".into()),
        );
    }
    let offset_seconds = if offset.eq_ignore_ascii_case("UT")
        || offset.eq_ignore_ascii_case("UTC")
        || offset.eq_ignore_ascii_case("GMT")
    {
        0
    } else {
        let sign = if offset.starts_with('-') { -1 } else { 1 };
        let digits = offset[1..].replace(':', "");
        let hh = digits
            .get(..2)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(99);
        let mm = digits
            .get(2..4)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(99);
        if hh > 23 || mm > 59 {
            return (
                None,
                None,
                None,
                "second".into(),
                TemporalStatus::Malformed,
                Some("Numeric time-zone offset is outside supported bounds.".into()),
            );
        }
        sign * (hh * 3600 + mm * 60)
    };
    let days = days_from_civil(year, month, day);
    let utc = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    let precision = if let Some(frac) = c.get(7) {
        format!("fractional_{}digits", frac.as_str().len())
    } else {
        "second".into()
    };
    let normalized = if let Some(frac) = c.get(7) {
        format!(
            "{}.{}",
            format_utc(utc).trim_end_matches('Z'),
            frac.as_str()
        ) + "Z"
    } else {
        format_utc(utc)
    };
    (
        Some(utc),
        Some(normalized),
        Some(offset.to_string()),
        precision,
        TemporalStatus::Parsed,
        None,
    )
}

fn strip_comments(value: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            if depth == 0 {
                out.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' && depth > 0 {
            escaped = true;
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}
fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 => {
            if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += if m <= 2 { 1 } else { 0 };
    (y, m, d)
}
fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86400);
    let rem = seconds.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn ip_classification(address: &str) -> IpClassification {
    let value = address.trim_matches(['[', ']']);
    let value = value
        .strip_prefix("IPv6:")
        .or_else(|| value.strip_prefix("ipv6:"))
        .unwrap_or(value);
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => classify_v4(ip),
        Ok(IpAddr::V6(ip)) => classify_v6(ip),
        Err(_) => IpClassification::OtherOrUnclassified,
    }
}
fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let a = u32::from(ip);
    let n = u32::from(Ipv4Addr::from(net));
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    a & mask == n & mask
}
fn classify_v4(ip: Ipv4Addr) -> IpClassification {
    if ip.is_unspecified() {
        return IpClassification::Unspecified;
    }
    if ip.is_loopback() {
        return IpClassification::Loopback;
    }
    if ip.is_link_local() {
        return IpClassification::LinkLocal;
    }
    if ip.is_private() {
        return IpClassification::PrivateUse;
    }
    if ip.is_multicast() {
        return IpClassification::Multicast;
    }
    if in_v4(ip, [192, 0, 2, 0], 24)
        || in_v4(ip, [198, 51, 100, 0], 24)
        || in_v4(ip, [203, 0, 113, 0], 24)
    {
        return IpClassification::Documentation;
    }
    if in_v4(ip, [100, 64, 0, 0], 10) {
        return IpClassification::SharedAddressSpace;
    }
    IpClassification::OtherOrUnclassified
}
fn classify_v6(ip: Ipv6Addr) -> IpClassification {
    if ip.is_unspecified() {
        return IpClassification::Unspecified;
    }
    if ip.is_loopback() {
        return IpClassification::Loopback;
    }
    if ip.is_multicast() {
        return IpClassification::Multicast;
    }
    let s = ip.segments();
    if s[0] & 0xffc0 == 0xfe80 {
        return IpClassification::LinkLocal;
    }
    if s[0] & 0xfe00 == 0xfc00 {
        return IpClassification::UniqueLocal;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return IpClassification::Documentation;
    }
    IpClassification::OtherOrUnclassified
}

pub fn temporal_observations(inv: &Investigation, message_id: &str) -> Vec<TemporalObservation> {
    let selected = inv
        .headers
        .iter()
        .filter(|h| {
            h.message_header && h.reference.context.message_id.as_deref() == Some(message_id)
        })
        .collect::<Vec<_>>();
    let mut observations = selected
        .iter()
        .filter_map(|h| {
            let name = h.name.to_ascii_lowercase();
            let source = match name.as_str() {
                "date" => TemporalSource::MessageDate,
                "received" => TemporalSource::Received,
                _ => return None,
            };
            let raw = if name == "received" {
                final_top_level_semicolon(&h.value).map(|at| h.value[at + 1..].trim())?
            } else {
                h.value.as_str()
            };
            let (secs, utc, offset, precision, status, limitation) = parse_temporal(raw);
            let comparability = match (status, precision.as_str()) {
                (TemporalStatus::Parsed, "second") => Comparability::Comparable,
                (TemporalStatus::Parsed, _) => Comparability::PartiallyComparable,
                (TemporalStatus::Malformed, _) => Comparability::Invalid,
                _ => Comparability::Indeterminate,
            };
            let evidence_id = inv.metadata.id.clone();
            Some(TemporalObservation {
                id: format!(
                    "{}:{}:{}",
                    message_id,
                    name,
                    h.reference.context.occurrence.unwrap_or(1)
                ),
                evidence_id,
                message_id: message_id.into(),
                source,
                header_name: h.name.clone(),
                header_occurrence: h.reference.context.occurrence,
                original_value: raw.to_string(),
                normalized_utc: utc,
                unix_seconds: secs,
                original_offset: offset,
                precision,
                status,
                comparability,
                limitation,
                source_reference: h.reference.clone(),
            })
        })
        .collect::<Vec<_>>();
    let authentication =
        crate::identity_auth::authentication_observations(&selected, &inv.metadata.id, message_id);
    for auth in authentication {
        let header = selected
            .iter()
            .copied()
            .find(|h| h.reference.id == auth.source_reference.id);
        let Some(header) = header else { continue };
        for property in &auth.properties {
            let name = property.name.to_ascii_lowercase();
            let source = match (auth.mechanism, name.as_str()) {
                (crate::identity_auth::AuthenticationMechanism::DkimSignature, "t") => {
                    TemporalSource::DkimSignatureCreated
                }
                (crate::identity_auth::AuthenticationMechanism::DkimSignature, "x") => {
                    TemporalSource::DkimSignatureExpires
                }
                (crate::identity_auth::AuthenticationMechanism::ArcSeal, "t") => {
                    TemporalSource::Arc
                }
                _ => continue,
            };
            let Ok(seconds) = property.value.trim().parse::<i64>() else {
                continue;
            };
            observations.push(TemporalObservation{id:format!("{}:{}:{}:{}",message_id,header.name.to_ascii_lowercase(),header.reference.context.occurrence.unwrap_or(1),name),evidence_id:inv.metadata.id.clone(),message_id:message_id.into(),source,header_name:header.name.clone(),header_occurrence:header.reference.context.occurrence,original_value:property.value.clone(),normalized_utc:Some(format_utc(seconds)),unix_seconds:Some(seconds),original_offset:None,precision:"second".into(),status:TemporalStatus::Parsed,comparability:Comparability::Comparable,limitation:Some("This numeric Unix-time parameter is an unverified value reported in the signature header; it does not verify the signature or its historical validity.".into()),source_reference:header.reference.clone()});
        }
    }
    observations.sort_by(|a, b| {
        (a.source_reference.context.occurrence, a.id.as_str())
            .cmp(&(b.source_reference.context.occurrence, b.id.as_str()))
    });
    observations
}

pub fn continuity_observations(hops: &[RoutingHop]) -> Vec<RoutingContinuityObservation> {
    let mut result = Vec::new();
    for pair in hops.windows(2) {
        let later = &pair[0];
        let earlier = &pair[1];
        let state = match (&later.from, &earlier.by) {
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
                ContinuityState::ReportedEndpointMatch
            }
            (Some(_), Some(_)) => ContinuityState::Discontinuous,
            _ => ContinuityState::Indeterminate,
        };
        let explanation = match state {
            ContinuityState::ReportedEndpointMatch => {
                "Adjacent reported endpoint names match; identity is not independently verified."
                    .into()
            }
            ContinuityState::Discontinuous => {
                "Adjacent reported endpoint names differ; no unreported connection is inferred."
                    .into()
            }
            ContinuityState::Indeterminate => {
                "Endpoint information is insufficient to compare these reports.".into()
            }
        };
        result.push(RoutingContinuityObservation {
            earlier_hop_id: format!("received-{}", earlier.occurrence),
            later_hop_id: format!("received-{}", later.occurrence),
            state,
            explanation,
            source_references: vec![earlier.reference.clone(), later.reference.clone()],
        });
    }
    result
}

pub fn reported_intervals(
    hops: &[RoutingHop],
    temporal: &[TemporalObservation],
) -> Vec<ReportedInterval> {
    let mut result = Vec::new();
    for pair in hops.windows(2) {
        let later = &pair[0];
        let earlier = &pair[1];
        let a = temporal.iter().find(|t| {
            t.source == TemporalSource::Received && t.header_occurrence == Some(later.occurrence)
        });
        let b = temporal.iter().find(|t| {
            t.source == TemporalSource::Received && t.header_occurrence == Some(earlier.occurrence)
        });
        let (signed_seconds, comparability, explanation) = match (a, b) {
            (None, _) | (_, None) => (
                None,
                Comparability::Unavailable,
                "One or both adjacent hops do not report a timestamp.".into(),
            ),
            (Some(x), Some(y))
                if x.status != TemporalStatus::Parsed || y.status != TemporalStatus::Parsed =>
            {
                (
                    None,
                    Comparability::Invalid,
                    "One or both timestamp values are malformed or have an unknown offset.".into(),
                )
            }
            (Some(x), Some(y)) => {
                let value = Some(x.unix_seconds.unwrap() - y.unix_seconds.unwrap());
                if x.comparability == Comparability::Comparable
                    && y.comparability == Comparability::Comparable
                {
                    (value,Comparability::Comparable,"Difference between comparable reported hop timestamps; not measured network latency.".into())
                } else {
                    (value,Comparability::PartiallyComparable,"Reported interval uses whole-second values because source precision includes fractions; not measured network latency.".into())
                }
            }
        };
        result.push(ReportedInterval {
            earlier_hop_id: format!("received-{}", earlier.occurrence),
            later_hop_id: format!("received-{}", later.occurrence),
            signed_seconds,
            comparability,
            explanation,
            source_references: vec![earlier.reference.clone(), later.reference.clone()],
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::Investigation;
    #[test]
    fn parses_offsets_and_unknown_negative_zero() {
        let (a, utc, off, _, status, _) = parse_temporal("Fri, 20 Nov 2026 10:15:00 +0000");
        assert_eq!(a, Some(1795169700));
        assert_eq!(utc.as_deref(), Some("2026-11-20T10:15:00Z"));
        assert_eq!(off.as_deref(), Some("+0000"));
        assert_eq!(status, TemporalStatus::Parsed);
        assert_eq!(
            parse_temporal("20 Nov 2026 10:15:00 -0000").4,
            TemporalStatus::UnknownOffset
        );
    }

    #[test]
    fn fractional_timestamp_text_is_preserved_for_partial_precision() {
        let (seconds, utc, _, precision, status, _) =
            parse_temporal("Fri, 20 Nov 2026 10:15:00.125 +0000");
        assert!(seconds.is_some());
        assert_eq!(utc.as_deref(), Some("2026-11-20T10:15:00.125Z"));
        assert_eq!(precision, "fractional_3digits");
        assert_eq!(status, TemporalStatus::Parsed);
    }
    #[test]
    fn rejects_impossible_dates_and_supports_comments() {
        assert_eq!(
            parse_temporal("31 Feb 2026 10:15:00 +0000").4,
            TemporalStatus::Malformed
        );
        assert_eq!(
            parse_temporal("Fri (gateway) 20 Nov 2026 10:15:00 +0000").0,
            None
        );
        assert_eq!(
            strip_comments("Fri, 20 Nov 2026 10:15:00 (from mx) +0000"),
            "Fri, 20 Nov 2026 10:15:00  +0000"
        );
    }
    #[test]
    fn classifies_special_ip_ranges() {
        assert_eq!(
            ip_classification("192.0.2.3"),
            IpClassification::Documentation
        );
        assert_eq!(
            ip_classification("100.64.2.3"),
            IpClassification::SharedAddressSpace
        );
        assert_eq!(ip_classification("fc00::1"), IpClassification::UniqueLocal);
        assert_eq!(
            ip_classification("2001:db8::1"),
            IpClassification::Documentation
        );
    }

    #[test]
    fn received_parser_keeps_endpoint_ip_attribution_and_occurrence_order() {
        let bytes = b"Received: from relay.example.net (192.0.2.44) (IPv6:2001:db8::1) by mx.example (198.51.100.20) with ESMTPS id Q123 for <user@example.net>; Fri, 20 Nov 2026 10:15:00 +0000\r\nReceived: from source.example (203.0.113.8) by relay.example.net with ESMTP; Fri, 20 Nov 2026 10:14:58 +0000\r\n\r\nbody".to_vec();
        let investigation = Investigation::examine("case", "evidence", "mail.eml", bytes).unwrap();
        let hops = investigation.routing();
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].from.as_deref(), Some("relay.example.net"));
        assert_eq!(hops[0].by.as_deref(), Some("mx.example"));
        assert_eq!(hops[0].reported_ips, ["192.0.2.44", "2001:db8::1"]);
        assert_eq!(hops[0].reported_by_ips, ["198.51.100.20"]);
        assert_eq!(hops[0].protocol.as_deref(), Some("ESMTPS"));
        assert_eq!(hops[0].queue_id.as_deref(), Some("Q123"));
        assert_eq!(hops[0].occurrence, 1);
        assert_eq!(hops[1].occurrence, 2);
    }

    #[test]
    fn negative_interval_rule_uses_source_header_order_and_both_references() {
        let bytes = b"Received: from relay.example (192.0.2.1) by mx.example with ESMTP; Fri, 20 Nov 2026 10:14:00 +0000\r\nReceived: from sender.example (192.0.2.2) by relay.example with ESMTP; Fri, 20 Nov 2026 10:15:00 +0000\r\n\r\nbody".to_vec();
        let investigation = Investigation::examine("case", "evidence", "mail.eml", bytes).unwrap();
        let report = investigation.analyse();
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.rule_id == "EF-0006")
            .unwrap();
        assert_eq!(finding.source_references.len(), 2);
        assert!(finding.observation.contains("-60 seconds"));
        assert_eq!(report.routing_observations[0].occurrence, 1);
        assert_eq!(report.reported_intervals[0].signed_seconds, Some(-60));
        assert_eq!(
            report.temporal_observations[0].normalized_utc.as_deref(),
            Some("2026-11-20T10:14:00Z")
        );
    }

    #[test]
    fn endpoint_name_mismatch_is_reported_as_discontinuous_without_inventing_a_link() {
        let bytes=b"Received: from relay.example by mx.example with ESMTP; Fri, 20 Nov 2026 10:15:00 +0000\r\nReceived: from origin.example by unseen-gateway.example with ESMTP; Fri, 20 Nov 2026 10:14:00 +0000\r\n\r\nbody".to_vec();
        let investigation =
            Investigation::examine("case", "evidence-gap", "mail.eml", bytes).unwrap();
        let hops = investigation.routing();
        let observations = continuity_observations(&hops);
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].state, ContinuityState::Discontinuous);
        assert_eq!(observations[0].source_references.len(), 2);
    }
}
