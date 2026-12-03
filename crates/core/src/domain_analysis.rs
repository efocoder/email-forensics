//! Offline Public Suffix List based registrable-domain observations.
//! This is a comparison aid, not evidence of common ownership.
use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

pub const PSL_VERSION: &str = "2026-06-24_06-18-09_UTC";
pub const PSL_COMMIT: &str = "18ecca5d54471f21918798da451dd8d03a18f3c7";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RegistrableDomain {
    pub ascii_domain: Option<String>,
    pub public_suffix: Option<String>,
    pub status: String,
    pub private_rule_applied: bool,
}

#[derive(Default)]
struct List {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
    private_exact: HashSet<String>,
    private_wildcard: HashSet<String>,
    private_exception: HashSet<String>,
}

static LIST: OnceLock<List> = OnceLock::new();

fn list() -> &'static List {
    LIST.get_or_init(|| {
        let mut rules = List::default();
        let mut private = false;
        for raw in include_str!("../data/public_suffix_list.dat").lines() {
            let line = raw.trim();
            if line == "// ===BEGIN PRIVATE DOMAINS===" {
                private = true;
                continue;
            }
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let rule = if let Some(value) = line.strip_prefix('!') {
                let normalized = normalize_suffix_rule(value);
                if private {
                    &mut rules.private_exception
                } else {
                    &mut rules.exception
                }
                .insert(normalized);
                continue;
            } else if let Some(value) = line.strip_prefix("*.") {
                let normalized = normalize_suffix_rule(value);
                if private {
                    &mut rules.private_wildcard
                } else {
                    &mut rules.wildcard
                }
                .insert(normalized);
                continue;
            } else {
                line
            };
            let normalized = normalize_suffix_rule(rule);
            if private {
                rules.private_exact.insert(normalized);
            } else {
                rules.exact.insert(normalized);
            }
        }
        assert!(
            !rules.exact.is_empty(),
            "bundled Public Suffix List is missing"
        );
        rules
    })
}

fn normalize_suffix_rule(rule: &str) -> String {
    idna::domain_to_ascii(rule)
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_else(|_| rule.to_ascii_lowercase())
}

/// Apply the PSL prevailing-rule algorithm, including the bundled PRIVATE section.
/// Unknown suffixes use the PSL implicit `*` rule and are marked accordingly.
pub fn registrable_domain(host: &str) -> RegistrableDomain {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return invalid("empty_host");
    }
    if trimmed.parse::<IpAddr>().is_ok() || trimmed.starts_with('[') && trimmed.ends_with(']') {
        return RegistrableDomain {
            ascii_domain: None,
            public_suffix: None,
            status: "ip_literal".into(),
            private_rule_applied: false,
        };
    }
    let Ok(ascii) = idna::domain_to_ascii(trimmed) else {
        return invalid("invalid_idna");
    };
    let ascii = ascii.to_ascii_lowercase();
    if ascii.len() > 253
        || ascii
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return invalid("invalid_dns_hostname");
    }
    let labels: Vec<_> = ascii.split('.').collect();
    let rules = list();

    let mut exception: Option<(usize, String, bool)> = None;
    for start in 0..labels.len() {
        let candidate = labels[start..].join(".");
        for (set, private) in [(&rules.exception, false), (&rules.private_exception, true)] {
            if set.contains(&candidate) {
                let count = labels.len() - start;
                if exception.as_ref().is_none_or(|current| count > current.0) {
                    exception = Some((count, candidate.clone(), private));
                }
            }
        }
    }
    let mut best: Option<(usize, String, bool)> = None;
    if let Some((count, _rule, private)) = exception {
        let suffix_count = count.saturating_sub(1);
        let suffix = labels[labels.len() - suffix_count..].join(".");
        let reg = (labels.len() > suffix_count)
            .then(|| labels[labels.len() - suffix_count - 1..].join("."));
        let status = if reg.is_some() {
            "resolved_exception_rule"
        } else {
            "public_suffix_only"
        };
        return RegistrableDomain {
            ascii_domain: reg,
            public_suffix: Some(suffix),
            status: status.into(),
            private_rule_applied: private,
        };
    }
    for start in 0..labels.len() {
        let candidate = labels[start..].join(".");
        for (set, private) in [(&rules.exact, false), (&rules.private_exact, true)] {
            if set.contains(&candidate) {
                let count = labels.len() - start;
                if best.as_ref().is_none_or(|current| count > current.0) {
                    best = Some((count, candidate.clone(), private));
                }
            }
        }
        if start > 0 {
            let suffix = labels[start..].join(".");
            for (set, private) in [(&rules.wildcard, false), (&rules.private_wildcard, true)] {
                if set.contains(&suffix) {
                    let count = labels.len() - start + 1;
                    if best.as_ref().is_none_or(|current| count > current.0) {
                        best = Some((count, labels[start - 1..].join("."), private));
                    }
                }
            }
        }
    }
    let (suffix_count, suffix, private, status) = match best {
        Some((count, suffix, private)) => (count, suffix, private, "resolved_rule"),
        None => (
            1,
            labels.last().copied().unwrap_or_default().to_string(),
            false,
            "resolved_default_rule",
        ),
    };
    let registrable =
        (labels.len() > suffix_count).then(|| labels[labels.len() - suffix_count - 1..].join("."));
    let status = if registrable.is_some() {
        status
    } else {
        "public_suffix_only"
    };
    RegistrableDomain {
        ascii_domain: registrable,
        public_suffix: Some(suffix),
        status: status.into(),
        private_rule_applied: private,
    }
}

fn invalid(status: &str) -> RegistrableDomain {
    RegistrableDomain {
        ascii_domain: None,
        public_suffix: None,
        status: status.into(),
        private_rule_applied: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_icann_private_wildcard_exception_and_unknown_rules() {
        assert_eq!(
            registrable_domain("mail.example.co.uk")
                .ascii_domain
                .as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("tenant.github.io")
                .ascii_domain
                .as_deref(),
            Some("tenant.github.io")
        );
        assert_eq!(
            registrable_domain("www.city.kawasaki.jp")
                .ascii_domain
                .as_deref(),
            Some("city.kawasaki.jp")
        );
        let unknown = registrable_domain("mx.example.unknownsuffix");
        assert_eq!(
            unknown.ascii_domain.as_deref(),
            Some("example.unknownsuffix")
        );
        assert_eq!(unknown.status, "resolved_default_rule");
    }

    #[test]
    fn normalizes_idna_and_rejects_ip_or_invalid_host_input() {
        let unicode = registrable_domain("shop.bücher.example");
        assert_eq!(
            unicode.ascii_domain.as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(registrable_domain("192.0.2.1").status, "ip_literal");
        assert_eq!(
            registrable_domain("bad..example").status,
            "invalid_dns_hostname"
        );
    }
}
