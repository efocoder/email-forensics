# Textual and financial observations

The engine emits descriptive `ContentObservation` values for a limited English set of urgency, secrecy/verification-avoidance, financial, and credential-related terms, HTML comments/forms/password-input declarations, active-content tags, hidden-content declarations and hyperlink display labels. The implementation uses literal deterministic patterns, with occurrence bounds. The labels `financial_term` and `credential_term` do not assert a payment request or credential solicitation.

There is no contextual language understanding, negation handling, language identification, financial account/currency/invoice parser, explicit payment-detail-change rule, or contextual credential-submission rule. A term may appear in a warning, quotation, educational message, legitimate invoice or unrelated context. No presence is not evidence of legitimacy. No textual observation itself is a finding.

The operational rule EF-0009 is independent of these descriptive matches. No additional social engineering rules were registered because the current extraction does not provide defensible context for them.
