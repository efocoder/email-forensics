# 01 — Identity/authentication baseline

## Verified implementation

- `crates/core/src/identity_auth.rs` creates identity, reported-authentication and alignment observations per parsed message.
- `crates/core/src/analysis.rs` evaluates five compiled rules in stable identifier order.
- `crates/email-forensics-server/src/api.rs` returns the typed report from `POST /api/v1/evidence/{id}/analysis`.
- Angular consumes those fields in the Authentication tab; it does not parse or compare identities itself.
- Values are bounded to 128 address items and 256 authentication components. Parsing is a conservative RFC-style subset, not a complete RFC 5322 / RFC 8601 grammar.

## Identity roles

From, Sender, Reply-To, Return-Path, To, Cc, Bcc and Message-ID are retained with message scope and supporting header reference. Return-Path `<>` is classified as an empty reverse path. Original values are the parser's unfolded header values; references identify the complete original header byte range.

## Authentication

Authentication-Results, Authentication-Results-Original, ARC-Authentication-Results, Received-SPF, DKIM-Signature, ARC-Seal and ARC-Message-Signature produce observations. Results remain reported claims. Signature declarations are not verification results. No DNS or external authentication services are called.

## Known limits

Mailbox parsing supports simple addr-specs, quoted display names, comments, groups, encoded display-name words for UTF-8/ASCII/Latin-1 and IDNA domain conversion. Unsupported charsets remain undecoded. Exact lexical token-to-byte mapping is not available; the complete source header is referenced. Organizational/PSL alignment is not established. ARC chain validation and independent SPF/DKIM/DMARC verification are not implemented.
