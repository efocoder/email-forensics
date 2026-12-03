# Shared Email Highlighting Contract

This editor-independent contract keeps the native VS Code-compatible editor and Angular evidence viewer aligned. The canonical standard-header inventory is [`email-header-categories.json`](email-header-categories.json). Editor-specific implementations may differ in grammar technology, but category and context rules must remain equivalent.

## Header categories

| Semantic category | Canonical identifiers | VS Code token | Ordinary value treatment |
|---|---|---|---|---|
| Sender and reply | All canonical `sender` headers, including Reply-To, Resent-Reply-To and Return-Path | `emailHeaderSender` | Plain |
| Recipient | `recipient` headers | `emailHeaderRecipient` | Plain |
| Routing | `routing` headers | `emailHeaderRouting` | Plain |
| Authentication | `authentication` headers | `emailHeaderAuthentication` | Plain except parsed result atoms |
| Identification | `identification` headers | `emailHeaderIdentification` | Plain |
| MIME and content | `mime` headers | `emailHeaderMime` | Plain except a declared multipart boundary |
| Security | `security` headers | `emailHeaderSecurity` | Plain |
| Client | `client` headers | `emailHeaderClient` | Plain |
| Mailing list | `list` headers | `emailHeaderList` | Plain |
| Arbitrary X-header | Any unlisted `X-*` field | `emailHeaderCustom` | Plain |
| Other header | Any other unlisted field | `emailHeaderUnknown` | Plain |
| Envelope destination | Return-Path (canonical sender category) | `emailHeaderSender` | Plain |

The field name and colon share a category. Header matching is case-insensitive. Repeated fields remain separate occurrences. Folded continuation lines are values and are not recoloured as header keys.

## Authentication context

Only `Authentication-Results`, `Authentication-Results-Original`, `ARC-Authentication-Results` and the leading result atom of `Received-SPF` can carry result tokens. In a results field, SPF, DKIM, DMARC or ARC is a mechanism only when it is the left side of a recognized `mechanism=result` atom. The value token is then classified as:

- `pass`: green semantic success.
- `fail`, `permerror`: red semantic failure.
- `softfail`, `temperror`, `policy`: amber caution.
- `none`, `neutral`: neutral styling.

This is a reported observation, not cryptographic verification. Signature parameters in DKIM-Signature, ARC-Seal and ARC-Message-Signature are not authentication outcomes. Ordinary headers and body text containing these words stay plain.

## MIME boundary context

A boundary declaration is highlighted only on a multipart Content-Type field. Opening, intermediate and closing delimiters are highlighted only when they exactly match a boundary active in the current MIME scope; matching is case-sensitive. Nested multipart scopes close independently. Boundary-like body text without an active declaration stays plain. The native VS Code provider uses a bounded lexical scope walk over headers and boundary lines, not a MIME decoder or forensic parser. The Angular viewer uses parser-provided exact delimiter ranges from the forensic API.

The declaration and opening marker use the shared boundary category. A closing marker uses that category with closing emphasis. Authentication success/failure/caution/neutral semantics map to green/red/amber/neutral in the Angular viewer. Native VS Code uses semantic-token fallbacks aligned with this contract and applies VS Code theme-aware success, error, warning and foreground decorations to result values so a theme cannot render a reported failure as a success colour. The active editor theme supplies the concrete shades.

## Structured source and source positions

Structured header output is a derivative: semicolon-separated logical components may be wrapped while preserving component order and quoted/escaped semicolons. It never replaces or mutates the evidence bytes. Original byte ranges are end-exclusive and authoritative. VS Code semantic tokens use document UTF-16 line/column positions; conversion must not rewrite evidence or claim derived positions as original offsets. Angular selected-range decorations remain layered over semantic decorations without replacing their foreground color.

## Implementations and tests

- Native VS Code: `vscode-email-forensics/language/email.tmLanguage.json` plus `src/language/highlighting.ts`.
- Embedded/browser workspace: `email-forensics-ui/src/app/evidence/source-viewer.component.ts` and its CSS classes.
- Fixtures: the byte-identical `operation-false-invoice-highlighting.eml` copy in Rust, VS Code and Angular test trees, and the existing synthetic nested MIME sample. The supplied fixture uses CRLF and reserved domains/documentation IPs. No real evidence is used.

`vscode-email-forensics/scripts/check-workspace-parity.mjs` checks the three copies of the canonical header category inventory in the retained workspace. Native TextMate/semantic-token rendering and Angular decorations are verified through their own tests; theme systems may render different concrete shades while preserving the shared semantic meanings.
