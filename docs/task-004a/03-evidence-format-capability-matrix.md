# 03 — Evidence format capability matrix

“Internet message” is the implemented permissive UTF-8/header-framing path, not complete RFC conformance. Extension associations do not prove parser support.

| Format | Status | Actual detection and processing | References/tests/limitations |
|---|---|---|---|
| EML | Partially implemented | Normal API import; core falls through to InternetMessage unless EMLX/MBOX framing recognized | Header/MIME/attachment refs; synthetic tests. Not complete RFC parser; no first-class core decoded body model |
| EMLX | Partially implemented | emlx_bounds recognizes decimal byte count and parses bounded message payload | Original file hash includes wrapper; only framing test; Apple plist/footer variants need coverage |
| MBOX | Partially implemented | mbox_ranges requires at least two strict envelope lines at start/after blank line and checks a fixed weekday/month/date shape | Message IDs/ranges use original offsets; fixtures/UI test. Subset of mboxo/rd/variant rules; separator ambiguity/escaping not complete |
| MBX | Partially implemented | API permits; no distinct MBX parser; content only recognized as the core MBOX subset else falls through as one message | No separate MBX variant test |
| MIME, RFC822, EMAIL, MAIL | Partially implemented as message candidates | No separate container format; UTF-8 stream enters InternetMessage path | Standard header/MIME handling only; no independent media/type detector |
| MHT/MHTML | Recognised but unsupported | API rejects suffix with 415; no archive parser | Extension metadata selectors exist; unsupported behavior needs current custom-editor GUI confirmation |
| MSG | Recognised but unsupported | API rejects suffix with 415; no binary OLE MSG parser | Extension selector exists, no parser |
| PST/OST | Recognised but unsupported | API rejects suffix with 415 | No container/message inventory |
| Maildir | Not implemented | No directory input or directory scanner | None |
| Extensionless | Partially implemented | Core fallback treats valid UTF-8 as InternetMessage candidate; API accepts ordinary name; VS Code does not default-associate | No explicit ambiguous-format result |
| Plain-text header export | Unable to verify as distinct format | Generic header block may parse before blank separator | No format type or explicit fixture |
| Embedded RFC822 | Partially implemented | Unencoded message/rfc822 and message/global recursively parse; encoded parts do not get decoded and reparsed in core | Message/MIME ancestry refs; limited nested tests |

Sources: crates/core/src/lib.rs (detect_evidence_format, format_document, emlx_bounds, mbox_ranges, format_entity); API validate_supported_name and import in crates/email-forensics-server/src/api.rs; custom editor selectors in VS Code package.json.
