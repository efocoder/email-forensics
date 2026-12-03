# 06 — Artefact inventory

The core does not implement a general extractor for URLs, domains, email addresses or IP addresses. Items below are actual structured objects/references, not claims of token-level extraction.

| Data type | Extraction | Scope and normalization | Reference precision / limitations |
|---|---|---|---|
| Header occurrence | EvidenceIndex walks parser source maps | Name/value, entity-local case-insensitive occurrence, original order | Exact whole-header end-exclusive original bytes and positions; optional structured output range |
| Structural observation | MIME/formatter parser | Code/message and supported source interval | Exact source range; diagnostic is not necessarily analysis |
| Attachment payload | collect_attachment | Base64, quoted-printable, 7bit, 8bit or binary decoding; size and SHA-256 over decoded bytes | Ref points to encoded payload range, not decoded offsets; binary decoded bytes omitted in JSON |
| Attachment metadata | Content-Disposition filename or Content-Type name parameter | Simple quote removal; output extraction name is separately sanitized | Payload range provenance; RFC2231 continuations/encoded words not complete |
| Received fields | Investigation::routing regex over Received value | From/By host, valid IP inside endpoint comment, protocol, queue id, recipient, last-semicolon timestamp string | One whole Received header ref; no per-token ranges or independent verification |
| Metadata fields | first Subject/From/To/Date in first message | Unfolded string copy | Header ref exists separately; Metadata field itself has no attached ref |
| MIME entity | recursive parser positions and Content-Type | start/end/body_start, parent start, message start, lowercased media, accepted boundary | Offsets preserved; not a complete decoded parameter/semantic model |
| MIME delimiter | active declaration and exact line comparison | opening/intermediate/closing match, nested scope | Exact source and structured delimiter token offsets |
| Evidence reference | EvidenceIndex | ID, investigation/evidence, message/mailbox/embedded/part/header/occurrence context | Exact original or Logical object/limitation |
| Original evidence hash | Rust core | SHA-256 primary, MD5 supplementary | Complete uploaded evidence bytes; no later comparison record |
| Decoded body text | Angular local parsing/decoder | Selected text/plain or text/html part, transfer-decoded | No Rust body artefacts; decoded positions are not original byte positions |
| URL/email/domain/IP tokens outside Received | No general core extractor | None | Syntax highlighting is not extraction and does not create evidence references |

No global artefact deduplication currently exists. Header occurrence references remain distinct and routing returns individual Received observations. Future extraction must preserve occurrence and evidence scope rather than globally merge same-valued artefacts.
