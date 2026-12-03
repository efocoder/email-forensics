# 07 — Evidence integrity and provenance audit

## Observed byte/hash behavior

- Axum reads a bounded body, copies those bytes to source, and passes that vector to Investigation::examine. Investigation retains original bytes.
- format_email calculates SHA-256 over its exact input before producing the structured derivative. Investigation calculates MD5 over the same source slice. Metadata size is source.len().
- Evidence references carry evidence ID and original SHA-256. Exact locations use end-exclusive original byte ranges. Structured byte ranges are a separate optional derivative location.
- Attachment SHA-256 is over decoded attachment bytes. Its reference maps to encoded source payload; it is not the evidence-file hash.
- Current tests verify source hash preservation across synthetic browser/runtime examination and attachment checks; new Rust MD5 tests cover standard vectors, API metadata and exact-source hash equality.

## State distinctions

| State | Current support |
|---|---|
| Hash calculated | Yes: complete input on examination; decoded attachment payload |
| Hash recorded | Yes, in session Metadata/reference context |
| Recalculated and compared later | No API/action |
| Mismatch state | No |
| Hardware write-block/acquisition guarantee | No |
| Persistent chain-of-custody event log | No |

The server stores evidence in session memory rather than durable case storage. The source vector is immutable in Investigation and UI views are read-only, but this does not establish pre-import state or guarantee the editor's source file was unchanged before byte registration.

## Provenance scope

EvidenceReference contains investigation/evidence IDs, original SHA-256, message ID, parent mailbox/embedded message, MIME part, header name, occurrence and Exact or Logical location. MBOX ranges are derived from current separator detection. There is no acquisition operator/source/device/time, import time, filesystem timestamps, custody event or transfer log. Container hash covers original uploaded MBOX/EMLX bytes; no independent original-byte message hash exists.

## Risks and requirements

1. Machine Metadata has hashes but no explicit verification-state enum. UI caveat does not prevent other clients from treating calculated as reverified. Add scope/state contract in 004F.
2. MBOX splitting needs ground-truth tests for separator-like body lines, mboxrd escaping and variants.
3. Decoded Base64/QP offsets cannot be asserted as original offsets. Use logical/encoded-source provenance.
4. Header references usually cover a complete header occurrence, not an extracted token. State precision accurately in findings/UI.
5. There is no re-verification endpoint. Current byte-preservation tests establish tested behavior, not an acquisition guarantee.

Code: crates/core/src/investigation.rs, evidence.rs and lib.rs; API import/reference resolution; server integration tests for source immutability.
