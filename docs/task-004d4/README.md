# TASK 004D.4 — Provenance and acceptance

This increment adds explicit decoded-body representation identity, bounded transfer-decoding maps, UTF-8 decoded ranges on contextual observations, finding-level supporting occurrence metadata, and Body-view navigation for exact decoded text ranges. It does **not** complete all original TASK 004D requirements. See the [criterion matrix](09-original-task-004d-acceptance-matrix.json) and [completion report](13-completion-report.md).

The backend remains authoritative for evidence and representation coordinates. Original evidence byte offsets are absolute, end-exclusive offsets. Contextual ranges are UTF-8 bytes in a named decoded representation. The Angular adapter converts those byte offsets to UTF-16 DOM offsets only after validating Unicode boundaries.

Transfer maps describe direct identity ranges, quoted-printable literal/escape contributors, and Base64 supporting quartets. They do not claim charset character mappings. HTML token and derived-text spans remain MIME-scoped where exact mapping is unavailable. The viewer supports exact decoded text selection; raw encoded ranges are recorded in API observations but are not yet independently navigable as multiple highlights.

## Documents

- `01` baseline and repository state
- `02` representations and coordinates
- `03` transformation mappings
- `04` transfer decoding
- `05` HTML and derived content limits
- `06` reference validation/resolution status
- `07` viewer navigation
- `08` fixture coverage
- `09` original TASK 004D acceptance matrix (machine-readable JSON)
- `10` executable rule verification
- `11` security and resource checks
- `12` regression results
- `13` completion and remaining requirements
