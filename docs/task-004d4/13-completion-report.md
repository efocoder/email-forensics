# Completion report

## Implemented

- Body representation identity is scoped to evidence, message, MIME part and media type. The API exposes ordered transform labels, an original encoded body range, coordinate system, bounded transfer mappings, mapping status and text mapping status.
- Contextual observations retain UTF-8 byte ranges in the named decoded representation, precision labels, and contributing original ranges when the supported transfer/UTF-8 map resolves them.
- Transfer mappings cover direct body ranges, quoted-printable literal and encoded octets (including soft breaks), and Base64 groups. Base64 ranges are supporting groups rather than exclusive character maps. Mapping generation is capped at 65,536 segments; bodies remain capped at 4 MiB per MIME part.
- Finding artefacts retain individual contextual observation identity, representation and ranges even when broad `EvidenceReference` entries are de-duplicated.
- The Angular application validates UTF-8 boundaries, converts them to UTF-16 DOM positions, selects the correct MIME-scoped Body representation, reopens the viewer, and highlights exact decoded content. Switching to an unmapped representation clears stale selection and displays the limitation.

## Operation False Invoice

The packaged browser workflow selected EF-0013 support separately for the payment instruction and the verification-avoidance instruction in the decoded Body view. The finding also retained Subject/header support as a distinct header reference. Raw switching displayed the no-mapped-selection notice; encoded contributor ranges are API metadata, not yet separately selectable Raw ranges. The confirmation URL remains MIME-level because URL extraction does not yet provide exact content spans. The preserved fixture hashes remained SHA-256 `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d` and MD5 `eb8bed9f0483d4c155b34c0ab8b8118a`.

## Verification and artifacts

Rust: 97 tests, formatting, strict Clippy passed. Angular: 25 tests, architecture lint and production build passed. Chromium development E2E: 4/4 passed. Packaged runtime browser smoke passed with no external page requests observed. Extension: 3 tests, TypeScript check, workspace parity, packaged bridge integration and VSIX ZIP integrity passed. The final runtime at `target/task-004d4/runtime/` is 6,001,097 bytes total (Linux x86-64 executable 5,217,216 bytes). VSIX `../vscode-email-forensics/email-forensics-0.1.0.vsix` is 3,727,281 bytes. Packaged UI files match the Angular production output. Genuine browser captures are in sibling `email-forensics-ui/docs/screenshots/task-004d4/`.

Fresh Rust advisory verification remains blocked by read-only `/home/sedem/.cargo/advisory-db.lock`; fresh npm audit remains blocked by registry DNS `EAI_AGAIN`. The VS Code CLI reports 1.148.0, but installed-editor GUI acceptance was not performed. VSCodium and Code - OSS were not located. The VS Code extension repository still has no HEAD commit. No commits or publication were made.

## Original TASK 004D decision

**Original TASK 004D remains partially complete.** The machine-readable matrix in `09-original-task-004d-acceptance-matrix.json` assesses 39 original acceptance bullets: 21 implemented and verified, 11 partially implemented, 6 partially verified, and 1 not verified for this increment. That classification includes earlier D.1–D.3 work and this D.4 increment; it does not imply all criteria are satisfied.

Remaining functional gaps include exact HTML token/attribute locations, derived HTML text mappings, exact URL and hyperlink occurrence spans, general non-UTF-8 charset mappings, comprehensive MBOX/embedded-message byte mapping, direct Raw navigation/highlighting of multiple encoded source ranges, and representation-correspondence navigation after switching between Body/Raw/Structured. The supported Body range path does not resolve all artefact categories. Quoted/forwarded/signature classification and English-only contextual analysis also remain limited. These gaps prevent TASK 004D completion. Do not begin TASK 004E until the original acceptance scope is satisfied or the user explicitly revises it.
