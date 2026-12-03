# Ground truth and regression tests

Added Rust cases:

- `decodes_plain_text_and_extracts_urls_offline` verifies representation identity, decoded URL range, and original QP contributors.
- `repeated_plain_urls_keep_distinct_decoded_and_encoded_occurrences` verifies distinct ranges for repeated identical URLs.
- `operation_false_invoice_has_supported_financial_and_verification_observations` now checks the confirmation URL representation and original contributor ranges.
- `forwarded_sections_are_retained_as_historical_context_and_do_not_trigger_change_rules` verifies quoted-section scope.

Added/updated UI tests verify Raw highlighting for multiple non-contiguous supporting ranges and accurate precision text. Packaged browser smoke verifies payment and verification excerpts, confirmation URL Body → Raw → Body navigation, contributor highlighting, evidence hashes, and no external page requests. Screenshots are in `email-forensics-ui/docs/screenshots/task-004d5/` and are packaged-browser captures, not editor GUI screenshots.

No synthetic real-world/confidential email was added. The preserved Operation False Invoice fixture SHA-256 is `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`; MD5 is `eb8bed9f0483d4c155b34c0ab8b8118a`.

The separate synthetic Base64 navigation fixture `base64-url-provenance-004d5.eml` has SHA-256 `f2a7ace6d226ad37ee357021f76dec173554625f3ef05ac554161b4d1a9f44e3` and MD5 `ec7f60553a346a72188da4e66a98066c`. Packaged Chromium selected its decoded URL, highlighted nine supporting Base64 quartets in Raw, and verified its SHA-256 remained unchanged. Capture: `email-forensics-ui/docs/screenshots/task-004d5/base64-url-contributors.png`.
