# Content analysis baseline

TASK 004C supplied MIME part body byte bounds, original evidence references, parsed message identity, URL crate `url` and IDNA support through the existing `idna` dependency. Before 004D, the Angular Message view decoded supported text locally; the Rust analysis response did not contain decoded body, URL, domain or HTML observations.

Current implementation adds Rust `content_analysis`, included per message in analysis contract version 1. Only `text/plain` and `text/html` parts are considered, up to 4 MiB per part. The operational rule set grows from EF-0001–EF-0008 to EF-0001–EF-0009. Existing eight identifiers and versions are unchanged.

Observed repository state at implementation: `email-forensics` branch `main`, HEAD `6f331e4c155c75a64b3107d3ae4a01b1ab730a26`, 38 status entries; `email-forensics-ui` branch `main`, HEAD `756cbd39dd767cb206e3655727151d060f4bbdc2`, 38 status entries; `vscode-email-forensics` reports branch name `main` but has no HEAD commit and 15 untracked status entries. The trees already contained substantial pre-existing task work and user changes; this task did not attempt to attribute every dirty path, create commits or change history. Existing changes were preserved. The extension's untracked files remain uncommitted. Runtime artifacts are staged in `email-forensics/target/task-004d/runtime/linux-x86_64-final`; the VSIX is in `vscode-email-forensics/email-forensics-0.1.0.vsix`.

Evidence fixture used for 004D is synthetic and under `email-forensics-ui/tests/e2e/fixtures/content-analysis.eml`. It includes static HTML link, image and form references plus a script declaration. Browser verification asserted no non-loopback requests and verified source hash preservation.
