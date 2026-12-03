# Routing and temporal baseline

## Inspected implementation

The prior route was reconstructed in `crates/core/src/investigation.rs`; header values were regex-scanned and only one IP per clause was surfaced. The shared Angular app also derived route time differences from formatted timestamps. TASK 004C adds a Rust parser and response models in `crates/core/src/routing_temporal.rs`; the API analysis response now returns the observations used by the interface.

The existing typed rule registry and analysis contract remain authoritative. The current registered rule set is EF-0001 through EF-0008; the executable catalogue and its parity test are in this directory. No trust-boundary dataset was present or added.

At inspection, `email-forensics` was on `main` at `6f331e4` and `email-forensics-ui` on `main` at `756cbd3`. Both had substantial existing uncommitted changes from prior project work; these were retained. `vscode-email-forensics` had no HEAD commit and its source was untracked, consistent with the prior audit; no initial commit was created. The durable runtime is at `email-forensics/target/task-004c/runtime/linux-x86_64-final` and the VSIX is at the extension repository root.

## Source of truth

Received occurrence order is retained from the parsed header occurrence number. Visual ordering remains receiver-side-first; timestamp values do not reorder hops. All route endpoints, IPs, timestamps, continuity states and intervals are evidence-derived and explicitly reported as unverified.

See [verification](10-verification-report.md) for executed checks and [limitations](08-false-positive-limitations.md) for parser and release constraints.
