# Baseline

D.1/D.2 already supplied Rust body decoding, content/URL models, static HTML observations, source references at MIME scope, a bounded html5ever tokenizer, offline URL/domain processing, and rules EF-0009 and EF-0010. D.2 reported ten rules. This increment reuses `content_analysis::examine`, `AnalysisContext`, `RuleRegistry`, `RuleEvaluationOutcome`, the common finding contract and the existing authenticated analysis API.

The extension repository remains on its existing uncommitted/no-baseline state as recorded by prior task documentation. Existing worktree changes were preserved. No commit or history operation was performed.

Initial D.3 fixtures were added under `tests/fixtures/task-004d3/`; the preserved Operation False Invoice fixture remains unchanged (SHA-256 `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d`, MD5 `eb8bed9f0483d4c155b34c0ab8b8118a`).
