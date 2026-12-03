# 03 — Consolidated architecture

```mermaid
flowchart LR
  V[VS Code compatible extension] -->|authenticated loopback API| A[Axum service]
  W[Shared Angular workspace] -->|typed analysis and evidence API| A
  A --> R[Editor independent Rust forensic core]
  R --> E[Original evidence, parsed models, source references]
  R --> F[Typed rules, findings, diagnostics]
  V --> N[Native TextMate and semantic highlighting]
  W --> C[CodeMirror shared semantic highlighting]
  R -. future desktop host .-> T[Potential Tauri shell]
```

The VS Code extension owns custom editor registration, native source examination, Webview bridge, runtime lifecycle and native export dialogs. Axum owns the authenticated bounded local service. Rust owns evidence parsing, references and forensic interpretation. Angular owns shared presentation and investigator interaction. `docs/EMAIL_HIGHLIGHTING_SPEC.md` is the editor-independent semantic contract. A standalone desktop shell is future-facing only and is not implemented.
