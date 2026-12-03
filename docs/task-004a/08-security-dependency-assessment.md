# 08 — Security and dependency assessment

## Observed controls

| Area | Implementation evidence | Assessment |
|---|---|---|
| Binding/sessions | Server rejects non-loopback; random launch/session tokens, one-use launch, four-hour sessions, bounded count/capacity | Loopback, replay, expiry and isolation tests; not penetration-tested |
| Host/origin/CORS | Middleware checks configured Host, Origin and Fetch Metadata; production has no CORS allowance; dev origin must be explicit loopback | Axum and hostile-origin browser tests |
| Editor registration | Separate route requires process-private capability, explicit body bytes and safe filename; no path API | Protocol/runtime-tested |
| Web security | Production asset host sets security headers/CSP; Angular renders inert text | Browser CSP/style checks; current installed Webview CSP not reverified |
| Resource bounds | Core input/header/count/depth/part/attachment limits; API 4 MiB body, timeout and concurrency controls | Limits are source-verifiable; no fuzz campaign |
| Attachment extraction | Authenticated byte response; LSP extraction sanitizes names and uses Unix exclusive/no-follow operations; non-Unix fails closed | No malware scan or automatic execution |
| Filesystem | Browser has no arbitrary path endpoint; server evidence is in memory | Same-user interference and host compromise outside boundary |
| Network/active content | No automatic DNS, reputation, URL fetch, telemetry or remote lookup; HTML is inert source | Do not enable active HTML absent a separate threat model |
| Logs/credentials | Design docs prohibit credential logging | Audit did not conduct a log or secret scan |

Adversarial inputs include malformed headers/MIME, hostile filenames, deceptive authentication claims and resource-heavy bodies. Current bounds reduce exposure but do not replace fuzzing or security review. No malicious attachment was executed.

## Installed dependency versions

Rust lockfile versions: Axum 0.8.9; base64 0.22.1; md-5 0.10.6; regex 1.13.1; serde 1.0.229; serde_json 1.0.151; sha2 0.10.9; Tokio 1.54.1; UUID 1.29.1; root libc 0.2.191. No dedicated general email/MIME parser, URL/IDNA parser, date-time parser, signature verifier or file-signature detector is a direct dependency.

Angular/CDK 22.3.0 and RxJS 7.8.2 are in the UI manifest. VS Code extension uses @types/vscode 1.85.0 and TypeScript 6.0.3; Zed adapter uses zed_extension_api 0.7.0; Tree-sitter CLI 0.27.2 is dev-only. These are installed lockfile versions, not “latest” comparisons.

This audit ran cargo-audit 0.23.0 using the existing local advisory database without network fetch: database Git commit `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`, committed 2026-12-01 18:08:24 +01:00, containing 1,594 advisories. It examined 81 locked crate dependencies and reported zero vulnerabilities and zero advisory warnings in that snapshot. The fetch was deliberately disabled; the database was not refreshed on audit date, and cargo also warned it could not open the crates.io index because the package-cache lock was unavailable. This is a dated cached-snapshot result, not proof against advisories published after that commit. Refresh and rerun before release. Current npm advisory status was not established here.

## Recommendations

- Keep security boundaries/limits in Rust and API.
- Add bounded parser fuzz/property testing.
- Expose typed decode failure/limit states rather than silently omitting when practical.
- Preserve no-content-logging and external-network restrictions.
- Refresh advisory databases and record exact graph/date at release preparation.
- Treat installed-editor/Webview checks separately from browser API checks.
