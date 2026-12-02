# Local application security model

## Threat model and boundaries

The application processes attacker-controlled email bytes, MIME metadata, header values and attachment names. The assumed adversaries include a malicious message author, malformed-input/resource-exhaustion attempts, a hostile website attempting browser access to loopback, and another unprivileged local process attempting to guess or reuse credentials. The operating system account and the investigator who explicitly selects evidence are trusted; a compromised OS account or same-user process can inspect the process and its memory and is outside this application's isolation boundary.

Trust boundaries:

- **Investigator → Zed/editor integration:** a selected file is not automatically trusted. Current TASK 002 has no Zed launcher or editor-to-server path transfer.
- **Investigator → Angular:** the investigator chooses an EML upload; Angular retains no filesystem-reading capability and sends only the selected file bytes to the local API.
- **Angular → Axum:** same-origin production requests use Bearer tokens. Development mode permits only an exact, validated loopback HTTP frontend origin (`EMAIL_FORENSICS_DEV_ORIGIN`, default `http://127.0.0.1:4200`) as a narrowly configured cross-origin frontend.
- **Axum → forensic core:** the service passes bounded bytes to the deterministic parser/analyser. The core does not access the network or filesystem.
- **Axum → evidence:** imported evidence and derived examination data remain in memory within the owning session. No arbitrary path is accepted by an API route.
- **Attachment derivative → investigator:** extraction returns decoded bytes with a fixed `extracted.bin` response name; the current UI downloads it under an application-generated indexed name. It is never executed by the application.

## Controls implemented and tested

- The production executable binds through `bind_loopback` to `127.0.0.1`; there is no wildcard or external-interface fallback. `application()` rejects non-loopback addresses. Listener and IPv4/IPv6 router configuration are covered in the API security tests. The production launcher currently binds IPv4 loopback; IPv6-only deployment is not used.
- The launch link places a high-entropy UUIDv4 launch key in the URL fragment, which the Angular bootstrap removes from browser history before exchanging it. The launch key is one-use. A valid session bearer can create a sibling session; invalid and duplicate Authorization headers are rejected. Session IDs use UUIDv4. Sessions expire after four hours, and expired sessions are removed on authenticated access. Expiration is unit tested.
- Evidence IDs and references are looked up only inside the authenticated session. Cross-session access returns not-found. No API accepts a filesystem path. Import accepts selected bytes, rejects path separators/control characters in the displayed filename, and is limited to 4 MiB.
- Host must exactly match the configured address, with exactly one Host header. Origin must be absent or match the service origin. Null/foreign origins are rejected. Forwarded-host headers are ignored. Production has no CORS allowance. Development allows the exact loopback Angular origin and only GET/POST with the required request headers; credentialed CORS is not enabled. Invalid preflight requests are rejected. Browser Bearer headers require preflight and are not ambient cookies, so an external site cannot silently attach the session credential.
- API methods are limited to GET, HEAD and POST (OPTIONS is accepted only for an allowed development preflight). API errors use a generic JSON error and do not include paths, evidence bytes, tokens or backtraces. The service does not log request bodies or credentials.
- Attachment names remain untrusted metadata. There is no Axum filesystem extraction path; extraction returns binary bytes with a constant Content-Disposition name and SHA-256 header. Path traversal strings therefore cannot choose a server destination. The separate LSP extraction helper reduces names to portable basenames, replaces unsafe characters, handles reserved names, and caps output names at 180 UTF-8 bytes. On Unix it pins the canonical output parent with a directory handle and uses exclusive `mkdirat`/`openat` operations with `O_NOFOLLOW` and restrictive modes. A regression test confirms an existing symlink collision is skipped without writing through it. Non-Unix LSP extraction fails closed until equivalent primitives are implemented. A same-user actor can still rename opened directories or mutate the investigator's filesystem; no stronger same-user isolation is claimed. Browser display uses Angular interpolation; source is rendered by CodeMirror text and `<pre>` text nodes. The application contains no `innerHTML`, sanitization bypass, iframe, generated external link, URL fetch or automatic remote lookup.
- CSP includes `default-src 'self'`, blocks objects and frames, restricts connections to self, and disallows forms. Referrer policy is `no-referrer`, MIME sniffing is disabled and responses are `no-store`.
- Chromium 158 browser E2E verified the actual production CSP response, confirmed injected inline script did not execute, and confirmed an external image probe was blocked without an external response. During normal synthetic-email examination, the browser recorded no external request. A local hostile-origin page could not read authenticated evidence in either dev or production mode; the exact Angular development origin could read its API response.
- Current limits: upload 4 MiB; at most 16,384 newline characters per import; at most two concurrent parser/analysis workers; four sessions; eight messages and 8 MiB per session; four-hour session lifetime. Core limits include 1 MiB header blocks, 4,096 headers, 4,096 MIME parts, depth 12, 16 MiB per decoded attachment and 64 MiB total decoded attachments. Parser and attachment bounds are enforced before decoded objects are retained. Upload and multipart part-limit tests verify controlled rejection and service survival.
- Import, analysis, source retrieval, reference resolution and successful attachment extraction are verified not to change the original bytes; the core stores original bytes immutably and calculates SHA-256 from them.

## CSRF and browser model

Authentication is an explicit Authorization Bearer header held by the Angular tab in `sessionStorage`; the service does not set authentication cookies. Cross-origin browser requests that carry Authorization or the import headers require a CORS preflight. Production does not allow CORS. Dev mode allows only the configured Angular loopback origin and exact request methods/headers, with no `Access-Control-Allow-Credentials`. Origin and Fetch Metadata checks are additional controls. This is not protection against a compromised browser, malicious same-origin script, browser extension, or another local process running as the investigator.

## Limitations and pending verification

- The API suite is adversarial regression coverage, not a comprehensive penetration test or formal security audit.
- IPv4 loopback listener binding was exercised with local socket permission. IPv6 loopback router construction is tested, but the production executable intentionally binds IPv4 only; an IPv6 listener is not configured.
- Browser-level hostile-origin, launch-key replay, production CSP, blocked-resource and network-request checks were executed by the Playwright suite. These tests use a local harmless attack origin and block non-loopback browser requests; they are regression checks, not a formal penetration test or host-level packet capture.
- The service currently keeps evidence in memory, with no explicit session revoke endpoint or idle-process shutdown timer. Sessions are bounded and expire on access, but a quiet service process remains running until its owner terminates it. Unix SIGINT/SIGTERM and non-Unix Ctrl-C now initiate graceful shutdown.
- There is no persistent filesystem extraction API, investigation database, telemetry, remote reputation service or Zed integration in TASK 002.
- Dependency advisories are separate from application security tests. `cargo-audit 0.23.0` examined 80 locked dependencies with RustSec database revision `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`, updated 2026-12-01; it reported zero vulnerabilities and zero warnings at that snapshot. Re-run against a current database before each public release.

## Security test execution

```sh
CARGO_HOME="$PWD/target/cargo-home" cargo test -p email-forensics-server --test api_integration --locked --offline
CARGO_HOME="$PWD/target/cargo-home" cargo test -p email-forensics-server --locked --offline
CARGO_HOME="$PWD/target/cargo-home" cargo test --workspace --locked --offline
```

Chromium integration tests for the Angular/API browser boundary are documented in the sibling UI repository at `email-forensics-ui/docs/E2E_TESTING.md` and run with `npm run test:e2e` after building the UI.

## TASK 003 editor launch boundary

The companion LSP may start the packaged server only for the explicit contextual workspace action and only after validating the selected saved local email. The LSP obtains original bytes from the canonical file and refuses an editor buffer that differs after EOL normalization. It sends those bytes directly to loopback; it does not send a path. The server's optional editor registration endpoint is capability-gated by an ephemeral UUIDv4 bearer supplied at process start, disabled when that capability is absent, and validates loopback Host, body size, format and filename. The LSP captures its random token and startup link in memory; the token is not given to Angular and neither credential is logged. Editor registration creates a new isolated in-memory session and an expiring, single-use launch key. The UI redeems the key and removes it from the URL history; the session bearer is held in tab `sessionStorage`.

The process is owned by one LSP. Repeated launches through that process reuse its child, while another LSP process may own another service. Normal LSP exit kills/waits for its child; abrupt termination may leave it running. There is no process adoption across LSPs. A same-user process can inspect/attack local process state; this architecture does not claim same-user OS isolation. See `zed-email-forensics/docs/WORKSPACE_INTEGRATION.md` for the launch and lifecycle details. Protocol and Chromium automation do not replace a GUI click-through in installed Zed; that verification remains outstanding unless specifically recorded as executed.
