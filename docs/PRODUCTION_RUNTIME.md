# Production-style local runtime

This documents the locally built runtime contract for the VS Code extension host. It is not a public release or cross-platform installer. The runtime package contains one platform-specific `email-forensics-server` executable and the compiled Angular files in a sibling `ui/` directory. Axum loads these files at process startup into memory; it does not look up the UI source tree, `node_modules`, `dist/`, or a developer absolute path after startup. Compiled assets are not embedded in the executable.

## Build and package

Development/CI prerequisites are Rust/Cargo 1.85 or newer and Node/npm versions accepted by the UI project. Build Angular, then package the locally supported Rust executable and assets:

```sh
cd email-forensics-ui
npm ci --strict-peer-deps
npm run build
cd ../email-forensics
CARGO_HOME="$PWD/target/cargo-home" scripts/package-runtime.sh /tmp/email-forensics-runtime
```

The script runs `cargo build --release --locked --offline -p email-forensics-server`, copies the executable and `email-forensics-ui/dist/email-forensics-ui/browser/*` into a fresh destination, and refuses to overwrite an existing destination. Set `EMAIL_FORENSICS_UI_BUILD` to another trusted compiled asset directory if needed. The normal end-user runtime contains only:

```text
email-forensics-server
ui/index.html
ui/*.js
ui/*.css
```

Use a fresh output directory for each build. The single Linux runtime built during TASK 002F is at `/tmp/email-forensics-runtime-task002f`; it is a local verification artifact, not a committed or published release.

## Direct startup

Run the packaged executable directly from its package directory. No Cargo, Rust compiler, Node, npm, Angular CLI or separate web server is invoked:

```sh
cd /path/to/email-forensics-runtime
EMAIL_FORENSICS_PORT=0 ./email-forensics-server
```

`EMAIL_FORENSICS_PORT` accepts a TCP port from 0 to 65535. `0` asks the OS for an available IPv4 loopback port. The default is `4317`; an occupied explicit port fails startup and does not fall back to another interface. The process binds only `127.0.0.1`. It prints one `Private investigation link: http://127.0.0.1:<port>/#access=<one-use-key>` line after loading assets and binding. The fragment key is private launch material: a parent launcher must capture it only in memory, must not forward it to logs, and should open the link promptly. It is exchanged once by the Angular bootstrap and removed from browser history. The URL fragment is not sent to the HTTP server.

The production API and assets share one same-origin port. The app serves Angular routes through the SPA fallback; missing JS/CSS files and `/api/v1/...` API misses remain 404 responses and are not converted to `index.html`. `/api/v1/health` and `/api/v1/version` require a valid session bearer. A launcher can use the emitted launch link as startup readiness: the socket is bound and the server has loaded the frontend before the line is printed. After exchange, health returns `{"status":"ok"}` and version returns product, API and package version information.

## API and session contract

- Executable: `email-forensics-server`.
- Arguments: none currently. It reads runtime configuration from the environment.
- `EMAIL_FORENSICS_PORT`: optional port, default `4317`; set `0` for dynamic port allocation.
- `EMAIL_FORENSICS_UI`: optional trusted compiled-asset directory override. Without it, the executable loads sibling `ui/`.
- `EMAIL_FORENSICS_STOP_ON_STDIN_EOF=1`: optional launcher-owned lifecycle mode. The service shuts down gracefully when its stdin pipe closes, so an editor host exiting closes its owned service. Keep the pipe open throughout the runtime. This is intended for a supervisor, not ordinary direct shell startup.
- `EMAIL_FORENSICS_DEV=1`: development-only CORS mode. Its one exact allowed UI origin defaults to `http://127.0.0.1:4200` and can be set with `EMAIL_FORENSICS_DEV_ORIGIN`; do not set either development setting in production.
- Readiness: the private launch-link line is emitted after bind and frontend load. The link's actual port is the listening address.
- Health/version: session-gated `GET /api/v1/health` and `GET /api/v1/version`.
- Launch exchange: `POST /api/v1/session` with `Authorization: Bearer <one-use-launch-key>` returns a four-hour bearer session. The key is atomically consumed and cannot be replayed. A valid session can make a bounded sibling session.
- Evidence registration: currently an explicit authenticated Angular import using `POST /api/v1/evidence` with the evidence bytes and encoded original filename. Evidence stays in bounded session memory (maximum eight messages / 8 MiB per session; four sessions). The service does not read arbitrary paths.
- Workspace entry: the emitted same-origin root URL; browser route fallback supports direct Angular paths as well.
- Graceful shutdown: SIGINT and SIGTERM initiate Axum graceful shutdown on Unix; Ctrl-C is supported on other platforms. The launcher should wait for process exit and may enforce a bounded timeout.
- Version compatibility: `/api/v1/version` reports API integer `1` and service package version `0.1.0`; the UI currently expects API v1.

There is no idle shutdown timer or system-wide process adoption/discovery. The VS Code extension uses one runtime child per extension host and keeps its stdin pipe open; with `EMAIL_FORENSICS_STOP_ON_STDIN_EOF=1`, closure of that pipe requests graceful shutdown. This mode is implemented but abrupt extension-host failure injection remains outstanding. The protected `POST /api/v1/editor/evidence` endpoint is available only when the service starts with `EMAIL_FORENSICS_EDITOR_TOKEN`; it accepts selected bytes and a base64 filename, never a browser filesystem path, and creates an isolated evidence session plus a 60-second one-use key. The VS Code extension uses this existing route. Session expiry is four hours; process exit clears all in-memory evidence and sessions.

## Security properties and limitations

The production service is loopback-only, uses same-origin browser access, requires launch/session bearer credentials and serves CSP/security headers. It makes no outbound network requests during ordinary examination. `EMAIL_FORENSICS_UI` must only reference trusted packaged assets. The executable and directory should be installed with normal user-only or system package permissions. The local runtime is not a forensic write blocker and does not defend against a compromised same-user process.

The authenticated Axum attachment response is browser-mediated and writes no server-side file. The extension host may save only an explicitly requested response through its native save dialog.

The packaged local Linux runtime was copied outside the repositories and exercised directly with only a minimal `PATH`, a dynamically allocated loopback port and the sibling asset folder. Chromium completed session exchange, evidence import, real analysis, source-reference highlighting and attachment download; SIGTERM caused process exit. This is local runtime acceptance, not clean-OS installation, release signing, auto-download or marketplace provisioning.

## Verification commands

```sh
CARGO_HOME="$PWD/target/cargo-home" cargo fmt --all -- --check
CARGO_HOME="$PWD/target/cargo-home" cargo check --workspace --locked --offline
CARGO_HOME="$PWD/target/cargo-home" cargo test --workspace --locked --offline
CARGO_HOME="$PWD/target/cargo-home" cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo audit --file Cargo.lock
```

See the sibling UI repository's `docs/E2E_TESTING.md` for Chromium development and packaged-runtime browser checks. `cargo-audit` examined 80 locked dependencies with RustSec advisory database revision `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8` (updated 2026-12-01); it reported no vulnerabilities or warnings at that snapshot. Re-run it against the current advisory database before a public release.

## TASK 003F shared UI runtime

The current Angular build keeps the approved design and exposes the hierarchical examination UI in both browser and editor hosts. It defaults the Evidence Viewer to Structured and places Raw last. The packaged runtime rebuilt for TASK 003F is `/tmp/email-forensics-runtime-task003f-verified` (Linux x86-64 development artifact); its sibling `ui/` contains the Angular production output. The VS Code development VSIX stages that same runtime under its packaged resources. The browser regression verifies the route diagram, source navigation, attachment download and production asset host. See `email-forensics-ui/docs/IMPLEMENTATION_STATUS.md` for the task-specific matrix and the remaining installed-editor GUI limitation.


The final TASK 003F runtime package was rebuilt after the upward per-hop route correction at `/tmp/email-forensics-runtime-task003f-release`; the direct production-browser smoke flow passed against that package. The development VSIX is built from this same package.

TASK 004D.3 rebuilt Linux x86-64 runtime package: `target/task-004d3/runtime/`. It includes the D.3 contextual analysis service and the shared Angular bundle. Package-specific validation and the task's browser/VSIX checks are documented in `docs/task-004d3/`.
