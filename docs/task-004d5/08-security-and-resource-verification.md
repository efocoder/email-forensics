# Security and resource verification

The Rust analysis remains offline and bounded. Existing per-body and mapping-segment caps remain. New URL source mapping uses the existing transfer map and does not allocate a per-character original mapping. UI rejects malformed ranges and does not read arbitrary paths. Raw is read-only.

Packaged browser instrumentation observed no non-loopback page requests while examining fixtures containing remote URLs/resources. Server tests continue to cover loopback binding, session expiration, cross-session denial and hostile reference/path handling. No URL was opened, resource loaded, script run or form submitted by the new navigation.

This verification covers the tested browser/runtime boundary, not all operating-system networking or unrelated editor telemetry. No current dependency security clearance is claimed. A fresh RustSec update attempt against a writable copied advisory database failed DNS resolution for `github.com`. A fresh `npm audit` with task-local cache failed resolving `registry.npmjs.org` (`EAI_AGAIN`). These blockers did not stop functional implementation or tests.
