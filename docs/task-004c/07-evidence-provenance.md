# Evidence provenance

Routing hops retain the original `EvidenceReference` of the Received occurrence. Temporal observations retain the reference of their source header. Pairwise observations/findings retain both supporting references. These references are at header-occurrence precision as provided by the existing parser; this implementation does not claim token-exact source offsets for parsed or normalized values.

Occurrence-derived hop IDs are scoped with the message identifier. The existing evidence/container relationships remain in place; analysis executes per selected message, including mailbox-contained messages, so route facts are not merged across messages. Original bytes are not changed by parsing, normalization or analysis. UTC strings and IP classifications are derived presentation data, not replacements for source values.

The synthetic regression fixture `email-forensics-ui/tests/e2e/fixtures/routing-temporal-negative.eml` is used by the packaged-runtime smoke workflow. Its hash is recorded by that test at runtime; it is not real-world evidence.
