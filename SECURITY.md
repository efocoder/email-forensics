# Security policy

All input is untrusted. The engine is offline and applies explicit input, nesting, header and decoded-attachment limits. It does not execute or render MIME/HTML, fetch URLs, contact DNS or reputation services, or log message contents. Attachment delivery is an explicit authenticated API response; the service does not write evidence-derived files to arbitrary paths.

The parser is tolerant editor software, not a verifier or a write blocker. Once
this repository is public, report vulnerabilities using a private GitHub
Security Advisory. Do not send sensitive email evidence in reports.
