# Structured header presentation

The core creates a derivative representation; it does not rewrite evidence. Semicolon-separated parameters/tags in DKIM, ARC, Authentication-Results, Received-SPF, MIME Content-Type/Disposition, selected Microsoft security fields, and reliably key/value structured custom X-headers are placed on separate indented lines. Semicolons and order remain. Quoted/commented/escaped components are protected. URLs containing semicolons, malformed syntax, and uncertain custom values remain raw. Unstructured headers, message bodies, boundaries and encoded payloads are not formatted.

Example:

```text
Content-Disposition:
    attachment;
    filename="invoice;December.pdf"
```

Authentication mechanisms remain attached to their properties (`spf=pass smtp.mailfrom=...`). Results are reported message content, not independent verification. Formatting is deterministic. Shared highlighting categories and context requirements are specified in `EMAIL_HIGHLIGHTING_SPEC.md`; editor adapters are maintained in the VS Code-compatible extension and shared Angular application.
