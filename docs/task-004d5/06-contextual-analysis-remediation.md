# Contextual analysis remediation

The deterministic English pattern engine and EF-0001 through EF-0013 are retained. A new conservative boundary recognizer supports `-----Original Message-----`, `Begin forwarded message:`, common forwarded-message separators, and a limited forwarded header block. After a recognized boundary, following segments are classified as `quoted_or_forwarded` and do not trigger current-message financial combination rules.

A regression fixture verifies that a forwarded payment request plus a verification-avoidance line remains available as historical content and does not trigger EF-0013. Existing warning/negation tests continue to cover credential security notices.

The boundary logic is not complete. It does not reliably identify every mail-client quote format, inline reply, signature, executive contact block, confidentiality footer, or nested forwarded message. Ambiguous content can still be classified as current text. No general semantic, multilingual or intent analysis is claimed, and no rule versions changed.
