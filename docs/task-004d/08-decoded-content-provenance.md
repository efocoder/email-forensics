# Decoded-content provenance

Original evidence remains in the immutable evidence buffer and is hashed by the existing registration path. The body extractor references the source MIME entity through an available Content-Type header occurrence, falling back to a message header reference. It does not claim that decoded character positions map to original byte positions.

Base64 and quoted-printable decoding, charset conversion, entity decoding and HTML tokenization are derived views. No exact transformation map is currently emitted. The UI's content selections resolve the broad source reference, which opens the Structured evidence view at the MIME header; this is honest but does not land on the exact body token. Raw remains available.

Repeated URLs are emitted as occurrences with MIME/message context, but their `occurrence` counter is currently report-local and not a cryptographic identity. Grouping/deduplication is not used as corroboration. Exact source-span support is a prerequisite for stronger body navigation claims.
