# Message content examination model

`BodyRepresentation` carries evidence/message/MIME-part IDs, media type, charset, transfer encoding, representation label, decoded text when available, decoding status, a source reference and an explicit limitation. The current extractor supports text/plain and text/html only; other MIME types continue through existing MIME/attachment examination.

Transfer decoding supports identity encodings, Base64 and quoted-printable, followed by `encoding_rs` charset decoding. Invalid character sequences are replacement-decoded and marked. Unsupported transfer encodings and unknown charsets retain original evidence and produce a non-decoded representation status. A body over the 4 MiB per-part bound is currently skipped; the analysis does not yet emit a dedicated truncation diagnostic for this case.

Multipart alternatives remain separate MIME part observations. The implementation does not compare alternatives for discrepancy. Body text is available to the existing Message view from the server after report loading; existing local fallback remains while API data is loading. No HTML is inserted into the DOM; Angular displays text through escaped interpolation.

Embedded message parts are not merged into outer message content; exact completeness of embedded nested-body traversal is not established by the current tests. Treat this as unverified.
