# Transformation mapping semantics

Mappings are compact transformation segments with ordered source ranges, target transfer-decoded byte ranges, and precision labels. Identity and quoted-printable literal runs map linearly; each quoted-printable escape maps one decoded octet to its three source bytes; Base64 maps decoded bytes to their contributing four-character group. Base64 mappings are explicitly `supporting_base64_group`, not one-encoded-character-to-one-decoded-character mappings.

Only a successfully decoded UTF-8 body claims an exact UTF-8 text-range identity after transfer decoding. Other charset conversions, replacement decoding, HTML entity decoding and HTML text extraction do not inherit that claim. A resource ceiling of 65,536 mapping segments is applied; unavailable mappings are labelled and do not invalidate unrelated observations.
