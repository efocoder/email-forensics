# Container and character-set provenance

Transfer maps remain distinct from charset mappings. Exact source mapping is currently claimed for direct UTF-8 identity and supported transfer decoding. Invalid QP is rejected as incomplete; Base64 group mappings are supporting groups.

`encoding_rs` performs supported character-set decoding, including replacement on invalid sequences. This pass did not add per-character mappings for single-byte or multibyte conversions. Their decoded text can be examined where supported, but original source precision remains broader and replacement output does not receive a fabricated original range.

MBOX message extraction preserves message/MIME scope in the current investigation model and has regression tests for independent message analysis. D.5 did not add reversible container-byte maps for escaping, line framing or reconstruction. Embedded message identities and broad MIME scope are retained where supported, but complete transfer-decoded embedded-message byte mapping is not established. No unsupported MBOX variant or embedded format is newly claimed.
