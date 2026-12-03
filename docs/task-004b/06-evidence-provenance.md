# 06 — Evidence provenance

Identity/authentication observations retain evidence ID, message ID, header occurrence and a source reference produced by the existing evidence index. For findings with multiple source fields, references point to the complete contributing header occurrences. Authentication result observations map to the complete source occurrence, not fabricated token offsets. Alignment links the From occurrence and corresponding authentication header occurrence.

The original source bytes, order and hashes are untouched. The parser's `HeaderField.value` is unfolded for parsing; exact original formatting is preserved in the Raw representation and byte-range reference. Derived structured offsets are not substituted for original offsets. Repeated observations retain distinct occurrence references. MBOX evaluation constructs contexts per message.
