# Representation and coordinates

`BodyRepresentation.representation_id` is scoped by evidence ID, MIME part ID and media representation. The record also carries evidence/message/MIME IDs, media, charset, transfer encoding, ordered transformation labels, encoded original range, mapping status and decoded text mapping status.

Coordinates are distinct: original absolute evidence bytes (end-exclusive); transfer-decoded byte offsets; UTF-8 byte offsets in the named decoded text; and Angular UTF-16 code-unit offsets for DOM selection. The frontend converter rejects offsets inside multibyte UTF-8 sequences. Unicode scalar and UTF-16 ranges are never presented as original bytes.

The transfer source range identifies the original encoded MIME body after the parser's terminal payload line ending trim. It is a containing/supporting range, not an exclusive character mapping.
