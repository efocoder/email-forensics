# Transfer-decoding provenance

Direct 7bit/8bit/binary ranges use an identity mapping. Quoted-printable maps literal runs and encoded octets, skips valid CRLF/LF soft breaks, and returns unavailable mapping on malformed escape syntax. Base64 ignores MIME whitespace and maps each decoded quartet to its contributing encoded group, retaining padding in the supporting range. Malformed/incomplete Base64 yields no claimed mapping.

Mapping generation is bounded to 65,536 segments and existing body processing remains capped at 4 MiB per MIME part. Ranges are absolute original evidence offsets; target offsets are transfer-decoded bytes. Charset decoding follows separately and may be lossy.
