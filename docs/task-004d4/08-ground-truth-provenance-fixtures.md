# Provenance fixtures and tests

Added unit cases cover identity text mapping, quoted-printable escapes and soft breaks, Base64 quartets with whitespace, and a contextual credential phrase split by a quoted-printable soft break. The Operation False Invoice test asserts message/MIME representation identity, a nonempty decoded occurrence mapping and that every original supporting range is within original evidence bounds. Existing fixture SHA-256/MD5 checks remain in the D.3 report and integration suite.

Coverage does not yet include a comprehensive matrix of non-UTF-8 charsets, nested MIME and multiple MBOX identity references, all HTML token offsets, or exact URL attribute ranges. These are not reported as satisfied.
