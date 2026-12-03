# 03 — Authentication examination model

Each `AuthenticationObservation` retains its source header occurrence, reporting service when parsed, ARC instance where applicable, mechanism and original mechanism spelling, result token and recognized result class, parsed properties, raw clause text, parse status, evidence/message IDs, full-header source reference and an explicit `reported_not_independently_verified=true` marker.

Supported observations: Authentication-Results variants, Received-SPF, DKIM-Signature, ARC-Seal and ARC-Message-Signature. DKIM/ARC declaration parameters are not treated as successful authentication results. Received-SPF and Authentication-Results remain separate reports; unrelated identities/services/stages are not merged. Unknown mechanism/result tokens are retained as observed text when recognized by the conservative parser.

Property and delimiter parsing respects quoted strings, escapes, nested comments and folding as represented by the upstream unfolded value. The parser retains raw component text, but does not claim lexical token-level source offsets. Unsupported or malformed content yields partial/malformed state rather than an inferred failure.
