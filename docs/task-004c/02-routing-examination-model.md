# Routing examination model

`routing_temporal::parse_received_headers` scans each Received value up to a 32 KiB limit. A delimiter scanner tracks quoted strings, escapes and nested comments so that the final top-level semicolon can delimit the date without splitting quoted/commented semicolons. A second scanner recognizes top-level `from`, `by`, `via`, `with`, `id` and `for` clauses. Unknown text remains in the original `value`; unsupported grammar is not silently presented as parsed semantics.

`RoutingHop` retains message ID, header occurrence/position, stable occurrence-derived ID, original value, endpoint strings, distinct IP vectors for From and By clauses, attribution labels, protocol, Via, queue identifier, recipient, timestamp and parse status. Repeated Received fields remain separate. If a clause contains multiple reported IPs, the compatibility singleton field is null and all values remain in the vector.

The parser is a conservative clause recognizer, not a complete RFC trace grammar. It preserves header-level references rather than claiming token-exact offsets. A malformed or oversized value remains available as evidence with a status/limitation.
