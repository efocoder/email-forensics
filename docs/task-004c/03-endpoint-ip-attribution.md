# Endpoint and IP attribution

The Received parser retains `from` and `by` endpoints independently. IP literals found within each clause remain attached to that clause; comments or free-form addresses are not promoted to endpoint addresses. A single value gets an explicit “reported in from/by clause” attribution; several values are marked multiple/ambiguous. No endpoint receives an address from a neighboring hop.

The offline classifier in `routing_temporal::ip_classification` recognizes selected private-use, loopback, link-local, unspecified, multicast, documentation, shared-address (IPv4), and unique-local (IPv6) ranges. Its catch-all is `other_or_unclassified`, not “public.” It is deliberately a limited code-defined range table, not a complete current IANA special-purpose registry. No registry is downloaded, and no DNS, reverse DNS, geolocation, ASN, reputation or historical ownership lookup occurs.

Continuity compares a later reported From hostname with the adjacent earlier reported By hostname using case-insensitive string equality. A match is only a reported endpoint-name match. A mismatch is described as a discontinuity in observed values, not a proven missing transmission or manipulation. IPs are not inferred across occurrences.
