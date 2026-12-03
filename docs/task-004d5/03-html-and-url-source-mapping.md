# HTML and URL source mapping

The implementation retains html5ever tokenization as the HTML parser. It safely examines static markup and does not run scripts or fetch resources. D.5 did not replace this with an ad hoc parser.

Plain-text URLs now have exact named decoded representation ranges and mapped original contributors where supported. HTML URL and hyperlink values still do not have token-to-source locations. html5ever's current `TokenSink` integration supplies parsed token values and line numbers, not reliable attribute/text byte spans. Searching the raw HTML for a decoded attribute would confuse repeated values and entity-encoded values, so no such mapping is claimed.

Consequently href/src/action/formaction/base and srcset attribute provenance, character-reference source mapping, derived link-label ranges, and non-contiguous HTML text contributors remain MIME-part references. Relative destinations remain derived values supported by the original relative attribute and observed base only at the current broader precision. EF-0009 keeps its separate evidence references but exact element selections remain unavailable.

`srcset` parsing around data-URL commas, full DOM element associations, computed form associations and malformed-token recovery require further targeted work. Static visibility remains distinct from rendered visibility.
