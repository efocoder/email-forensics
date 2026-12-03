# HTML and derived-content provenance

The current html5ever tokenizer does not provide an end-to-end source-span map for decoded attributes, text assembled from tokens, or character references. Derived HTML text uses its own representation identifier but current exact token ranges are unavailable; observations retain the actual MIME-scoped evidence reference and disclose the limitation. No substring search is used to invent positions.

Scripts, style content, comments, and static hidden-content observations retain the D.2 semantics. There is no DOM tree reconstruction or CSS rendering. Extracted/resolved URLs are derived values; original attribute/text source spans are not yet available for every context. This remains a material original TASK 004D gap.
