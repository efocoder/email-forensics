# Evidence Viewer navigation

Selecting a contextual observation with an exact decoded text range selects its matching evidence/message/MIME-scoped Body representation, reopens the viewer, and highlights the UTF-16 DOM range converted from authoritative UTF-8 offsets. Invalid boundaries fall back to the existing MIME/header reference. Finding details expose each contextual supporting artefact separately, preserving the original observation range and precision.

The Raw and Structured tabs remain available. Switching to them does not invent an equivalent source range; no cross-representation correspondence is claimed. Original encoded contributing ranges are exposed as supporting metadata, but multi-range Raw highlighting and per-range navigation are not complete. The viewer reports decoded precision; encoded precision labels are provided in API data and the finding detail.
