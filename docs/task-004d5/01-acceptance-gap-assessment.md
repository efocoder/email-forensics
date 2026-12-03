# Acceptance gap assessment

The controlling baseline is the full 39-row D.4 JSON matrix. D.4 recorded 21 implemented/verified, 11 partially implemented, 6 partially verified, and 1 not verified. The D.5 register keeps every previously open row.

Phase A closed one narrower gap: direct plain-text URL observations now preserve extraction-time decoded ranges and mapped original contributor ranges when UTF-8 transfer mapping is available. It did not close HTML token mapping, character conversion, MBOX offsets or embedded-message mapping.

Phase B added Body-to-Raw contributor highlighting for supported ranges, with distinct ranges retained. The packaged browser verified Body → Raw → Body for the confirmation URL and Raw contributors for contextual findings. This is not a complete Structured ↔ Body ↔ Raw reversible map for every artefact.

Phase C added conservative recognition of forwarded-message delimiters and marks following segments as historical. This does not amount to complete quotation, forwarding, signature, disclaimer or language classification.

Phase D reran the Rust, Angular, packaged browser and extension verification. The remaining criteria are still partial where a required functional capability is absent. Final status: 30 implemented and verified; 9 partially implemented; 0 partially verified; 0 unverified. The 9 partial rows are 1, 5, 6, 9, 16, 17, 23, 26 and 27.

The installed-editor functional workflow remains separately unverified; this is a platform acceptance/release gate and is not used to inflate or reduce the 39 functional criteria.
