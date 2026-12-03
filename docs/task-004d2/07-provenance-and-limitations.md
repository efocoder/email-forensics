# Provenance and limitations

Every artefact retains evidence ID, message ID, MIME part, occurrence, extraction context and the best available `EvidenceReference`. Original URL/attribute strings remain distinct from entity-decoded values, parsed URLs and resolved values. Repeated occurrences are retained. Derived base resolutions preserve the observed base string and reference.

The current reference is generally containing MIME-entity precision, not an exact URL token or decoded HTML span. html5ever tokenizer offsets are not exposed by this collector. The implementation does not search normalized values in Raw to fake a match. Exact decoded-text/body mapping, transformation maps and precise contextual viewer navigation are deferred to TASK 004D.4.

Incomplete parser limits are surfaced in HTML parse status and diagnostics. An incomplete scan must not be described as exhaustive. Embedded messages and multipart alternatives preserve MIME/message scope in the existing examination pipeline.

Original evidence bytes are not changed. No URL or resource is contacted. Registrable-domain grouping and IP categories are local descriptive observations only.
