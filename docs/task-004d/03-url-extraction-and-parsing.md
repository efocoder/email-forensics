# URL extraction and parsing

Rust uses bounded pattern extraction for absolute schemes in plain text and visible text, and static `href`, `src`, and resource attributes in HTML. `url` 2.5.9 parses absolute URL structure. It records original observed value, parsed/normalized URL, scheme, user-information presence (not its value), host, normalized host, Unicode host, IP literal classification where available, port, path, query, fragment, relative flag, context and reference. Observations are capped; the exact extraction cap and limits are in `content_analysis.rs`.

Plain-text regex extraction is not a complete URL grammar. Relative references are retained as parse failures/unresolved observations where extracted from attributes; no base URL is invented or resolved. Percent and HTML entities are handled only by the specific bounded decoding paths; nested decoding is not attempted. Query values are preserved in API output and therefore may be sensitive; the UI does not log them, but access remains within the local session.

No destination is opened, fetched, redirected, resolved by DNS or externally checked. URL normalization comes from the `url` parser and is not proof that two values identify the same remote resource. User-information values are not returned as a separate field; only presence is represented.
