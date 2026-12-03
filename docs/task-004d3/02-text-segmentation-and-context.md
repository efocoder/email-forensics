# Text segmentation and context

Supported decoded Subject and text/plain or static HTML-derived body text is segmented into paragraph- and punctuation-delimited sentence-like units. Newlines and blank lines separate paragraphs; `.`, `!`, and `?` end a segment when followed by whitespace or end-of-input. This is deliberately not a full sentence tokenizer: abbreviations, quoted punctuation, Unicode linguistic conventions and malformed input can produce imperfect boundaries.

Original decoded text is not changed. Matching is case-insensitive ASCII regex matching over the original segment; whitespace is used only for stable grouping keys. No Unicode normalization or punctuation stripping is applied. Subject and body remain separate representations. Quoted markers, common signature delimiters and confidentiality phrases receive conservative context labels; there is no complete quote/forward/signature detector. HTML-derived text has statically indeterminate recipient visibility. Script/style/comment nodes are excluded by the existing HTML extractor.

Per-representation limits are 2,048 segments and per-message contextual observations are 2,048. The existing decoded body cap is 4 MiB. Hitting a bound marks contextual analysis incomplete and rules return insufficient evidence for negative results.
