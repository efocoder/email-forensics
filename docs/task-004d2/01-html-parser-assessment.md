# HTML parser assessment

## Starting point

TASK 004D.1 used a bounded hand-written tokenizer for selected tags and attributes. It could collect basic links, resources, forms and static observations, but its custom token boundaries and recovery were not a reliable basis for broader HTML syntax. The D.1 record remains preserved in `docs/task-004d/`.

## D.2 implementation

The Rust core now uses `html5ever` 0.39.0's HTML tokenizer with a bounded token sink. It handles HTML tokenization, quoted and unquoted attributes, character references, comments, raw-text states, and parse-error reporting. The collector recognises anchors/areas, base, image/source srcset, forms, input/button overrides, link, script, iframe, object, embed, video/audio/track resources and selected metadata/visibility properties.

A tree-builder wrapper such as `markup5ever_rcdom`, `scraper` or `kuchiki` was not present in the locally available Cargo cache, and dependency acquisition was unavailable during this offline implementation. The selected parser is therefore the maintained html5ever tokenizer, not a DOM tree builder or browser rendering engine. The collector does not compute CSS, repair element relationships into a browser DOM, execute script, calculate computed visibility, or provide exact source spans. Malformed input is tokenized with parser diagnostics, but element nesting and association are intentionally conservative. `srcset` extraction is conservative and data-URL comma handling is limited.

Bounds: 50,000 tokens; 15,000 elements; 128 attributes per element; 4 MiB collected text; 100 retained parser diagnostics. When limits are reached, the status marks analysis incomplete and diagnostics omissions are counted. Input MIME decoding is separately bounded to 4 MiB.

## Safety and dependency

`html5ever` is used only as a tokenizer; no browser, script engine, network client, resource loader, or form submitter is present. Version is pinned in `Cargo.toml` and `Cargo.lock`. The [upstream html5ever project](https://github.com/servo/html5ever) is licensed MIT OR Apache-2.0. The increment is offline by construction.

The parser's token stream is treated as untrusted. Attribute counts and output growth are bounded. No remote image, stylesheet, font, script, media, frame or document is fetched. Safe message rendering remains a separate UI responsibility.
