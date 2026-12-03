# HTML, remote resources and forms

The Rust extractor uses a bounded static tag/attribute tokenizer. It records anchor href/display text, image and other resource references, form action declarations, password input declarations, script/iframe declarations, comments and selected hidden attribute/inline-style strings. Script and style bodies are excluded from the simple visible-text pass. No parser execution, CSS computation, network request, resource load, form submission or active rendering occurs.

This is not a standards-complete HTML5 parser. Quoted `>` edge cases, malformed nesting, entity decoding, nested anchors, CSS selectors, external stylesheets, computed visibility and script-created DOM are not comprehensively handled. The “visible text” is an approximation and is not browser-rendered text. Form fields and actions are not assembled into a complete structured form model. Data attributes and some resource forms are not exhaustively covered.

Source references identify the MIME entity/header at current precision. They do not point to an exact HTML element span. Remote image/script/style references are inert strings only.
