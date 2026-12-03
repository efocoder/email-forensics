# Relative URL resolution

Relative references are classified as absolute, scheme-relative, root-relative, relative path, query-only, fragment-only, unresolved, or invalid where the parser can distinguish them. Original values are always retained.

The first observed `<base href>` declaration is selected, matching the conservative first-declaration behavior. It is retained as evidence. If it is not an absolute parseable URL, the analyser does not silently fall through to a later declaration; relative references remain unresolved. `Url::join` resolves only when this observed base supplies the necessary context. Scheme-relative references inherit the observed base scheme; no HTTPS default is invented. Additional base declarations are retained as observations but do not replace the first declaration.

Resolution is a deterministic syntactic derivation. The base is untrusted message content, is never fetched, and is not evidence of infrastructure ownership. Malformed base values and unsupported references remain unresolved with limitations.
