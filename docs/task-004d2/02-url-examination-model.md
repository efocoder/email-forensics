# URL examination model

URL observations retain evidence/message/MIME scope, occurrence, extraction context, original value and an optional HTML-decoded representation. The `url` crate parses absolute and base-resolved destinations into scheme, user-information presence, password-presence flag, host, IDNA ASCII/Unicode forms, explicit/effective port, path, query and fragment. Parsed/normalized values remain separate from the original string. Password and query content are not emitted to logs by this module.

Scheme classification is `web` (HTTP/HTTPS), `ftp`, `mailto`, `data`, `file`, `javascript`, `other`, or `none_or_unparsed`. Classification never authorizes execution or opening. Host values come from the standards-aware URL parser, not string splitting. IP literal observations reuse TASK 004C's offline classification; its range coverage remains partial.

Extraction contexts preserve distinctions among plain-text URLs, HTML text, hyperlinks, base declarations, forms/action overrides, images, srcset, stylesheets, scripts, embedded resources, media and other attributes. Each occurrence remains separate. URL parsing establishes syntax only; it does not verify reachability, ownership, redirects or resource equivalence.

EF-0009 v2 compares absolute URL-like link text to a parseable absolute or observed-base-resolved hyperlink destination. EF-0010 identifies hostname-like URL user information that differs from the parser-derived destination host. See the current [catalogue](operational-rule-catalogue.json).
