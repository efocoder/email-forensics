# Domain comparison semantics

For absolute parsed URLs, the `url` parser supplies the host. DNS-style hosts receive a normalized comparison form and an offline Unicode/IDNA representation. IP literals are identified and passed to the existing local IP classifier. The extractor does not derive organizational domains, ownership or common control.

No Public Suffix List is bundled. Organizational-domain relationships remain unavailable/indeterminate. URL host fields are not compared to From/Reply-To/Return-Path identities by a production rule in this increment. No mixed-script or visual-confusable classification is implemented. Punycode alone is not treated as suspicious.

The observation represents a parsed host in supplied content, not registration, ownership, resolution, reachability, historical control or reputation.
