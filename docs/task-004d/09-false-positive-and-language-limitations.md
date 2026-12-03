# False-positive and language limitations

EF-0009 reports a structural difference between displayed URL host and parsed destination host. Legitimate click tracking, redirects and third-party services can produce this result. It does not label the message malicious.

Term-based content observations are intentionally descriptive. English patterns are incomplete, may match quoted/negated/educational content, and may miss synonymous or non-English requests. No recognized phrase means only that the implemented pattern set did not emit a match. HTML extraction is static, incomplete, and not equivalent to a browser's rendering.

No external enrichment, brand lists, public-suffix data, DNS, reputation, redirect following or recipient interaction is performed. Investigators must use separate authorized sources to assess destination ownership or legitimacy.
