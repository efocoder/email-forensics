# 04 — Domain alignment semantics

Identity comparisons use strict IDNA ASCII-normalized domain equality. The claim From domain is compared with SPF `smtp.mailfrom` (falling back to `smtp.helo` only where MAIL FROM is absent) and DKIM `header.d`. The observation identifies the exact property used.

- Equal domains: strict and relaxed comparison are `aligned`.
- Different valid domains: strict comparison is `not_aligned`; relaxed comparison is `indeterminate` because no versioned public suffix/organizational-domain dataset is packaged.
- Missing or invalid identity/domain: no alignment observation is emitted.

This is a relationship between reported strings, not an SPF/DKIM verification result and not a DMARC pass. DMARC's reported `header.from` is separately compared with parsed From by EF-0004. The engine does not infer a policy, fetch DNS, or claim relaxed alignment.
