# 05 — Forensic rule inventory

## Observed finding trigger families

The engine has no Rule trait, stable rule registry or EF-series identifiers. Counting the emitted structural observation-code types and two analytic conditions yields 12 trigger types in this source snapshot; missing-mime-boundary-delimiter can emit at two structural sites. This is not a count of independently versioned rule objects.

| Trigger | Source / category | Preconditions and logic | Evidence, limitations and tests |
|---|---|---|---|
| mime-depth-limit | lib.rs format_entity -> Observation, surfaced as Structure | Recursion reaches MAX_DEPTH 12; remaining bytes retained | Byte range for remainder; no stable rule id/priority |
| malformed-mime-boundary-declaration | format_entity -> Structure | Content-Type is multipart and declared boundary is not parsed | Body range; not a maliciousness claim |
| header-size-limit | parse_headers -> Structure | Header block exceeds 1 MiB | Stopping line range; remaining bytes preserved |
| header-count-limit | collect_fields -> Structure | Cumulative parsed header count exceeds 4096 | Remaining-field range |
| structured-header-ambiguous | formatted_header -> Structure | Known structured value has semicolons but syntax cannot be safely formatted | Whole header; presentation caution |
| structured-header-empty-component | formatted_header -> Structure | Component parse yields empty/semicolon-only component | Whole header; original preserved |
| invalid-mime-boundary | format_multipart -> Structure | Boundary empty, longer than 70 or non-ASCII | Body range |
| unexpected-mime-boundary-delimiter | format_multipart -> Structure | A line starts with two hyphens but does not match active declared boundary within multipart interval | Exact line range; retained as content |
| missing-mime-boundary-delimiter | format_multipart -> Structure | No matching delimiter or no opening delimiter | Body range; can emit at either condition |
| missing-mime-closing-delimiter | format_multipart -> Structure | Matching opening exists without matching close | Tail/body range |
| Reported authentication failure | investigation.rs Investigation::analyse; Authentication | For Authentication-Results, Authentication-Results-Original or Received-SPF, scans semicolon clauses; if spf/dkim/dmarc result token is fail, emits finding | Whole header reference; explicitly unverified report; simplistic grammar |
| Reply-To domain mismatch | Investigation::analyse; Sender Identity | Exactly one From and Reply-To per message and simplified parsed domains differ case-insensitively | Two whole-header refs; only exact-one pair and ASCII domain grammar |

Observation.code strings are not declared public/versioned rule identifiers. No EF-series identifier was found in source or tests. Do not rename structural codes without API compatibility review.

## Evaluation semantics and false-positive risks

Finding contains title, detail, category and refs. Only triggered results are returned: not-triggered, not-applicable, insufficient-evidence and evaluation-error are absent. Missing authentication is not converted to failure, but no explicit not-evaluated state is emitted. No priority, confidence, alternative, limitation object or recommendation object exists.

The authentication scan is not a full Authentication-Results grammar: semicolon structure and first token drive the result. A syntactically unusual adversarial header could cause misleading interpretation. Only fail triggers; softfail/permerror/policy do not.

Reply-To mismatch runs only for one From plus one Reply-To. It avoids some complex mailbox forms by returning no domain, but does not handle full mailbox grammar, internationalized domains or display-name semantics. Different domains are a discrepancy observation, not evidence of fraud.

Structural diagnostics are serialized as the same Finding type as analytical findings. Rule-level false-positive/false-negative suites and alternative-explanation tests are absent.

forensic-rule-catalogue.json is a source-linked audit snapshot, not a runtime registry. Future 004F should add typed rule metadata and a verification mechanism if a machine catalogue is retained.
