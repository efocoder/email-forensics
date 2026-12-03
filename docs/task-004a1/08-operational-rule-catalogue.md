# 08 — Operational rule catalogue

The production registry currently contains exactly two compiled rules. Their operational machine-readable metadata is stored in [`08-operational-rule-catalogue.json`](08-operational-rule-catalogue.json). A Rust test compares that file to `registered_rules().metadata()` so documentation cannot silently diverge from executable registrations.

| ID / version | Category | Rule | Current scope | Main limitation |
|---|---|---|---|---|
| EF-0001 v1 | Authentication | Reported authentication failure | Parsed individual message and MBOX-contained message | Reported SPF/DKIM/DMARC fail tokens only; no independent verification; conservative partial grammar |
| EF-0002 v1 | Identity | Reply-To domain mismatch | Parsed individual message and MBOX-contained message | Exactly one simple From and Reply-To mailbox; domain mismatch alone does not establish deception |

Rule IDs remain allocated after retirement and must not be reused. Changes to a rule's detection semantics require an explicit version increment. A new unrelated condition receives a new stable ID. Structural observations and parser diagnostics are not executable analytic rules and are excluded from this catalogue.
