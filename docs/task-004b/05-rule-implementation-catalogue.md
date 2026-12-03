# 05 — Rule implementation catalogue

The operational registry contains five compiled rules. Exact metadata is in [`operational-rule-catalogue.json`](operational-rule-catalogue.json) and parity is asserted in `analysis::tests::operational_catalogue_matches_the_compiled_registry`.

| ID/version | Condition | Evaluation safeguards |
|---|---|---|
| EF-0001 v2 | Explicit SPF/DKIM/DMARC `fail` reported in supported result headers. Emits a finding for each failure occurrence/mechanism. | Missing headers are not failures; malformed/partial with no failure is insufficient. Each finding names the mechanism and identity if parsed. |
| EF-0002 v2 | One parsed From mailbox domain differs from one Reply-To mailbox domain. | Missing or repeated/ambiguous identity is insufficient; no pairing by guess. Different domains alone are low-priority. |
| EF-0003 v1 | One parsed From domain differs from one non-empty Return-Path domain. | `<>` is not applicable; repeats/malformed values are insufficient. Recorded Return-Path is not envelope verification. |
| EF-0004 v1 | Reported DMARC `header.from` differs from the parsed From domain. | Compares only one clear From and valid reported identity; no trust boundary/policy inference. |
| EF-0005 v1 | Different results for the same mechanism and parsed identity in a single Authentication-Results occurrence. | Does not compare services, stages or separate headers; broad source header reference. |

Priority and confidence remain separate. Findings use high observation confidence for directly present header content and low interpretation confidence absent independent trust context. Alternative explanations and investigator-led actions are rule-specific. No rule claims maliciousness or automatically executes a recommendation.
