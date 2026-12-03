# 06 — Existing rule migration

The two legacy analytic conditions were verified in the old `Investigation::analyse` implementation and migrated without broadening their predicates.

| ID | Legacy condition | Migration |
|---|---|---|
| EF-0001 v1 | Supported Authentication-Results, Authentication-Results-Original or Received-SPF value contains an SPF/DKIM/DMARC `fail` token in a semicolon-delimited clause | A finding per supported failing header occurrence; reported observation only, not independent verification |
| EF-0002 v1 | Exactly one simple From mailbox and one simple Reply-To mailbox parse, with different domains | Low-priority discrepancy observation; alternative authorised third-party reply service is disclosed |

Both preserve occurrence-level source references. The mailbox regression fixture was corrected to use genuinely different domains. No structural observation was promoted to a rule.

The ten old trigger codes are classified as follows: structural observations — `structured-header-ambiguous`, `structured-header-empty-component`; input-limit parser diagnostics — `mime-depth-limit`, `header-size-limit`, `header-count-limit`; malformed-structure diagnostics — `malformed-mime-boundary-declaration`, `invalid-mime-boundary`, `unexpected-mime-boundary-delimiter`, `missing-mime-boundary-delimiter`, `missing-mime-closing-delimiter`. The MIME declaration diagnostic now resolves its evidence reference and containing message/MIME scope. Ordinary observations are not counted as analytic findings.

Defect found during migration: parser observations were looked up in the reference map using their artefact ID, although that map is keyed by reference ID. This caused parser observations to be silently omitted from the typed report. Classification now resolves by `reference.context.artefact_id`, and the evidence index associates each parser observation with its smallest containing message/MIME entity. The malformed-MIME regression verifies an exact supporting range.
