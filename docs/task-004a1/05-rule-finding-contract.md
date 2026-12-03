# 05 — Rule and finding contract

The JSON contract version is `1`. Rule metadata includes stable `rule_id`, rule `version`, title, typed category, description, supported evidence scopes, required inputs and limitations. IDs are never reused; changed detection semantics require a rule version change, while a new unrelated rule receives a new EF identifier.

Evaluation states are `triggered`, `not_triggered`, `not_applicable`, `insufficient_evidence` and `evaluation_error`. Missing inputs do not become negative results. Rule failures do not create forensic findings.

Findings carry deterministic `finding_id`, rule ID/version, title/category, investigative priority and rationale, observation confidence, interpretation confidence, evidence/message scope, factual observation, supporting artefacts and source references, qualified interpretation, alternatives, limitations, actionable recommendations and initial `unreviewed` assessment. Priorities are not maliciousness probabilities. Confidence is qualitative, not statistically calibrated. Observation confidence refers to what the evidence directly shows; interpretation confidence refers to the explanatory claim.

Source references preserve their actual exact-byte or logical precision. Recommendations are advisory and never execute. No investigator conclusion or persistent review workflow is generated.
