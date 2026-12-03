# Operational rule catalogue

The compiled registry contains eight rules: TASK 004B’s EF-0001 through EF-0005 and the following additions. The JSON catalogue in this directory is checked against runtime metadata by `analysis::tests::operational_catalogue_matches_the_compiled_registry`.

| ID/version | Condition and applicability | Evaluation / priority / confidence | Alternatives and limitations |
|---|---|---|---|
| EF-0006 v1 | Negative whole-second difference for comparable timestamps on adjacent Received occurrences in original order. Requires at least two parsed known-offset timestamps. | Triggered only for negative interval; absent/invalid/partial inputs do not establish this condition. Medium priority, high observation confidence, low interpretation confidence. | Clock skew/configuration and inaccurate timestamps; no intentional modification conclusion. Header-level references to both Received fields. |
| EF-0007 v1 | DKIM-Signature `x` numerically precedes `t` within one signature occurrence. Requires both parseable parameters. | Triggered for that occurrence; otherwise explicit non-triggered/insufficient state. Low priority; reported-value observation confidence high, interpretation confidence low. | Header parameters are unverified; no DKIM cryptographic verification or historical validity determination. |
| EF-0008 v1 | A single parseable Date is later than the timestamp on the first/latest-positioned Received occurrence. Requires both inputs. | Triggered only for that exact comparison. Low priority; observation confidence high, interpretation confidence low. | Clock error, drafts, queues, deferred sending, incomplete trace; reported values are not verified events. |

There is no rule for endpoint discontinuity: that remains an examination observation because hostname difference alone has weak analytical specificity. Long delays are descriptive; no arbitrary threshold was introduced. Rule versions are 1; identifiers are stable and are never reassigned. Findings cite actual header references and remain separate from investigator conclusions.

Rule-specific actions returned by findings are: EF-0006, compare both Received occurrences with authorized server logs and review time synchronization; EF-0007, examine original signature parameters and obtain appropriate independent signature-validation evidence; EF-0008, compare the claimed Date and trace records with authorized server logs and review relevant system clocks. These are recommendations, not automatic actions. References identify source header occurrences, not normalized-token offsets.
