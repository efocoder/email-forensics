# Fixtures and false-positive regression

| Fixture | SHA-256 | Expected result |
|---|---|---|
| Operation False Invoice (preserved) | `f5d0f4200d9d654f1af77ebfd9fbbc8a5df530f18529bfc8418320b87913035d` | Payment request; `INV-2026-17`; reported destination `TRAINING-0099`; “Do not call the usual accounts contact”; EF-0012 and EF-0013 |
| credential-request.eml | `cda52a57fc877bfa93d577f504d9b8571923a63b71cf34067675756594b35a5f` | Explicit code request; EF-0011 |
| credential-warning.eml | `4b986a0249eaff00e756f7c0f1c903dff5121310ae74430673925cbe4494132c` | Warning/prohibition, no EF-0011 |
| payment-verification-avoidance.eml | `3939fe771e24b89c789d53dd07d60f991bda38493eb000fc8abdd1fecc184b2d` | Payment and verification avoidance; EF-0013 |
| payment-change.eml | `c25a7d0f3dc461f8195c4e1852e835a67ad3d63957899efa17bd1ec7050f259c` | Body change + destination relationship; EF-0012 |
| ordinary-invoice.eml | `1ce0446a42fd9e18ef08879d4cec0785cf4de9a1a11b090f1fbe67faf284dcb2` | Invoice reference, no payment request/EF-0012/13 |

Regression tests also ensure unrelated paragraphs and quoted requests do not form EF-0013; credential warnings are excluded. Existing API, hash, scope, URL, routing and authentication regression tests remain enabled. All new fixtures are synthetic; no fixture ID/value is hard-coded in the matcher.
