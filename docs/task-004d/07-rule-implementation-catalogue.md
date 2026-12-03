# Rule implementation catalogue

## EF-0009 v1 — Displayed hyperlink host differs from destination

- **Category:** URL.
- **Condition:** A decoded HTML part contains an anchor whose static display text parses as an absolute URL with a hostname, and whose absolute `href` parses with a different hostname.
- **Required inputs:** One applicable decoded HTML MIME part, static anchor text and absolute href; missing/incomparable inputs do not trigger.
- **Evaluation:** Uses the existing typed engine states. No HTML context produces not applicable; HTML without a comparable differing pair is not triggered; unavailable decoded message context follows the engine's evidence state. A triggered evaluation returns the finding with the containing MIME source reference.
- **Priority/confidence:** Medium investigative priority; high confidence that the two parsed host strings differ, low interpretation confidence that the discrepancy is deceptive.
- **Alternatives:** Tracking, link shortener, redirect service, third-party platform.
- **Recommended action:** Compare the displayed URL with the actual parsed destination and independently established authorised service arrangements.
- **Limitations:** Static absolute URL comparison only; CSS/rendered labels, Unicode visual similarity, relative URL resolution, redirects and browser behavior are not evaluated. The observation is not proof of phishing.
- **Fixture/tests:** Synthetic `content-analysis.eml`; unit and packaged-runtime browser flow.
- **Source reference:** Containing MIME entity/header occurrence, not exact text or href bytes.

The executable registry currently has nine rules total (EF-0001 to EF-0009). Catalogue snapshot: `operational-rule-catalogue.json`; registry metadata parity is tested by the Rust suite.
