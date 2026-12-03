# Analysis API and UI integration

`POST /api/v1/evidence/{id}/analysis` remains the authoritative analysis endpoint; legacy `/analyse` remains supported. Contract version stays 1 and receives additive arrays: `body_representations`, `url_observations`, `domain_observations`, `content_observations`, and `hyperlink_observations`. Rule metadata includes EF-0009 under category `url`.

Angular API types model those arrays. Message content prefers the backend decoded body after analysis loads, with existing local decoding fallback while data is pending. Indicators includes URL occurrences, selected URL details, domains, hyperlink observations and descriptive content observations. Clicking a reference opens the existing Evidence Viewer through the backend reference resolver. No TypeScript forensic rule is introduced. EF-0009 is rendered by the existing Analysis master-detail view.

Only the web-hosted packaged browser view was captured. No installed VS Code GUI was used. Existing examination tabs and routing views were not redesigned.
