# Evidence Viewer navigation remediation

For a URL with a valid decoded range, Indicators selects the specific Body representation using its representation ID and MIME part, reopens the viewer, and highlights the occurrence after UTF-8-boundary validation. The same reference stores original supporting ranges.

In Raw, the viewer converts each validated absolute original byte range to the normalized CodeMirror document offsets, highlights contributors independently, and reports the contributor count. It does not decode or modify Raw evidence and does not call a contributor range an exclusive per-character mapping. Returning to Body restores the original decoded selection. If the map is unavailable, the existing no-mapping message remains.

The same mechanism is used for contextual finding artefacts that include decoded and original supporting ranges. Multiple original ranges are not merged. Header references retain their existing source navigation. Multiple unrelated references remain individually selectable.

Validation rejects invalid, unordered, out-of-bounds, or non-UTF-8-boundary ranges. This implementation does not supply a fully reversible selection in Structured for body content; exact HTML spans and broader representation maps remain unavailable.
