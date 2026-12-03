# Domain reference and comparison

The core bundles the Public Suffix List snapshot `2026-06-24_06-18-09_UTC`, commit `18ecca5d54471f21918798da451dd8d03a18f3c7`. The source file is distributed by [publicsuffix.org](https://publicsuffix.org/list/public_suffix_list.dat) and carries the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/) notice. Both ICANN and PRIVATE sections are included. No examination-time fetch occurs.

The implementation applies exact, wildcard and exception rules after IDNA normalization. Registrable-domain and public-suffix observations are separate from exact hostname comparison. Unknown suffixes use the PSL implicit wildcard rule and are marked `resolved_default_rule`; this is a PSL grouping result, not a verified ownership relationship. IP literals and invalid hostnames do not receive registrable-domain values.

The dataset update process is a deliberate reviewed snapshot replacement from `https://publicsuffix.org/list/public_suffix_list.dat`, retaining version/commit metadata and rerunning exact, wildcard, exception, private-suffix, unknown-suffix, IDNA and IP tests. The local resource must be kept current by maintainers; D.2 does not automate updates.

This capability does not automatically change TASK 004B relaxed DMARC alignment. DMARC organizational-domain discovery semantics are not asserted equivalent to this PSL grouping contract, so authentication alignment remains indeterminate where its existing implementation says so.

Registrable-domain equality does not prove common ownership; inequality is not suspicious by itself.
