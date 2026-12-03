# 07 — False-positive limitations

A different Reply-To or Return-Path domain can be ordinary for support desks, mailing platforms, gateways, forwarding, bounces and CRMs. A reported SPF/DKIM/DMARC failure can reflect forwarding, mailing-list modification, message changes or an untrusted/altered report. Different Message-ID and From domains are retained as observations but do not currently trigger a finding. Third-party DKIM signing domains are not treated as suspicious by themselves.

EF-0005 limits conflict comparison to one report occurrence and one parsed identity context. A broader authentication contradiction rule is deferred until evaluations can be shown to refer to the same event and identity. Missing or unsupported data is never turned into a negative result. Findings remain investigative observations, not conclusions.
