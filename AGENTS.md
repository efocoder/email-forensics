# Agent instructions

- Keep the forensic core editor, grammar-library, network and UI API independent. This workspace also contains the Axum loopback adapter; do not move forensic parsing/analysis into those adapters.
- Do not add a user-facing CLI. The VS Code extension owns editor lifecycle and launches the packaged Axum service on loopback only. It may register only explicitly selected original bytes through the protected editor capability.
- Preserve immutable source bytes. Formatting and extraction must create derivatives and must never overwrite source or extracted files.
- Hash exact source bytes and extracted bytes. Refuse file actions when the open snapshot does not match disk.
- Treat all headers, MIME metadata and filenames as untrusted. Keep hard bounds and path sanitisation.
- Do not add DNS lookups, telemetry, upload, URL fetching, HTML execution or automatic attachment actions.
- Run `cargo fmt --all`, `cargo test --locked`, and `cargo clippy --locked --all-targets -- -D warnings` for Rust changes.
- Add regression tests for each parser/formatter change, especially malformed input, CRLF, folded fields, nested MIME, body separation and byte/hash preservation.
- Keep formatter logic syntax-aware. Do not split arbitrary values on semicolons or change token order, delimiters, boundaries or transfer payloads.
- British English in docs. Version and changelog metadata must stay aligned.
- Preserve `docs/WORKSPACE_INTEGRATION.md` and `docs/PRODUCTION_RUNTIME.md` as the source of truth for editor launch, runtime discovery, process ownership, session security and packaging. Never expose a path-reading API to the browser, register opened files automatically, or pass unsaved editor contents as original evidence.

## Cross-host design and highlighting rules (TASK 003E)

- `email-forensics-ui/docs/design/investigation-workspace.png` is the authoritative graphical design. Do not replace or overwrite it.
- Maintain one shared Angular graphical application across browser, VS Code-compatible hosts and a future standalone desktop host. Host adapters may handle transport, lifecycle and editor actions, but must not introduce arbitrary layout redesigns.
- Zed support was discontinued by TASK 004A.1. Do not add Zed build, compatibility or release work. Use the editor-independent semantic highlighting specification as the shared reference.
- Rust is authoritative for forensic analysis; Angular must not implement duplicate detection logic.
- Keep parsed properties, structural observations, parser diagnostics and analytic findings distinct.
- Every operational analytic rule must be compiled into the typed registry with a stable EF-series ID and version. Preserve explicit rule evaluation states and evidence/message scope.
- Keep observation, interpretation, alternatives, limitations, investigative priority and observation/interpretation confidence distinct. Findings are not investigator conclusions.
- Source references must preserve their actual precision; never fabricate exact token offsets. Rules must be deterministic, testable and offline, with no automatic enrichment.
- Identity roles and authentication reports remain separate, occurrence-scoped observations. Preserve original header values, normalized comparison forms, parser status and source references.
- Authentication results are reported claims unless an independent verification capability actually exists. Never infer missing results, trust a reporting service from its hostname, or compare unrelated identities/services/stages as conflicts.
- Domain comparison is strict and IDNA-aware. Do not claim relaxed organizational-domain alignment without an explicit, locally versioned public-suffix reference.
- New identity/authentication rules must use the typed analysis registry, stable EF identifier/version, explicit evaluation states and the shared finding contract; add synthetic positive, negative and insufficient-evidence tests.
- All graphical or highlighting changes require relevant automated regression checks and actual rendered visual verification. Do not claim editor GUI verification from grammar compilation alone.
- Treat original evidence as immutable. Presentation and highlighting must not normalise, rewrite or save source bytes.
- Any proposed deviation from the approved graphical design requires explicit user approval.

## TASK 003F source and routing contract

- Keep one forensic core/API for browser and VS Code-compatible hosts. Never make graphical host assumptions part of forensic parsing.
- Preserve original bytes and immutable SHA-256 evidence. `EvidenceReference` byte ranges are original-source, end-exclusive offsets; never fabricate source locations.
- Format detection must reflect implemented parsers; unsupported Outlook/MHT formats return an explicit unsupported response, not guessed text parsing.
- Mail routing returns individual Received header observations in original header order with exact references. Preserve malformed and incomplete observations. These are reported claims, not verified server identities.
- Keep explicitly reported `From` and `By` endpoint IP addresses in distinct nullable fields. Never copy or infer an address from endpoint names, organizational similarity or adjacency; retain the exact `Received` evidence reference for both.
- Presentation reconstructs transmission order from header order: earliest is Hop 1/bottom; latest receiving-side claim is top; arrows point upward. Do not sort by timestamps or infer unsupported continuity.

## TASK 004C routing and temporal contract

- Parse and analyse Received and message timestamps only in Rust. Angular consumes backend routing observations, continuity and interval values; do not add browser-side forensic date or endpoint comparisons.
- Preserve each Received occurrence and original ordering. Route display reconstructs the approved reverse-header stack, but timestamps never reorder it.
- Treat endpoints, IPs, protocols, TLS and trace timestamps as reported claims. Never infer origin, server identity, trust boundaries, intermediate hops, IP ownership, network latency or intentional manipulation.
- Keep From-clause and By-clause IPs separate. Do not transfer an IP between clauses or neighboring occurrences. Mark multiple/ambiguous addresses as such; classify only with documented offline semantics.
- Timestamp parsing retains original text, source reference, known offset and precision. Unknown offsets or unsupported syntax must not be normalized into definitive UTC. Partial precision remains explicit.
- Intervals are signed reported timestamp differences between adjacent structural hops only. Keep negative values visible. Long intervals remain descriptive unless a justified and documented rule is added.
- Routing/temporal analytic rules use the common typed registry and finding contract, deterministic explicit evaluation states and actual supporting references. Parser/structural observations are not automatically suspicious findings.
- No DNS, reverse DNS, reputation, geo/ASN, provider trust, SMTP checks or external enrichment is permitted in default analysis.

## TASK 004D content examination contract

- Body, URL, HTML, domain and text extraction are authoritative only in the Rust core. Angular presents backend observations and must not implement forensic detection heuristics.
- Treat HTML and all message content as untrusted evidence. Static inspection must not execute scripts, render active markup, submit forms, load resources or contact observed URLs.
- Preserve original encoded evidence separately from decoded representations. A body/MIME reference is not an exact decoded token offset; label reference precision accurately and do not infer original byte ranges.
- URL/domain parsing is offline. Do not visit URLs, resolve DNS, query reputation/registration services, follow redirects or load remote resources.
- Text pattern observations are literal, limited-language observations; they do not by themselves establish a request, intent, phishing, fraud or legitimacy. Missing patterns do not mean safe content.
- Content rules must use the existing typed registry and finding contract, have stable EF identifiers, explicit evaluation states, deterministic scope and synthetic regression coverage.
- Preserve occurrence provenance across body parts, multipart alternatives and embedded messages. Duplicate occurrences are not independent corroboration.

## TASK 004D.2 static HTML and URL contract

- HTML examination uses bounded static tokenization only. No browser DOM, script execution, CSS rendering, form submission or remote resource loading. Surface incomplete scans and describe static properties as observations, not computed visibility.
- URL parsing uses the Rust standards-aware parser and preserves original values separately from decoded, parsed and base-resolved forms. Resolve relative URLs only against an actually observed parseable base. Never fetch destinations or infer missing hosts.
- Registrable-domain grouping uses the locally bundled, versioned Public Suffix List. Preserve its version and licence. Grouping does not establish ownership and must not be silently treated as DMARC organizational-domain semantics.
- Body/HTML references retain their actual MIME/message scope and precision. Do not claim exact decoded spans until a tested transformation map exists.

## TASK 004D.3 contextual content contract

- Contextual observations and rules are implemented only in the Rust core. They use deterministic, bounded English patterns and explicit message/MIME scope; do not add TypeScript interpretation.
- Preserve exact excerpts and UTF-8 offsets in the named decoded representation. These are not original source byte offsets; retain the broader MIME reference until a verified D.4 transformation map exists.
- Distinguish requests, payment-change statements, warnings/prohibitions, quoted context and descriptive mentions. A no-match result is never a legitimacy assessment.
- EF-0011 through EF-0013 require their documented content observations and contextual relationships. Do not expand combinations across paragraphs/messages or infer intent, credential disclosure, prior payment instructions, ownership or fraud.
- Bound sentence segmentation, observations and relationship comparisons. Mark incomplete analysis when any relevant bound or decoding limit is reached.
- Content UI presents backend observations/findings and precise reference limitations only; never use links or renderer behavior to contact, execute, submit or load untrusted content.

## TASK 004D.4 evidence provenance contract

- Original evidence bytes remain authoritative and immutable. Original, encoded, transfer-decoded, charset-decoded, derived, normalized and presentation representations remain distinct and carry evidence/message/MIME/representation identity where available.
- Every range states its coordinate system and end-exclusive semantics. Original byte offsets are not decoded text offsets; UTF-8 byte offsets are not UTF-16 editor offsets.
- Exactness is only claimed where a tested transformation map supports it. Base64 encoded groups are supporting contributor ranges, not exclusive per-character mappings. Charset replacement and HTML token extraction remain broader when no exact map exists.
- Preserve multiple source occurrences and non-contiguous contributing ranges. Never locate a normalized value by unrestricted search and claim the match is original evidence.
- Source navigation must preserve evidence, message, MIME part and representation scope. Validate bounds and Unicode boundaries; do not clamp invalid references. Use accurate broader references when exact mapping is unavailable.
- Future forensic rules, including attachment, MIME, MSG and multi-email work, must retain actual supporting provenance and disclose mapping limits.
- Capture decoded artefact ranges at the point of extraction. Do not locate an already-normalised or decoded artefact later by unrestricted substring search and call the result its source.
- Preserve each decoded URL occurrence and its named representation. Transfer contributor ranges are separately scoped original bytes; Base64 quartets and non-contiguous QP contributors are not character-equivalent selections.
- When an HTML parser does not provide verified source positions, retain a broader HTML/MIME reference and state its precision. Do not infer token positions from repeated attribute values.
