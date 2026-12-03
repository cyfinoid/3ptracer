# Detailed Changelog

The long-form companion to `CHANGELOG.md`. Where `CHANGELOG.md` says *what*
changed in one line, this file records *why* and *how* — enough for a future
reader to audit, reproduce, or roll back any change without re-deriving it.

Add a new entry (newest first) for every meaningful change. Use the template
below; drop sections that genuinely don't apply.

---

## 2026-12-03 — AI interface rework: sidebar + IndexedDB persistence (issues #15/#18 follow-up)

**Summary:** Two changes requested after the maintainer reviewed the AI interface. (1) Audit confirmed that almost nothing was persisted: analysis results, chat transcripts, and AI summaries lived only in memory/DOM (the only IndexedDB data was the chat agent's `storeFinding` records in a dedicated `3ptracer_ai` DB, write-mostly — never rendered in the UI). (2) The AI Assistant moved from a collapsible report section into a dedicated right sidebar (docked on desktop, drawer on mobile), and everything now persists.

**Why:** A page reload lost the entire report (only the last domain string survived in localStorage), and the chat transcript was additionally wiped on every full report re-render because the AI section was rebuilt via `innerHTML +=` inside `displayResults`. The maintainer chose "right sidebar" and "persist everything" from the options offered.

**What changed:**
- `js/storage-manager.js` (new): `StorageManager` over IndexedDB `3ptracer_app` v1 with three stores — `analysis_results` (keyPath `id`, index `analyzedAt`, keeps the newest 5), `ai_sessions` (keyPath `analysisId`, holds `{domain, messages[], summary}`), `ai_findings` (keyPath `id`, index `createdAt`). Maps are serialized recursively to plain `{__map: true, entries: [[k, v]]}` records ("normal format" on disk) and revived on load, so the report pipeline and chat tools keep consuming Maps unchanged. Circular refs neutralized via an escaping seen-set (shared non-circular references survive); depth capped at 12. Memory fallback mirrors IDB semantics when IndexedDB is unavailable (e.g. some `file://` contexts); the backend is injectable for tests. `migrateLegacyFindings()` copies records from the old `3ptracer_ai` DB (preserving `createdAt`) and deletes it.
- `js/ai-chat.js`: `AIFindingsStore` is now a thin delegate over `window.storageManager` (same add/list/clear API, same 200/2000-char truncation). `AIChat` gains `analysisId` + persistent `transcript[]`: `setContext(..., analysisId)` resets the panel, `appendChatLine(..., {record: false})` for ephemeral status lines, `persistSession()` after each send, `loadSession()` replays a stored transcript (status lines are never restored) and shows a stored summary, `handleClearChat()` wipes UI + stored messages, `refreshFindingsView()` renders the last 20 findings into the sidebar (textContent only — model/DNS data untrusted).
- `js/ai-analyzer.js`: `handleGenerateSummaryClick()` persists `{text, engine, createdAt}` via `saveAiSummary()` (merged into the session record).
- `js/ui-renderer.js`: the `displayAIAssistant()` in-report section is **removed**; replaced by `updateAISidebar()` (refreshes the deterministic summary list + context status line; skipped on the progressive path as before) and `showRestoredBanner(domain, analyzedAt)`.
- `js/analysis-controller.js`: new `finalizeAI()` used by both `analyzeQuickEmail()` and `analyzeDomain()` — saves the completed analysis, gets an `analysisId`, sets AI contexts (order preserved: context before render), renders, then `aiChat.loadSession()`.
- `js/app.js`: `toggleAISidebar()/closeAISidebar()` (FAB toggles, aria-expanded kept in sync, chat input autofocused on desktop only), Escape closes the sidebar — the Escape branch moved **above** the "skip shortcuts while typing" guard so it works while the chat input has focus (E2E caught this), and `restoreLastAnalysis()` re-renders the last stored analysis after reload: AI contexts set **before** `displayResults` (stale-context ordering), then banner, `loadSession()`, export re-wiring; skipped when `?domain=` is present or an analysis is already running.
- `index.html`: static sidebar markup (`#aiSidebar`, `#aiSidebarToggle` FAB, `#aiSidebarBackdrop`) after the report container + `js/storage-manager.js` script tag; `css/style.css`: sidebar styles using theme variables only (docked ≥1024 px via `body.ai-sidebar-open { padding-right: 420px }`, overlay drawer + backdrop below, 480 px full-width).
- `sw.js` precache list + `.github/workflows/deploy.yml` copy/verify/summary updated for the new file (14 JS files, deploy summary now 19 files).

**How / commands run:**
```sh
ast-grep run --pattern 'function $$$' -l javascript <each modified file>   # parse check (no node in env)
python3 /tmp/opencode/web/syntax_check2.py     # all 14 JS files load + instantiate in Chromium
python3 /tmp/opencode/web/run_ai_tests.py      # 34/34 (AI suite incl. StorageManager, real-IndexedDB, and regression tests)
python3 /tmp/opencode/web/run_tests.py         # 34/34 (security suite, unchanged)
python3 /tmp/opencode/web/verify_sidebar_restore.py   # E2E: skeleton, toggle, Escape, reload-restore (banner/report/summary/chat/stored summary), findings view
python3 /tmp/opencode/web/verify_rawdns.py     # hostile-input safety of the refactored raw-DNS renderer + dedupe/empty guards
python3 /tmp/opencode/web/verify_visual.py     # screenshots: dark docked, light docked, mobile drawer — all verified
```
`storage-manager.test.cjs` (new, `node --test` pattern of `dns-discovery.test.cjs`) covers serialize/revive round-trips, circular + shared refs, analysis save/load/trim (incl. orphaned-session pruning), concurrent session writes (write queue), findings truncation/newest-first/clear, and memory fallback — written for CI; this container has no Node runtime, so it could not be executed here. Browser-suite equivalents (including real-IndexedDB ordering tests, which the memory tests cannot catch) pass in Chromium, where `indexedDB` IS available on `file://` (verified via probe).

**Errors encountered & resolution:** (1) E2E: Escape did not close the sidebar because `setupKeyboardShortcuts` early-returns while an input is focused and the sidebar auto-focuses the chat input on desktop — Escape branch moved above the guard (it is a cancel key; history-modal close keeps priority). (2) Stale-context ordering bug caught by desk-check in `restoreLastAnalysis` (rendered before setting AI context — sidebar would have shown the previous/empty summary): contexts now set before `displayResults`, mirroring `finalizeAI`. (3) First test-page run: 3 failures — two were the harness's reference-strict `assertEqual` receiving fresh objects/arrays (added `assertDeepEqual`), one was a wrong expectation in my own session test (a capped manager trims at save time); all fixed in the tests, no product code involved.

**Fresh-eyes review round (12 findings, triaged; 11 accepted, 1 refuted):** (1) HIGH — `loadSession()` replayed stored lines to the DOM but never refilled `this.transcript`, so the first message sent after a reload overwrote stored history with only the new lines — transcript refilled before replay; regression test added (restore → send → persist → session holds history + new line). (2) MEDIUM — IndexedDB `listFindings`/`listAnalyses` used `getAll(null, limit)` (oldest-first key order) so the sidebar would show the OLDEST records once the limit kicked in; both now walk their `createdAt`/`analyzedAt` indexes newest-first with a cursor; real-IDB test with a 25-finding dataset proves newest-within-limit. (3) MEDIUM — legacy migration deleted `3ptracer_ai` in a `finally` (an interrupted copy lost uncopied records forever despite the changelog claiming retry); copy is now idempotent (dedupe by `createdAt|title|detail` over all existing findings, missing-only copy) and deletion happens only after a fully successful pass. (4) MEDIUM — a migration failure flipped the already-open healthy IndexedDB connection into memory mode (fallback-defeating); open-failure and migration-failure are now separate catch blocks. (5) MEDIUM (partial) — refuted: the claimed `DataProcessor` serialization does not happen (the save path uses the pre-enhancement object; the spread copy is display-only). Accepted half: restored reports lost the CNAME mappings / Other Services / raw-DNS sections because `displayResults` got the record without a `dataProcessor`; `restoreLastAnalysis` now rehydrates the controller's DataProcessor from the stored Maps before rendering (a new analysis clears it via `clearInternalState`), restoring CNAME + grouping sections and exports; the raw-DNS zone section stays absent (the raw `mainDomainRecords` are not part of `processedData` and are not stored) and the changelog says so. (6) MEDIUM — the node test only exercised the memory backend; added real-IndexedDB browser tests (ordering beyond limit, trim/session pruning, concurrent writes). (7) LOW — the SRI pin added to the Plausible analytics script was undocumented and out of scope: documented under `[Unreleased] → Security` (hash computed from the served file, `ACAO: *` verified; analytics pauses silently if Plausible rotates the file — tool unaffected). (8) LOW — duplicate `### Added`/`### Changed` headings under `[Unreleased]` (one pair pre-existing, one added by this change): merged into single sections. (9) LOW — the sidebar status line HTML-escaped a value then assigned it to `textContent` (double-escaping, `&` → `&amp;`); raw string used. (10) LOW — the FAB floated over the open sidebar's bottom-right controls: hidden (`opacity: 0; pointer-events: none`) while `body.ai-sidebar-open`; verified by computed style + screenshot. (11) LOW — `ai_sessions` records for trimmed analyses accumulated forever: trim now deletes the session with its analysis (both backends). (12) LOW — read-modify-write race between `saveAiMessages` and `saveAiSummary` could lose one side's write: both serialize through a promise write-queue; concurrent-save test added.

**Verification:** 38/38 AI + 34/34 security suites pass headlessly (AI suite now includes real-IndexedDB backend tests — Chromium exposes IndexedDB on `file://`, confirmed by probe — plus the restore/send/persist regression and the WEBLLM_URL specifier regression); E2E reload-restore proves banner, report content, sidebar summary numbers, restored chat lines, stored summary re-display, findings viewer, and FAB hidden while open; the vendored WebLLM bundle was dynamically imported in Chromium and exposes `CreateMLCEngine`/`deleteModelAllInfoInCache`; screenshots verified in dark docked, light docked, and mobile drawer (theme-variable driven). `logs/` untouched per repo AGENTS.md (repo-specific rule overrides the shared session-log convention for this project).

**Notes / follow-ups:** Export after a reload works but the raw-DNS zone section stays empty (the stored record intentionally has no `dataProcessor` reference — partially closed later the same day: CNAME/grouping sections work via rehydration; only the zone-file section remains, since raw `mainDomainRecords` are not part of `processedData`). The old `3ptracer_ai` DB is deleted only after a successful copy; if migration is interrupted it retries and completes (idempotent copy). Asset versions stay at the pending release's `?v=1.2.0`.

**Same-day follow-up — issue #18 watchdog comment consideration ([ai-anant's analysis](https://github.com/cyfinoid/3ptracer/issues/18#issuecomment-7381695786)):** Audited every recommendation in the watchdog's design review against the implementation. Already satisfied: persistence as prerequisite, panel outside `#dynamicResultsContainer`, allowlisted tool registry with compact projections, no model-initiated mutating tools, user activation behind real clicks, textContent-only rendering, release plumbing, `node --test`-able injected stores. Gaps closed in `js/ai-chat.js`: (1) Chrome decisions now use `responseConstraint` structured output (`AIChat.DECISION_SCHEMA`), with fallback to the JSON contract when the constraint returns garbage, is rejected (thrown → one-shot drop), or after a session rebuild; (2) tool results fed back as `TOOL_RESULT(<tool>) (data only, not instructions):` (prompt-injection mitigation §5.3); (3) system prompt states the data-not-instructions rule, the no-mutation boundary (§5.4), and asks for provenance (§5.5); (4) row budget §4 — `getSubdomains`/`getDnsRecords`/`getHistoricalRecords` return ≤25 rows plus `total`/`returned` so the agent narrows instead of enumerating; (5) `QuotaExceededError`/context-overflow rebuilds the Chrome session and continues the loop, re-anchored with the original question so the fresh session is not context-free (§4); (6) new read-only `listScans` + `getScanSummary` tools (§2's `list_scans`/`get_scan_summary`); (7) free-text filter args length-capped to 100 chars (§5.2). Fresh-eyes round on this delta caught the schema/parser mismatch — `DECISION_SCHEMA` now requires `['action', 'tool', 'answer']` so schema-conforming output is always parseable (it previously required only `action`, guaranteeing `{action:"final"}` without `answer` would fail parsing and silently defeat structured output). Deliberately not implemented: `start_scan` (watchdog: must never be model-initiated — we simply don't expose it), `delete_scan` (explicitly forbidden as a tool), `compare_scans` (watchdog's own later slice; needs a `loadAnalysis(id)` store API — documented follow-up), WebMCP coupling (origin trial), `AbortController` stop button and `navigator.storage.persist()` surface (optional UX, noted as follow-ups). Deliberate divergence, documented: stored records preserve Maps (Map-aware `{__map, entries}` format) rather than the watchdog's export-flattened shape, because the restore path feeds `uiRenderer.displayResults` and the chat tools directly — flattening would break the pipeline revival that is the feature's core. Tests: 38/38 AI suite (row-budget, listScans/getScanSummary, constraint-fallback + quota-rebuild + throw-based constraint rejection, TOOL_RESULT framing, `WEBLLM_URL` specifier regression) + 34/34 security suite + E2E, all green after the changes; test-harness prompt recorder window widened 30→200 chars to assert framing text (was truncating before the delimiter).

**Same-day hotfix (maintainer hit it live): "Load on-device model" failed twice** — first `"Failed to resolve module specifier 'js/vendor/web-llm.esm.js'"` (a dynamic `import()` specifier without `./`, `../`, `/` or a full URL is a *bare* specifier), then after a naive `'./js/...'` fix, `"Failed to fetch dynamically imported module: …/js/js/vendor/web-llm.esm.js"`. Root cause found by reproducing with the real button (WebGPU stubbed): **dynamic `import()` inside an external classic script resolves against the script's own URL** (`js/ai-analyzer.js` → base `/js/`), not the document — so `./js/vendor/…` became `/js/js/vendor/…`. The mdfiles test page only worked because its specifier was relative to its own location. Final fix: `WEBLLM_URL` is now script-relative (`'./vendor/web-llm.esm.js'`) and `loadWebLLMModule()` imports `AIAnalyzer.resolveWebLLMUrl()`, which anchors on the `ai-analyzer.js` script element's `src` (document-base fallback) and returns an absolute URL — correct from any page at any depth, classic or module. Verified in Chromium: `resolveWebLLMUrl()` → `http://…/js/vendor/web-llm.esm.js`, the real vendored bundle imports with the expected exports (`CreateMLCEngine`, `deleteModelAllInfoInCache`), and the real "Load model" button proceeds past module loading (the remaining headless error is the WebGPU stub, not resolution). Regression test in `mdfiles/test_ai_features.html` asserts the resolved URL shape + HTTP fetchability; the Playwright verify script was itself updated to exercise `resolveWebLLMUrl()` (importing the raw specifier from page context gives the wrong base — the very trap this fixes). Tests inject `webllmLoader`, which is why no earlier test ever exercised the real URL. No public changelog entry: the downloadable-model feature is itself still in `[Unreleased]`, so this never shipped. **Cache busting applied after the maintainer hit stale-JS 404s in testing:** asset versions bumped to `?v=1.2.1` across `index.html`/`about.html` (15 + 2 references) and the SW cache to `3pt-cache-v1.2.1` — under cache-first with an unchanged `CACHE_NAME`, returning visitors and installed PWAs would keep serving the stale `ai-analyzer.js` indefinitely; verified all HTML references show the new version and the page loads cleanly.

---

**Same-day hotfix, part 3 — "The feature flag gating model execution was disabled" + the unanswerable ports question** — The maintainer asked the chat "which of the subdomains don't have port 80 enabled" and got Chrome's raw flag-gate error instead of an answer. Two gaps: (1) `collectSubdomains()` projected only name/ipCount/vendor/takeover — the Shodan `ports` data the UI shows was invisible to the agent, making the question unanswerable with any engine; the projection now includes `ports` (capped at 10, from `shodanInfo.ports`) and `scanNote` (`shodanInfo.reason` for notApplicable entries, e.g. "Internal IP") so "not scanned" is distinguishable from "closed". (2) The Chrome Prompt API can report `availability() === 'available'` while execution is flag-gated (`create()`/`prompt()` throws "The feature flag gating model execution was disabled"); `ask()`'s fallback to the downloadable model only fired when the WebLLM engine was already loaded — never true after a page reload even though the weights sit in the browser cache. The fallback chain is now: already-loaded WebLLM → re-init WebLLM from cached weights (fast, no re-download) with progress surfaced through `onStatus` → if that fails, rethrow with actionable guidance via `explainEngineError()` (names `chrome://flags/#prompt-api-for-gemini-nano` + Optimization Guide On Device + the sidebar's Load-model button). Flag-gating errors (`isEngineGatingError()`) also skip the structured-output constraint retry in `runAgentLoop` — a disabled engine is not a schema problem, so the engine fallback fires on the first attempt (regression-tested: exactly 1 Chrome attempt). Tests: cached-weight fallback answers after a reload simulation, no-fallback guidance enrichment (names the flag + Load model, preserves the original message), ports projection incl. internal-IP `scanNote` + row-budget interaction; 41/41 AI suite + 34/34 security + E2E green.

## 2026-12-03 — Issue #17 follow-ups + findings-wipe fix (PR #19 parity)

**Summary:** Closed the gaps between our #17 implementation and PR #19 (the watchdog's overlapping PR): DKIM revoked/malformed/unparseable keys, `t=y` testing mode, unknown `k=` types, SHA-1 DS digest types, and a new SSHFP weak-crypto check — plus a significant pre-existing bug both efforts surfaced: `performSecurityAnalysis()` *assigned* detector results to `dnsIssues`/`emailIssues`, wiping every finding pushed earlier in the run.

**Why:** The maintainer asked to compare our committed #17 work against the ai-anant comment and PR #19 and implement the PR's "Not in this PR (same theme, follow-ups)" section. Gap analysis: our version already covered RSA sizes, ed25519, SHA-1 `h=`, DNSSEC algorithms and SSHFP was absent; the PR uniquely covered revoked/malformed/unparseable `p=`, `t=y`, unknown `k=`, and found the append-vs-assign bug. The bug was confirmed in our tree — and larger than the PR reported: the same pattern on the `dnsIssues` line also wiped DNSSEC and dangling-NS findings (pre-existing since those features landed).

**What changed:**
- `js/analysis-controller.js`: the two detector assignments are now `push(...)` appends (restores DNSSEC/SPF-chain/MTA-STS/DKIM findings in full mode); `auditDKIMKeyStrength()` maps the new key-strength levels to issues; DS digest findings wired as "Weak DNSSEC Digest" (medium); new SSHFP check wired as "Weak SSHFP Cryptography" (medium) with `securityResults.sshfp`.
- `js/dns-analyzer.js`: `parseDKIMRecord()` accepts empty `p=` (revoked, RFC 6376 §3.6.1) and missing `p=` (malformed); flags (`t=`) are extracted before the strength assessment and feed `keyStrength.testingMode`; `analyzeDKIMKeyStrength()` returns `revoked`/`malformed`/`undecodable`/`unknown-keytype` levels; `assessDNSSECAlgorithms()` now also assesses DS digest types (SHA-1 = deprecated per RFC 4509); new `checkSSHFP()` / `parseSSHFPRecord()` (DSA algorithm or SHA-1 fingerprint = weak, RFC 4255/6594).
- `mdfiles/test_security_fixes.html`: +5 tests (revoked/malformed/t=y/unknown-k findings, SHA-1 DS digest, SSHFP parse + weak detection, and a full-mode `performSecurityAnalysis` integration test proving the append fix). Updated expectations: empty `p=` → revoked, undecodable → flagged.

**How / commands run:**
```sh
python3 /tmp/opencode/web/run_tests.py      # 23/23 (security suite incl. new tests)
python3 /tmp/opencode/web/run_ai_tests.py   # 23/23 (AI suite, unchanged)
python3 /tmp/opencode/web/syntax_check.py   # all js parse + instantiate
git diff --check; aidc-scan
```

**Errors encountered & resolution:** (1) `t=y` was never detected because `info.flags` is extracted *after* the strength assessment in `parseDKIMRecord` — moved flags extraction above the `p=` block (test caught it). (2) The new unknown-`k=` branch changed the hostile-`k=` test expectation from `strong` to `unknown-keytype` (arguably better: hostile key types now surface as low findings instead of silent passes) — test updated.

**Verification:** 28/28 + 23/23 browser tests pass headlessly; integration test proves detector findings coexist with early-pushed findings (would fail if the assignment were restored); TLSA documented as not judgeable from DNS-only data (needs the certificate); NSEC3PARAM excluded — it carries no weak-crypto signal (presence/iteration counts are operational, not cryptographic). `logs/` untouched.

**TLSA weak-hash follow-up (same day, maintainer suggestion "crt.sh data would help?"):** Verified live before implementing: crt.sh JSON endpoint is CORS-open (`ACAO: *`), but its certificate-download endpoint (`crt.sh/?d=<id>`) sends **no CORS headers** — cert bytes cannot be fetched in-browser, so certificate signature-hash/key-size judgment remains impossible client-side. However, the already-integrated Cert Spotter issuances API (CORS `ACAO: *` verified, no API key) publishes `pubkey_sha256`/`cert_sha256`/`tbs_sha256` per certificate — enabling **positive TLSA pin matching without any cert bytes**: live proof captured for wisser.se (`_25._tcp.mox.wisser.se` pin `80a53afc…` matched exactly to a Cert Spotter issuance, along with the second pin `8a08502f…`). Implemented as `verifyTLSAPins()` in `js/dns-analyzer.js` (per-host queries with dedupe/caching, verdicts: ok / revoked / unmatched / unverifiable / unsupported / unavailable — never guesses), mapped to findings in `performSecurityAnalysis()` (Revoked + Pin Mismatch = medium; an `expired` verdict exists as a defensive branch since the API normally lists only unexpired issuances), summary line in the DANE card, `securityResults.tlsaVerification` stored. Fixtures in the test suite mirror the live API response shapes captured today.

**TLSA fresh-eyes review outcomes (all fixed):** (1) HIGH — first-match `.find()` misattributed certificates when one key spans multiple issuances (live-verified: wisser.se's own pins each match two issuances from key-reuse renewals; a revoked old issuance would have produced a false finding despite a live renewal) — all matches are now evaluated, newest live match wins. (2) HIGH — the `expired` headline claim didn't match the API (it lists only unexpired issuances); docs reworded and the verdict demoted to a documented defensive branch. (3) MEDIUM — pin queries used `include_subdomains=true` (burns the 10/hour full-domain budget); now single-hostname budget. (4) MEDIUM — CT listing truncation could surface as a false "DANE Pin Mismatch"; `after`-cursor pagination (3 pages) added and truncation downgrades to unverifiable. (5) MEDIUM — the pre-existing grouped-issue title sink rendered `description` unescaped, newly reachable via DNS-sourced hostnames in pin findings; `escapeHtml` added. (6) LOW — invalid usage/selector values and malformed hash lengths now map to `unsupported` instead of being hash-matched. (7) LOW — renderer distinguishes "lookup failed" from "0/N matched"; API_SOURCES field list corrected. (8) LOW — added tests: key-reuse renewal, CT failure → unavailable, pagination beyond page 1, malformed hash, renderer summary + hostile-host escape, grouped-title escape.

**Notes / follow-ups:** PR #19 remains open upstream — our branch now supersedes its scope (its unique items + its follow-ups are implemented here); closing it in favor of this branch is the maintainer's call. The PR's assign-vs-append fix matches ours exactly.

---

## 2026-12-03 — Issues #16 and #17: DNSSEC meta-record filtering, MX-host DANE, crypto strength

**Summary:** Fix the two false results reported in issue #16 (spurious CAA warning and spurious "DANE not configured" for `wisser.se`) and add the weak-cryptography heads-up requested in issue #17 (DKIM key size / hash algorithm, DNSSEC signing algorithms).

**Why:** Both #16 reports were reproduced against live DNS. (1) `queryDNSServer` always sets the DNSSEC OK bit (`do=true`), so `wisser.se`'s three CAA records came back with an RRSIG attached; the raw Answer arrays were stored unfiltered and `detectDNSSecurityIssues` counted 4 > 3 → "Excessive CAA entries". The same pollution affected MX/NS/SOA/TXT on every DNSSEC-signed domain. (2) `checkDANETLSA` probed only `_25._tcp.<apex>` (NXDOMAIN for wisser.se), while RFC 7672 publishes SMTP DANE at `_25._tcp.<mx-host>` — `mox.wisser.se` carries 3 TLSA records, which internet.nl correctly reports. #17 had no crypto-strength checks at all; the DKIM `p=` key was only truncated for display.

**What changed:**
- `js/dns-analyzer.js`:
  - New `isDNSSECMetaRecordType` / `stripDNSSECMetaRecords` helpers; all three `queryDNS` return paths now strip RRSIG (46), NSEC (47), NSEC3 (50), NSEC3PARAM (51) — the single choke point fixes every downstream consumer.
  - `checkDANETLSA(domain, mxHosts)` probes `_25._tcp.<mx>` per unique MX host (deduped, MX probes capped at 7) with the apex always kept as the final fallback probe; records carry `host` and a per-host `service` label; result gains `mxHostsChecked`.
  - `parseDKIMRecord` strips DoH quote presentation (long keys arrive as multiple quoted TXT chunks), extracts the `h=` tag, and attaches a `keyStrength` assessment.
  - New pure helpers: `analyzeDKIMKeyStrength` (ed25519 = strong; RSA <1024 = insufficient per RFC 8301; 1024–2047 = moderate; ≥2048 = strong; SHA-1 `h=` concerns), `getRSAPublicKeyModulusBits` / `getLongestDERInteger` / `findLongestDERIntegerInRange` (minimal DER TLV walker; modulus = longest INTEGER in SPKI or PKCS#1), `assessDNSSECAlgorithms` (RFC 8624: alg 1 critical; 3/5/6/7 deprecated), hooked into `checkDNSSEC` as `algorithmAssessment`.
- `js/service-detection-engine.js`: CAA excess check now counts only CAA-typed records (type 257) — defensive guard on top of the query-layer filter.
- `js/analysis-controller.js`: new `extractMXHosts` (priority-digit + dot validation filters RRSIG residue) feeds `checkDANETLSA`; new `auditDKIMKeyStrength` turns DKIM findings into `emailIssues` in both full mode (`parsedInfo.keyStrength`) and quick-email mode (`keyStrength` attached in the selector loop); weak DNSSEC algorithms push a `dnsIssues` entry (high for critical, medium otherwise).
- `js/ui-renderer.js`: DANE card lists probed SMTP DANE hosts; quick-email DKIM selector card shows a color-coded key-strength badge (`var(--accent-green/yellow/red)`).
- `index.html` / `about.html`: cache-bust `?v=1.1.3` → `?v=1.1.4` (12 + 2 references). No new JS files → no deploy.yml change.
- `CHANGELOG.md`: entries under `[Unreleased]`.
- `mdfiles/test_security_fixes.html` (gitignored, local-only per repo convention): browser test runner, no Node required — mocks `window.fetch` for DoH and covers RRSIG filtering, CAA issue logic, MX extraction, MX-host DANE (positive + negative), RSA bit-length against real openssl-generated 2048/1024/512-bit SPKI keys, ed25519, SHA-1 `h=` variants, quoted/split-key parsing, DNSSEC algorithm assessment (unit + `checkDNSSEC` integration), and `auditDKIMKeyStrength` issue generation for both record shapes.

**How / commands run:**
```sh
# Root-cause verification against live DNS (headless Chromium + Python Playwright, no Node):
#   DoH queries confirmed: wisser.se CAA = 3 records + 1 RRSIG (do=true);
#   MX mox.wisser.se; _25._tcp.wisser.se = NXDOMAIN; _25._tcp.mox.wisser.se = 3 TLSA
# Issue scraping: headless Chromium rendered the three GitHub issue pages

# Browser tests (no Node dependency): mdfiles/test_security_fixes.html
#   executed headlessly via Playwright; also loaded all js/ files into a blank
#   page to catch syntax errors, then instantiated DNSAnalyzer/ServiceDetectionEngine
python3 /tmp/opencode/web/run_tests.py     # 14/14 pass
python3 /tmp/opencode/web/syntax_check.py  # all js files parse + instantiate

grep -rn "?v=1\.1\." --include="*.html" . | grep -v "1.1.4"   # no stale versions
git diff --check
aidc-scan
```

**Errors encountered & resolution:** (1) Test run caught wrong field indices in `assessDNSSECAlgorithms` — DNSKEY algorithm is field `[2]` and DS algorithm field `[1]`; the bug silently read the DS digest-type as an algorithm (fixtures exposed it: `algorithms` contained `2`). Fixed to match the existing `parseDNSKEYAlgorithm`/`parseDSAlgorithm`. (2) DoH wraps TXT chunks in quotes and splits long DKIM keys across chunks — without quote-stripping `atob` fails and every large real-world key would report `unknown`; fixed in `parseDKIMRecord` with a regression test. (3) Node is absent from the environment and the maintainer prefers no Node dependency — tests were written as a browser page and executed via Playwright instead.

**Verification:** 18/18 browser tests pass headlessly; all modified JS files load and instantiate in Chromium; no stale cache-bust versions. Both #16 root causes were verified against live `wisser.se` DNS before fixing and the DANE fix matches internet.nl's verdict. Dark/light safety for new UI relies on CSS variables already defined in `css/style.css` (`--accent-red/yellow/green`); visual pass pending in the next manual browser session. `logs/` untouched.

**Fresh-eyes review outcomes (all fixed):** (1) CRITICAL — DKIM `k=` tag (DNS-sourced) reached the new selector-badge HTML unescaped; the tag is now sanitized to `[a-z0-9_-]` in `analyzeDKIMKeyStrength` and the badge labels are `escapeHtml`-ed in the renderer. (2) MAJOR — quick-email mode audited overlapping selector lists twice, duplicating issues; `auditDKIMKeyStrength` now dedupes per selector across calls via a set on `securityResults`. (3) MINOR — with >7 MX hosts the apex fallback fell outside the probe cap; the cap now applies to MX hosts only and the apex is always probed last. (4) MINOR — the DER TLV walker had unbounded recursion (RangeError on crafted ~10k-nesting keys); recursion depth is capped at 16. Pre-existing scan findings left as-is: the maintainer explicitly accepted the Plausible analytics script without an SRI attribute (decision recorded 2026-12-03); the `insertAdjacentHTML` warning at `js/ui-renderer.js:2522` is a pattern-level finding — every interpolated field is already `escapeHtml`-ed, so it is treated as a false positive pending a possible DOM-API rewrite.

**Notes / follow-ups:** v1.2.0 scope (issue #15) is planned in `PLAN-issues-15-16-17.md`: deterministic Exposure Summary first (guarded by `!isProgressive`), then opt-in WebLLM/Chrome-Summarizer on-device summary; `sw.js` needs a model-host bypass plus the pre-existing `STATIC_ASSETS`/`CACHE_NAME` fixes at that time. The CAA threshold (>3) itself is unchanged — only the counting is now correct; revisit the threshold separately if desired.

---

## 2026-12-03 — Issues #15 + #18: On-device AI assistant and chat with tools

**Summary:** New optional "AI Assistant" section after every analysis: a deterministic exposure summary (no AI), an opt-in AI-generated summary, and a chat agent that can query the analysis and perform budgeted DNS lookups. Engines: Chrome built-in AI (Summarizer/Prompt API) first; for other browsers a button downloads a ~210 MB SmolLM2 model that runs in WebGPU/WASM (WebLLM). Nothing about the analysis ever leaves the device.

**Why:** Issue #15 (maintainer: start with Chrome built-in LLM; keep downloads tiny) and issue #18 (chat mode where the agent can act via JS functions and persist results to a database). Maintainer decisions for v1.2.0: 210 MB default model (bigger options later), vendored runtime loaded only on demand, chat may trigger DNS lookups, findings go to a dedicated IndexedDB table.

**What changed:**
- `js/ai-analyzer.js` (new): `detectEngines()` (Summarizer/Prompt API availability + WebGPU probe), Chrome Summarizer/Prompt adapters (streaming, download-progress via `monitor`), WebLLM adapter with **lazy dynamic import** of the vendored bundle and a two-entry model catalog (360M default, 1B optional later), pure `buildDeterministicSummary()` / `buildDigest()`, and button handlers that write only via `textContent`.
- `js/vendor/web-llm.esm.js` (new, 5.7 MB): vendored self-contained WebLLM ESM build (jsDelivr `@mlc-ai/web-llm@0.2.79/lib/index.js`, zero relative imports; SRI posture preserved — local file, no CDN `import()`). Lazy-loaded; NOT precached by the service worker.
- `js/ai-chat.js` (new): `AIFindingsStore` — dedicated IndexedDB table `ai_findings` (db `3ptracer_ai`, memory fallback), separate from DNS history per maintainer decision. `AIChat` — whitelisted tool registry (8 data queries + `lookupDNS` with a 10-per-analysis budget through the existing DoH path + `storeFinding`/`listFindings`), JSON tool-call protocol, max 5 iterations, unknown tools rejected, reduced tool set for small WebLLM models, all chat rendering via DOM/`textContent`.
- `js/ui-renderer.js`: `displayResults` renders the "AI Assistant (On-Device)" collapsible section **guarded by `!isProgressive`** (progressive re-renders per batch); section shows the deterministic summary plus Generate-summary / Load-model buttons and the chat panel.
- `js/analysis-controller.js`: after both `displayResults` call sites, hands `processedData`/`securityResults`/findings to `window.aiAnalyzer.setContext()` and `window.aiChat.setContext()` (which resets the per-analysis DNS budget). The analysis pipeline itself makes zero AI calls.
- `index.html` / `about.html`: +2 script tags; cache-bust bump to `?v=1.2.0`; privacy section documents the opt-in on-device AI and its one-time downloads.
- `sw.js`: fixed `CACHE_NAME` stuck at `v1.0.3` → `v1.2.0`; added the previously missing `/js/common.js` and the new AI modules to `STATIC_ASSETS`; new `AI_MODEL_HOSTS` bypass (huggingface, jsDelivr, esm.run, pypi.mlc.ai, storage.googleapis.com) so `cacheFirst()` never captures multi-hundred-MB weight downloads; vendor bundle intentionally not precached.
- `.github/workflows/deploy.yml`: copy + verification list for the 2 new modules and the vendor file; JS count echo updated (13 + lazy vendor).
- `API_SOURCES.md`: new "On-Device AI" section (no external API calls; one-time user-initiated downloads documented).
- `AGENTS.md`: "Files Currently in Use" list updated to 13 JS files + vendored runtime.
- `CHANGELOG.md`: `[Unreleased]` Added/Changed entries.

**How / commands run:**
```sh
# Vendor the WebLLM runtime (self-contained ESM, 0 relative imports verified)
curl -sL -o js/vendor/web-llm.esm.js https://cdn.jsdelivr.net/npm/@mlc-ai/web-llm@0.2.79/lib/index.js

# Browser tests (no Node): mdfiles/test_ai_features.html with fake engines
#   executed headlessly via Playwright alongside test_security_fixes.html
python3 /tmp/opencode/web/run_tests.py           # 18/18 (existing suite)
python3 /tmp/opencode/web/run_ai_tests.py        # AI suite
python3 /tmp/opencode/web/syntax_check.py        # all js files parse + instantiate

grep -rn "?v=1\.1\." --include="*.html" . | grep -v 1.2.0   # no stale versions
git diff --check
aidc-scan
```

**Errors encountered & resolution:** Fresh-eyes review found two CRITICAL bugs, both fixed with regression tests: (1) the AI section rendered before `setContext`, so the panel showed the *previous* analysis's numbers (context handoff now happens before `displayResults` in both analysis modes); (2) the summary-output visibility hook targeted a detached node (section content round-trips through a temp container), so the generated summary never became visible — the handler now toggles `display` itself. The review also caught pipeline-shape mismatches (services Map values are entry objects, sovereignty lives at `statistics.uniqueCountries`, subdomains use `ipAddresses`/`primaryService`), a chat system prompt silently dropped on session reuse, a missing engine-ladder runtime fallback, missing `raw.githubusercontent.com` in the SW model-host bypass, and test fixtures that encoded shapes the pipeline never produces — all fixed; fixtures rebuilt from `data-processor.js` shapes with a stale-context regression test.

**Verification:** AI test suite 23/23 and security suite 23/23 pass headlessly; all modified JS files load and instantiate in Chromium; no stale cache-bust versions. Analysis output unchanged with AI modules loaded (engines only run on button click). Real-engine verification (Chrome built-in AI + actual WebGPU model download) requires a capable desktop Chrome — see "Manual verification" below. `logs/` untouched.

**Fresh-eyes review outcomes (all fixed):** (1) CRITICAL — stale context render ordering (above). (2) CRITICAL — invisible summary output (above). (3-5) MAJOR — summary/chat tool collectors misread pipeline shapes; now mirror data-processor + ui-renderer vendor grouping (`getVendorFromService`). (6) MAJOR — chat system prompt silently dropped when a prompt session already existed; sessions recreated on system-prompt mismatch. (7) MAJOR — engine ladder had no runtime fallback: summary tries the next engine on failure, chat falls back to an already-loaded WebLLM model when Chrome fails mid-loop. (8) MAJOR — `AI_MODEL_HOSTS` missed `raw.githubusercontent.com` (WebLLM model libraries) and HF LFS redirect hosts; added. (9) MINOR — fixtures rebuilt from real shapes + controller-order regression test. (10-15) MINOR — "deletable" claim now backed by a real Delete-cached-model button; budget label ordering fixed by (1); `downloading` availability state handled; changelog wording corrected; IndexedDB test asserts the real-DB path when available; download progress reaches 100%.

**Notes / follow-ups:** Model picker UI for the 1B model is deferred (catalog already carries it). WebLLM chat uses a reduced tool set — 360M-class models are unreliable at multi-step tool calling; the UI copy states this. Chrome Prompt API web floor (~148) should be re-verified against current Chrome docs before release. Manual verification steps: (1) Chrome with built-in AI enabled: run analysis → Generate summary → streamed key points; (2) Firefox: Load model button downloads SmolLM2 → summary + basic chat; (3) offline after model cached: summary still works; (4) analysis results identical with AI section removed (compare exports).

---


## 2026-10-15 — Case-insensitive subdomain discovery

**Summary:** Normalize the requested domain and provider-returned names before filtering subdomain candidates across crt.sh, SSLMate, HackerTarget, and THC.

**Why:** The reported `Synottic.com` scan received 31 crt.sh entries but detected no subdomains. Matching used case-sensitive suffix comparisons before the discovery queue's existing lowercase normalization. The live crt.sh response contained nine distinct subdomains plus repeated certificates and apex-domain entries, not 31 unique hosts.

**What changed:**
- `js/dns-analyzer.js`: Trim and lowercase inputs and candidate names before existing boundary-aware suffix comparisons, wildcard collection, and queue insertion. Keep source attribution and deduplication intact.
- `dns-discovery.test.cjs`: Dependency-free Node tests with mocked network responses, including a representative 31-entry fixture using the nine names seen in the live response. Cover mixed-case inputs and results, duplicates, apex exclusion, unrelated-domain rejection, wildcard handling, HTTP failures, CORS retry, and queue processing with source preservation.
- `CHANGELOG.md`: Add the public-facing fix under Unreleased. No release/version bump or deployment file changes.

**How / commands run:**
```sh
# No Node executable was available, so use an isolated temporary runtime (no project dependency).
curl -fsSLo /tmp/opencode/node.tar.xz https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-arm64.tar.xz && tar -xJf /tmp/opencode/node.tar.xz -C /tmp/opencode
git show HEAD:js/dns-analyzer.js > /tmp/opencode/dns-analyzer-before.js
DNS_ANALYZER_PATH=/tmp/opencode/dns-analyzer-before.js /tmp/opencode/node-v22.14.0-linux-arm64/bin/node --test dns-discovery.test.cjs
# Baseline: 8 failed, 4 passed; mixed-case scan returned zero hosts.
/tmp/opencode/node-v22.14.0-linux-arm64/bin/node --test --experimental-test-coverage dns-discovery.test.cjs
# Fixed: 12 passed. All modified production lines exercised; whole analyzer line coverage 20.53%.
/tmp/opencode/node-v22.14.0-linux-arm64/bin/node --check js/dns-analyzer.js
/tmp/opencode/node-v22.14.0-linux-arm64/bin/node --check dns-discovery.test.cjs
git diff --check
aidc-scan
```

**Errors encountered & resolution:** Initial `node --version` failed because Node was not installed. Downloaded a temporary runtime outside the repository. Baseline test failures are intentional regression proof, not failures of the fix. The first whitespace check flagged existing trailing whitespace on the analyzer's final line after adding its missing newline; removed that whitespace and reran the check.

**Verification:** Twelve hermetic tests pass; changed lines are covered. Syntax and whitespace checks and security scan pass. Network inspection used `https://crt.sh/?q=%25.synottic.com&output=json`; tests do not depend on that service being available. No browser end-to-end scan or live DNS validation was performed; certificate discovery alone does not establish that a host currently resolves.

**Notes / follow-ups:** Browser-only runtime architecture is unchanged. Existing user changes were preserved. No session log was added because the repository explicitly prohibits touching `logs/`; this entry provides the session audit instead. No lint configuration or lint tool is present; Node syntax checks and the security scanner were used. Run tests on other machines with `node --test --experimental-test-coverage dns-discovery.test.cjs` (Node 22+).

---

## YYYY-MM-DD — <short title>

**Summary:** One or two sentences on what changed and the user-facing effect.

**Why:** The problem, request, or constraint that prompted this. Link the issue
/ ticket / discussion if there is one.

**What changed:**
- File-by-file or component-by-component list of the edits.

**How / commands run:**
```
# exact commands executed, with the relevant output
```

**Errors encountered & resolution:** Anything that went wrong and how it was
fixed (or why it was left as-is).

**Verification:** How the change was proven to work — tests run, scanners,
manual checks, screenshots.

**Notes / follow-ups:** Design choices, trade-offs, and anything deferred.
