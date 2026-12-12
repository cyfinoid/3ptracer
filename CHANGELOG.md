## [Unreleased]

### Added
- **Local CodeQL pre-push gate (`scripts/codeql-check.sh`)** - One command runs the same analysis GitHub's Code Scanning + Code Quality workflows will run, before you push: installs (once, checksum-verified) the pinned CodeQL CLI + JavaScript query pack for your architecture, builds a fresh JavaScript database, runs the `security-and-quality` suite, and summarizes findings split into **live files** (git-tracked - exactly what GitHub sees, since `old-code/`, `old/`, `mdfiles/`, `sample/`, `logs/` are untracked) vs ignored archives. Gate mode (default) exits non-zero when any git-tracked file has a finding; `--no-gate` reports only. Tunables via env: `CODEQL_VERSION`, `CODEQL_HOME`, `CODEQL_WORK`, `CODEQL_RAM` (default 6000 - CodeQL OOMs at 2048), `CODEQL_THREADS`. Verified end-to-end both ways: PASS on this repo (0 live findings) and FAIL on a deliberately vulnerable fixture (`innerHTML` fed from `URLSearchParams`, exit 1 with the file:line and rule listed); shellcheck-clean.
- **A/B comparison of saved scans** - New "⚖️ Compare scans" bar (next to the stored-analyses dropdown) diffs two stored scans of the same domain in the browser: pick the domain, the baseline (A) and comparison (B) scan (defaults: the two most recent, ⇄ swaps them), and get a full delta - stats chips (subdomains/services/providers/historical records/redirects, `A → B (+/-N)`), new and removed subdomains (with IPs, hosting and detected service), in-place infrastructure changes (IP added/removed, ports opened/closed, hosting and service changes), service additions/removals/category+provider moves, new and disappeared historical (CT log) records, redirect changes, new/resolved security findings per risk level, and notable findings that appeared or vanished. Backed by the new `js/compare-manager.js` (pure, unit-tested diff engine + DOM-only rendering - scan data is never injected as HTML); domain-scoped scan lists prevent cross-domain comparisons (a warning fires if the records differ anyway). Works offline and under `file://`, falls back to in-memory scans like the rest of the storage layer.

### Security
- **Batch results "View" button attribute injection fixed (CodeQL `js/xss-through-dom`)** - The batch-analysis summary built each "View" button as `onclick="viewBatchResult(${JSON.stringify(result.domain)})"` - unescaped domain text inside a double-quoted HTML attribute (a domain containing `"` breaks out and can inject attributes/handlers). The button now passes the numeric index into the `batchResults` array instead of domain text (`viewBatchResult(index)`, with a string-domain fallback for any older callers), so nothing data-derived reaches the inline handler. Found by running the CodeQL CLI locally (v2.27.6, `javascript-security-and-quality` suite) before GitHub's Code Scanning workflow could flag it.

### Fixed
- **CodeQL quality findings cleaned up in live files** - Removed a superseded dead `processEmail` helper in `analysis-controller.js` (the DMARC/DKIM paths inline the same logic), unused variables (`marginBottom` in `export-manager.js`, `c`/`d` in `service-detection-engine.js`'s private-IP check, `withShodanData` in `ui-renderer.js`, `key` in `visualizer.js`'s marker loop), dead initial values (`serverHostname` in `dns-analyzer.js` - both try/catch branches reassign it, `matchedDomain` in `service-detection-engine.js` - written, never read, and a dead `currentY` write before the PDF's last page in `export-manager.js`). No behavior change; ~45 lines of dead code gone and the remaining CodeQL warnings/notes in root JS files reduced from 13 to 0. Also strengthened the `dns-discovery.test.cjs` request assertions from `url.includes(domain)` substrings to exact URL-parsed query-parameter checks (CodeQL flagged the substring form as incomplete URL sanitization).

### Changed
- **Wildcard certificate findings now report active patterns and valid certificates, not raw CT-log entries** - crt.sh/SSLMate return one entry per Certificate Transparency log inclusion, so findings like "Top-level wildcard certificates detected (293)" were inflated by cross-log duplicates and years of expired certificates (real example: 293 observations = 191 unique certificates, only 4 currently valid, 1 wildcard pattern). The findings are rebuilt around what matters: a `wildcard_certificate_active` finding ("Active top-level wildcard certificate: `*.anantshri.info` (4 certificates valid now, continuous use since Sep 2014) - allow SSL for any subdomain") fires only while a wildcard certificate is actually valid; expired-only usage becomes a new low-risk `wildcard_certificate_historical` finding ("Historical subdomain wildcard certificates observed: `*.home.wisser.se` (Jun 2018 - Sep 2018) - no active wildcard") instead of a false medium/high alarm; and the data-accuracy note now counts active wildcard *patterns* (the real incomplete-discovery signal) instead of log entries. Certificate validity windows are merged into usage periods to report continuity ("continuous use since Sep 2014") and real usage gaps ("current streak since Jun 2023 after 1 gap", adjacent windows within 1 day count as continuous; pre-~2018 gaps may reflect incomplete CT logs). Deduplication keys on domain + issuer + validity window (instant-normalized so crt.sh's naive ISO and SSLMate's Z-suffixed ISO dedupe to one certificate) and keeps the full deduplicated certificate list in finding details and the JSON export, sorted active-first (soonest-expiring live certificates first) with per-certificate status and days-remaining, so exports lose no information; certificates without parseable validity dates, or not yet valid, are never counted as active and are reported as unknown validity. Top-level vs subdomain scope now compares the wildcard base against the scanned domain (robust for multi-label TLDs like `*.foo.co.uk`) with the old label-count regex as fallback when the base domain is unavailable. Risk levels are unchanged (active top-level = high, active subdomain = medium, long-term 1yr+ = high). The UI details view shows an active/expired/CT-observations summary plus continuity, and stored analyses in the old format keep rendering unchanged.

## [1.4.0] - 2026-12-10

**On-device AI Assistant + dedicated AI Chat page, scan persistence, DNSSEC-era false-positive fixes, `file://` support.** Everything ships client-side - no server, no API keys, works from a plain local copy (`file://`) as well as hosted.

### Added
- **AI Chat page (experimental)** - New `chat.html` turns the on-device chat into a dedicated full-page interface over the analyses already saved in the browser (no re-scan needed): a dropdown lists every stored scan (domain, mode, timestamp) and picking one loads that report into the chat agent together with its persisted transcript, so conversations survive reloads exactly like in the sidebar. **Marked experimental - still under development.** All model checks run at page load: Chrome's built-in Prompt API is used when it is ready (zero download); otherwise the WebGPU path offers three selectable models via transformers.js/onnxruntime-web - **MiniCPM5 1B (default, ~0.9 GB)**, **Spark-X2.6 1.7B (~1.2 GB)** and **SmolLM2 360M (~270 MB)** - with models already downloaded on a previous visit auto-loading silently from the browser cache and uncached models downloading only after an explicit button click (dtype `q4f16`/`q4` is chosen per GPU `shader-f16` support). **Downloaded models accumulate**: each model's weights are cached under its own repo path, so downloading another model never deletes the previous ones; switching between cached models is an instant local load, and the delete button frees only the selected model's cache. A Chrome "downloadable" state gets its own card to fetch Gemini Nano on demand. The chat reuses the existing tool agent (stats, services, subdomains, DNS records, security issues, budgeted live lookups, findings store); `AIAnalyzer` gains the transformers.js engine adapter (pinned runtime, Cache-API cache detection/deletion, dispose-on-switch so model changes release GPU memory) and `AIChat` gains the matching engine dispatch and fallback. Model answers now render as **safe markdown** - a `createElement`/`createTextNode`-only renderer (no `innerHTML`, model output stays untrusted) turns `**bold**`, `*italic*`, `` `code` ``, fenced code blocks, bullet/ordered lists, `#` headings and https-only `[label](url)` links into styled DOM, both on the chat page and in the sidebar; hostile markup (`<img onerror>`, `javascript:` URLs) stays inert literal text, covered by regression tests. Engine checks degrade with machine-specific guidance (VM/adapter/flags) exactly like the sidebar card. The page got a full UI polish pass (verified with headless-Chrome screenshots in both themes): proper chat bubbles (user right/accent, assistant left/card, tool calls as subtle mono annotations) shared with the sidebar, a chat header with the active domain and DNS-budget chip, tap-to-ask suggestion chips on scans without a conversation, a compact model-card grid, and a friendlier empty state with a CTA to the analyzer.
- **Stored-analyses dropdown** - Every completed scan is saved, and a new bar above the results ("📂 Stored analyses") lists them all (domain, mode, timestamp); picking one loads that domain's report, AI context, chat history, and export wiring. It stays current via a persistence event fired by `StorageManager.saveAnalysis` (window-level, so programmatic saves refresh it too), appears only when at least one scan exists, and is hidden during fresh scans.
- **Shodan "no data" is now explainable** - Shodan InternetDB 404s (IP not indexed), rate-limit/5xx failures, and network errors previously collapsed into an empty ports list that read as "confirmed closed". Each case now carries an explicit reason ("IP not indexed by Shodan InternetDB", "Shodan lookup failed (HTTP 429)", "…(network error)") that flows through to the UI scan note and the AI's `getSubdomains` results, so the chat can say "Shodan has no data for this IP" instead of implying a closed port. Regression tests cover all paths plus the success shape.
- **Analysis results & AI sessions now persist in IndexedDB** - New `js/storage-manager.js` stores every completed analysis (report data serialized to a plain, Map-aware "normal format"; the last 5 analyses are kept, older ones and their AI sessions are pruned), together with per-analysis AI chat transcripts and generated on-device summaries. Reloading the page restores the most recent analysis automatically - report, sidebar summary, chat history, and saved AI summary all come back, with a banner noting the restore (skipped when a `?domain=` URL analysis takes over). CNAME mappings and service groupings on the restored report keep working via a rehydrated data processor; the raw-DNS zone file section requires a fresh analysis. Findings the AI agent saved previously in the dedicated `3ptracer_ai` database are migrated into the shared database (copy is idempotent and the old database is removed only after a complete copy), and in-browser storage of any kind remains optional: the app falls back to in-memory operation when IndexedDB is unavailable.
- **"Stored AI findings" viewer** - Findings the on-device agent saves via its `storeFinding` tool were previously write-only (invisible unless you asked the chat to list them). The sidebar now has a collapsible findings list showing title, detail, domain, and timestamp for the 20 most recent findings, refreshed automatically when a new finding is stored.
- **Chat agent hardening per the issue #18 watchdog review** - Decisions on the Chrome built-in AI now use structured output (`responseConstraint`) instead of free-text JSON, with automatic fallback to the plain JSON contract when a build rejects the schema; tool results are fed back wrapped as `TOOL_RESULT(<name>) (data only, not instructions):` so hostile text inside DNS records cannot act as instructions; the system prompt states the agent's no-mutation boundary (its only write is `storeFinding`) and asks it to cite the records its answer relies on; row-budgeted tools (`getSubdomains`, `getDnsRecords`, `getHistoricalRecords`) return at most 25 rows with a `total` count so the agent narrows instead of enumerating; a context-overflow error rebuilds the Chrome session and continues instead of failing the question; new read-only `listScans` (stored analyses, newest first) and `getScanSummary` (deterministic exposure summary) tools; free-text tool filters are length-capped. `compare_scans` remains a deliberate follow-up.
- **TLSA pin verification via Certificate Transparency** ([#17](https://github.com/cyfinoid/3ptracer/issues/17) follow-up) - DANE TLSA pins are now checked against Cert Spotter's issuances API (already integrated, CORS-permitted, no API key): pins are positively matched by `pubkey_sha256`/`cert_sha256` (verified live against wisser.se). The card shows a per-pin verification summary: pins matching a **live, non-revoked** certificate are confirmed; pins matching only revoked certificates raise "Revoked DANE Certificate" (medium), and pins matching nothing raise "DANE Pin Mismatch" (medium - the classic certificate-rotation breakage). Trust-anchor pins, SHA-512/unhashed matching, malformed hashes and hosts without CT data are reported as unverifiable/unsupported rather than guessed; a CT lookup failure never produces a finding. (Judging a pinned certificate's signature hash or key size still requires certificate bytes, which crt.sh serves without CORS headers - CT-hash matching covers the practical cases.)
- **Weak-crypto follow-ups** ([#17](https://github.com/cyfinoid/3ptracer/issues/17) + [PR #19](https://github.com/cyfinoid/3ptracer/pull/19) follow-ups) - DKIM: revoked keys (empty `p=`, medium), malformed records (missing `p=`, low), unparseable key material (low), `t=y` testing mode (low), unknown `k=` types (low); DNSSEC: SHA-1 DS digest types now flagged as "Weak DNSSEC Digest"; new **SSHFP check** flags DSA algorithm / SHA-1 fingerprints as "Weak SSHFP Cryptography". (TLSA certificate signature-hash and key-size judgment still requires certificate bytes, which crt.sh serves without CORS headers - CT-hash matching covers the practical cases.)
- **On-device AI Assistant** ([#15](https://github.com/cyfinoid/3ptracer/issues/15)) - New "AI Assistant" section after each analysis: a deterministic exposure summary (no AI, always shown), plus an opt-in AI-generated summary that runs **entirely in your browser** via Chrome built-in AI (Summarizer/Prompt API) or, in other browsers, a small open-weight model (~210 MB SmolLM2) you explicitly download once (WebLLM/WebGPU, lazily loaded, cached locally, deletable). Analysis data is never sent anywhere for AI processing.
- **On-device AI chat with tools** ([#18](https://github.com/cyfinoid/3ptracer/issues/18)) - Ask questions about the current analysis in natural language. The on-device agent can call a whitelisted tool set (stats, services, subdomains, security issues, DNS records, sovereignty, history, email posture), perform budgeted live DNS lookups through the existing DoH path, and store findings in a dedicated IndexedDB table (`ai_findings`) that is queryable and persists across sessions. Every tool call is logged in the chat panel.
- **Weak cryptographic primitive detection** ([#17](https://github.com/cyfinoid/3ptracer/issues/17)) - DKIM signing keys are now strength-assessed: RSA modulus size is decoded from the `p=` key material via a minimal DER/ASN.1 parser (below 1024 bits = high risk, 1024 bits = deprecated per RFC 8301, 2048+ = strong), Ed25519 keys are recognized as strong, and SHA-1 `h=` hash restrictions are flagged. DNSSEC signing algorithms are checked against RFC 8624 (RSAMD5 = critical, SHA-1 family = deprecated). Findings appear as email/DNS security issues in the UI and exports; DKIM selector cards show a color-coded key-strength badge.

### Changed
- **Mobile polish: no more iOS focus-zoom, bigger touch targets** - A headless-Chrome audit at 390×844 / 360×740 across all three pages found no horizontal overflow and no errors, but caught one real mobile defect: the chat input and the saved-analysis select rendered below 16px, which makes **iOS Safari auto-zoom the page** on every focus. Both are now 16px (index's main input already was). On screens ≤600px the suggestion chips grew to ~40px tall and the model/chat buttons stretch to full-width 44px touch targets. Verified: computed font sizes at mobile viewport, overflow audit clean on all pages.
- **`file://` is now a first-class, verified mode (strengthens the "no server" selling point)** - Everything was audited by actually opening the pages via `file://` in headless Chrome: full scans, saved analyses (IndexedDB persists), exports, the AI chat page, Chrome built-in AI, WebGPU, and model-weight caching (Cache API) all work with zero console errors, and the AI runtime imports from the CDN fine. Hardening from the audit: transformers.js' browser-cache flag is disabled when the Cache API is unavailable (some browsers under `file://`) so weights load uncached instead of throwing (regression-tested), the chat page's storage note discloses per-browser `file://` caveats, `AGENTS.md` states `file://` support as a standing requirement, and README/about now advertise it. Known limits, documented: other browsers may keep saved scans or model weights session-only under `file://`, and the PWA/service-worker layer is skipped (irrelevant without a server).
- **Cache busting set to `?v=1.4.0` (final release version) + stale-asset defenses** - All asset references in `index.html`/`about.html`/`chat.html` and the service-worker cache (`3pt-cache-v1.4.0`) carry the final release version. Three SW-level fixes close the staleness window that let a tester keep receiving the broken `dns-analyzer.js` across version bumps: the **install/precache step now revalidates every asset with the server** (`cache: 'no-cache'` per request - `addAll`'s default fetch could silently precache a heuristic-cached OLD file into the new generation, observed live); the **chat page now handles service-worker updates** (it does not load `app.js`, so a waiting newer generation never activated there - it now prompts for waiting workers, new installs, and mid-session controller changes, mirroring the index prompt); and **`cacheFirst` network fetches revalidate** instead of trusting the browser's HTTP cache. `app.js` additionally picks up an already-`waiting` worker at registration (updatefound never fires for it). The update flow was verified end-to-end in headless Chrome: deployed fix + new SW generation → prompt fires → accepted → fresh bytes served, old cache generation purged.
- **CodeQL: model-authored links are strictly validated (1 high / 1 medium)** - CodeQL flagged the markdown renderer's `anchor.href = <model text>` as a partial-URL injection vector (an arbitrary host can hide anywhere in a model-authored string; a malicious label + href pair is also a phishing primitive). Links are now created only when the URL parses via `new URL()`, is `https:`, and has a real registrable hostname - otherwise the markdown link renders as plain text. Regression tests cover dotless-host and malformed cases. The service-worker cache generation was bumped to `3pt-cache-v1.4.0-r2` so browsers that installed the pre-fix build swap to the corrected one.
- **Chat status line no longer freezes during Chrome's first-use model download; stalled models now recover with guidance** - Two layered fixes for on-device Chrome model hangs (both reported live): (1) When Chrome still needs its one-time Gemini Nano download, it happens *inside* the first prompt call and can keep the promise pending for minutes - the agent loop passed a no-op progress callback, so the status silently stuck at "Thinking...". The loop now announces the download up front, surfaces Chrome's live "Downloading model... N%" progress into the status line, and emits a "Still working (Xs)..." heartbeat every 15 s while any model call is pending. (2) When the model is already present but Chrome **deadlocks anyway** (observed: progress hits "Downloading model... 100%", then the call never resolves and never throws - a session-load deadlock whose usual remedy is a browser relaunch), a stall watchdog now watches every pending `create()`/`prompt()`/stream-chunk await: 45 s of no progress aborts the attempt, destroys the (possibly deadlocked) session and **automatically retries once**; a second stall surfaces an actionable error ("check chrome://on-device-internals, relaunch Chrome, or load one of the WebGPU models") instead of spinning forever. Stall errors are engine-level: they skip the pointless constraint retry and go straight to the portable-model fallback when one is loaded.
- **Cyfinoid.com links refreshed (PDF export + footers)** - The PDF's "About Cyfinoid" page now lists all three current research areas — **AI Usage, Infrastructure and Security** (`https://cyfinoid.com/research/ai/`, previously missing), **Cloud Security** (`/research/cloud-security/`), **Software Supply Chain Security** (`/research/software-supply-chain-security/`); the "Training Programs" section now carries a single **Cyfinoid Trainings** bullet linking to `https://cyfinoid.com/trainings/` instead of three per-course deep links; and "Open Source by Cyfinoid" now points to `https://cyfinoid.com/opensource/` (was `/opensource-by-cyfinoid/`). The same `/opensource/` correction is applied to the footers of `index.html` and `about.html` and to `README.md` (which used `/open-source/`). All target URLs verified live.
- **WebLLM runtime: CDN-first with fallback chain** - The on-device model runtime now loads from the same proven sources the standalone WebGPU test page uses (`esm.run` → `esm.sh` → the vendored `js/vendor/web-llm.esm.js` as offline fallback), instead of only the vendored bundle. The vendored bundle is an older build missing GPU-compatibility fixes present in the CDN runtime - on machines where the vendored load underperformed or failed (reported live: standalone test page loaded the model fine, main page didn't), the CDN runtime now works, and the first healthy source wins with per-source error reporting if all fail.
- **AI assistant behind a feature gate (disabled by default)** - The entire AI stack (sidebar, chat, on-device model loading, summaries, engine probing) is now behind a single switch: `AI_CONFIG.ENABLED` at the top of `js/common.js`, currently **false**. When disabled, the AI scripts skip initialization entirely, the sidebar UI is removed at startup, and zero AI setup runs - the repeated environment-specific engine failures (WebGPU availability, flag-gated Chrome AI, runtime loading) can no longer affect the main page. Scan persistence, the stored-analyses dropdown, and imports work unchanged without AI. Flip the variable to `true` to re-enable everything; tests and embedders can force it beforehand via `window.AI_CONFIG` (an existing override is respected, not clobbered).
- **Machine-specific engine diagnosis in the chat card** - The "no engine" card now diagnoses WHY and names the exact recovery steps: it probes WebGPU (missing vs present-but-no-adapter - the VM/remote-desktop/blocklisted-driver case) and Chrome's built-in AI state, then shows the precise fix (`chrome://flags/#prompt-api-for-gemini-nano` + `#optimization-guide-on-device-model` for built-in AI; `chrome://flags/#enable-unsafe-webgpu` + `chrome://gpu` for the downloadable model). The model-load failure path carries the same recovery guidance.
- **Model loading surfaces inside the chat** - No more hunting through collapsed sections: when the sidebar opens (or a send fails) without a usable on-device engine, an engine card appears directly in the chat area explaining the situation with its own "Load the on-device model" button and inline download progress. Chrome built-in AI being ready hides the card; a "downloadable" Chrome AI gets an informational variant (sending a message triggers the one-time fetch). Flag-gated Chrome failures (feature flag disabled) auto-open the tools section and show the card with the portable-model option.
- **Row budgets that survive real scans** - Running real 124-subdomain / 79-finding scans showed the enriched tool results blowing the 4000-character model-feed cap - the JSON truncated mid-stream and the model received garbage (the port question failed on every large domain). `getSubdomains` now returns a compact projection (max 12 rows: name, ports, ipCount, primaryService, vendor, takeover risk, hosting provider, CVE count + top CVE, scan note), and `getSecurityIssues` is capped at 8 findings per risk level with totals. Regression tests assert the serialized results fit the feed cap.
- **New `getCertificatePosture` tool** - Exposes the certificate/DNS-trust data that no other tool reached: CT-based certificate expiration rows (when available), DNSSEC status, DANE/TLSA verification summary, SSHFP, dangling-NS problems, and wildcard-certificate findings - all null-safe ("not available in this scan") so absent features are reported instead of guessed.
- **Quick+Email scans tell the model what they are** - Asking about subdomains after a Quick+Email scan now returns a hint ("this scan mode does not discover subdomains - run the full Analyze Domain scan") instead of a bare "0 subdomains" that reads like everything is fine.
- **Chat-first AI sidebar** - The sidebar is decluttered for actual conversation: the chat (log, input, budget, Clear) now owns the full panel height, while the exposure summary, the Generate-summary / Load-model / Delete-model controls, and the stored findings list moved into two collapsed sections at the bottom ("⚙️ Assistant tools, model & summaries" and "📌 Stored AI findings"). The floating 🤖 button is pinned to the bottom-right corner (with inline positioning so it can never render unstyled at page-flow bottom-left again) and opens the right-side panel as before.
- **Chat agent toolset expanded from the real export data** (`mdfiles/3rd-party-analysis*.json`): new `getServices` tool lists detected third-party services with category, derived vendor, and the subdomains using them (vendor/name filter, row-budgeted); `getSubdomains` results now also carry resolved IPs (≤3), CNAME target, hosting provider from ASN enrichment ("hostedAt"), CVE count + top CVEs, and scan status - covering the natural questions the exports suggest (hosting provider per subdomain, exposed CVEs, CNAME chains, service-to-subdomain mapping); new read-only `compareScans` tool diffs two stored analyses (defaults to the two most recent) reporting added/removed subdomains and per-subdomain port changes; `StorageManager.loadAnalysis(id)` backs it.
- **AI Assistant moved out of the report into a dedicated right sidebar** - The AI section no longer occupies a collapsible block at the end of the report. A floating 🤖 button opens a sidebar that is docked beside the report on desktop (>= 1024 px; the report shifts left so both are usable side by side) and a full-height slide-over drawer with backdrop on mobile (Escape or backdrop tap closes it; the floating button hides while the sidebar is open). The deterministic exposure summary, AI summary controls, and chat now live in the sidebar permanently - which also fixes the chat transcript being wiped on every report re-render, the reason chat history never survived before.
- **Service worker**: precache list now includes `common.js` and the new AI modules (it was missing `common.js`, which could serve stale JS to installed PWA users); cache version bumped to `3pt-cache-v1.2.0`; AI model-weight hosts (huggingface, jsDelivr, etc.) bypass the service worker entirely so multi-hundred-MB model downloads are never captured by the runtime cache. The precache list now also includes the new `storage-manager.js`.

### Security
- **SRI pin for the Plausible analytics script** - The previously unpinned `plausible.io/js/script.outbound-links.js` script now carries an `integrity="sha384-…"` attribute (hash computed from the served file, `ACAO: *` verified), matching the SRI practice already used for every other third-party script in `index.html`. If Plausible rotates the file, analytics silently pauses until the hash is refreshed - the tool itself is unaffected.

### Fixed
- **Public residential IP mislabeled "Internal IP"** - Reported live on wisser.se: `blackice.home.wisser.se` resolves to `217.208.229.135` (public Telia Sweden, correctly `isPrivateIP: false` in the data) but the Shodan overview table labeled it "Internal IP". Root cause: the display layer collapsed two different cases into one label - `isPrivate = isPrivateIP || shodanInfo.notApplicable` - so a public IP that Shodan simply **does not index** (residential/dynamic ranges get no InternetDB entry) inherited the internal-IP label. The data layer was always correct (`notApplicable` carries the true reason, "IP not indexed by Shodan InternetDB"). New `CommonUtils.isShodanNotIndexed()` classifies the two cases; the Shodan overview (UI, PDF, XLSX, Markdown exports) now shows **"Not indexed"** with the actual reason for public-but-unindexed IPs and reserves "Internal IP" for genuinely private ones, and the loading header counts them separately ("2 internal · 1 not in Shodan index") instead of lumping them in.
- **CAA record count inflated by DNSSEC signatures** - For DNSSEC-signed zones, the DoH resolver bundles the RRSIG signature (record type 46) into the CAA records array, so a domain with exactly 3 CAA records was flagged as "Excessive CAA entries (4) - weak certificate authority controls" (reported live on wisser.se, whose real records are `issue amazon.com`, `iodef mailto:…`, `issue letsencrypt.org`). The #16 guard in `detectDNSSecurityIssues` already counted only real records (type 257) - this session closed the two remaining unguarded consumers: `processDNSRecords()` no longer renders the RRSIG as a bogus "Certificate Authority Authorization - Reporting record" row (tag parsed as "13"), and `processCAARecords()` filters non-CAA entries before service detection and fixes a reachable null-deref (`caaInfo && a || b` precedence) on malformed CAA data. Regression-tested with the exact wisser.se records: 3+RRSIG raises nothing, a genuine 4th CAA still flags with `recordCount: 4`, no RRSIG-derived UI rows or services. Note: the deployed site (v1.2.8-era) predates the #16 fix, so exports generated there can still show the inflated count until the next release ships.
- **Offline mode is now real, and a loaded model wins over a dead Chrome path** - Two offline blockers: (1) the service worker's cache-first lookup matched requests including their `?v=…` cache-busting query while the precache stores bare paths, so **every** versioned asset 503'd offline - the app could not boot from the SW cache at all; the lookup now ignores the search string (safe: the cache name is bumped together with the version, so one cache generation only ever holds one file version). (2) Engine selection preferred Chrome's Prompt API whenever it *reported* 'downloadable'/'available' - in headless Chromium that surface is a stub that just echoes, and offline a 'downloadable' Chrome cannot fetch its model - so a **deliberately loaded portable model was bypassed**. A loaded WebLLM model is now always picked first: it's known-good, needs no download, and its weights live in the browser cache. Offline chat with a loaded model verified headlessly (scripted engine stand-in, full loop offline); offline without a model shows clear guidance ("downloaded while online" / load the portable model) instead of a raw fetch error. Page navigations additionally became **network-first** (fresh HTML on every load, precached shell as the offline fallback - cache-first navigation could serve stale shells "one reload behind"), with the shell lookup's fallback bug (found-shell-but-served-503) caught and fixed by the offline journey itself.
- **Imported analyses were invisible to the AI** - Importing a JSON export rendered the report but never handed the data to the AI modules: asking anything returned "Run an analysis first, then ask questions about it", and imported scans never reached the stored-analyses dropdown. `importAnalysisData` now stamps the domain, sets the AI summary/chat contexts, persists the import (it joins the dropdown with an `imported`-aware mode label), restores its AI session, and rehydrates the DataProcessor so data-processor derived sections (CNAME mappings, Other Services grouping) keep working on imported reports. Verified end-to-end in the headless journey: export → import → the model answers questions from the imported data.
- **WebLLM users could not ask basic questions** - The downloadable-model path used a reduced tool set that was missing `getServices`, `getScanSummary`, `getSecurityIssues`, and `getEmailSecurity` (asking "which services did you detect?" returned "Unknown tool"). The reduced set now includes those simple read-only tools (complex-args tools like `compareScans` remain excluded on purpose).
- **Sidebar context line showed "unknown domain" on live scans** - The DNS pipeline never populated `stats.domain`/`processedData.domain`, so the AI summary digest, the sidebar status line, and persisted AI-session records lost the domain. `finalizeAI` now stamps it, and the headless full-journey E2E (real scan over mocked DNS/CT/Shodan/ASN + UI-driven chat + reload restore) proves the whole chain.
- **Chat agent could not answer port questions** - Asking "which subdomains don't have port 80 enabled" had no answer: the `getSubdomains` tool projection only exposed name/IP-count/vendor/takeover, not the Shodan data the UI shows. It now includes `ports` (open ports from the Shodan InternetDB, capped at 10) per subdomain, plus a `scanNote` (e.g. "Internal IP") for entries that were deliberately not scanned - so the agent can distinguish "port closed/unobserved" from "not applicable" instead of guessing.
- **"The feature flag gating model execution was disabled"** - With Chrome reporting the Prompt API as available but execution gated by disabled flags, a chat question failed outright: the fallback to the downloadable model only fired when the WebLLM engine was already loaded in the session (never true after a reload, even with cached weights). The fallback now re-initializes WebLLM from the cached weights and retries the question; if that is impossible (no WebGPU, weights not cached), the error is surfaced with actionable guidance (which chrome://flags entries to enable, or "Load model" in the sidebar) instead of the raw Chrome message. Flag-gating errors also no longer burn a retry hop on the structured-output constraint path.
- **Findings silently discarded in full analysis mode** (root-caused via [PR #19](https://github.com/cyfinoid/3ptracer/pull/19) review) - `performSecurityAnalysis()` *assigned* detector results to `dnsIssues`/`emailIssues` instead of appending, wiping every finding pushed earlier in the same run: DNSSEC status findings, weak-DNSSEC-algorithm findings, SPF lookup-limit/void-lookup findings, MTA-STS notice, and DKIM crypto findings never reached the UI or exports. Detector results are now appended.
- **False CAA warning on DNSSEC-signed domains** ([#16](https://github.com/cyfinoid/3ptracer/issues/16)) - DoH queries request DNSSEC data (`do=true`), and RRSIG/NSEC bookkeeping records were counted as application records: 3 CAA records plus 1 RRSIG triggered "Excessive CAA entries". All per-type record arrays (CAA/MX/NS/SOA/TXT) are now filtered at the query layer, fixing wrong counts and garbage rows for every DNSSEC-signed domain.
- **False "DANE for email not configured"** ([#16](https://github.com/cyfinoid/3ptracer/issues/16)) - SMTP DANE TLSA records are published at `_25._tcp.<mx-host>` per RFC 7672, but only the apex domain was probed, so correctly configured domains (e.g. `wisser.se`) were reported as unprotected. DANE now probes each MX host, tags results with the hostname, and the DANE card lists the probed hosts.
- **Case-insensitive subdomain discovery** - Mixed-case domains such as `Synottic.com` and uppercase names returned by discovery providers no longer cause valid subdomains or wildcard certificates to be missed.

## [1.1.3] - 2026-04-01

### Changed
- **Complete mobile responsive overhaul** - Rewrote CSS breakpoints at 768px and 480px for proper full-width mobile layouts, stacked export buttons, responsive email/MX/service cards, and eliminated horizontal scrolling with `overflow-x: hidden`

### Fixed
- **Dark mode inline style colors** - Replaced hardcoded colors in inline styles with CSS variables (`var(--text-primary)`, `var(--text-secondary)`, `var(--bg-tertiary)`, `var(--accent-blue)`, `var(--accent-yellow)`) across `ui-renderer.js`, `visualizer.js`, `app.js`, and `index.html` for proper dark mode support
- **API provider resilience** - Providers that fail 3 consecutive fetches are now marked unavailable for the session instead of retrying indefinitely; blocklists that return "query blocked" are skipped for the remainder of the session
- **Consolidated API notification methods** - Deduplicated four separate notification helpers into a single `notifyAPIStatus()` method in `dns-analyzer.js`

### Optimizations
- **Code deduplication in `app.js`** - Extracted shared `runAnalysis()` wrapper and `parseDomainInput()` helper, eliminating ~60 lines of duplicated logic between `analyzeStandard()` and `analyzeQuickEmail()`
- **Removed ~85 lines of unused code** - Removed `mergeSubdomainData()`, `getServicesByCategory()`, `getServicesByVendor()`, `getVendorFromService()` from `data-processor.js`; `hideAllVendorSections()` from `ui-renderer.js`; unused `analysisAbortController` variable from `app.js`
- **Logging cleanup** - Replaced raw `console.log`/`console.error` calls with conditional `window.logger.debug()` across `app.js` and `data-processor.js`; removed verbose debug logging from data sovereignty analysis

## [1.1.2] - 2026-03-31

### Added
- **Infrastructure exposure detection via CNAME records** - New finding type that analyzes CNAME target hostnames for leaked infrastructure details (Kubernetes, GitLab, Kong, PostHog, Redis, internal markers, etc.). Detects when DNS records publicly reveal technology stack, service names, or internal architecture. Findings are categorized as Low (technology/architecture exposure) or Informational (sensitive business context) and appear in UI, PDF, Markdown, and JSON exports.
- **DNS firewall exposure detection** - New security observation that identifies subdomains with directly exposed hosting IPs when >25% of active subdomains are behind DNS firewall/CDN services (Cloudflare, Akamai, Fastly, etc.). Highlights inconsistent protection as a low-severity concern.

### Fixed
- **Private IP subdomain names in security findings** - Security findings for internal IP exposure now include the affected subdomain name in PDF, Markdown, and all export formats (previously only showed the IP address)
- **Misleading Shodan data for internal IPs** - Private/internal IP subdomains now display "Internal IP" instead of "N/A" for open ports and "N/A" instead of "None" for vulnerabilities across UI, PDF, Markdown, and XLSX exports. Previously indistinguishable from "queried but nothing found"
- **Unnecessary API calls for private IPs** - ASN and Shodan lookups are now skipped entirely for private/internal IP addresses, avoiding wasted API calls that would always return empty results
- **Internal IPs on CNAME chains (RFC1918 from A records)** - Canonical IPv4 is taken from `subdomain.ip` or A records when `ip` was missing, so enrichment reliably skips Shodan/ASN, marks `isPrivateIP`, and no longer leaves `shodanInfo: null` on finished scans
- **JSON export for internal subdomains** - Serialized subdomains now include stable fields: `isPrivateIP`, `resolvedIPv4`, `shodanInfo` with `{ notApplicable: true }` where appropriate, and `asnInfo` cleared for private hosts instead of placeholder "Unknown" objects

## [1.1.0] - 2026-03-22

### Added
- **Shodan InternetDB integration** - New integration with Shodan's InternetDB API to enrich subdomain data with open ports, known vulnerabilities (CVEs), and service banners. All queries are made client-side with no API key required.
- **Subdomain Overview table** - New consolidated view showing all discovered subdomains with IP addresses, providers, open ports, and vulnerabilities in a single table. Provides a clear security overview of discovered infrastructure matching the export format.
- **Clickable port numbers linking to Shodan** - Port numbers in the Subdomain Overview table link directly to Shodan host pages (e.g., `https://www.shodan.io/host/x.x.x.x`) for detailed service information.
- **Loading indicator for Shodan data** - Visual progress indicator while Shodan InternetDB queries are in progress, showing how many IPs have been scanned.

## [1.0.6] - 2025-12-24

### Added
- **JSON Import functionality** - Import previously exported analysis results to view them again without re-running analysis. Supports full data restoration including services, subdomains, security findings, and visualizations

### Changed
- **PDF export optimization** - Improved space management and layout for better readability and reduced file sizes
- **UI enhancements** - Improved button styling and sponsor view presentation

### Fixed
- **HTML escaping** - Fixed HTML escaping issues in exports and display that could cause rendering problems
- **JSON import/export compatibility** - Fixed data serialization and deserialization to ensure imported results match original analysis

### Security
- **Service worker message origin validation** - Added origin check to service worker postMessage handler to prevent untrusted windows from sending messages. Messages are now validated against the service worker registration scope before processing

## [1.0.5] - 2025-12-24

### Added
- **Shared utilities module (`js/common.js`)** - Centralized common functions including secure `isDomainOrSubdomain()` helper
- **SPF include third-party detection** - Identifies third-party email sending dependencies in SPF records
- **Two-button scan mode UI** - Simplified interface with "Analyze Domain" (full analysis) and "Quick + Email Checks" (fast mode)
- **Email security enhancements** - SPF chain analysis, MTA-STS, BIMI, TLS-RPT detection, and email security dashboard
- **Service detection expansion** - Added detection for monitoring (Splunk, PagerDuty, Grafana, Opsgenie), CI/CD (CircleCI, GitLab, Travis, Jenkins), workflow automation (Make, Tray.io, n8n), and payment services (Adyen, Braintree, Klarna, Mollie)
- **DNSSEC validation** - Checks DNSSEC configuration with DNSKEY and DS record analysis
- **Blocklist integration** - SURBL and URIBL checking alongside Spamhaus DBL
- **Dangling NS detection** - Identifies nameserver takeover vulnerabilities
- **Visual analytics** - Interactive network graph, geographic distribution map, and certificate timeline
- **PWA support** - Progressive Web App with offline functionality
- **Batch analysis** - Analyze up to 10 domains simultaneously
- **Export formats** - JSON, PDF, Excel (XLSX), Markdown exports
- **Keyboard shortcuts** - Power user shortcuts (Ctrl+Enter, Ctrl+E, Ctrl+J, etc.)
- **Shareable URLs** - Generate shareable links with pre-filled domain parameters
- **THC API integration** - Additional subdomain discovery source via reverse DNS database
- **DANE/TLSA checking** - DNS-based authentication for SMTP and HTTPS services
- **Mobile and accessibility improvements** - Touch-friendly UI, ARIA labels, keyboard navigation, screen reader support

### Changed
- **Simplified scan modes** - Merged Quick Scan and Email Scan into single "Quick + Email Checks" mode
- **Refactored domain validation** - Moved `isDomainOrSubdomain()` to shared module, eliminating code duplication

### Removed
- **Scan mode dropdown** - Replaced with two-button interface
- **Legacy scan modes** - Removed separate Quick Scan and Email Scan modes (~220 lines of duplicate code removed)
- **Streamlined exports** - Removed CSV, Save Analysis, History, and Compare exports

### Fixed
- **RRSIG record processing** - Fixed DNSSEC RRSIG records incorrectly processed as NS records
- **DNSSEC record type names** - Added proper type names for RRSIG, NSEC, NSEC3, DNSKEY, DS, TLSA, SOA
- **DMARC parsing** - Fixed multiple email address parsing in DMARC `rua=` and `ruf=` tags
- **Blocklist query fixes** - Fixed Spamhaus DBL (TXT → A records), URIBL bitmask logic, SURBL bitmask values
- **DMARC service detection** - Added Valimail, EasyDMARC, DMARC Analyzer, MXToolbox, URIports, OnDMARC
- **Security analysis counting** - Fixed NaN issue in security analysis results

### Optimizations
- **Code deduplication** - Centralized domain validation, removed ~220 lines of duplicate code
- **UI enhancements** - Collapse/Expand All controls, DNS record counts in section headers
- **Export streamlining** - Focused on essential export formats

## [1.0.4] - 2025-12-05

### Added
- **Excessive CAA entries detection** - Security finding when more than 3 CAA (Certificate Authority Authorization) entries are found. Having too many authorized CAs weakens security controls and increases attack surface, effectively leaving the security gate wide open.
- **IP Geolocation API failure notifications** - User-visible notifications when IP-to-location mapping APIs fail or are rate-limited. Notifications appear in the API Issues section with clear error messages.
- **429 Rate limit detection** - Proper detection and handling of HTTP 429 (Too Many Requests) errors from IP geolocation APIs. When rate-limited, the tool stops making requests to that provider and switches to fallback providers.
- **Abuse IP and Domain Blocklist Checking** - Automatic checking of IP addresses and domains against Spamhaus blocklists (ZEN for IPs, DBL for domains) via DNS over HTTPS. Detects malicious IPs and domains flagged in abuse blocklists and reports them as security findings with appropriate risk levels.

### Fixed
- **Rate limit handling** - Fixed issue where 429 errors were ignored and requests continued to be sent to rate-limited APIs. Now properly detects 429 status codes and stops retrying rate-limited providers.
- **API failure visibility** - IP geolocation API failures are now visible to users through the API Issues notification system, instead of silently failing in the background.

### Optimizations
- **Consolidated API notifications** - API notifications are now consolidated to show only one notification per service/API, prioritizing errors over warnings. This saves space in the UI and prevents duplicate messages for services like crt.sh, SSLMate CT Search, and HackerTarget.

## [1.0.3] - 2025-11-04

### Added
- **Raw DNS Records (Zone File Format)** - New collapsible section displaying DNS records in zone file table format
  - Positioned immediately after Export section for convenient access
  - Shows main domain and subdomain records with Host Label, TTL, Record Type, and Record Data
  - All record types supported (A, AAAA, CNAME, MX, TXT, NS, CAA, etc.) with FQDN notation
  - TXT records displayed as-is without reclassification (SPF, DMARC, DKIM shown as TXT type)
  - CNAME chains consolidated into single entries showing full resolution path
  - DKIM CNAME chains consolidated (e.g., `target.domain. → TXT: "v=DKIM1..."`)
  - Collapsed by default with monospace font for readability
- **iCloud Mail detection** - Added comprehensive Apple iCloud Mail detection via MX, SPF, and DKIM selectors

### Fixed
- **Google Workspace false positive** - Removed `google-site-verification` from Workspace detection patterns (only indicates Search Console verification). Now detects via MX, SPF, or `googleapps-domain-verification` TXT only
- **iCloud Mail misclassified as Microsoft 365** - Fixed overly broad Microsoft DKIM pattern that matched iCloud's `sig1`, `sig2`, `sig3` selectors. Microsoft pattern now specific to `selector1`, `selector2` only
- **Raw DNS Records section styling** - Fixed HTML structure for consistent toggle icon placement and CSS classes
- **GitHub Actions deployment** - Added missing `theme-toggle.js` to deployment workflow and updated file count to 9 JS files

### Optimizations
- **Code size reduction** - Removed 110 lines of unused code (~1.2% reduction from 8900 to 8790 lines)
  - Removed unused methods from `analysis-controller.js`: `getAnalysisStats()`, `printFinalStats()`, `discoverSubdomains()` (-23 lines)
  - Removed unused Logger methods: `info()`, `warn()`, `error()`, `success()`, `isDebugEnabled()` (-25 lines)
  - Removed unused DNS analyzer methods: `printStats()`, `onSubdomainDiscovered()` (-62 lines)
  - Removed dead callback code (subdomain callback infrastructure with no registered callbacks)

### Removed
- **deploy.sh** - Removed legacy bash deployment script; GitHub Actions workflow now handles all deployments

## [1.0.2] - 2025-10-27

### Added
- Proper link styling for subdomain links using `--accent-blue` for all states (visited and unvisited)
- Removed duplicate `createSubdomainLink()` method in ui-renderer.js
- New global logging utility (`logger.js`) with debug mode support for conditional console output

### Optimizations
- **Removed unused files:** `service-registry.js` and `subdomain-registry.js` (functionality already implemented elsewhere)
- **Removed duplicate functions:** Duplicate `getAllServices()` in `DataProcessor`
- **Removed unused functions:** `startCTQueries()`, `analyzeSubdomains()`, and `loadResults()`
- **Improved logging:** All debug logging now respects debug mode toggle, reducing console overhead
- **Reduced HTTP requests:** 2 fewer JavaScript files to load on initial page load (~300 lines of dead code removed)

### Security
- **Fixed domain confusion vulnerability:** Replaced unsafe `includes()` domain checks with proper subdomain validation
  - Added `isDomainOrSubdomain()` helper to `ServiceDetectionEngine` and `DNSAnalyzer` classes
  - Fixed S3 bucket detection to validate actual domain hierarchy (prevents `s3.amazonaws.com.attacker.com` from matching)
  - Fixed subdomain takeover detection to prevent false positives from domain confusion attacks
  - Fixed infrastructure detection in DNS analyzer (AWS, Azure, DigitalOcean, Cloudflare)
  - Fixed DNS server detection in `queryDNSServer()` - extracts hostname from URL and validates with proper domain checking
  - Addresses all CodeQL security warnings about arbitrary host matching in domain checks

### Fixed
- Fixed dark mode styling for disclaimer recommendation boxes (was too bright with white background)
- Updated disclaimer text colors to use proper theme-aware colors (#ffc107 for dark mode)
- Historical records now correctly display discovery source (e.g., "crt.sh", "HackerTarget") instead of "undefined" in UI, PDF, and XLSX exports
- Source information is now properly preserved throughout the subdomain analysis pipeline
- Both immediate and batch processing flows now include source tracking
- PDF and XLSX exports now correctly handle both `source` (string) and `sources` (array) formats
- Fixed dark mode styling for Historical Records table, Geographic Distribution table, and all Data Sovereignty sections
- All sovereignty cards, alerts, and tables now properly respect dark mode theme
- Replaced all hardcoded gray colors (#495057, #6c757d) with CSS variables for proper dark mode support

## [1.0.1] - 2025-10-27

### Changed
- Optimized PDF export with better space management and compact layout (20-25% reduction in file size)
- PDF export now includes all data with proper subdomain associations in Services section
- Fixed PDF Interesting Findings to match webpage display (no longer generates duplicate findings)
- Added cache busting for CSS and JavaScript files to ensure users get latest updates
- Migrated from deprecated Cert Spotter API v0 to SSLMate CT Search API v1

### Removed
- Removed OTX AlienVault API integration (requires authentication, not suitable for client-side use)

### Fixed
- Services section in PDF now shows associated subdomains
- Interesting findings in PDF now match exactly what's displayed on webpage
- Export manager now properly receives and uses interesting findings from analysis
- Updated Certificate Transparency subdomain discovery to use new SSLMate CT Search API (fixes CORS errors)

## [1.0.0] - 2025-10-24

### Added
- Comprehensive DNS analysis using DoH (DNS over HTTPS)
- Multiple DNS record type support: A, CNAME, TXT, MX, NS, SPF, DMARC
- Certificate Transparency log integration via crt.sh and Cert Spotter
- Threat intelligence integration with OTX AlienVault and HackerTarget
- Service detection for cloud providers (AWS, Azure, GCP, DigitalOcean, etc.)
- Email service detection (ProofPoint, Mimecast, Barracuda, Sophos)
- CDN and hosting service identification
- Subdomain takeover detection via CNAME resolution checks
- Internal IP exposure detection for RFC 1918 and reserved IP ranges
- Private IP detection covering all RFC 1918 ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
- Loopback, link-local, and reserved address detection
- DMARC policy analysis with detailed tag parsing
- Security issue categorization by severity (High, Medium, Low)
- Rich data visualization with service categorization
- Historical subdomain record tracking
- CNAME mapping visualization
- Statistics dashboard with comprehensive metrics
- Export functionality for analysis results
- Dark/light theme toggle
- Debug mode for troubleshooting

### Changed
- Improved service detection accuracy with vendor consolidation
- Enhanced security analysis with detailed IP range context
- Optimized DNS query rate limiting
- Better error handling and user feedback

### Security
- Client-side only architecture - no data sent to external servers
- DNS over HTTPS for encrypted DNS queries
- No analytics or user tracking
- Open source code for security review
