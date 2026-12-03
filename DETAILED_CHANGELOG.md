# Detailed Changelog

The long-form companion to `CHANGELOG.md`. Where `CHANGELOG.md` says *what*
changed in one line, this file records *why* and *how* — enough for a future
reader to audit, reproduce, or roll back any change without re-deriving it.

Add a new entry (newest first) for every meaningful change. Use the template
below; drop sections that genuinely don't apply.

---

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
