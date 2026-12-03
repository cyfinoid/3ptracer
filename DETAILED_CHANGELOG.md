# Detailed Changelog

The long-form companion to `CHANGELOG.md`. Where `CHANGELOG.md` says *what*
changed in one line, this file records *why* and *how* — enough for a future
reader to audit, reproduce, or roll back any change without re-deriving it.

Add a new entry (newest first) for every meaningful change. Use the template
below; drop sections that genuinely don't apply.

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

**Fresh-eyes review outcomes (all fixed):** (1) CRITICAL — DKIM `k=` tag (DNS-sourced) reached the new selector-badge HTML unescaped; the tag is now sanitized to `[a-z0-9_-]` in `analyzeDKIMKeyStrength` and the badge labels are `escapeHtml`-ed in the renderer. (2) MAJOR — quick-email mode audited overlapping selector lists twice, duplicating issues; `auditDKIMKeyStrength` now dedupes per selector across calls via a set on `securityResults`. (3) MINOR — with >7 MX hosts the apex fallback fell outside the probe cap; the cap now applies to MX hosts only and the apex is always probed last. (4) MINOR — the DER TLV walker had unbounded recursion (RangeError on crafted ~10k-nesting keys); recursion depth is capped at 16. Pre-existing scan findings (missing SRI on the Plausible analytics script; a pattern-level `insertAdjacentHTML` warning whose content is fully `escapeHtml`-ed) were reviewed and intentionally left for a separate decision.

**Notes / follow-ups:** v1.2.0 scope (issue #15) is planned in `PLAN-issues-15-16-17.md`: deterministic Exposure Summary first (guarded by `!isProgressive`), then opt-in WebLLM/Chrome-Summarizer on-device summary; `sw.js` needs a model-host bypass plus the pre-existing `STATIC_ASSETS`/`CACHE_NAME` fixes at that time. The CAA threshold (>3) itself is unchanged — only the counting is now correct; revisit the threshold separately if desired.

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
