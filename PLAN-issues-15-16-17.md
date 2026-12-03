# Development Plan — Issues #15, #16, #17

Source: https://github.com/cyfinoid/3ptracer/issues
Branch: `bh-eu-prep` · Target release: **v1.1.4** (issues #16 + #17), v1.2.0 (issue #15)

---

## Issue #16 — Result errors (wisser.se) — both bugs verified against live DNS

### Bug A: False CAA warning ("should have 3 or less CAA records")
- `wisser.se` has exactly **3 CAA records** (`letsencrypt.org`, `amazon.com`, `iodef`) yet the tool warns "Excessive CAA entries".
- Root cause: `queryDNSServer()` sets `do=true` (DNSSEC OK) at `js/dns-analyzer.js:811`, so DNSSEC-signed zones return the RRset **plus an RRSIG**. The primary-query path filters RRSIG (`js/dns-analyzer.js:918`) but the `otherTypes` loop (`js/dns-analyzer.js:934-944`) and `querySpecificRecordTypes()` (`:259-282`) store raw answers unfiltered → `records.CAA.length = 4 > 3` → false positive at `js/service-detection-engine.js:2306`.
- Blast radius: live MX/NS/SOA/AAAA/TXT answers on any DNSSEC-signed domain are polluted the same way (garbage rows, wrong counts).

**Fixes:**
1. Strip DNSSEC meta-records (RRSIG=46, NSEC=47, NSEC3=50, NSEC3PARAM=51) at the two storage choke points via one shared helper.
2. Defensive: CAA count logic counts only actual CAA records.
3. Tests: DNSSEC-signed mock answers (CAA+RRSIG, MX+RRSIG).

### Bug B: False "DANE for email not configured"
- `checkDANETLSA()` (`js/dns-analyzer.js:2916-2982`) only queries `_25._tcp.<apex>`. Live: `_25._tcp.wisser.se` → NXDOMAIN, but MX `mox.wisser.se` has **3 TLSA records** at `_25._tcp.mox.wisser.se`. RFC 7672 SMTP DANE lives on the **MX host** (internet.nl agrees with reporter).

**Fixes:**
1. `checkDANETLSA(domain, mxHosts)` — query `_25._tcp.<mx>` per unique MX host (apex kept as fallback); tag records with hostname; `smtpDANE=true` if any found.
2. Pass MX hosts from `js/analysis-controller.js:769` (parse `records.MX`, dedupe, strip trailing dots).
3. `renderDANETLSAStatus()` (`js/ui-renderer.js:1319-1376`) shows per-host results; `export-manager.js` PDF/XLSX stays consistent.

## Issue #17 — Cryptographic primitives (weak-algo heads-up)

No crypto-strength checks exist today (DKIM `p=` truncated to 50 chars for display only, `js/dns-analyzer.js:1543`).

**Plan (offline, no new APIs):**
1. **DKIM key strength**: decode full `p=` base64; `k=ed25519` → strong; RSA → minimal DER/ASN.1 SPKI parse → modulus bit length: `<1024` high risk, `1024` medium (RFC 8301), `≥2048` pass.
2. **DKIM `h=` tag**: sha1-only → weak-hash warning; sha1 mixed → info.
3. **DNSSEC algorithms** (tables already at `js/dns-analyzer.js:2752/2775`): alg 1 (RSAMD5) → high; 5/6/7 (SHA-1 family) → medium; 8/13/15/16/17 → OK.
4. Surface as new issue types through the existing risk-grouped renderer + key-strength info in the DKIM selectors card; keep PDF/XLSX in sync.
5. DER parser + thresholds are pure functions → test targets.

## Issue #15 — AI augmentation (v1.2.0, later)

- **Phase 0 (deterministic, no AI)**: plain-JS Exposure Summary block (top vendors, takeover-risk subdomains, exposed-IP geography, email-auth + sovereignty state). Hook `displayResults()` **guarded by `!isProgressive`** (`analysis-controller.js:901/918` re-renders per batch).
- **Phase 1 (opt-in on-device AI)**: WebLLM/WebGPU tiny model (SmolLM2-360M ~210 MB) behind explicit toggle + user activation; optional Chrome Summarizer path; analysis byte-identical with AI on/off.
- Traps: render model output via `textContent` only; `sw.js` `cacheFirst()` must bypass model-weight hosts; fix missing `/js/common.js` in `STATIC_ASSETS` + stale `CACHE_NAME`; vendor runtime (SRI consistency); `deploy.yml` counts; `API_SOURCES.md` weight-download disclosure.
- **Phase 3**: predictive subdomains = bundled wordlist + mutations via `discoveryQueue.addDiscovered(sub, 'predicted')`, not an LLM.

## Testing (no Node dependency)

Browser-runnable test runner at `mdfiles/test_security_fixes.html` (repo convention; `mdfiles/` is gitignored → local-only dev artifact). Mocks `window.fetch` for DoH; covers RRSIG filtering, DANE MX-host logic, RSA bit-length vectors, weak-algo flags, DKIM hash tags. Run headlessly in this environment via Playwright for verification.

## Release bookkeeping (per AGENTS.md)

- CHANGELOG.md `[Unreleased]` entries; DETAILED_CHANGELOG.md dated entry.
- Cache-busting `?v=` bump in `index.html` + `about.html` (no new JS files → no `deploy.yml` change).
- Dark/light mode testing for any new UI; `logs/` untouched; `aidc-scan` + fresh-eyes diff review before completion.
