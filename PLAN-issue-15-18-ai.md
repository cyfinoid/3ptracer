# Implementation Plan — Issues #15 + #18: On-device AI augmentation & chat mode

Sources: [#15 AI augumentation](https://github.com/cyfinoid/3ptracer/issues/15) · [#18 ai interactive chat mode](https://github.com/cyfinoid/3ptracer/issues/18)
Target: **v1.2.0** · Branch: `bh-eu-prep` · Status: **shipped in v1.4.0 (2026-12-10)** (target was v1.2.0; version moved up because the 1.2.x/1.3.x series was consumed by internal cache-bust iterations)

## Maintainer direction (from issue threads + this session)

- Core principle: **no analysis data ever leaves the device** (AGENTS.md Core Principle #1).
- Engine strategy (decided here): **Chrome built-in AI first** (Prompt API / Summarizer API, on-device Gemini Nano); **for other browsers, an explicit button downloads a small LLM that runs in WebAssembly/WebGPU** (WebLLM), fully on-device.
- Concern from #15 about model download size → WASM path uses a *tiny* model (~210 MB), not Gemini Nano's ~4 GB.

## Architecture

```
                    ┌────────────────────────────┐
 digest builder ──► │ AIAnalyzer (engine router) │ ──► UI (textContent only)
 (pure function)    │  ├─ chrome-summarizer      │
                    │  ├─ chrome-prompt          │        Exposure Summary (#15)
                    │  └─ webllm (WASM/WebGPU)   │        Chat mode + tools (#18)
                    └────────────────────────────┘
```

- **`js/ai-analyzer.js`** (new): engine detection + adapters + digest builder + summary flow.
  - `detectEngines()` → `{ chromeSummarizer, chromePrompt, webgpu }` feature detection (`self.Summarizer`, `self.LanguageModel ?? self.ai?.languageModel`, `navigator.gpu`).
  - Adapters expose one interface: `summarize(digest, onChunk)` / `prompt(text, {responseConstraint})` / `destroy()`.
  - Chrome adapter: `Summarizer.create({type:'key-points', format:'markdown', monitor: download progress})`; Prompt API `LanguageModel.availability()` (`'unavailable'|'downloadable'|'downloading'|'available'`) — first download needs **user activation** → everything is button-driven, never auto-fired.
  - WebLLM adapter: vendored runtime `js/vendor/web-llm.esm.js` (local file keeps the repo's SRI posture intact — no CDN `import()`), default model **`SmolLM2-360M-Instruct-q4f16_1-MLC`** (~210 MB download / ~376 MB VRAM), `q4f32_1` fallback if `shader-f16` fails at kernel compile; cache via Cache API with `hasModelInCache()` skip + "Delete cached model" button + `navigator.storage.estimate()` display.
  - Engine is a **display-layer-only** concern: zero AI calls inside `dns-analyzer.js` / `service-detection-engine.js` / `data-processor.js`; analysis results byte-identical with AI on/off (asserted in tests).
- **`js/ai-chat.js`** (new, issue #18): chat agent + tool registry over the analysis data ("database").

## Milestones

### M0 — Deterministic Exposure Summary (no AI, ships value immediately)
- Pure `buildExposureDigest(processedData, securityResults, interestingFindings)` → plain-JS summary block (top vendors, takeover-risk subdomains, exposed-IP geography, SPF/DKIM/DMARC state, DNSSEC/DANE status, sovereignty counts).
- Rendered by `ui-renderer.displayResults()` inside a collapsible section — **guarded by `!isProgressive`** (the progressive path re-renders per batch; hooking there restarts generation every batch).
- Fully offline, testable, no model.

### M1 — Chrome built-in AI summary (button-driven)
- "Generate on-device summary" button inside the summary section: shows engine availability honestly (`unavailable` = hidden/disabled with explanation — hardware gates make this the *normal* case on many machines); `downloadable` state uses the click as user activation and streams download progress; then streams key-point summary into the DOM.
- Render model output **only via `textContent` / escapeHtml** — model prose is untrusted-by-default.
- Labeled "AI-generated (on-device)" — kept **out of PDF/XLSX data sections** (exports must match UI deterministically per AGENTS.md).

### M2 — WebLLM WASM fallback engine (the "load LLM model" button)
- "Load on-device model (~210 MB)" button for browsers without built-in AI: explicit click → WebGPU probe (`requestAdapter()`) → engine create with live progress → cached for next visits; works offline once cached.
- Graceful ladder: no WebGPU → button hidden with explanation; never blocks core analysis.
- Same summarize/prompt interface as Chrome engines; weaker quality acknowledged in UI ("small on-device model").

### M3 — Chat mode with tools (issue #18)
- Collapsible chat panel below results (own module, feeds off the last completed analysis; disabled until `displayResults` finished).
- **Tool registry** — whitelisted, JSON-serializable, size-capped:
  - Read-only data queries: `getStats`, `getServicesByVendor`, `getSubdomains(filter)`, `getSecurityIssues`, `getEmailSecurity`, `getDnsRecords(host)`, `getSovereigntySummary`, `getHistoricalRecords(domain?)`.
  - Action tools (rate-limited, budgeted): `lookupDNS(name, type)` (reuses the existing DoH path only), `storeFinding(title, detail)` → chat "database".
- **"Database"**: per-analysis in-memory store + optional IndexedDB persistence (`ai_findings` store) so agent-populated results are queryable across the session/reloads; exportable as JSON. (Today the app only persists `3ptracer_last_domain` in localStorage — this is new, separate from historical DNS records.)
- **Agent loop**: system prompt with tool schemas → engine returns structured call `{tool, args}`:
  - Chrome Prompt API: enforced via `responseConstraint` JSON schema.
  - WebLLM: no native constraint support → prompt-format + strict JSON parse + validate + one retry; tool *actions* restricted to Chrome engines or simplified Q&A over the digest on WebLLM (360M models are unreliable at multi-step tool use — be honest in UI).
  - Loop capped at 5 tool iterations; every tool execution logged in the panel (transparency); unknown tools rejected; model output rendered via textContent only.

### M4 — (deferred, optional) predictive subdomain candidates
- Explicitly **not an LLM**: bundled high-value wordlist + mutations seeded from discovered names, fed through `discoveryQueue.addDiscovered(sub, 'predicted')` so candidates surface only if they resolve (same validation path as crt.sh). Separate PR.

## Plumbing checklist (where new files usually break the build)

| Item | Detail |
|---|---|
| `index.html` | `<script src="js/ai-analyzer.js?v=1.2.0">` + `js/ai-chat.js?v=1.2.0` **before** `analysis-controller.js`; version bump all refs |
| `sw.js` | Add model-host bypass (**before** the `cacheFirst()` route): `huggingface.co`, `cdn.jsdelivr.net`, `esm.run`, `pypi.mlc.ai` endpoints; **fix pre-existing bugs in same PR:** `/js/common.js` missing from `STATIC_ASSETS` and `CACHE_NAME` stale at `'3pt-cache-v1.0.3'` → bump to `v1.2.0`; add the two new JS files + vendor file to `STATIC_ASSETS` |
| `deploy.yml` | `cp` lines for `ai-analyzer.js`, `ai-chat.js`, vendor file; verification list; JS file-count echoes |
| `API_SOURCES.md` | Chrome built-in AI: one-time browser-mediated Gemini Nano download (no API key, no data uploaded, hardware gates); WebLLM: one-time user-initiated weight fetch from HF/jsDelivr, stored in origin cache, nothing leaves the device |
| `about.html` | Privacy section: on-device inference statement + what the one-time downloads are |
| `AGENTS.md` | "Files Currently in Use" list + counts |
| `CHANGELOG.md` | `[Unreleased]` Added entries (summary, chat, engines) |

## Testing (browser runner, no Node — extend `mdfiles/test_security_fixes.html` or new `mdfiles/test_ai_features.html`)

1. Digest builder golden tests (fixed processedData → exact summary fields).
2. Fake engines injected on `self` (`FakeSummarizer`, `FakeLanguageModel`, scripted WebLLM stub): availability detection, adapter interface, streaming chunk assembly.
3. Tool registry: allow-list enforcement, unknown-tool rejection, `lookupDNS` rate limit/budget, size caps on tool results.
4. Chat loop: scripted engine returns tool call → tool result → final answer (2 iterations), iteration cap enforced.
5. `!isProgressive` guard: section absent when `displayResults(..., true)`.
6. Byte-identical analysis with engines present vs absent (compare `processedData` JSON).
7. Malicious model output (`<script>` in summary) rendered inert via textContent.

## Risks / open questions

1. **WebLLM runtime vendoring size** (~1–2 MB bundle in-repo, no build step) — acceptable? Alternative is CDN import, which breaks the repo's SRI-everywhere posture.
2. **Chrome API floors**: Summarizer ≈ Chrome 138+, Prompt API web surface ≈ 148 (per issue-thread research — verify against your Chrome build before UI copy; `chrome://on-device-internals` is ground truth).
3. **Chat tools that trigger live DNS lookups** cost user rate-limit budget — default ON with visible budget, or OFF? (Plan assumes ON, capped.)
4. **IndexedDB persistence** of chat findings across sessions — wanted, or session-only? (Plan assumes session-only for v1.2.0, IndexedDB behind a toggle later.)
5. Model choice for the WASM path: SmolLM2-360M default; upgrade path to `Llama-3.2-1B-Instruct` when adapter VRAM allows — confirm the ~210 MB default size is acceptable (the #15 concern).
