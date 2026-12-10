// AI Analyzer - On-device AI augmentation (Issue #15)
//
// Client-side only (AGENTS.md Core Principle #1): inference runs either in
// Chrome built-in AI (Summarizer API / Prompt API, on-device Gemini Nano) or in
// a small model the user explicitly downloads once (WebLLM, WebGPU/WASM).
// Analysis data never leaves the device; no AI code touches the DNS pipeline.
//
// The WebLLM runtime is lazy-loaded from js/vendor/web-llm.esm.js only when the
// user asks for it - it is not fetched at page load.
class AIAnalyzer {
    constructor(options = {}) {
        // Chrome built-in AI sessions (created on demand, one per purpose)
        this.summarizerSession = null;
        this.promptSession = null;
        this.promptSessionSystemPrompt = null;

        // WebLLM engine - created only after the user clicks "Load model"
        this.webllmEngine = null;
        this.webllmModelId = null;

        // Transformers.js engine (chat.html WebGPU models) - created only
        // after an explicit model load; see the TJS section below.
        this.tjsEngine = null;
        this.tjsModelId = null;

        // Injectable for tests (defaults to dynamic import of the vendored bundle)
        this.webllmLoader = options.webllmLoader || null;
        // Injectable runtime source list + importer for the CDN fallback chain
        this.runtimeUrls = options.runtimeUrls || null;
        this.runtimeImport = options.runtimeImport || null;
        // Transformers.js injectables (runtime loader/importer) + Cache API
        // factory so model-cache checks run in Node tests without a browser.
        this.tjsLoader = options.tjsLoader || null;
        this.tjsRuntimeUrls = options.tjsRuntimeUrls || null;
        this.tjsRuntimeImport = options.tjsRuntimeImport || null;
        this.cacheFactory = options.cacheFactory !== undefined
            ? options.cacheFactory
            : (typeof caches !== 'undefined' ? caches : null);

        // Injectable DNS analyzer (used by chat tools; set by analysis-controller)
        this.dnsAnalyzer = options.dnsAnalyzer || null;

        // Chrome Prompt API stall watchdog window (see promptChrome). 0 disables.
        this.chromeStallTimeoutMs = options.chromeStallTimeoutMs !== undefined
            ? options.chromeStallTimeoutMs
            : AIAnalyzer.CHROME_STALL_TIMEOUT_MS;

        // Last completed analysis context (set via setContext)
        this.context = null;

        // Cap the digest fed to small on-device models
        this.maxDigestChars = 12000;
    }

    // Vendored WebLLM runtime - fetched only on demand (not precached by sw.js).
    // NOTE: dynamic import() inside an external classic script resolves against
    // the SCRIPT's own URL (js/ai-analyzer.js), not the document - so this path
    // is relative to the script ('./vendor/...' = js/vendor/), and
    // loadWebLLMModule() turns it into an absolute URL via the script element's
    // src. Two shipped bugs are guarded by the regression test: a bare
    // specifier fails with "Failed to resolve module specifier", and a
    // page-relative './js/vendor/...' resolves to js/js/vendor/... (404).
    // WebLLM runtime sources, tried in order - mirrors the standalone test
    // page's proven pattern (esm.run CDN first: the latest 0.2.x has GPU-compat
    // fixes missing from the older vendored bundle; the vendored file remains
    // as the offline fallback once the SW runtime-caches it). The vendored URL
    // is absolute via resolveWebLLMUrl() (script-anchored).
    static get RUNTIME_SOURCES() {
        return [
            'https://esm.run/@mlc-ai/web-llm',
            'https://esm.sh/@mlc-ai/web-llm',
            AIAnalyzer.resolveWebLLMUrl()
        ];
    }

    /**
     * Resolve the vendored WebLLM bundle to an absolute URL, anchored on the
     * ai-analyzer.js script element's own src (falls back to the document
     * base if the element cannot be found). Immune to which page loads it.
     * @returns {string} Absolute module URL
     */
    static resolveWebLLMUrl() {
        const scriptEl = typeof document !== 'undefined'
            ? document.querySelector('script[src*="ai-analyzer"]')
            : null;
        const base = scriptEl?.src || (typeof document !== 'undefined' ? document.baseURI : '');
        return new URL('./vendor/web-llm.esm.js', base).href;
    }

    // Model catalog - default first; bigger options can be exposed later
    static get MODEL_CATALOG() {
        return [
            { id: 'SmolLM2-360M-Instruct-q4f16_1-MLC', label: 'SmolLM2 360M', sizeLabel: '~210 MB download' },
            { id: 'Llama-3.2-1B-Instruct-q4f16_1-MLC', label: 'Llama 3.2 1B', sizeLabel: '~700 MB download' }
        ];
    }

    static get DEFAULT_MODEL_ID() {
        return 'SmolLM2-360M-Instruct-q4f16_1-MLC';
    }

    /**
     * Detect which on-device engines are usable in this browser.
     * @returns {Promise<{chromeSummarizer: string, chromePrompt: string, webgpu: boolean}>}
     *   Availability strings follow the Chrome API values:
     *   'unsupported' | 'unavailable' | 'downloadable' | 'downloading' | 'available'
     */
    async detectEngines() {
        const result = {
            chromeSummarizer: 'unsupported',
            chromePrompt: 'unsupported',
            webgpu: false
        };

        try {
            if (typeof self.Summarizer !== 'undefined') {
                result.chromeSummarizer = await self.Summarizer.availability();
            }
        } catch (error) {
            result.chromeSummarizer = 'unavailable';
        }

        const promptAPI = this.getPromptAPI();
        if (promptAPI) {
            try {
                result.chromePrompt = await promptAPI.availability();
            } catch (error) {
                result.chromePrompt = 'unavailable';
            }
        }

        try {
            result.webgpu = typeof navigator !== 'undefined' && !!navigator.gpu;
        } catch (error) {
            result.webgpu = false;
        }

        return result;
    }

    /**
     * Resolve the Chrome Prompt API surface (name changed across Chrome versions).
     * @returns {object|null} The Prompt API namespace, or null when unsupported
     */
    getPromptAPI() {
        if (typeof self.LanguageModel !== 'undefined') {
            return self.LanguageModel;
        }
        if (typeof self.ai !== 'undefined' && self.ai && typeof self.ai.languageModel !== 'undefined') {
            return self.ai.languageModel;
        }
        return null;
    }

    /**
     * Store the last completed analysis so the AI features operate on current data.
     * Called by analysis-controller after results are displayed.
     * @param {Object} processedData - Processed analysis results
     * @param {Object} securityResults - Security analysis results
     * @param {Array} interestingFindings - Infrastructure findings
     */
    setContext(processedData, securityResults, interestingFindings) {
        this.context = {
            processedData: processedData || null,
            securityResults: securityResults || null,
            interestingFindings: interestingFindings || []
        };
    }

    // ==========================================
    // Deterministic summary (M0 - no AI involved)
    // ==========================================

    /**
     * Map a service entry (or name) to its vendor, mirroring the grouping used
     * by ui-renderer.getVendorFromService so AI output matches the UI.
     * @param {Object|string} service - Service entry object or service name
     * @returns {string} Vendor name
     */
    getVendorFromService(service) {
        const name = typeof service === 'string' ? service : String(service?.name || '');
        if (name.includes('Microsoft')) return 'Microsoft';
        if (name.includes('Amazon') || name.includes('AWS')) return 'Amazon AWS';
        if (name.includes('ProofPoint')) return 'ProofPoint';
        if (name.includes('Google')) return 'Google';
        if (name.includes('Cloudflare')) return 'Cloudflare';
        if (name.includes('DigitalOcean')) return 'DigitalOcean';
        if (name.includes('Linode')) return 'Linode';
        if (name.includes('Hetzner')) return 'Hetzner';
        return 'Other';
    }

    /**
     * Build a deterministic exposure summary from the current context.
     * Pure function over the analysis data - same input, same output, no model.
     * @returns {Object|null} Summary object, or null when no context is set
     */
    buildDeterministicSummary() {
        if (!this.context || !this.context.processedData) {
            return null;
        }

        const processedData = this.context.processedData;
        const securityResults = this.context.securityResults || {};
        const stats = processedData.stats || {};

        // Services Map is keyed by service key; values are service entries
        // ({name, category, sourceSubdomains, ...}) - group by vendor
        const vendorCounts = {};
        if (processedData.services instanceof Map) {
            for (const [, service] of processedData.services) {
                const vendor = this.getVendorFromService(service);
                vendorCounts[vendor] = (vendorCounts[vendor] || 0) + 1;
            }
        } else if (Array.isArray(processedData.services)) {
            for (const service of processedData.services) {
                const vendor = this.getVendorFromService(service);
                vendorCounts[vendor] = (vendorCounts[vendor] || 0) + 1;
            }
        }
        const topVendors = Object.entries(vendorCounts)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 5)
            .map(([vendor, count]) => ({ vendor: vendor, count: count }));

        // Security issue counts by risk
        const riskCounts = { high: 0, medium: 0, low: 0 };
        const issueBuckets = [
            securityResults.dnsIssues,
            securityResults.emailIssues,
            securityResults.cloudIssues,
            securityResults.takeovers
        ];
        for (const bucket of issueBuckets) {
            for (const issue of (Array.isArray(bucket) ? bucket : [])) {
                if (issue && riskCounts[issue.risk] !== undefined) {
                    riskCounts[issue.risk]++;
                }
            }
        }

        // Infrastructure findings (top 3 titles)
        const findings = Array.isArray(this.context.interestingFindings)
            ? this.context.interestingFindings.slice(0, 3).map(f => f?.title || f?.type || 'Finding')
            : [];

        return {
            domain: stats.domain || processedData.domain || null,
            analysisMode: stats.analysisMode || null,
            totalSubdomains: stats.totalSubdomains || 0,
            totalServices: stats.totalServices || 0,
            topVendors: topVendors,
            riskCounts: riskCounts,
            dnssecStatus: securityResults.dnssec?.status || null,
            daneEnabled: !!securityResults.daneTLSA?.enabled,
            mtaStsEnabled: !!securityResults.mtaSts?.enabled,
            spfPresent: !!(securityResults.spfChainAnalysis?.spfRecord),
            interestingFindingsTop: findings,
            sovereigntyCountries: this.countSovereigntyCountries(processedData.sovereigntyAnalysis)
        };
    }

    /**
     * Count distinct countries from the sovereignty analysis.
     * @param {Object} sovereigntyAnalysis - Sovereignty analysis block
     * @returns {number|null} Distinct country count, or null when unavailable
     */
    countSovereigntyCountries(sovereigntyAnalysis) {
        if (!sovereigntyAnalysis) return null;
        // Real pipeline shape: sovereigntyAnalysis.statistics.uniqueCountries
        if (typeof sovereigntyAnalysis.statistics?.uniqueCountries === 'number') {
            return sovereigntyAnalysis.statistics.uniqueCountries;
        }
        const candidates = [
            sovereigntyAnalysis.summary?.countries,
            sovereigntyAnalysis.summary?.uniqueCountries,
            sovereigntyAnalysis.countries
        ];
        for (const value of candidates) {
            if (typeof value === 'number') return value;
            if (Array.isArray(value)) return value.length;
        }
        return null;
    }

    // ==========================================
    // Digest for models (compact, factual, capped)
    // ==========================================

    /**
     * Build the compact plain-text digest fed to the model.
     * Contains only facts from the analysis - the model is instructed not to
     * invent data beyond this input.
     * @returns {string} Digest text (capped at maxDigestChars)
     */
    buildDigest() {
        const summary = this.buildDeterministicSummary();
        if (!summary) return '';

        const lines = [];
        lines.push(`Domain: ${summary.domain || 'unknown'}`);
        lines.push(`Analysis mode: ${summary.analysisMode || 'standard'}`);
        lines.push(`Subdomains discovered: ${summary.totalSubdomains}`);
        lines.push(`Third-party services detected: ${summary.totalServices}`);
        if (summary.topVendors.length > 0) {
            lines.push(`Top vendors: ${summary.topVendors.map(v => `${v.vendor} (${v.count})`).join(', ')}`);
        }
        lines.push(`Security issues by risk: high=${summary.riskCounts.high}, medium=${summary.riskCounts.medium}, low=${summary.riskCounts.low}`);
        lines.push(`DNSSEC: ${summary.dnssecStatus || 'unknown'}; DANE/TLSA: ${summary.daneEnabled ? 'enabled' : 'not configured'}; MTA-STS: ${summary.mtaStsEnabled ? 'enabled' : 'not configured'}; SPF: ${summary.spfPresent ? 'present' : 'missing'}`);
        if (summary.sovereigntyCountries !== null) {
            lines.push(`Infrastructure spread over ${summary.sovereigntyCountries} countries`);
        }
        for (const finding of summary.interestingFindingsTop) {
            lines.push(`Notable: ${finding}`);
        }

        const digest = lines.join('\n');
        return digest.length > this.maxDigestChars
            ? digest.slice(0, this.maxDigestChars)
            : digest;
    }

    // ==========================================
    // AI summary (M1/M2 - engine of choice)
    // ==========================================

    /**
     * Generate the AI exposure summary with the best available engine.
     * Order: Chrome Summarizer > Chrome Prompt API > WebLLM (if loaded). If an
     * engine fails at runtime (e.g. model purged from the Chrome profile), the
     * next engine in the ladder is tried before giving up.
     * @param {Object} handlers - { onChunk(fullText), onStatus(message) }
     * @returns {Promise<{engine: string, text: string}>}
     * @throws {Error} with .code = 'NO_ENGINE' | 'NO_CONTEXT' | engine-specific
     */
    async generateSummary(handlers = {}) {
        const onChunk = typeof handlers.onChunk === 'function' ? handlers.onChunk : () => {};
        const onStatus = typeof handlers.onStatus === 'function' ? handlers.onStatus : () => {};

        if (!this.context || !this.context.processedData) {
            const error = new Error('No analysis results available to summarize.');
            error.code = 'NO_CONTEXT';
            throw error;
        }

        const digest = this.buildDigest();
        const engines = await this.detectEngines();
        const sharedContext = 'Third-party and DNS exposure analysis of a single domain for a technical audience. Use only facts present in the input; do not speculate or invent data.';
        const errors = [];

        // 1. Chrome Summarizer API (widest built-in availability)
        if (['available', 'downloadable', 'downloading'].includes(engines.chromeSummarizer)) {
            try {
                onStatus(engines.chromeSummarizer === 'available'
                    ? 'Summarizing with Chrome on-device model...'
                    : 'Downloading Chrome on-device model (one-time)...');
                const text = await this.summarizeWithChrome(digest, sharedContext, onChunk);
                return { engine: 'Chrome built-in AI (Summarizer)', text: text };
            } catch (error) {
                if (window.logger) window.logger.debug('Summarizer engine failed, trying next:', error);
                errors.push(`Summarizer: ${error.message}`);
            }
        }

        // 2. Chrome Prompt API
        if (['available', 'downloadable', 'downloading'].includes(engines.chromePrompt)) {
            try {
                onStatus(engines.chromePrompt === 'available'
                    ? 'Summarizing with Chrome on-device model...'
                    : 'Downloading Chrome on-device model (one-time)...');
                const text = await this.promptChrome(
                    `Summarize this DNS/third-party exposure analysis in 5-8 key points:\n\n${digest}`,
                    onChunk);
                return { engine: 'Chrome built-in AI (Prompt)', text: text };
            } catch (error) {
                if (window.logger) window.logger.debug('Prompt API engine failed, trying next:', error);
                errors.push(`Prompt API: ${error.message}`);
            }
        }

        // 3. WebLLM (only if the user already loaded the model)
        if (this.webllmEngine) {
            try {
                onStatus('Summarizing with the downloaded on-device model...');
                const text = await this.promptWebLLM(
                    `Summarize this DNS/third-party exposure analysis in 5-8 key points:\n\n${digest}`,
                    onChunk);
                return { engine: `WebLLM (${this.webllmModelId})`, text: text };
            } catch (error) {
                if (window.logger) window.logger.debug('WebLLM engine failed:', error);
                errors.push(`WebLLM: ${error.message}`);
            }
        }

        const error = errors.length > 0
            ? new Error(`On-device summarization failed. ${errors.join(' | ')}`)
            : new Error('No on-device AI engine is available in this browser. You can download a small model to enable this feature.');
        error.code = errors.length > 0 ? 'ENGINE_FAILED' : 'NO_ENGINE';
        error.engines = engines;
        throw error;
    }

    /**
     * Summarize with the Chrome Summarizer API.
     * Must be called from a user gesture the first time ('downloadable' state
     * requires user activation to start the one-time model download).
     */
    async summarizeWithChrome(digest, sharedContext, onChunk) {
        if (this.summarizerSession && typeof this.summarizerSession.destroy === 'function') {
            this.summarizerSession.destroy();
        }
        this.summarizerSession = await self.Summarizer.create({
            type: 'key-points',
            format: 'markdown',
            length: 'medium',
            sharedContext: sharedContext,
            expectedInputLanguages: ['en'],
            outputLanguage: 'en',
            monitor(m) {
                m.addEventListener('downloadprogress', (e) => {
                    onChunk(`Downloading model... ${Math.round(e.loaded * 100)}%`);
                });
            }
        });

        let text = '';
        const stream = this.summarizerSession.summarizeStreaming(digest);
        for await (const chunk of stream) {
            text += chunk;
            onChunk(text);
        }
        return text;
    }

    /**
     * Prompt the Chrome Prompt API (streaming). A session is created lazily;
     * when a different system prompt is requested than the live session has,
     * the session is recreated so the new system prompt takes effect.
     *
     * Every pending await (session create, prompt, stream chunk) is wrapped in
     * a stall watchdog: Chrome can hang INDEFINITELY here with no exception -
     * observed live when the built-in model is present but session creation
     * deadlocks after "Downloading model... 100%" (stale session lock / model
     * needs a relaunch). On a stall the session is destroyed, one automatic
     * retry is made, and only a second stall surfaces an actionable error.
     * @param {string} text - User prompt text
     * @param {Function} onChunk - Receives cumulative text and download progress
     * @param {Object} options - Optional { responseConstraint, systemPrompt, stallTimeoutMs }
     */
    async promptChrome(text, onChunk = () => {}, options = {}) {
        const systemPrompt = options.systemPrompt !== undefined ? options.systemPrompt : null;
        const stallTimeoutMs = options.stallTimeoutMs !== undefined
            ? options.stallTimeoutMs
            : this.chromeStallTimeoutMs;

        for (let attempt = 0; attempt < 2; attempt++) {
            const activity = { last: Date.now() };
            const touch = () => { activity.last = Date.now(); };
            const abortController = (typeof AbortController !== 'undefined') ? new AbortController() : null;
            try {
                if (!this.promptSession || this.promptSessionSystemPrompt !== systemPrompt) {
                    if (this.promptSession && typeof this.promptSession.destroy === 'function') {
                        this.promptSession.destroy();
                    }
                    const promptAPI = this.getPromptAPI();
                    const createPromise = promptAPI.create({
                        initialPrompts: systemPrompt
                            ? [{ role: 'system', content: systemPrompt }]
                            : [],
                        signal: abortController ? abortController.signal : undefined,
                        monitor(m) {
                            m.addEventListener('downloadprogress', (e) => {
                                touch();
                                onChunk(`Downloading model... ${Math.round(e.loaded * 100)}%`);
                            });
                        }
                    });
                    this.promptSession = await this.raceStall(createPromise, stallTimeoutMs, activity, abortController);
                    this.promptSessionSystemPrompt = systemPrompt;
                    touch();
                }

                if (options.responseConstraint) {
                    // Structured output - non-streaming path
                    const result = await this.raceStall(
                        this.promptSession.prompt(text, {
                            responseConstraint: options.responseConstraint
                        }),
                        stallTimeoutMs, activity, abortController
                    );
                    touch();
                    return result;
                }

                let full = '';
                const stream = this.promptSession.promptStreaming(text);
                const iterator = stream[Symbol.asyncIterator]();
                // Manual iteration so every next() is stall-watched; the
                // promise-based race cannot wrap a for/await loop directly.
                while (true) {
                    const next = await this.raceStall(iterator.next(), stallTimeoutMs, activity, abortController);
                    if (next.done) break;
                    touch();
                    full = next.value; // promptStreaming yields cumulative text
                    onChunk(full);
                }
                return full;
            } catch (error) {
                if (error && error.code === 'CHROME_MODEL_STALLED' && attempt === 0) {
                    // First stall: destroy the (possibly deadlocked) session and
                    // retry once with a fresh one - the lock clears sometimes.
                    if (window.logger) window.logger.debug('Chrome model stalled, retrying once with a fresh session:', error);
                    this.resetPromptSession();
                    continue;
                }
                throw error;
            }
        }
    }

    /**
     * Reject with CHROME_MODEL_STALLED when the wrapped promise neither
     * resolves nor shows activity (download progress / chunks) within
     * stallTimeoutMs. The underlying promise is NOT cancellable in general -
     * the abort signal is passed to create() where supported; rejection here
     * just stops OUR await. The watchdog polls instead of a fixed timer so
     * active downloads are never mistaken for stalls.
     * @private
     */
    raceStall(promise, stallTimeoutMs, activity, abortController) {
        if (!(stallTimeoutMs > 0)) return promise;
        let pollTimer = null;
        const stall = new Promise((_, reject) => {
            pollTimer = setInterval(() => {
                if (Date.now() - activity.last <= stallTimeoutMs) return;
                clearInterval(pollTimer);
                const error = new Error(AIAnalyzer.chromeStallMessage(stallTimeoutMs));
                error.code = 'CHROME_MODEL_STALLED';
                if (abortController) {
                    try { abortController.abort(); } catch (e) { /* best effort */ }
                }
                reject(error);
            }, Math.min(2000, Math.max(50, Math.round(stallTimeoutMs / 4))));
        });
        return Promise.race([
            promise.finally(() => { if (pollTimer) clearInterval(pollTimer); }),
            stall
        ]);
    }

    /**
     * Reset the Chrome prompt session (used when switching context/system prompt).
     */
    resetPromptSession() {
        if (this.promptSession && typeof this.promptSession.destroy === 'function') {
            this.promptSession.destroy();
        }
        this.promptSession = null;
        this.promptSessionSystemPrompt = null;
    }

    // ==========================================
    // WebLLM engine (M2 - user-downloaded model)
    // ==========================================

    /**
     * Load the WebLLM engine with the requested model. Downloads model weights
     * on first use (user-initiated, one-time) and keeps them in the origin cache.
     * @param {Object} options - { onProgress(progressObj), modelId }
     * @returns {Promise<{modelId: string}>}
     */
    async loadWebLLM(options = {}) {
        const modelId = options.modelId || AIAnalyzer.DEFAULT_MODEL_ID;
        const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};

        if (this.webllmEngine && this.webllmModelId === modelId) {
            return { modelId: this.webllmModelId, cached: true };
        }

        if (!navigator.gpu) {
            const error = new Error('WebGPU is not available in this browser.');
            error.code = 'NO_WEBGPU';
            throw error;
        }

        onProgress({ status: 'Loading WebLLM runtime...' });
        const webllm = await this.loadWebLLMModule();

        onProgress({ status: `Initializing ${modelId} (downloads on first use)...` });
        this.webllmEngine = await webllm.CreateMLCEngine(modelId, {
            initProgressCallback: (report) => onProgress({ status: report.text || '', progress: report.progress ?? null })
        });
        this.webllmModelId = modelId;
        return { modelId: this.webllmModelId, cached: false };
    }

    /**
     * Import the vendored WebLLM runtime. Injectable in tests via
     * constructor option `webllmLoader`.
     * @returns {Promise<Object>} The WebLLM module namespace
     */
    async loadWebLLMModule() {
        if (this.webllmLoader) {
            return await this.webllmLoader();
        }
        return await this.importRuntimeFirstAvailable(this.runtimeUrls || AIAnalyzer.RUNTIME_SOURCES, this.runtimeImport);
    }

    /**
     * Try each runtime source in order; first successful import wins. All
     * failures are aggregated into one error with per-source reasons.
     * Exposed as a separate method so tests can inject a fake importer.
     * @param {string[]} urls
     * @param {Function} doImport - dynamic import function (injectable)
     * @returns {Promise<Object>} The WebLLM module namespace
     */
    async importRuntimeFirstAvailable(urls, doImport) {
        const importer = doImport || ((url) => import(url));
        const failures = [];
        for (const url of urls) {
            try {
                if (window.logger) window.logger.debug(`Loading WebLLM runtime from ${url}`);
                const mod = await importer(url);
                if (window.logger) window.logger.debug(`WebLLM runtime loaded from ${url}`);
                return mod;
            } catch (error) {
                failures.push(`${url}: ${error && error.message ? error.message : error}`);
                if (window.logger) window.logger.debug(`WebLLM runtime source failed (${url}):`, error);
            }
        }
        const error = new Error(`All WebLLM runtime sources failed: ${failures.join(' | ')}`);
        error.code = 'RUNTIME_LOAD_FAILED';
        throw error;
    }

    /**
     * Run a plain prompt through the loaded WebLLM engine (streaming).
     * @param {string} text - Prompt text
     * @param {Function} onChunk - Receives cumulative text
     */
    async promptWebLLM(text, onChunk = () => {}) {
        if (!this.webllmEngine) {
            const error = new Error('The on-device model has not been downloaded yet.');
            error.code = 'MODEL_NOT_LOADED';
            throw error;
        }

        let full = '';
        const chunks = await this.webllmEngine.chat.completions.create({
            messages: [
                { role: 'system', content: 'You summarize DNS and third-party exposure analysis. Use only facts from the input; never invent data.' },
                { role: 'user', content: text }
            ],
            stream: true
        });
        for await (const chunk of chunks) {
            const delta = chunk?.choices?.[0]?.delta?.content || '';
            if (delta) {
                full += delta;
                onChunk(full);
            }
        }
        return full;
    }

    /**
     * Run a multi-message chat through the loaded WebLLM engine (non-streaming;
     * used by the chat agent loop where each iteration is a full transcript).
     * @param {Array<{role: string, content: string}>} messages - Full transcript
     * @param {Function} onChunk - Receives cumulative text
     * @returns {Promise<string>} Complete response text
     */
    async chatWebLLM(messages, onChunk = () => {}) {
        if (!this.webllmEngine) {
            const error = new Error('The on-device model has not been downloaded yet.');
            error.code = 'MODEL_NOT_LOADED';
            throw error;
        }

        let full = '';
        const chunks = await this.webllmEngine.chat.completions.create({
            messages: messages,
            stream: true
        });
        for await (const chunk of chunks) {
            const delta = chunk?.choices?.[0]?.delta?.content || '';
            if (delta) {
                full += delta;
                onChunk(full);
            }
        }
        return full;
    }

    /**
     * Whether a WebLLM model is already loaded in this session.
     * @returns {boolean}
     */
    hasWebLLMEngine() {
        return !!this.webllmEngine;
    }

    // ==========================================
    // Transformers.js engine (chat.html WebGPU models)
    // ==========================================
    // The chat page's model catalog (Spark-X2.6 1.7B, MiniCPM5 1B, SmolLM2
    // 360M) is published as ONNX/WebGPU weights for transformers.js
    // (onnxruntime-web); no MLC builds exist for them, so WebLLM cannot load
    // them. Same privacy posture as the WebLLM engine: weights are fetched
    // once on an explicit user action, cached by the browser's Cache API,
    // and inference runs entirely on-device.

    // Transformers.js runtime sources, tried in order (pinned version - the
    // model builds are validated against this line; see API_SOURCES.md).
    // No vendored copy: the runtime always fetches its WebGPU wasm binaries
    // from the CDN anyway, so vendoring the JS alone would not remove the
    // network dependency.
    static get TJS_RUNTIME_SOURCES() {
        return [
            'https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2/+esm',
            'https://esm.sh/@huggingface/transformers@4.3.2',
            'https://cdn.jsdelivr.net/npm/@huggingface/transformers@4.3.2/dist/transformers.web.js'
        ];
    }

    /** Cache API store transformers.js keeps model weights in (v3/v4). */
    static get TJS_CACHE_NAME() {
        return 'transformers-cache';
    }

    /**
     * No-progress window after which a Chrome Prompt API await is declared
     * stalled. Ongoing downloads/streaming constantly reset the window, so
     * only a genuinely dead call trips it.
     */
    static get CHROME_STALL_TIMEOUT_MS() {
        return 45000;
    }

    /**
     * Actionable guidance for a stalled built-in model (deadlocked session
     * create/prompt with no exception - observed after "Downloading model
     * ... 100%" when the model needs a browser relaunch or another tab holds
     * the session lock).
     * @param {number} stallTimeoutMs
     * @returns {string}
     */
    static chromeStallMessage(stallTimeoutMs) {
        return 'Chrome\'s built-in model stalled (no progress for ' + Math.round(stallTimeoutMs / 1000) + 's; one automatic retry already failed). ' +
            'Fix: close other tabs using it, check chrome://on-device-internals, or relaunch Chrome - ' +
            'or load one of the WebGPU models below instead.';
    }

    /**
     * Import the Transformers.js runtime (first available source wins).
     * Injectable in tests via the `tjsLoader` constructor option.
     * @returns {Promise<Object>} The transformers module namespace
     */
    async loadTJSRuntime() {
        if (this.tjsLoader) {
            return await this.tjsLoader();
        }
        return await this.importRuntimeFirstAvailable(
            this.tjsRuntimeUrls || AIAnalyzer.TJS_RUNTIME_SOURCES,
            this.tjsRuntimeImport
        );
    }

    /**
     * Load a transformers.js text-generation pipeline for the requested repo.
     * Downloads weights on first use (explicit user action) and keeps them in
     * the browser's Cache API store for later visits.
     * @param {Object} options - { repoId, dtype, device, onProgress({status, progress}) }
     * @returns {Promise<{modelId: string, dtype: string}>}
     */
    async loadTransformersJS(options = {}) {
        const repoId = String(options.repoId || '');
        if (!repoId) {
            const error = new Error('No model repository specified.');
            error.code = 'MODEL_NOT_SPECIFIED';
            throw error;
        }
        const dtype = options.dtype || 'q4';
        const device = options.device || 'webgpu';
        const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};

        if (this.tjsEngine && this.tjsModelId === repoId) {
            return { modelId: this.tjsModelId, dtype: dtype, cached: true };
        }

        if (!navigator.gpu) {
            const error = new Error('WebGPU is not available in this browser.');
            error.code = 'NO_WEBGPU';
            throw error;
        }

        onProgress({ status: 'Loading Transformers.js runtime...', progress: null });
        const tjs = await this.loadTJSRuntime();
        // Environments without the Cache API (some browsers under file://):
        // transformers.js throws "Browser cache is not available" if its
        // browser-cache flag stays on - disable it so weights load uncached
        // (re-downloaded next session) instead of failing outright.
        if (!this.cacheFactory && tjs.env && 'useBrowserCache' in tjs.env) {
            tjs.env.useBrowserCache = false;
        }

        onProgress({ status: `Initializing ${repoId} (downloads on first use)...`, progress: null });
        const generator = await tjs.pipeline('text-generation', repoId, {
            device: device,
            dtype: dtype,
            progress_callback: (info) => {
                // transformers.js emits {status: initiate|download|progress|done,
                // file, loaded, total, progress}; surface a compact line.
                if (!info) return;
                if (info.status === 'progress' && typeof info.total === 'number' && info.total > 0) {
                    const pct = Math.round(((info.loaded || 0) / info.total) * 100);
                    const file = String(info.file || '').split('/').pop() || 'model';
                    onProgress({ status: `Downloading ${file}... ${pct}%`, progress: pct });
                } else if (info.status === 'done' && info.file) {
                    onProgress({ status: `Downloaded ${String(info.file).split('/').pop()}`, progress: null });
                }
            }
        });
        // Switching models: only one pipeline can occupy the GPU at a time.
        // Explicitly free the previous session's resources; the new model's
        // weights (and all other cached models) stay in the browser cache.
        const previous = this.tjsEngine;
        if (previous && typeof previous.generator?.dispose === 'function') {
            try {
                await previous.generator.dispose();
            } catch (error) {
                if (window.logger) window.logger.debug('Previous model dispose skipped:', error);
            }
        }
        this.tjsEngine = { generator: generator, repoId: repoId, dtype: dtype };
        this.tjsModelId = repoId;
        return { modelId: this.tjsModelId, dtype: dtype, cached: false };
    }

    /**
     * Run a multi-message chat through the loaded transformers.js pipeline
     * (non-streaming; used by the chat agent loop where each iteration is a
     * full transcript). Greedy decoding: the agent loop needs stable JSON.
     * @param {Array<{role: string, content: string}>} messages - Full transcript
     * @param {Function} onChunk - Receives the complete text once (kept for
     *   interface parity with chatWebLLM)
     * @returns {Promise<string>} Assistant response text
     */
    async chatTJS(messages, onChunk = () => {}) {
        if (!this.tjsEngine) {
            const error = new Error('The on-device model has not been loaded yet.');
            error.code = 'MODEL_NOT_LOADED';
            throw error;
        }
        const output = await this.tjsEngine.generator(messages, {
            do_sample: false,
            max_new_tokens: 512
        });
        const generated = output?.[0]?.generated_text;
        // pipeline returns the full transcript ending with the assistant turn
        const last = Array.isArray(generated) ? generated[generated.length - 1] : generated;
        const text = (last && typeof last === 'object') ? String(last.content || '') : String(last || '');
        onChunk(text);
        return text;
    }

    /** Whether a transformers.js model is already loaded in this session. */
    hasTJSEngine() {
        return !!this.tjsEngine;
    }

    /**
     * Open the transformers.js Cache API store (null when unavailable, e.g.
     * insecure contexts or tests without a cacheFactory).
     * @private
     */
    async getTJSCache() {
        if (!this.cacheFactory || typeof this.cacheFactory.open !== 'function') return null;
        try {
            return await this.cacheFactory.open(AIAnalyzer.TJS_CACHE_NAME);
        } catch (error) {
            if (window.logger) window.logger.debug('TJS cache open failed:', error);
            return null;
        }
    }

    /**
     * Check which of the given model repositories already have weights in the
     * browser cache (transformers.js Cache API store). Read-only.
     * @param {string[]} repoIds
     * @returns {Promise<Object<string, boolean>>} repoId -> cached
     */
    async getTJSCachedRepos(repoIds) {
        const out = {};
        for (const repoId of repoIds) out[repoId] = false;
        const cache = await this.getTJSCache();
        if (!cache) return out;
        let keys = [];
        try {
            keys = await cache.keys();
        } catch (error) {
            if (window.logger) window.logger.debug('TJS cache scan failed:', error);
            return out;
        }
        const urls = keys.map(k => String(k && k.url ? k.url : k));
        for (const repoId of repoIds) {
            // transformers.js keys cached entries by the resolved file URL
            // (https://huggingface.co/<repo>/resolve/main/<file>)
            out[repoId] = urls.some(url => url.includes(`/${repoId}/`));
        }
        return out;
    }

    /**
     * Delete the cached weight files of one model repo (user-initiated).
     * @param {string} repoId
     * @returns {Promise<{deleted: boolean, files: number}>}
     */
    async deleteTJSModel(repoId) {
        const cache = await this.getTJSCache();
        if (!cache) return { deleted: false, files: 0 };
        let keys = [];
        try {
            keys = await cache.keys();
        } catch (error) {
            return { deleted: false, files: 0 };
        }
        let files = 0;
        for (const request of keys) {
            const url = String(request && request.url ? request.url : request);
            if (url.includes(`/${repoId}/`)) {
                if (await cache.delete(request)) files++;
            }
        }
        return { deleted: files > 0, files: files };
    }

    /**
     * Create (or reuse) the Chrome Prompt API session, showing one-time model
     * download progress. Used by the chat page's "Chrome built-in model" card
     * when availability() reports 'downloadable' - the create() call needs a
     * user gesture, which the card's button provides.
     * @param {Function} onChunk - Receives cumulative status text
     * @returns {Promise<boolean>} true when the session is ready afterwards
     */
    async warmChromePrompt(onChunk = () => {}) {
        if (this.promptSession && this.promptSessionSystemPrompt === null) {
            return true;
        }
        this.resetPromptSession();
        const promptAPI = this.getPromptAPI();
        if (!promptAPI) return false;
        // The session is stored so the reuse guard above works and the first
        // chat question does not build a second session; promptChrome()
        // replaces it (with its own system prompt) on the next ask.
        this.promptSession = await promptAPI.create({
            initialPrompts: [],
            monitor(m) {
                m.addEventListener('downloadprogress', (e) => {
                    onChunk(`Downloading Chrome's built-in model... ${Math.round(e.loaded * 100)}%`);
                });
            }
        });
        this.promptSessionSystemPrompt = null;
        return true;
    }

    // ==========================================
    // Button handlers (UI wiring - safe no-ops when panel absent)
    // ==========================================

    /**
     * Handle the "Generate on-device summary" button click.
     * Streams output into the summary output node via textContent only.
     */
    async handleGenerateSummaryClick() {
        const outputEl = document.getElementById('aiSummaryOutput');
        const statusEl = document.getElementById('aiSummaryStatus');
        const buttonEl = document.getElementById('aiSummaryButton');
        if (!outputEl) return;

        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        const setBusy = (busy) => { if (buttonEl) buttonEl.disabled = busy; };

        setBusy(true);
        outputEl.textContent = '';
        outputEl.style.display = 'none';
        setStatus('Preparing...');

        try {
            const result = await this.generateSummary({
                onChunk: (fullText) => {
                    // textContent only - model output is untrusted
                    outputEl.textContent = fullText;
                    outputEl.style.display = fullText ? 'block' : 'none';
                },
                onStatus: (message) => setStatus(message)
            });
            setStatus(`Done - ${result.engine}. On-device: nothing left your browser.`);
            // Persist the summary alongside the stored analysis (survives reload)
            if (window.storageManager && window.aiChat?.analysisId !== null && window.aiChat?.analysisId !== undefined) {
                try {
                    await window.storageManager.saveAiSummary(
                        window.aiChat.analysisId,
                        window.aiChat.getContextDomain(),
                        { text: result.text, engine: result.engine, createdAt: new Date().toISOString() }
                    );
                } catch (persistError) {
                    if (window.logger) window.logger.debug('Summary persistence failed:', persistError);
                }
            }
        } catch (error) {
            if (error.code === 'NO_ENGINE') {
                setStatus('No on-device AI engine available. Use "Load on-device model" below to download a small model.');
            } else if (error.code === 'NO_CONTEXT') {
                setStatus('Run an analysis first.');
            } else {
                setStatus(`Summary failed: ${error.message}`);
            }
            if (window.logger) window.logger.debug('AI summary failed:', error);
        } finally {
            setBusy(false);
        }
    }

    /**
     * Delete the cached WebLLM model from the origin cache (user-initiated).
     * @returns {Promise<{deleted: boolean}>}
     */
    async deleteWebLLMModel() {
        if (!this.webllmModelId) {
            return { deleted: false };
        }
        const modelId = this.webllmModelId;
        this.webllmEngine = null;
        this.webllmModelId = null;
        try {
            const webllm = await this.loadWebLLMModule();
            if (typeof webllm.deleteModelAllInfoInCache === 'function') {
                await webllm.deleteModelAllInfoInCache(modelId);
            }
            return { deleted: true };
        } catch (error) {
            if (window.logger) window.logger.debug('Model deletion failed:', error);
            return { deleted: false, error: error.message };
        }
    }

    /**
     * Handle the "Delete cached model" button click.
     */
    async handleDeleteModelClick() {
        const statusEl = document.getElementById('aiModelStatus');
        const buttonEl = document.getElementById('aiModelDeleteButton');
        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        const setBusy = (busy) => { if (buttonEl) buttonEl.disabled = busy; };

        setBusy(true);
        try {
            const result = await this.deleteWebLLMModel();
            setStatus(result.deleted
                ? 'Cached model deleted from this site\'s storage.'
                : 'No cached model found for this session.');
        } finally {
            setBusy(false);
        }
    }

    /**
     * Handle the "Load on-device model" button click (WebLLM path).
     */
    async handleLoadModelClick() {
        const statusEl = document.getElementById('aiModelStatus');
        const buttonEl = document.getElementById('aiModelButton');
        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        const setBusy = (busy) => { if (buttonEl) buttonEl.disabled = busy; };

        setBusy(true);
        try {
            const result = await this.loadWebLLM({
                onProgress: (progress) => setStatus(progress.status || 'Loading...')
            });
            setStatus(`Model ready (${result.modelId}). Stored in your browser's cache; nothing was uploaded.`);
        } catch (error) {
            if (error.code === 'NO_WEBGPU') {
                setStatus('WebGPU is not available in this browser - the downloadable model cannot run here.');
            } else {
                setStatus(`Model download failed: ${error.message}`);
            }
            if (window.logger) window.logger.debug('WebLLM load failed:', error);
        } finally {
            setBusy(false);
        }
    }
}

// Single global instance (repo convention: window.<module>).
// Feature-gated: initialized only when AI_CONFIG.ENABLED is true, or when no
// AI_CONFIG is present at all (standalone/test pages define no gate and keep
// working unchanged). index.html/common.js set ENABLED: false to disable.
if (typeof window.AI_CONFIG === 'undefined' || window.AI_CONFIG.ENABLED) {
    window.aiAnalyzer = new AIAnalyzer();
}
