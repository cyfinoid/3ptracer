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

        // Injectable for tests (defaults to dynamic import of the vendored bundle)
        this.webllmLoader = options.webllmLoader || null;
        // Injectable runtime source list + importer for the CDN fallback chain
        this.runtimeUrls = options.runtimeUrls || null;
        this.runtimeImport = options.runtimeImport || null;

        // Injectable DNS analyzer (used by chat tools; set by analysis-controller)
        this.dnsAnalyzer = options.dnsAnalyzer || null;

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
     * @param {string} text - User prompt text
     * @param {Function} onChunk - Receives cumulative text
     * @param {Object} options - Optional { responseConstraint, systemPrompt }
     */
    async promptChrome(text, onChunk = () => {}, options = {}) {
        const systemPrompt = options.systemPrompt !== undefined ? options.systemPrompt : null;
        if (!this.promptSession || this.promptSessionSystemPrompt !== systemPrompt) {
            if (this.promptSession && typeof this.promptSession.destroy === 'function') {
                this.promptSession.destroy();
            }
            const promptAPI = this.getPromptAPI();
            this.promptSession = await promptAPI.create({
                initialPrompts: systemPrompt
                    ? [{ role: 'system', content: systemPrompt }]
                    : [],
                monitor(m) {
                    m.addEventListener('downloadprogress', (e) => {
                        onChunk(`Downloading model... ${Math.round(e.loaded * 100)}%`);
                    });
                }
            });
            this.promptSessionSystemPrompt = systemPrompt;
        }

        if (options.responseConstraint) {
            // Structured output - non-streaming path
            return await this.promptSession.prompt(text, {
                responseConstraint: options.responseConstraint
            });
        }

        let full = '';
        const stream = this.promptSession.promptStreaming(text);
        for await (const chunk of stream) {
            full = chunk; // promptStreaming yields cumulative text
            onChunk(full);
        }
        return full;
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
