// Chat App - dedicated chat page (chat.html) over stored analyses
//
// Client-side only (AGENTS.md Core Principle #1): the chat runs on an
// on-device model and operates on analyses already saved by StorageManager
// (IndexedDB). Nothing is uploaded; there is no server.
//
// Engine policy (decided with the maintainer, Issue #18 follow-up):
//   1. A portable model the user deliberately loaded wins (works offline).
//   2. Chrome built-in Prompt API when it is 'available' - zero extra
//      download; the WebGPU picker does not even appear in that case.
//   3. Otherwise the WebGPU path (transformers.js / onnxruntime-web):
//      a model already cached from an earlier visit auto-loads at page load,
//      an uncached model downloads only after an explicit button click.
//
// Model catalog (verified against Hugging Face on 2026-12-10; see
// API_SOURCES.md for the repo choices and their caveats):
//   - MiniCPM5 1B (default) - Mike0021/MiniCPM5-1B-ONNX-Web (q4, ~0.9 GB)
//   - Spark-X2.6 1.7B       - mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU
//                             (q4f16, q4 fallback, ~1.2 GB)
//   - SmolLM2 360M (sub-500M) - HuggingFaceTB/SmolLM2-360M-Instruct official
//                             ONNX build (q4f16, q4 fallback, ~270 MB)
class ChatApp {
    constructor(options = {}) {
        // Injectable for tests
        this.storage = options.storage || (typeof window !== 'undefined' ? window.storageManager : null);
        this.aiAnalyzer = options.aiAnalyzer || (typeof window !== 'undefined' ? window.aiAnalyzer : null);
        this.aiChat = options.aiChat || (typeof window !== 'undefined' ? window.aiChat : null);
        this.dnsAnalyzer = null;

        // Page-load engine state (filled by detectEngineState)
        this.adapterFeatures = [];
        this.analyses = [];
        this.currentAnalysisId = null;
        // Monotonic token that invalidates in-flight analysis loads when the
        // user switches domains faster than IndexedDB answers.
        this.loadToken = 0;
    }

    // ==========================================
    // Static, testable decision helpers
    // ==========================================

    static get MODEL_CATALOG() {
        return [
            {
                id: 'minicpm5-1b',
                label: 'MiniCPM5 1B',
                params: '1B params',
                sizeLabel: '~0.9 GB download',
                repoId: 'Mike0021/MiniCPM5-1B-ONNX-Web',
                dtypeF16: 'q4',   // build ships a single q4 ONNX file
                dtypeFallback: 'q4',
                default: true
            },
            {
                id: 'sparkx26-1.7b',
                label: 'Spark-X2.6 1.7B',
                params: '1.7B params',
                sizeLabel: '~1.2 GB download',
                repoId: 'mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU',
                dtypeF16: 'q4f16',
                dtypeFallback: 'q4',
                default: false
            },
            {
                id: 'smollm2-360m',
                label: 'SmolLM2 360M',
                params: '360M params (sub-500M)',
                sizeLabel: '~270 MB download',
                repoId: 'HuggingFaceTB/SmolLM2-360M-Instruct',
                dtypeF16: 'q4f16',
                dtypeFallback: 'q4',
                default: false
            }
        ];
    }

    static get DEFAULT_MODEL_ID() {
        return 'minicpm5-1b';
    }

    static get MODEL_PREF_KEY() {
        return '3ptracer_chat_model';
    }

    /** Tap-to-ask starters shown while a freshly loaded scan has no chat yet. */
    static get SUGGESTED_QUESTIONS() {
        return [
            'Which vendor hosts the most subdomains?',
            'What are the high-risk findings?',
            'Summarize this scan in a few bullet points',
            'Where is the infrastructure located?'
        ];
    }

    static getModel(id) {
        return ChatApp.MODEL_CATALOG.find(m => m.id === id) || null;
    }

    /**
     * Pick the ONNX dtype for a model given the GPU adapter's feature set.
     * q4f16 kernels need the shader-f16 feature; GPUs without it fall back to
     * the fp32-activation build (the Spark loader documents the same rule).
     * Models that ship no f16 build always get their fixed dtype.
     * @param {string[]} adapterFeatures - GPUAdapter.features (iterable)
     * @param {Object} model - Catalog entry
     * @returns {string} transformers.js dtype
     */
    static selectDtype(adapterFeatures, model) {
        const features = Array.isArray(adapterFeatures) ? adapterFeatures : [];
        if (model.dtypeF16 && model.dtypeF16 !== model.dtypeFallback && features.includes('shader-f16')) {
            return model.dtypeF16;
        }
        return model.dtypeFallback || 'q4';
    }

    /**
     * Decide what the engine panel should do at page load. Pure function over
     * the detection state so the policy is unit-testable.
     * @param {Object} state
     *   { loadedEngine: 'webllm'|'transformers'|null,
     *     chromePrompt: 'unsupported'|'unavailable'|'downloadable'|'downloading'|'available',
     *     webgpu: 'unsupported'|'no-adapter'|'ok',
     *     cached: Object<repoId, boolean>,
     *     savedModel: string|null }
     * @returns {{kind: string, modelId?: string, engineType?: string}}
     *   kind: 'ready' | 'chrome-ready' | 'auto-load' | 'picker' | 'unavailable'
     */
    static pickEngine(state) {
        // 1. A portable engine deliberately loaded earlier in this session
        //    beats everything (explicit user choice, works offline).
        if (state.loadedEngine) {
            return { kind: 'ready', engineType: state.loadedEngine };
        }
        // 2. Chrome built-in AI ready right now: zero-download path, and per
        //    the maintainer's decision the WebGPU picker stays out of the way.
        if (state.chromePrompt === 'available' || state.chromePrompt === 'downloading') {
            return { kind: 'chrome-ready' };
        }
        // 3. WebGPU fallback: auto-load the preferred model when its weights
        //    are already cached, otherwise show the picker.
        if (state.webgpu === 'ok') {
            const prefId = state.savedModel || ChatApp.DEFAULT_MODEL_ID;
            const model = ChatApp.getModel(prefId) || ChatApp.getModel(ChatApp.DEFAULT_MODEL_ID);
            if (model && state.cached && state.cached[model.repoId]) {
                return { kind: 'auto-load', modelId: model.id };
            }
            return { kind: 'picker' };
        }
        // 4. Nothing usable at page load (Chrome may still be 'downloadable'
        //    - that needs a click and is surfaced as an option card).
        return { kind: 'unavailable' };
    }

    // ==========================================
    // Engine detection (runs at page load)
    // ==========================================

    /**
     * Probe WebGPU: missing API vs present-but-no-adapter (VMs, remote
     * desktops, blocklisted drivers) vs usable. Collects adapter features
     * (shader-f16 decides the ONNX dtype).
     * @returns {Promise<'unsupported'|'no-adapter'|'ok'>}
     */
    async probeWebGPU() {
        if (typeof navigator === 'undefined' || !navigator.gpu) return 'unsupported';
        let adapter = null;
        try {
            adapter = await Promise.race([
                navigator.gpu.requestAdapter(),
                new Promise(resolve => setTimeout(() => resolve('timeout'), 2500))
            ]);
        } catch (error) {
            adapter = null;
        }
        if (!adapter || adapter === 'timeout') return 'no-adapter';
        try {
            this.adapterFeatures = Array.from(adapter.features || []);
        } catch (error) {
            this.adapterFeatures = [];
        }
        return 'ok';
    }

    /**
     * Run all page-load checks and drive the engine panel into its state.
     */
    async detectAndPrepareEngine() {
        const statusEl = document.getElementById('chatEngineStatus');
        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        setStatus('Checking on-device engines...');

        let engines = { chromePrompt: 'unsupported' };
        try {
            engines = await this.aiAnalyzer.detectEngines();
        } catch (error) {
            if (window.logger) window.logger.debug('Engine detection failed:', error);
        }
        const webgpu = await this.probeWebGPU();
        const cached = await this.aiAnalyzer.getTJSCachedRepos(ChatApp.MODEL_CATALOG.map(m => m.repoId));

        const decision = ChatApp.pickEngine({
            loadedEngine: this.aiAnalyzer.hasWebLLMEngine() ? 'webllm'
                : (this.aiAnalyzer.hasTJSEngine() ? 'transformers' : null),
            chromePrompt: engines.chromePrompt,
            webgpu: webgpu,
            cached: cached,
            savedModel: this.loadModelPref()
        });

        // Engine settled with zero downloads pending (Chrome built-in ready,
        // or a portable model already loaded): the WebGPU picker stays out of
        // the way, per the engine policy.
        const hidePicker = decision.kind === 'ready' || decision.kind === 'chrome-ready';
        const cards = document.getElementById('chatModelCards');
        if (cards && hidePicker) cards.style.display = 'none';
        const actions = document.querySelector('.chat-model-actions');
        if (actions && hidePicker) actions.style.display = 'none';

        this.renderModelCards(cached, engines.chromePrompt);
        this.updateStorageNote();

        switch (decision.kind) {
            case 'ready':
                this.setEngineChip(this.aiAnalyzer.hasTJSEngine()
                    ? `Loaded model: ${this.aiAnalyzer.tjsModelId}`
                    : 'Loaded model: WebLLM');
                setStatus('Model loaded - you can start chatting.');
                break;
            case 'chrome-ready':
                this.setEngineChip("Engine: Chrome's built-in model");
                setStatus("Chrome's built-in on-device model is ready - no download needed.");
                break;
            case 'auto-load': {
                const model = ChatApp.getModel(decision.modelId);
                this.setEngineChip(`Engine: ${model ? model.label : decision.modelId}`);
                setStatus(`Cached model found (${model ? model.label : decision.modelId}) - loading from your browser cache...`);
                await this.handleModelLoad(decision.modelId);
                break;
            }
            case 'picker':
                this.setEngineChip('Engine: not loaded yet');
                setStatus('Select a model below, then click Load. The download happens once and is stored in your browser.');
                break;
            case 'unavailable':
                this.setEngineChip('Engine: none available');
                setStatus(this.buildUnavailableMessage(engines.chromePrompt, webgpu));
                break;
        }
    }

    /**
     * Machine-specific guidance for the unavailable state, mirroring the
     * sidebar card's diagnosis (flags recovery steps included).
     * @private
     */
    buildUnavailableMessage(chromeState, webgpu) {
        const chromeDownloadable = chromeState === 'downloadable';
        const chromeNote = chromeDownloadable
            ? "Chrome's built-in model can be fetched on demand - use the Chrome card above."
            : "Chrome's built-in AI is not enabled (chrome://flags/#prompt-api-for-gemini-nano + chrome://flags/#optimization-guide-on-device-model, then relaunch).";
        if (webgpu === 'unsupported') {
            return `WebGPU is not available in this browser (needed for the downloadable models). ${chromeNote}`;
        }
        return `WebGPU exists but no GPU adapter is available (common on virtual machines, remote desktops, or with blocklisted drivers - check chrome://gpu, or enable chrome://flags/#enable-unsafe-webgpu and relaunch). ${chromeNote}`;
    }

    // ==========================================
    // Model cards UI
    // ==========================================

    /**
     * Render the model picker. Every dynamic value goes through textContent.
     * @param {Object} cached - repoId -> boolean (weights in browser cache)
     * @param {string} chromeState - Chrome Prompt API availability
     */
    renderModelCards(cached, chromeState) {
        const wrap = document.getElementById('chatModelCards');
        if (!wrap) return;
        wrap.innerHTML = '';
        const selectedId = this.loadModelPref() || ChatApp.DEFAULT_MODEL_ID;

        // Chrome built-in model card (downloadable = Chrome would fetch its
        // own model on demand; it is managed entirely by the browser profile)
        if (chromeState === 'downloadable') {
            wrap.appendChild(this.buildChromeCard());
        }

        for (const model of ChatApp.MODEL_CATALOG) {
            const isCached = !!(cached && cached[model.repoId]);
            const label = document.createElement('label');
            label.className = 'chat-model-card';

            const radio = document.createElement('input');
            radio.type = 'radio';
            radio.name = 'chatModel';
            radio.value = model.id;
            radio.checked = model.id === selectedId;
            radio.addEventListener('change', () => {
                this.saveModelPref(model.id);
                this.updateLoadButtonLabel();
            });

            const name = document.createElement('span');
            name.className = 'chat-model-name';
            name.textContent = model.label;
            const meta = document.createElement('span');
            meta.className = 'chat-model-meta';
            meta.textContent = `${model.params} · ${model.sizeLabel}`;
            const badge = document.createElement('span');
            badge.className = `chat-model-badge ${isCached ? 'cached' : 'not-cached'}`;
            badge.textContent = isCached ? 'Cached - loads instantly' : 'Needs download';

            label.appendChild(radio);
            label.appendChild(name);
            label.appendChild(meta);
            label.appendChild(badge);
            wrap.appendChild(label);
        }
        this.updateLoadButtonLabel();
    }

    /** Chrome 'downloadable' option card: fetch Gemini Nano via a click. */
    buildChromeCard() {
        const label = document.createElement('label');
        label.className = 'chat-model-card chat-model-chrome';

        const radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = 'chatModel';
        radio.value = 'chrome-builtin';
        radio.addEventListener('change', () => this.updateLoadButtonLabel());

        const name = document.createElement('span');
        name.className = 'chat-model-name';
        name.textContent = "Chrome's built-in model";
        const meta = document.createElement('span');
        meta.className = 'chat-model-meta';
        meta.textContent = 'Gemini Nano, managed by your browser profile';
        const badge = document.createElement('span');
        badge.className = 'chat-model-badge not-cached';
        badge.textContent = 'Chrome downloads it on demand';

        label.appendChild(radio);
        label.appendChild(name);
        label.appendChild(meta);
        label.appendChild(badge);
        return label;
    }

    /** Which model card is selected right now. */
    getSelectedModelId() {
        const checked = document.querySelector('input[name="chatModel"]:checked');
        return checked ? checked.value : null;
    }

    /** Load-button label tracks the selected card (download vs instant load). */
    async updateLoadButtonLabel() {
        const btn = document.getElementById('chatModelLoadBtn');
        if (!btn) return;
        const selected = this.getSelectedModelId();
        if (selected === 'chrome-builtin') {
            btn.textContent = "⬇ Fetch Chrome's built-in model";
            return;
        }
        const model = ChatApp.getModel(selected);
        if (!model) { btn.textContent = '⬇ Load model'; return; }
        const cached = await this.aiAnalyzer.getTJSCachedRepos([model.repoId]);
        btn.textContent = cached[model.repoId]
            ? `▶ Load ${model.label} (cached)`
            : `⬇ Download ${model.label}`;
    }

    /**
     * Load button handler: dispatches to the Chrome warm-up or the selected
     * transformers.js model. Requires a user gesture for downloads (the
     * click); loads of already-cached models need no gesture.
     * @param {string} [modelId] - Override (used by the auto-load path)
     */
    async handleModelLoad(modelId) {
        const statusEl = document.getElementById('chatEngineStatus');
        const btn = document.getElementById('chatModelLoadBtn');
        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        const setBusy = (busy) => { if (btn) btn.disabled = busy; };

        const targetId = modelId || this.getSelectedModelId();
        setBusy(true);

        try {
            if (targetId === 'chrome-builtin') {
                setStatus("Fetching Chrome's built-in model (one-time, managed by your browser)...");
                const ok = await this.aiAnalyzer.warmChromePrompt((text) => setStatus(text));
                if (!ok) throw new Error("Chrome's built-in Prompt API is not exposed in this browser.");
                this.setEngineChip("Engine: Chrome's built-in model");
                setStatus("Chrome's built-in model is ready - you can start chatting.");
                return;
            }

            const model = ChatApp.getModel(targetId);
            if (!model) {
                setStatus('Select a model first.');
                return;
            }
            if (typeof navigator !== 'undefined' && navigator.onLine === false) {
                const cached = await this.aiAnalyzer.getTJSCachedRepos([model.repoId]);
                if (!cached[model.repoId]) {
                    setStatus('You are offline. A model that was never downloaded can only be fetched while online - cached models load offline.');
                    return;
                }
            }
            const dtype = ChatApp.selectDtype(this.adapterFeatures, model);
            setStatus(`Loading ${model.label} (${dtype})...`);
            const result = await this.aiAnalyzer.loadTransformersJS({
                repoId: model.repoId,
                dtype: dtype,
                device: 'webgpu',
                onProgress: (p) => setStatus(p?.status || 'Loading...')
            });
            this.setEngineChip(`Engine: ${model.label}`);
            setStatus(result.cached
                ? `${model.label} loaded from your browser cache. Nothing left your device.`
                : `${model.label} ready (${dtype}). Stored in your browser's cache; nothing was uploaded.`);
            this.saveModelPref(model.id);
        } catch (error) {
            if (error.code === 'NO_WEBGPU') {
                setStatus('WebGPU is not available in this browser - the downloadable models cannot run here.');
            } else if (error.code === 'RUNTIME_LOAD_FAILED') {
                setStatus('The Transformers.js runtime could not be loaded (offline or the CDN is unreachable). Cached model weights stay intact - try again while online.');
            } else if (typeof navigator !== 'undefined' && navigator.onLine === false) {
                setStatus('You are offline. The model can only be downloaded while online - once downloaded, it works offline from your browser cache.');
            } else {
                setStatus(`Model load failed: ${error.message}`);
            }
            if (window.logger) window.logger.debug('Chat model load failed:', error);
        } finally {
            setBusy(false);
            this.updateLoadButtonLabel();
        }
    }

    /** Delete button handler: removes the selected model's cached weights. */
    async handleModelDelete() {
        const statusEl = document.getElementById('chatEngineStatus');
        const setStatus = (text) => { if (statusEl) statusEl.textContent = text; };
        const selected = this.getSelectedModelId();
        const model = ChatApp.getModel(selected);
        if (!model) {
            setStatus('Select a model to delete its cached weights.');
            return;
        }
        const result = await this.aiAnalyzer.deleteTJSModel(model.repoId);
        setStatus(result.deleted
            ? `Deleted ${result.files} cached file(s) of ${model.label} from this site's storage.`
            : `No cached weights found for ${model.label}.`);
        this.refreshCachedBadges();
        this.updateLoadButtonLabel();
        this.updateStorageNote();
    }

    /** Re-read the cache and refresh each card's badge. */
    async refreshCachedBadges() {
        const cached = await this.aiAnalyzer.getTJSCachedRepos(ChatApp.MODEL_CATALOG.map(m => m.repoId));
        const wrap = document.getElementById('chatModelCards');
        if (!wrap) return;
        const cards = wrap.querySelectorAll('.chat-model-card');
        const repos = ChatApp.MODEL_CATALOG.map(m => m.repoId);
        let repoIndex = 0;
        // Card order matches MODEL_CATALOG; the optional Chrome card is skipped
        for (const card of cards) {
            if (card.classList.contains('chat-model-chrome')) continue;
            const badge = card.querySelector('.chat-model-badge');
            const repoId = repos[repoIndex++];
            if (!badge || !repoId) continue;
            const isCached = !!(cached && cached[repoId]);
            badge.className = `chat-model-badge ${isCached ? 'cached' : 'not-cached'}`;
            badge.textContent = isCached ? 'Cached - loads instantly' : 'Needs download';
        }
    }

    /** Browser storage usage line (weights live in the Cache API). */
    async updateStorageNote() {
        const note = document.getElementById('chatStorageNote');
        if (!note) return;
        const parts = [];
        // file:// is a first-class mode (no server needed) - be honest about
        // its per-browser storage caveats instead of staying silent.
        if (typeof location !== 'undefined' && location.protocol === 'file:') {
            parts.push('Running from a local file - fully serverless. Depending on your browser, saved scans and downloaded model weights may be session-only under file://.');
        }
        if (typeof navigator !== 'undefined' && navigator.storage && navigator.storage.estimate) {
            try {
                const estimate = await navigator.storage.estimate();
                const mb = (n) => (n / (1024 * 1024)).toFixed(0);
                parts.push(`Browser storage: ${mb(estimate.usage || 0)} MB used of ${mb(estimate.quota || 0)} MB available (includes cached model weights).`);
            } catch (error) {
                if (window.logger) window.logger.debug('Storage estimate failed:', error);
            }
        }
        if (parts.length > 0) note.textContent = parts.join(' ');
    }

    // ==========================================
    // Model preference (localStorage)
    // ==========================================

    loadModelPref() {
        try {
            const id = localStorage.getItem(ChatApp.MODEL_PREF_KEY);
            return ChatApp.getModel(id) ? id : null;
        } catch (error) {
            return null;
        }
    }

    saveModelPref(id) {
        if (!ChatApp.getModel(id)) return;
        try {
            localStorage.setItem(ChatApp.MODEL_PREF_KEY, id);
        } catch (error) {
            // Private mode / storage disabled: the picker still works per-session
            if (window.logger) window.logger.debug('Model preference not persisted:', error);
        }
    }

    setEngineChip(text) {
        const chip = document.getElementById('chatEngineChip');
        if (chip) chip.textContent = text;
    }

    // ==========================================
    // Domain selector (stored analyses)
    // ==========================================

    async populateDomainSelector() {
        const select = document.getElementById('chatDomainSelect');
        if (!select || !this.storage) return;
        try {
            this.analyses = await this.storage.listAnalyses(50);
        } catch (error) {
            if (window.logger) window.logger.debug('Stored analyses list failed:', error);
            this.analyses = [];
        }

        const emptyBar = document.getElementById('chatDomainEmpty');
        const bar = document.getElementById('chatDomainBar');
        select.innerHTML = '';
        if (!this.analyses || this.analyses.length === 0) {
            if (emptyBar) emptyBar.style.display = 'block';
            if (bar) bar.style.display = 'none';
            return;
        }
        if (emptyBar) emptyBar.style.display = 'none';
        if (bar) bar.style.display = 'flex';

        for (const record of this.analyses) {
            const option = document.createElement('option');
            option.value = String(record.id);
            option.textContent = `${record.domain} — ${record.analysisMode || 'standard'} — ${this.formatDate(record.analyzedAt)}`;
            select.appendChild(option);
        }
        // Newest stored analysis is the default chat target
        await this.loadSelectedAnalysis(this.analyses[0].id);
    }

    formatDate(iso) {
        try {
            return new Date(iso).toLocaleString();
        } catch (error) {
            return String(iso || '');
        }
    }

    async loadSelectedAnalysis(id) {
        const metaEl = document.getElementById('chatDomainMeta');
        const setMeta = (text) => { if (metaEl) metaEl.textContent = text; };
        if (!this.storage || id === null || id === undefined) return;
        // Invalidate any in-flight load: a fast domain switch must not let a
        // slow earlier load apply its transcript/meta to the new selection.
        const token = ++this.loadToken;
        const stale = () => token !== this.loadToken;
        try {
            const record = await this.storage.loadAnalysis(Number(id));
            if (stale()) return;
            if (!record || !record.processedData) {
                setMeta('This stored analysis could not be loaded.');
                return;
            }
            // A DNS analyzer instance powers the budgeted lookupDNS tool
            if (!this.dnsAnalyzer && typeof DNSAnalyzer !== 'undefined') {
                this.dnsAnalyzer = new DNSAnalyzer();
            }
            this.aiChat.setContext(record.processedData, record.securityResults, this.dnsAnalyzer, record.id);
            this.currentAnalysisId = record.id;
            await this.aiChat.loadSession(); // restore the stored transcript
            if (stale()) return;

            const stats = record.processedData.stats || {};
            const titleEl = document.getElementById('chatAreaTitle');
            if (titleEl) titleEl.textContent = stats.domain || record.domain || 'Saved analysis';
            const parts = [
                stats.domain || record.domain,
                `${stats.totalSubdomains || 0} subdomains`,
                `${stats.totalServices || 0} services`,
                `scanned ${this.formatDate(record.analyzedAt)}`
            ];
            setMeta(parts.join(' · '));
            this.refreshSuggestions();
        } catch (error) {
            if (stale()) return;
            setMeta(`Loading stored analysis failed: ${error.message}`);
            if (window.logger) window.logger.debug('Stored analysis load failed:', error);
        }
    }

    /**
     * Show tap-to-ask suggestion chips while the loaded scan has no
     * conversation yet; hide them as soon as it does (or nothing is loaded).
     */
    refreshSuggestions() {
        const wrap = document.getElementById('chatSuggestions');
        if (!wrap) return;
        const log = document.getElementById('aiChatLog');
        const hasConversation = !!(log && (log.querySelector('.ai-chat-user') || log.querySelector('.ai-chat-assistant')));
        if (hasConversation || this.currentAnalysisId === null) {
            wrap.hidden = true;
            wrap.innerHTML = '';
            return;
        }
        wrap.hidden = false;
        wrap.innerHTML = '';
        for (const question of ChatApp.SUGGESTED_QUESTIONS) {
            const chip = document.createElement('button');
            chip.type = 'button';
            chip.className = 'chat-suggestion';
            chip.textContent = question;
            chip.addEventListener('click', () => {
                const input = document.getElementById('aiChatInput');
                if (input) input.value = question;
                this.sendCurrentInput();
            });
            wrap.appendChild(chip);
        }
    }

    /** Shared send path: hides the suggestion row, then asks. */
    sendCurrentInput() {
        const wrap = document.getElementById('chatSuggestions');
        if (wrap) wrap.hidden = true;
        this.aiChat.handleSend();
    }

    // ==========================================
    // Wiring
    // ==========================================

    wireUI() {
        const select = document.getElementById('chatDomainSelect');
        if (select) {
            select.addEventListener('change', () => this.loadSelectedAnalysis(select.value));
        }
        const loadBtn = document.getElementById('chatModelLoadBtn');
        if (loadBtn) loadBtn.addEventListener('click', () => this.handleModelLoad());
        const deleteBtn = document.getElementById('chatModelDeleteBtn');
        if (deleteBtn) deleteBtn.addEventListener('click', () => this.handleModelDelete());
        // Downloads must never start without an explicit click (the sidebar's
        // cached-WebLLM re-init auto-load is an index.html-only behavior).
        if (this.aiChat) this.aiChat.allowWebLLMAutoLoad = false;
        // Chat input row reuses the AIChat agent via the shared element ids
        const sendBtn = document.getElementById('aiChatSend');
        if (sendBtn) sendBtn.addEventListener('click', () => this.sendCurrentInput());
        const input = document.getElementById('aiChatInput');
        if (input) {
            input.addEventListener('keydown', (event) => {
                if (event.key === 'Enter') this.sendCurrentInput();
            });
        }
        const clearBtn = document.getElementById('aiChatClear');
        if (clearBtn) clearBtn.addEventListener('click', () => this.aiChat.handleClearChat());
    }

    async init() {
        this.wireUI();
        await this.populateDomainSelector();
        await this.aiChat.refreshFindingsView();
        // Page-load engine checks run after the UI renders so the panel never
        // blocks the domain list (weight-cache probing can hit the Cache API).
        try {
            await this.detectAndPrepareEngine();
        } catch (error) {
            const statusEl = document.getElementById('chatEngineStatus');
            if (statusEl) statusEl.textContent = `Engine check failed: ${error.message}`;
            if (window.logger) window.logger.debug('Engine detection failed:', error);
        }
    }
}

// Page bootstrap (browser only - the Node sandbox loads the class for tests).
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
    window.chatApp = new ChatApp();
    document.addEventListener('DOMContentLoaded', () => {
        window.chatApp.init();
    });
}
