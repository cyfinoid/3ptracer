// AI Chat - On-device conversational agent with tool access (Issue #18)
//
// The agent answers questions about the current analysis by calling a small
// whitelist of local tools (data queries, DNS lookups via the existing DoH
// path, and a findings store). Everything runs on-device: the same engines as
// AIAnalyzer (Chrome built-in AI, or the user-downloaded WebLLM model).
//
// Findings live in a dedicated IndexedDB table (ai_findings), separate from
// the DNS historical records.
class AIFindingsStore {
    constructor() {
        this.dbName = '3ptracer_ai';
        this.dbVersion = 1;
        this.storeName = 'ai_findings'; // dedicated table, separate from DNS history
        this.db = null;
        this.useMemory = false;
        this.memory = [];
    }

    /**
     * Open the IndexedDB database (falls back to in-memory when unavailable,
     * e.g. some file:// contexts).
     */
    async init() {
        if (this.db || this.useMemory) return;
        try {
            this.db = await new Promise((resolve, reject) => {
                const request = indexedDB.open(this.dbName, this.dbVersion);
                request.onupgradeneeded = (event) => {
                    const database = event.target.result;
                    if (!database.objectStoreNames.contains(this.storeName)) {
                        const store = database.createObjectStore(this.storeName, { keyPath: 'id', autoIncrement: true });
                        store.createIndex('createdAt', 'createdAt');
                    }
                };
                request.onsuccess = () => resolve(request.result);
                request.onerror = () => reject(request.error);
            });
        } catch (error) {
            this.useMemory = true;
            if (window.logger) window.logger.debug('AIFindingsStore: IndexedDB unavailable, using memory:', error);
        }
    }

    async add(finding) {
        await this.init();
        const record = {
            title: String(finding.title || '').slice(0, 200),
            detail: String(finding.detail || '').slice(0, 2000),
            domain: String(finding.domain || '').slice(0, 200),
            createdAt: new Date().toISOString()
        };
        if (this.useMemory) {
            record.id = this.memory.length + 1;
            this.memory.push(record);
            return record.id;
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.storeName, 'readwrite');
            const request = tx.objectStore(this.storeName).add(record);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    }

    async list(limit = 50) {
        await this.init();
        if (this.useMemory) {
            return this.memory.slice(-limit).reverse();
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.storeName, 'readonly');
            const request = tx.objectStore(this.storeName).getAll(null, limit);
            request.onsuccess = () => resolve((request.result || []).reverse());
            request.onerror = () => reject(request.error);
        });
    }

    async clear() {
        await this.init();
        if (this.useMemory) {
            this.memory = [];
            return;
        }
        await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.storeName, 'readwrite');
            const request = tx.objectStore(this.storeName).clear();
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
        });
    }
}

class AIChat {
    /**
     * @param {AIAnalyzer} aiAnalyzer - Shared engine holder
     * @param {AIFindingsStore} findingsStore - Dedicated findings table
     * @param {Object} options - { dnsLookupBudget (default 10), maxToolIterations (default 5) }
     */
    constructor(aiAnalyzer, findingsStore, options = {}) {
        this.aiAnalyzer = aiAnalyzer;
        this.findingsStore = findingsStore;
        this.defaultDnsBudget = options.dnsLookupBudget || 10;
        this.maxToolIterations = options.maxToolIterations || 5;

        this.context = null;          // { processedData, securityResults }
        this.dnsBudget = this.defaultDnsBudget;
        this.busy = false;
        // Smaller models get a reduced tool set (multi-step tool use is unreliable)
        this.webllmToolNames = ['getStats', 'getSubdomains', 'lookupDNS', 'storeFinding', 'listFindings'];
    }

    /**
     * Store the analysis the chat should operate on. Resets conversation state
     * and the DNS lookup budget (a fresh analysis means a fresh budget).
     * @param {Object} processedData - Processed analysis results
     * @param {Object} securityResults - Security analysis results
     * @param {Object} dnsAnalyzer - DNS analyzer instance for lookupDNS
     */
    setContext(processedData, securityResults, dnsAnalyzer) {
        this.context = { processedData: processedData || null, securityResults: securityResults || null };
        this.dnsAnalyzer = dnsAnalyzer || null;
        this.dnsBudget = this.defaultDnsBudget;
        this.aiAnalyzer.setContext(processedData, securityResults, []);
        this.aiAnalyzer.resetPromptSession(); // fresh conversation per analysis
    }

    // ==========================================
    // Tool registry (whitelist - anything not listed here cannot be called)
    // ==========================================

    getTools(forWebLLM = false) {
        const tools = {
            getStats: {
                description: 'Get analysis statistics (subdomain count, service count, scan time).',
                argsSchema: {},
                exec: async () => this.context?.processedData?.stats || {}
            },
            getServicesByVendor: {
                description: 'Get detected third-party services grouped by vendor.',
                argsSchema: {},
                exec: async () => this.collectVendorServices()
            },
            getSubdomains: {
                description: 'Get discovered subdomains with their services. Optional filter string matches the subdomain name.',
                argsSchema: { filter: 'string (optional)' },
                exec: async (args) => this.collectSubdomains(args?.filter)
            },
            getSecurityIssues: {
                description: 'Get security issues grouped by risk (high/medium/low).',
                argsSchema: {},
                exec: async () => this.collectSecurityIssues()
            },
            getDnsRecords: {
                description: 'Get DNS records for the analyzed domain. Optional host filter.',
                argsSchema: { host: 'string (optional)' },
                exec: async (args) => this.collectDnsRecords(args?.host)
            },
            getSovereigntySummary: {
                description: 'Get the data sovereignty summary (where infrastructure is located).',
                argsSchema: {},
                exec: async () => this.context?.processedData?.sovereigntyAnalysis?.statistics
                    || this.context?.processedData?.sovereigntyAnalysis?.summary
                    || { message: 'Sovereignty analysis not available.' }
            },
            getHistoricalRecords: {
                description: 'Get historical analysis records.',
                argsSchema: {},
                exec: async () => (this.context?.processedData?.historicalRecords || []).slice(0, 50)
            },
            getEmailSecurity: {
                description: 'Get email security posture (SPF, DNSSEC, DANE, MTA-STS).',
                argsSchema: {},
                exec: async () => this.collectEmailSecurity()
            },
            lookupDNS: {
                description: 'Perform a DNS lookup (types: A, AAAA, MX, TXT, NS, CAA, SOA, TLSA). Counts against a limited budget.',
                argsSchema: { name: 'string (hostname)', type: 'string (record type)' },
                exec: async (args) => this.lookupDNS(args?.name, args?.type),
                costsBudget: true
            },
            storeFinding: {
                description: 'Store a finding in the AI findings database for later reference.',
                argsSchema: { title: 'string', detail: 'string' },
                exec: async (args) => {
                    const id = await this.findingsStore.add({
                        title: args?.title,
                        detail: args?.detail,
                        domain: this.context?.processedData?.stats?.domain || this.context?.processedData?.domain
                    });
                    return { stored: true, id: id };
                }
            },
            listFindings: {
                description: 'List previously stored AI findings.',
                argsSchema: {},
                exec: async () => await this.findingsStore.list()
            }
        };

        if (!forWebLLM) return tools;
        const reduced = {};
        for (const name of this.webllmToolNames) {
            reduced[name] = tools[name];
        }
        return reduced;
    }

    collectVendorServices() {
        const services = this.context?.processedData?.services;
        const result = {};
        if (services instanceof Map) {
            // Map is keyed by service key; values are service entries ({name, ...})
            for (const [, service] of services) {
                const vendor = this.aiAnalyzer.getVendorFromService(service);
                result[vendor] = (result[vendor] || 0) + 1;
            }
        } else if (Array.isArray(services)) {
            for (const service of services) {
                const vendor = this.aiAnalyzer.getVendorFromService(service);
                result[vendor] = (result[vendor] || 0) + 1;
            }
        }
        return result;
    }

    collectSubdomains(filter) {
        const subdomains = this.context?.processedData?.subdomains;
        if (!subdomains) return [];
        let entries = [];
        if (subdomains instanceof Map) {
            entries = Array.from(subdomains, ([key, value]) => ({ key: key, value: value }));
        } else if (Array.isArray(subdomains)) {
            entries = subdomains.map((value, index) => ({ key: String(index), value: value }));
        }
        const normalized = entries.map(({ key, value }) => ({
            name: value?.subdomain || value?.hostname || value?.name || key,
            // data-processor shape: ipAddresses array, primaryService entry object
            ipCount: Array.isArray(value?.ipAddresses) ? value.ipAddresses.length : (Array.isArray(value?.ips) ? value.ips.length : (value?.ip ? 1 : 0)),
            primaryService: value?.primaryService?.name || null,
            vendor: value?.vendor?.vendor || null,
            takeoverRisk: value?.takeover?.risk || (value?.takeover ? 'unknown' : null)
        }));
        const filtered = filter
            ? normalized.filter(item => String(item.name).toLowerCase().includes(String(filter).toLowerCase()))
            : normalized;
        return filtered.slice(0, 100);
    }

    collectSecurityIssues() {
        const securityResults = this.context?.securityResults || {};
        const buckets = { dnsIssues: 'dns', emailIssues: 'email', cloudIssues: 'cloud', takeovers: 'takeover' };
        const grouped = { high: [], medium: [], low: [] };
        for (const [key, category] of Object.entries(buckets)) {
            for (const issue of (Array.isArray(securityResults[key]) ? securityResults[key] : [])) {
                if (issue && grouped[issue.risk]) {
                    grouped[issue.risk].push({
                        category: category,
                        type: issue.type,
                        description: String(issue.description || '').slice(0, 200)
                    });
                }
            }
        }
        return grouped;
    }

    collectDnsRecords(host) {
        const records = this.context?.processedData?.dnsRecords;
        if (!Array.isArray(records)) return [];
        const filtered = host
            ? records.filter(r => String(r?.host || r?.name || '').toLowerCase().includes(String(host).toLowerCase()))
            : records;
        return filtered.slice(0, 50).map(r => ({
            host: r?.host || r?.name || null,
            type: r?.type || null,
            data: String(r?.data || '').slice(0, 120)
        }));
    }

    collectEmailSecurity() {
        const securityResults = this.context?.securityResults || {};
        return {
            spfPresent: !!(securityResults.spfChainAnalysis?.spfRecord),
            dnssecStatus: securityResults.dnssec?.status || 'unknown',
            daneEnabled: !!securityResults.daneTLSA?.enabled,
            mtaStsEnabled: !!securityResults.mtaSts?.enabled,
            dkimSelectorCount: securityResults.emailSecurity?.dkimSelectors?.length ?? null
        };
    }

    async lookupDNS(name, type) {
        if (!this.dnsAnalyzer) {
            return { error: 'DNS analyzer unavailable.' };
        }
        if (this.dnsBudget <= 0) {
            return { error: 'DNS lookup budget exhausted for this analysis. Run a new analysis to reset it.' };
        }
        const cleanName = String(name || '').trim().toLowerCase().replace(/\.$/, '');
        const cleanType = String(type || 'A').trim().toUpperCase();
        const allowedTypes = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CAA', 'SOA', 'TLSA'];
        if (!/^[a-z0-9._-]+\.[a-z]{2,}$/i.test(cleanName) || !allowedTypes.includes(cleanType)) {
            return { error: 'Invalid name or record type.' };
        }
        this.dnsBudget--;
        try {
            const records = await this.dnsAnalyzer.queryDNS(cleanName, cleanType);
            return {
                name: cleanName,
                type: cleanType,
                remainingBudget: this.dnsBudget,
                records: (records || []).slice(0, 10).map(r => String(r?.data || '').slice(0, 150))
            };
        } catch (error) {
            return { error: `DNS lookup failed: ${error.message}` };
        }
    }

    // ==========================================
    // Agent loop
    // ==========================================

    /**
     * Answer a user question, calling tools as needed (max 5 iterations).
     * @param {string} question - The user's question
     * @param {Object} handlers - { onToolCall({tool, args, result}), onStatus(message) }
     * @returns {Promise<{answer: string, toolCalls: Array}>}
     */
    async ask(question, handlers = {}) {
        const onToolCall = typeof handlers.onToolCall === 'function' ? handlers.onToolCall : () => {};
        const onStatus = typeof handlers.onStatus === 'function' ? handlers.onStatus : () => {};

        if (!this.context || !this.context.processedData) {
            throw new Error('Run an analysis first, then ask questions about it.');
        }
        if (this.busy) {
            throw new Error('Another question is still being processed.');
        }

        this.busy = true;
        try {
            const engine = await this.acquireEngine();
            try {
                return await this.runAgentLoop(engine, question, handlers);
            } catch (error) {
                // Chrome engine failed mid-loop - fall back to an already-loaded
                // WebLLM model instead of failing the whole question.
                if (engine.type === 'chrome-prompt' && this.aiAnalyzer.hasWebLLMEngine()) {
                    if (window.logger) window.logger.debug('Chrome engine failed in chat, falling back to WebLLM:', error);
                    if (typeof handlers.onStatus === 'function') {
                        handlers.onStatus('Chrome on-device engine failed - retrying with the downloaded model...');
                    }
                    this.aiAnalyzer.resetPromptSession();
                    return await this.runAgentLoop({ type: 'webllm' }, question, handlers);
                }
                throw error;
            }
        } finally {
            this.busy = false;
        }
    }

    /**
     * Pick the chat engine: an already-loaded WebLLM model is preferred over a
     * Chrome engine that still needs its one-time download (mid-chat downloads
     * are disruptive); Chrome Prompt API when available wins overall (best
     * tool-use quality).
     */
    async acquireEngine() {
        const engines = await this.aiAnalyzer.detectEngines();
        if (engines.chromePrompt === 'available' || engines.chromePrompt === 'downloading') {
            return { type: 'chrome-prompt' };
        }
        if (this.aiAnalyzer.hasWebLLMEngine()) {
            return { type: 'webllm' };
        }
        if (engines.chromePrompt === 'downloadable') {
            return { type: 'chrome-prompt' };
        }
        const error = new Error('No on-device AI engine available. Load a model (button in the AI Assistant section) or use Chrome with built-in AI.');
        error.code = 'NO_ENGINE';
        error.engines = engines;
        throw error;
    }

    /**
     * Run the agent loop with the given engine, translating errors.
     * @private
     */
    async runAgentLoop(engine, question, handlers) {
        const onToolCall = typeof handlers.onToolCall === 'function' ? handlers.onToolCall : () => {};
        const onStatus = typeof handlers.onStatus === 'function' ? handlers.onStatus : () => {};

        const tools = this.getTools(engine.type === 'webllm');
        const transcript = engine.type === 'webllm'
            ? [{ role: 'system', content: this.buildSystemPrompt(tools) }, { role: 'user', content: question }]
            : null;
        const toolCalls = [];
        let answer = '';
        let nextUserMessage = question;

        for (let iteration = 0; iteration < this.maxToolIterations; iteration++) {
            onStatus(iteration === 0 ? 'Thinking...' : `Step ${iteration + 1}...`);
            let raw;
            if (engine.type === 'chrome-prompt') {
                raw = await this.aiAnalyzer.promptChrome(nextUserMessage, () => {}, {
                    systemPrompt: this.buildSystemPrompt(this.getTools(false))
                });
            } else {
                raw = await this.aiAnalyzer.chatWebLLM(transcript, () => {});
            }

            const decision = this.parseDecision(raw);
            if (!decision) {
                // Unparseable response: ask the engine to correct itself once, else stop
                nextUserMessage = 'That was not valid JSON. Reply with exactly one JSON object: {"action":"tool","tool":"<name>","args":{}} or {"action":"final","answer":"..."}';
                transcript?.push({ role: 'assistant', content: raw });
                transcript?.push({ role: 'user', content: nextUserMessage });
                continue;
            }

            if (decision.action === 'final') {
                answer = String(decision.answer || '').trim();
                break;
            }

            if (decision.action === 'tool') {
                const toolName = decision.tool;
                const tool = tools[toolName];
                if (!tool) {
                    nextUserMessage = `Unknown tool "${toolName}". Available tools: ${Object.keys(tools).join(', ')}.`;
                    transcript?.push({ role: 'assistant', content: raw });
                    transcript?.push({ role: 'user', content: nextUserMessage });
                    continue;
                }
                onStatus(`Calling ${toolName}...`);
                let result;
                try {
                    result = await tool.exec(decision.args || {});
                } catch (error) {
                    result = { error: error.message };
                }
                toolCalls.push({ tool: toolName, args: decision.args || {}, result: result });
                onToolCall(toolCalls[toolCalls.length - 1]);
                const resultJson = JSON.stringify(result).slice(0, 4000);
                nextUserMessage = `Tool ${toolName} returned: ${resultJson}\n\nDecide the next action or give the final answer.`;
                transcript?.push({ role: 'assistant', content: raw });
                transcript?.push({ role: 'user', content: nextUserMessage });
                continue;
            }

            // Unknown action value
            nextUserMessage = 'Unknown action. Use "tool" or "final".';
            transcript?.push({ role: 'assistant', content: raw });
            transcript?.push({ role: 'user', content: nextUserMessage });
        }

        if (!answer && toolCalls.length > 0) {
            answer = 'I gathered tool results but could not compose a final answer. See the tool log below.';
        }
        return { answer: answer || 'No answer was produced.', toolCalls: toolCalls };
    }

    buildSystemPrompt(tools) {
        const toolDescriptions = Object.entries(tools)
            .map(([name, tool]) => `- ${name}: ${tool.description} Args: ${JSON.stringify(tool.argsSchema)}`)
            .join('\n');
        return [
            'You are the on-device assistant of 3rd Party Tracer, a DNS/third-party exposure analysis tool.',
            'You answer questions strictly from tool data - never invent DNS records, subdomains, or findings.',
            'Reply with EXACTLY ONE JSON object and nothing else:',
            '{"action":"tool","tool":"<tool name>","args":{...}} to call a tool, or',
            '{"action":"final","answer":"<user-facing answer>"} to answer.',
            'Available tools:',
            toolDescriptions
        ].join('\n');
    }

    /**
     * Parse an engine response into a decision object. Tolerates code fences.
     * @param {string} raw - Raw model output
     * @returns {Object|null} {action, tool?, args?, answer?} or null when unparseable
     */
    parseDecision(raw) {
        if (!raw) return null;
        let text = String(raw).trim();
        const fence = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
        if (fence) text = fence[1].trim();
        const start = text.indexOf('{');
        const end = text.lastIndexOf('}');
        if (start === -1 || end === -1 || end <= start) return null;
        try {
            const parsed = JSON.parse(text.slice(start, end + 1));
            if (parsed.action === 'final' && typeof parsed.answer === 'string') {
                return { action: 'final', answer: parsed.answer };
            }
            if (parsed.action === 'tool' && typeof parsed.tool === 'string') {
                return { action: 'tool', tool: parsed.tool, args: parsed.args && typeof parsed.args === 'object' ? parsed.args : {} };
            }
            return null;
        } catch (error) {
            return null;
        }
    }

    // ==========================================
    // Button handlers (DOM - textContent only, never innerHTML with model data)
    // ==========================================

    /**
     * Handle the chat send button / Enter key.
     */
    async handleSend() {
        const inputEl = document.getElementById('aiChatInput');
        const logEl = document.getElementById('aiChatLog');
        const budgetEl = document.getElementById('aiChatBudget');
        if (!inputEl || !logEl || this.busy) return;

        const question = inputEl.value.trim();
        if (!question) return;
        inputEl.value = '';

        this.appendChatLine(logEl, 'user', question);
        const statusEl = this.appendChatLine(logEl, 'status', 'Thinking...');

        try {
            const result = await this.ask(question, {
                onStatus: (message) => { statusEl.textContent = message; },
                onToolCall: (call) => {
                    const argsJson = JSON.stringify(call.args || {});
                    this.appendChatLine(logEl, 'tool', `tool: ${call.tool}(${argsJson.slice(0, 120)}) -> ${JSON.stringify(call.result).slice(0, 160)}`);
                }
            });
            statusEl.remove();
            this.appendChatLine(logEl, 'assistant', result.answer);
        } catch (error) {
            statusEl.remove();
            this.appendChatLine(logEl, 'error', error.message);
        }

        if (budgetEl) budgetEl.textContent = `DNS lookups left in budget: ${this.dnsBudget}`;
    }

    /**
     * Append one chat line to the log. All dynamic content goes through
     * textContent - model output and DNS data are untrusted.
     * @param {HTMLElement} logEl - Chat log container
     * @param {string} kind - 'user' | 'assistant' | 'tool' | 'status' | 'error'
     * @param {string} text - Line text
     * @returns {HTMLElement} The created element
     */
    appendChatLine(logEl, kind, text) {
        const line = document.createElement('div');
        line.className = `ai-chat-line ai-chat-${kind}`;
        line.style.cssText = 'padding: 6px 10px; border-radius: 6px; margin: 4px 0; word-break: break-word; font-size: 0.9em;';
        const colors = {
            user: 'background: var(--bg-tertiary); color: var(--text-primary);',
            assistant: 'background: var(--card-bg); color: var(--text-primary); border: 1px solid var(--border-color);',
            tool: 'color: var(--text-secondary); font-family: monospace; font-size: 0.8em;',
            status: 'color: var(--text-secondary); font-style: italic;',
            error: 'color: var(--accent-red);'
        };
        line.style.cssText += colors[kind] || colors.status;
        line.textContent = String(text);
        logEl.appendChild(line);
        logEl.scrollTop = logEl.scrollHeight;
        return line;
    }
}

// Global instances (repo convention: window.<module>)
window.aiFindingsStore = new AIFindingsStore();
window.aiChat = new AIChat(window.aiAnalyzer, window.aiFindingsStore);
