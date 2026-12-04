// Storage Manager - IndexedDB persistence (Issue #15/#18 UI rework)
//
// Client-side only (AGENTS.md Core Principle #1): everything is stored in the
// browser's own IndexedDB, nothing ever leaves the device.
//
// Before this module, analysis results and AI chat transcripts lived only in
// memory/DOM and were lost on every page load. This module persists:
//   - analysis_results : the full processed report (Maps serialized to a
//                        plain, inspectable "normal format" on disk)
//   - ai_sessions      : per-analysis AI chat transcript + generated summary
//   - ai_findings      : findings the AI agent explicitly saves (migrated
//                        from the pre-rework '3ptracer_ai' database)
//
// Falls back to in-memory storage when IndexedDB is unavailable (e.g. some
// file:// contexts) - the app keeps working, data just does not survive a
// reload in that case. The backend is injectable for tests.
class StorageManager {
    /**
     * @param {Object} options - { indexedDBFactory, maxAnalyses, maxTranscriptEntries }
     */
    constructor(options = {}) {
        this.dbName = '3ptracer_app';
        this.dbVersion = 1;
        this.db = null;
        this.useMemory = false;

        // Injectable for tests (defaults to the browser's indexedDB)
        this.indexedDBFactory = options.indexedDBFactory !== undefined
            ? options.indexedDBFactory
            : (typeof indexedDB !== 'undefined' ? indexedDB : null);

        this.maxAnalyses = options.maxAnalyses || 5;
        this.maxTranscriptEntries = options.maxTranscriptEntries || 300;

        // In-memory fallback, mirroring the IndexedDB semantics
        this.memory = { analysis_results: [], ai_sessions: [], ai_findings: [] };
        this.memoryAutoId = { analysis_results: 0, ai_findings: 0 };

        // Serializes read-modify-write session updates so concurrent
        // saveAiMessages/saveAiSummary calls cannot lose each other's writes
        this.writeQueue = Promise.resolve();

        this.stores = {
            analysis: 'analysis_results',
            sessions: 'ai_sessions',
            findings: 'ai_findings'
        };
    }

    /**
     * Open the database (idempotent). Runs the legacy findings migration once.
     * A migration failure must NOT disable the healthy IndexedDB connection -
     * only an open failure falls back to memory mode.
     */
    async init() {
        if (this.db || this.useMemory) return;
        if (!this.indexedDBFactory) {
            this.useMemory = true;
            if (window.logger) window.logger.debug('StorageManager: IndexedDB unavailable, using memory.');
            return;
        }
        try {
            this.db = await new Promise((resolve, reject) => {
                const request = this.indexedDBFactory.open(this.dbName, this.dbVersion);
                request.onupgradeneeded = (event) => {
                    const database = event.target.result;
                    if (!database.objectStoreNames.contains(this.stores.analysis)) {
                        const store = database.createObjectStore(this.stores.analysis, { keyPath: 'id', autoIncrement: true });
                        store.createIndex('analyzedAt', 'analyzedAt');
                    }
                    if (!database.objectStoreNames.contains(this.stores.sessions)) {
                        database.createObjectStore(this.stores.sessions, { keyPath: 'analysisId' });
                    }
                    if (!database.objectStoreNames.contains(this.stores.findings)) {
                        const store = database.createObjectStore(this.stores.findings, { keyPath: 'id', autoIncrement: true });
                        store.createIndex('createdAt', 'createdAt');
                    }
                };
                request.onsuccess = () => resolve(request.result);
                request.onerror = () => reject(request.error);
            });
        } catch (error) {
            this.useMemory = true;
            if (window.logger) window.logger.debug('StorageManager: IndexedDB unavailable, using memory:', error);
            return;
        }
        try {
            await this.migrateLegacyFindings();
        } catch (error) {
            // Non-fatal: persistence works, migration simply retries next init
            if (window.logger) window.logger.debug('StorageManager: legacy migration deferred:', error);
        }
    }

    // ==========================================
    // Map-aware serialization ("normal format" on disk)
    // Maps are stored as plain { __map: true, entries: [[k, v], ...] } records
    // and revived on load, so the report pipeline keeps working unchanged.
    // ==========================================

    serializeValue(value, depth = 0, seen = null) {
        if (value === null || value === undefined) return value;
        if (value instanceof Date || typeof value !== 'object') return value;
        if (depth > 12) return null; // hard cap for runaway structures
        const seenSet = seen || new WeakSet();
        if (seenSet.has(value)) return { __circular: true };
        seenSet.add(value);
        try {
            if (value instanceof Map) {
                const entries = [];
                for (const [key, item] of value.entries()) {
                    entries.push([this.serializeValue(key, depth + 1, seenSet), this.serializeValue(item, depth + 1, seenSet)]);
                }
                return { __map: true, entries: entries };
            }
            if (Array.isArray(value)) {
                return value.map(item => this.serializeValue(item, depth + 1, seenSet));
            }
            const out = {};
            for (const key of Object.keys(value)) {
                out[key] = this.serializeValue(value[key], depth + 1, seenSet);
            }
            return out;
        } finally {
            seenSet.delete(value); // same object may appear safely in siblings
        }
    }

    deserializeValue(value) {
        if (value === null || value === undefined || typeof value !== 'object') return value;
        if (value instanceof Date) return value;
        if (value.__circular) return null;
        if (value.__map) {
            const map = new Map();
            for (const [key, item] of value.entries) {
                map.set(this.deserializeValue(key), this.deserializeValue(item));
            }
            return map;
        }
        if (Array.isArray(value)) {
            return value.map(item => this.deserializeValue(item));
        }
        const out = {};
        for (const key of Object.keys(value)) {
            out[key] = this.deserializeValue(value[key]);
        }
        return out;
    }

    // ==========================================
    // Analysis results
    // ==========================================

    /**
     * Persist a completed analysis. Trims older records (keeps maxAnalyses).
     * @param {Object} params - { domain, analysisMode, processedData, securityResults, interestingFindings }
     * @returns {Promise<number>} The stored record id (used as the AI session key)
     */
    async saveAnalysis(params) {
        await this.init();
        const record = {
            domain: String(params.domain || '').slice(0, 200),
            analysisMode: String(params.analysisMode || 'standard').slice(0, 50),
            analyzedAt: new Date().toISOString(),
            processedData: this.serializeValue(params.processedData || {}),
            securityResults: this.serializeValue(params.securityResults || {}),
            interestingFindings: this.serializeValue(Array.isArray(params.interestingFindings) ? params.interestingFindings : [])
        };
        if (this.useMemory) {
            record.id = ++this.memoryAutoId.analysis_results;
            this.memory.analysis_results.push(record);
            this.trimAnalysesMemory();
            this.notifyAnalysisPersisted(record);
            return record.id;
        }
        const id = await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.analysis, 'readwrite');
            const request = tx.objectStore(this.stores.analysis).add(record);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
        await this.trimAnalyses();
        this.notifyAnalysisPersisted({ id, ...record });
        return id;
    }

    /**
     * Notify the UI that an analysis was persisted (stored-analyses dropdown
     * listens for this). Never throws - listeners are best-effort.
     * @private
     */
    notifyAnalysisPersisted(record) {
        if (typeof window === 'undefined' || !window.dispatchEvent) return;
        try {
            window.dispatchEvent(new CustomEvent('3ptracer:analysis-persisted', {
                detail: { id: record.id, domain: record.domain }
            }));
        } catch (error) {
            if (window.logger) window.logger.debug('StorageManager: persist notification failed:', error);
        }
    }

    /**
     * Load the most recent stored analysis, with Maps revived.
     * @returns {Promise<Object|null>}
     */
    async loadLatestAnalysis() {
        await this.init();
        if (this.useMemory) {
            const records = this.memory.analysis_results;
            const latest = records.length > 0 ? records[records.length - 1] : null;
            return this.deserializeAnalysis(latest);
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.analysis, 'readonly');
            const index = tx.objectStore(this.stores.analysis).index('analyzedAt');
            const request = index.openCursor(null, 'prev');
            request.onsuccess = () => resolve(this.deserializeAnalysis(request.result ? request.result.value : null));
            request.onerror = () => reject(request.error);
        });
    }

    /**
     * Load one stored analysis by id, with Maps revived.
     * @param {number} id
     * @returns {Promise<Object|null>}
     */
    async loadAnalysis(id) {
        await this.init();
        if (this.useMemory) {
            return this.deserializeAnalysis(this.memory.analysis_results.find(r => r.id === id) || null);
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.analysis, 'readonly');
            const request = tx.objectStore(this.stores.analysis).get(Number(id));
            request.onsuccess = () => resolve(this.deserializeAnalysis(request.result || null));
            request.onerror = () => reject(request.error);
        });
    }

    /**
     * List stored analyses (metadata only, newest first).
     * @param {number} limit
     * @returns {Promise<Array<{id, domain, analysisMode, analyzedAt}>>}
     */
    async listAnalyses(limit = 5) {
        await this.init();
        if (this.useMemory) {
            return this.memory.analysis_results
                .slice(-limit)
                .reverse()
                .map(r => ({ id: r.id, domain: r.domain, analysisMode: r.analysisMode, analyzedAt: r.analyzedAt }));
        }
        // Walk the analyzedAt index newest-first so the limit keeps the most
        // recent analyses (getAll alone returns oldest-first key order)
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.analysis, 'readonly');
            const index = tx.objectStore(this.stores.analysis).index('analyzedAt');
            const request = index.openCursor(null, 'prev');
            const out = [];
            request.onsuccess = () => {
                const cursor = request.result;
                if (cursor && out.length < limit) {
                    const r = cursor.value;
                    out.push({ id: r.id, domain: r.domain, analysisMode: r.analysisMode, analyzedAt: r.analyzedAt });
                    cursor.continue();
                } else {
                    resolve(out);
                }
            };
            request.onerror = () => reject(request.error);
        });
    }

    /** Revive an analysis record (shared by memory and IndexedDB paths). */
    deserializeAnalysis(record) {
        if (!record) return null;
        return {
            id: record.id,
            domain: record.domain,
            analysisMode: record.analysisMode,
            analyzedAt: record.analyzedAt,
            processedData: this.deserializeValue(record.processedData),
            securityResults: this.deserializeValue(record.securityResults),
            interestingFindings: this.deserializeValue(record.interestingFindings) || []
        };
    }

    /** Keep only the newest maxAnalyses records; drop orphaned AI sessions (IndexedDB path). */
    async trimAnalyses() {
        const all = await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.analysis, 'readonly');
            const request = tx.objectStore(this.stores.analysis).getAll(null, this.maxAnalyses + 20);
            request.onsuccess = () => resolve(request.result || []);
            request.onerror = () => reject(request.error);
        });
        if (all.length <= this.maxAnalyses) return;
        const sorted = all.sort((a, b) => String(b.analyzedAt).localeCompare(String(a.analyzedAt)));
        const stale = sorted.slice(this.maxAnalyses);
        const staleIds = stale.map(record => record.id);
        await new Promise((resolve, reject) => {
            const tx = this.db.transaction([this.stores.analysis, this.stores.sessions], 'readwrite');
            const analysisStore = tx.objectStore(this.stores.analysis);
            const sessionStore = tx.objectStore(this.stores.sessions);
            for (const id of staleIds) {
                analysisStore.delete(id);
                sessionStore.delete(id); // no orphaned AI session records
            }
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        });
    }

    /** Keep only the newest maxAnalyses records; drop orphaned AI sessions (memory path). */
    trimAnalysesMemory() {
        if (this.memory.analysis_results.length > this.maxAnalyses) {
            this.memory.analysis_results = this.memory.analysis_results.slice(-this.maxAnalyses);
        }
        const keptIds = new Set(this.memory.analysis_results.map(r => r.id));
        this.memory.ai_sessions = this.memory.ai_sessions.filter(s => keptIds.has(s.analysisId));
    }

    // ==========================================
    // AI sessions (chat transcript + summary, keyed by analysisId)
    // ==========================================

    /**
     * Merge messages into the session record for an analysis. Serialized
     * through the write queue so concurrent message/summary saves cannot
     * overwrite each other's merged result.
     * @param {number} analysisId - Analysis record id
     * @param {string} domain
     * @param {Array<{kind, text, ts}>} messages
     */
    saveAiMessages(analysisId, domain, messages) {
        if (analysisId === null || analysisId === undefined) return Promise.resolve();
        const run = () => this._saveAiMessagesNow(analysisId, domain, messages);
        const next = this.writeQueue.then(run, run);
        this.writeQueue = next.catch(() => {});
        return next;
    }

    /** @private */
    async _saveAiMessagesNow(analysisId, domain, messages) {
        await this.init();
        const trimmed = (Array.isArray(messages) ? messages : []).slice(-this.maxTranscriptEntries);
        const session = await this.getSessionRaw(analysisId);
        session.analysisId = analysisId;
        session.domain = String(domain || session.domain || '').slice(0, 200);
        session.messages = trimmed;
        session.updatedAt = new Date().toISOString();
        await this.putSession(session);
    }

    /**
     * Merge a generated summary into the session record for an analysis.
     * Serialized through the write queue (see saveAiMessages).
     * @param {number} analysisId
     * @param {string} domain
     * @param {{text, engine, createdAt}} summary
     */
    saveAiSummary(analysisId, domain, summary) {
        if (analysisId === null || analysisId === undefined) return Promise.resolve();
        const run = () => this._saveAiSummaryNow(analysisId, domain, summary);
        const next = this.writeQueue.then(run, run);
        this.writeQueue = next.catch(() => {});
        return next;
    }

    /** @private */
    async _saveAiSummaryNow(analysisId, domain, summary) {
        await this.init();
        const session = await this.getSessionRaw(analysisId);
        session.analysisId = analysisId;
        session.domain = String(domain || session.domain || '').slice(0, 200);
        session.summary = {
            text: String(summary?.text || '').slice(0, 20000),
            engine: String(summary?.engine || '').slice(0, 200),
            createdAt: String(summary?.createdAt || new Date().toISOString())
        };
        session.updatedAt = new Date().toISOString();
        await this.putSession(session);
    }

    /**
     * Load the AI session for an analysis.
     * @param {number} analysisId
     * @returns {Promise<{analysisId, domain, messages, summary}|null>}
     */
    async loadAiSession(analysisId) {
        if (analysisId === null || analysisId === undefined) return null;
        await this.init();
        const session = await this.getSessionRaw(analysisId);
        if (!session || !session.analysisId) return null;
        return {
            analysisId: session.analysisId,
            domain: session.domain || '',
            messages: Array.isArray(session.messages) ? session.messages : [],
            summary: session.summary || null
        };
    }

    /** @private */
    async getSessionRaw(analysisId) {
        if (this.useMemory) {
            return this.memory.ai_sessions.find(s => s.analysisId === analysisId) || {};
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.sessions, 'readonly');
            const request = tx.objectStore(this.stores.sessions).get(analysisId);
            request.onsuccess = () => resolve(request.result || {});
            request.onerror = () => reject(request.error);
        });
    }

    /** @private */
    async putSession(session) {
        if (this.useMemory) {
            const index = this.memory.ai_sessions.findIndex(s => s.analysisId === session.analysisId);
            if (index >= 0) this.memory.ai_sessions[index] = session;
            else this.memory.ai_sessions.push(session);
            return;
        }
        await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.sessions, 'readwrite');
            const request = tx.objectStore(this.stores.sessions).put(session);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    }

    // ==========================================
    // AI findings (moved here from ai-chat.js AIFindingsStore)
    // ==========================================

    /**
     * Store a finding. Same truncation rules as the original AIFindingsStore.
     * @param {{title, detail, domain}} finding
     * @returns {Promise<number>} Record id
     */
    async addFinding(finding) {
        await this.init();
        const record = {
            title: String(finding?.title || '').slice(0, 200),
            detail: String(finding?.detail || '').slice(0, 2000),
            domain: String(finding?.domain || '').slice(0, 200),
            createdAt: String(finding?.createdAt || new Date().toISOString())
        };
        if (this.useMemory) {
            record.id = ++this.memoryAutoId.ai_findings;
            this.memory.ai_findings.push(record);
            return record.id;
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.findings, 'readwrite');
            const request = tx.objectStore(this.stores.findings).add(record);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
        });
    }

    /**
     * List findings, newest first.
     * @param {number} limit
     */
    async listFindings(limit = 50) {
        await this.init();
        if (this.useMemory) {
            return this.memory.ai_findings.slice(-limit).reverse();
        }
        // Walk the createdAt index newest-first so the limit keeps the most
        // recent findings (getAll alone returns oldest-first key order)
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.findings, 'readonly');
            const index = tx.objectStore(this.stores.findings).index('createdAt');
            const request = index.openCursor(null, 'prev');
            const out = [];
            request.onsuccess = () => {
                const cursor = request.result;
                if (cursor && out.length < limit) {
                    out.push(cursor.value);
                    cursor.continue();
                } else {
                    resolve(out);
                }
            };
            request.onerror = () => reject(request.error);
        });
    }

    async clearFindings() {
        await this.init();
        if (this.useMemory) {
            this.memory.ai_findings = [];
            return;
        }
        await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.findings, 'readwrite');
            const request = tx.objectStore(this.stores.findings).clear();
            request.onsuccess = () => resolve();
            request.onerror = () => reject(request.error);
        });
    }

    /** Read every finding (migration dedupe only - the store is small). @private */
    async _getAllFindings() {
        if (this.useMemory) {
            return this.memory.ai_findings.slice();
        }
        return await new Promise((resolve, reject) => {
            const tx = this.db.transaction(this.stores.findings, 'readonly');
            const request = tx.objectStore(this.stores.findings).getAll();
            request.onsuccess = () => resolve(request.result || []);
            request.onerror = () => reject(request.error);
        });
    }

    // ==========================================
    // Legacy migration (pre-rework '3ptracer_ai' database)
    // ==========================================

    /**
     * Copy findings from the old dedicated database, then remove it. The copy
     * is idempotent (already-copied records are skipped), so an interrupted
     * migration completes on the next init; the legacy database is deleted
     * only after a fully successful copy. No-op in memory mode or when the
     * legacy database does not exist.
     */
    async migrateLegacyFindings() {
        if (this.useMemory || !this.indexedDBFactory) return;
        let oldDb;
        try {
            oldDb = await new Promise((resolve, reject) => {
                const request = this.indexedDBFactory.open('3ptracer_ai', 1);
                request.onsuccess = () => resolve(request.result);
                request.onerror = () => reject(request.error);
                request.onblocked = () => reject(new Error('legacy database blocked'));
            });
        } catch (error) {
            return; // no legacy database - nothing to migrate
        }
        try {
            if (!oldDb.objectStoreNames.contains('ai_findings')) return;
            const records = await new Promise((resolve, reject) => {
                const tx = oldDb.transaction('ai_findings', 'readonly');
                const request = tx.objectStore('ai_findings').getAll();
                request.onsuccess = () => resolve(request.result || []);
                request.onerror = () => reject(request.error);
            });
            if (records.length === 0) return;
            const existing = await this._getAllFindings();
            // Idempotent: only copy records that are not already present, so
            // an interrupted earlier attempt finishes instead of being skipped
            const known = new Set(existing.map(r => `${r.createdAt}|${r.title}|${r.detail}`));
            const missing = records.filter(r => !known.has(`${r.createdAt}|${r.title}|${r.detail}`));
            for (const record of missing) {
                await this.addFinding(record); // addFinding preserves createdAt
            }
            // Reached only when the whole copy succeeded - safe to remove
            oldDb.close();
            try {
                this.indexedDBFactory.deleteDatabase('3ptracer_ai');
            } catch (error) {
                if (window.logger) window.logger.debug('StorageManager: legacy database cleanup skipped:', error);
            }
        } catch (error) {
            // Keep the legacy database: the next init retries the missing records
            if (window.logger) window.logger.debug('StorageManager: legacy migration interrupted, will retry:', error);
            throw error;
        } finally {
            oldDb.close();
        }
    }
}

// Single global instance (repo convention: window.<module>)
window.storageManager = new StorageManager();
