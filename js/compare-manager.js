// Compare Manager - A/B comparison between two stored scans of a domain
//
// Client-side only (AGENTS.md Core Principle #1): both sides of the diff come
// from StorageManager's IndexedDB (or its in-memory fallback), and everything
// is computed and rendered in the browser. No network, no server.
//
// The diff engine (computeDiff) is pure and storage/document-injectable for
// tests; the UI part wires a "⚖️ Compare scans" bar next to the stored
// analyses bar and renders the diff below it. Rendering is DOM-only
// (createElement/textContent) - scan data is never trusted as HTML.
//
// This goes beyond the AI chat's compareScans tool (subdomain + port deltas):
// it also diffs infrastructure changes (IP moves, hosting/service changes),
// detected services, historical/CT records, redirects, interesting findings
// and the security-issue counts per risk level.
class CompareManager {
    /**
     * @param {Object} options - { storage, listLimit, maxRows }
     */
    constructor(options = {}) {
        // Injectable for tests (defaults to the shared StorageManager)
        this.storage = options.storage !== undefined
            ? options.storage
            : (typeof window !== 'undefined' ? window.storageManager : null);
        this.listLimit = options.listLimit || 50;
        this.maxRows = options.maxRows || 100; // render cap per diff list
    }

    // ==========================================
    // Normalization helpers (records are Map-aware via StorageManager,
    // but stay defensive the same way the AI tools are)
    // ==========================================

    /** Normalize a Map/array of records into a Map keyed by identity. */
    entriesOf(value) {
        if (value instanceof Map) return new Map(value);
        const out = new Map();
        if (Array.isArray(value)) {
            for (const item of value) {
                const key = item?.subdomain || item?.name || item?.domain;
                if (key !== undefined && key !== null) out.set(String(key), item);
            }
        }
        return out;
    }

    /** Display name of a record entry. */
    nameOf(entry, fallbackKey) {
        return entry?.subdomain || entry?.name || (fallbackKey !== undefined ? String(fallbackKey) : '');
    }

    /** IPv4 list of a subdomain entry (data-processor shape: ipAddresses[]). */
    ipsOf(entry) {
        if (Array.isArray(entry?.ipAddresses)) return entry.ipAddresses.map(String);
        if (Array.isArray(entry?.ips)) return entry.ips.map(String);
        return entry?.ip ? [String(entry.ip)] : [];
    }

    /** Shodan InternetDB open ports of a subdomain entry. */
    portsOf(entry) {
        return Array.isArray(entry?.shodanInfo?.ports) ? entry.shodanInfo.ports.map(Number) : [];
    }

    /** Hosting provider label of a subdomain entry ("ISP (country)"). */
    ispOf(entry) {
        const asn = entry?.asnInfo;
        if (!asn) return null;
        const label = [asn.isp || asn.asn, asn.countryName || asn.country]
            .filter(Boolean).join(', ');
        return label || null;
    }

    /** Primary detected service name of a subdomain entry. */
    serviceOf(entry) {
        return entry?.primaryService?.name || entry?.primaryService || null;
    }

    /**
     * Mirror DataProcessor.calculateStats() so deltas are consistent with the
     * stats cards the user sees in the report.
     */
    computeStats(processedData) {
        const services = Array.from(this.entriesOf(processedData?.services).values());
        const subdomains = Array.from(this.entriesOf(processedData?.subdomains).values());
        const providers = new Set();
        services.forEach(service => {
            if (service?.metadata?.provider) providers.add(service.metadata.provider);
        });
        subdomains.forEach(subdomain => {
            if (subdomain?.asnInfo?.isp && subdomain.asnInfo.isp !== 'Unknown') {
                providers.add(subdomain.asnInfo.isp);
            }
        });
        return {
            totalSubdomains: subdomains.length,
            totalServices: services.length,
            totalProviders: providers.size,
            totalHistoricalRecords: Array.isArray(processedData?.historicalRecords)
                ? processedData.historicalRecords.length : 0,
            totalRedirects: Array.isArray(processedData?.redirectsToMain)
                ? processedData.redirectsToMain.length : 0
        };
    }

    /** Set-membership split of two arrays: {added, removed, unchanged}. */
    listDelta(arrA, arrB, keyFn) {
        const keysA = new Set(arrA.map(keyFn));
        const keysB = new Set(arrB.map(keyFn));
        const added = arrB.filter(item => !keysA.has(keyFn(item)));
        const removed = arrA.filter(item => !keysB.has(keyFn(item)));
        let unchanged = 0;
        for (const key of keysA) {
            if (keysB.has(key)) unchanged++;
        }
        return { added, removed, unchanged };
    }

    /** Ordered array delta preserving first-seen order: {added, removed}. */
    valueDelta(arrA, arrB) {
        const setA = new Set(arrA);
        const setB = new Set(arrB);
        return {
            added: arrB.filter(v => !setA.has(v)),
            removed: arrA.filter(v => !setB.has(v))
        };
    }

    /** delta chip payload: {a, b, delta: b-a} */
    statDelta(name, a, b) {
        return { name, a, b, delta: b - a };
    }

    /** Flatten securityResults buckets into tagged issue lists. */
    securityIssues(securityResults) {
        const buckets = { dnsIssues: 'dns', emailIssues: 'email', cloudIssues: 'cloud', takeovers: 'takeover' };
        const out = [];
        for (const [key, category] of Object.entries(buckets)) {
            const issues = Array.isArray(securityResults?.[key]) ? securityResults[key] : [];
            for (const issue of issues) {
                if (issue) out.push({ category, type: issue.type, risk: issue.risk, description: issue.description });
            }
        }
        return out;
    }

    /** Count issues per risk level. */
    countByRisk(issues) {
        const counts = { high: 0, medium: 0, low: 0 };
        for (const issue of issues) {
            if (counts[issue.risk] !== undefined) counts[issue.risk]++;
        }
        return counts;
    }

    // ==========================================
    // Diff engine (pure - no DOM, no storage)
    // ==========================================

    /**
     * Compute the full A/B diff between two stored analysis records.
     * "Added" always means "present in B, absent in A".
     * @param {Object} scanA - Baseline record (older)
     * @param {Object} scanB - Comparison record (newer)
     * @returns {Object} Structured diff (see tests for the exact shape)
     */
    computeDiff(scanA, scanB) {
        const dataA = scanA?.processedData || {};
        const dataB = scanB?.processedData || {};
        const subA = this.entriesOf(dataA.subdomains);
        const subB = this.entriesOf(dataB.subdomains);
        const svcA = this.entriesOf(dataA.services);
        const svcB = this.entriesOf(dataB.services);
        const histA = Array.isArray(dataA.historicalRecords) ? dataA.historicalRecords : [];
        const histB = Array.isArray(dataB.historicalRecords) ? dataB.historicalRecords : [];
        const redirA = Array.isArray(dataA.redirectsToMain) ? dataA.redirectsToMain : [];
        const redirB = Array.isArray(dataB.redirectsToMain) ? dataB.redirectsToMain : [];
        const findA = Array.isArray(scanA?.interestingFindings) ? scanA.interestingFindings : [];
        const findB = Array.isArray(scanB?.interestingFindings) ? scanB.interestingFindings : [];
        const secA = this.securityIssues(scanA?.securityResults);
        const secB = this.securityIssues(scanB?.securityResults);

        // --- Stats deltas (mirror the report's stats cards) ---
        const statsA = this.computeStats(dataA);
        const statsB = this.computeStats(dataB);
        const stats = [
            this.statDelta('Subdomains', statsA.totalSubdomains, statsB.totalSubdomains),
            this.statDelta('Services', statsA.totalServices, statsB.totalServices),
            this.statDelta('Providers', statsA.totalProviders, statsB.totalProviders),
            this.statDelta('Historical records', statsA.totalHistoricalRecords, statsB.totalHistoricalRecords),
            this.statDelta('Redirects', statsA.totalRedirects, statsB.totalRedirects)
        ];

        // --- Subdomains: added / removed / changed-in-place ---
        const subAdded = [...subB.entries()]
            .filter(([key]) => !subA.has(key))
            .map(([key, value]) => ({
                name: this.nameOf(value, key),
                ips: this.ipsOf(value),
                isp: this.ispOf(value),
                service: this.serviceOf(value)
            }));
        const subRemoved = [...subA.entries()]
            .filter(([key]) => !subB.has(key))
            .map(([key, value]) => ({
                name: this.nameOf(value, key),
                ips: this.ipsOf(value),
                isp: this.ispOf(value),
                service: this.serviceOf(value)
            }));
        const subChanged = [];
        let subUnchanged = 0;
        for (const [key, valueB] of subB) {
            const valueA = subA.get(key);
            if (!valueA) continue;
            const ips = this.valueDelta(this.ipsOf(valueA), this.ipsOf(valueB));
            const ports = this.valueDelta(this.portsOf(valueA), this.portsOf(valueB));
            const ispA = this.ispOf(valueA);
            const ispB = this.ispOf(valueB);
            const serviceA = this.serviceOf(valueA);
            const serviceB = this.serviceOf(valueB);
            const changed = (ips.added.length > 0 || ips.removed.length > 0 ||
                ports.added.length > 0 || ports.removed.length > 0 ||
                ispA !== ispB || serviceA !== serviceB);
            if (!changed) {
                subUnchanged++;
                continue;
            }
            subChanged.push({
                name: this.nameOf(valueB, key),
                addedIps: ips.added,
                removedIps: ips.removed,
                openedPorts: ports.added,
                closedPorts: ports.removed,
                ispA, ispB, serviceA, serviceB
            });
        }

        // --- Services (keyed by display name; category moves flagged) ---
        const svcNameOf = (entry, key) => entry?.name || (key !== undefined ? String(key) : '');
        const svcAdded = [...svcB.entries()]
            .filter(([key]) => !svcA.has(key))
            .map(([key, value]) => ({ name: svcNameOf(value, key), category: value?.category || null }));
        const svcRemoved = [...svcA.entries()]
            .filter(([key]) => !svcB.has(key))
            .map(([key, value]) => ({ name: svcNameOf(value, key), category: value?.category || null }));
        const svcChanged = [];
        let svcUnchanged = 0;
        for (const [key, valueB] of svcB) {
            const valueA = svcA.get(key);
            if (!valueA) continue;
            const categoryA = valueA?.category || null;
            const categoryB = valueB?.category || null;
            const providerA = valueA?.metadata?.provider || null;
            const providerB = valueB?.metadata?.provider || null;
            if (categoryA !== categoryB || providerA !== providerB) {
                svcChanged.push({ name: svcNameOf(valueB, key), categoryA, categoryB, providerA, providerB });
            } else {
                svcUnchanged++;
            }
        }

        // --- Historical (CT log + inactive discovered) records ---
        const histKey = (record) => this.nameOf(record) || '';
        const histDelta = this.listDelta(histA, histB, histKey);
        const historical = {
            added: histDelta.added.map(r => ({
                name: histKey(r),
                sources: Array.isArray(r?.sources) ? r.sources : (r?.source ? [r.source] : [])
            })),
            removed: histDelta.removed.map(r => ({
                name: histKey(r),
                sources: Array.isArray(r?.sources) ? r.sources : (r?.source ? [r.source] : [])
            }))
        };

        // --- Redirects to main domain ---
        const redirKey = (record) => this.nameOf(record) || '';
        const redirDelta = this.listDelta(redirA, redirB, redirKey);
        const redirects = { added: redirDelta.added.map(redirKey), removed: redirDelta.removed.map(redirKey) };

        // --- Interesting findings (keyed on type + subdomain + description) ---
        const findKey = (f) => `${f?.type || ''}|${f?.subdomain || ''}|${f?.description || ''}`;
        const findDelta = this.listDelta(findA, findB, findKey);
        const findings = {
            added: findDelta.added.map(f => ({
                type: f?.type || null,
                risk: f?.risk || null,
                subdomain: f?.subdomain || null,
                description: f?.description || ''
            })),
            removed: findDelta.removed.map(f => ({
                type: f?.type || null,
                risk: f?.risk || null,
                subdomain: f?.subdomain || null,
                description: f?.description || ''
            }))
        };

        // --- Security issues: per-risk counts + new/resolved lists ---
        const secKey = (issue) => `${issue.category}|${issue.type}|${issue.description}`;
        const secDelta = this.listDelta(secA, secB, secKey);
        const security = {
            counts: {
                high: this.statDelta('high', this.countByRisk(secA).high, this.countByRisk(secB).high),
                medium: this.statDelta('medium', this.countByRisk(secA).medium, this.countByRisk(secB).medium),
                low: this.statDelta('low', this.countByRisk(secA).low, this.countByRisk(secB).low)
            },
            newIssues: secDelta.added,
            resolvedIssues: secDelta.removed
        };

        const changeCount =
            subAdded.length + subRemoved.length + subChanged.length +
            svcAdded.length + svcRemoved.length + svcChanged.length +
            historical.added.length + historical.removed.length +
            redirects.added.length + redirects.removed.length +
            findings.added.length + findings.removed.length +
            security.newIssues.length + security.resolvedIssues.length;

        return {
            a: { id: scanA?.id, domain: scanA?.domain, analysisMode: scanA?.analysisMode, analyzedAt: scanA?.analyzedAt },
            b: { id: scanB?.id, domain: scanB?.domain, analysisMode: scanB?.analysisMode, analyzedAt: scanB?.analyzedAt },
            sameDomain: String(scanA?.domain || '').toLowerCase() === String(scanB?.domain || '').toLowerCase(),
            stats,
            subdomains: { added: subAdded, removed: subRemoved, changed: subChanged, unchanged: subUnchanged },
            services: { added: svcAdded, removed: svcRemoved, changed: svcChanged, unchanged: svcUnchanged },
            historical,
            redirects,
            findings,
            security,
            changeCount
        };
    }

    // ==========================================
    // UI: compare bar + results rendering
    // ==========================================

    /** Boot the compare bar (called automatically on script load). */
    init() {
        if (typeof document === 'undefined') return; // tests
        this.domainSelect = document.getElementById('compareDomainSelect');
        this.scanASelect = document.getElementById('compareScanA');
        this.scanBSelect = document.getElementById('compareScanB');
        this.runButton = document.getElementById('compareRunBtn');
        this.swapButton = document.getElementById('compareSwapBtn');
        this.bar = document.getElementById('compareBar');
        this.resultsContainer = document.getElementById('compareResults');
        if (!this.domainSelect || !this.scanASelect || !this.scanBSelect) return;

        this.domainSelect.addEventListener('change', () => {
            this.populateScanSelects((this.currentByDomain && this.currentByDomain.get(this.domainSelect.value)) || []);
        });
        if (this.runButton) this.runButton.addEventListener('click', () => this.runCompare());
        if (this.swapButton) {
            this.swapButton.addEventListener('click', () => this.swapScans());
        }
        // Keep the bar current when new scans are persisted
        if (typeof window !== 'undefined') {
            window.addEventListener('3ptracer:analysis-persisted', (event) => {
                this.refreshBar(event?.detail?.domain);
            });
        }
        this.refreshBar();
    }

    /**
     * Rebuild the domain dropdown from stored analyses. Keeps the current
     * selection when possible; prefers the given domain (e.g. just-persisted).
     * @param {string} [preferredDomain]
     */
    async refreshBar(preferredDomain) {
        if (!this.storage || !this.domainSelect) return;
        let list = [];
        try {
            list = await this.storage.listAnalyses(this.listLimit);
        } catch (error) {
            if (window.logger) window.logger.debug('CompareManager: listAnalyses failed:', error);
            return;
        }
        if (!Array.isArray(list) || list.length === 0) {
            if (this.bar) this.bar.style.display = 'none';
            return;
        }

        // Group scan ids per domain, most-recent scan first per domain;
        // domains ordered by their newest scan (newest domain first).
        const byDomain = new Map();
        for (const record of list) {
            const domain = record.domain || '';
            if (!byDomain.has(domain)) byDomain.set(domain, []);
            byDomain.get(domain).push(record);
        }
        this.currentByDomain = byDomain; // reused by the domain-change handler
        const domains = [...byDomain.keys()];

        // Preserve the previous selection; fall back to the preferred domain,
        // then to the domain with the newest scan.
        const previous = this.domainSelect.value;
        const wanted = (preferredDomain && domains.includes(preferredDomain))
            ? preferredDomain
            : (domains.includes(previous) ? previous : domains[0]);

        this.domainSelect.innerHTML = '';
        for (const domain of domains) {
            const scans = byDomain.get(domain);
            const option = document.createElement('option');
            option.value = domain;
            option.textContent = `${domain} (${scans.length} ${scans.length === 1 ? 'scan' : 'scans'})`;
            this.domainSelect.appendChild(option);
        }
        this.domainSelect.value = wanted;
        if (this.bar) this.bar.style.display = 'flex';
        this.populateScanSelects(byDomain.get(wanted) || []);
    }

    /**
     * Fill the A/B scan selects with the selected domain's scans (newest
     * first). Defaults: B = newest, A = the one before it.
     * @param {Array} [scans] - Pre-fetched scan metadata (optional)
     */
    populateScanSelects(scans) {
        if (!this.scanASelect || !this.scanBSelect) return;
        if (!Array.isArray(scans)) scans = [];
        const options = scans.map(scan => {
            const option = document.createElement('option');
            option.value = String(scan.id);
            option.textContent = this.scanLabel(scan);
            return option;
        });
        this.scanASelect.innerHTML = '';
        this.scanBSelect.innerHTML = '';
        for (const option of options) {
            this.scanASelect.appendChild(option.cloneNode(true));
            this.scanBSelect.appendChild(option);
        }
        // Default pairing: baseline = previous scan, comparison = newest
        if (options.length > 0) this.scanBSelect.value = options[0].value;
        if (options.length > 1) this.scanASelect.value = options[1].value;
        const enough = options.length >= 2;
        if (this.runButton) this.runButton.disabled = !enough;
        // The selection changed (domain switch, new scan, or <2 scans) - any
        // previously rendered diff is stale for the new pairing, so drop it.
        if (this.resultsContainer) {
            this.resultsContainer.style.display = 'none';
            this.resultsContainer.innerHTML = '';
        }
    }

    /** Human label for a scan metadata record. */
    scanLabel(scan) {
        const when = String(scan.analyzedAt || '').slice(0, 16).replace('T', ' ');
        return `#${scan.id} · ${scan.analysisMode || 'standard'} · ${when}`;
    }

    /** Swap the baseline and comparison selections. */
    swapScans() {
        const a = this.scanASelect.value;
        this.scanASelect.value = this.scanBSelect.value;
        this.scanBSelect.value = a;
        // If a diff is already shown, re-render it with the swapped pairing
        if (this.resultsContainer && this.resultsContainer.style.display === 'block') {
            this.runCompare();
        }
    }

    /**
     * Load both selected scans, compute the diff and render it. Errors are
     * surfaced in the results container (never silent).
     */
    async runCompare() {
        if (!this.storage || !this.scanASelect || !this.scanBSelect) return;
        const idA = Number(this.scanASelect.value);
        const idB = Number(this.scanBSelect.value);
        if (!idA || !idB) return;
        if (this.resultsContainer) {
            this.resultsContainer.style.display = 'block';
            this.resultsContainer.innerHTML = '';
            this.resultsContainer.appendChild(this.el('div', 'compare-note', 'Loading scans…'));
        }
        try {
            const scanA = await this.storage.loadAnalysis(idA);
            const scanB = await this.storage.loadAnalysis(idB);
            if (!scanA || !scanB || !scanA.processedData || !scanB.processedData) {
                throw new Error('Stored scan data could not be loaded (it may have been pruned).');
            }
            const diff = this.computeDiff(scanA, scanB);
            this.renderDiff(diff);
        } catch (error) {
            if (this.resultsContainer) {
                this.resultsContainer.innerHTML = '';
                this.resultsContainer.appendChild(this.el('div', 'compare-note compare-note-error',
                    `Comparison failed: ${error && error.message ? error.message : error}`));
            }
            if (window.logger) window.logger.debug('CompareManager: comparison failed:', error);
        }
    }

    /** Render a completed diff into the results container. */
    renderDiff(diff) {
        if (!this.resultsContainer) return;
        this.resultsContainer.innerHTML = '';
        this.resultsContainer.style.display = 'block';

        // Header: domain + both scans
        const header = this.el('div', 'compare-header');
        const title = this.el('h3', 'compare-domain-title');
        title.textContent = `⚖️ ${diff.a.domain || 'Scan'} — A/B comparison`;
        header.appendChild(title);
        const scans = this.el('div', 'compare-scans-line');
        scans.appendChild(this.el('span', 'compare-scan-label',
            `A (baseline): ${this.scanLabel(diff.a)}`));
        scans.appendChild(this.el('span', 'compare-arrow', ' → '));
        scans.appendChild(this.el('span', 'compare-scan-label',
            `B (comparison): ${this.scanLabel(diff.b)}`));
        header.appendChild(scans);
        if (!diff.sameDomain) {
            header.appendChild(this.el('div', 'compare-note compare-note-warn',
                '⚠️ The two scans cover different domains - compare with care.'));
        }
        this.resultsContainer.appendChild(header);

        if (diff.changeCount === 0) {
            this.resultsContainer.appendChild(this.el('div', 'compare-note compare-note-ok',
                '✅ No changes detected between the two scans.'));
            return;
        }

        this.resultsContainer.appendChild(this.renderChips(diff));

        this.appendSection('New subdomains', diff.subdomains.added.length, (section) => {
            for (const item of diff.subdomains.added) this.appendSubdomainRow(section, item, 'added');
        });
        this.appendSection('Removed subdomains', diff.subdomains.removed.length, (section) => {
            for (const item of diff.subdomains.removed) this.appendSubdomainRow(section, item, 'removed');
        });
        this.appendSection('Changed infrastructure', diff.subdomains.changed.length, (section) => {
            for (const item of diff.subdomains.changed) this.appendChangedSubdomainRow(section, item);
        });
        this.appendSection('New services', diff.services.added.length, (section) => {
            for (const item of diff.services.added) {
                this.appendMetaRow(section, item.name, item.category ? `category: ${item.category}` : null);
            }
        });
        this.appendSection('Removed services', diff.services.removed.length, (section) => {
            for (const item of diff.services.removed) {
                this.appendMetaRow(section, item.name, item.category ? `category: ${item.category}` : null);
            }
        });
        if (diff.services.changed.length > 0) {
            this.appendSection('Service attribute changes', diff.services.changed.length, (section) => {
                for (const item of diff.services.changed) {
                    const parts = [];
                    if (item.categoryA !== item.categoryB) {
                        parts.push(`category: ${item.categoryA || 'none'} → ${item.categoryB || 'none'}`);
                    }
                    if (item.providerA !== item.providerB) {
                        parts.push(`provider: ${item.providerA || 'none'} → ${item.providerB || 'none'}`);
                    }
                    this.appendMetaRow(section, item.name, parts.join(' · '));
                }
            });
        }
        this.appendSection('New historical records', diff.historical.added.length, (section) => {
            for (const item of diff.historical.added) {
                this.appendMetaRow(section, item.name,
                    item.sources.length > 0 ? `source: ${item.sources.join(', ')}` : null);
            }
        });
        this.appendSection('Disappeared historical records', diff.historical.removed.length, (section) => {
            for (const item of diff.historical.removed) {
                this.appendMetaRow(section, item.name,
                    item.sources.length > 0 ? `source: ${item.sources.join(', ')}` : null);
            }
        });
        if (diff.redirects.added.length + diff.redirects.removed.length > 0) {
            this.appendSection('Redirect changes', diff.redirects.added.length + diff.redirects.removed.length, (section) => {
                for (const name of diff.redirects.added) this.appendMetaRow(section, name, 'now redirects to main domain');
                for (const name of diff.redirects.removed) this.appendMetaRow(section, name, 'no longer redirects to main domain');
            });
        }
        this.appendSection('New security findings', diff.security.newIssues.length, (section) => {
            for (const item of diff.security.newIssues) this.appendSecurityRow(section, item);
        });
        this.appendSection('No longer flagged', diff.security.resolvedIssues.length, (section) => {
            for (const item of diff.security.resolvedIssues) this.appendSecurityRow(section, item);
        });
        this.appendSection('New notable findings', diff.findings.added.length, (section) => {
            for (const item of diff.findings.added) this.appendFindingRow(section, item);
        });
        this.appendSection('Notable findings no longer present', diff.findings.removed.length, (section) => {
            for (const item of diff.findings.removed) this.appendFindingRow(section, item);
        });

        // Unchanged summary line for context
        const unchanged = this.el('div', 'compare-note');
        unchanged.textContent = `Unchanged: ${diff.subdomains.unchanged} subdomains, ` +
            `${diff.services.unchanged} services.`;
        this.resultsContainer.appendChild(unchanged);
    }

    /** Delta chip strip: totals for both scans with signed deltas. */
    renderChips(diff) {
        const chips = this.el('div', 'compare-chips');
        for (const stat of diff.stats) {
            const chip = this.el('span', 'compare-chip');
            let cls = 'same';
            if (stat.delta > 0) cls = 'up';
            else if (stat.delta < 0) cls = 'down';
            chip.classList.add(cls);
            const sign = stat.delta > 0 ? '+' : '';
            chip.textContent = `${stat.name}: ${stat.a} → ${stat.b} (${sign}${stat.delta})`;
            chips.appendChild(chip);
        }
        for (const level of ['high', 'medium', 'low']) {
            const count = diff.security.counts[level];
            if (count.delta === 0 && count.b === 0) continue; // skip empty risk levels
            const chip = this.el('span', `compare-chip compare-risk-${level}`);
            chip.classList.add(count.delta > 0 ? 'up' : (count.delta < 0 ? 'down' : 'same'));
            const sign = count.delta > 0 ? '+' : '';
            chip.textContent = `${level} risk issues: ${count.a} → ${count.b} (${sign}${count.delta})`;
            chips.appendChild(chip);
        }
        return chips;
    }

    /**
     * Append a collapsible section (same visual language as the report's
     * collapsible sections) - skipped entirely when count is 0.
     */
    appendSection(title, count, fill) {
        if (!count || count <= 0) return;
        const section = this.el('div', 'collapsible-section expanded');
        const sectionId = `compare-section-${++CompareManager.sectionCounter}`;
        const sectionHeader = this.el('div', 'section-header');
        sectionHeader.addEventListener('click', () => this.toggleSection(sectionId, section, sectionHeader));
        const sectionTitle = this.el('div', 'section-title');
        const icon = this.el('span', 'toggle-icon', '▼');
        const heading = this.el('h2');
        heading.textContent = `${title} (${count})`;
        sectionTitle.appendChild(icon);
        sectionTitle.appendChild(heading);
        sectionHeader.appendChild(sectionTitle);
        const content = this.el('div', 'section-content compare-section-content');
        content.id = sectionId;
        content.style.display = 'block';
        // Enforce the render cap: fill() appends through this proxy, rows
        // beyond maxRows are dropped and summarized in a trailing note.
        let appended = 0;
        const capped = {
            appendChild: (node) => {
                appended++;
                if (appended <= this.maxRows) content.appendChild(node);
            }
        };
        fill(capped);
        if (appended > this.maxRows) {
            content.appendChild(this.el('div', 'compare-item compare-item-meta',
                `…and ${appended - this.maxRows} more (row cap ${this.maxRows})`));
        }
        section.appendChild(sectionHeader);
        section.appendChild(content);
        this.resultsContainer.appendChild(section);
    }

    /** Local collapsible toggle (same behavior as the report's global one). */
    toggleSection(sectionId, section, sectionHeader) {
        const content = document.getElementById(sectionId);
        if (!content) return;
        const icon = sectionHeader.querySelector('.toggle-icon');
        if (content.style.display === 'none') {
            content.style.display = 'block';
            if (icon) icon.textContent = '▼';
            section.classList.add('expanded');
        } else {
            content.style.display = 'none';
            if (icon) icon.textContent = '▶';
            section.classList.remove('expanded');
        }
    }

    /** Subdomain row (added/removed): name + IPs/hosting/service meta. */
    appendSubdomainRow(section, item, kind) {
        const row = this.el('div', `compare-item compare-item-${kind}`);
        const name = this.el('span', 'compare-item-name', item.name || '(unknown)');
        row.appendChild(name);
        const meta = [];
        if (item.ips && item.ips.length > 0) meta.push(`IP: ${item.ips.join(', ')}`);
        if (item.isp) meta.push(`hosting: ${item.isp}`);
        if (item.service) meta.push(`service: ${item.service}`);
        if (meta.length > 0) {
            row.appendChild(this.el('span', 'compare-item-meta', ` — ${meta.join(' · ')}`));
        }
        section.appendChild(row);
    }

    /** Changed-subdomain row: explicit change lines. */
    appendChangedSubdomainRow(section, item) {
        const row = this.el('div', 'compare-item compare-item-changed');
        row.appendChild(this.el('span', 'compare-item-name', item.name || '(unknown)'));
        const lines = this.el('div', 'compare-change-lines');
        if (item.addedIps.length > 0) {
            lines.appendChild(this.el('div', 'compare-change-line compare-line-up',
                `IP added: ${item.addedIps.join(', ')}`));
        }
        if (item.removedIps.length > 0) {
            lines.appendChild(this.el('div', 'compare-change-line compare-line-down',
                `IP removed: ${item.removedIps.join(', ')}`));
        }
        if (item.openedPorts.length > 0) {
            lines.appendChild(this.el('div', 'compare-change-line compare-line-up',
                `Ports opened: ${item.openedPorts.join(', ')}`));
        }
        if (item.closedPorts.length > 0) {
            lines.appendChild(this.el('div', 'compare-change-line compare-line-down',
                `Ports closed: ${item.closedPorts.join(', ')}`));
        }
        if (item.ispA !== item.ispB) {
            lines.appendChild(this.el('div', 'compare-change-line',
                `Hosting: ${item.ispA || 'unknown'} → ${item.ispB || 'unknown'}`));
        }
        if (item.serviceA !== item.serviceB) {
            lines.appendChild(this.el('div', 'compare-change-line',
                `Service: ${item.serviceA || 'none'} → ${item.serviceB || 'none'}`));
        }
        row.appendChild(lines);
        section.appendChild(row);
    }

    /** Generic name + optional meta note row. */
    appendMetaRow(section, name, meta) {
        const row = this.el('div', 'compare-item');
        row.appendChild(this.el('span', 'compare-item-name', name || '(unknown)'));
        if (meta) row.appendChild(this.el('span', 'compare-item-meta', ` — ${meta}`));
        section.appendChild(row);
    }

    /** Security issue row with risk badge. */
    appendSecurityRow(section, issue) {
        const row = this.el('div', 'compare-item');
        const risk = issue.risk || 'info';
        row.appendChild(this.el('span', `compare-risk-badge compare-risk-${risk}`, risk.toUpperCase()));
        row.appendChild(this.el('span', 'compare-item-name', `${issue.category}: ${issue.description || issue.type || ''}`));
        section.appendChild(row);
    }

    /** Interesting-finding row. */
    appendFindingRow(section, finding) {
        const row = this.el('div', 'compare-item');
        if (finding.subdomain) {
            row.appendChild(this.el('span', 'compare-item-name', finding.subdomain));
        }
        row.appendChild(this.el('span', 'compare-item-meta', finding.description || finding.type || ''));
        section.appendChild(row);
    }

    /** DOM helper - text content is always set via textContent (XSS-safe). */
    el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }
}

CompareManager.sectionCounter = 0;

// Single global instance (repo convention: window.<module>). UI wiring is
// skipped outside a browser document (tests, workers).
window.compareManager = new CompareManager();
if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => window.compareManager.init());
    } else {
        window.compareManager.init();
    }
}
