const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');

// Load the browser-global script in a sandbox with a stub window (no
// document -> UI wiring is skipped, the diff engine stays deterministic).
const source = readFileSync(`${__dirname}/js/compare-manager.js`, 'utf8');
const sandboxWindow = {};
new Function('window', source)(sandboxWindow);
const CompareManager = sandboxWindow.compareManager.constructor;

/** Build a manager with default (no) dependencies. */
function createManager(options = {}) {
    return new CompareManager(options);
}

/** Minimal stored-record factory: only what the diff engine reads. */
function scan(id, domain, processedData, extras = {}) {
    return {
        id,
        domain,
        analysisMode: 'standard',
        analyzedAt: extras.analyzedAt || '2026-01-01T00:00:00Z',
        processedData,
        securityResults: extras.securityResults || {},
        interestingFindings: extras.interestingFindings || []
    };
}

function subdomain(name, { ips = [], ports = [], isp = null, country = null, service = null } = {}) {
    return {
        subdomain: name,
        ipAddresses: ips,
        shodanInfo: ports.length > 0 ? { ports } : null,
        asnInfo: isp ? { isp, countryName: country } : null,
        primaryService: service ? { name: service, category: 'x' } : null
    };
}

function service(name, category = 'infrastructure', provider = null) {
    const entry = { name, category, metadata: {} };
    if (provider) entry.metadata.provider = provider;
    return entry;
}

// ==========================================
// computeDiff - subdomains
// ==========================================

test('computeDiff reports added, removed and unchanged subdomains', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map([
            ['a.example.com', subdomain('a.example.com', { ips: ['1.1.1.1'] })],
            ['b.example.com', subdomain('b.example.com', { ips: ['2.2.2.2'] })]
        ]),
        services: new Map(),
        historicalRecords: [],
        redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map([
            ['a.example.com', subdomain('a.example.com', { ips: ['1.1.1.1'] })],
            ['c.example.com', subdomain('c.example.com', { ips: ['3.3.3.3'] })]
        ]),
        services: new Map(),
        historicalRecords: [],
        redirectsToMain: []
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.subdomains.added.map(s => s.name), ['c.example.com']);
    assert.deepEqual(diff.subdomains.added[0].ips, ['3.3.3.3']);
    assert.deepEqual(diff.subdomains.removed.map(s => s.name), ['b.example.com']);
    assert.equal(diff.subdomains.changed.length, 0);
    assert.equal(diff.subdomains.unchanged, 1);
    const subdomainsStat = diff.stats.find(s => s.name === 'Subdomains');
    assert.deepEqual(subdomainsStat, { name: 'Subdomains', a: 2, b: 2, delta: 0 });
    assert.equal(diff.changeCount, 2); // 1 added + 1 removed
    assert.equal(diff.sameDomain, true);
});

test('computeDiff flags in-place changes: IPs, ports, hosting and service', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map([
            ['app.example.com', subdomain('app.example.com', {
                ips: ['1.1.1.1', '10.0.0.5'], ports: [80, 443, 22],
                isp: 'Old Host', country: 'US', service: 'Shopify'
            })]
        ]),
        services: new Map(),
        historicalRecords: [],
        redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map([
            ['app.example.com', subdomain('app.example.com', {
                ips: ['1.1.1.1', '9.9.9.9'], ports: [80, 443, 8080],
                isp: 'New Host', country: 'DE', service: 'Vercel'
            })]
        ]),
        services: new Map(),
        historicalRecords: [],
        redirectsToMain: []
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.equal(diff.subdomains.added.length, 0);
    assert.equal(diff.subdomains.removed.length, 0);
    assert.equal(diff.subdomains.changed.length, 1);
    const change = diff.subdomains.changed[0];
    assert.equal(change.name, 'app.example.com');
    assert.deepEqual(change.addedIps, ['9.9.9.9']);
    assert.deepEqual(change.removedIps, ['10.0.0.5']);
    assert.deepEqual(change.openedPorts, [8080]);
    assert.deepEqual(change.closedPorts, [22]);
    assert.equal(change.ispA, 'Old Host, US');
    assert.equal(change.ispB, 'New Host, DE');
    assert.equal(change.serviceA, 'Shopify');
    assert.equal(change.serviceB, 'Vercel');
    assert.equal(diff.subdomains.unchanged, 0);
    assert.equal(diff.changeCount, 1);
});

test('computeDiff treats an identical subdomain as unchanged (no false positive)', () => {
    const manager = createManager();
    const entry = subdomain('same.example.com', { ips: ['1.1.1.1'], ports: [443], isp: 'Host', service: 'CDN' });
    const scanA = scan(1, 'example.com', {
        subdomains: new Map([['same.example.com', entry]]),
        services: new Map(), historicalRecords: [], redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map([['same.example.com', subdomain('same.example.com', {
            ips: ['1.1.1.1'], ports: [443], isp: 'Host', service: 'CDN'
        })]]),
        services: new Map(), historicalRecords: [], redirectsToMain: []
    });
    const diff = manager.computeDiff(scanA, scanB);
    assert.equal(diff.subdomains.changed.length, 0);
    assert.equal(diff.subdomains.unchanged, 1);
    assert.equal(diff.changeCount, 0);
});

// ==========================================
// computeDiff - services, historical, redirects
// ==========================================

test('computeDiff reports service additions, removals and category moves', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map(),
        services: new Map([
            ['aws', service('AWS', 'cloud', 'Amazon')],
            ['gcp', service('GCP', 'cloud')],
            ['keep', service('Keep', 'cdn')]
        ]),
        historicalRecords: [],
        redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map(),
        services: new Map([
            ['gcp', service('GCP', 'cloud')],
            ['keep', service('Keep', 'hosting')], // category moved
            ['azure', service('Azure', 'cloud', 'Microsoft')]
        ]),
        historicalRecords: [],
        redirectsToMain: []
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.services.added.map(s => s.name), ['Azure']);
    assert.deepEqual(diff.services.removed.map(s => s.name), ['AWS']);
    assert.deepEqual(diff.services.changed, [{
        name: 'Keep', categoryA: 'cdn', categoryB: 'hosting', providerA: null, providerB: null
    }]);
    assert.equal(diff.services.unchanged, 1); // gcp
    const providersStat = diff.stats.find(s => s.name === 'Providers');
    // Amazon (scan A) swapped for Microsoft (scan B) - one provider each side
    assert.deepEqual(providersStat, { name: 'Providers', a: 1, b: 1, delta: 0 });
});

test('computeDiff flags a provider-only service change (keeps the Providers chip honest)', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map(),
        services: new Map([['cdn', service('CDN', 'cdn', 'OldProvider')]]),
        historicalRecords: [],
        redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map(),
        services: new Map([['cdn', service('CDN', 'cdn', 'NewProvider')]]),
        historicalRecords: [],
        redirectsToMain: []
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.services.changed, [{
        name: 'CDN', categoryA: 'cdn', categoryB: 'cdn', providerA: 'OldProvider', providerB: 'NewProvider'
    }]);
    assert.equal(diff.changeCount, 1); // must NOT read as "no changes detected"
    const providersStat = diff.stats.find(s => s.name === 'Providers');
    assert.equal(providersStat.delta, 0); // one provider swapped for another
});

test('computeDiff reports historical record and redirect changes', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map(),
        services: new Map(),
        historicalRecords: [
            { subdomain: 'old.example.com', sources: ['crt.sh'] },
            { subdomain: 'keep.example.com', sources: ['crt.sh'] }
        ],
        redirectsToMain: [{ subdomain: 'www.example.com', redirectTarget: 'example.com' }]
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map(),
        services: new Map(),
        historicalRecords: [
            { subdomain: 'keep.example.com', sources: ['crt.sh'] },
            { subdomain: 'new.example.com', sources: ['crt.sh', 'HackerTarget'] },
            { subdomain: 'found.example.com', source: 'SSLMate' } // legacy single-source shape
        ],
        redirectsToMain: [
            { subdomain: 'www.example.com', redirectTarget: 'example.com' },
            { subdomain: 'mail.example.com', redirectTarget: 'example.com' }
        ]
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.historical.added.map(r => r.name), ['new.example.com', 'found.example.com']);
    assert.deepEqual(diff.historical.added[0].sources, ['crt.sh', 'HackerTarget']);
    assert.deepEqual(diff.historical.added[1].sources, ['SSLMate']);
    assert.deepEqual(diff.historical.removed.map(r => r.name), ['old.example.com']);
    assert.deepEqual(diff.redirects.added, ['mail.example.com']);
    assert.deepEqual(diff.redirects.removed, []);
    const histStat = diff.stats.find(s => s.name === 'Historical records');
    assert.equal(histStat.delta, 1);
    const redirStat = diff.stats.find(s => s.name === 'Redirects');
    assert.equal(redirStat.delta, 1);
});

// ==========================================
// computeDiff - security + findings
// ==========================================

test('computeDiff counts security issues per risk and lists new/resolved ones', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: new Map(), services: new Map(), historicalRecords: [], redirectsToMain: []
    }, {
        securityResults: {
            dnsIssues: [{ type: 'weak_dnssec', risk: 'medium', description: 'SHA-1 DS digest' }],
            cloudIssues: [{ type: 'open_bucket', risk: 'high', description: 'bucket open' }],
            takeovers: [{ type: 'dangling_cname', risk: 'high', description: 'dangling cname' }]
        }
    });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map(), services: new Map(), historicalRecords: [], redirectsToMain: []
    }, {
        securityResults: {
            dnsIssues: [
                { type: 'weak_dnssec', risk: 'medium', description: 'SHA-1 DS digest' },      // unchanged
                { type: 'weak_dkim', risk: 'low', description: 'empty p=' }                   // new
            ],
            cloudIssues: [],
            takeovers: []                                                                     // both high resolved
        }
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.security.counts.high, { name: 'high', a: 2, b: 0, delta: -2 });
    assert.deepEqual(diff.security.counts.medium, { name: 'medium', a: 1, b: 1, delta: 0 });
    assert.deepEqual(diff.security.counts.low, { name: 'low', a: 0, b: 1, delta: 1 });
    assert.deepEqual(diff.security.newIssues, [
        { category: 'dns', type: 'weak_dkim', risk: 'low', description: 'empty p=' }
    ]);
    assert.equal(diff.security.resolvedIssues.length, 2);
    assert.equal(diff.changeCount, 3); // 1 new issue + 2 resolved
});

test('computeDiff diffs interesting findings keyed on type+subdomain+description', () => {    const manager = createManager();
    const findingA = { type: 'service_subdomain', risk: 'info', subdomain: 'ftp.example.com', description: 'Service-related subdomain: FTP' };
    const scanA = scan(1, 'example.com', {
        subdomains: new Map(), services: new Map(), historicalRecords: [], redirectsToMain: []
    }, { interestingFindings: [findingA] });
    const scanB = scan(2, 'example.com', {
        subdomains: new Map(), services: new Map(), historicalRecords: [], redirectsToMain: []
    }, {
        interestingFindings: [
            findingA,
            { type: 'service_subdomain', risk: 'info', subdomain: 'admin.example.com', description: 'Service-related subdomain: SMTP' }
        ]
    });

    const diff = manager.computeDiff(scanA, scanB);
    assert.equal(diff.findings.added.length, 1);
    assert.equal(diff.findings.added[0].subdomain, 'admin.example.com');
    assert.equal(diff.findings.removed.length, 0);
});

// ==========================================
// Robustness
// ==========================================

test('computeDiff handles empty/missing processedData on both sides', () => {
    const manager = createManager();
    const diff = manager.computeDiff(scan(1, 'a.com', {}), scan(2, 'a.com', null));
    assert.equal(diff.changeCount, 0);
    assert.deepEqual(diff.stats.find(s => s.name === 'Subdomains'), { name: 'Subdomains', a: 0, b: 0, delta: 0 });
});

test('computeDiff accepts array-shaped collections (defensive, like the AI tools)', () => {
    const manager = createManager();
    const scanA = scan(1, 'example.com', {
        subdomains: [subdomain('a.example.com', { ips: ['1.1.1.1'] })],
        services: [service('AWS')],
        historicalRecords: [],
        redirectsToMain: []
    });
    const scanB = scan(2, 'example.com', {
        subdomains: [subdomain('a.example.com', { ips: ['1.1.1.1'] }), subdomain('b.example.com', {})],
        services: [service('AWS')],
        historicalRecords: [],
        redirectsToMain: []
    });
    const diff = manager.computeDiff(scanA, scanB);
    assert.deepEqual(diff.subdomains.added.map(s => s.name), ['b.example.com']);
    assert.equal(diff.services.unchanged, 1);
});

test('computeDiff flags cross-domain comparisons instead of failing', () => {
    const manager = createManager();
    const diff = manager.computeDiff(
        scan(1, 'example.com', { subdomains: new Map(), services: new Map() }),
        scan(2, 'other.com', { subdomains: new Map(), services: new Map() })
    );
    assert.equal(diff.sameDomain, false);
    assert.equal(diff.a.domain, 'example.com');
    assert.equal(diff.b.domain, 'other.com');
});

// ==========================================
// UI helpers (DOM-free parts)
// ==========================================

test('scanLabel formats id, mode and timestamp', () => {
    const manager = createManager();
    assert.equal(
        manager.scanLabel({ id: 3, analysisMode: 'quickEmail', analyzedAt: '2026-12-12T10:30:00Z' }),
        '#3 · quickEmail · 2026-12-12 10:30'
    );
});

test('entriesOf keeps Map keys and derives keys from arrays', () => {
    const manager = createManager();
    const fromMap = manager.entriesOf(new Map([['k', { name: 'v' }]]));
    assert.equal(fromMap.get('k').name, 'v');
    const fromArray = manager.entriesOf([{ subdomain: 'x.y' }, { name: 'svc' }]);
    assert.ok(fromArray.has('x.y'));
    assert.ok(fromArray.has('svc'));
    assert.equal(manager.entriesOf(undefined).size, 0);
    assert.equal(manager.entriesOf('nope').size, 0);
});
