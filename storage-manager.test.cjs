const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');

// Load the browser-global script in a sandbox with a stub window (no
// indexedDB -> the manager runs in deterministic in-memory mode).
const storageSource = readFileSync(`${__dirname}/js/storage-manager.js`, 'utf8');
const sandboxWindow = {};
new Function('window', storageSource)(sandboxWindow);
const StorageManager = sandboxWindow.storageManager.constructor;

function createManager(options = {}) {
    return new StorageManager({ indexedDBFactory: null, ...options });
}

test('serializeValue converts Maps (including nested) to plain records and deserializeValue revives them', () => {
    const manager = createManager();
    const original = {
        services: new Map([
            ['aws-elb', { name: 'AWS ELB', sourceSubdomains: ['a.example.com', 'b.example.com'] }],
            ['gcp-lb', { name: 'GCP LB', meta: new Map([['region', 'eu-west-1']]) }]
        ]),
        stats: { totalSubdomains: 2, scanTime: 12.5 },
        tags: ['x', 'y'],
        when: new Date('2026-01-01T00:00:00Z'),
        empty: null
    };

    const serialized = manager.serializeValue(original);
    // "normal format" on disk: plain objects/arrays, marker records for Maps
    assert.equal(serialized.services.__map, true);
    assert.deepEqual(serialized.services.entries[0][0], 'aws-elb');
    assert.deepEqual(serialized.services.entries[0][1].sourceSubdomains, ['a.example.com', 'b.example.com']);
    assert.deepEqual(serialized.services.entries[1][1].meta.entries, [['region', 'eu-west-1']]);
    assert.deepEqual(serialized.stats, { totalSubdomains: 2, scanTime: 12.5 });

    const revived = manager.deserializeValue(serialized);
    assert.ok(revived.services instanceof Map);
    assert.equal(revived.services.get('aws-elb').name, 'AWS ELB');
    assert.deepEqual(revived.services.get('aws-elb').sourceSubdomains, ['a.example.com', 'b.example.com']);
    assert.ok(revived.services.get('gcp-lb').meta instanceof Map);
    assert.equal(revived.services.get('gcp-lb').meta.get('region'), 'eu-west-1');
    assert.deepEqual(revived.stats, original.stats);
    assert.deepEqual(revived.tags, ['x', 'y']);
    assert.deepEqual(revived.when, original.when);
    assert.equal(revived.empty, null);
});

test('serializeValue tolerates circular references and deep structures', () => {
    const manager = createManager();
    const node = { name: 'root' };
    node.self = node;
    const serialized = manager.serializeValue(node);
    assert.equal(serialized.name, 'root');
    assert.deepEqual(manager.deserializeValue(serialized.self), null);

    const deep = { a: { b: { c: { d: new Map([['k', 'v']]) } } } };
    const revivedDeep = manager.deserializeValue(manager.serializeValue(deep));
    assert.equal(revivedDeep.a.b.c.d.get('k'), 'v');
});

test('saveAnalysis persists the latest analysis and loadLatestAnalysis revives Maps', async () => {
    const manager = createManager();
    const id = await manager.saveAnalysis({
        domain: 'example.com',
        analysisMode: 'standard',
        processedData: { stats: { totalSubdomains: 7 }, services: new Map([['k', { name: 'Service K' }]]) },
        securityResults: { dnsIssues: [{ type: 'test', risk: 'low' }] },
        interestingFindings: [{ title: 'Finding' }]
    });
    assert.equal(typeof id, 'number');

    const restored = await manager.loadLatestAnalysis();
    assert.equal(restored.domain, 'example.com');
    assert.equal(restored.analysisMode, 'standard');
    assert.equal(restored.id, id);
    assert.ok(restored.processedData.services instanceof Map);
    assert.equal(restored.processedData.services.get('k').name, 'Service K');
    assert.equal(restored.processedData.stats.totalSubdomains, 7);
    assert.deepEqual(restored.securityResults.dnsIssues, [{ type: 'test', risk: 'low' }]);
    assert.deepEqual(restored.interestingFindings, [{ title: 'Finding' }]);
});

test('saveAnalysis keeps only the newest maxAnalyses records', async () => {
    const manager = createManager({ maxAnalyses: 2 });
    await manager.saveAnalysis({ domain: 'first.com', processedData: {} });
    await new Promise(resolve => setTimeout(resolve, 5)); // distinct analyzedAt timestamps
    await manager.saveAnalysis({ domain: 'second.com', processedData: {} });
    await new Promise(resolve => setTimeout(resolve, 5));
    await manager.saveAnalysis({ domain: 'third.com', processedData: {} });

    const list = await manager.listAnalyses(10);
    assert.deepEqual(list.map(r => r.domain), ['third.com', 'second.com']);
    const latest = await manager.loadLatestAnalysis();
    assert.equal(latest.domain, 'third.com');
});

test('AI session merges messages and summary; transcript is capped', async () => {
    const manager = createManager();
    const messages = Array.from({ length: 5 }, (_, i) => ({ kind: 'user', text: `msg ${i}`, ts: `2026-01-0${i + 1}` }));

    await manager.saveAiMessages(1, 'example.com', messages);
    let session = await manager.loadAiSession(1);
    assert.equal(session.domain, 'example.com');
    assert.deepEqual(session.messages, messages);

    await manager.saveAiSummary(1, 'example.com', { text: 'summary text', engine: 'test-engine' });
    session = await manager.loadAiSession(1);
    assert.equal(session.summary.text, 'summary text');
    assert.equal(session.summary.engine, 'test-engine');
    assert.deepEqual(session.summary.createdAt, new Date(session.summary.createdAt).toISOString());
    // summary merge must not wipe messages
    assert.deepEqual(session.messages, messages);

    // Cap: only the last maxTranscriptEntries messages are kept
    const capped = createManager({ maxTranscriptEntries: 3 });
    await capped.saveAiMessages(1, 'example.com', messages);
    session = await capped.loadAiSession(1);
    assert.equal(session.messages.length, 3);
    assert.deepEqual(session.messages.map(m => m.text), ['msg 2', 'msg 3', 'msg 4']);

    // No session key -> no-op, no record created
    await manager.saveAiMessages(null, 'example.com', messages);
    await manager.saveAiSummary(undefined, 'example.com', { text: 'x' });
    assert.deepEqual(await manager.loadAiSession(null), null);
});

test('concurrent message and summary writes do not lose each other (write queue)', async () => {
    const manager = createManager();
    const messages = [{ kind: 'user', text: 'q', ts: 'x' }];
    // Fire both without awaiting between them - the write queue serializes the
    // read-modify-write cycles so the merged record contains both fields.
    await Promise.all([
        manager.saveAiMessages(1, 'example.com', messages),
        manager.saveAiSummary(1, 'example.com', { text: 's', engine: 'e' })
    ]);
    const session = await manager.loadAiSession(1);
    assert.deepEqual(session.messages, messages, 'messages survive a concurrent summary save');
    assert.equal(session.summary.text, 's', 'summary survives a concurrent message save');
});

test('analysis trimming also prunes the orphaned AI session (memory parity)', async () => {
    const manager = createManager({ maxAnalyses: 1 });
    const id1 = await manager.saveAnalysis({ domain: 'one.com', processedData: {} });
    await manager.saveAiMessages(id1, 'one.com', [{ kind: 'user', text: 'a', ts: 'x' }]);
    assert.ok(await manager.loadAiSession(id1), 'session stored');

    const id2 = await manager.saveAnalysis({ domain: 'two.com', processedData: {} }); // trims id1
    assert.equal((await manager.loadLatestAnalysis()).domain, 'two.com', 'newest analysis kept');
    assert.equal(await manager.loadAiSession(id1), null, 'orphaned session pruned with its analysis');

    await manager.saveAiMessages(id2, 'two.com', [{ kind: 'user', text: 'b', ts: 'x' }]);
    assert.equal((await manager.loadAiSession(id2)).messages[0].text, 'b', 'session of kept analysis intact');
});

test('findings: add truncates, list is newest-first, clear empties the store', async () => {
    const manager = createManager();
    const longTitle = 'T'.repeat(500);
    const longDetail = 'D'.repeat(5000);
    const id = await manager.addFinding({ title: longTitle, detail: longDetail, domain: 'example.com', createdAt: '2026-01-01T00:00:00Z' });
    await manager.addFinding({ title: 'second', detail: 'second detail', domain: 'example.com', createdAt: '2026-01-02T00:00:00Z' });

    const findings = await manager.listFindings(50);
    assert.equal(findings.length, 2);
    assert.equal(findings[0].title, 'second'); // newest first
    assert.equal(findings[1].title.length, 200);
    assert.equal(findings[1].detail.length, 2000);
    assert.equal(findings[1].createdAt, '2026-01-01T00:00:00Z'); // legacy createdAt preserved
    assert.equal(findings[1].id, id);

    await manager.clearFindings();
    assert.deepEqual(await manager.listFindings(50), []);
});

test('memory mode is engaged when IndexedDB is unavailable (no legacy migration crash)', async () => {
    const manager = createManager();
    assert.equal(manager.useMemory, false); // not decided until init
    await manager.init();
    assert.equal(manager.useMemory, true); // no indexedDB in this sandbox
    assert.equal(await manager.loadLatestAnalysis(), null);
    assert.deepEqual(await manager.listAnalyses(), []);
    assert.equal(await manager.loadAiSession(42), null);
});
