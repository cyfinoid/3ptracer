const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');

// Load the browser-global scripts in sandboxes with stub window/document.
// chat-app.js guards its bootstrap on window+document; ai-analyzer.js and
// ai-chat.js run their global-instance block only when AI_CONFIG.ENABLED is
// true, so the sandbox enables it and provides a DOM stub returning null
// (every getElementById call in those blocks is null-guarded).
function createSandbox() {
    const window = {
        AI_CONFIG: { ENABLED: true },
        storageManager: null,
        logger: null
    };
    // Minimal DOM: createElement builds inspectable nodes (children tree,
    // textContent, className, href...) - everything appendMarkdown uses -
    // while staying obviously free of innerHTML.
    function makeFakeElement(tag) {
        const el = {
            tagName: String(tag).toUpperCase(),
            children: [],
            className: '',
            style: {},
            href: '',
            target: '',
            rel: '',
            appendChild(child) {
                el.children.push(child);
                return child;
            }
        };
        Object.defineProperty(el, 'textContent', {
            get() { return el._text || ''; },
            set(value) { el._text = String(value); el.children = []; }
        });
        return el;
    }
    const document = {
        getElementById: () => null,
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: () => {},
        createElement: (tag) => makeFakeElement(tag),
        createTextNode: (text) => ({ nodeType: 3, text: String(text), get textContent() { return this.text; } })
    };
    return { window, document };
}

// Walk a fake-element tree and collect visible text (text nodes + leaves).
function collectText(node) {
    if (!node) return '';
    if (node.nodeType === 3) return node.text;
    let out = node._text || '';
    for (const child of node.children || []) out += collectText(child);
    return out;
}

function findChildren(node, tagName) {
    return (node.children || []).filter(c => c.tagName === tagName.toUpperCase());
}

const chatAppSource = readFileSync(`${__dirname}/js/chat-app.js`, 'utf8');
const analyzerSource = readFileSync(`${__dirname}/js/ai-analyzer.js`, 'utf8');
const aiChatSource = readFileSync(`${__dirname}/js/ai-chat.js`, 'utf8');

function loadChatApp() {
    const { window, document } = createSandbox();
    new Function('window', 'document', chatAppSource)(window, document);
    const ChatApp = window.chatApp.constructor;
    return { ChatApp, window };
}

function loadAnalyzer() {
    const { window, document } = createSandbox();
    new Function('window', 'document', analyzerSource)(window, document);
    const AIAnalyzer = window.aiAnalyzer.constructor;
    return { AIAnalyzer, window };
}

function loadAIChat() {
    const { window, document } = createSandbox();
    new Function('window', 'document', analyzerSource)(window, document);
    new Function('window', 'document', aiChatSource)(window, document);
    const AIChat = window.aiChat.constructor;
    return { AIChat, window, document };
}

// ai-analyzer resolves the Chrome Prompt API off `self`; bind self to the
// sandbox window so tests can install a fake LanguageModel there.
function loadAnalyzerWithPromptAPI(promptAPI, options = {}) {
    const { window, document } = createSandbox();
    window.AI_CONFIG = { ENABLED: true };
    new Function('window', 'document', 'self', analyzerSource)(window, document, window);
    window.LanguageModel = promptAPI;
    const AIAnalyzer = window.aiAnalyzer.constructor;
    const analyzer = new AIAnalyzer(options);
    return { AIAnalyzer, analyzer, window };
}

// navigator is absent on older Node and accessor-defined on newer ones;
// swap via the full property descriptor so the restore is exact.
function withNavigator(value, fn) {
    const prevDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    Object.defineProperty(globalThis, 'navigator', { value: value, configurable: true });
    return Promise.resolve()
        .then(fn)
        .finally(() => {
            if (prevDesc) {
                Object.defineProperty(globalThis, 'navigator', prevDesc);
            } else {
                delete globalThis.navigator;
            }
        });
}

function fakeCache(entries) {
    // entries: [{url, deleted?}] - mirrors Cache API request/response keys
    const store = entries.map(e => ({ url: e.url, deleted: false }));
    return {
        open: async () => ({
            keys: async () => store.filter(k => !k.deleted),
            delete: async (request) => {
                const hit = store.find(k => (request && request.url ? request.url : request) === k.url && !k.deleted);
                if (hit) { hit.deleted = true; return true; }
                return false;
            }
        }),
        store: store
    };
}

// ==========================================
// Model catalog (verified against Hugging Face 2026-12-10)
// ==========================================

test('catalog offers exactly the three agreed WebGPU models with MiniCPM5 as default', () => {
    const { ChatApp } = loadChatApp();
    const catalog = ChatApp.MODEL_CATALOG;
    assert.equal(catalog.length, 3);
    assert.deepEqual(catalog.map(m => m.id), ['minicpm5-1b', 'sparkx26-1.7b', 'smollm2-360m']);
    assert.equal(ChatApp.DEFAULT_MODEL_ID, 'minicpm5-1b');
    assert.ok(catalog.find(m => m.default).id === 'minicpm5-1b', 'default flag on minicpm5-1b');
    for (const model of catalog) {
        assert.ok(model.repoId.includes('/'), `repoId looks like owner/repo: ${model.repoId}`);
        assert.ok(model.dtypeF16, 'f16 dtype declared');
        assert.ok(model.dtypeFallback, 'fallback dtype declared');
        assert.ok(model.sizeLabel, 'download size surfaced');
        assert.ok(model.params, 'parameter class surfaced');
    }
    // Sub-500M slot: the size label must keep the sub-500MB promise honest
    assert.match(catalog[2].sizeLabel, /270 MB/);
    assert.equal(catalog[2].repoId, 'HuggingFaceTB/SmolLM2-360M-Instruct');
    assert.equal(catalog[0].repoId, 'Mike0021/MiniCPM5-1B-ONNX-Web');
    assert.equal(catalog[1].repoId, 'mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU');
});

test('getModel returns the entry for a known id and null for an unknown one', () => {
    const { ChatApp } = loadChatApp();
    assert.equal(ChatApp.getModel('minicpm5-1b').label, 'MiniCPM5 1B');
    assert.equal(ChatApp.getModel('nope'), null);
});

// ==========================================
// Dtype selection
// ==========================================

test('selectDtype uses q4f16 only when the adapter has shader-f16', () => {
    const { ChatApp } = loadChatApp();
    const spark = ChatApp.getModel('sparkx26-1.7b');
    assert.equal(ChatApp.selectDtype(['shader-f16'], spark), 'q4f16');
    assert.equal(ChatApp.selectDtype([], spark), 'q4');
    assert.equal(ChatApp.selectDtype(undefined, spark), 'q4');
});

test('selectDtype keeps models without an f16 build on their fixed dtype', () => {
    const { ChatApp } = loadChatApp();
    const minicpm = ChatApp.getModel('minicpm5-1b'); // ships only model_q4.onnx
    assert.equal(minicpm.dtypeF16, 'q4');
    assert.equal(ChatApp.selectDtype(['shader-f16'], minicpm), 'q4');
    assert.equal(ChatApp.selectDtype([], minicpm), 'q4');
});

// ==========================================
// pickEngine policy (page-load decision)
// ==========================================

const baseState = {
    loadedEngine: null,
    chromePrompt: 'unsupported',
    webgpu: 'unsupported',
    cached: {},
    savedModel: null
};

test('pickEngine: a deliberately loaded portable engine wins over everything', () => {
    const { ChatApp } = loadChatApp();
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, loadedEngine: 'transformers', chromePrompt: 'available' }),
        { kind: 'ready', engineType: 'transformers' }
    );
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, loadedEngine: 'webllm' }),
        { kind: 'ready', engineType: 'webllm' }
    );
});

test('pickEngine: Chrome built-in AI ready hides the WebGPU picker', () => {
    const { ChatApp } = loadChatApp();
    for (const state of ['available', 'downloading']) {
        assert.deepEqual(
            ChatApp.pickEngine({ ...baseState, chromePrompt: state, webgpu: 'ok' }),
            { kind: 'chrome-ready' }
        );
    }
});

test('pickEngine: cached preferred model auto-loads on the WebGPU path', () => {
    const { ChatApp } = loadChatApp();
    const cached = { 'Mike0021/MiniCPM5-1B-ONNX-Web': true };
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, webgpu: 'ok', cached: cached }),
        { kind: 'auto-load', modelId: 'minicpm5-1b' }
    );
    // saved preference is honored over the default
    const sparkCached = { 'mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU': true };
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, webgpu: 'ok', cached: sparkCached, savedModel: 'sparkx26-1.7b' }),
        { kind: 'auto-load', modelId: 'sparkx26-1.7b' }
    );
});

test('pickEngine: uncached models wait for an explicit download click', () => {
    const { ChatApp } = loadChatApp();
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, webgpu: 'ok', cached: {} }),
        { kind: 'picker' }
    );
    // preference cached-state is checked per repo: another model being cached
    // does not auto-load an uncached preference
    const otherCached = { 'HuggingFaceTB/SmolLM2-360M-Instruct': true };
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, webgpu: 'ok', cached: otherCached, savedModel: 'sparkx26-1.7b' }),
        { kind: 'picker' }
    );
});

test('pickEngine: no WebGPU and no ready Chrome AI is unavailable (Chrome downloadable stays an option card)', () => {
    const { ChatApp } = loadChatApp();
    assert.deepEqual(ChatApp.pickEngine({ ...baseState }), { kind: 'unavailable' });
    assert.deepEqual(
        ChatApp.pickEngine({ ...baseState, webgpu: 'no-adapter', chromePrompt: 'downloadable' }),
        { kind: 'unavailable' }
    );
});

// ==========================================
// Transformers.js engine adapter (AIAnalyzer)
// ==========================================

test('loadTransformersJS rejects a missing repo id and missing WebGPU', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const analyzer = new AIAnalyzer({ tjsLoader: async () => ({}) });
    await assert.rejects(
        () => analyzer.loadTransformersJS({}),
        (error) => error.code === 'MODEL_NOT_SPECIFIED'
    );
    await withNavigator({}, () => assert.rejects(
        () => analyzer.loadTransformersJS({ repoId: 'some/repo' }),
        (error) => error.code === 'NO_WEBGPU'
    ));
});

test('loadTransformersJS creates the pipeline with the requested repo, dtype and device', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const calls = [];
    const fakeTJS = {
        pipeline: async (task, repoId, options) => {
            calls.push({ task, repoId, options });
            return async () => ({});
        }
    };
    const analyzer = new AIAnalyzer({ tjsLoader: async () => fakeTJS });
    await withNavigator({ gpu: {} }, () => analyzer.loadTransformersJS({
        repoId: 'some/repo',
        dtype: 'q4f16',
        onProgress: () => {}
    }));
    assert.equal(calls.length, 1);
    assert.equal(calls[0].task, 'text-generation');
    assert.equal(calls[0].repoId, 'some/repo');
    assert.equal(calls[0].options.dtype, 'q4f16');
    assert.equal(calls[0].options.device, 'webgpu');
    assert.ok(analyzer.hasTJSEngine());
    assert.equal(analyzer.tjsModelId, 'some/repo');
});

test('chatTJS extracts the final assistant message from the generated transcript', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const seen = {};
    const analyzer = new AIAnalyzer({ tjsLoader: async () => ({
        pipeline: async (task, repoId, options) => {
            seen.options = options;
            return async (messages, genOptions) => {
                seen.genOptions = genOptions;
                seen.messages = messages;
                return [{ generated_text: [
                    { role: 'system', content: 'sys' },
                    { role: 'user', content: 'q' },
                    { role: 'assistant', content: '{"action":"final","answer":"42 subdomains"}' }
                ] }];
            };
        }
    }) });
    await withNavigator({ gpu: {} }, async () => {
        await analyzer.loadTransformersJS({ repoId: 'some/repo' });
    });
    const text = await analyzer.chatTJS([{ role: 'user', content: 'q' }]);
    assert.equal(text, '{"action":"final","answer":"42 subdomains"}');
    // Greedy decoding for stable JSON decisions
    assert.equal(seen.genOptions.do_sample, false);
    assert.ok(seen.genOptions.max_new_tokens > 0);
});

test('chatTJS without a loaded engine throws MODEL_NOT_LOADED', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const analyzer = new AIAnalyzer({ tjsLoader: async () => ({}) });
    await assert.rejects(
        () => analyzer.chatTJS([{ role: 'user', content: 'q' }]),
        (error) => error.code === 'MODEL_NOT_LOADED'
    );
});

// ==========================================
// Model cache checks (Cache API)
// ==========================================

test('getTJSCachedRepos detects only repos whose files are in the transformers cache', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const cache = fakeCache([
        { url: 'https://huggingface.co/Mike0021/MiniCPM5-1B-ONNX-Web/resolve/main/onnx/model_q4.onnx' },
        { url: 'https://huggingface.co/Mike0021/MiniCPM5-1B-ONNX-Web/resolve/main/tokenizer.json' },
        { url: 'https://huggingface.co/other/repo/resolve/main/x' }
    ]);
    const analyzer = new AIAnalyzer({ cacheFactory: cache });
    const repos = ['Mike0021/MiniCPM5-1B-ONNX-Web', 'mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU'];
    const result = await analyzer.getTJSCachedRepos(repos);
    assert.equal(result['Mike0021/MiniCPM5-1B-ONNX-Web'], true);
    assert.equal(result['mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU'], false);
});

test('getTJSCachedRepos degrades to all-false when the Cache API is unavailable', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const analyzer = new AIAnalyzer({ cacheFactory: null });
    const result = await analyzer.getTJSCachedRepos(['some/repo']);
    assert.deepEqual(result, { 'some/repo': false });
});

test('deleteTJSModel removes only the selected repo entries and reports the count', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const cache = fakeCache([
        { url: 'https://huggingface.co/Mike0021/MiniCPM5-1B-ONNX-Web/resolve/main/onnx/model_q4.onnx' },
        { url: 'https://huggingface.co/Mike0021/MiniCPM5-1B-ONNX-Web/resolve/main/tokenizer.json' },
        { url: 'https://huggingface.co/mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU/resolve/main/onnx/model_q4f16.onnx' }
    ]);
    const analyzer = new AIAnalyzer({ cacheFactory: cache });
    const result = await analyzer.deleteTJSModel('Mike0021/MiniCPM5-1B-ONNX-Web');
    assert.equal(result.deleted, true);
    assert.equal(result.files, 2);
    const remaining = cache.store.filter(k => !k.deleted).map(k => k.url);
    assert.deepEqual(remaining, [
        'https://huggingface.co/mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU/resolve/main/onnx/model_q4f16.onnx'
    ]);
});

test('multiple downloaded models coexist in the cache (no overwrite)', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const { ChatApp } = loadChatApp();
    const repos = ChatApp.MODEL_CATALOG.map(m => m.repoId);
    const cache = fakeCache(repos.flatMap(repo => [
        { url: `https://huggingface.co/${repo}/resolve/main/onnx/model.onnx` },
        { url: `https://huggingface.co/${repo}/resolve/main/onnx/model.onnx_data` }
    ]));
    const analyzer = new AIAnalyzer({ cacheFactory: cache });
    const cached = await analyzer.getTJSCachedRepos(repos);
    assert.deepEqual(cached, Object.fromEntries(repos.map(r => [r, true])));
    // deleting one never touches the others
    await analyzer.deleteTJSModel(repos[1]);
    const after = await analyzer.getTJSCachedRepos(repos);
    assert.equal(after[repos[0]], true);
    assert.equal(after[repos[1]], false);
    assert.equal(after[repos[2]], true);
});

test('TJS runtime sources are pinned and cache name matches transformers.js', () => {
    const { AIAnalyzer } = loadAnalyzer();
    for (const url of AIAnalyzer.TJS_RUNTIME_SOURCES) {
        assert.match(url, /@huggingface\/transformers@4\.3\.2/, 'version pinned');
    }
    assert.equal(AIAnalyzer.TJS_CACHE_NAME, 'transformers-cache');
});

test('loadTransformersJS disables the browser cache flag when the Cache API is unavailable (file://)', async () => {
    const { AIAnalyzer } = loadAnalyzer();
    const fakeTJS = {
        env: { useBrowserCache: true },
        pipeline: async () => async () => ({})
    };
    const analyzer = new AIAnalyzer({ tjsLoader: async () => fakeTJS, cacheFactory: null });
    await withNavigator({ gpu: {} }, () => analyzer.loadTransformersJS({ repoId: 'some/repo' }));
    assert.equal(fakeTJS.env.useBrowserCache, false, 'weights load uncached instead of throwing without a Cache API');
    // with a working cacheFactory the flag is left alone
    const fakeTJS2 = { env: { useBrowserCache: true }, pipeline: async () => async () => ({}) };
    const analyzer2 = new AIAnalyzer({ tjsLoader: async () => fakeTJS2, cacheFactory: fakeCache([]) });
    await withNavigator({ gpu: {} }, () => analyzer2.loadTransformersJS({ repoId: 'some/repo' }));
    assert.equal(fakeTJS2.env.useBrowserCache, true, 'cache flag untouched when Cache API is available');
});

test('file:// is a supported mode: no SW dependency, page fully static', () => {
    // The chat page must not require a service worker to function (SW does
    // not run under file://) - nothing in it registers or waits for one.
    const chat = readFileSync(`${__dirname}/chat.html`, 'utf8');
    assert.ok(!chat.includes('serviceWorker.register'), 'chat.html must not register a service worker');
    // Local assets must be relative paths so the page works from any
    // directory opened via file://
    const srcs = [...chat.matchAll(/(?:src|href)="([^"]+\.(?:js|css))"/g)].map(m => m[1]);
    for (const src of srcs) {
        assert.ok(!src.startsWith('//'), `asset ${src} must not be protocol-relative`);
    }
});

// ==========================================
// AIChat engine integration (acquire + fallback + dispatch)
// ==========================================

function makeFakeAnalyzer(overrides = {}) {
    return {
        detectEngines: async () => ({ chromePrompt: 'available', chromeSummarizer: 'unsupported', webgpu: true }),
        hasWebLLMEngine: () => false,
        hasTJSEngine: () => false,
        resetPromptSession: () => {},
        setContext: () => {},
        promptChrome: async () => { throw new Error('chrome boom'); },
        chatTJS: async () => '{"action":"final","answer":"tjs answer"}',
        chatWebLLM: async () => '{"action":"final","answer":"webllm answer"}',
        ...overrides
    };
}

test('acquireEngine prefers a loaded transformers.js engine over ready Chrome AI', async () => {
    const { AIChat } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer({ hasTJSEngine: () => true }), {});
    const engine = await chat.acquireEngine();
    assert.deepEqual(engine, { type: 'transformers' });
});

test('acquireEngine picks Chrome Prompt API when no portable engine is loaded', async () => {
    const { AIChat } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer(), {});
    const engine = await chat.acquireEngine();
    assert.deepEqual(engine, { type: 'chrome-prompt' });
});

test('acquireEngine falls back to the WebLLM engine when it is loaded', async () => {
    const { AIChat } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer({ hasWebLLMEngine: () => true }), {});
    assert.deepEqual(await chat.acquireEngine(), { type: 'webllm' });
});

test('the reduced (small-model) toolset covers stored DNS records', () => {
    const { AIChat } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer(), {});
    const reduced = chat.getTools(true);
    assert.ok(reduced.getDnsRecords, 'getDnsRecords must be available to small models');
    assert.ok(reduced.getStats && reduced.getSubdomains && reduced.getSecurityIssues, 'core read tools present');
    assert.equal(reduced.compareScans, undefined, 'complex-args tools stay excluded');
});

test('ask() falls back to the loaded transformers engine when Chrome fails mid-question', async () => {
    const { AIChat } = loadAIChat();
    let tjsCalled = 0;
    const analyzer = makeFakeAnalyzer({
        hasTJSEngine: () => true,
        chatTJS: async () => { tjsCalled++; return '{"action":"final","answer":"fallback answer"}'; }
    });
    const chat = new AIChat(analyzer, {});
    chat.setContext({ stats: { totalSubdomains: 3, domain: 'example.com' } }, {}, null, null);
    const result = await chat.ask('how many subdomains?');
    assert.equal(result.answer, 'fallback answer');
    assert.equal(tjsCalled, 1);
});

test('runAgentLoop dispatches to chatTJS and executes tools on the transformers engine', async () => {
    const { AIChat } = loadAIChat();
    const scripted = [
        '{"action":"tool","tool":"getStats","args":{}}',
        '{"action":"final","answer":"The scan found 42 subdomains."}'
    ];
    const seen = { messages: null, toolResults: [] };
    const analyzer = makeFakeAnalyzer({
        chatTJS: async (messages) => {
            seen.messages = messages;
            return scripted.shift() || '{"action":"final","answer":"?"}';
        }
    });
    const chat = new AIChat(analyzer, {});
    chat.setContext({ stats: { totalSubdomains: 42, domain: 'example.com', analysisMode: 'standard' } }, {}, null, null);
    const result = await chat.runAgentLoop({ type: 'transformers' }, 'How many subdomains?', {});
    assert.equal(result.answer, 'The scan found 42 subdomains.');
    assert.equal(result.toolCalls.length, 1);
    assert.equal(result.toolCalls[0].tool, 'getStats');
    assert.equal(result.toolCalls[0].result.totalSubdomains, 42);
    // transcript anchored with the system prompt + original question
    assert.equal(seen.messages[0].role, 'system');
    assert.ok(seen.messages[1].content.includes('How many subdomains?'));
    // tool result fed back as data-only framing
    assert.ok(seen.messages.at(-1).content.includes('TOOL_RESULT(getStats)'));
});

test('Chrome model download progress surfaces in the status line, answer text does not', async () => {
    const { AIChat } = loadAIChat();
    const analyzer = makeFakeAnalyzer({
        promptChrome: async (msg, onChunk) => {
            onChunk('Downloading model... 42%');
            return '{"action":"final","answer":"done"}';
        }
    });
    const chat = new AIChat(analyzer, {});
    chat.setContext({ stats: { totalSubdomains: 1, domain: 'example.com' } }, {}, null, null);
    const statuses = [];
    const result = await chat.ask('q', { onStatus: (s) => statuses.push(s) });
    assert.equal(result.answer, 'done');
    assert.ok(statuses.some(s => s.includes('Downloading model... 42%')), 'download progress surfaced to status');
    assert.ok(!statuses.some(s => s.includes('done')), 'answer text never leaked into status');
});

test('a pending model call emits stall heartbeats with elapsed seconds', async () => {
    const { AIChat } = loadAIChat();
    const analyzer = makeFakeAnalyzer({
        promptChrome: async () => {
            await new Promise(resolve => setTimeout(resolve, 70));
            return '{"action":"final","answer":"late"}';
        }
    });
    const chat = new AIChat(analyzer, {});
    chat.stallStatusIntervalMs = 20; // fast heartbeat for the test
    chat.setContext({ stats: { totalSubdomains: 1 } }, {}, null, null);
    const statuses = [];
    await chat.ask('q', { onStatus: (s) => statuses.push(s) });
    assert.ok(statuses.some(s => /Still working \(\d+s\)/.test(s)), 'heartbeat emitted while pending');
    // timers must not leak past the answer
    await new Promise(resolve => setTimeout(resolve, 40));
    const heartbeatCount = statuses.filter(s => /Still working/.test(s)).length;
    await new Promise(resolve => setTimeout(resolve, 40));
    assert.equal(statuses.filter(s => /Still working/.test(s)).length, heartbeatCount, 'heartbeat stops when the call resolves');
});

test('a downloadable Chrome engine announces the one-time download', async () => {
    const { AIChat } = loadAIChat();
    const analyzer = makeFakeAnalyzer({
        detectEngines: async () => ({ chromePrompt: 'downloadable', chromeSummarizer: 'unsupported', webgpu: true }),
        promptChrome: async () => '{"action":"final","answer":"ok"}'
    });
    const chat = new AIChat(analyzer, {});
    chat.setContext({ stats: { totalSubdomains: 2 } }, {}, null, null);
    const engine = await chat.acquireEngine();
    assert.equal(engine.type, 'chrome-prompt');
    assert.equal(engine.chromeDownloadable, true);
    const statuses = [];
    await chat.ask('q', { onStatus: (s) => statuses.push(s) });
    assert.ok(statuses.some(s => /one-time download/.test(s)), 'pre-status announces the download');
});

// ==========================================
// Chrome Prompt API stall watchdog (post-download deadlock)
// ==========================================

function fakeHangingPromptAPI() {
    return {
        availability: async () => 'available',
        create: async (opts) => {
            // Download completes immediately (the tester's exact situation:
            // model present, progress hits 100%, then create/prompt hang)
            if (opts && opts.monitor) {
                opts.monitor({
                    addEventListener: (ev, cb) => {
                        if (ev === 'downloadprogress') cb({ loaded: 1 });
                    }
                });
            }
            return {
                prompt: () => new Promise(() => {}), // never resolves
                promptStreaming: () => ({
                    [Symbol.asyncIterator]() {
                        return { next: () => new Promise(() => {}) };
                    }
                }),
                destroy: function () {}
            };
        }
    };
}

test('a stalled Chrome create/prompt aborts, retries once, then fails with actionable guidance', async () => {
    const { analyzer } = loadAnalyzerWithPromptAPI(fakeHangingPromptAPI(), { chromeStallTimeoutMs: 60 });
    await assert.rejects(
        () => analyzer.promptChrome('hi', () => {}, { systemPrompt: 'sys', responseConstraint: { type: 'object' } }),
        (error) => {
            assert.equal(error.code, 'CHROME_MODEL_STALLED');
            assert.match(error.message, /chrome:\/\/on-device-internals/);
            assert.match(error.message, /automatic retry/);
            return true;
        }
    );
});

test('an active download/stream is never mistaken for a stall', async () => {
    // progress + chunks arrive every 25ms - well past the 60ms stall window
    // in total, but activity resets keep the watchdog quiet.
    const streamingSession = {
        promptStreaming: async function* () {
            for (const text of ['partial ', 'full answer']) {
                await new Promise(resolve => setTimeout(resolve, 25));
                yield text;
            }
        }
    };
    const api = {
        availability: async () => 'available',
        create: async (opts) => {
            if (opts && opts.monitor) {
                opts.monitor({
                    addEventListener: (ev, cb) => {
                        if (ev === 'downloadprogress') {
                            (async () => {
                                for (let i = 1; i <= 5; i++) {
                                    await new Promise(resolve => setTimeout(resolve, 25));
                                    cb({ loaded: i / 5 });
                                }
                            })();
                        }
                    }
                });
            }
            return streamingSession;
        }
    };
    const { analyzer } = loadAnalyzerWithPromptAPI(api, { chromeStallTimeoutMs: 60 });
    const text = await analyzer.promptChrome('hi', () => {}, { systemPrompt: 'sys' });
    assert.equal(text, 'full answer');
});

test('CHROME_MODEL_STALLED skips the constraint retry and surfaces actionable guidance', async () => {
    const { AIChat } = loadAIChat();
    let promptCalls = 0;
    const analyzer = makeFakeAnalyzer({
        promptChrome: async () => {
            promptCalls++;
            const error = new Error('Chrome\'s built-in model stalled (no progress for 45s; one automatic retry already failed).');
            error.code = 'CHROME_MODEL_STALLED';
            throw error;
        }
    });
    const chat = new AIChat(analyzer, {});
    chat.allowWebLLMAutoLoad = false;
    chat.setContext({ stats: { totalSubdomains: 3 } }, {}, null, null);
    await assert.rejects(
        () => chat.ask('q'),
        (error) => {
            assert.equal(error.code, 'CHROME_MODEL_STALLED');
            return true;
        }
    );
    // Without the gating check the constraint retry would call promptChrome
    // a second time; a stall is engine-level, so exactly one call is made.
    assert.equal(promptCalls, 1);
});

test('isEngineGatingError recognizes the stall code', () => {
    const { AIChat } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer(), {});
    const stalled = new Error('stalled');
    stalled.code = 'CHROME_MODEL_STALLED';
    assert.equal(chat.isEngineGatingError(stalled), true);
    assert.equal(chat.isEngineGatingError(new Error('flag disabled')), true);
    assert.equal(chat.isEngineGatingError(new Error('other')), false);
});

// ==========================================
// Safe markdown renderer (model output is untrusted - DOM built without
// innerHTML; links restricted to https; unknown syntax stays plain text)
// ==========================================

function loadRenderer() {
    const { AIChat, window, document } = loadAIChat();
    return { appendMarkdown: AIChat.appendMarkdown.bind(AIChat), appendInline: AIChat.appendInlineMarkdown.bind(AIChat), document, window };
}

test('inline markdown renders bold, italic, code and safe https links as DOM nodes', () => {
    const { appendInline, document } = loadRenderer();
    const parent = document.createElement('p');
    appendInline(parent, '**Cloudflare** hosts *api.example.com* via `cdn` — see [docs](https://example.com/docs).', document);
    const strong = findChildren(parent, 'STRONG');
    const ems = findChildren(parent, 'EM');
    const codes = findChildren(parent, 'CODE');
    const anchors = findChildren(parent, 'A');
    assert.equal(strong.length, 1);
    assert.equal(collectText(strong[0]), 'Cloudflare');
    assert.equal(ems.length, 1);
    assert.equal(collectText(ems[0]), 'api.example.com');
    assert.equal(codes.length, 1);
    assert.equal(collectText(codes[0]), 'cdn');
    assert.equal(anchors.length, 1);
    assert.equal(anchors[0].href, 'https://example.com/docs');
    assert.equal(anchors[0].rel, 'noopener noreferrer');
    assert.equal(collectText(anchors[0]), 'docs');
    // no raw markdown markers survive in the visible text
    assert.equal(collectText(parent), 'Cloudflare hosts api.example.com via cdn — see docs.');
});

test('javascript: links never become anchors - they stay plain text', () => {
    const { appendInline, document } = loadRenderer();
    const parent = document.createElement('p');
    const hostile = 'Click [free](javascript:alert(1)) or [data](data:text/html,x)';
    appendInline(parent, hostile, document);
    assert.equal(findChildren(parent, 'A').length, 0, 'no anchor for non-https URLs');
    assert.equal(collectText(parent), hostile, 'text preserved verbatim, nothing dropped');
});

test('unparseable or dotless-host https URLs never become anchors (CodeQL partial-url)', () => {
    const { appendInline, document } = loadRenderer();
    const parent = document.createElement('p');
    // https scheme in the markdown but no real registrable host, and a
    // whitespace-broken URL - the only anchor that may be created is the
    // well-formed one (https://a.bad.host).
    const hostile = 'see [x](https://localhost/x) and [y](https://evil.com/x and [z](https://a.bad.host)';
    appendInline(parent, hostile, document);
    const anchors = findChildren(parent, 'A');
    assert.equal(anchors.length, 1, 'only the well-formed URL becomes an anchor');
    // exact hostname equality - never substring checks on URL parts
    assert.equal(new URL(anchors[0].href).hostname, 'a.bad.host');
});

test('blocks render: paragraphs, bullet and ordered lists, headings, fenced code', () => {
    const { appendMarkdown, document } = loadRenderer();
    const container = document.createElement('div');
    appendMarkdown(container, [
        'Summary:',
        '### Key findings',
        '- **ci.example.com** exposes Jenkins on 9090',
        '- dev.example.com has port 3000 open',
        '',
        '1. Lock down CI first',
        '2. Rotate keys',
        '',
        '```',
        'dig example.com MX',
        '```'
    ].join('\n'), document);

    const paragraphs = findChildren(container, 'P');
    const ul = findChildren(container, 'UL');
    const ol = findChildren(container, 'OL');
    const pre = findChildren(container, 'PRE');

    assert.equal(paragraphs.length, 2, 'intro paragraph + heading paragraph');
    assert.equal(collectText(paragraphs[0]), 'Summary:');
    assert.equal(paragraphs[1].className, 'ai-chat-heading');
    assert.equal(collectText(paragraphs[1]), 'Key findings');

    assert.equal(ul.length, 1);
    assert.equal(ul[0].children.length, 2, 'two bullet items');
    const strong = findChildren(ul[0].children[0], 'STRONG');
    assert.equal(strong.length, 1, 'inline bold works inside list items');
    // Exact equality (not substring .includes): CodeQL flags substring checks
    // on URL-derived text as incomplete sanitization.
    assert.equal(collectText(strong[0]), 'ci.example.com', 'subdomain name carries the emphasis');

    assert.equal(ol.length, 1);
    assert.equal(ol[0].children.length, 2, 'two ordered items');

    assert.equal(pre.length, 1);
    const codeBlocks = findChildren(pre[0], 'CODE');
    assert.equal(codeBlocks.length, 1);
    assert.equal(collectText(codeBlocks[0]), 'dig example.com MX\n', 'fence markers stripped, content exact');
});

test('malicious markup stays inert: HTML tags and event handlers render as literal text', () => {
    const { appendMarkdown, document } = loadRenderer();
    const container = document.createElement('div');
    // Classic injection payloads (event handlers on injected elements). The
    // renderer must create NO such elements - the raw text survives only in
    // text nodes, so the handlers can never fire.
    const hostile = '<img src=x onerror=alert(1)> and <svg onload=alert(2)> and <iframe src="https://evil.example">';
    appendMarkdown(container, hostile, document);
    assert.equal(container.children.length, 1);
    assert.equal(container.children[0].tagName, 'P');
    assert.equal(collectText(container), hostile);
    const dangerous = container.children[0].children.filter(c => ['SCRIPT', 'IMG', 'SVG', 'IFRAME'].includes(c.tagName));
    assert.equal(dangerous.length, 0, 'no injectable elements created');
});

test('assistant chat lines render markdown; user lines stay plain text', () => {
    const { AIChat, document } = loadAIChat();
    const chat = new AIChat(makeFakeAnalyzer(), {});
    const log = document.createElement('div');
    chat.transcript = [];
    const assistantLine = chat.appendChatLine(log, 'assistant', '- **one**\n- two', {});
    assert.equal(findChildren(assistantLine, 'UL').length, 1, 'assistant line rendered as markdown');
    const userLine = chat.appendChatLine(log, 'user', '**not bold**', {});
    assert.equal(collectText(userLine), '**not bold**', 'user input stays literal');
    // transcript records the RAW text for both (rendering is view-only)
    assert.equal(chat.transcript[0].text, '- **one**\n- two');
    assert.equal(chat.transcript[1].text, '**not bold**');
});

// ==========================================
// Plumbing: the "where new files break the build" checklist
// ==========================================

test('chat.html enables the AI gate before common.js and reuses the shared chat ids', () => {
    const html = readFileSync(`${__dirname}/chat.html`, 'utf8');
    const gatePos = html.indexOf('window.AI_CONFIG = { ENABLED: true }');
    const commonPos = html.indexOf('js/common.js');
    assert.ok(gatePos !== -1, 'AI gate must be enabled for the chat page');
    assert.ok(commonPos !== -1 && gatePos < commonPos, 'gate set BEFORE common.js loads');
    for (const id of ['aiChatLog', 'aiChatInput', 'aiChatSend', 'aiChatBudget', 'aiChatClear', 'aiFindingsList',
        'chatDomainSelect', 'chatEngineStatus', 'chatEngineChip', 'chatModelCards', 'chatModelLoadBtn',
        'chatModelDeleteBtn', 'chatSuggestions', 'chatAreaTitle', 'chatDomainEmpty']) {
        assert.ok(html.includes(`id="${id}"`), `chat.html carries #${id}`);
    }
});

test('cache-busting versions are consistently set to release version 1.4.0', () => {
    for (const file of ['index.html', 'about.html', 'chat.html']) {
        const html = readFileSync(`${__dirname}/${file}`, 'utf8');
        for (const stale of ['?v=1.2.0', '?v=1.2.8', '?v=1.3.0', '?v=1.3.1', '?v=1.3.2', '?v=1.3.3', '?v=1.3.4', '?v=1.3.5', '?v=1.3.6', '?v=1.3.7']) {
            assert.ok(!html.includes(stale), `${file}: stale ${stale} gone`);
        }
        assert.ok(html.includes('?v=1.4.0'), `${file}: carries ?v=1.4.0`);
    }
    const sw = readFileSync(`${__dirname}/sw.js`, 'utf8');
    assert.ok(sw.includes("CACHE_NAME = '3pt-cache-v1.4.0-r4'"), 'sw cache bumped (new generation for the compare-manager precache + CodeQL fixes)');
});

test('stale-asset defenses: chat page handles waiting SWs and cacheFirst bypasses the HTTP cache', () => {
    const chat = readFileSync(`${__dirname}/chat.html`, 'utf8');
    assert.ok(chat.includes("postMessage('skipWaiting')"), 'chat page can activate a waiting SW');
    assert.ok(chat.includes("getRegistration()"), 'chat page checks for an already-waiting SW (updatefound never fires for it)');
    assert.ok(chat.includes('serviceWorker'), 'chat page touches the SW at all');
    const sw = readFileSync(`${__dirname}/sw.js`, 'utf8');
    assert.ok(sw.includes("fetch(request, { cache: 'no-cache' })"), 'cacheFirst revalidates instead of trusting the HTTP cache');
    const app = readFileSync(`${__dirname}/js/app.js`, 'utf8');
    assert.ok(app.includes('registration.waiting'), 'index also picks up an already-waiting SW');
});

test('service worker precaches and offline-serves the chat page and its controller', () => {
    const sw = readFileSync(`${__dirname}/sw.js`, 'utf8');
    assert.ok(sw.includes("'/chat.html'"), 'chat.html precached');
    assert.ok(sw.includes("'/js/chat-app.js'"), 'chat-app.js precached');
});

test('deploy workflow copies and verifies the new files', () => {
    const yml = readFileSync(`${__dirname}/.github/workflows/deploy.yml`, 'utf8');
    assert.ok(yml.includes('cp chat.html _site/'), 'chat.html copied');
    assert.ok(yml.includes('cp js/chat-app.js _site/js/'), 'chat-app.js copied');
    assert.ok(yml.includes('"chat.html"'), 'chat.html verified');
    assert.ok(yml.includes('"js/chat-app.js"'), 'chat-app.js verified');
});
