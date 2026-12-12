// Service Worker for 3rd Party Tracer PWA
// Provides offline functionality and caching
//
// IMPORTANT: Service workers only work over HTTPS or localhost.
// They do NOT work with file:// protocol (opening index.html directly in browser).
// This is a browser security requirement, not a bug.
//
// For local development, use: python3 -m http.server 8000
// Then open: http://localhost:8000

// -r2: same release (v1.4.0) but a NEW cache-generation name, so browsers
// that installed the pre-CodeQL-fix generation swap to the corrected one
// (generation names are compared, not ordered - the string must differ).
// -r3: precache list gained compare-manager.js (A/B scan comparison).
// -r4: precached JS changed mid-cycle (CodeQL fixes in app.js, analysis-
//      controller.js, export-manager.js, service-detection-engine.js,
//      ui-renderer.js, visualizer.js, dns-analyzer.js).
const CACHE_NAME = '3pt-cache-v1.4.0-r4';
// NOTE: js/vendor/web-llm.esm.js is intentionally NOT precached here - it is
// lazy-loaded (dynamic import) only when the user opts into the downloadable
// on-device model (Issue #15). Runtime fetches are still cached by cacheFirst.
// The transformers.js runtime + WebGPU model weights (chat page) are fetched
// from CDNs and are bypassed entirely below (AI_MODEL_HOSTS).
const STATIC_ASSETS = [
    '/',
    '/index.html',
    '/chat.html',
    '/about.html',
    '/css/style.css',
    '/js/common.js',
    '/js/logger.js',
    '/js/storage-manager.js',
    '/js/app.js',
    '/js/chat-app.js',
    '/js/dns-analyzer.js',
    '/js/service-detection-engine.js',
    '/js/data-processor.js',
    '/js/ui-renderer.js',
    '/js/analysis-controller.js',
    '/js/ai-analyzer.js',
    '/js/ai-chat.js',
    '/js/export-manager.js',
    '/js/visualizer.js',
    '/js/theme-toggle.js',
    '/js/compare-manager.js'
];

// Model-weight / runtime hosts for the on-device AI feature (Issue #15/#18).
// The service worker must NOT intercept these: multi-hundred-MB responses would
// be captured by cacheFirst(), fighting the runtime's own cache management.
const AI_MODEL_HOSTS = [
    'huggingface.co',
    'cdn-lfs.huggingface.co',
    'cdn-lfs-us-1.huggingface.co',
    'cdn-lfs-eu-1.huggingface.co',
    'raw.githubusercontent.com',
    'cdn.jsdelivr.net',
    'esm.run',
    'esm.sh',
    'pypi.mlc.ai',
    'storage.googleapis.com'
];

// External CDN resources (cache on first use)
const CDN_RESOURCES = [
    'https://cdnjs.cloudflare.com/ajax/libs/jspdf/',
    'https://cdnjs.cloudflare.com/ajax/libs/xlsx/',
    'https://cdnjs.cloudflare.com/ajax/libs/vis-network/',
    'https://cdnjs.cloudflare.com/ajax/libs/leaflet/'
];

// Install event - cache static assets
self.addEventListener('install', (event) => {
    console.log('[SW] Installing service worker...');
    event.waitUntil(
        caches.open(CACHE_NAME)
            .then((cache) => {
                console.log('[SW] Caching static assets');
                // Each generation revalidates every asset with the server
                // (no-cache): addAll's default fetch could silently reuse a
                // heuristic-cached OLD file and precache staleness into the
                // new generation - the exact stale-dns-analyzer incident the
                // chat page hit after a version bump. Any failure fails the
                // install, so a broken/partial generation never activates.
                return Promise.all(STATIC_ASSETS.map(async (url) => {
                    const response = await fetch(url, { cache: 'no-cache' });
                    if (!response.ok) {
                        throw new Error(`Precache failed for ${url}: HTTP ${response.status}`);
                    }
                    await cache.put(url, response);
                }));
            })
            .then(() => {
                console.log('[SW] Static assets cached');
                return self.skipWaiting();
            })
            .catch((error) => {
                console.error('[SW] Cache installation failed:', error);
            })
    );
});

// Activate event - clean up old caches
self.addEventListener('activate', (event) => {
    console.log('[SW] Activating service worker...');
    event.waitUntil(
        caches.keys()
            .then((cacheNames) => {
                return Promise.all(
                    cacheNames
                        .filter((name) => name !== CACHE_NAME)
                        .map((name) => {
                            console.log('[SW] Deleting old cache:', name);
                            return caches.delete(name);
                        })
                );
            })
            .then(() => {
                console.log('[SW] Service worker activated');
                return self.clients.claim();
            })
    );
});

// Fetch event - serve from cache, fallback to network
self.addEventListener('fetch', (event) => {
    const url = new URL(event.request.url);

    // Skip non-GET requests
    if (event.request.method !== 'GET') {
        return;
    }

    // Skip DoH requests (always need network)
    if (url.hostname.includes('dns.google') || 
        url.hostname.includes('cloudflare-dns') ||
        url.hostname.includes('dns.quad9')) {
        return;
    }

    // Skip AI model weight/runtime hosts (Issue #15) - the WebLLM runtime
    // manages its own caching; the SW must not capture multi-hundred-MB files.
    if (AI_MODEL_HOSTS.includes(url.hostname)) {
        return;
    }

    // For API requests (crt.sh, hackertarget, etc.), use network-first
    if (url.hostname.includes('crt.sh') ||
        url.hostname.includes('hackertarget') ||
        url.hostname.includes('api.certspotter') ||
        url.hostname.includes('api.ssllabs')) {
        event.respondWith(networkFirst(event.request));
        return;
    }

    // For CDN resources, use cache-first with network fallback
    if (CDN_RESOURCES.some(cdn => event.request.url.startsWith(cdn))) {
        event.respondWith(cacheFirst(event.request));
        return;
    }

    // For page navigations, use network-first: always fetch fresh HTML so new
    // deployments and version bumps reach users immediately (cache-first here
    // served stale shells "one reload behind" - the reported missing-AI-sidebar
    // staleness). Offline falls back to the precached shell.
    if (event.request.mode === 'navigate') {
        event.respondWith(networkFirstNavigate(event.request));
        return;
    }

    // For static assets, use cache-first
    event.respondWith(cacheFirst(event.request));
});

// Network-first for page navigations: fresh HTML online, precached shell
// offline. Each navigation's HTML is cached under its own path (index.html,
// chat.html, about.html) so any page works offline; the cached copy of a
// path is overwritten on the next successful online visit.
async function networkFirstNavigate(request) {
    try {
        console.log('[SW] navigate: fetching fresh HTML from network');
        // Cache-bust the network fetch: cache:'reload' alone proved insufficient
        // (heuristic HTTP-cache entries still served stale 200s on real scans),
        // so give the navigation fetch a unique URL - the page never sees it.
        const bustUrl = new URL(request.url);
        bustUrl.searchParams.set('swNav', String(Date.now()));
        const networkResponse = await fetch(bustUrl.toString(), { cache: 'no-store' });
        console.log('[SW] navigate: network responded', networkResponse.status);
        const path = new URL(request.url).pathname;
        if (networkResponse.ok && STATIC_ASSETS.includes(path)) {
            const cache = await caches.open(CACHE_NAME);
            cache.put(path, networkResponse.clone());
        }
        return networkResponse;
    } catch (error) {
        console.warn('[SW] navigate network fetch threw:', error && error.message);
        const path = new URL(request.url).pathname;
        const shell = STATIC_ASSETS.includes(path)
            ? await caches.match(path, { ignoreSearch: true })
            : null;
        const fallback = shell || await caches.match('/index.html', { ignoreSearch: true });
        if (fallback) {
            console.log('[SW] navigate: serving precached shell offline');
            return fallback;
        }
        console.error('[SW] Offline navigation failed:', error);
        return new Response('Offline', { status: 503, statusText: 'Service Unavailable' });
    }
}

// Cache-first strategy
async function cacheFirst(request) {
    // ignoreSearch: the app loads assets with ?v=X.Y.Z cache-busting queries
    // while the precache stores bare paths - without this, EVERY query-variant
    // request missed the cache offline and the app could not boot at all.
    // Safe because CACHE_NAME is bumped alongside ?v, so a cache generation
    // only ever holds one file version.
    const cachedResponse = await caches.match(request, { ignoreSearch: true });
    if (cachedResponse) {
        return cachedResponse;
    }

    try {
        // cache:'no-cache' revalidates with the server (304 where unchanged)
        // instead of trusting the browser's HTTP cache - a plain fetch() could
        // return a heuristic-cached OLD version of a file whose ?v= query had
        // already been bumped (same failure networkFirstNavigate hit before).
        const networkResponse = await fetch(request, { cache: 'no-cache' });
        if (networkResponse.ok) {
            const cache = await caches.open(CACHE_NAME);
            cache.put(request, networkResponse.clone());
        }
        return networkResponse;
    } catch (error) {
        console.error('[SW] Network request failed:', error);
        // Return offline page or error
        return new Response('Offline', { status: 503, statusText: 'Service Unavailable' });
    }
}

// Network-first strategy (for API calls)
async function networkFirst(request) {
    try {
        const networkResponse = await fetch(request);
        return networkResponse;
    } catch (error) {
        console.log('[SW] Network failed, trying cache:', error);
        const cachedResponse = await caches.match(request, { ignoreSearch: true });
        if (cachedResponse) {
            return cachedResponse;
        }
        return new Response('Offline', { status: 503, statusText: 'Service Unavailable' });
    }
}

// Listen for messages from the main thread
self.addEventListener('message', (event) => {
    // Security: Verify message origin matches service worker scope
    // Only accept messages from the same origin (the app itself)
    let messageOrigin = null;
    let expectedOrigin = null;
    
    // Get origin from event.origin (if available)
    if (event.origin) {
        messageOrigin = event.origin;
    } else if (event.source && event.source.url) {
        // Fallback: extract origin from source URL
        try {
            messageOrigin = new URL(event.source.url).origin;
        } catch (e) {
            console.warn('[SW] Could not parse source URL:', event.source.url);
        }
    }
    
    // Get expected origin from service worker registration scope
    if (self.registration && self.registration.scope) {
        try {
            expectedOrigin = new URL(self.registration.scope).origin;
        } catch (e) {
            console.warn('[SW] Could not parse registration scope:', self.registration.scope);
        }
    }
    
    // Verify origin if we have both message and expected origins
    if (messageOrigin && expectedOrigin) {
        if (messageOrigin !== expectedOrigin) {
            console.warn('[SW] Rejected message from untrusted origin:', messageOrigin, 'expected:', expectedOrigin);
            return;
        }
    } else if (messageOrigin && !expectedOrigin) {
        // If we have message origin but can't determine expected origin, log warning but allow
        // (This handles edge cases during service worker initialization)
        console.warn('[SW] Could not verify origin - registration scope not available');
    }
    
    if (event.data === 'skipWaiting') {
        self.skipWaiting();
    }
});

