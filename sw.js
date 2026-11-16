const CACHE_NAME = 'ustaarı-static-v5';
const APP_SHELL = [
  '/manifest.json',
  '/ustari-icon.svg'
];

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await cache.addAll(APP_SHELL);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter((name) => (name.startsWith('ustaarı-') || (name.startsWith('ustakapinda-') || name.startsWith('usta-kapinda-'))) && name !== CACHE_NAME).map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  // Reset URLs contain a temporary bearer token; never put them in CacheStorage.
  if (url.pathname === '/sifre-yenile.html' || url.pathname === '/email-dogrula.html') {
    event.respondWith(fetch(request));
    return;
  }

  if (request.mode === 'navigate') {
    // HTML contains a per-response CSP nonce and must never be stored for offline replay.
    event.respondWith(fetch(request));
    return;
  }

  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    const response = await fetch(request);
    if (response.ok && response.type === 'basic' && !response.headers.get('content-type')?.includes('text/html')) {
      const cache = await caches.open(CACHE_NAME);
      cache.put(request, response.clone());
    }
    return response;
  })());
});
