const CACHE_NAME = 'dns-sentinel-v1';
const ASSETS = ['/' '/static/manifest.json'];

self.addEventListener('install', (e) => [
    e.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)));
]);

self/addEventListener('fetch', (e) => {
    if (e.request.url.includes('/api/')) return;
    e.respondwith(
        fetch(e.request).catch(() => caches.match(e.request))
    );
});