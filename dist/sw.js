/* TipUI 1.2.50 PWA service worker.
 * Cache-first for the static app shell only. API and subscription
 * traffic is never cached: panel data, credentials and subscription
 * links must always come from the network, never from a stale cache.
 */
const CACHE = 'tipui-shell-1.2.50';
const SHELL = [
  './',
  './manifest.webmanifest',
  './icon.svg',
  './icon-192.png',
  './icon-512.png',
  './maskable-512.png',
  './apple-touch-icon.png',
];
const STATIC_EXT = /\.(?:js|css|woff2?|ttf|otf|png|jpe?g|svg|webp|ico|webmanifest)$/i;

function isSensitive(url) {
  // Matches /api, /api/..., /sub, /sub/... also under a secret panel
  // path prefix such as /<secret>/api/... .
  return /(?:^|\/)(?:api|sub)(?:\/|$)/.test(url.pathname);
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)),
      ))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (isSensitive(url)) return; // network only, never cached

  if (request.mode === 'navigate') {
    // Fresh HTML first so a panel update is picked up immediately;
    // the cached shell is only an offline fallback.
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE).then((cache) => cache.put('./', copy));
          }
          return response;
        })
        .catch(() => caches.match('./')),
    );
    return;
  }

  if (!STATIC_EXT.test(url.pathname)) return;

  // Cache-first for hashed static assets (JS/CSS/fonts/icons).
  event.respondWith(
    caches.match(request, { ignoreSearch: false }).then((cached) => {
      if (cached) return cached;
      return fetch(request).then((response) => {
        if (response.ok) {
          const copy = response.clone();
          caches.open(CACHE).then((cache) => cache.put(request, copy));
        }
        return response;
      });
    }),
  );
});
