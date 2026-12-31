const CACHE_NAME = 'omn1-teams-shell-v6.6.1-v17';
const PRECACHE_ASSETS = [
  '/',
  '/index.html',
  '/assets/config.js?v=6.6.1-v17',
  '/assets/boot.min.js?v=6.6.1-v17',
  '/assets/app.min.css?v=6.6.1-v17',
  '/assets/app.min.js?v=6.6.1-v17',
  '/assets/bg-proc.min.js?v=6.6.1-v17',
  '/manifest.json',
  '/favicon.ico?v=6.6.1-v17',
  '/favicon.png?v=6.6.1-v17',
  '/omn1-logo.png?v=6.6.1-v17',
  '/icon-192.png?v=6.6.1-v17',
  '/icon-512.png?v=6.6.1-v17',
  '/icon-maskable-512.png?v=6.6.1-v17',
  '/apple-touch-icon.png?v=6.6.1-v17',
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS)).catch(() => {})
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);

  if (
    url.origin !== self.location.origin ||
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/.well-known/')
  ) {
    return;
  }

  if (req.mode === 'navigate' || url.pathname === '/' || url.pathname.endsWith('.html')) {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res && res.status === 200 && (res.headers.get('content-type') || '').toLowerCase().includes('text/html')) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((c) => c.put('/index.html', copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match('/index.html'))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((cached) => {
      const fetched = fetch(req)
        .then((res) => {
          if (res && res.status === 200) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => cached);
      return cached || fetched;
    })
  );
});

// Background Web Push handler (works even when the browser tab / APK is closed)
self.addEventListener('push', (event) => {
  let payload = { title: 'OMN1 Teams', body: 'New activity in OMN1 Teams', url: '/', tag: 'omn1-general', silent: false };
  try {
    if (event.data) {
      const parsed = event.data.json();
      payload = { ...payload, ...parsed };
    }
  } catch {
    if (event.data) payload.body = event.data.text();
  }

  const options = {
    body: payload.body || '',
    icon: '/icon-192.png?v=6.6.1-v17',
    badge: '/icon-192.png?v=6.6.1-v17',
    tag: payload.tag || 'omn1-general',
    renotify: !payload.silent,
    silent: Boolean(payload.silent),
    vibrate: payload.silent ? [] : (payload.isCall ? [250, 120, 250, 120, 400] : [120, 60, 120]),
    requireInteraction: Boolean(payload.isCall),
    data: { url: (typeof payload.url === 'string' && payload.url.startsWith('/') && !payload.url.startsWith('//')) ? payload.url : '/', threadId: payload.threadId || null, room: payload.room || null },
    actions: payload.isCall
      ? [{ action: 'open', title: 'Join Call' }, { action: 'dismiss', title: 'Dismiss' }]
      : [{ action: 'open', title: 'Open' }],
  };

  event.waitUntil(self.registration.showNotification(payload.title || 'OMN1 Teams', options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  if (event.action === 'dismiss') return;
  const rawUrl = String(event.notification?.data?.url || '/');
  const targetUrl = rawUrl.startsWith('/') && !rawUrl.startsWith('//') ? rawUrl : '/';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if ('focus' in client) {
          client.navigate?.(targetUrl).catch(() => {});
          return client.focus();
        }
      }
      if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
    })
  );
});
