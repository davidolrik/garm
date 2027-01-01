// Garm service worker: shows a notification for each pending request.
// The push carries only a request ID; the text comes from the signed-in app.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) {}
  event.waitUntil((async () => {
    if (data.test) {
      return self.registration.showNotification('Garm', { body: 'Notifications work on this device.', tag: 'test' });
    }
    let title = 'Approval needed';
    let body = 'An agent is waiting for your answer.';
    try {
      const r = await fetch('/api/requests/' + encodeURIComponent(data.id), { credentials: 'same-origin' });
      if (r.ok) {
        const s = await r.json();
        title = s.title || title;
        body = s.body || body;
      }
    } catch (_) {}
    // Every push must show a notification, or iOS drops the subscription.
    return self.registration.showNotification(title, {
      body, tag: data.id, data: { url: '/requests/' + data.id }, requireInteraction: true,
    });
  })());
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || '/';
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) {
      if ('navigate' in c) {
        try { await c.navigate(url); return c.focus(); } catch (_) {}
      }
    }
    return self.clients.openWindow(url);
  })());
});
