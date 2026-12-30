// Кабинет: кэш на телефоне и компьютере. Сайт открывается сразу из кэша,
// а свежая версия тихо скачивается в фоне; если она изменилась — странице приходит «upd».
// Запросы к /api/ (уроки, ДЗ, ответы) никогда не кэшируются.
'use strict';
const SHELL = 'kab-shell-1', ASSET = 'kab-assets-1', KEEP = [SHELL, ASSET];

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(caches.open(SHELL).then(c => c.add(new Request('./', { cache: 'no-cache' }))).catch(() => {}));
});
self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (!KEEP.includes(k)) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const u = new URL(req.url);
  if (u.origin !== location.origin) return;
  const p = u.pathname;
  if (p.startsWith('/api/') || p.startsWith('/py/') || p === '/sw.js' || p.startsWith('/manifest')) return;
  if (req.mode === 'navigate' || p === '/' || p === '/index.html') return e.respondWith(shell(e));
  if (p === '/config.js') return e.respondWith(netFirst(req));
  if (/\.(woff2?|mjs|png|svg|ico)$|\/nb-[a-z]+\.(jpg|webp)$/i.test(p)) return e.respondWith(cacheFirst(req));
});

async function shell(e) {
  const c = await caches.open(SHELL);
  const old = await c.match('./');
  const fresh = (async () => {
    try {
      const r = await fetch('./', { cache: 'no-cache' });
      if (!r.ok || r.status !== 200) return r;
      const html = await r.clone().text();
      // битая или недокачанная страница в кэш не попадает
      if (html.length < 100000 || !html.includes('</html>')) return r;
      let changed = false;
      if (old) { const et = r.headers.get('etag'), oe = old.headers.get('etag'); changed = et && oe ? et !== oe : (await old.clone().text()) !== html; }
      await c.put('./', r.clone());
      if (changed) for (const cl of await self.clients.matchAll({ type: 'window' })) cl.postMessage({ t: 'upd' });
      return r;
    } catch (err) { return null; }
  })();
  if (old) { e.waitUntil(fresh); return old; }
  const r = await fresh;
  return r || new Response('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><p style="font:16px system-ui;padding:24px">Нет связи с интернетом. Проверьте подключение и обновите страницу.</p>', { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}
async function netFirst(req) {
  const c = await caches.open(ASSET);
  try {
    const r = await Promise.race([fetch(req), new Promise((_, no) => setTimeout(() => no(new Error('timeout')), 3000))]);
    if (r.ok) c.put(req, r.clone());
    return r;
  } catch (e) { return (await c.match(req)) || Response.error(); }
}
async function cacheFirst(req) {
  const c = await caches.open(ASSET);
  const hit = await c.match(req);
  if (hit) return hit;
  const r = await fetch(req);
  if (r.ok) c.put(req, r.clone());
  return r;
}
