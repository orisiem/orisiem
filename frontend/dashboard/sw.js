/* ============================================================
   ORI SIEM · Service Worker
   Cache do app shell e estratégias de rede
   ============================================================ */
'use strict';

const CACHE = 'ori-v2';

/* App shell: arquivos estáticos do console */
const SHELL = [
  './',
  './index.html',
  './login.html',
  './app.js',
  './i18n.js',
  './pwa.js',
  './styles.css',
  './manifest.webmanifest',
  './logo-ori-siem.png',
  './logo-simbolo.png',
  './logo-cloud.png',
  './favicon.png'
];

/* Extensões tratadas como estáticas (cache-first) */
const STATIC_RE = /\.(?:css|js|png|jpe?g|gif|svg|ico|webmanifest|woff2?|ttf)$/i;

function isStatic(url) {
  return STATIC_RE.test(url.pathname);
}

/* ---------------- instalação: pré-cache do app shell ---------------- */
self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE)
      .then(function (cache) {
        /* cada arquivo é adicionado individualmente para que a ausência
           de um ícone opcional não inviabilize a instalação do worker */
        return Promise.all(SHELL.map(function (url) {
          return cache.add(new Request(url, { cache: 'reload' }))
            .catch(function () { return null; });
        }));
      })
      .then(function () { return self.skipWaiting(); })
  );
});

/* ---------------- ativação: limpeza de caches antigos ---------------- */
self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.map(function (key) {
          if (key !== CACHE) return caches.delete(key);
          return null;
        }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

/* ---------------- requisições ---------------- */
self.addEventListener('fetch', function (event) {
  const req = event.request;

  if (req.method !== 'GET') return;

  let url;
  try { url = new URL(req.url); } catch (e) { return; }

  /* nada externo é interceptado nem armazenado */
  if (url.origin !== self.location.origin) return;

  /* estáticos: cache-first */
  if (isStatic(url)) {
    event.respondWith(
      caches.match(req).then(function (hit) {
        if (hit) return hit;
        return fetch(req).then(function (res) {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then(function (cache) { cache.put(req, copy); });
          }
          return res;
        }).catch(function () {
          return caches.match('./index.html').then(function (fallback) {
            return fallback || Response.error();
          });
        });
      })
    );
    return;
  }

  /* demais recursos: network-first com queda para o cache */
  event.respondWith(
    fetch(req).then(function (res) {
      if (res && res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then(function (cache) { cache.put(req, copy); });
      }
      return res;
    }).catch(function () {
      return caches.match(req).then(function (hit) {
        if (hit) return hit;
        if (req.mode === 'navigate') {
          return caches.match('./index.html').then(function (page) {
            return page || Response.error();
          });
        }
        return Response.error();
      });
    })
  );
});