const CACHE = "seguridad-abierta-v4";
const ASSETS = ["/static/styles.css?v=4", "/static/portal.js?v=4", "/static/icon.svg", "/manifest.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith("/admin") || url.pathname.startsWith("/analisis")) {
    return;
  }
  if (url.pathname.startsWith("/static/")) {
    e.respondWith(caches.match(req).then((cached) => cached || fetch(req)));
    return;
  }
  e.respondWith(
    fetch(req).catch(() => caches.match(req).then((cached) => cached || new Response(
      "<!doctype html><html lang='es'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>" +
      "<body style='font-family:system-ui;padding:2rem;max-width:34rem;margin:auto'><h1>Sin conexión</h1>" +
      "<p>No pudimos actualizar las alertas ahora. Volvé a intentar cuando recuperes Internet.</p></body></html>",
      { headers: { "Content-Type": "text/html; charset=utf-8" } }
    )))
  );
});
