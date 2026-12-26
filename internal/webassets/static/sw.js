/* Only public code/assets are cached. Never API, HTML, credentials, files or terminal data. */
const BUILD = "8538d249d627049e";
const CACHE = "gossh-public-" + BUILD;
const versioned = (path) =>
  path === "/app.js" ||
  path === "/app.css" ||
  path.startsWith("/icon") ||
  path === "/manifest.webmanifest";
const cacheKey = (path) => (versioned(path) ? path + "?v=" + BUILD : path);
const PUBLIC = new Set([
  "/app.js",
  "/app.css",
  "/hasher.js",
  "/icon.svg",
  "/icon-180.png",
  "/icon-192.png",
  "/icon-512.png",
  "/manifest.webmanifest",
  "/fonts/jetbrains-mono.woff2",
]);
self.addEventListener("install", (event) =>
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) =>
        cache.addAll(
          [...PUBLIC].map(
            (path) =>
              new Request(cacheKey(path), {
                cache: versioned(path) ? "force-cache" : "reload",
              }),
          ),
        ),
      )
      .then(() => self.skipWaiting()),
  ),
);
self.addEventListener("activate", (event) =>
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter(
              (k) =>
                k !== CACHE &&
                (k.startsWith("gossh-public-") ||
                  k.startsWith("cloudssh-public-")),
            )
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  ),
);
self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (
    event.request.method !== "GET" ||
    url.origin !== self.location.origin ||
    !PUBLIC.has(url.pathname)
  )
    return;
  if (url.searchParams.has("v") && url.searchParams.get("v") !== BUILD) {
    event.respondWith(fetch(event.request, { cache: "reload" }));
    return;
  }
  event.respondWith(
    caches
      .open(CACHE)
      .then((cache) => cache.match(cacheKey(url.pathname)))
      .then((cached) => cached || fetch(event.request)),
  );
});
