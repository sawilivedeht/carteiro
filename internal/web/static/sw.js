const CACHE_NAME = "carteiro-shell-__ASSET_VERSION__";
const SHELL_ASSETS = [
	"/static/app.css",
	"/static/app.js",
	"/manifest.webmanifest",
	"/offline"
];

self.addEventListener("install", (event) => {
	event.waitUntil(
		caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS))
	);
	self.skipWaiting();
});

self.addEventListener("activate", (event) => {
	event.waitUntil(
		caches.keys().then((keys) =>
			Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
		)
	);
	self.clients.claim();
});

self.addEventListener("fetch", (event) => {
	const req = event.request;
	if (req.method !== "GET") {
		return;
	}
	const url = new URL(req.url);
	if (url.origin !== self.location.origin) {
		return;
	}
	if (SHELL_ASSETS.includes(url.pathname)) {
		event.respondWith(
			fetch(req)
				.then((res) => {
					if (res && res.ok) {
						const copy = res.clone();
						caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)).catch(() => {});
					}
					return res;
				})
				.catch(() => caches.match(req))
		);
		return;
	}
	// Nunca guarda páginas autenticadas (e-mails, prazos, anexos) em cache.
	if (req.mode === "navigate") {
		event.respondWith(
			fetch(req).catch(() => caches.match("/offline"))
		);
	}
});
