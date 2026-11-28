// Address of the push server that delivers reminder notifications (see server/).
// Loaded by both the page and the service worker. On Cloudflare the app and the server share one
// address, so this is just a path. Hosts without the server (GitHub Pages, a plain file server) get "".
self.DAILY_API = /github\.io$/.test(self.location.hostname) || self.location.port === "8765" ? "" : "/api";
