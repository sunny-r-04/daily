// Network first, cache as the offline fallback. Also shows reminder notifications pushed by the server.
importScripts("config.js");

const CACHE = "daily-v8";
const ASSETS = ["./", "index.html", "styles.css", "app.js", "config.js", "manifest.webmanifest", "icon-192.png", "icon-512.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)));
  self.skipWaiting();
});

self.addEventListener("activate", e => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", e => {
  if (e.request.method !== "GET" || !e.request.url.startsWith(self.location.origin)) return;
  e.respondWith(
    fetch(e.request)
      .then(res => {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy));
        return res;
      })
      .catch(() => caches.match(e.request, { ignoreSearch: true }).then(r => r || caches.match("index.html")))
  );
});

// ---------- reminders ----------
const clock = m => new Date(2000, 0, 1, Math.floor(m / 60), m % 60).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
const span = m => m % 60 === 0 ? `${m / 60} hour${m === 60 ? "" : "s"}` : `${m} minutes`;

self.addEventListener("push", e => {
  let d = {};
  try { d = e.data.json(); } catch {}
  const isReminder = d.t === "r";
  const body = !isReminder ? "" : d.snoozed ? "Snoozed reminder"
    : d.kind === "at" ? (d.lead ? `At ${clock(d.time)}, in ${d.lead} minutes` : `Now, ${clock(d.time)}`)
    : `Every ${span(d.every)}`;
  // The reminder's text arrives encrypted; only this device holds the key (DailyVault in config.js).
  e.waitUntil((async () => {
    const text = isReminder ? await self.DailyVault.decrypt(d.enc || "") : d.text;
    await self.registration.showNotification(text || "Daily reminder", {
      body, data: d, icon: "icon-192.png", badge: "icon-192.png",
      tag: isReminder ? `r-${d.rid}` : "daily", renotify: true,
      actions: isReminder ? [{ action: "done", title: "Done" }, { action: "snooze", title: "Snooze 10 min" }] : [],
    });
  })());
});

const tellPages = msg => self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(cs => cs.forEach(c => c.postMessage(msg)));

self.addEventListener("notificationclick", e => {
  const d = e.notification.data || {};
  e.notification.close();
  if (d.t === "r" && (e.action === "done" || e.action === "snooze")) {
    // Tick or snooze without opening the app; the token inside the notification authorises it.
    e.waitUntil(fetch(`${self.DAILY_API}/act`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: d.id, rid: d.rid, slot: d.slot, day: d.day, token: d.token, action: e.action }),
    }).then(() => tellPages({ type: "reminders-changed" })).catch(() => {}));
    return;
  }
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(cs => {
    const page = cs.find(c => "focus" in c);
    if (page) { page.postMessage({ type: "open-reminders" }); return page.focus(); }
    return self.clients.openWindow("./?tab=reminders");
  }));
});
