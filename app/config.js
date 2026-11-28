// Shared by the page and the service worker.

// Address of the push server that delivers reminder notifications (see server/). On Cloudflare the app
// and the server share one address, so this is just a path. Hosts without the server get "".
self.DAILY_API = /github\.io$/.test(self.location.hostname) || self.location.port === "8765" ? "" : "/api";

// Reminder text is encrypted on this device before it is sent to the server, and decrypted again here
// when a notification arrives. The AES-256-GCM key is created as non-extractable and kept in IndexedDB,
// where both the page and the service worker can use it but no script can read the key itself out.
self.DailyVault = (() => {
  const open = () => new Promise((res, rej) => {
    const r = indexedDB.open("daily", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  const run = (db, mode, fn) => new Promise((res, rej) => {
    const t = db.transaction("keys", mode), q = fn(t.objectStore("keys"));
    t.oncomplete = () => res(q.result);
    t.onerror = t.onabort = () => rej(t.error);
  });
  const b64 = bytes => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
  const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  let cached = null;

  // Returns { key, id }. `id` changes whenever a new key is made, so stale ciphertext can be spotted.
  async function get(create) {
    if (cached) return cached;
    const db = await open();
    try {
      let rec = await run(db, "readonly", s => s.get("reminders"));
      if (!rec && create) {
        const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        const id = b64(crypto.getRandomValues(new Uint8Array(9)));
        try { await run(db, "readwrite", s => s.add({ key, id }, "reminders")); } catch {}   // another tab got there first
        rec = await run(db, "readonly", s => s.get("reminders"));
      }
      return (cached = rec || null);
    } finally { db.close(); }
  }

  return {
    // For data kept on this device: nothing is written to browser storage in readable form.
    // seal() returns "enc:<ciphertext>"; unseal() gives back the parsed value, or null if it cannot be read.
    async seal(json) {
      try { return "enc:" + await this.encrypt(json); }
      catch { return json; }                       // no IndexedDB / crypto here (e.g. opened as a file): store as is
    },
    async unseal(stored) {
      try {
        if (!stored) return null;
        return JSON.parse(stored.startsWith("enc:") ? await this.decrypt(stored.slice(4)) : stored);   // older data was plain
      } catch { return null; }
    },
    keyId: async () => (await get(true)).id,
    async encrypt(text) {
      const { key } = await get(true), iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text)));
      const out = new Uint8Array(12 + ct.length);
      out.set(iv); out.set(ct, 12);
      return b64(out);
    },
    // Returns the text, or null if this device cannot read it.
    async decrypt(enc) {
      try {
        const rec = await get(false), raw = unb64(enc);
        if (!rec) return null;
        return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, rec.key, raw.slice(12)));
      } catch { return null; }
    },
  };
})();
