// Daily push server (Cloudflare Worker + D1).
// Stores, per anonymous device: a push address, a time zone, the reminder schedule and today's ticks.
// Reminder text arrives already encrypted with a key that stays on the device, so it cannot be read here.
// Every minute it sends the notifications that are due. There are no accounts: a device is a random
// id plus a secret the device made up itself; only a hash of the secret is stored.

import { buildPushPayload } from "@block65/webcrypto-web-push";
import { due, dayState, localNow, sanitize, slots, timing, validTz, SNOOZE_MIN } from "./schedule.js";

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const sha256 = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const epochMin = () => Math.floor(Date.now() / 60000);
const parse = (s, d) => { try { return JSON.parse(s) ?? d; } catch { return d; } };
// Compare secrets without leaking, through timing, how many leading characters matched.
const same = (a, b) => { if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false; let x = 0; for (let k = 0; k < a.length; k++) x |= a.charCodeAt(k) ^ b.charCodeAt(k); return x === 0; };
const SECURITY_HEADERS = { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Cross-Origin-Resource-Policy": "same-origin" };

// ---------- encryption of stored rows ----------
// Everything a device row holds (push address, time zone, schedule, ticks, snoozes) is encrypted with
// AES-256-GCM before it is written, under a key that exists only as a Worker secret (DATA_KEY). A copy
// of the database on its own is therefore unreadable. Each value is bound to its device and column, so
// ciphertext cannot be moved between rows.
const b64 = bytes => { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
let dataKey = null;
const getKey = async env => (dataKey ||= await crypto.subtle.importKey("raw", unb64(env.DATA_KEY), "AES-GCM", false, ["encrypt", "decrypt"]));
async function seal(env, id, col, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`${id}|${col}`) }, await getKey(env), enc.encode(JSON.stringify(value)));
  return `e1:${b64(iv)}.${b64(ct)}`;
}
async function unseal(env, id, col, stored, fallback) {
  if (typeof stored !== "string" || !stored.startsWith("e1:")) return fallback;
  try {
    const [iv, ct] = stored.slice(3).split(".");
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: enc.encode(`${id}|${col}`) }, await getKey(env), unb64(ct));
    return JSON.parse(new TextDecoder().decode(plain)) ?? fallback;
  } catch { return fallback; }
}
// A database row with its encrypted columns opened.
async function openRow(env, row) {
  if (!row) return null;
  const get = (col, fallback) => unseal(env, row.id, col, row[col], fallback);
  return { id: row.id, secret: row.secret, sub: await get("sub", null), tz: await get("tz", "UTC"),
    reminders: await get("reminders", []), st: await get("st", null), snoozes: await get("snoozes", []) };
}

// Signed token carried inside each notification so its Done / Snooze buttons work without the device secret.
async function actionToken(env, id, rid, day, slot) {
  const key = await crypto.subtle.importKey("raw", enc.encode(env.ACTION_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(`${id}|${rid}|${day}|${slot}`))).slice(0, 32);
}

function cors(req, env) {
  const origin = req.headers.get("Origin") || "";
  // The app is served from the same address as this API, so by default no other site is allowed to call it.
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
  if (!allowed.includes(origin)) return { "Vary": "Origin" };
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET,PUT,POST,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "authorization,content-type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

async function sendPush(env, dev, data, ttl = 1800) {
  if (env.PUSH_DRY) {           // local development: record instead of sending
    await env.DB.prepare("INSERT INTO outbox (device, data, at) VALUES (?, ?, ?)").bind(dev.id, JSON.stringify(data), Date.now()).run();
    return 201;
  }
  const sub = dev.sub;
  try {
    const topic = data.rid ? String(data.rid).slice(0, 32) : undefined;
    const init = await buildPushPayload({ data, options: { ttl, urgency: "high", ...(topic && { topic }) } }, sub,
      { subject: env.VAPID_SUBJECT, publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE });
    const res = await fetch(sub.endpoint, init);
    return res.status;
  } catch { return 0; }
}

async function payloadFor(env, dev, r, slot, day, snoozed) {
  return { t: "r", id: dev.id, rid: r.id, slot, day, enc: r.enc, kind: r.kind, time: r.time, lead: r.lead, every: r.every,
    snoozed: !!snoozed, token: await actionToken(env, dev.id, r.id, day, slot) };
}

// ---------- every minute ----------
async function tick(env) {
  const now = new Date(), em = epochMin();
  const { results } = await env.DB.prepare("SELECT * FROM devices WHERE active = 1").all();
  await Promise.allSettled(results.map(async row => {
    const dev = await openRow(env, row);
    if (!dev.sub) return;                                     // unreadable row: leave it for the 90-day cleanup
    const { reminders, snoozes } = dev;
    const local = localNow(dev.tz, now);
    const before = dayState(dev.st, local.day);
    const out = due(reminders, before, snoozes, local, em);
    let gone = false;
    for (const s of out.send) {
      const status = await sendPush(env, dev, await payloadFor(env, dev, s.r, s.slot, local.day, s.snoozed));
      if (status === 404 || status === 410) gone = true;      // the browser dropped this subscription
    }
    if (gone) return env.DB.prepare("DELETE FROM devices WHERE id = ?").bind(dev.id).run();
    if (JSON.stringify(out.st) !== JSON.stringify(dev.st) || JSON.stringify(out.snoozes) !== JSON.stringify(snoozes))
      await env.DB.prepare("UPDATE devices SET st = ?, snoozes = ?, active = ? WHERE id = ?")
        .bind(await seal(env, dev.id, "st", out.st), await seal(env, dev.id, "snoozes", out.snoozes),
          reminders.length || out.snoozes.length ? 1 : 0, dev.id).run();
  }));
  // once a day: forget devices that have not been in touch for 90 days
  if (em % 1440 === 7) await env.DB.prepare("DELETE FROM devices WHERE seen < ?").bind(Date.now() - 90 * 86400000).run();
}

// ---------- HTTP ----------
async function handle(req, env) {
  // The app's own files are served by Cloudflare's static assets; everything under /api comes here.
  const url = new URL(req.url), path = url.pathname.replace(/^\/api(?=\/|$)/, "").replace(/\/+$/, "");
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...SECURITY_HEADERS, ...cors(req, env) } });
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req, env) });
  if (req.method === "GET" && path === "/vapid") return json({ key: env.VAPID_PUBLIC });
  if (req.method === "GET" && (path === "" || path === "/health")) return json({ ok: true });

  // Per-address request cap (approximate, per Cloudflare location). Not configured in local development.
  if (env.RL && req.method !== "GET") {
    const { success } = await env.RL.limit({ key: req.headers.get("CF-Connecting-IP") || "unknown" });
    if (!success) return json({ error: "slow down" }, 429);
  }

  let body = {};
  if (req.method === "PUT" || req.method === "POST") {
    const raw = await req.text();
    if (raw.length > 40000) return json({ error: "too large" }, 413);
    body = parse(raw, null);
    if (!body || typeof body !== "object") return json({ error: "bad json" }, 400);
  }

  // Buttons on a notification: authorised by the token that came inside that notification.
  if (req.method === "POST" && path === "/act") {
    const { id, rid, slot, day, token, action } = body;
    if (![id, rid, day, token].every(v => typeof v === "string") || !Number.isInteger(slot)) return json({ error: "bad request" }, 400);
    if (!same(token, await actionToken(env, id, rid, day, slot))) return json({ error: "forbidden" }, 403);
    const dev = await openRow(env, await env.DB.prepare("SELECT * FROM devices WHERE id = ?").bind(id).first());
    if (!dev) return json({ error: "unknown device" }, 404);
    const local = localNow(dev.tz), st = dayState(dev.st, local.day);
    let snoozes = dev.snoozes;
    if (action === "done") {
      if (day === local.day) st.ticks[rid] = Math.max(st.ticks[rid] || 0, slot + 1);
      snoozes = snoozes.filter(s => !(s.rid === rid && s.slot === slot));
    } else if (action === "snooze") {
      snoozes = snoozes.filter(s => !(s.rid === rid && s.slot === slot)).slice(-20);
      snoozes.push({ rid, slot, day, at: epochMin() + SNOOZE_MIN });
    } else return json({ error: "bad action" }, 400);
    await env.DB.prepare("UPDATE devices SET st = ?, snoozes = ?, active = 1, seen = ? WHERE id = ?")
      .bind(await seal(env, id, "st", st), await seal(env, id, "snoozes", snoozes), Date.now(), id).run();
    return json({ ok: true, day: st.day, ticks: st.ticks });
  }

  // Local development only: see what would have been pushed, and run the minute timer on demand.
  if (env.PUSH_DRY && path === "/debug/outbox") {
    const { results } = await env.DB.prepare("SELECT * FROM outbox ORDER BY rowid").all();
    if (req.method === "DELETE") await env.DB.prepare("DELETE FROM outbox").run();
    return json(results.map(r => ({ device: r.device, ...parse(r.data, {}) })));
  }
  if (env.PUSH_DRY && path === "/debug/tick") { await tick(env); return json({ ok: true }); }

  const m = path.match(/^\/d\/([a-z0-9]{16,40})(\/test)?$/i);
  if (!m) return json({ error: "not found" }, 404);
  const id = m[1], secret = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (secret.length < 20 || secret.length > 100) return json({ error: "unauthorized" }, 401);
  const hash = await sha256(secret);
  const dev = await openRow(env, await env.DB.prepare("SELECT * FROM devices WHERE id = ?").bind(id).first());
  if (dev && !same(dev.secret, hash)) return json({ error: "unauthorized" }, 401);

  if (req.method === "DELETE" && !m[2]) {
    await env.DB.prepare("DELETE FROM devices WHERE id = ?").bind(id).run();
    return json({ ok: true });
  }

  if (req.method === "POST" && m[2]) {
    if (!dev) return json({ error: "unknown device" }, 404);
    const status = await sendPush(env, dev, { t: "test", text: "Daily notifications are working" }, 120);
    return json({ ok: status >= 200 && status < 300, status }, status >= 200 && status < 300 ? 200 : 502);
  }

  // Full sync from the app: push address, time zone, reminder list, and (when the app has newer ticks) today's ticks.
  if (req.method === "PUT" && !m[2]) {
    const sub = body.sub, reminders = sanitize(body.reminders);
    const okSub = sub && typeof sub.endpoint === "string" && /^https:\/\//.test(sub.endpoint) && sub.endpoint.length < 1000
      && sub.keys && typeof sub.keys.p256dh === "string" && typeof sub.keys.auth === "string";
    if (!okSub || !reminders || !validTz(body.tz)) return json({ error: "invalid" }, 400);
    const local = localNow(body.tz), st = dayState(dev ? dev.st : null, local.day);
    const ids = new Set(reminders.map(r => r.id));
    if (body.ticks && body.ticks.day === local.day && body.ticks.counts && typeof body.ticks.counts === "object") {
      st.ticks = {};
      for (const [rid, n] of Object.entries(body.ticks.counts)) if (ids.has(rid) && Number.isInteger(n) && n > 0 && n <= 100) st.ticks[rid] = n;
    }
    for (const k of Object.keys(st.ticks)) if (!ids.has(k)) delete st.ticks[k];
    for (const k of Object.keys(st.sent)) if (!ids.has(k)) delete st.sent[k];
    // A reminder added or re-timed mid-day must not fire for slots that are already in the past.
    const prev = new Map((dev ? dev.reminders : []).map(r => [r.id, timing(r)]));
    const fresh = reminders.filter(r => prev.get(r.id) !== timing(r));
    for (const r of fresh) st.sent[r.id] = slots(r).filter(f => f < local.minute - 1).length;
    const snoozes = (dev ? dev.snoozes : []).filter(s => ids.has(s.rid));
    const cleanSub = { endpoint: sub.endpoint, expirationTime: null, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } };
    await env.DB.prepare(`INSERT INTO devices (id, secret, sub, tz, reminders, st, snoozes, active, seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
      ON CONFLICT(id) DO UPDATE SET sub = ?3, tz = ?4, reminders = ?5, st = ?6, snoozes = ?7, active = ?8, seen = ?9`)
      .bind(id, hash, await seal(env, id, "sub", cleanSub), await seal(env, id, "tz", body.tz), await seal(env, id, "reminders", reminders),
        await seal(env, id, "st", st), await seal(env, id, "snoozes", snoozes), reminders.length || snoozes.length ? 1 : 0, Date.now()).run();
    return json({ ok: true, day: st.day, ticks: st.ticks });
  }
  return json({ error: "not found" }, 404);
}

export default {
  fetch: (req, env) => handle(req, env).catch(e => new Response(JSON.stringify({ error: "server error" }), { status: 500, headers: { "content-type": "application/json", ...SECURITY_HEADERS, ...cors(req, env) } })),
  scheduled: (event, env, ctx) => ctx.waitUntil(tick(env)),
};
