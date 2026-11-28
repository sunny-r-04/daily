// Runs against the local dev server (npm run dev, with PUSH_DRY=1 in .dev.vars):  node test/api.mjs
const API = process.env.API || "http://localhost:8787/api";
const out = [], ok = (n, p, x = "") => { out.push(`${p ? "PASS" : "FAIL"} ${n} ${x}`); };
const rand = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(36).padStart(2, "0")).join("").slice(0, n);
const call = async (method, path, body, secret, origin) => {
  const res = await fetch(API + path, { method, headers: { "content-type": "application/json", ...(secret && { authorization: `Bearer ${secret}` }), ...(origin && { origin }) }, body: body && JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch {}
  return { status: res.status, json, headers: res.headers };
};

for (let i = 0; i < 40; i++) { try { if ((await fetch(API + "/health")).ok) break; } catch {} await new Promise(r => setTimeout(r, 500)); }

const id = rand(24), secret = rand(40);
const sub = { endpoint: "https://push.example.invalid/abc", keys: { p256dh: "BPk", auth: "abc" } };
const nowMin = () => { const d = new Date(); return d.getUTCHours() * 60 + d.getUTCMinutes(); };
const m = nowMin();
const ENC = c => c.repeat(60);   // stands in for device-encrypted text
const A = { id: "aaa1", enc: ENC("A"), kind: "every", every: 15, start: m, end: Math.min(1439, m + 30) };
const B = { id: "bbb2", enc: ENC("B"), kind: "every", every: 15, start: m, end: Math.min(1439, m + 30) };
const past = { id: "ccc3", enc: ENC("C"), kind: "at", time: Math.max(0, m - 60), lead: 0 };
const day = new Date().toISOString().slice(0, 10);

await call("DELETE", "/debug/outbox");
ok("public key is served", ((await call("GET", "/vapid")).json.key || "").length > 80);
const c = await call("GET", "/vapid", null, null, "https://evil.example");
ok("no other site may call the API from a browser", c.headers.get("access-control-allow-origin") === null);
ok("hardening headers on API responses", c.headers.get("x-content-type-options") === "nosniff" && c.headers.get("cache-control") === "no-store" && /default-src 'none'/.test(c.headers.get("content-security-policy") || ""));

ok("no secret -> 401", (await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [A] })).status === 401);
ok("plain reminder text is refused", (await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [{ ...A, enc: undefined, text: "Drink water" }] }, secret)).status === 400);
ok("plain text next to ciphertext is refused", (await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [{ ...A, text: "Drink water" }] }, secret)).status === 400);
ok("bad reminder -> 400", (await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [{ ...A, every: 1 }] }, secret)).status === 400);
ok("bad time zone -> 400", (await call("PUT", `/d/${id}`, { sub, tz: "Mars/Olympus", reminders: [A] }, secret)).status === 400);
ok("non-https push address -> 400", (await call("PUT", `/d/${id}`, { sub: { ...sub, endpoint: "http://x.test/a" }, tz: "UTC", reminders: [A] }, secret)).status === 400);

let r = await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [A, B, past], ticks: { day, counts: { bbb2: 1 } } }, secret);
ok("register + sync", r.status === 200 && r.json.day === day && r.json.ticks.bbb2 === 1, JSON.stringify(r.json));
ok("someone else's secret is refused", (await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [] }, rand(40))).status === 401);

await call("GET", "/debug/tick");
let box = (await call("GET", "/debug/outbox")).json;
ok("due reminder is pushed, carrying only ciphertext", box.length === 1 && box[0].rid === "aaa1" && box[0].slot === 0 && box[0].enc === ENC("A") && !("text" in box[0]) && box[0].day === day, JSON.stringify(box.map(b => b.rid + ":" + b.slot)));
ok("already-ticked reminder is not pushed", !box.some(b => b.rid === "bbb2"));
ok("a reminder added after its time does not fire late", !box.some(b => b.rid === "ccc3"));
await call("GET", "/debug/tick");
ok("no duplicate on the next minute run", (await call("GET", "/debug/outbox")).json.length === 1);

// renaming a reminder (new ciphertext, same schedule) must not make it fire again
r = await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [{ ...A, enc: ENC("Z") }, B, past] }, secret);
await call("GET", "/debug/tick");
ok("renaming a reminder does not re-send it", (await call("GET", "/debug/outbox")).json.length === 1);

const p = box[0];
ok("forged Done is refused", (await call("POST", "/act", { id, rid: p.rid, slot: 0, day, token: "0".repeat(32), action: "done" })).status === 403);
ok("token is bound to its reminder", (await call("POST", "/act", { id, rid: "bbb2", slot: 0, day, token: p.token, action: "done" })).status === 403);
r = await call("POST", "/act", { id, rid: p.rid, slot: p.slot, day, token: p.token, action: "done" });
ok("Done from the notification ticks it", r.status === 200 && r.json.ticks.aaa1 === 1, JSON.stringify(r.json));
r = await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [A, B, past] }, secret);
ok("app sync picks up that tick", r.json.ticks.aaa1 === 1 && r.json.ticks.bbb2 === 1, JSON.stringify(r.json.ticks));
r = await call("POST", "/act", { id, rid: p.rid, slot: p.slot, day, token: p.token, action: "snooze" });
ok("Snooze is accepted", r.status === 200);
r = await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [A, B, past], ticks: { day, counts: { aaa1: 0, bbb2: 2 } } }, secret);
ok("app ticks replace the server's when the app has changes", !r.json.ticks.aaa1 && r.json.ticks.bbb2 === 2, JSON.stringify(r.json.ticks));

r = await call("POST", `/d/${id}/test`, {}, secret);
box = (await call("GET", "/debug/outbox")).json;
ok("test notification is sent", r.status === 200 && box.some(b => b.t === "test"));

r = await call("PUT", `/d/${id}`, { sub, tz: "UTC", reminders: [A] }, secret);
ok("removing reminders drops their ticks", !("bbb2" in r.json.ticks));
ok("delete", (await call("DELETE", `/d/${id}`, null, secret)).status === 200);
ok("deleted device no longer accepts actions", (await call("POST", "/act", { id, rid: p.rid, slot: p.slot, day, token: p.token, action: "done" })).status === 404);
ok("unknown path -> 404", (await call("GET", "/nope")).status === 404);

console.log(out.join("\n"));
process.exit(out.some(l => l.startsWith("FAIL")) ? 1 : 0);
