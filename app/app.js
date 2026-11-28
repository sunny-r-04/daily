// Daily: two lists.
//   Fixed = daily routine, optional time, ticks reset every day.
//   To Do = one-off tasks; finished ones are cleared the next day, unfinished ones carry over.
// Data lives in localStorage on this device. With a PIN set it is stored encrypted (see "PIN lock").

const KEY = "daily.v1";          // plain data (no PIN)
const LOCK_KEY = "daily.lock";   // encrypted data (PIN set)
const FAILS_KEY = "daily.lockfails";
const PBKDF2_ITER = 600000;
const AUTOLOCK_MS = 2 * 60 * 1000;

const $ = (s, r = document) => r.querySelector(s);
const pad = n => String(n).padStart(2, "0");
const dayKey = (d = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const nowHM = () => { const d = new Date(); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const newId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const esc = s => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const fmtTime = t => {
  const [h, m] = t.split(":");
  return new Date(2000, 0, 1, +h, +m).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
};
const ICON = {
  clock: `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>`,
  x: `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>`,
};

// ---------- state ----------
// Layouts: A = classic tabs, B = side by side, C = day timeline.
const LAYOUTS = ["A", "B", "C"];
function normalize(s) {
  if (!s || !Array.isArray(s.fixed) || !Array.isArray(s.todo))
    s = { fixed: [], todo: [], day: dayKey(), tab: "fixed", showDone: true };
  if (!LAYOUTS.includes(s.layout)) s.layout = "A";
  return s;
}
// Without a PIN the tasks are still stored encrypted, under this device's own key (DailyVault in config.js).
// That keeps readable text out of browser storage; a PIN is what protects against someone using the device.
const loadTasks = async () => normalize(await DailyVault.unseal(localStorage.getItem(KEY)));
const writeDevice = async (key, json) => localStorage.setItem(key, await DailyVault.seal(json));
let booting = true;        // stored data is still being read; nothing may be written yet
let state = normalize(null);
let locked = false;        // lock screen is showing; nothing is in memory
let cryptoKey = null;      // AES key while unlocked with a PIN
let lockMeta = null;       // { salt, iter } of the current PIN

// ---------- PIN lock: storage ----------
// The PIN is never stored. It is stretched with PBKDF2 into an AES-GCM key, and the task data is
// kept only in encrypted form, so the lock cannot be skipped by reading the browser's storage.
const canLock = !!(window.crypto && crypto.subtle);
const hasLock = () => localStorage.getItem(LOCK_KEY) !== null;
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

// Layout of what is stored (v2): the tasks are encrypted with a random data key. That data key is
// stored wrapped by the PIN key ("pin"), and optionally also by a biometric key ("bio"), so either
// one can open the data and neither the PIN nor the data key is ever stored in the clear.
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const aes = iv => ({ name: "AES-GCM", iv });
const readBlob = () => { try { return JSON.parse(localStorage.getItem(LOCK_KEY)); } catch { return null; } };
const metaOf = b => ({ salt: b.salt, iter: b.iter, pin: b.pin, ...(b.kind ? { kind: b.kind } : {}), ...(b.rec ? { rec: b.rec } : {}), ...(b.bio ? { bio: b.bio } : {}) });
let dekRaw = null;         // raw data key while unlocked (needed to re-wrap it for a new PIN or biometrics)

async function deriveKey(pin, salt, iter) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
const importDek = raw => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
async function wrapDek(kek, raw) {
  const iv = rnd(12);
  return { iv: b64(iv), key: b64(await crypto.subtle.encrypt(aes(iv), kek, raw)) };
}
const unwrapDek = async (kek, w) => new Uint8Array(await crypto.subtle.decrypt(aes(unb64(w.iv)), kek, unb64(w.key)));
async function finishOpen(blob, raw) {
  const key = await importDek(raw);
  const plain = await crypto.subtle.decrypt(aes(unb64(blob.iv)), key, unb64(blob.data));
  return { key, raw, meta: metaOf(blob), state: normalize(JSON.parse(dec.decode(plain))) };
}
// Returns { key, raw, meta, state } if the PIN opens the stored data, otherwise null.
async function openBlob(pin) {
  try {
    const blob = readBlob();
    const kek = await deriveKey(pin, unb64(blob.salt), blob.iter);
    if (blob.v === 1) {
      // Older format: data encrypted directly with the PIN key. Move it to a data key on first unlock.
      const plain = await crypto.subtle.decrypt(aes(unb64(blob.iv)), kek, unb64(blob.data));
      const raw = rnd(32);
      return { key: await importDek(raw), raw, migrate: true, meta: { salt: blob.salt, iter: blob.iter, pin: await wrapDek(kek, raw) },
        state: normalize(JSON.parse(dec.decode(plain))) };
    }
    return await finishOpen(blob, await unwrapDek(kek, blob.pin));
  } catch { return null; }
}
async function writeEncrypted(json) {
  const key = cryptoKey, meta = lockMeta;
  if (!key) return;
  const iv = rnd(12);
  const data = await crypto.subtle.encrypt(aes(iv), key, enc.encode(json));
  if (cryptoKey !== key) return;   // PIN changed or removed meanwhile
  localStorage.setItem(LOCK_KEY, JSON.stringify({ v: 2, ...meta, iv: b64(iv), data: b64(data) }));
}

// ---------- biometric unlock (Face ID, fingerprint, Windows Hello) ----------
// Uses the device's built-in passkey authenticator. Its "PRF" feature returns a secret that only a
// successful face or fingerprint check releases; that secret wraps the data key. Without PRF support
// biometrics are not offered, because the only alternative would be storing the key unprotected.
const ua = navigator.userAgent;
const bioName = /iPhone|iPad/.test(ua) ? "Face ID" : /Macintosh/.test(ua) ? "Touch ID" : /Windows/.test(ua) ? "Windows Hello"
  : /Android/.test(ua) ? "fingerprint or face" : "biometrics";
let bioAvailable = false;
const bioReady = canLock && window.PublicKeyCredential && PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable
  ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(ok => { bioAvailable = ok; }).catch(() => {}) : Promise.resolve();

async function bioKek(secret) {
  const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("daily-bio-v1") },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function bioSecret(id, salt) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: rnd(32), allowCredentials: [{ type: "public-key", id }], userVerification: "required", timeout: 60000,
    extensions: { prf: { eval: { first: salt } } } } });
  const r = a.getClientExtensionResults().prf;
  return r && r.results && r.results.first ? new Uint8Array(r.results.first) : null;
}
async function bioEnable() {
  const salt = rnd(32);
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: rnd(32), rp: { name: "Daily" },
    user: { id: rnd(16), name: "Daily tasks", displayName: "Daily tasks" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" },
    timeout: 60000, extensions: { prf: { eval: { first: salt } } } } });
  const prf = cred.getClientExtensionResults().prf;
  if (!prf || (!prf.enabled && !prf.results)) throw new Error("noprf");
  const id = new Uint8Array(cred.rawId);
  const secret = prf.results && prf.results.first ? new Uint8Array(prf.results.first) : await bioSecret(id, salt);
  if (!secret) throw new Error("noprf");
  const wrapped = await wrapDek(await bioKek(secret), dekRaw);
  await saveChain;
  lockMeta = { ...lockMeta, bio: { id: b64(id), salt: b64(salt), ...wrapped } };
  await writeEncrypted(JSON.stringify(state));
}
async function bioDisable() {
  await saveChain;
  const { bio, ...rest } = lockMeta;
  lockMeta = rest;
  await writeEncrypted(JSON.stringify(state));
}
async function bioOpen() {
  const blob = readBlob();
  const secret = await bioSecret(unb64(blob.bio.id), unb64(blob.bio.salt));
  if (!secret) return null;
  return finishOpen(blob, await unwrapDek(await bioKek(secret), blob.bio));
}

let saveChain = Promise.resolve();
function save() {
  if (locked || booting) return;
  const json = JSON.stringify(state);
  // With a PIN: under the PIN-protected data key. Without: under the device key. Never as readable text.
  saveChain = saveChain.then(() => (cryptoKey ? writeEncrypted(json) : writeDevice(KEY, json))).catch(() => {});
}

// A fixed task is done only if it was ticked today, so it resets by itself at midnight.
const isDone = (list, it) => list === "fixed" ? it.doneOn === dayKey() : !!it.done;

// New day: drop the To Dos that were finished on a previous day.
function rollover() {
  const today = dayKey();
  if (state.day === today) return false;
  // Streak: days in a row on which every fixed task was ticked. A skipped or unfinished day resets it.
  const y = new Date(); y.setDate(y.getDate() - 1);
  const full = state.fixed.length > 0 && state.fixed.every(i => i.doneOn === state.day);
  state.streak = full && state.day === dayKey(y) ? (state.streak || 0) + 1 : 0;
  state.todo = state.todo.filter(i => !i.done);
  state.day = today;
  save();
  return true;
}

function fixedSorted() {
  // Tasks without a time come first, then by time of day.
  const k = i => i.time || "";
  return [...state.fixed].sort((a, b) => k(a) < k(b) ? -1 : k(a) > k(b) ? 1 : 0);
}

const timeGroup = t => !t ? "Any time" : t < "12:00" ? "Morning" : t < "17:00" ? "Afternoon" : "Evening";

// "7:30 Gym" or "7am Gym" -> { time: "07:30", text: "Gym" }
function parseLeadingTime(text) {
  const m = text.match(/^(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s+(.+)$/i);
  if (!m || (!m[2] && !m[3])) return { text, time: "" };
  let h = +m[1];
  const min = m[2] || "00", ap = (m[3] || "").toLowerCase();
  if (ap && (h < 1 || h > 12)) return { text, time: "" };
  if (ap === "pm" && h < 12) h += 12;
  if (ap === "am" && h === 12) h = 0;
  if (h > 23 || +min > 59) return { text, time: "" };
  return { text: m[4], time: `${pad(h)}:${min}` };
}

// ---------- render ----------
const nowHtml = mid => `<li class="now${mid ? " mid" : ""}" aria-label="Now, ${fmtTime(nowHM())}"><span>${fmtTime(nowHM())}</span><i></i></li>`;

function rowHtml(list, it, isNext, isPast) {
  const done = isDone(list, it);
  const chk = `<button class="chk" type="button" role="checkbox" aria-checked="${done}" aria-label="Done"></button>`;
  const time = list !== "fixed" ? ""
    : it.time ? `<button class="time" type="button" aria-label="Time ${fmtTime(it.time)}, change">${fmtTime(it.time)}</button>`
    : `<button class="time unset" type="button" aria-label="Set a time" title="Set a time">${ICON.clock}</button>`;
  return `<li class="row${done ? " done" : ""}${isNext ? " next" : ""}${isPast ? " past" : ""}" data-id="${it.id}">
    ${time}${list === "fixed" ? `<span class="rail">${chk}</span>` : chk}
    <span class="txt" tabindex="0" title="Click to edit">${esc(it.text)}</span>
    <button class="del" type="button" aria-label="Delete" title="Delete">${ICON.x}</button>
  </li>`;
}

let lastMinute = "";
function render() {
  if (locked) return;
  if (wantTab) { state.tab = wantTab; wantTab = null; }   // opened from a notification
  // Remember which control had focus so keyboard users keep their place.
  const a = document.activeElement, row = a && a.closest && a.closest(".row");
  const keep = row && { id: row.dataset.id, cls: ["chk", "del", "txt", "time"].find(c => a.classList.contains(c)) };

  lastMinute = nowHM();
  document.body.dataset.tab = state.tab;
  document.body.dataset.layout = state.layout;
  for (const b of document.querySelectorAll(".layouts button"))
    b.setAttribute("aria-pressed", b.dataset.layout === state.layout);
  const len = matchMedia("(max-width: 479px)").matches ? "short" : "long";   // keep the date on one line on phones
  $("#date").textContent = new Date().toLocaleDateString(undefined, { weekday: len, month: len, day: "numeric" });

  for (const list of ["fixed", "todo"]) {
    const col = $(`.col[data-list="${list}"]`);
    const items = list === "fixed" ? fixedSorted() : state.todo;
    const done = items.filter(i => isDone(list, i));
    const left = items.length - done.length;

    const count = $(".count", col);
    count.textContent = !items.length ? "" : left ? `${done.length} of ${items.length} done` : `All ${items.length} done`;
    count.classList.toggle("all", !!items.length && !left);
    col.classList.toggle("is-empty", !items.length);
    $(".meter i", col).style.width = items.length ? `${(done.length / items.length) * 100}%` : "0";
    $(`.tabs [data-tab="${list}"] .badge`).textContent = left || "";

    const ul = $(".list", col);
    if (list === "fixed") {
      // The next thing coming up today gets a highlight.
      const now = lastMinute, timed = items.filter(i => i.time);
      const next = timed.find(i => !isDone(list, i) && i.time >= now);
      const after = timed.find(i => i.time > now);        // the "now" marker sits just before this task
      // Grouped by time of day: tasks without a time first, then Morning, Afternoon, Evening.
      let group = "", html = "";
      for (const i of items) {
        const g = timeGroup(i.time), newGroup = g !== group;
        group = g;
        if (i === after) html += nowHtml(!newGroup);
        if (newGroup) html += `<li class="group">${g}</li>`;
        html += rowHtml(list, i, i === next, !!i.time && i.time < now);
      }
      if (timed.length && !after) html += nowHtml(false);

      // Timeline header: progress ring, what is next, streak.
      const hero = $(".hero", col), pct = items.length ? Math.round((done.length / items.length) * 100) : 0;
      const streak = (state.streak || 0) + (items.length && !left ? 1 : 0);
      $(".ring .bar", hero).style.strokeDasharray = `${pct} 100`;
      $(".pct", hero).textContent = `${pct}%`;
      $(".hero-count", hero).textContent = left ? `${done.length} of ${items.length} done` : "All done today";
      $(".hero-next", hero).textContent = next ? `Next: ${next.text} · ${fmtTime(next.time)}` : left ? `${left} left today` : "See you tomorrow";
      hero.classList.toggle("zero", !pct);
      hero.classList.toggle("complete", !!items.length && !left);
      const chip = $(".streak", hero);
      chip.hidden = !streak;
      chip.textContent = `🔥 ${streak}`;
      chip.title = `${streak} day${streak === 1 ? "" : "s"} in a row with every fixed task done`;
      if (streak && items.length) count.textContent += ` · 🔥 ${streak}`;

      ul.innerHTML = html
        || `<li class="empty"><b>Your daily routine</b>Add what you do every day. Ticks reset each morning.<br>Tip: start with a time, like <kbd>7:30 Gym</kbd> or <kbd>9pm Read</kbd>.</li>`;
    } else {
      const open = items.filter(i => !i.done);
      ul.innerHTML = open.map(i => rowHtml(list, i)).join("")
        || (done.length ? `<li class="empty"><b>All done</b>Nothing left for today.</li>`
                        : `<li class="empty"><b>Today's tasks</b>Add the one-off things you need to get done.<br>Unfinished tasks carry over to tomorrow.</li>`);
      $(".done-bar", col).hidden = !done.length;
      const toggle = $(".done-toggle", col);
      toggle.textContent = `${state.showDone ? "▾" : "▸"} Completed ${done.length}`;
      toggle.setAttribute("aria-expanded", state.showDone);
      $(".done-list", col).innerHTML = state.showDone ? done.map(i => rowHtml(list, i)).join("") : "";
    }
  }
  renderReminders();
  for (const b of document.querySelectorAll(".tabs button"))
    b.setAttribute("aria-current", b.dataset.tab === state.tab);

  const lockBtn = $("#lockBtn"), on = !!cryptoKey;
  lockBtn.hidden = !canLock;
  lockBtn.classList.toggle("on", on);
  lockBtn.title = on ? "PIN lock is on" : "Set a PIN";
  lockBtn.setAttribute("aria-label", lockBtn.title);

  if (keep && keep.cls) { const el = $(`.row[data-id="${keep.id}"] .${keep.cls}`); if (el) el.focus(); }
}

const commit = () => { save(); render(); };

// A blur caused by a click must not redraw the rows before that click lands, or the click is lost.
let pointerDown = false, renderPending = false;
addEventListener("pointerdown", () => { pointerDown = true; }, true);
for (const ev of ["pointerup", "pointercancel"])
  addEventListener(ev, () => setTimeout(() => {
    pointerDown = false;
    if (renderPending) { renderPending = false; render(); }
  }, 60), true);
const renderSoon = () => { if (pointerDown) renderPending = true; else render(); };

// ---------- toast: plain messages, and Undo for every delete made while it is showing ----------
let undoStack = [], toastTimer;
function showToast(text, withUndo) {
  const t = $("#toast");
  $("span", t).textContent = text;
  $("button", t).hidden = !withUndo;
  t.classList.toggle("plain", !withUndo);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, withUndo ? 6000 : 2500);
}
function hideToast() { clearTimeout(toastTimer); $("#toast").hidden = true; undoStack = []; }
const arr = list => (list === "reminders" ? rem.list : state[list]);
function removeItem(list, item) {
  const index = arr(list).indexOf(item);
  arr(list).splice(index, 1);
  undoStack.push({ list, item, index });
}
function showUndo() {
  const n = undoStack.length;
  showToast(n === 1 ? `Deleted "${undoStack[0].item.text}"` : `Deleted ${n} tasks`, true);
}
$("#toast button").addEventListener("click", () => {
  let reminders = false;
  while (undoStack.length) {
    const u = undoStack.pop();
    arr(u.list).splice(Math.min(u.index, arr(u.list).length), 0, u.item);
    reminders = reminders || u.list === "reminders";
  }
  hideToast();
  commit();
  if (reminders) remCommit();
});

// ---------- editing ----------
const ctx = el => {
  const row = el.closest(".row"), list = el.closest(".col").dataset.list;
  return { list, item: row && arr(list).find(i => i.id === row.dataset.id) };
};

function editText(el) {
  el.contentEditable = "true";
  el.setAttribute("enterkeyhint", "done");
  el.focus();
  const r = document.createRange();
  r.selectNodeContents(el); r.collapse(false);
  const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r);
}

function editTime(btn, item) {
  const input = document.createElement("input");
  input.type = "time"; input.className = "time-edit"; input.value = item.time || "";
  input.dataset.orig = item.time || "";
  input.setAttribute("aria-label", "Time");
  btn.replaceWith(input);
  input.focus();
  if (matchMedia("(hover: none)").matches) try { input.showPicker(); } catch {}
}

// ---------- adding ----------
const main = $("main");

// Show the time that was understood while typing "7:30 Gym", before the task is added.
function updateParsed(form) {
  const chip = $(".parsed", form);
  if (!chip) return;
  const { time } = form.elements.time.value ? { time: "" } : parseLeadingTime(form.elements.text.value.trim());
  chip.hidden = !time;
  chip.textContent = time ? fmtTime(time) : "";
}
main.addEventListener("input", e => { if (e.target.form && e.target.form.classList.contains("add")) updateParsed(e.target.form); });

main.addEventListener("submit", e => {
  e.preventDefault();
  const form = e.target, list = form.closest(".col").dataset.list;
  let text = form.elements.text.value.trim();
  if (!text) { form.reset(); form.elements.text.focus(); return; }
  if (list === "reminders") return remDialog({ text });   // a reminder also needs a schedule: ask for it next
  const id = newId();
  if (list === "fixed") {
    let time = form.elements.time.value;
    if (!time) ({ text, time } = parseLeadingTime(text));
    state.fixed.push({ id, text, time, doneOn: null });
    form.elements.time.hidden = true; $(".clock", form).hidden = false;
  } else {
    state.todo.unshift({ id, text, done: false });   // newest on top, right under the add bar
  }
  form.reset();
  updateParsed(form);
  commit();
  const row = $(`.row[data-id="${id}"]`);
  if (row) row.classList.add("new");                 // brief highlight so you can see where it went
  form.elements.text.focus();
});

// ---------- list events ----------
main.addEventListener("click", e => {
  const t = e.target;
  if (t.closest(".done-toggle")) { state.showDone = !state.showDone; return commit(); }
  if (t.closest(".clear-done")) {
    for (const it of state.todo.filter(i => i.done)) removeItem("todo", it);
    commit();
    return showUndo();
  }
  const clock = t.closest(".clock");
  if (clock) {
    const input = clock.form.elements.time;
    clock.hidden = true; input.hidden = false; input.focus();
    updateParsed(clock.form);
    if (matchMedia("(hover: none)").matches) try { input.showPicker(); } catch {}
    return;
  }
  const act = t.closest("[data-rem]");
  if (act) return ({ on: enablePush, off: disablePush, test: testPush })[act.dataset.rem]();
  if (!t.closest(".row")) return;
  const { list, item } = ctx(t);
  if (!item) return;

  if (list === "reminders") {
    if (t.closest(".chk")) remTick(item, 1);
    else if (t.closest(".undo-tick")) remTick(item, -1);
    else if (t.closest(".del")) { removeItem(list, item); remCommit(); showUndo(); }
    else if (t.closest(".txt")) remDialog(item);
    return;
  }

  if (t.closest(".chk")) {
    if (list === "fixed") item.doneOn = isDone(list, item) ? null : dayKey();
    else item.done = !item.done;
    commit();
    if (isDone(list, item)) { const c = $(`.row[data-id="${item.id}"] .chk`); if (c) c.classList.add("pop"); }   // little reward
  } else if (t.closest(".del")) {
    removeItem(list, item);
    commit();
    showUndo();
  } else if (t.closest("button.time")) {
    editTime(t.closest("button.time"), item);
  } else if (t.classList.contains("txt") && !t.isContentEditable) {
    editText(t);
  }
});

// Keep a half-picked time safe without redrawing; the row is redrawn when the field is left.
main.addEventListener("change", e => {
  if (!e.target.classList.contains("time-edit")) return;
  const { item } = ctx(e.target);
  if (item) { item.time = e.target.value; save(); }
});

let cancelEdit = false;
main.addEventListener("keydown", e => {
  const t = e.target;
  if (t.classList.contains("txt") && !t.isContentEditable) {
    if (e.key === "Enter" || e.key === "F2") {
      e.preventDefault();
      const c = ctx(t);
      if (c.list === "reminders") remDialog(c.item); else editText(t);
    }
    return;
  }
  if (t.name === "time" && t.form) {
    // Enter in the add bar's time field adds the task, like Enter in the text field.
    if (e.key === "Enter") { e.preventDefault(); t.form.requestSubmit(); }
  } else if (t.isContentEditable) {
    if (e.key === "Enter" || e.key === "Escape") {
      e.preventDefault();
      cancelEdit = e.key === "Escape";
      t.blur(); t.focus();
    }
  } else if (t.classList.contains("time-edit")) {
    if (e.key === "Enter" || e.key === "Escape") {
      e.preventDefault();
      cancelEdit = e.key === "Escape";
      const id = t.closest(".row").dataset.id;
      pointerDown = false;   // keyboard commit: redraw right away
      t.blur();
      const btn = $(`.row[data-id="${id}"] .time`); if (btn) btn.focus();
    }
  }
});

main.addEventListener("focusout", e => {
  const t = e.target;
  if (!t.isConnected || locked) return;
  if (t.isContentEditable) {
    // Text: Enter saves, Escape cancels, emptying the text keeps the old one.
    const { item } = ctx(t);
    const text = t.textContent.replace(/\s+/g, " ").trim().slice(0, 200);
    if (item && text && !cancelEdit) item.text = text;
    cancelEdit = false;
    t.removeAttribute("contenteditable");
    t.textContent = item ? item.text : "";
    save();
  } else if (t.classList.contains("time-edit")) {
    const { item } = ctx(t);
    if (item) item.time = cancelEdit ? t.dataset.orig : t.value;
    cancelEdit = false;
    save();
    renderSoon();
  } else if (t.name === "time" && t.form && !t.value) {
    t.hidden = true; $(".clock", t.form).hidden = false;
    updateParsed(t.form);
  }
});

$(".tabs").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b) { state.tab = b.dataset.tab; commit(); }
});

$(".layouts").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b) { state.layout = b.dataset.layout; commit(); }
});

// ---------- PIN lock: screens ----------
const lockEl = $("#lock"), lockForm = $("#lock form"), dlg = $("#pinDialog"), dlgForm = $("#pinDialog form");
const PIN_OK = /^\d{6,12}$/;     // for new PINs; an existing shorter PIN still unlocks

function showLockScreen() {
  locked = true;
  document.body.dataset.locked = "";
  for (const ul of document.querySelectorAll(".list")) ul.innerHTML = "";   // nothing readable left in the page
  if (dlg.open) dlg.close();
  $("#toast").hidden = true;
  setupEl.hidden = true;
  lockEl.hidden = false;
  lockForm.reset();
  $(".err", lockForm).textContent = "";
  const blob = readBlob(), bioBtn = $("#bioBtn"), pass = !!(blob && blob.kind === "pass"), pinInput = lockForm.elements.pin;
  pinInput.inputMode = pass ? "text" : "numeric"; pinInput.maxLength = pass ? 64 : 12;
  pinInput.placeholder = pass ? "Passphrase" : "PIN"; pinInput.setAttribute("aria-label", pinInput.placeholder);
  $("p", lockForm).textContent = `Enter your ${pass ? "passphrase" : "PIN"} to see your tasks.`;
  bioBtn.hidden = !(blob && blob.bio && window.PublicKeyCredential);
  bioBtn.textContent = `Unlock with ${bioName}`;
  lockForm.elements.pin.focus();
}

function enter(opened) {
  localStorage.removeItem(FAILS_KEY);
  localStorage.removeItem(KEY);            // never leave a plain copy next to the encrypted one
  cryptoKey = opened.key; dekRaw = opened.raw; lockMeta = opened.meta; state = opened.state;
  locked = false;
  delete document.body.dataset.locked;
  lockEl.hidden = true;
  lockForm.reset();
  if (opened.migrate) save();
  rollover();
  render();
  if (!lockMeta.rec) issueRecoveryCode();     // locks set up before recovery codes existed get one now
}

async function lockNow() {
  if (!cryptoKey) return;
  await saveChain;
  cryptoKey = null; dekRaw = null; lockMeta = null; undoStack = [];
  state = normalize(null);
  showLockScreen();
}

const fails = () => { try { return JSON.parse(localStorage.getItem(FAILS_KEY)) || { n: 0, until: 0 }; } catch { return { n: 0, until: 0 }; } };

lockForm.addEventListener("submit", async e => {
  e.preventDefault();
  const err = $(".err", lockForm), btn = $(".primary", lockForm), pin = lockForm.elements.pin.value;
  const f = fails(), wait = Math.ceil((f.until - Date.now()) / 1000);
  if (wait > 0) { err.textContent = `Too many wrong tries. Try again in ${wait} seconds.`; return; }
  if (!pin) return;
  btn.disabled = true; btn.textContent = "Unlocking…";
  const opened = await openBlob(pin);
  btn.disabled = false; btn.textContent = "Unlock";
  if (!opened) {
    // After 5 wrong tries, each further one adds a growing wait (30s, 1m, 2m ... up to 15m).
    f.n++;
    f.until = f.n >= 5 ? Date.now() + Math.min(30 * 2 ** (f.n - 5), 900) * 1000 : 0;
    localStorage.setItem(FAILS_KEY, JSON.stringify(f));
    err.textContent = f.until ? `Wrong PIN. Try again in ${Math.ceil((f.until - Date.now()) / 1000)} seconds.` : "Wrong PIN.";
    lockForm.elements.pin.value = "";
    lockForm.elements.pin.focus();
    return;
  }
  enter(opened);
});

$("#bioBtn").addEventListener("click", async () => {
  const err = $(".err", lockForm), btn = $("#bioBtn");
  err.textContent = "";
  btn.disabled = true;
  let opened = null, cancelled = false;
  try { opened = await bioOpen(); } catch (e) { cancelled = e && e.name === "NotAllowedError"; }
  btn.disabled = false;
  if (opened) return enter(opened);
  err.textContent = cancelled ? "" : `${bioName} could not unlock Daily. Enter your PIN instead.`;
  lockForm.elements.pin.focus();
});

// ---------- recovery code and backup ----------
// The recovery code is a second way to unwrap the data key, for a forgotten PIN. It is shown once and
// never stored; only the data key wrapped under it is kept ("rec" in the stored layout).
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789";     // no I, L, O, U, 0 or 1: nothing that reads two ways
function genCode() {
  let out = "";
  while (out.length < 20) for (const b of rnd(32)) if (b < 240 && out.length < 20) out += CODE_ALPHABET[b % 30];   // 20 symbols, about 98 bits
  return out.match(/.{4}/g).join("-");
}
const normCode = s => String(s).toUpperCase().replace(/[^A-Z0-9]/g, "");
async function makeRec(code) {
  const salt = rnd(16), kek = await deriveKey(normCode(code), salt, PBKDF2_ITER);
  return { salt: b64(salt), iter: PBKDF2_ITER, ...(await wrapDek(kek, dekRaw)) };
}
async function openWithRecovery(code) {
  try {
    const blob = readBlob();
    const kek = await deriveKey(normCode(code), unb64(blob.rec.salt), blob.rec.iter);
    return await finishOpen(blob, await unwrapDek(kek, blob.rec));
  } catch { return null; }
}
async function setSecret(secret, strong) {
  const salt = rnd(16), kek = await deriveKey(secret, salt, PBKDF2_ITER);
  // Re-wraps the same data key, so biometric unlock and the recovery code keep working.
  lockMeta = { ...lockMeta, salt: b64(salt), iter: PBKDF2_ITER, pin: await wrapDek(kek, dekRaw), kind: strong ? "pass" : "pin" };
  await writeEncrypted(JSON.stringify(state));
  localStorage.removeItem(KEY);
}

// A backup is one file holding the tasks and reminders encrypted under the data key, plus that key wrapped
// by the PIN and by the recovery code. It can be opened on any device with either of those, and by nobody else.
const cleanRem = list => (Array.isArray(list) ? list : []).filter(r => r && typeof r.id === "string" && typeof r.text === "string"
  && (r.kind === "at" ? Number.isInteger(r.time) && Number.isInteger(r.lead) : r.kind === "every" && [r.every, r.start, r.end].every(Number.isInteger)))
  .slice(0, 50).map(({ enc, encFor, encKey, ...r }) => r);
async function makeBackup() {
  await saveChain;
  const iv = rnd(12), body = JSON.stringify({ state, reminders: cleanRem(rem.list) });
  const data = await crypto.subtle.encrypt(aes(iv), cryptoKey, enc.encode(body));
  const { bio, ...meta } = lockMeta;      // biometric unlock is tied to one device and is not part of a backup
  return JSON.stringify({ app: "daily-backup", v: 1, created: new Date().toISOString(), ...meta, iv: b64(iv), data: b64(data) });
}
// Returns { raw, meta, body } if the secret (PIN, passphrase or recovery code) opens the backup, otherwise null.
async function openBackup(b, secret) {
  const tryKey = async (text, salt, iter, wrapped) => {
    if (!Number.isInteger(iter) || iter < 1 || iter > 5000000) throw new Error("bad");
    return unwrapDek(await deriveKey(text, unb64(salt), iter), wrapped);
  };
  try {
    let raw = null;
    try { raw = await tryKey(secret, b.salt, b.iter, b.pin); } catch {}
    if (!raw && b.rec) raw = await tryKey(normCode(secret), b.rec.salt, b.rec.iter, b.rec);
    const plain = await crypto.subtle.decrypt(aes(unb64(b.iv)), await importDek(raw), unb64(b.data));
    return { raw, meta: metaOf(b), body: JSON.parse(dec.decode(plain)) };
  } catch { return null; }
}
function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type })), a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
async function applyBackup(got) {
  if (!cryptoKey) {
    // Setting up this device from a backup: it takes over the backup's PIN and recovery code.
    dekRaw = got.raw; cryptoKey = await importDek(dekRaw); lockMeta = got.meta;
    state = normalize(got.body.state);
    rem.list = cleanRem(got.body.reminders); rem.dirty = true;
    await writeEncrypted(JSON.stringify(state));
    localStorage.removeItem(KEY);
    saveRem();
    return afterSecretSet("Restored. Your PIN and recovery code are the ones from the backup.");
  }
  if (!confirm("Replace the tasks and reminders on this device with the ones in this backup?")) return;
  state = normalize(got.body.state);
  rem.list = cleanRem(got.body.reminders);
  commit(); remCommit();
  showToast("Backup restored.", false);
}
$("#backupFile").addEventListener("change", async e => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  let b = null;
  try { b = JSON.parse(await file.text()); } catch {}
  if (!b || b.app !== "daily-backup" || !b.pin || !b.data) return showToast("That file is not a Daily backup.", false);
  pinDialog("restore", { backup: b });
});

// ---------- first run: the lock is required ----------
const setupEl = $("#setup"), setupForm = $("#setup form");
const newSecretFields = `<label><span data-new>New PIN (6 to 12 digits)</span><input name="new" type="password" autocomplete="off" inputmode="numeric" maxlength="12"></label>
  <label>Repeat it<input name="again" type="password" autocomplete="off" inputmode="numeric" maxlength="12"></label>
  <label class="check"><input type="checkbox" name="strong">Use a passphrase with letters instead (much harder to guess)</label>`;
// Reads and checks the "new" fields of a form. Returns { secret, strong } or { error, field }.
function readNewSecret(form) {
  const strong = form.elements.strong.checked, a = form.elements.new.value, b = form.elements.again.value;
  if (strong ? a.length < 8 || a.length > 64 : !PIN_OK.test(a)) return { error: strong ? "Use at least 8 characters." : "Use 6 to 12 digits.", field: "new" };
  if (a !== b) return { error: "The two do not match.", field: "again" };
  return { secret: a, strong };
}
// Switching between a digits-only PIN and a passphrase changes what the two "new" fields accept.
function onStrongToggle(e) {
  if (e.target.name !== "strong") return;
  const form = e.target.form, on = e.target.checked;
  for (const n of ["new", "again"]) { const i = form.elements[n]; i.value = ""; i.inputMode = on ? "text" : "numeric"; i.maxLength = on ? 64 : 12; }
  $("[data-new]", form).textContent = on ? "New passphrase (at least 8 characters)" : "New PIN (6 to 12 digits)";
  form.elements.new.focus();
}

function showSetup() {
  locked = true;
  document.body.dataset.locked = "";
  setupEl.hidden = false;
  setupForm.dataset.step = "pin";
  setupForm.innerHTML = `<img src="icon-192.png" alt="" width="64" height="64">
    <h2>Protect your tasks</h2>
    <p>Choose a PIN. Daily asks for it each time it opens, and uses it to encrypt your tasks on this device.</p>
    ${newSecretFields}
    <p class="err" role="alert"></p>
    <button class="primary" type="submit">Continue</button>
    <button class="link" type="button" data-go="pick">Restore from a backup instead</button>`;
  setupForm.elements.new.focus();
}
// After the PIN exists (new or restored): offer biometric unlock where the device has it, then open the app.
async function afterSecretSet(message) {
  await bioReady;
  if (!bioAvailable) return finishSetup(message);
  setupEl.hidden = false;
  setupForm.dataset.step = "bio";
  setupForm.innerHTML = `<img src="icon-192.png" alt="" width="64" height="64">
    <h2>Unlock with ${bioName}?</h2>
    <p>Use ${bioName} instead of typing your PIN each time. Your PIN keeps working.</p>
    <p class="err" role="alert"></p>
    <button class="primary" type="button" data-go="bio-on">Turn on ${bioName}</button>
    <button class="link" type="button" data-go="skip">Not now</button>`;
  setupForm.dataset.message = message || "";
}
function finishSetup(message) {
  locked = false;
  delete document.body.dataset.locked;
  setupEl.hidden = true;
  setupForm.innerHTML = "";
  rollover();
  render();
  showToast(message || "Daily is set up and locked with your PIN.", false);
}
setupForm.addEventListener("change", onStrongToggle);
setupForm.addEventListener("submit", async e => {
  e.preventDefault();
  if (setupForm.dataset.step !== "pin") return;
  const btn = $(".primary", setupForm), got = readNewSecret(setupForm);
  if (got.error) { $(".err", setupForm).textContent = got.error; setupForm.elements[got.field].focus(); return; }
  btn.disabled = true; btn.textContent = "Setting up…";
  dekRaw = rnd(32); cryptoKey = await importDek(dekRaw); lockMeta = {};
  const code = genCode();
  lockMeta = { rec: await makeRec(code) };
  await setSecret(got.secret, got.strong);       // writes the tasks encrypted and removes any older copy
  pinDialog("code", { code, onDone: () => afterSecretSet() });
});
setupForm.addEventListener("click", async e => {
  const go = e.target.closest("[data-go]"); if (!go) return;
  if (go.dataset.go === "pick") return $("#backupFile").click();
  if (go.dataset.go === "skip") return finishSetup(setupForm.dataset.message);
  if (go.dataset.go === "bio-on") {
    go.disabled = true;
    try { await bioEnable(); finishSetup(`${bioName} unlock is on. Your PIN still works.`); }
    catch (ex) {
      go.disabled = false;
      $(".err", setupForm).textContent = ex && ex.name === "NotAllowedError" ? "Cancelled. You can turn it on later from the padlock."
        : `This browser or device can't use ${bioName} to unlock Daily.`;
    }
  }
});

// ---------- forgotten PIN ----------
$("#forgot").addEventListener("click", () => pinDialog("forgot"));
function eraseEverything() {
  if (!confirm("Erase all tasks on this device and start again?\n\nWithout your PIN or recovery code they cannot be recovered. This cannot be undone.")) return;
  for (const k of [LOCK_KEY, KEY, FAILS_KEY]) localStorage.removeItem(k);
  location.reload();
}
// Gives an already-unlocked app a (new) recovery code and shows it once.
async function issueRecoveryCode() {
  const code = genCode();
  await saveChain;
  lockMeta = { ...lockMeta, rec: await makeRec(code) };
  await writeEncrypted(JSON.stringify(state));
  pinDialog("code", { code });
}

// ---------- lock dialog: menu, change, recovery, backup ----------
let dlgExtra = {};
function pinDialog(mode, extra = {}) {
  const meta = lockMeta || readBlob() || {}, pass = meta.kind === "pass", secret = pass ? "passphrase" : "PIN";
  const field = (name, label, text) => `<label>${label}<input name="${name}" type="password" autocomplete="off" ${text ? `inputmode="text" maxlength="64"` : `inputmode="numeric" maxlength="12"`}></label>`;
  const openField = (name, label, type) => `<label>${label}<input name="${name}" class="plain" type="${type}" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="80"></label>`;
  const actions = (label, cancel = "Cancel") => `<p class="err" role="alert"></p>
    <div class="actions">${cancel ? `<button type="button" data-go="close">${cancel}</button>` : ""}<button class="primary" type="submit">${label}</button></div>`;
  const views = {
    menu: () => `<h2>Lock and backup</h2>
      <p>Daily locks when you close it, and after 2 minutes in the background.</p>
      <div class="menu">
        <button type="button" data-go="lock">Lock now</button>
        ${meta.bio ? `<button type="button" data-go="bio-off">Turn off ${bioName} unlock</button>`
          : bioAvailable ? `<button type="button" data-go="bio-on">Unlock with ${bioName}</button>` : ""}
        <button type="button" data-go="change">Change ${secret}</button>
        <button type="button" data-go="newcode">New recovery code</button>
        <button type="button" data-go="backup">Back up to a file</button>
        <button type="button" data-go="pick">Restore from a backup</button>
      </div>
      <p class="err" role="alert"></p>
      <div class="actions"><button type="button" data-go="close">Close</button></div>`,
    change: () => `<h2>Change ${secret}</h2>${field("cur", `Current ${secret}`, pass)}${newSecretFields}${actions("Save")}`,
    reset: () => `<h2>Set a new PIN</h2><p>You are in with your recovery code. Choose a new PIN now. The recovery code stays valid.</p>${newSecretFields}${actions("Save", "Later")}`,
    newcode: () => `<h2>New recovery code</h2><p>This replaces your current recovery code, which will stop working.</p>${field("cur", `Current ${secret}`, pass)}${actions("Create")}`,
    forgot: () => `<h2>Forgot your ${secret}?</h2><p>Enter the recovery code you saved when you set up Daily.</p>${openField("code", "Recovery code", "text")}${actions("Unlock")}
      <button type="button" class="link" data-go="erase">I don't have my recovery code</button>`,
    restore: () => `<h2>Open backup</h2><p>Enter the PIN, passphrase or recovery code that was in use when this backup was made.</p>${openField("secret", "PIN, passphrase or recovery code", "password")}${actions("Restore")}`,
    code: () => `<h2>Save your recovery code</h2>
      <p>If you forget your ${secret}, this code is the only way back in. Write it down or keep it somewhere safe. It will not be shown again.</p>
      <output class="code">${extra.code}</output>
      <div class="pairbtn"><button type="button" data-go="copy">Copy</button><button type="button" data-go="savecode">Save as file</button></div>
      <label class="check"><input type="checkbox" name="saved">I have saved my recovery code</label>${actions("Done", "")}`,
  };
  dlgExtra = extra;
  dlgForm.dataset.mode = mode;
  dlgForm.innerHTML = views[mode]();
  if (!dlg.open) dlg.showModal();
  const first = $("input:not([type=checkbox])", dlgForm); if (first) first.focus();
}
// The recovery code screen can only be left by confirming the code was saved.
dlg.addEventListener("cancel", e => { if (dlgForm.dataset.mode === "code") e.preventDefault(); });

$("#lockBtn").addEventListener("click", () => pinDialog("menu"));
dlgForm.addEventListener("change", onStrongToggle);

dlgForm.addEventListener("click", async e => {
  const go = e.target.closest("[data-go]"); if (!go) return;
  const to = go.dataset.go, err = $(".err", dlgForm);
  if (to === "close") dlg.close();
  else if (to === "lock") lockNow();
  else if (to === "erase") eraseEverything();
  else if (to === "pick") { dlg.close(); $("#backupFile").click(); }
  else if (to === "copy") {
    try { await navigator.clipboard.writeText(dlgExtra.code); go.textContent = "Copied"; }
    catch { err.textContent = "Could not copy. Select the code and copy it by hand."; }
  }
  else if (to === "savecode") download("daily-recovery-code.txt",
    `Daily recovery code\n\n${dlgExtra.code}\n\nKeep this somewhere safe. Together with your device or a backup file, it opens your tasks.\n`, "text/plain");
  else if (to === "backup") {
    download(`daily-backup-${dayKey()}.json`, await makeBackup(), "application/json");
    dlg.close();
    showToast("Backup saved. It opens with your PIN or recovery code.", false);
  }
  else if (to === "bio-on" || to === "bio-off") {
    err.textContent = "";
    go.disabled = true;
    try {
      if (to === "bio-on") await bioEnable(); else await bioDisable();
      dlg.close();
      showToast(to === "bio-on" ? `${bioName} unlock is on. Your PIN still works.` : `${bioName} unlock is off.`, false);
    } catch (ex) {
      go.disabled = false;
      err.textContent = ex && ex.name === "NotAllowedError" ? "Cancelled. Nothing was changed."
        : `This browser or device can't use ${bioName} to unlock Daily. Your PIN still works.`;
    }
  }
  else pinDialog(to);
});

dlgForm.addEventListener("submit", async e => {
  e.preventDefault();
  const mode = dlgForm.dataset.mode, v = n => (dlgForm.elements[n] ? dlgForm.elements[n].value : "");
  const btn = $(".primary", dlgForm), label = btn.textContent;
  const fail = (msg, name) => { $(".err", dlgForm).textContent = msg; btn.disabled = false; btn.textContent = label; if (dlgForm.elements[name]) dlgForm.elements[name].focus(); };
  const busy = () => { btn.disabled = true; btn.textContent = "Working…"; };
  const secretName = (lockMeta || readBlob() || {}).kind === "pass" ? "passphrase" : "PIN";

  if (mode === "code") {
    if (!dlgForm.elements.saved.checked) return fail("Tick the box once you have saved the code.", "saved");
    const done = dlgExtra.onDone;
    dlg.close();
    if (done) done();
    return;
  }
  if (mode === "forgot") {
    busy();
    const opened = await openWithRecovery(v("code"));
    if (!opened) return fail("That recovery code does not match.", "code");
    dlg.close();
    enter(opened);
    return pinDialog("reset");
  }
  if (mode === "restore") {
    busy();
    const got = await openBackup(dlgExtra.backup, v("secret"));
    if (!got) return fail("That does not open this backup.", "secret");
    dlg.close();
    return applyBackup(got);
  }
  if (mode === "newcode") {
    busy();
    await saveChain;
    if (!(await openBlob(v("cur")))) return fail(`Current ${secretName} is wrong.`, "cur");
    return issueRecoveryCode();
  }
  // change (needs the current secret) or reset (arrived with the recovery code)
  const got = readNewSecret(dlgForm);
  if (got.error) return fail(got.error, got.field);
  busy();
  await saveChain;
  if (mode === "change" && !(await openBlob(v("cur")))) return fail(`Current ${secretName} is wrong.`, "cur");
  await setSecret(got.secret, got.strong);
  dlg.close();
  render();
  showToast(got.strong ? "Passphrase set." : "PIN changed.", false);
});

// ---------- reminders ----------
// A reminder is { id, text, kind: "at", time, lead } or { id, text, kind: "every", every, start, end }
// (all times in minutes after midnight). Each occurrence in a day is a "slot"; ticks count slots done today.
// Reminders are kept outside the PIN encryption, because the notification's Done and Snooze buttons
// have to work while Daily is locked. Notifications are delivered by the push server in server/, which
// only ever receives the text encrypted with a key that stays on this device (DailyVault in config.js).
const REM_KEY = "daily.reminders";
const API = self.DAILY_API || "";
const LEADS = [[0, "At the time"], [5, "5 minutes before"], [15, "15 minutes before"], [30, "30 minutes before"]];
const hm = t => { const [h, m] = t.split(":"); return +h * 60 + +m; };
const toHM = m => `${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
const clock = m => fmtTime(toHM(m));
const span = m => m % 60 === 0 ? `${m / 60} h` : `${m} min`;
const randId = n => { let s = ""; for (const b of crypto.getRandomValues(new Uint8Array(n))) s += (b % 36).toString(36); return s; };
const remSlots = r => {
  if (r.kind === "at") return [r.time];
  const out = [];
  for (let m = r.start; m <= r.end && out.length < 100; m += r.every) out.push(m);
  return out;
};

const emptyRem = () => ({ list: [], ticks: { day: dayKey(), counts: {} }, device: null, sub: null, dirty: false, synced: true });
async function loadRem() {
  const r = await DailyVault.unseal(localStorage.getItem(REM_KEY));
  return r && Array.isArray(r.list) ? r : emptyRem();
}
let rem = emptyRem(), remVer = 0, wantTab = new URLSearchParams(location.search).get("tab") === "reminders" ? "reminders" : null;
// Stored under the device key, like tasks without a PIN. Writes are queued so they land in order.
let remChain = Promise.resolve();
function saveRem() {
  if (booting) return;
  const json = JSON.stringify(rem);
  remChain = remChain.then(() => writeDevice(REM_KEY, json)).catch(() => {});
}
const remToday = () => { if (rem.ticks.day !== dayKey()) { rem.ticks = { day: dayKey(), counts: {} }; saveRem(); } return rem.ticks.counts; };
function remCommit() { rem.dirty = true; remVer++; saveRem(); render(); syncSoon(); }

function remTick(item, by) {
  const counts = remToday(), max = remSlots(item).length, n = counts[item.id] || 0;
  counts[item.id] = max === 1 && by > 0 && n ? 0 : Math.max(0, Math.min(max, n + by));   // a single-slot reminder toggles
  remCommit();
  if (counts[item.id] > n) { const c = $(`.row[data-id="${item.id}"] .chk`); if (c) c.classList.add("pop"); }
}

const pushCapable = () => !!API && "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
const pushOn = () => pushCapable() && !!rem.sub && Notification.permission === "granted";

function renderReminders() {
  const col = $('.col[data-list="reminders"]'), counts = remToday(), now = hm(nowHM());
  const items = [...rem.list].sort((a, b) => remSlots(a)[0] - remSlots(b)[0]);
  let total = 0, done = 0;
  $(".list", col).innerHTML = items.map(r => {
    const slots = remSlots(r), n = Math.min(counts[r.id] || 0, slots.length), all = n >= slots.length;
    total += slots.length; done += n;
    const upcoming = slots.slice(n).find(m => m >= now);
    const sub = r.kind === "at"
      ? `${clock(r.time)} · ${r.lead ? `${r.lead} min before` : "at the time"}`
      : `Every ${span(r.every)} · ${clock(r.start)} to ${clock(r.end)}${all ? "" : upcoming !== undefined ? ` · next ${clock(upcoming)}` : " · no more today"}`;
    return `<li class="row rem${all ? " done" : ""}" data-id="${r.id}">
      <button class="chk" type="button" role="checkbox" aria-checked="${all}" aria-label="Done"></button>
      <span class="txt" tabindex="0" title="Click to change"><b>${esc(r.text)}</b><small>${sub}</small></span>
      ${slots.length > 1 ? `<span class="prog">${n}/${slots.length}</span>${n ? `<button class="undo-tick" type="button" aria-label="Undo one" title="Undo one">−</button>` : ""}` : ""}
      <button class="del" type="button" aria-label="Delete" title="Delete">${ICON.x}</button>
    </li>`;
  }).join("") || `<li class="empty"><b>Daily reminders</b>Get nudged at a set time, like medicine at 9 PM,<br>or through the day, like water every 3 hours.</li>`;

  const count = $(".count", col), left = total - done;
  count.textContent = !total ? "" : left ? `${done} of ${total} done` : `All ${total} done`;
  count.classList.toggle("all", !!total && !left);
  col.classList.toggle("is-empty", !total);
  $(".meter i", col).style.width = total ? `${(done / total) * 100}%` : "0";
  $('.tabs [data-tab="reminders"] .badge').textContent = left || "";

  // Notification status, shown under the list once there is something to be reminded of.
  const notice = $(".notice", col), ios = /iPhone|iPad/.test(ua), installed = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
  const btn = (act, label) => `<button type="button" data-rem="${act}">${label}</button>`;
  let html = "";
  if (!rem.list.length && !rem.sub) html = "";
  else if (!pushCapable()) html = ios && !installed
    ? "To get notifications on iPhone, add Daily to your Home Screen (Share, then Add to Home Screen) and open it from there."
    : "Notifications aren't available in this browser. Reminders still show in this list.";
  else if (Notification.permission === "denied") html = "Notifications are blocked for Daily. Allow them in your browser's site settings, then reopen Daily.";
  else if (pushOn()) html = `<span>${rem.synced ? "Notifications are on." : "Notifications are on, but the last change has not reached the server yet. It will retry."}</span>${btn("test", "Send test")}${btn("off", "Turn off")}`;
  else html = `<span>Get notified even when Daily is closed.</span>${btn("on", "Turn on notifications")}`;
  notice.hidden = !html;
  notice.innerHTML = html;
}

// ----- reminder dialog: add or change -----
const remDlg = $("#remDialog"), remForm = $("#remDialog form");
function remDialog(item) {
  const editing = !!item.id, r = { kind: "at", time: 540, lead: 15, every: 180, start: 480, end: 1320, ...item };
  const hours = r.every % 60 === 0;
  remForm.dataset.id = item.id || "";
  remForm.innerHTML = `<h2>${editing ? "Change reminder" : "New reminder"}</h2>
    <label>Remind me to<input name="text" maxlength="200" value="${esc(r.text || "")}"></label>
    <div class="seg" role="radiogroup" aria-label="How often">
      <label><input type="radio" name="kind" value="at"${r.kind === "at" ? " checked" : ""}><span>At a set time</span></label>
      <label><input type="radio" name="kind" value="every"${r.kind === "every" ? " checked" : ""}><span>Through the day</span></label>
    </div>
    <div class="fields k-at">
      <label>Time<input name="time" type="time" value="${toHM(r.time)}"></label>
      <label>Notify me<select name="lead">${LEADS.map(([v, l]) => `<option value="${v}"${v === r.lead ? " selected" : ""}>${l}</option>`).join("")}</select></label>
    </div>
    <div class="fields k-every">
      <label class="wide">Every<span class="pair"><input name="n" type="number" min="1" max="1440" inputmode="numeric" value="${hours ? r.every / 60 : r.every}">
        <select name="unit" aria-label="Unit"><option value="60"${hours ? " selected" : ""}>hours</option><option value="1"${hours ? "" : " selected"}>minutes</option></select></span></label>
      <label>From<input name="start" type="time" value="${toHM(r.start)}"></label>
      <label>Until<input name="end" type="time" value="${toHM(r.end)}"></label>
    </div>
    <p class="preview"></p>
    <p class="err" role="alert"></p>
    <div class="actions">
      ${editing ? `<button type="button" class="danger" data-go="delete">Delete</button>` : ""}
      <span class="grow"></span>
      <button type="button" data-go="close">Cancel</button><button class="primary" type="submit">${editing ? "Save" : "Add reminder"}</button>
    </div>`;
  remPreview();
  if (!remDlg.open) remDlg.showModal();
  remForm.elements[editing ? "text" : "time"].focus();
}

// Reads the form. Returns { reminder } or { error, field }.
function remRead() {
  const f = remForm.elements, text = f.text.value.trim();
  if (!text) return { error: "Say what to remind you of.", field: "text" };
  if (f.kind.value === "at") {
    if (!f.time.value) return { error: "Pick a time.", field: "time" };
    return { reminder: { text, kind: "at", time: hm(f.time.value), lead: +f.lead.value } };
  }
  const every = Math.round(+f.n.value * +f.unit.value);
  if (!(every >= 15)) return { error: "The shortest interval is 15 minutes.", field: "n" };
  if (every > 1440) return { error: "The longest interval is 24 hours.", field: "n" };
  if (!f.start.value || !f.end.value) return { error: "Pick the hours it should run between.", field: "start" };
  const start = hm(f.start.value), end = hm(f.end.value);
  if (start > end) return { error: "\"Until\" must be later than \"From\".", field: "end" };
  return { reminder: { text, kind: "every", every, start, end } };
}

function remPreview() {
  remForm.dataset.kind = remForm.elements.kind.value;
  const { reminder: r } = remRead(), p = $(".preview", remForm);
  if (!r) { p.textContent = ""; return; }
  if (r.kind === "at") { p.textContent = `One notification a day at ${clock(Math.max(0, r.time - r.lead))}.`; return; }
  const s = remSlots(r);
  p.textContent = `${s.length} a day: ${s.slice(0, 6).map(clock).join(", ")}${s.length > 6 ? ` … ${clock(s[s.length - 1])}` : ""}.`;
}
remForm.addEventListener("input", remPreview);
remForm.addEventListener("click", e => {
  const go = e.target.closest("[data-go]"); if (!go) return;
  if (go.dataset.go === "delete") {
    const item = rem.list.find(r => r.id === remForm.dataset.id);
    if (item) { removeItem("reminders", item); remCommit(); showUndo(); }
  }
  remDlg.close();
});
remForm.addEventListener("submit", e => {
  e.preventDefault();
  const { reminder, error, field } = remRead();
  if (error) { $(".err", remForm).textContent = error; remForm.elements[field].focus(); return; }
  const id = remForm.dataset.id, first = !rem.list.length;
  if (id) {
    const i = rem.list.findIndex(r => r.id === id);
    if (i >= 0) rem.list[i] = { id, ...reminder };
    const counts = remToday();
    if (counts[id]) counts[id] = Math.min(counts[id], remSlots(reminder).length);
  } else {
    if (rem.list.length >= 50) { $(".err", remForm).textContent = "50 reminders is the limit. Delete one first."; return; }
    rem.list.push({ id: randId(12), ...reminder });
    const add = $('.col[data-list="reminders"] .add'); add.reset();
  }
  remDlg.close();
  remCommit();
  // First reminder: ask for notification permission now, while this click still counts as the user's request.
  if (first && pushCapable() && !rem.sub && Notification.permission !== "denied") enablePush();
});

// ----- notifications: subscribe, sync, test -----
const unb64url = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const tzName = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch { return "UTC"; } };
const isEditing = () => !!(document.activeElement && document.activeElement.matches("[contenteditable], .time-edit"));
const deviceCall = (method, path = "", body) => fetch(`${API}/d/${rem.device.id}${path}`, {
  method, headers: { "content-type": "application/json", authorization: `Bearer ${rem.device.secret}` }, ...(body && { body: JSON.stringify(body) }) });

let syncTimer, syncing = false;
const syncSoon = () => { clearTimeout(syncTimer); syncTimer = setTimeout(remSync, 500); };
// Sends the reminder list (and today's ticks, if they changed here) and takes back the server's ticks,
// which include any made with a notification's Done button.
async function remSync() {
  if (!pushOn() || !rem.device) return;
  if (syncing) return syncSoon();
  syncing = true;
  const ver = remVer, sendTicks = rem.dirty;
  remToday();
  try {
    // Encrypt each reminder's text for the server. The ciphertext is kept so an unchanged reminder is not re-encrypted.
    const keyId = await DailyVault.keyId();
    for (const r of rem.list) {
      if (r.enc && r.encFor === r.text && r.encKey === keyId) continue;
      r.enc = await DailyVault.encrypt(r.text); r.encFor = r.text; r.encKey = keyId;
    }
    const reminders = rem.list.map(({ text, encFor, encKey, ...rest }) => rest);
    const res = await deviceCall("PUT", "", { sub: rem.sub, tz: tzName(), reminders, ...(sendTicks && { ticks: rem.ticks }) });
    if (!res.ok) throw new Error(res.status);
    const j = await res.json();
    if (ver === remVer) {
      if (j.day === dayKey()) rem.ticks = { day: j.day, counts: j.ticks || {} };
      rem.dirty = false;
    }
    rem.synced = true;
  } catch { rem.synced = false; }
  syncing = false;
  saveRem();
  if (!isEditing()) render();
  if (ver !== remVer) syncSoon();
}

async function subscribe() {
  const reg = await navigator.serviceWorker.ready;
  const { key } = await (await fetch(`${API}/vapid`)).json();
  const opts = { userVisibleOnly: true, applicationServerKey: unb64url(key) };
  try { return await reg.pushManager.subscribe(opts); }
  catch {
    // An older subscription made with a different server key blocks a new one: drop it and retry once.
    const old = await reg.pushManager.getSubscription();
    if (old) await old.unsubscribe();
    return reg.pushManager.subscribe(opts);
  }
}

async function enablePush() {
  if (!pushCapable()) return;
  if ((await Notification.requestPermission()) !== "granted") return render();
  try {
    rem.sub = (await subscribe()).toJSON();
    rem.device = rem.device || { id: randId(24), secret: randId(40) };
    rem.dirty = true; remVer++;
    saveRem();
    await remSync();
    showToast(rem.synced ? "Notifications are on." : "Notifications are on, but the server could not be reached yet.", false);
  } catch {
    showToast("Could not turn on notifications. Check your connection and try again.", false);
  }
  render();
}

async function disablePush() {
  try { if (rem.device) await deviceCall("DELETE"); } catch {}
  try { const s = await (await navigator.serviceWorker.ready).pushManager.getSubscription(); if (s) await s.unsubscribe(); } catch {}
  rem.sub = null; rem.device = null; rem.synced = true;
  saveRem(); render();
  showToast("Notifications are off. Reminders stay in this list.", false);
}

async function testPush() {
  await remSync();
  let ok = false;
  try { ok = (await deviceCall("POST", "/test", {})).ok; } catch {}
  showToast(ok ? "Test sent. It should arrive within a few seconds." : "The test could not be sent. Check your connection.", false);
}

// The browser can replace or drop a subscription on its own; keep the server's copy current.
async function checkSubscription() {
  if (!pushCapable() || !rem.sub || Notification.permission !== "granted") return;
  try {
    const reg = await navigator.serviceWorker.ready;
    const s = (await reg.pushManager.getSubscription()) || (await subscribe());
    if (s.endpoint !== rem.sub.endpoint) { rem.sub = s.toJSON(); rem.dirty = true; remVer++; saveRem(); }
  } catch {}
  remSync();
}

if ("serviceWorker" in navigator) navigator.serviceWorker.addEventListener("message", e => {
  const type = e.data && e.data.type;
  if (type === "reminders-changed") remSync();
  if (type === "open-reminders") { wantTab = "reminders"; if (!isEditing()) render(); remSync(); }
});
addEventListener("online", remSync);

// ---------- day change, minute change, auto-lock, other tabs ----------
function tick() {
  if (locked) return;
  const editing = document.activeElement && document.activeElement.matches("[contenteditable], .time-edit");
  const rolled = rollover();
  if ((rolled || nowHM() !== lastMinute) && !editing) render();
}
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (cryptoKey && hiddenAt && Date.now() - hiddenAt >= AUTOLOCK_MS) lockNow(); else tick();
  remSync();   // pick up ticks made from notifications while Daily was in the background
});
setInterval(tick, 20000);
addEventListener("storage", async e => {
  if (e.key === KEY && !cryptoKey && !locked && !booting && e.newValue) { state = await loadTasks(); render(); }
  if (e.key !== LOCK_KEY) return;
  // Another tab saved with the same PIN: take its data. Anything else (PIN set, changed, removed): start over.
  if (cryptoKey && e.newValue) {
    try {
      const blob = JSON.parse(e.newValue);
      if (blob.salt === lockMeta.salt) {
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(blob.iv) }, cryptoKey, unb64(blob.data));
        state = normalize(JSON.parse(dec.decode(plain)));
        lockMeta = metaOf(blob);   // pick up biometric unlock turned on or off in the other tab
        return render();
      }
    } catch {}
  }
  location.reload();
});

// ---------- start ----------
(async () => {
  const rawTasks = localStorage.getItem(KEY), rawRem = localStorage.getItem(REM_KEY);
  rem = await loadRem();
  if (!canLock) { state = await loadTasks(); booting = false; rollover(); render(); }   // no encryption available here (e.g. opened as a file)
  else if (hasLock()) { booting = false; showLockScreen(); }
  else { state = await loadTasks(); booting = false; showSetup(); }                      // new here, or tasks from before the lock was required
  // Data written by an older version as readable text is re-saved encrypted straight away.
  if (rawTasks && !rawTasks.startsWith("enc:") && !locked) save();
  if (rawRem && !rawRem.startsWith("enc:")) saveRem();
  checkSubscription();
})();

if ("serviceWorker" in navigator && location.protocol.startsWith("http")) navigator.serviceWorker.register("sw.js").catch(() => {});
