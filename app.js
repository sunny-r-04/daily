// Daily: two lists.
//   Fixed = daily routine, optional time, ticks reset every day.
//   To Do = one-off tasks; finished ones are cleared the next day, unfinished ones carry over.
// Data lives in localStorage on this device.

const KEY = "daily.v1";
const $ = (s, r = document) => r.querySelector(s);
const pad = n => String(n).padStart(2, "0");
const dayKey = (d = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const newId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const esc = s => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// ---------- state ----------
// Layouts: A = classic tabs, B = side by side, C = day timeline.
const LAYOUTS = ["A", "B", "C"];
function load() {
  let s = null;
  try { s = JSON.parse(localStorage.getItem(KEY)); } catch {}
  if (!s || !Array.isArray(s.fixed) || !Array.isArray(s.todo))
    s = { fixed: [], todo: [], day: dayKey(), tab: "fixed", showDone: true };
  if (!LAYOUTS.includes(s.layout)) s.layout = "A";
  return s;
}
let state = load();
const save = () => localStorage.setItem(KEY, JSON.stringify(state));

// A fixed task is done only if it was ticked today, so it resets by itself at midnight.
const isDone = (list, it) => list === "fixed" ? it.doneOn === dayKey() : !!it.done;

// New day: drop the To Dos that were finished on a previous day.
function rollover() {
  const today = dayKey();
  if (state.day === today) return false;
  state.todo = state.todo.filter(i => !i.done);
  state.day = today;
  save();
  return true;
}

function fixedSorted() {
  const k = i => i.time || "99:99";
  return [...state.fixed].sort((a, b) => k(a) < k(b) ? -1 : k(a) > k(b) ? 1 : 0);
}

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
function rowHtml(list, it) {
  const done = isDone(list, it);
  const chk = `<button class="chk" type="button" role="checkbox" aria-checked="${done}" aria-label="Done"></button>`;
  return `<li class="row${done ? " done" : ""}" data-id="${it.id}">
    ${list === "fixed"
      ? `<input class="time${it.time ? "" : " unset"}" type="time" value="${it.time || ""}" aria-label="Time"><span class="rail">${chk}</span>`
      : chk}
    <span class="txt">${esc(it.text)}</span>
    <button class="del" type="button" aria-label="Delete">×</button>
  </li>`;
}

function render() {
  document.body.dataset.tab = state.tab;
  document.body.dataset.layout = state.layout;
  for (const b of document.querySelectorAll(".layouts button"))
    b.setAttribute("aria-pressed", b.dataset.layout === state.layout);
  $("#date").textContent = new Date().toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric" });

  for (const list of ["fixed", "todo"]) {
    const col = $(`.col[data-list="${list}"]`);
    const items = list === "fixed" ? fixedSorted() : state.todo;
    const done = items.filter(i => isDone(list, i));
    const left = items.length - done.length;

    $(".count", col).textContent = items.length ? `${done.length}/${items.length}` : "";
    $(".meter i", col).style.width = items.length ? `${(done.length / items.length) * 100}%` : "0";
    $(`.tabs [data-tab="${list}"] .badge`).textContent = left || "";

    const ul = $(".list", col);
    if (list === "fixed") {
      ul.innerHTML = items.map(i => rowHtml(list, i)).join("")
        || `<li class="empty">Add the things you do every day.</li>`;
    } else {
      const open = items.filter(i => !i.done);
      ul.innerHTML = open.map(i => rowHtml(list, i)).join("")
        || `<li class="empty">${done.length ? "All done." : "Nothing to do. Add a task above."}</li>`;
      const toggle = $(".done-toggle", col);
      toggle.hidden = !done.length;
      toggle.textContent = `${state.showDone ? "▾" : "▸"} Completed ${done.length}`;
      toggle.setAttribute("aria-expanded", state.showDone);
      $(".done-list", col).innerHTML = state.showDone ? done.map(i => rowHtml(list, i)).join("") : "";
    }
  }
  for (const b of document.querySelectorAll(".tabs button"))
    b.setAttribute("aria-current", b.dataset.tab === state.tab);
}

const commit = () => { save(); render(); };

// ---------- undo toast ----------
let undo = null, toastTimer;
function showUndo(list, item, index) {
  undo = { list, item, index };
  const t = $("#toast");
  $("span", t).textContent = `Deleted "${item.text}"`;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; undo = null; }, 5000);
}
$("#toast button").addEventListener("click", () => {
  if (undo) { state[undo.list].splice(undo.index, 0, undo.item); commit(); }
  undo = null; $("#toast").hidden = true;
});

// ---------- events ----------
const ctx = el => {
  const row = el.closest(".row"), list = el.closest(".col").dataset.list;
  return { list, item: row && state[list].find(i => i.id === row.dataset.id) };
};

$("main").addEventListener("submit", e => {
  e.preventDefault();
  const form = e.target, list = form.closest(".col").dataset.list;
  let text = form.elements.text.value.trim();
  if (!text) return;
  if (list === "fixed") {
    let time = form.elements.time.value;
    if (!time) ({ text, time } = parseLeadingTime(text));
    state.fixed.push({ id: newId(), text, time, doneOn: null });
  } else {
    state.todo.push({ id: newId(), text, done: false });
  }
  form.reset();
  commit();
  form.elements.text.focus();
});

$("main").addEventListener("click", e => {
  const t = e.target;
  if (t.closest(".done-toggle")) { state.showDone = !state.showDone; return commit(); }
  if (!t.closest(".row")) return;
  const { list, item } = ctx(t);
  if (!item) return;

  if (t.closest(".chk")) {
    if (list === "fixed") item.doneOn = isDone(list, item) ? null : dayKey();
    else item.done = !item.done;
    commit();
  } else if (t.closest(".del")) {
    const index = state[list].indexOf(item);
    state[list].splice(index, 1);
    commit();
    showUndo(list, item, index);
  } else if (t.classList.contains("txt") && !t.isContentEditable) {
    t.contentEditable = "true";
    t.focus();
  }
});

// Time of a fixed task
$("main").addEventListener("change", e => {
  if (!e.target.classList.contains("time")) return;
  const { item } = ctx(e.target);
  if (item) { item.time = e.target.value; commit(); }
});

// Inline text editing: Enter saves, Escape cancels, emptying the text keeps the old one.
let cancelEdit = false;
$("main").addEventListener("keydown", e => {
  if (!e.target.isContentEditable) return;
  if (e.key === "Enter") { e.preventDefault(); e.target.blur(); }
  if (e.key === "Escape") { cancelEdit = true; e.target.blur(); }
});
$("main").addEventListener("focusout", e => {
  if (!e.target.isContentEditable) return;
  const { item } = ctx(e.target);
  const text = e.target.textContent.replace(/\s+/g, " ").trim();
  if (item && text && !cancelEdit) item.text = text;
  cancelEdit = false;
  commit();
});

$(".tabs").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b) { state.tab = b.dataset.tab; commit(); }
});

$(".layouts").addEventListener("click", e => {
  const b = e.target.closest("button");
  if (b) { state.layout = b.dataset.layout; commit(); }
});

// ---------- day change, other tabs, offline ----------
const tick = () => { if (rollover() || $("#date").dataset.day !== dayKey()) { $("#date").dataset.day = dayKey(); render(); } };
document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
setInterval(tick, 60000);
addEventListener("storage", e => { if (e.key === KEY) { state = load(); render(); } });

rollover();
$("#date").dataset.day = dayKey();
render();

if ("serviceWorker" in navigator && location.protocol.startsWith("http")) navigator.serviceWorker.register("sw.js");
