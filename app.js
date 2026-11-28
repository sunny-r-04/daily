// Daily: two lists.
//   Fixed = daily routine, optional time, ticks reset every day.
//   To Do = one-off tasks; finished ones are cleared the next day, unfinished ones carry over.
// Data lives in localStorage on this device.

const KEY = "daily.v1";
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
function rowHtml(list, it, isNext) {
  const done = isDone(list, it);
  const chk = `<button class="chk" type="button" role="checkbox" aria-checked="${done}" aria-label="Done"></button>`;
  const time = list !== "fixed" ? ""
    : it.time ? `<button class="time" type="button" aria-label="Time ${fmtTime(it.time)}, change">${fmtTime(it.time)}</button>`
    : `<button class="time unset" type="button" aria-label="Set a time" title="Set a time">${ICON.clock}</button>`;
  return `<li class="row${done ? " done" : ""}${isNext ? " next" : ""}" data-id="${it.id}">
    ${time}${list === "fixed" ? `<span class="rail">${chk}</span>` : chk}
    <span class="txt" tabindex="0" title="Click to edit">${esc(it.text)}</span>
    <button class="del" type="button" aria-label="Delete" title="Delete">${ICON.x}</button>
  </li>`;
}

let lastMinute = "";
function render() {
  // Remember which control had focus so keyboard users keep their place.
  const a = document.activeElement, row = a && a.closest && a.closest(".row");
  const keep = row && { id: row.dataset.id, cls: ["chk", "del", "txt", "time"].find(c => a.classList.contains(c)) };

  lastMinute = nowHM();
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

    const count = $(".count", col);
    count.textContent = !items.length ? "" : left ? `${done.length} of ${items.length} done` : `All ${items.length} done`;
    count.classList.toggle("all", !!items.length && !left);
    col.classList.toggle("is-empty", !items.length);
    $(".meter i", col).style.width = items.length ? `${(done.length / items.length) * 100}%` : "0";
    $(`.tabs [data-tab="${list}"] .badge`).textContent = left || "";

    const ul = $(".list", col);
    if (list === "fixed") {
      // The next thing coming up today gets a highlight.
      const next = items.find(i => i.time && !isDone(list, i) && i.time >= lastMinute);
      ul.innerHTML = items.map(i => rowHtml(list, i, i === next)).join("")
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
  for (const b of document.querySelectorAll(".tabs button"))
    b.setAttribute("aria-current", b.dataset.tab === state.tab);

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

// ---------- undo toast (covers every delete made while it is showing) ----------
let undoStack = [], toastTimer;
function removeItem(list, item) {
  const index = state[list].indexOf(item);
  state[list].splice(index, 1);
  undoStack.push({ list, item, index });
}
function showUndo() {
  const t = $("#toast"), n = undoStack.length;
  $("span", t).textContent = n === 1 ? `Deleted "${undoStack[0].item.text}"` : `Deleted ${n} tasks`;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; undoStack = []; }, 6000);
}
$("#toast button").addEventListener("click", () => {
  while (undoStack.length) {
    const u = undoStack.pop();
    state[u.list].splice(Math.min(u.index, state[u.list].length), 0, u.item);
  }
  clearTimeout(toastTimer);
  $("#toast").hidden = true;
  commit();
});

// ---------- editing ----------
const ctx = el => {
  const row = el.closest(".row"), list = el.closest(".col").dataset.list;
  return { list, item: row && state[list].find(i => i.id === row.dataset.id) };
};

function editText(el) {
  el.contentEditable = "true";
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

// ---------- events ----------
const main = $("main");

main.addEventListener("submit", e => {
  e.preventDefault();
  const form = e.target, list = form.closest(".col").dataset.list;
  let text = form.elements.text.value.trim();
  if (!text) { form.elements.text.focus(); return; }
  if (list === "fixed") {
    let time = form.elements.time.value;
    if (!time) ({ text, time } = parseLeadingTime(text));
    state.fixed.push({ id: newId(), text, time, doneOn: null });
    form.elements.time.hidden = true; $(".clock", form).hidden = false;
  } else {
    state.todo.push({ id: newId(), text, done: false });
  }
  form.reset();
  commit();
  form.elements.text.focus();
});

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
    if (matchMedia("(hover: none)").matches) try { input.showPicker(); } catch {}
    return;
  }
  if (!t.closest(".row")) return;
  const { list, item } = ctx(t);
  if (!item) return;

  if (t.closest(".chk")) {
    if (list === "fixed") item.doneOn = isDone(list, item) ? null : dayKey();
    else item.done = !item.done;
    commit();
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
    if (e.key === "Enter" || e.key === "F2") { e.preventDefault(); editText(t); }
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
  if (!t.isConnected) return;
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

// ---------- day change, minute change, other tabs, offline ----------
function tick() {
  const editing = document.activeElement && document.activeElement.matches("[contenteditable], .time-edit");
  const rolled = rollover();
  if ((rolled || nowHM() !== lastMinute) && !editing) render();
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
setInterval(tick, 20000);
addEventListener("storage", e => { if (e.key === KEY) { state = load(); render(); } });

rollover();
render();

if ("serviceWorker" in navigator && location.protocol.startsWith("http")) navigator.serviceWorker.register("sw.js");
