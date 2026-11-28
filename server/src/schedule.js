// Pure scheduling rules for reminders. No I/O here, so it can be unit tested with plain Node.
//
// A reminder is one of:
//   { id, enc, kind: "at",    time, lead }          time = minutes after midnight, lead = minutes before
//   { id, enc, kind: "every", every, start, end }   every = interval in minutes, start/end = active hours
// "enc" is the reminder text encrypted on the device with a key that never leaves it. The server stores
// and forwards it but cannot read it.
// A "slot" is one occurrence in a day, numbered from 0. Ticks are a count per reminder per day:
// a count of n means slots 0..n-1 are done, so ticking early always clears the earliest open slot.

export const GRACE = 10;        // a late timer run may still send a slot this many minutes after it was due
export const LEADS = [0, 5, 15, 30];
export const MAX_REMINDERS = 50;
export const MIN_EVERY = 15;
export const SNOOZE_MIN = 10;

// Minutes after midnight at which each slot's notification fires.
export function slots(r) {
  if (r.kind === "at") return [Math.max(0, r.time - (r.lead || 0))];
  const out = [];
  for (let m = r.start; m <= r.end && out.length < 100; m += r.every) out.push(m);
  return out;
}

// The local calendar day and minute of day in an IANA time zone.
export function localNow(tz, date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(date);
  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));
  return { day: `${p.year}-${p.month}-${p.day}`, minute: +p.hour * 60 + +p.minute };
}

export const validTz = tz => { try { new Intl.DateTimeFormat("en", { timeZone: tz }); return typeof tz === "string" && tz.length < 64; } catch { return false; } };

// Per-day state: ticks[rid] = slots done, sent[rid] = slots already notified. Starts empty each local day.
export const dayState = (st, day) => (st && st.day === day ? st : { day, ticks: {}, sent: {} });

const int = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;

// Returns a cleaned list, or null if anything is out of bounds.
export function sanitize(list) {
  if (!Array.isArray(list) || list.length > MAX_REMINDERS) return null;
  const out = [], seen = new Set();
  for (const r of list) {
    if (!r || typeof r.id !== "string" || !/^[a-z0-9]{1,32}$/i.test(r.id) || seen.has(r.id)) return null;
    // ciphertext only: base64url of a 12-byte IV plus AES-GCM output. Plain text is never accepted.
    const enc = r.enc;
    if (typeof enc !== "string" || !/^[A-Za-z0-9_-]{38,700}$/.test(enc) || "text" in r) return null;
    if (r.kind === "at") {
      if (!int(r.time, 0, 1439) || !LEADS.includes(r.lead)) return null;
      out.push({ id: r.id, enc, kind: "at", time: r.time, lead: r.lead });
    } else if (r.kind === "every") {
      if (!int(r.every, MIN_EVERY, 1440) || !int(r.start, 0, 1439) || !int(r.end, 0, 1439) || r.start > r.end) return null;
      out.push({ id: r.id, enc, kind: "every", every: r.every, start: r.start, end: r.end });
    } else return null;
    seen.add(r.id);
  }
  return out;
}

// What to send right now. `now` = { day, minute } in the device's zone, `epochMin` = minutes since 1970 (for snoozes).
// Returns the notifications to send plus the updated day state and snooze list.
export function due(reminders, st, snoozes, now, epochMin) {
  st = dayState(st, now.day);
  st = { day: st.day, ticks: { ...st.ticks }, sent: { ...st.sent } };
  const byId = new Map(reminders.map(r => [r.id, r]));
  const send = [];

  for (const r of reminders) {
    const fire = slots(r), ticked = st.ticks[r.id] || 0, sent = st.sent[r.id] || 0;
    // newest slot that is due, not too old, not already sent and not already ticked
    for (let k = fire.length - 1; k >= Math.max(ticked, sent); k--) {
      const late = now.minute - fire[k];
      if (late < 0) continue;
      if (late <= GRACE) send.push({ r, slot: k });
      st.sent[r.id] = k + 1;      // older open slots are passed over, not sent late
      break;
    }
  }

  const keep = [];
  for (const s of snoozes || []) {
    if (s.at > epochMin) { keep.push(s); continue; }
    const r = byId.get(s.rid);
    const stale = epochMin - s.at > 30 || s.day !== now.day;
    if (r && !stale && (st.ticks[r.id] || 0) <= s.slot) send.push({ r, slot: s.slot, snoozed: true });
  }
  return { send, st, snoozes: keep };
}

// The schedule of a reminder without its (encrypted) text: used to tell a re-timed reminder from a renamed one.
export const timing = r => (r.kind === "at" ? `at|${r.time}|${r.lead}` : `every|${r.every}|${r.start}|${r.end}`);
