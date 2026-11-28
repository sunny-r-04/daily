import test from "node:test";
import assert from "node:assert/strict";
import { due, slots, sanitize, localNow, dayState } from "../src/schedule.js";

const water = { id: "w", enc: "w".repeat(60), kind: "every", every: 180, start: 480, end: 1320 };   // 8:00 to 22:00
const meds = { id: "m", enc: "m".repeat(60), kind: "at", time: 21 * 60, lead: 15 };                    // 21:00, 15 min before
const at = (h, m = 0) => ({ day: "2026-11-28", minute: h * 60 + m });
const run = (list, st, now, snoozes = [], em = 1000) => due(list, st, snoozes, now, em);
const ids = out => out.send.map(s => `${s.r.id}:${s.slot}${s.snoozed ? "z" : ""}`).join(",");

test("slots: interval and timed", () => {
  assert.deepEqual(slots(water), [480, 660, 840, 1020, 1200]);          // 8, 11, 14, 17, 20
  assert.deepEqual(slots(meds), [1245]);                                // 20:45
  assert.deepEqual(slots({ kind: "at", time: 5, lead: 15 }), [0]);      // never before midnight
  assert.deepEqual(slots({ kind: "every", every: 45, start: 540, end: 630 }), [540, 585, 630]);
});

test("nothing before the first slot, sends on the minute, never twice", () => {
  let o = run([water, meds], null, at(7, 59));
  assert.equal(ids(o), "");
  o = run([water, meds], o.st, at(8, 0));
  assert.equal(ids(o), "w:0");
  o = run([water, meds], o.st, at(8, 1));
  assert.equal(ids(o), "");
});

test("lead time: 21:00 with 15 min lead fires at 20:45", () => {
  let o = run([meds], null, at(20, 44));
  assert.equal(ids(o), "");
  o = run([meds], o.st, at(20, 45));
  assert.equal(ids(o), "m:0");
});

test("a late timer run still sends within the grace window, not after", () => {
  assert.equal(ids(run([water], null, at(11, 9))), "w:1");
  const late = run([water], null, at(11, 30));
  assert.equal(ids(late), "");
  assert.equal(late.st.sent.w, 2, "the missed slot is passed over, not sent later");
  assert.equal(ids(run([water], late.st, at(14, 0))), "w:2");
});

test("ticking early skips that occurrence only", () => {
  let st = { day: "2026-11-28", ticks: { m: 1 }, sent: {} };
  assert.equal(ids(run([meds], st, at(20, 45))), "");
  // water: slot 0 sent at 8:00, user ticks twice by 10:30 -> the 11:00 slot is skipped, 14:00 still fires
  st = run([water], null, at(8, 0)).st;
  st.ticks.w = 2;
  assert.equal(ids(run([water], st, at(11, 0))), "");
  assert.equal(ids(run([water], st, at(14, 0))), "w:2");
});

test("a new day starts clean", () => {
  const st = { day: "2026-11-27", ticks: { w: 5, m: 1 }, sent: { w: 5, m: 1 } };
  assert.deepEqual(dayState(st, "2026-11-28"), { day: "2026-11-28", ticks: {}, sent: {} });
  assert.equal(ids(run([water, meds], st, at(8, 0))), "w:0");
});

test("snooze re-sends after its time unless ticked, deleted or stale", () => {
  const sn = [{ rid: "w", slot: 1, day: "2026-11-28", at: 1010 }];
  const st = { day: "2026-11-28", ticks: {}, sent: { w: 2 } };
  let o = run([water], st, at(11, 5), sn, 1009);
  assert.equal(ids(o), ""); assert.equal(o.snoozes.length, 1);
  o = run([water], st, at(11, 10), sn, 1010);
  assert.equal(ids(o), "w:1z"); assert.equal(o.snoozes.length, 0);
  assert.equal(ids(run([water], { ...st, ticks: { w: 2 } }, at(11, 10), sn, 1010)), "", "ticked meanwhile");
  assert.equal(ids(run([], st, at(11, 10), sn, 1010)), "", "reminder deleted");
  assert.equal(ids(run([water], st, at(12, 0), sn, 1060)), "", "too old");
});

const ENC = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";   // stands in for device-encrypted text

test("sanitize accepts only encrypted text and rejects bad input", () => {
  assert.deepEqual(sanitize([{ id: "a1", enc: ENC, kind: "every", every: 45, start: 540, end: 1080, extra: 1 }]),
    [{ id: "a1", enc: ENC, kind: "every", every: 45, start: 540, end: 1080 }]);
  const bad = [
    [{ id: "a", text: "Drink water", kind: "at", time: 600, lead: 0 }],                     // plain text instead of ciphertext
    [{ id: "a", enc: ENC, text: "Drink water", kind: "at", time: 600, lead: 0 }],           // plain text alongside ciphertext
    [{ id: "a", enc: "short", kind: "at", time: 600, lead: 0 }],                            // not ciphertext
    [{ id: "a", enc: ENC + " <b>", kind: "at", time: 600, lead: 0 }],                       // not base64url
    [{ id: "a", enc: "A".repeat(701), kind: "at", time: 600, lead: 0 }],                    // too long
    [{ id: "a", enc: ENC, kind: "every", every: 5, start: 0, end: 100 }],                   // interval too short
    [{ id: "a", enc: ENC, kind: "every", every: 60, start: 900, end: 100 }],                // ends before it starts
    [{ id: "a", enc: ENC, kind: "at", time: 1500, lead: 15 }],                              // time out of range
    [{ id: "a", enc: ENC, kind: "at", time: 600, lead: 7 }],                                // lead not offered
    [{ id: "a b", enc: ENC, kind: "at", time: 600, lead: 0 }],                              // bad id
    [{ id: "a", enc: ENC, kind: "at", time: 600, lead: 0 }, { id: "a", enc: ENC, kind: "at", time: 601, lead: 0 }],
    Array.from({ length: 51 }, (_, i) => ({ id: "r" + i, enc: ENC, kind: "at", time: 600, lead: 0 })),
    "nope",
  ];
  for (const x of bad) assert.equal(sanitize(x), null);
});

test("localNow follows the device time zone, including the date", () => {
  const d = new Date(Date.UTC(2026, 10, 28, 23, 30));
  assert.deepEqual(localNow("UTC", d), { day: "2026-11-28", minute: 1410 });
  assert.deepEqual(localNow("Asia/Kolkata", d), { day: "2026-11-29", minute: 300 });      // +5:30 -> 05:00 next day
  assert.deepEqual(localNow("America/New_York", d), { day: "2026-11-28", minute: 1110 }); // -5 -> 18:30
});
