# Daily

A small to-do app with two lists.

- **Fixed**: your daily routine, with an optional time. Ticks reset every day.
- **To Do**: one-off tasks. Finished ones are cleared the next day, unfinished ones carry over.

Three layouts, switchable from the top-right corner: **Tabs**, **Split** and **Timeline**.

## Using it

- Add: type and press Enter or the Add button. In Fixed, type a time first (`7:30 Gym`, `9pm Read`) or use the clock button; the time that was understood is shown before you add. New To Dos go to the top.
- Complete: click the circle.
- Edit: click the text (Enter saves, Esc cancels). Click a time, or the small clock on an untimed task, to change it.
- Delete: click the ×. Undo is offered for a few seconds and brings back everything deleted while it shows.
- To Do: "Clear" removes the completed tasks straight away.
- Fixed is grouped by time of day: tasks without a time first ("Any time"), then Morning, Afternoon and Evening. The next task coming up today is highlighted.
- The Timeline layout adds a progress ring, a line showing the current time, and a streak: the number of days in a row on which every fixed task was ticked.

Fixed and To Do tasks are stored in the browser on the device you use (localStorage). There is no account and no sync.

## Reminders

A third list for things you want to be nudged about every day.

- **At a set time:** for example "Take medicine" at 9:00 PM. Each one has its own lead time: at the time, or 5, 15 (default) or 30 minutes before.
- **Through the day:** for example "Drink water" every 3 hours between 8 AM and 10 PM. Any interval from 15 minutes up; it fires on fixed clock slots from the start time.
- Each occurrence can be ticked, so a repeating reminder shows progress such as 3/5. Ticks reset at midnight.
- Ticking an occurrence before it is due skips its notification.
- Notifications carry **Done** and **Snooze 10 min** buttons where the platform supports them (Android, Windows). On iPhone, Daily must be added to the Home Screen to receive notifications at all, and there are no buttons: tap the notification and tick in the app.

Notifications are delivered by the small server in `server/`, because a web app cannot schedule a notification for a time when it is closed. This is the one part of Daily that leaves the device:

- The reminder text is end-to-end encrypted. The device encrypts it with an AES-256-GCM key that is created as non-extractable and never leaves the device; the server stores and forwards only that ciphertext, and the service worker decrypts it when the notification arrives. The server refuses plain text outright.
- What the server can see, per device: the browser's push address, the time zone, each reminder's schedule (times and intervals, but not what it is for), and today's tick counts. No name, email or account.
- A device is a random id plus a secret the device made up; the server keeps only a hash of the secret.
- Reminders are kept outside the PIN encryption, so the notification buttons work while Daily is locked. The Reminders list itself is still hidden behind the lock screen.
- Turning notifications off, or removing the last reminder, deletes or deactivates the device's record. Records with no contact for 90 days are deleted.

## Lock, recovery and backup

Daily cannot be used without a lock. The first screen for a new user is "Protect your tasks"; a returning user always sees the unlock screen first.

- **PIN or passphrase:** 6 to 12 digits, or a passphrase of 8 or more characters. It is never stored.
- **Biometric unlock** (Face ID, fingerprint, Windows Hello) is offered right after setup where the device supports it, and can be turned on or off later from the padlock menu. The PIN keeps working.
- **Locks** every time the app is opened, after 2 minutes in the background, and on demand. After 5 wrong tries there is a growing wait.
- **Recovery code:** shown once during setup (five groups of four characters). If the PIN is forgotten, "Forgot PIN?" accepts the code, opens the app and asks for a new PIN. A new code can be issued from the padlock menu, which cancels the old one.
- **Backup file:** "Back up to a file" saves one encrypted file with the tasks and reminders. It can be restored on any device, during setup or later, with the PIN, passphrase or recovery code that was in use when it was made. Nobody else can open it.
- **If both the PIN and the recovery code are lost,** the data on that device cannot be recovered by anyone. The only option is to erase it and start again, or restore an older backup whose PIN or code is still known.
- The lock needs HTTPS (or localhost). Opened as a plain file, where the browser offers no encryption, the app runs without it.

How it works: the tasks are encrypted with a random AES-256-GCM data key. That key is stored only in wrapped form, three ways: under a key derived from the PIN (PBKDF2-HMAC-SHA256, 600,000 iterations), under a key derived the same way from the recovery code, and optionally under a secret the device releases after a successful biometric check (WebAuthn PRF). Changing the PIN re-wraps the same data key, so the other two keep working. A backup file is the same structure with the tasks and reminders inside.

## Security

What protects what, and where the limits are.

| Data | Where it lives | Protection |
|---|---|---|
| Fixed and To Do tasks | This device only | With a PIN or passphrase: AES-256-GCM under a random data key, which is stored only wrapped by a key derived from the PIN (PBKDF2-HMAC-SHA256, 600,000 iterations) and optionally by a biometric key. A lock is required, so there is no unprotected state. |
| Reminder text | This device, and the server as ciphertext | End-to-end encrypted with the device key. The server cannot read it. On the device it is stored under the same device key and can be shown while Daily is locked. |
| Reminder schedule and ticks, push address, time zone | This device and the server | The server needs these to notify on time, so its running code can read them. In its database they are stored only encrypted (AES-256-GCM, key held as a Cloudflare secret, each value bound to its device and column), so a copy of the database alone reveals nothing. |

The lock accepts either a PIN (6 to 12 digits) or a passphrase (8 characters or more, letters allowed). A passphrase is far harder to guess from a stolen copy of the data.

Hardening in place:

- **Content security policy:** only the app's own scripts, styles and images load; no inline script, no third-party code, no framing, no form posts. Sent as a header on every file, with `nosniff`, `X-Frame-Options: DENY`, HSTS, `Referrer-Policy: no-referrer`, same-origin opener and resource policies, and a permissions policy that switches off sensors the app does not use.
- **No third-party requests:** the app loads nothing from other sites (no analytics, fonts or CDNs), and its one server dependency is version-locked.
- **API:** same-origin only (no other website may call it from a browser), a per-address request cap, input validated and size-limited, secrets compared in constant time, device secrets stored only as SHA-256 hashes, and notification buttons authorised by a signed token bound to one reminder occurrence.
- **Signing keys** for push are Cloudflare secrets, never in the repo.

Parameters follow the OWASP Password Storage, Cryptographic Storage, HTTP Headers and Content Security Policy cheat sheets.

Known limits:

- Reminders are not behind the PIN: they are encrypted under a device key that sits on the same device, so their notifications can be shown while Daily is locked. Someone with full access to the browser profile could read reminder names.
- The recovery code is as powerful as the PIN. Anyone who has it together with the device or a backup file can open the tasks.
- The code is public and runs in the browser, so it can be read by anyone. Nothing here depends on the code being secret; the protection comes from keys that are never in the code.
- Whoever controls the GitHub repository or the Cloudflare account can change the code the app serves. Two-factor sign-in on both accounts is part of the app's security.
- OWASP prefers Argon2id over PBKDF2 where available; browsers do not offer it natively, so PBKDF2 at the recommended work factor is used.
- A PIN is short. Six digits is one million combinations, which an attacker holding a copy of the encrypted data could try offline. Use more digits if that matters.
- The wrong-PIN delay is enforced by the app, so it slows someone using the app, not someone attacking a copy of the data.
- A device that is already compromised (malware, a malicious browser extension) can read what the app shows.

## Running it

Live at https://dailytab.pages.dev.

- `app/` is the app: plain HTML, CSS and JavaScript with no build step. Served over HTTPS it can be installed and works offline. On a host without the server it still works, minus notifications.
- `server/` is a Cloudflare Worker (`daily`) with a D1 database. It handles the API under `/api` and runs the reminder check every minute. It has no public address of its own.
- The public address is a Cloudflare Pages project (`dailytab`, configured by the `wrangler.jsonc` in the repo root). It serves `app/`, and `functions/api/` forwards `/api/*` to the worker through a service binding, so the app and its API share one address.

```
cd server
npm install
npx wrangler d1 execute daily-push --local --file schema.sql
npx wrangler dev --port 8787      # app + API at http://localhost:8787
npm test                          # scheduling rules
node test/api.mjs                 # API, against the dev server
npx wrangler deploy               # the worker (API + minute timer)
cd .. && npx wrangler pages deploy --branch main   # the app
```

Local development needs a `server/.dev.vars` with `VAPID_PUBLIC`, `VAPID_PRIVATE`, `ACTION_KEY`, `DATA_KEY` (32 random bytes, base64) and `PUSH_DRY="1"` (dry-run: pushes are recorded instead of sent). In production the three private values are Cloudflare secrets.
