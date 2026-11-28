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

- The server stores, per device: the browser's push address, the time zone, the reminder list including its text, and today's ticks. No name, email or account.
- A device is a random id plus a secret the device made up; the server keeps only a hash of the secret.
- Reminders are kept outside the PIN encryption, so the notification buttons work while Daily is locked. The Reminders list itself is still hidden behind the lock screen.
- Turning notifications off, or removing the last reminder, deletes or deactivates the device's record. Records with no contact for 90 days are deleted.

## PIN lock

The padlock in the top-right corner sets a PIN of 4 to 12 digits.

- With a PIN set, Daily asks for it every time it is opened, and locks after 2 minutes in the background.
- The tasks are stored encrypted with a random AES-GCM data key. That key is stored only in wrapped form, protected by a key derived from the PIN (PBKDF2, 600,000 rounds). The PIN itself is never stored, so the lock cannot be skipped by reading the browser's storage.
- Biometric unlock (Face ID, fingerprint, Windows Hello) can be added from the padlock menu once a PIN is set. It uses the device's built-in passkey authenticator: a successful face or fingerprint check releases a secret (the WebAuthn PRF extension) that unwraps the same data key. It is set up per device, the PIN always remains as the fallback, and changing the PIN keeps it working. On a device or browser without PRF support the option reports that it cannot be used; nothing weaker is substituted.
- After 5 wrong tries there is a growing wait before the next try.
- A forgotten PIN cannot be recovered. "Forgot PIN?" erases the tasks on that device and removes the PIN.
- A short PIN can still be guessed by someone who copies the stored data and tries every combination on their own machine. Use 6 or more digits if that matters to you.
- The PIN lock needs HTTPS (or localhost); it is not offered when the page is opened as a file.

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

Local development needs a `server/.dev.vars` with `VAPID_PUBLIC`, `VAPID_PRIVATE`, `ACTION_KEY` and `PUSH_DRY="1"` (dry-run: pushes are recorded instead of sent). In production the two private values are Cloudflare secrets.
