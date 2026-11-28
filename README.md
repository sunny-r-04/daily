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

Tasks are stored in the browser on the device you use (localStorage). There is no account and no sync.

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

Plain HTML, CSS and JavaScript with no build step. Open `index.html`, or serve the folder from any static host.
Served over HTTPS it can be installed as an app and works offline.
