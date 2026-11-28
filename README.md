# Daily

A small to-do app with two lists.

- **Fixed**: your daily routine, with an optional time. Ticks reset every day.
- **To Do**: one-off tasks. Finished ones are cleared the next day, unfinished ones carry over.

Three layouts, switchable from the top-right corner: **Tabs**, **Split** and **Timeline**.

## Using it

- Add: type and press Enter. In Fixed, pick a time or type it first (`7:30 Gym`, `9pm Read`).
- Complete: click the circle.
- Edit: click the text (Enter saves, Esc cancels). Click a time to change it.
- Delete: click the ×. Undo is offered for 5 seconds.

Tasks are stored in the browser on the device you use (localStorage). There is no account and no sync.

## Running it

Plain HTML, CSS and JavaScript with no build step. Open `index.html`, or serve the folder from any static host.
Served over HTTPS it can be installed as an app and works offline.
