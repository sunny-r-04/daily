-- One row per anonymous device.
CREATE TABLE IF NOT EXISTS devices (
  id        TEXT PRIMARY KEY,   -- random id chosen by the device
  secret    TEXT NOT NULL,      -- SHA-256 of the device's secret
  sub       TEXT NOT NULL,      -- push subscription (endpoint + keys) as JSON
  tz        TEXT NOT NULL,      -- IANA time zone, e.g. Europe/London
  reminders TEXT NOT NULL,      -- reminder list as JSON
  st        TEXT,               -- today's ticks and already-sent slots as JSON
  snoozes   TEXT,               -- pending snoozes as JSON
  active    INTEGER NOT NULL,   -- 1 if there is anything to schedule
  seen      INTEGER NOT NULL    -- last contact, ms since 1970
);
CREATE INDEX IF NOT EXISTS devices_active ON devices (active);

-- Local development only (PUSH_DRY): what would have been pushed.
CREATE TABLE IF NOT EXISTS outbox (device TEXT, data TEXT, at INTEGER);
