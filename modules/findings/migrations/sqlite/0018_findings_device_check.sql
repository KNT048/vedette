-- +goose Up
-- When each device was last matched, and what the match could read of it (the device's check state is derived from this and the match
-- queue when it is read; no outcome is stored, so it never goes stale beside the findings and questions).
--   readable    1 when the device has something with a version to match (a software line with a version, an OS or a stated OS with one)
--   known       1 when it has something to name (a model, a software line, an OS) even without a version
--   lines       how many software lines it had at the match
--   muted_lines set when a person hid the "can't check" marker: the number of lines at that time; cleared by the next match once a
--               version or another line is there
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE fnd_device_check (
  device_id   TEXT PRIMARY KEY,
  checked_at  TEXT NOT NULL,
  readable    INTEGER NOT NULL DEFAULT 0,
  known       INTEGER NOT NULL DEFAULT 0,
  lines       INTEGER NOT NULL DEFAULT 0,
  muted_lines INTEGER
);
