-- +goose Up
-- When each device was last matched, and what the match could read of it (the device's check state is derived from this and the match
-- queue when it is read; no outcome is stored, so it never goes stale beside the findings and questions).
--   readable    1 when the device has something with a version to match (a software line with a version, an OS or a stated OS with one)
--   known       1 when it has something to name (a model, a software line, an OS) even without a version
--   lines       how many software lines it had at the match
--   failed_at   when the last match of the device failed (null: it did not, or a later match worked)
--   muted_lines set when a person hid the "can't check" marker: the number of lines at that time; cleared by the next match once a
--               version or another line is there
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE fnd_device_check (
  device_id   TEXT PRIMARY KEY,
  checked_at  TEXT NOT NULL,
  readable    INTEGER NOT NULL DEFAULT 0,
  known       INTEGER NOT NULL DEFAULT 0,
  lines       INTEGER NOT NULL DEFAULT 0,
  failed_at   TEXT,
  muted_lines INTEGER
);
-- A device that already has a finding or a question was matched before this build: it starts as checked at the time of its last
-- change (readable, known: its next match writes the real reading), so an upgraded box shows no device as checking for the minutes the
-- first pass takes. A device with neither stays unmatched until the pass reaches it (it shows as checking, never as clean).
INSERT INTO fnd_device_check (device_id, checked_at, readable, known, lines)
SELECT asset_id, max(ts), 1, 1, 0 FROM (
  SELECT asset_id, updated_at AS ts FROM fnd_finding
  UNION ALL SELECT asset_id, asked_at AS ts FROM fnd_question
) GROUP BY asset_id;
