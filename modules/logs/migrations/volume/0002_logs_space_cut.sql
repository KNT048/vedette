-- +goose Up
-- The last time the purge deleted lines for space, not for age: space_cut_by is 'limit' (the storage limit) or 'disk' (the disk
-- floor), space_cut_at when. disk_alerted_at is set when the administrators were told that the disk floor deleted lines, and cleared
-- once the disk floor no longer holds the logs down: one alert per shortage, also across restarts. disk_paused_at is set when storing
-- new lines paused because the disk is nearly full for reasons other than the logs (the pause is audited), and cleared when it
-- resumes: one record per pause, also across restarts. disk_pause_alerted_at is when the administrators were last told of a pause: no
-- new pause alert within six hours of it. Add-only (an older binary ignores the columns). Forward-only: there is no Down section.
ALTER TABLE logs_volume ADD COLUMN space_cut_by TEXT;
ALTER TABLE logs_volume ADD COLUMN space_cut_at TEXT;
ALTER TABLE logs_volume ADD COLUMN disk_alerted_at TEXT;
ALTER TABLE logs_volume ADD COLUMN disk_paused_at TEXT;
ALTER TABLE logs_volume ADD COLUMN disk_pause_alerted_at TEXT;
