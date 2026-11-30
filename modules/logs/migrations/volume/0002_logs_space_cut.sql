-- +goose Up
-- The last time the purge deleted lines for space, not for age: space_cut_by is 'limit' (the storage limit) or 'disk' (the disk
-- floor), space_cut_at when. disk_alerted_at is set when the administrators were told that the disk floor deleted lines, and cleared
-- once the disk floor no longer holds the logs down: one alert per shortage, also across restarts. Add-only (an older binary ignores
-- the columns). Forward-only: there is no Down section.
ALTER TABLE logs_volume ADD COLUMN space_cut_by TEXT;
ALTER TABLE logs_volume ADD COLUMN space_cut_at TEXT;
ALTER TABLE logs_volume ADD COLUMN disk_alerted_at TEXT;
