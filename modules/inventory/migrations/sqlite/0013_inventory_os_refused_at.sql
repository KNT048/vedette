-- +goose Up
-- inv_asset.os_refused_at: when the passive sensor (or core's budget of its items) last dropped a new OS value of the device because
-- its MAC said more new OS values in an hour than the budget takes (observe.Refused): the device's real announcement may have been
-- lost. While it is within a day of the device's newest announcement, an OS line its announcements hold keeps its version or goes
-- down, never up, and stays (announcedOS), and no announcement rules other systems out. Add-only: NULL on every device until then.
ALTER TABLE inv_asset ADD COLUMN os_refused_at TEXT;
