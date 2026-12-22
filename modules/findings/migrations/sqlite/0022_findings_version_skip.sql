-- +goose Up
-- The version prompts a person skipped: the line with no version (software_id '' for the device's own firmware) leaves the lists and
-- counts until a CVE that is exploited and was not on the line at the time of the skip reaches it.
--   exploited   the exploited CVEs the line had when it was skipped, a JSON array
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE fnd_version_skip (
  device_id   TEXT NOT NULL,
  software_id TEXT NOT NULL,
  exploited   TEXT NOT NULL,
  skipped_at  TEXT NOT NULL,
  PRIMARY KEY (device_id, software_id)
);
