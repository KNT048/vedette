-- +goose Up
-- The addresses an administrator said to stop reporting in "syslog from an address that is not a source" (S-LOG-1). It only hides
-- the hint: the box still drops what such an address sends. Added as a new table, so a rollback stays safe. Forward-only.
CREATE TABLE logs_ignored_senders (
  ip         TEXT PRIMARY KEY,
  ignored_at TEXT NOT NULL,
  ignored_by TEXT NOT NULL
);
