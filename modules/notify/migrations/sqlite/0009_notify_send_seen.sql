-- +goose Up
-- A person's "seen" mark on a message that did not arrive (INV-37): when, and who. A marked failure is no longer counted as waiting
-- (Home, the top bar); the row and its error stay in the history. MarkSeen writes both together. Plain columns, so a release
-- that carries them can be rolled back. Add-only and forward-only: there is no Down section.
ALTER TABLE notify_send ADD COLUMN seen_at TEXT;
ALTER TABLE notify_send ADD COLUMN seen_by TEXT;
