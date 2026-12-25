-- +goose Up
-- A schedule skipped because something is broken, not by choice (core/schedule SkipError.Fault), and how many due times in a
-- row were skipped so. Plain columns with defaults: an older build leaves them as they are. Forward-only.

ALTER TABLE core_schedule ADD COLUMN skip_fault INTEGER NOT NULL DEFAULT 0;
ALTER TABLE core_schedule ADD COLUMN fault_streak INTEGER NOT NULL DEFAULT 0;
ALTER TABLE core_schedule ADD COLUMN fault_since TEXT;
