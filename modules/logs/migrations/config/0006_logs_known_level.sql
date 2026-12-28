-- +goose Up
-- The level a "yes" about what the AI noticed was said at (2 medium, 3 high): it covers that level and lower, never a higher one. Not
-- read for the other kinds. Forward-only: there is no Down section.
ALTER TABLE logs_known ADD COLUMN level INTEGER NOT NULL DEFAULT 2;
