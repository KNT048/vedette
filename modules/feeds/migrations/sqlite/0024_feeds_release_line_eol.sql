-- The day a release line stopped being maintained by anyone (endoflife.date): NULL while someone still maintains it, or when the
-- source states no day. Add only, a plain column (the module writes days it has checked): an older release names its columns and
-- ignores it.
-- +goose Up
ALTER TABLE feeds_release_line ADD COLUMN eol TEXT;
