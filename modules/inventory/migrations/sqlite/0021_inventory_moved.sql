-- +goose Up
-- Where a device went when it was joined into another one (INV-76): one row per id that is gone, so a link to it (an open page, an
-- alert sent earlier, a bookmark) opens the device it is now. asset_id is always the device that is there: a later join of that one
-- moves the rows on, its delete takes them with it. A split that gives a merged device its id back removes that id's row.
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE inv_moved (
    old_id   TEXT NOT NULL PRIMARY KEY CHECK (length(old_id) BETWEEN 1 AND 96),
    asset_id TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE CHECK (length(asset_id) BETWEEN 1 AND 96),
    moved_at TEXT NOT NULL CHECK (moved_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    CHECK (old_id <> asset_id)
) WITHOUT ROWID;
CREATE INDEX inv_moved_asset_ix ON inv_moved (asset_id);
CREATE INDEX inv_moved_at_ix ON inv_moved (moved_at);
