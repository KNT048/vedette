-- +goose Up
-- inv_asset.os_refused_at: when the passive sensor (or core's budget of its items) last dropped a new OS value of the device because
-- its MAC said more new OS values in an hour than the budget takes (observe.Refused): the device's real announcement may have been
-- lost. Only moves forward (a late mark never moves it back). While it is within a day of the device's newest announcement, the
-- device's announced OS lines are guarded (announcedOS): each keeps the lowest version its OS held during the refusals (its floor,
-- below) and does not go, and an OS with no floor makes no line. Add-only: NULL on every device until then.
ALTER TABLE inv_asset ADD COLUMN os_refused_at TEXT;

-- The floor of each OS a device announces while it is guarded: the lowest version the device's line of that OS held since the
-- refusals began, kept on the device (not in the line) so that nothing that removes or rewrites the line (a person's OS set and
-- cleared, the address moving to another card for a moment, a join) lets a forged higher version in. grp is the OS
-- (core/productid Statement.Group: the product key, and for Junos its train), os the statement of the floor as a network-os.json row
-- reads it ("Cisco IOS XE 17.3.1"). Cleared when the guard lapses; a join keeps the lower floor of each OS. Deleting the device
-- deletes its floors. Add-only: a build from before it never names the table.
CREATE TABLE inv_os_floor (
    asset_id TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    grp      TEXT NOT NULL CHECK (length(grp) BETWEEN 1 AND 420),
    os       TEXT NOT NULL CHECK (length(os) BETWEEN 1 AND 253),
    set_at   TEXT NOT NULL CHECK (set_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, grp)
) WITHOUT ROWID;
