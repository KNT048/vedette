-- +goose Up
-- inv_asset.os_refused_at: when the passive sensor (or core's budget of its items) last dropped a new OS value of the device because
-- its MAC said more new OS values in an hour than the budget takes (observe.Refused): the device's real announcement may have been
-- lost. Only moves forward (a late mark never moves it back). While it is within a day of the device's newest announcement, the
-- device's announced OS lines are guarded (announcedOS): each keeps the lower of its floor (below) and its window's lowest and does
-- not go, and an OS with no floor makes no line. Add-only: NULL on every device until then.
ALTER TABLE inv_asset ADD COLUMN os_refused_at TEXT;

-- The device's last checked set of announced OSes (announcedOS): one row per OS, written at every sync from announcements only (never
-- from a line, whatever wins the line: a person's OS, SNMP, an agent); the device's announced OS lines are their projection. While
-- the device is guarded the row is the lowest version the OS held since the refusals began and never goes; an OS whose card does not
-- count (the card is gone or another maker's) keeps its row as it is. grp is the OS (core/productid Statement.Group: the product key,
-- and for Junos its train), os the statement as a network-os.json row reads it ("Cisco IOS XE 17.3.1"). A join keeps the lower row of
-- each OS, a split gives the device split off the rows its card vouches for; deleting the device deletes them. Add-only: a build
-- from before it never names the table.
CREATE TABLE inv_os_floor (
    asset_id TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    grp      TEXT NOT NULL CHECK (length(grp) BETWEEN 1 AND 420),
    os       TEXT NOT NULL CHECK (length(os) BETWEEN 1 AND 253),
    set_at   TEXT NOT NULL CHECK (set_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, grp)
) WITHOUT ROWID;
