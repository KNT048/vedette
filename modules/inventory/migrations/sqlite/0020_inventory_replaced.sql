-- +goose Up
-- A version or OS a person entered that a newer reading replaced (INV-73): one row per lapse, written in the lapse's transaction, so
-- the device page tells the person once, on the line (or at the OS), for 30 days.
--   software_id  the line whose entry lapsed; NULL for the device's OS (a person's OS observation that lapsed)
--   field        software (a line's version), os (the device's OS, also when it lapsed through the line of a stated OS)
--   display      the line's name (software) or the device's OS as the person gave it (os)
--   entered      what the person gave: a version ("7.2.5", "10.2p1 (1:10.2p1-2)") or an OS ("Alpine Linux 3.20")
--   entered_by   who gave it (NULL when not known); entered_at when
--   reads        the newer release that replaced it; source the class of the source that read it (agent, snmp, nmap, scan, passive)
--   dismissed_at a person hid the note (dismissed_by) or entered a value there again (dismissed_by NULL): it never shows again
-- No foreign key (a merge moves the rows, as it moves the software history; the device's delete removes them). Added as a new table,
-- so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE inv_replaced (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id     TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 96),
    software_id  TEXT CHECK (software_id IS NULL OR length(software_id) BETWEEN 1 AND 96),
    field        TEXT NOT NULL CHECK (field IN ('software', 'os')),
    display      TEXT NOT NULL CHECK (length(display) BETWEEN 1 AND 253),
    entered      TEXT NOT NULL CHECK (length(entered) BETWEEN 1 AND 253),
    entered_by   TEXT CHECK (entered_by IS NULL OR length(entered_by) BETWEEN 1 AND 320),
    entered_at   TEXT NOT NULL,
    reads        TEXT NOT NULL CHECK (length(reads) BETWEEN 1 AND 253),
    source       TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 40),
    ts           TEXT NOT NULL CHECK (ts GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    dismissed_at TEXT,
    dismissed_by TEXT CHECK (dismissed_by IS NULL OR length(dismissed_by) BETWEEN 1 AND 320)
);
CREATE INDEX inv_replaced_asset_ix ON inv_replaced (asset_id, ts);
CREATE INDEX inv_replaced_line_ix ON inv_replaced (software_id) WHERE software_id IS NOT NULL;
