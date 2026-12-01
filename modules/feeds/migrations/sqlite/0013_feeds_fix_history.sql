-- +goose Up
-- feeds_fix_history: from NVD's change history of a CVE (CVE Change History API 2.0), for each fix NVD's configurations state now
-- (the versionEndExcluding of a vulnerable CPE match), the time of the NVD change that introduced that value for the product and that
-- no later change took away (stated_at, store.FormatTS). vendor and product are the CPE's as the NVD rows store them (lower case).
-- Findings' closing gate reads it through FixBounds: a fix NVD first stated on that day existed by then. Replaced per CVE by each read.
-- feeds_fix_history_read: when the box last read a CVE's history (read_at), the fixes NVD's rows of the CVE stated on the box then
-- (fixes: "vendor|product|fix" sorted, ";" between; once they differ the history is asked again), the newest change the history held
-- (covers), whether the read failed (failed: no row counts), and when a CVE set aside is asked again (retry_at: a week after a failed
-- read, a day after NVD did not answer for it; NULL after a good read, asked again once NVD's fixes differ). Public data the box pulls
-- again: never exported. Add-only.
CREATE TABLE feeds_fix_history (
    cve       TEXT NOT NULL REFERENCES feeds_cve (cve) ON DELETE CASCADE,
    vendor    TEXT NOT NULL CHECK (length(vendor) BETWEEN 1 AND 200),
    product   TEXT NOT NULL CHECK (length(product) BETWEEN 1 AND 200),
    fix       TEXT NOT NULL CHECK (length(fix) BETWEEN 1 AND 100),
    stated_at TEXT NOT NULL CHECK (stated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (cve, vendor, product, fix)
) WITHOUT ROWID;

CREATE TABLE feeds_fix_history_read (
    cve      TEXT NOT NULL PRIMARY KEY REFERENCES feeds_cve (cve) ON DELETE CASCADE,
    read_at  TEXT NOT NULL CHECK (read_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    fixes    TEXT NOT NULL DEFAULT '',
    covers   TEXT CHECK (covers IS NULL OR covers GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    failed   INTEGER NOT NULL DEFAULT 0 CHECK (failed IN (0, 1)),
    retry_at TEXT CHECK (retry_at IS NULL OR retry_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
) WITHOUT ROWID;
