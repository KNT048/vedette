-- +goose Up
-- feeds_cve_copy: the CVE record (CVE JSON 5) the box last stored for a CVE, zlib-compressed, so a new revision of the record reader
-- (recordReader) reads the stored records again on the box instead of downloading the CVE Program's whole list (recordsReparse).
-- Written with the record's rows by writeRecords; body NULL: the box asked and there was no record to keep (not published, unreadable,
-- not in the whole list). read_at is the CVE's feeds_cve.record_at when the copy was written or stamped: a copy whose read_at is not
-- the CVE's record_at was not the one the CVE's rows came from (a release before this table wrote them) and counts as missing, as does
-- a CVE whose record was read without a row here. While one is missing, a new reader reads the whole list again, as before. reader is
-- the revision that last read the CVE's rows from this copy: a re-read stopped half way goes on with the copies not read yet. Gone with
-- the CVE (cascade). Public data the box pulls again: never exported. A table of its own, not a column of feeds_cve, so the scans of
-- the catalogue never read the copies' pages. Add-only: a release before it never reads it.
CREATE TABLE feeds_cve_copy (
    cve     TEXT NOT NULL PRIMARY KEY REFERENCES feeds_cve (cve) ON DELETE CASCADE,
    body    BLOB CHECK (body IS NULL OR length(body) BETWEEN 1 AND 4194304),
    reader  TEXT NOT NULL CHECK (length(reader) BETWEEN 1 AND 40),
    read_at TEXT NOT NULL CHECK (read_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);
