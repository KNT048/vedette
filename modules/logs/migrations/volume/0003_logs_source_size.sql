-- +goose Up
-- How much each source keeps: the bytes of line text and the number of lines, so that a limit per source needs no scan. Ingest adds in
-- the batch's own transaction and the purge subtracts in the transaction that deletes, both together with logs_volume.line_bytes. The
-- table starts empty: when its sum is not line_bytes (after this migration, or after an older binary wrote lines) the purge shares
-- line_bytes out by the number of lines of each source. Add-only (an older binary ignores the table). Forward-only: no Down section.
CREATE TABLE logs_source_size (
    source_id TEXT    NOT NULL PRIMARY KEY CHECK (length(source_id) BETWEEN 1 AND 64),
    bytes     INTEGER NOT NULL CHECK (bytes >= 0),
    lines     INTEGER NOT NULL CHECK (lines >= 0)
) WITHOUT ROWID;
