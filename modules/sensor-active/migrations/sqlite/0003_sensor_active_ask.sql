-- +goose Up
-- The box asking a printer about itself (INV-48). sa_ask keeps, per device an admin let the box ask (inventory INV-70), what became of
-- the last question: when it was asked, its outcome (sensorlink's closed list, in Go), the failures in a row and when the next question
-- may go (a day after a failure, a week after the third), when it last answered and the firmware version as it last stated it (never
-- verified, at most 64 bytes), and the inventory's last refusal (counted once per change). asset_id is the inventory's device (a deleted
-- device takes its row).
CREATE TABLE sa_ask (
    asset_id    TEXT    NOT NULL PRIMARY KEY REFERENCES inv_asset (id) ON DELETE CASCADE CHECK (length(asset_id) BETWEEN 1 AND 96),
    reader      TEXT    NOT NULL CHECK (reader IN ('ipp')),
    last_at     TEXT    CHECK (last_at IS NULL OR last_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    outcome     TEXT    CHECK (outcome IS NULL OR (length(outcome) BETWEEN 1 AND 24 AND outcome NOT GLOB '*[^a-z_]*')),
    failures    INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    next_at     TEXT    CHECK (next_at IS NULL OR next_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    answered_at TEXT    CHECK (answered_at IS NULL OR answered_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    firmware    TEXT    CHECK (firmware IS NULL OR length(firmware) BETWEEN 1 AND 64),
    refused     TEXT    CHECK (refused IS NULL OR (length(refused) BETWEEN 1 AND 24 AND refused NOT GLOB '*[^a-z_]*'))
);

-- Every question writes one sa_probe row (shape 'ipp': "POST ipp port 631" in flags, "ipps" in the result when the printer asked for
-- TLS). The shape CHECK becomes a pattern (the closed list of shapes is Go's), so sa_probe is rebuilt with the same columns, ids and
-- indexes, the AUTOINCREMENT counter going on from the old one, and no later shape needs another rebuild. Forward-only: there is no
-- Down section.
CREATE TABLE sa_probe_new (
    id           INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    time         TEXT    NOT NULL CHECK (time GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    run_id       TEXT    REFERENCES core_run (id) ON DELETE SET NULL,
    shape        TEXT    NOT NULL CHECK (length(shape) BETWEEN 1 AND 24 AND shape NOT GLOB '*[^a-z_]*'),
    rate         INTEGER NOT NULL CHECK (rate BETWEEN 1 AND 1000),
    hosts        INTEGER NOT NULL CHECK (hosts BETWEEN 1 AND 64),
    flags        TEXT    NOT NULL CHECK (length(flags) BETWEEN 1 AND 16384),
    targets      TEXT    NOT NULL CHECK (length(targets) BETWEEN 7 AND 1100),
    result       TEXT    NOT NULL CHECK (length(result) <= 200)
);
INSERT INTO sa_probe_new (id, time, run_id, shape, rate, hosts, flags, targets, result)
    SELECT id, time, run_id, shape, rate, hosts, flags, targets, result FROM sa_probe;
UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'sa_probe')
    WHERE name = 'sa_probe_new' AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'sa_probe');
INSERT INTO sqlite_sequence (name, seq) SELECT 'sa_probe_new', seq FROM sqlite_sequence WHERE name = 'sa_probe'
    AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'sa_probe_new');
DROP TABLE sa_probe;
ALTER TABLE sa_probe_new RENAME TO sa_probe;
CREATE INDEX sa_probe_time_ix ON sa_probe (time);
CREATE INDEX sa_probe_run_ix ON sa_probe (run_id);
