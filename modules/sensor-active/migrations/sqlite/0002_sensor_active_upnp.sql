-- +goose Up
-- The UPnP description reads (INV-47). sa_upnp keeps, per device, what its root device last announced and what became of the box's
-- request for the description: the LOCATION (scheme, address, port and path, canonical) and the key of the announcement only while a
-- request is pending (pending_*: cleared once asked, refused or 7 days old; never logged, never in the API, never exported), the keys
-- of the last four announcements that were read (a key heard again is not asked again within 7 days), the time and outcome of the
-- last GET, the failures in a row and when the next GET may be (a day after a failure, a week after the third). asset_id is the
-- inventory's device (a deleted device takes its row; a merged one's row goes and the kept device's announcement makes a new one).
CREATE TABLE sa_upnp (
    asset_id    TEXT    NOT NULL PRIMARY KEY REFERENCES inv_asset (id) ON DELETE CASCADE CHECK (length(asset_id) BETWEEN 1 AND 96),
    mac         TEXT    NOT NULL CHECK (length(mac) = 17),
    ip          TEXT    NOT NULL CHECK (length(ip) BETWEEN 7 AND 15),
    heard_at    TEXT    NOT NULL CHECK (heard_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    pending_url TEXT    CHECK (pending_url IS NULL OR length(pending_url) BETWEEN 16 AND 300),
    pending_key TEXT    CHECK (pending_key IS NULL OR length(pending_key) = 16),
    pending_at  TEXT    CHECK (pending_at IS NULL OR pending_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    keys        TEXT    NOT NULL DEFAULT '' CHECK (length(keys) <= 67),
    last_get_at TEXT    CHECK (last_get_at IS NULL OR last_get_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    outcome     TEXT    CHECK (outcome IS NULL OR outcome IN ('ok', 'timeout', 'refused', 'status', 'redirect', 'too_big', 'encoding', 'not_xml', 'parse', 'mac_moved', 'off_link', 'error')),
    failures    INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    next_at     TEXT    CHECK (next_at IS NULL OR next_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    CHECK ((pending_url IS NULL) = (pending_key IS NULL) AND (pending_url IS NULL) = (pending_at IS NULL))
);

-- Every GET writes one sa_probe row (shape 'upnp': the scheme and port in flags, the address in targets, the outcome in result; never
-- the path). The shape CHECK gains 'upnp', so sa_probe is rebuilt with the same columns, ids and indexes, and the AUTOINCREMENT
-- counter goes on from the old one. Forward-only: there is no Down section.
CREATE TABLE sa_probe_new (
    id           INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    time         TEXT    NOT NULL CHECK (time GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    run_id       TEXT    REFERENCES core_run (id) ON DELETE SET NULL,
    shape        TEXT    NOT NULL CHECK (shape IN ('sweep', 'normal', 'gentle', 'versions', 'gentle_titles', 'snmp', 'external', 'external_full', 'external_disruptive', 'all_ports', 'extra_ports', 'port_versions', 'upnp')),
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
