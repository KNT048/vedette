-- +goose Up
-- The texts the box's own scan heard (the Server line of a web page or video stream, the sign-in prompt of a web page) are says rows
-- of a new role, scan, and the readings gain a field, family (the product line an object id's table row names: information only, never
-- a value a person confirms). The CHECKs of inv_says (role), inv_recog and inv_recog_dismissed (field) list every value, so the three
-- tables are rebuilt with the standard SQLite rebuild: same columns, keys, foreign keys and CHECKs but those two lists; every row is
-- kept; no index, trigger or view refers to them. Forward-only: there is no Down section.
CREATE TABLE inv_says_new (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 20 AND kind NOT GLOB '*[^a-z0-9]*'),
    text_hash  TEXT NOT NULL CHECK (length(text_hash) = 64),
    role       TEXT NOT NULL CHECK (role IN ('snmp', 'passive', 'scan')),
    mac        TEXT NOT NULL DEFAULT '' CHECK (length(mac) <= 17),
    text       TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 200),
    first_seen TEXT NOT NULL CHECK (first_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    last_seen  TEXT NOT NULL CHECK (last_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, kind, text_hash)
) WITHOUT ROWID;
INSERT INTO inv_says_new (asset_id, kind, text_hash, role, mac, text, first_seen, last_seen)
    SELECT asset_id, kind, text_hash, role, mac, text, first_seen, last_seen FROM inv_says;
DROP TABLE inv_says;
ALTER TABLE inv_says_new RENAME TO inv_says;

CREATE TABLE inv_recog_new (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 20 AND kind NOT GLOB '*[^a-z0-9]*'),
    field      TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'hint', 'family')),
    value      TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    mac        TEXT NOT NULL DEFAULT '' CHECK (length(mac) <= 17),
    fp         TEXT NOT NULL CHECK (length(fp) BETWEEN 1 AND 80),
    certainty  REAL NOT NULL CHECK (certainty BETWEEN 0 AND 1),
    text_at    TEXT NOT NULL CHECK (text_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    derived_at TEXT NOT NULL CHECK (derived_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, kind, field)
) WITHOUT ROWID;
INSERT INTO inv_recog_new (asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at)
    SELECT asset_id, kind, field, value, mac, fp, certainty, text_at, derived_at FROM inv_recog;
DROP TABLE inv_recog;
ALTER TABLE inv_recog_new RENAME TO inv_recog;

CREATE TABLE inv_recog_dismissed_new (
    asset_id     TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    field        TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'hint', 'family')),
    value        TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    dismissed_at TEXT NOT NULL CHECK (dismissed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    dismissed_by TEXT NOT NULL CHECK (length(dismissed_by) BETWEEN 1 AND 320),
    PRIMARY KEY (asset_id, field, value)
) WITHOUT ROWID;
INSERT INTO inv_recog_dismissed_new (asset_id, field, value, dismissed_at, dismissed_by)
    SELECT asset_id, field, value, dismissed_at, dismissed_by FROM inv_recog_dismissed;
DROP TABLE inv_recog_dismissed;
ALTER TABLE inv_recog_dismissed_new RENAME TO inv_recog_dismissed;
