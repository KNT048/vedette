-- +goose Up
-- The identity a source applies to a device without a click (applied.go, INV-67), a person's "Not this" of such a value, and the
-- count of those answers per source and field that turns a source's field back into a suggestion. Three new tables, nothing else
-- changes: inv_asset and inv_observation keep what the sources observed, so every reader that matches, scans or responds keeps
-- reading what it read before, and an older release ignores these tables. Forward-only: there is no Down section.

-- inv_identity_applied: what an applying source says of a device now, one row per (device, field, source), replaced as a set per
-- (device, source). value_key is the value as a rejection names it (ValueKey); evidence the reading it came from (a Recog reading
-- "<kind>:<fingerprint>", the AI layer the hash of the text it read); product and version the catalogue line of an OS ('' otherwise).
CREATE TABLE inv_identity_applied (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    field      TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'kind')),
    source     TEXT NOT NULL CHECK (source IN ('recog', 'ai')),
    value      TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    value_key  TEXT NOT NULL CHECK (length(value_key) BETWEEN 1 AND 200),
    evidence   TEXT NOT NULL CHECK (length(evidence) BETWEEN 1 AND 120),
    product    TEXT NOT NULL DEFAULT '' CHECK (length(product) <= 200),
    version    TEXT NOT NULL DEFAULT '' CHECK (length(version) <= 100),
    certainty  REAL NOT NULL CHECK (certainty BETWEEN 0 AND 1),
    heard_at   TEXT NOT NULL CHECK (heard_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    applied_at TEXT NOT NULL CHECK (applied_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, field, source)
) WITHOUT ROWID;

-- inv_identity_rejected: a person's "Not this" of a value, per source (written for the source the person saw and every source ranked
-- below it); it never lapses. family is a product line a suggestion showed (never applied, kept for the suggestions).
CREATE TABLE inv_identity_rejected (
    asset_id    TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    field       TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'kind', 'family')),
    source      TEXT NOT NULL CHECK (source IN ('recog', 'ai')),
    value_key   TEXT NOT NULL CHECK (length(value_key) BETWEEN 1 AND 200),
    rejected_at TEXT NOT NULL CHECK (rejected_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    rejected_by TEXT NOT NULL CHECK (length(rejected_by) BETWEEN 1 AND 320),
    PRIMARY KEY (asset_id, field, source, value_key)
) WITHOUT ROWID;

-- inv_identity_tally: the last values a source applied of a field (at most identityWindow per source and field) and whether a person
-- said "Not this" of each. The source and field act as a suggestion while identityDemoteAt of them are rejected, until an admin
-- resets the window. asset_id is no reference: a device deleted later does not take back what a person said of its value.
CREATE TABLE inv_identity_tally (
    source      TEXT NOT NULL CHECK (source IN ('recog', 'ai')),
    field       TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'kind')),
    asset_id    TEXT NOT NULL CHECK (length(asset_id) BETWEEN 1 AND 96),
    value_key   TEXT NOT NULL CHECK (length(value_key) BETWEEN 1 AND 200),
    applied_at  TEXT NOT NULL CHECK (applied_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    rejected_at TEXT NOT NULL DEFAULT '' CHECK (rejected_at = '' OR rejected_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (source, field, asset_id, value_key)
) WITHOUT ROWID;

-- inv_recog_state also keeps whether an applying source is switched off (key 'applied:<source>', value 'off'; absent = on), so a
-- source that was withdrawn stays withdrawn: the check of its key is widened (the table is rebuilt; its rows are copied as they are,
-- and an older release, which reads only 'enabled' and 'pass:*', ignores the new key).
CREATE TABLE inv_recog_state_new (
    key        TEXT NOT NULL PRIMARY KEY CHECK (key = 'enabled' OR key GLOB 'pass:[a-z]*' OR key GLOB 'applied:[a-z]*'),
    value      TEXT NOT NULL CHECK (length(value) <= 80),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_by TEXT NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 320)
);
INSERT INTO inv_recog_state_new (key, value, updated_at, updated_by) SELECT key, value, updated_at, updated_by FROM inv_recog_state;
DROP TABLE inv_recog_state;
ALTER TABLE inv_recog_state_new RENAME TO inv_recog_state;
