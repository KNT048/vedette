-- +goose Up
-- What a device said about itself in a short text, and what the Recog fingerprints read of it (core/recog). Nothing here is an
-- observation: no table below is read by findings, matching, scan policy, the device's kind or exposure; the device page reads them
-- to offer a person a suggestion, which the person confirms through the ordinary correction of a device (INV-41).

-- inv_says: one row per text a device said. kind is a core/observe SaysKind (a short lower-case word here, the list in Go), role the part of the system that sent it (the kind is
-- bound to it), mac the card the text came from ('' for an SNMP answer), text_hash the SHA-256 of the text, text the text itself
-- (shorter than 200 bytes, cleaned, serial numbers and locations dropped; the DHCP vendor class is read and never kept here). At most two rows
-- per (device, kind); a row not heard for 30 days is deleted. A device's merge moves its rows, a split gives a card's rows back
-- with the card.
CREATE TABLE inv_says (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 20 AND kind NOT GLOB '*[^a-z0-9]*'),
    text_hash  TEXT NOT NULL CHECK (length(text_hash) = 64),
    role       TEXT NOT NULL CHECK (role IN ('snmp', 'passive')),
    mac        TEXT NOT NULL DEFAULT '' CHECK (length(mac) <= 17),
    text       TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 200),
    first_seen TEXT NOT NULL CHECK (first_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    last_seen  TEXT NOT NULL CHECK (last_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, kind, text_hash)
) WITHOUT ROWID;

-- inv_recog: what the fingerprints read of the newest text of a device's kind: one row per field (vendor, model, os, hint: a device
-- type id shown as "looks like a ..."), the fingerprint (fp, to check the deny list when it is read back), its certainty and when the
-- text was heard (text_at), and the card it came from (mac, for a text that is read and not kept: a DHCP vendor class, so a split
-- knows which device it goes with). Replaced when the text of its kind changes, removed with it; never older than 30 days.
CREATE TABLE inv_recog (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 20 AND kind NOT GLOB '*[^a-z0-9]*'),
    field      TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'hint')),
    value      TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    mac        TEXT NOT NULL DEFAULT '' CHECK (length(mac) <= 17),
    fp         TEXT NOT NULL CHECK (length(fp) BETWEEN 1 AND 80),
    certainty  REAL NOT NULL CHECK (certainty BETWEEN 0 AND 1),
    text_at    TEXT NOT NULL CHECK (text_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    derived_at TEXT NOT NULL CHECK (derived_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, kind, field)
) WITHOUT ROWID;

-- inv_recog_dismissed: a person's "Not this" for a device's suggestion of one field. The value is part of the key, so a suggestion
-- that changes is a new one; the decision survives a new revision of the data. A join moves it, a delete removes it.
CREATE TABLE inv_recog_dismissed (
    asset_id     TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    field        TEXT NOT NULL CHECK (field IN ('vendor', 'model', 'os', 'hint')),
    value        TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    dismissed_at TEXT NOT NULL CHECK (dismissed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    dismissed_by TEXT NOT NULL CHECK (length(dismissed_by) BETWEEN 1 AND 320),
    PRIMARY KEY (asset_id, field, value)
) WITHOUT ROWID;

-- inv_recog_state: the switch (key 'enabled', JSON true or false; absent = on) and the revision of the fingerprint data each source
-- of texts was last read again under (key 'pass:<source>', the value is the revision), so an upgrade reads the kept texts and
-- the stored SNMP answers again once.
CREATE TABLE inv_recog_state (
    key        TEXT NOT NULL PRIMARY KEY CHECK (key = 'enabled' OR key GLOB 'pass:[a-z]*'),
    value      TEXT NOT NULL CHECK (length(value) <= 80),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_by TEXT NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 320)
);
