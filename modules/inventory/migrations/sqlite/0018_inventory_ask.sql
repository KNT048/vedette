-- +goose Up
-- Asking a device about itself (INV-70). inv_asset.ask_source is an admin's switch for one device: 'on' lets the box ask it about
-- itself (a printer's IPP attributes; a fragile or new device's UPnP description), 'off' never; NULL is the default (no printer is
-- asked, the UPnP rule of before). What a printer answers is kept as observations of source 'ask' (its maker, its model and the OS
-- line "<maker> <model> firmware <version>"), so inv_observation's source CHECK gains 'ask' and the table is rebuilt with the same
-- columns, ids, indexes and its append-only trigger. No foreign key references the table. inv_source is not touched: a device's
-- answer is no discovery source and records no first contact. Forward-only: there is no Down section.
-- The column is plain (a CHECK on an added column makes a rollback unsafe): ChangeSources writes only 'on' and 'off'.
ALTER TABLE inv_asset ADD COLUMN ask_source TEXT;

CREATE TABLE inv_observation_new (
    id         TEXT NOT NULL PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 96),
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    field      TEXT NOT NULL CHECK (field IN ('kind', 'hostname', 'mac', 'vendor', 'model', 'os')),
    value      TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 253),
    source     TEXT NOT NULL CHECK (source IN ('manual', 'declared', 'agent', 'snmp', 'nmap', 'passive', 'scan', 'ask')),
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    seen_at    TEXT NOT NULL CHECK (seen_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    evidence   TEXT
, first_seen TEXT);
INSERT INTO inv_observation_new (id, asset_id, field, value, source, confidence, seen_at, evidence, first_seen)
    SELECT id, asset_id, field, value, source, confidence, seen_at, evidence, first_seen FROM inv_observation;
DROP TABLE inv_observation;
ALTER TABLE inv_observation_new RENAME TO inv_observation;
CREATE UNIQUE INDEX inv_observation_uq ON inv_observation (asset_id, field, source, value);
CREATE INDEX inv_observation_field_ix ON inv_observation (asset_id, field);
CREATE INDEX inv_observation_mac_ix ON inv_observation (value) WHERE field = 'mac';

-- +goose StatementBegin
CREATE TRIGGER inv_observation_append_only BEFORE UPDATE ON inv_observation
WHEN NEW.id IS NOT OLD.id OR NEW.asset_id IS NOT OLD.asset_id OR NEW.field IS NOT OLD.field OR NEW.value IS NOT OLD.value
  OR NEW.source IS NOT OLD.source OR NEW.evidence IS NOT OLD.evidence
BEGIN
    SELECT RAISE(ABORT, 'inv_observation is append-only');
END;
-- +goose StatementEnd
