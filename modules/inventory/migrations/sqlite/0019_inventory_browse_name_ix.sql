-- +goose Up
-- The check of one computer name for a relay's copy (INV-72) runs after each sensor write of a browse name: it reads every device's
-- observation of that host name. Without an index on the value that is a scan of inv_observation per check. Only an index is added,
-- so the previous release runs on this schema unchanged.
CREATE INDEX inv_observation_name_ix ON inv_observation (value) WHERE field = 'hostname';
