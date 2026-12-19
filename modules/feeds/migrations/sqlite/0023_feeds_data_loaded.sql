-- +goose Up
-- feeds_data_loaded: the one row that says the vulnerability data has loaded once (at), and which sources the box stopped waiting for
-- then (gave_up: source ids, comma between). Written once, never cleared: a source turned on later, a failed pull or a reset pull
-- state never sends a box back to "waiting for data". Add-only.
CREATE TABLE feeds_data_loaded (
    id      TEXT NOT NULL PRIMARY KEY CHECK (id = 'data'),
    at      TEXT NOT NULL,
    gave_up TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

