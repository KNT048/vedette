-- +goose Up
-- The newest ended runs of a kind (core/schedule Trail, read at every pass of the system log) without sorting them all.
-- Forward-only.

CREATE INDEX core_run_ended_idx ON core_run (module, kind, ended_at, id) WHERE ended_at IS NOT NULL;
