-- +goose Up
-- The event log of core/events. A module writes an event in the same transaction as the change it announces, so a committed change is
-- always announced and a rolled-back one never is. Every subscriber reads the log in order on its own goroutine; a durable subscriber
-- keeps its place here (core_event_cursor) and is handed again what it had not finished, after a failure or a restart. A row leaves
-- the log once every subscriber has passed it. Forward-only: there is no Down section.

CREATE TABLE core_event_log (
    seq      INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    name     TEXT    NOT NULL CHECK (length(name) BETWEEN 5 AND 98),
    at       TEXT    NOT NULL CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    baseline INTEGER NOT NULL DEFAULT 0 CHECK (baseline IN (0, 1)), -- published under events.WithBaseline: old news, not alerts
    data     TEXT    NOT NULL CHECK (json_valid(data) AND length(data) <= 262144)
);

CREATE TABLE core_event_cursor (
    subscriber    TEXT    NOT NULL PRIMARY KEY CHECK (length(subscriber) BETWEEN 1 AND 64),
    seq           INTEGER NOT NULL CHECK (seq >= 0), -- the last row the subscriber is done with
    names         TEXT    NOT NULL CHECK (length(names) <= 4096), -- ",name,name," of the events it reads (the selfcheck reads it)
    failing_since TEXT    CHECK (failing_since IS NULL OR failing_since GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    last_error    TEXT    CHECK (last_error IS NULL OR length(last_error) <= 512),
    skipped       INTEGER NOT NULL DEFAULT 0 CHECK (skipped >= 0), -- rows given up on (unreadable, or failing for a day)
    skipped_at    TEXT    CHECK (skipped_at IS NULL OR skipped_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_at    TEXT    NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);
