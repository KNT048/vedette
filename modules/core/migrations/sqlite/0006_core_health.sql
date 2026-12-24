-- +goose Up
-- The system log (core/health): one row per episode of a problem, the folded technical lines, and the few values of the
-- engine that must outlive a restart. New tables only, so an older build runs on this database. Forward-only.

CREATE TABLE core_health_episode (
    id          TEXT    NOT NULL PRIMARY KEY,
    code        TEXT    NOT NULL CHECK (length(code) BETWEEN 3 AND 64),
    object_id   TEXT    NOT NULL DEFAULT '' CHECK (length(object_id) <= 200),
    object      TEXT    NOT NULL DEFAULT '' CHECK (length(object) <= 300),
    check_name  TEXT    NOT NULL CHECK (length(check_name) BETWEEN 1 AND 100),
    level       TEXT    NOT NULL CHECK (length(level) BETWEEN 1 AND 16),
    detail      TEXT    NOT NULL DEFAULT '' CHECK (length(detail) <= 2000),
    link        TEXT    NOT NULL DEFAULT '' CHECK (length(link) <= 500),
    devices     TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(devices) AND length(devices) <= 16384),
    first_seen  TEXT    NOT NULL CHECK (first_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    opened_at   TEXT    CHECK (opened_at IS NULL OR opened_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'), -- NULL while the grace runs
    ended_at    TEXT    CHECK (ended_at IS NULL OR ended_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    end_reason  TEXT    CHECK (end_reason IS NULL OR length(end_reason) <= 32),
    incident_id TEXT    CHECK (incident_id IS NULL OR length(incident_id) <= 64),
    send_state  TEXT    CHECK (send_state IS NULL OR length(send_state) <= 16),
    closed_at   TEXT    CHECK (closed_at IS NULL OR closed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'), -- a person closed the incident
    tries       INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    next_try_at TEXT    CHECK (next_try_at IS NULL OR next_try_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    updated_at  TEXT    NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);

CREATE UNIQUE INDEX core_health_episode_open_idx ON core_health_episode (code, object_id) WHERE ended_at IS NULL;
CREATE INDEX core_health_episode_opened_idx ON core_health_episode (opened_at);
CREATE INDEX core_health_episode_ended_idx ON core_health_episode (ended_at);

CREATE TABLE core_health_line (
    id       TEXT    NOT NULL PRIMARY KEY, -- hash of module, level and message: the fold key
    module   TEXT    NOT NULL CHECK (length(module) <= 32),
    level    TEXT    NOT NULL CHECK (length(level) <= 16),
    message  TEXT    NOT NULL CHECK (length(message) BETWEEN 1 AND 300),
    error    TEXT    NOT NULL DEFAULT '' CHECK (length(error) <= 1000), -- the last one, scrubbed
    count    INTEGER NOT NULL CHECK (count >= 1),
    first_at TEXT    NOT NULL CHECK (first_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    last_at  TEXT    NOT NULL CHECK (last_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);

CREATE INDEX core_health_line_last_idx ON core_health_line (last_at);

CREATE TABLE core_health_state (
    key        TEXT NOT NULL PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 64),
    value      TEXT NOT NULL CHECK (length(value) <= 4096),
    updated_at TEXT NOT NULL CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);
