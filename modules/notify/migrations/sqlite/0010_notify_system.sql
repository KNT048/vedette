-- +goose Up
-- The alerts about Vedette's own problems (incidents of kind system). notify_system ties an incident to the episode of
-- core/health it is for: opening the same episode again finds it. It has no foreign key: the row outlives a pruned incident,
-- so an episode a person closed is never opened twice. notify_system_notice says which incidents a queued or sent message
-- names (one message may name several); level is the severity it told, or 'over' for "it works again".
-- Add-only and forward-only: there is no Down section.
CREATE TABLE notify_system (
    incident_id TEXT NOT NULL PRIMARY KEY CHECK (length(incident_id) BETWEEN 1 AND 96),
    episode_id  TEXT NOT NULL UNIQUE CHECK (length(episode_id) BETWEEN 1 AND 128),
    code        TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 80),
    object_id   TEXT NOT NULL CHECK (length(object_id) <= 400)
);

CREATE TABLE notify_system_notice (
    notice_id   TEXT NOT NULL CHECK (length(notice_id) BETWEEN 1 AND 128),
    incident_id TEXT NOT NULL CHECK (length(incident_id) BETWEEN 1 AND 96),
    level       TEXT NOT NULL CHECK (level IN ('critical', 'high', 'medium', 'low', 'over')),
    PRIMARY KEY (notice_id, incident_id)
);

CREATE INDEX notify_system_notice_incident_ix ON notify_system_notice (incident_id);

-- The sign-in to the provider was refused: one such failure is enough to call the channel failing.
ALTER TABLE notify_send ADD COLUMN signin_refused INTEGER NOT NULL DEFAULT 0;
