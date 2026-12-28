-- +goose Up
-- An access incident is what one person did, as the logs tell it. story and story_rev name the story and the state of it the incident shows
-- (logs.story.changed); question is what it asks, as JSON (kind, account, address, source_id, source, class), with the answer of a person.
-- account and address are the person's. more_devices and more_steps count what is not listed. Add-only (an older binary ignores the
-- columns and the table). Forward-only: there is no Down section.
ALTER TABLE notify_incident ADD COLUMN story TEXT;
ALTER TABLE notify_incident ADD COLUMN story_rev INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notify_incident ADD COLUMN question TEXT;
ALTER TABLE notify_incident ADD COLUMN answer TEXT;
ALTER TABLE notify_incident ADD COLUMN answered_by TEXT;
ALTER TABLE notify_incident ADD COLUMN answered_at TEXT;
ALTER TABLE notify_incident ADD COLUMN account TEXT;
ALTER TABLE notify_incident ADD COLUMN address TEXT;
ALTER TABLE notify_incident ADD COLUMN more_devices INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notify_incident ADD COLUMN more_steps INTEGER NOT NULL DEFAULT 0;

CREATE INDEX notify_incident_story_ix ON notify_incident (story) WHERE story IS NOT NULL;

-- The steps of an access incident, in the words of the logs module. level is '' for a step that only says how the rest came about. told_at is
-- when a message that tells the step was queued, sent_at when one with it went out. At most 200 per incident: those of medium or higher stay.
CREATE TABLE notify_incident_step (
    incident_id TEXT    NOT NULL REFERENCES notify_incident (id) ON DELETE CASCADE,
    key         TEXT    NOT NULL CHECK (length(key) BETWEEN 1 AND 64),
    at          TEXT    NOT NULL CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    until       TEXT,
    count       INTEGER NOT NULL CHECK (count >= 1),
    type        TEXT    NOT NULL CHECK (length(type) BETWEEN 1 AND 40 AND type NOT GLOB '*[^a-z_]*'),
    level       TEXT    NOT NULL CHECK (level IN ('', 'low', 'medium', 'high', 'critical')),
    text        TEXT    NOT NULL CHECK (length(text) BETWEEN 1 AND 400),
    detail      TEXT    CHECK (length(detail) <= 200),
    account     TEXT,
    address     TEXT,
    source_id   TEXT,
    source      TEXT,
    line        TEXT,
    line_at     TEXT,
    activity    TEXT,
    told_at     TEXT,
    sent_at     TEXT,
    PRIMARY KEY (incident_id, key)
);

CREATE INDEX notify_incident_step_at_ix ON notify_incident_step (incident_id, at);
