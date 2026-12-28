-- +goose Up
-- What the AI did over the logs: its queue and its results, and the only ledger of these jobs (ai_asked is not used for them). kind: watch (a
-- look at what is new), confirm (a second run that looks for the harmless explanation of a finding before it is told), check (an incident),
-- test (is this model good enough). subject: the story of a check, the watch run of a confirm, the profile of a test, '' for a watch.
-- story_rev and steps are the state of the story that was read. result holds references to stored lines and at most a few sentences of the
-- model, never a line. At most 2,000 rows, 90 days (the purge). Add-only: an older binary ignores the table. Forward-only: no Down section.
CREATE TABLE ai_log_run (
    id          TEXT    NOT NULL PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    kind        TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 16 AND kind NOT GLOB '*[^a-z_]*'),
    subject     TEXT    NOT NULL DEFAULT '' CHECK (length(subject) <= 96),
    story_rev   INTEGER NOT NULL DEFAULT 0,
    steps       INTEGER NOT NULL DEFAULT 0 CHECK (steps >= 0),
    asked_by    TEXT    NOT NULL DEFAULT '' CHECK (length(asked_by) <= 320), -- a person; '' the box itself
    urgent      INTEGER NOT NULL DEFAULT 0 CHECK (urgent IN (0, 1)),
    state       TEXT    NOT NULL CHECK (state IN ('waiting', 'running', 'done', 'failed', 'dropped')),
    due_at      TEXT    NOT NULL,
    tries       INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    reason      TEXT    NOT NULL DEFAULT '' CHECK (length(reason) <= 40), -- a code: why it waits, failed or was dropped
    result      TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(result) AND length(result) <= 20000),
    profile     TEXT    NOT NULL DEFAULT '' CHECK (length(profile) <= 96),
    model       TEXT    NOT NULL DEFAULT '' CHECK (length(model) <= 200),
    tokens      INTEGER NOT NULL DEFAULT 0 CHECK (tokens >= 0), -- charged: cached input counts one tenth
    created_at  TEXT    NOT NULL,
    started_at  TEXT,
    finished_at TEXT
);

-- One waiting run per kind and subject: asking again moves it.
CREATE UNIQUE INDEX ai_log_run_waiting_ux ON ai_log_run (kind, subject) WHERE state = 'waiting';

CREATE INDEX ai_log_run_state_ix ON ai_log_run (state, due_at);

CREATE INDEX ai_log_run_subject_ix ON ai_log_run (subject, created_at);

CREATE INDEX ai_log_run_created_ix ON ai_log_run (kind, created_at);
