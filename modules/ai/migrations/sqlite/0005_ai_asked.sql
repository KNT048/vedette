-- +goose Up
-- The questions the box asks the AI by itself, one row per question and input (asked.go): a background job asks a question once for
-- the same input; a failure is kept with its kind, its paid tries and when it may be tried again, so a restart does not ask again.
-- kind is the asking job's closed list (Go, not a CHECK, so a new kind needs no table rebuild); item and print are sha256 of the
-- caller's question key and input fingerprint, so no name or version is kept in clear. A new table: an earlier release does not read
-- it. Forward-only: there is no Down section.
CREATE TABLE ai_asked (
    kind        TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    item        TEXT    NOT NULL CHECK (length(item) = 64),
    print       TEXT    NOT NULL CHECK (length(print) = 64),
    state       TEXT    NOT NULL CHECK (state IN ('asking', 'kept', 'failed')),
    fail        TEXT    NOT NULL DEFAULT '' CHECK (length(fail) <= 40),
    tries       INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    lost        INTEGER NOT NULL DEFAULT 0 CHECK (lost IN (0, 1)),
    resume      TEXT    NOT NULL DEFAULT '' CHECK (length(resume) <= 20),
    next_at     TEXT,                                          -- NULL: not asked again by the box itself
    mark        TEXT    NOT NULL DEFAULT '' CHECK (length(mark) <= 64),
    profile     TEXT    NOT NULL DEFAULT '' CHECK (length(profile) <= 64),
    asked_by    TEXT    NOT NULL CHECK (asked_by IN ('system', 'person')),
    answered_at TEXT,
    first_at    TEXT    NOT NULL,
    last_at     TEXT    NOT NULL,
    activity_id TEXT,
    PRIMARY KEY (kind, item, print)
) WITHOUT ROWID;
CREATE INDEX ai_asked_item ON ai_asked (kind, item, last_at);
