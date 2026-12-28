-- +goose Up
-- What the box learned about the lines of a source whose device type it has no reader for (learned.go). used: the rules its lines are read
-- by; ready: rules that wait for a person; each as JSON with a version, '' none. They hold field names and words of the device, and
-- references to stored lines, never a line. outcome and lines: what the last try found and how many lines it looked at; tries counts them
-- since a person last chose rules, so that the next one comes later; decided_at is when a person last decided about the rules. like_kind:
-- the device type the lines look like, not_like the one a person said it is not, looked_at when that was last compared. A row goes with
-- its source. Forward-only: there is no Down section.
CREATE TABLE logs_learned (
    source_id  TEXT    NOT NULL PRIMARY KEY CHECK (length(source_id) BETWEEN 1 AND 64),
    used       TEXT    NOT NULL DEFAULT '' CHECK (length(used) <= 200000 AND (used = '' OR json_valid(used))),
    used_at    TEXT,
    used_by    TEXT    NOT NULL DEFAULT '' CHECK (length(used_by) <= 320),
    ready      TEXT    NOT NULL DEFAULT '' CHECK (length(ready) <= 200000 AND (ready = '' OR json_valid(ready))),
    ready_at   TEXT,
    tried_at   TEXT,
    decided_at TEXT,
    tries      INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    outcome    TEXT    NOT NULL DEFAULT '' CHECK (outcome IN ('', 'ready', 'same', 'nothing', 'unproven', 'no_lines')),
    lines      INTEGER NOT NULL DEFAULT 0 CHECK (lines >= 0),
    like_kind  TEXT    NOT NULL DEFAULT '' CHECK (length(like_kind) <= 64),
    not_like   TEXT    NOT NULL DEFAULT '' CHECK (length(not_like) <= 64),
    looked_at  TEXT
);
