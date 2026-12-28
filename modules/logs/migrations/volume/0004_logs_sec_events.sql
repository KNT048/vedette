-- +goose Up
-- What the lines say happened (modules/logs/signature, Event) and what the rules made of it (modules/logs/story). Every text was written
-- by a device or by whoever talked to it. All tables are bounded: the purge job enforces the numbers, a batch never counts rows.
-- Add-only (an older binary ignores the tables). Forward-only: there is no Down section.

-- One row per event, or per many alike in a short time (fold is what makes them alike; NULL once the row takes no more lines). seq is the change
-- counter: a row that takes more lines gets the next one, so "seq greater than the cursor" is everything the rules have not seen, in
-- the order of the lines. type is an open vocabulary: what a line says (signin, account_added, …) or what the box noted itself (scan,
-- listed, report, answer, learned). who is the account as the rules compare it. detail holds the fields only the rules read, as
-- JSON. line_first, line_last and line_at name stored lines (0: the source does not save them). actor and story are written by the rules.
-- Kept 30 days, or as long as the source keeps its lines when that is less; at most 300,000 rows (refused sign-ins go first).
CREATE TABLE logs_sec_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT, -- never reused: a story is named after its first row
    seq        INTEGER NOT NULL UNIQUE,
    first_at   TEXT    NOT NULL CHECK (first_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    at         TEXT    NOT NULL CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    source_id  TEXT    NOT NULL CHECK (length(source_id) <= 64),
    type       TEXT    NOT NULL CHECK (length(type) BETWEEN 1 AND 40 AND type NOT GLOB '*[^a-z_]*'),
    ok         INTEGER NOT NULL CHECK (ok IN (0, 1)),
    class      TEXT    NOT NULL CHECK (length(class) <= 16),
    action     TEXT    NOT NULL CHECK (length(action) <= 16),
    admin      INTEGER NOT NULL CHECK (admin IN (0, 1)),
    account    TEXT    NOT NULL CHECK (length(account) <= 64),
    who        TEXT    NOT NULL CHECK (length(who) <= 64),
    from_ip    TEXT    NOT NULL CHECK (length(from_ip) <= 45),
    object     TEXT    NOT NULL CHECK (length(object) <= 120),
    detail     TEXT    NOT NULL CHECK (json_valid(detail) AND length(detail) <= 4096),
    count      INTEGER NOT NULL CHECK (count > 0),
    line_first INTEGER NOT NULL CHECK (line_first >= 0),
    line_last  INTEGER NOT NULL CHECK (line_last >= 0),
    line_at    TEXT    NOT NULL,
    fold       TEXT    UNIQUE CHECK (fold IS NULL OR length(fold) BETWEEN 1 AND 200),
    actor      TEXT    NOT NULL DEFAULT '' CHECK (length(actor) <= 200),
    story      TEXT    NOT NULL DEFAULT '' CHECK (length(story) <= 96)
);

CREATE INDEX logs_sec_events_at ON logs_sec_events (at);

CREATE INDEX logs_sec_events_source ON logs_sec_events (source_id, type, at);

-- The latest accepted and refused sign-in of a source, without walking the rows of the other outcome.
CREATE INDEX logs_sec_events_signin ON logs_sec_events (source_id, ok, at) WHERE type = 'signin';

CREATE INDEX logs_sec_events_actor ON logs_sec_events (actor, at) WHERE actor <> '';

CREATE INDEX logs_sec_events_story ON logs_sec_events (story) WHERE story <> '';

-- The rows that still take lines, by account and outcome: a sign-in of the other outcome ends them. ok is in the key so that a
-- flood of refused rows of one account is not walked to find no accepted one.
CREATE INDEX logs_sec_events_open ON logs_sec_events (source_id, who, ok) WHERE fold IS NOT NULL;

-- One row. epoch is random and made with the database: it is part of every story id, so a new logs.db (it is not in the backup) never
-- repeats the id of an old story. seq is the last change counter handed out, cursor the last one the rules have seen. medium_day and medium_count
-- count the medium stories told in a day.
CREATE TABLE logs_sec_state (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    epoch        TEXT    NOT NULL CHECK (length(epoch) = 8),
    seq          INTEGER NOT NULL CHECK (seq >= 0),
    cursor       INTEGER NOT NULL CHECK (cursor >= 0),
    medium_day   TEXT    NOT NULL DEFAULT '',
    medium_count INTEGER NOT NULL DEFAULT 0
);

INSERT INTO logs_sec_state (id, epoch, seq, cursor) VALUES (1, lower(hex(randomblob(4))), 0, 0);

-- Events per hour, source and class of quota (refused, accepted, plain, weighty): kept is what got a row, over what was only counted.
-- Kept 8 days.
CREATE TABLE logs_sec_quota (
    hour      INTEGER NOT NULL, -- unix seconds / 3600
    source_id TEXT    NOT NULL CHECK (length(source_id) BETWEEN 1 AND 64),
    class     TEXT    NOT NULL CHECK (length(class) BETWEEN 1 AND 16),
    kept      INTEGER NOT NULL CHECK (kept >= 0),
    over      INTEGER NOT NULL CHECK (over >= 0),
    PRIMARY KEY (hour, source_id, class)
) WITHOUT ROWID;

-- The live stories, as the rules hold them (state is story.Story as JSON). Removed 72 hours after their last step, 30 days while a
-- question is open; at most 2,000.
CREATE TABLE logs_story (
    id        TEXT    NOT NULL PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 96),
    kind      TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 16),
    key       TEXT    NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
    opened_at TEXT    NOT NULL,
    last_at   TEXT    NOT NULL,
    level     INTEGER NOT NULL CHECK (level BETWEEN 0 AND 4),
    rev       INTEGER NOT NULL,
    state     TEXT    NOT NULL CHECK (json_valid(state))
) WITHOUT ROWID;

CREATE INDEX logs_story_last ON logs_story (last_at);

-- Who is behind an address of the office network (a VPN session), and where an account last signed in from. 72 hours; at most 10,000.
CREATE TABLE logs_link (
    kind      TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 16),
    key       TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
    value     TEXT NOT NULL CHECK (length(value) <= 45),
    who       TEXT NOT NULL CHECK (length(who) <= 64),
    source_id TEXT NOT NULL CHECK (length(source_id) <= 64),
    at        TEXT NOT NULL,
    PRIMARY KEY (kind, key)
) WITHOUT ROWID;

-- What has been seen before and is therefore ordinary: the places an account signs in from, who downloads the settings, … days counts
-- different UTC days; flags are story.HabitInHigh, HabitNo and HabitYes. Kept 90 days after the last sighting; at most 20,000.
CREATE TABLE logs_habit (
    kind     TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 16),
    who      TEXT    NOT NULL CHECK (length(who) BETWEEN 1 AND 200),
    value    TEXT    NOT NULL CHECK (length(value) <= 120),
    first_at TEXT    NOT NULL,
    last_at  TEXT    NOT NULL,
    days     INTEGER NOT NULL CHECK (days > 0),
    flags    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, who, value)
) WITHOUT ROWID;

CREATE INDEX logs_habit_last ON logs_habit (last_at);

-- Events that wait for what follows (a log server taken away and added again; the copy a standby unit reports). At most 1,000.
CREATE TABLE logs_hold (
    event_id INTEGER NOT NULL PRIMARY KEY,
    due_at   TEXT    NOT NULL,
    why      TEXT    NOT NULL CHECK (length(why) <= 40),
    key      TEXT    NOT NULL CHECK (length(key) <= 400),
    row      TEXT    NOT NULL CHECK (json_valid(row))
);

-- 1 from when a hit is stored until it was announced: a restart in between leaves it, and the next pass announces it. The hits already
-- there, and those an older binary stores, count as announced.
ALTER TABLE logs_ioc_hits ADD COLUMN unannounced INTEGER NOT NULL DEFAULT 0;
