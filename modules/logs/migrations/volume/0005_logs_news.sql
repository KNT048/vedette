-- +goose Up
-- What waits for a look of the AI: a kind of message never seen before, one that comes far more often than usual, what the diary shows
-- somebody doing for the first time, and (kind more) how much of one source and day is not listed. key is what makes it one item (kind,
-- source and, for a kind of message or a count, the day). first_at is when a new kind was first seen, told the count when a look last had it. It waits until a look
-- that had it before it has finished (seen_by names that run). sample is the line when none is stored, masked. Every text was written by a
-- device or by whoever talked to it. draw is a random number that
-- decides what gives way when the room of a source is full, so that the writer of the lines cannot. At most 4,000 rows, 30 days, 7 while
-- nobody looks (the purge). logs_news_had keeps the keys taken in for three days, so that none is counted twice. logs_link.since is when a VPN
-- gave the person the address: an earlier line from it is somebody else's (the kind vpnwas keeps who had it before, from since to at). Add-only: an older binary ignores the tables and the column. No Down section.
CREATE TABLE logs_news (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    key       TEXT    NOT NULL UNIQUE CHECK (length(key) BETWEEN 1 AND 400),
    kind      TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 16 AND kind NOT GLOB '*[^a-z_]*'),
    source_id TEXT    NOT NULL CHECK (length(source_id) <= 64),
    at        TEXT    NOT NULL CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    signature TEXT    NOT NULL DEFAULT '' CHECK (length(signature) <= 400), -- of a count of what is not listed: its half
    first_at  TEXT    NOT NULL DEFAULT '',
    told      INTEGER NOT NULL DEFAULT 0 CHECK (told >= 0),
    count     INTEGER NOT NULL DEFAULT 1 CHECK (count > 0),
    event_id  INTEGER NOT NULL DEFAULT 0 CHECK (event_id >= 0), -- the row of the diary, 0 none
    line      INTEGER NOT NULL DEFAULT 0 CHECK (line >= 0),     -- a stored line that shows it, 0 none
    line_at   TEXT    NOT NULL DEFAULT '',
    sample    TEXT    NOT NULL DEFAULT '' CHECK (length(sample) <= 600),
    draw      INTEGER NOT NULL DEFAULT 0,
    seen_by   TEXT    NOT NULL DEFAULT '' CHECK (length(seen_by) <= 64),
    seen_at   TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX logs_news_waiting ON logs_news (id) WHERE seen_by = '';

CREATE INDEX logs_news_at ON logs_news (at);

CREATE TABLE logs_news_had (
    key       TEXT    PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 400),
    half      TEXT    NOT NULL CHECK (half IN ('messages', 'diary')),
    source_id TEXT    NOT NULL CHECK (length(source_id) <= 64),
    day       TEXT    NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]')
);

ALTER TABLE logs_link ADD COLUMN since TEXT NOT NULL DEFAULT '';
