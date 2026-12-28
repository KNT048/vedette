-- +goose Up
-- What a person said is theirs: a sign-in ("signin": who from address, or from anywhere when address is '') or a computer that is meant
-- to look at the others ("scan": address); an open vocabulary. Vedette does not ask about it again until until_at. Forward-only: there is no Down section.
CREATE TABLE logs_known (
    id         TEXT NOT NULL PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 16 AND kind NOT GLOB '*[^a-z_]*'),
    source_id  TEXT NOT NULL CHECK (length(source_id) <= 64),
    who        TEXT NOT NULL CHECK (length(who) <= 64),
    account    TEXT NOT NULL CHECK (length(account) <= 64),
    address    TEXT NOT NULL CHECK (length(address) <= 45),
    until_at   TEXT NOT NULL CHECK (until_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 320),
    UNIQUE (kind, source_id, who, address)
);
