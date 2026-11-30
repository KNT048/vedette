-- +goose Up
-- The runs of a background AI job on the same input, per day (guards.go repeat limit): a job that a retry, a restart or a scheduler
-- runs again on the same input again and again is stopped after the limit for the rest of the day. Only today's and yesterday's rows
-- are kept. A new table: an earlier release does not read it. Forward-only: there is no Down section.
CREATE TABLE ai_run_key (
    day  TEXT    NOT NULL CHECK (length(day) = 10),             -- YYYY-MM-DD in the box time zone
    job  TEXT    NOT NULL CHECK (length(job) BETWEEN 1 AND 40),
    key  TEXT    NOT NULL CHECK (length(key) = 64),             -- sha256 of the job's instructions and data
    runs INTEGER NOT NULL CHECK (runs >= 1),
    PRIMARY KEY (day, job, key)
) WITHOUT ROWID;
