-- +goose Up
-- The findings lists' last answers (By device, By fix, Needs your input, Possible, Review AI answers, a finding's view), kept across a
-- restart: each list shows its answer at once while the next one is computed in the background (keptreads.go). One row per list
-- state a person asked for (the list and its filter and page). shape is the Go type's field set the body was written with: a body of
-- another shape is not read. body holds what the list shows; it goes with the database like the findings it lists.
-- Add-only, forward-only: there is no Down section.
CREATE TABLE fnd_reads_kept (
    key TEXT NOT NULL PRIMARY KEY,
    shape TEXT NOT NULL,
    body TEXT NOT NULL CHECK (json_valid(body)),
    generated_at TEXT NOT NULL,
    asked_at TEXT NOT NULL);
