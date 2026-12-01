-- +goose Up
-- The Findings page's first lists' last answers (By device, By fix, Not decided and Review AI answers, their first page, and the counts
-- beside them), kept across a restart: the page shows them at once while the next ones are computed in the background (keptreads.go).
-- One row per list state. shape is the Go type's field set the body was written with: a body of another shape is not read. body holds
-- what the list shows; it goes with the database like the findings it lists.
-- Add-only, forward-only: there is no Down section.
CREATE TABLE fnd_reads_kept (
    key TEXT NOT NULL PRIMARY KEY,
    shape TEXT NOT NULL,
    body TEXT NOT NULL CHECK (json_valid(body)),
    generated_at TEXT NOT NULL);
