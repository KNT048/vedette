-- +goose Up
-- Home's last answer (GET /findings/overview), kept across a restart: Home shows it at once while the next one is computed in the
-- background (overview.go). One row. shape is the Go type's field set the body was written with: a body of another shape is not read.
-- body holds what Home shows (counts, the devices of "Fix first"); it goes with the database like the findings it counts.
-- Add-only, forward-only: there is no Down section.
CREATE TABLE fnd_overview_kept (
    id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    shape TEXT NOT NULL,
    notify_on INTEGER NOT NULL CHECK (notify_on IN (0, 1)),
    body TEXT NOT NULL CHECK (json_valid(body)),
    generated_at TEXT NOT NULL);
