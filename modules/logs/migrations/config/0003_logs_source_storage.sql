-- +goose Up
-- Each source keeps its lines by its own rules (S-LOG-1): save_lines = 0 reads the lines (matching, counters, alerts) and stores none;
-- keep_hours is how long a stored line is kept; max_bytes is about how much disk space its lines may take, NULL = no limit of its own.
-- The columns are plain (an added column with a CHECK makes a release unsafe to roll back): the module validates what it writes.
-- A box that has sources keeps the retention it chose for them. Forward-only: there is no Down section.
ALTER TABLE logs_sources ADD COLUMN save_lines INTEGER NOT NULL DEFAULT 1;
ALTER TABLE logs_sources ADD COLUMN keep_hours INTEGER NOT NULL DEFAULT 720;
ALTER TABLE logs_sources ADD COLUMN max_bytes INTEGER;
UPDATE logs_sources SET keep_hours = 24 * (SELECT days FROM logs_retention WHERE id = 1);

-- The same rules for lines that no row of logs_sources stands for: 'span' (what the sensor reads on a mirror port; off until an
-- administrator turns it on, INV-2) and each deleted source whose lines are still kept (its row goes with its last line).
CREATE TABLE logs_other_sources (
    id         TEXT    NOT NULL PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    name       TEXT    NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    save_lines INTEGER NOT NULL CHECK (save_lines IN (0, 1)),
    keep_hours INTEGER NOT NULL CHECK (keep_hours > 0),
    max_bytes  INTEGER CHECK (max_bytes IS NULL OR max_bytes > 0)
) WITHOUT ROWID;
INSERT INTO logs_other_sources (id, name, save_lines, keep_hours, max_bytes) VALUES ('span', 'Mirror port (SPAN)', 0, 168, NULL);

-- logs_retention.max_bytes is now the lower shared limit an administrator chose; NULL = automatic (70% of the space free for logs).
-- The 4 GB every box got by default was not a choice, so it becomes automatic.
UPDATE logs_retention SET max_bytes = NULL WHERE max_bytes = 4000000000;
