-- +goose Up
-- When a fact a node's software list is built from changed without a list in the same request (its running kernel, its Windows release
-- or update revision): config asks for the software queries every minute until a list built with it is taken, or reportWindow passed.
-- NULL when none is open. Forward-only: there is no Down section; an older build ignores the column.
ALTER TABLE intake_osquery_nodes ADD COLUMN refresh_at TEXT;
