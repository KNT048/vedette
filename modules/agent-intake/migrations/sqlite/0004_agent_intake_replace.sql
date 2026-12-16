-- +goose Up
-- run_since: when the node's current unbroken run of calls began (a run breaks when the gap between two calls is more than three of
-- the node's own call intervals; service.go touch, ingest.go markResult). A dead agent of the same machine is replaced only by a node
-- that has been calling without a break for the whole silence window (replace.go). Nodes that exist now start at their enrolment: a
-- node that still called after that is no more silent than that.
-- replaced_at: when the node replaced a dead agent of its machine; neither it nor the node it replaced is replaced again for a week.
-- Forward-only: there is no Down section; an older build ignores the columns.
ALTER TABLE intake_osquery_nodes ADD COLUMN run_since TEXT;
ALTER TABLE intake_osquery_nodes ADD COLUMN replaced_at TEXT;
UPDATE intake_osquery_nodes SET run_since = enrolled_at;
