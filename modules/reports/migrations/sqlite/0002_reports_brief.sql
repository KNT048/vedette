-- +goose Up
-- brief_recipients: the recipients who get the management page alone (a part of recipients). draft_note and draft_hidden are what a
-- person changes in the next report before it goes: a note to management, cleared once a report carrying it was sent, and the keys of
-- the decisions left out until they are shown again; draft_at marks their last save. The module checks their values where it writes them (definition.go, draft.go).
ALTER TABLE rep_definition ADD COLUMN brief_recipients TEXT NOT NULL DEFAULT '[]';
ALTER TABLE rep_definition ADD COLUMN draft_note TEXT NOT NULL DEFAULT '';
ALTER TABLE rep_definition ADD COLUMN draft_at TEXT NOT NULL DEFAULT '';
ALTER TABLE rep_definition ADD COLUMN draft_hidden TEXT NOT NULL DEFAULT '[]';
