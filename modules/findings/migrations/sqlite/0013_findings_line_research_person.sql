-- +goose Up
-- A reading the shared research feed gives (findings P-14) may rest on a quote the feed's maintainer read on the page by eye, for a page
-- no program can read: its quote check is 'person'. The quote_check CHECK of fnd_line_research lists every value, so the table is rebuilt
-- with the standard SQLite rebuild (same columns, foreign key and CHECKs; no index, trigger, view or foreign key refers to it).
-- Forward-only: there is no Down section.
CREATE TABLE fnd_line_research_new (
    statement_key TEXT NOT NULL PRIMARY KEY REFERENCES fnd_line_statement (statement_key) ON DELETE CASCADE,
    layer TEXT NOT NULL CHECK (layer IN ('quick', 'strong')), quote_check TEXT NOT NULL CHECK (quote_check IN ('tool', 'digest', 'live', 'not_found', 'none', 'person')),
    tokens INTEGER NOT NULL CHECK (tokens >= 0), detail TEXT NOT NULL CHECK (json_valid(detail)));
INSERT INTO fnd_line_research_new (statement_key, layer, quote_check, tokens, detail) SELECT statement_key, layer, quote_check, tokens, detail FROM fnd_line_research;
DROP TABLE fnd_line_research;
ALTER TABLE fnd_line_research_new RENAME TO fnd_line_research;
