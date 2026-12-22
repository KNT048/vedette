-- +goose Up
-- How many of a call's input tokens the provider read from its prompt cache (part of tokens_in, billed at a fraction of the price), as
-- it reports them; 0 when it reports none. Beside the row like outcome, stop and retried, not part of the hash. An earlier release does
-- not read it. Forward-only: there is no Down section.
ALTER TABLE ai_activity ADD COLUMN tokens_cached INTEGER NOT NULL DEFAULT 0;
