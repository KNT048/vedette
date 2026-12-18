-- +goose Up
-- How a question was answered (findings M-3a): only a person's own answer to the question is their word on its pair.
--   answered_how  person    the person answered the question itself
--                 ignored   Ignore questions answered every question of a line: no word on any pair
--                 proposal  a person took the AI's proposal: the AI's reading, not the person's own answer
--                 accepted  a person accepted the risk of the question's finding
-- NULL: not answered, or answered before this was kept (read as no person's own answer). Added plain, with no CHECK (the writers set
-- only these values), so a rollback stays safe: an older build ignores the column. A row an older build answered or asked again may
-- keep the value of its answer before; this build reads it only while an answer stands. Forward-only: there is no Down section.
ALTER TABLE fnd_question ADD COLUMN answered_how TEXT;
