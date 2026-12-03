-- +goose Up
-- Spamhaus DROP is on by default. A box that already holds the row because it was off by default, and whose administrator never
-- turned it on (no pull was ever attempted), starts reading it; a row that was fetched before, or that an administrator
-- switched on and off again after a pull, is left as chosen. A new box has no row yet: the seed inserts it on.
UPDATE feeds_source SET enabled = 1 WHERE id = 'spamhaus-drop' AND builtin = 1 AND enabled = 0 AND last_fetch IS NULL;
