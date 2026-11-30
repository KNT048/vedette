-- +goose Up
-- A profile's own monthly limit becomes optional and has no upper bound: own_limit holds it, NULL = none (the box's budget alone, or
-- only the provider's limits when the box's budget is unlimited). The column is plain (no CHECK): the module validates what it writes
-- (a whole number of at least 1). monthly_budget stays for a release before this one, which reads it; the module keeps writing it
-- within that release's range (the limit, or its highest value 150,000,000 for none or more).
-- Until now the profile form filled 6,000,000 tokens into every profile, the box's default budget, so almost no profile chose that
-- value: it becomes none, and raising the box's budget lets the AI run at once. Any other limit was chosen and is kept.
-- Forward-only: there is no Down section.
ALTER TABLE ai_profile ADD COLUMN own_limit INTEGER;
UPDATE ai_profile SET own_limit = monthly_budget WHERE monthly_budget <> 6000000;
