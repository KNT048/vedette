-- +goose Up
-- A profile's own monthly limit became optional. Until then the profile form filled 6,000,000 tokens into every profile, the box's
-- default budget, so almost no profile chose that limit: it was the default carried along. Those limits become "no own limit"
-- (stored as 150,000,000, the highest box budget, which never stops a call before the box's budget does), so raising the box's budget
-- lets the AI run at once. Any other limit was chosen by an administrator and is kept. Data only, no schema change: an earlier
-- release reads 150,000,000 as a limit the box's budget always reaches first. Forward-only: there is no Down section.
UPDATE ai_profile SET monthly_budget = 150000000 WHERE monthly_budget = 6000000;
