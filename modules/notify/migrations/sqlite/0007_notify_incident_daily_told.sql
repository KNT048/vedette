-- +goose Up
-- daily_summary_id: the daily summary that told an incident an alert trigger held back (#1383), set once a channel delivered it, so the
-- next summaries do not count it again while it repeats. NULL: not told by a daily summary. Add-only and forward-only.
ALTER TABLE notify_incident ADD COLUMN daily_summary_id TEXT;
