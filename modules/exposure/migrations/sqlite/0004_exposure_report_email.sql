-- +goose Up
-- report_email: after each scan of the target (scheduled or Scan now) the box emails the scan's report to the recipients of the email
-- alert channel. Off by default. Kept with the target's deep-scan settings, which the same dialog edits. Forward-only.
ALTER TABLE exp_deep_setting ADD COLUMN report_email INTEGER NOT NULL DEFAULT 0; -- 0 or 1, written by PutDeepSettings (boolInt) and read as "IS 1"
