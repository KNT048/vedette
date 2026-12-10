-- +goose Up
-- A person's mitigation is a state Vedette checks and comes back to, never a quiet close (findings M-3):
--   review_at          the day the measure is due for review (YYYY-MM-DD, UTC); set exactly while the finding is handled as mitigated.
--   review_told        1 once the reminder of that day went out; a mitigation marked again starts a new review.
--   mitigation_seen_at the time of the newest network reading after the mark that still reached the flaw (a banner, a safe check).
--   mitigation_seen    what saw it, for display.
-- The columns are added plain, so a rollback stays safe; Finding.Validate checks the values where the module writes them, and the
-- selfcheck findings.mitigation_marks the pairing rules. Forward-only: there is no Down section.
ALTER TABLE fnd_finding ADD COLUMN review_at TEXT;
ALTER TABLE fnd_finding ADD COLUMN review_told INTEGER NOT NULL DEFAULT 0;
ALTER TABLE fnd_finding ADD COLUMN mitigation_seen_at TEXT;
ALTER TABLE fnd_finding ADD COLUMN mitigation_seen TEXT;

-- A mitigation marked before this rule is due for review 90 days after it was marked, and at least a week after the update, so an
-- update does not remind of every older mitigation at once.
UPDATE fnd_finding SET review_at = max(date(resolved_at, '+90 days'), date('now', '+7 days')) WHERE resolution = 'mitigated';
