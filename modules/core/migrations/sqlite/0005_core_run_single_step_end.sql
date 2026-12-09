-- +goose Up
-- Forward-only: there is no Down section.
-- Older releases left the one step of a single-step run (the weekly scan of every port of a device, an SNMP round) open when the
-- run ended, and 0003 closed such steps as not reached. That step is the run's whole work: a run that started did it, and it ended
-- the way the run ended, as a run ending now records it (each open step takes the run's status, and its error as the note).

-- A done run that 0004 made partly done only because of that step is done again.
UPDATE core_run SET status = 'done', error = NULL
WHERE status = 'partial' AND started_at IS NOT NULL
    AND error = '1 step did not run: Not reached: the run ended before this step.'
    AND (SELECT count(*) FROM core_run_step s WHERE s.run_id = core_run.id) = 1;

UPDATE core_run_step SET
    status = (SELECT r.status FROM core_run r WHERE r.id = core_run_step.run_id),
    cause = NULL,
    note = (SELECT CASE WHEN r.status = 'done' THEN NULL ELSE r.error END FROM core_run r WHERE r.id = core_run_step.run_id),
    started_at = (SELECT r.started_at FROM core_run r WHERE r.id = core_run_step.run_id)
WHERE status = 'skipped' AND cause = 'not_reached' AND started_at IS NULL
    AND run_id IN (SELECT r.id FROM core_run r WHERE r.status IN ('done', 'partial', 'failed') AND r.started_at IS NOT NULL
        AND (SELECT count(*) FROM core_run_step s WHERE s.run_id = r.id) = 1);
