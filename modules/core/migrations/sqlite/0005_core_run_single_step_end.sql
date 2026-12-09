-- +goose Up
-- Forward-only: there is no Down section.
-- Older releases left the one step of the weekly scan of every port of a device (sensor-active all_ports) and of an SNMP round
-- (sensor-active snmp_read) open when the run ended, and 0003 closed it as not reached. That step is the run's whole work: a run
-- that started did it, and it ended the way the run ended, as a run ending now records it (each open step takes the run's status,
-- and its error as the note). Only those two kinds: current code ends their step with the run, while a single step of another
-- kind closed as not reached may really not have been reached.

-- A done round that 0004 made partly done only because of that step is done again.
UPDATE core_run SET status = 'done', error = NULL
WHERE module = 'sensor-active' AND kind IN ('all_ports', 'snmp_read') AND status = 'partial' AND started_at IS NOT NULL
    AND error = '1 step did not run: Not reached: the run ended before this step.'
    AND (SELECT count(*) FROM core_run_step s WHERE s.run_id = core_run.id) = 1
    AND EXISTS (SELECT 1 FROM core_run_step s WHERE s.run_id = core_run.id
        AND s.status = 'skipped' AND s.cause = 'not_reached' AND s.started_at IS NULL);

UPDATE core_run_step SET
    status = (SELECT r.status FROM core_run r WHERE r.id = core_run_step.run_id),
    cause = NULL,
    note = (SELECT CASE WHEN r.status = 'done' THEN NULL ELSE r.error END FROM core_run r WHERE r.id = core_run_step.run_id),
    started_at = (SELECT r.started_at FROM core_run r WHERE r.id = core_run_step.run_id)
WHERE status = 'skipped' AND cause = 'not_reached' AND started_at IS NULL
    AND run_id IN (SELECT r.id FROM core_run r WHERE r.module = 'sensor-active' AND r.kind IN ('all_ports', 'snmp_read')
        AND r.status IN ('done', 'partial', 'failed') AND r.started_at IS NOT NULL
        AND (SELECT count(*) FROM core_run_step s WHERE s.run_id = r.id) = 1);
