-- +goose Up
-- Runs gain a priority, lane slots and step causes (core/run). Forward-only: there is no Down section.
--
-- priority: 0 a person's run (or a run under one), 1 a scheduled run, 2 background work; the queue starts the lowest first, then the
-- oldest. slot: the slot of its lane a live run holds (0 for any run, 1 only for a person's run in a lane with a person slot); NULL
-- while it is not live. cause: why a skipped step did not run (not_needed, no_time, engine_unavailable, waited_too_long,
-- upstream_not_run, not_reached). The columns are added plain (docs/DATA_MODEL.md section 6, rule 10): core/run validates them where
-- it writes them, and the self-check counts a value outside them (runs.known_priority_slot_and_cause).

ALTER TABLE core_run ADD COLUMN priority INTEGER NOT NULL DEFAULT 2;

ALTER TABLE core_run ADD COLUMN slot INTEGER;

ALTER TABLE core_run_step ADD COLUMN cause TEXT;

-- One live run per slot of a lane, held by the database. A live row that names no slot (written by a release before slots) counts as
-- slot 0, so that release still runs one at a time per lane.
DROP INDEX core_run_live;

UPDATE core_run SET slot = 0 WHERE status IN ('running', 'stopping');

-- The vulnerability checks get a lane of their own: lane nuclei is the scan worker's template engine.
UPDATE core_run SET lane = 'scan' WHERE module = 'scan' AND lane = 'nuclei';

CREATE UNIQUE INDEX core_run_live ON core_run (lane, COALESCE(slot, 0)) WHERE status IN ('running', 'stopping');

-- The order the dispatcher reads a lane's queue in.
CREATE INDEX core_run_queue_idx ON core_run (lane, status, priority, queued_at);

UPDATE core_run SET priority = CASE
    WHEN trigger = 'manual' AND requested_by <> 'system' THEN 0
    WHEN trigger = 'schedule' THEN 1
    ELSE 2 END
WHERE parent_id IS NULL;

-- A run under another takes its root's priority (a run tree is at most 8 deep, core/run tree).
UPDATE core_run SET priority = COALESCE((
    WITH RECURSIVE up(id, parent_id, depth) AS (
        SELECT r.id, r.parent_id, 0 FROM core_run r WHERE r.id = core_run.parent_id
        UNION ALL
        SELECT p.id, p.parent_id, up.depth + 1 FROM core_run p JOIN up ON p.id = up.parent_id WHERE up.depth < 8)
    SELECT root.priority FROM up JOIN core_run root ON root.id = up.id WHERE up.parent_id IS NULL), priority)
WHERE parent_id IS NOT NULL;

-- No ended run keeps a step that waits for a turn it will never get: a step whose work was all done is done, any other is skipped as
-- not reached. A stopped run keeps its steps: a person can resume it and it goes on from them.
UPDATE core_run_step SET status = 'done', ended_at = (SELECT r.ended_at FROM core_run r WHERE r.id = core_run_step.run_id)
WHERE status IN ('queued', 'running') AND total > 0 AND done = total
    AND run_id IN (SELECT id FROM core_run WHERE status IN ('done', 'partial', 'failed'));

UPDATE core_run_step SET status = 'skipped', cause = 'not_reached',
    note = COALESCE(note, 'Not reached: the run ended before this step.'),
    ended_at = (SELECT r.ended_at FROM core_run r WHERE r.id = core_run_step.run_id)
WHERE status IN ('queued', 'running', 'waiting')
    AND run_id IN (SELECT id FROM core_run WHERE status IN ('done', 'partial', 'failed'));

-- A step skipped before causes existed was skipped because there was nothing for it to do: every skipped step has a cause.
UPDATE core_run_step SET cause = 'not_needed' WHERE status = 'skipped' AND cause IS NULL;
