-- +goose Up
-- Forward-only: there is no Down section.
-- Every skipped step says why it did not run (invariant runs.skipped_steps_have_a_cause). A step skipped before steps had a cause
-- is given the cause its note states; a step whose note names no failure had nothing to do.
UPDATE core_run_step SET cause = CASE
    WHEN note LIKE '%busy%' THEN 'engine_unavailable'
    WHEN note LIKE '%did not run%did not run%' OR note LIKE '%did not run or did not finish%' THEN 'upstream_not_run'
    WHEN note LIKE '%too little time%' OR note LIKE '%time left%' OR note LIKE '%ran out%' THEN 'no_time'
    ELSE 'not_needed' END
WHERE status = 'skipped' AND cause IS NULL;

-- A run that ended done while a step that should have run did not is partly done (invariant runs.done_ran_every_step).
UPDATE core_run SET status = 'partial'
WHERE status = 'done' AND EXISTS (SELECT 1 FROM core_run_step s WHERE s.run_id = core_run.id
    AND s.status = 'skipped' AND s.cause IS NOT NULL AND s.cause <> 'not_needed');
