-- +goose Up
-- Forward-only: there is no Down section.
-- Every skipped step says why it did not run (invariant runs.skipped_steps_have_a_cause). A step skipped before steps had a cause
-- is given the cause its note states, in this order: a note that says there was nothing to do (or a setting turned it off, or an
-- earlier result was reused) is not_needed; a note that names an earlier step that did not run or finish is upstream_not_run; a
-- note that names a time limit is no_time; any other note that says the step did not run or scan names an engine that could not
-- run it (busy, still starting, an image not pulled, no probe log). A note that says none of these had nothing to do.
UPDATE core_run_step SET cause = CASE
    WHEN note LIKE 'Not needed%' OR note LIKE '%no services were identified%' OR note LIKE '%found no open%port%'
        OR note LIKE '%no open TCP port%' OR note LIKE '%turned off%' OR note LIKE '%module is off%' OR note LIKE '%did not scan again%'
        OR note LIKE '%more ports than a normal box%' OR note LIKE '%more than a normal box exposes%'
        OR note LIKE '%no address of this domain%' THEN 'not_needed'
    WHEN note LIKE '%did not run or did not finish%' OR note LIKE 'Not run: %did not finish%' OR note LIKE '%its port scan did not run%'
        OR note LIKE '%service identification did not run%' OR note LIKE '%did not run%did not run%' THEN 'upstream_not_run'
    WHEN note LIKE '%did not finish within%' OR note LIKE '%too little time%' OR note LIKE '%time left%' OR note LIKE '%ran out%'
        THEN 'no_time'
    WHEN note LIKE '%did not run%' OR note LIKE '%did not scan%' OR note LIKE 'Not run%' OR note LIKE '%busy%'
        THEN 'engine_unavailable'
    ELSE 'not_needed' END
WHERE status = 'skipped' AND cause IS NULL;

-- A run that ended done while a step that should have run did not is partly done (invariant runs.done_ran_every_step), with the
-- error a run ending now gets: how many steps did not run and the note of the first.
UPDATE core_run SET status = 'partial', error = substr((
    SELECT CASE WHEN count(*) = 1 THEN '1 step did not run' ELSE count(*) || ' steps did not run' END
        || COALESCE(': ' || (SELECT f.note FROM core_run_step f WHERE f.run_id = core_run.id AND f.cause IS NOT NULL
            AND f.cause <> 'not_needed' AND f.note IS NOT NULL ORDER BY f.seq LIMIT 1), '')
    FROM core_run_step s WHERE s.run_id = core_run.id AND s.cause IS NOT NULL AND s.cause <> 'not_needed'), 1, 1000)
WHERE status = 'done' AND EXISTS (SELECT 1 FROM core_run_step s WHERE s.run_id = core_run.id
    AND s.cause IS NOT NULL AND s.cause <> 'not_needed');
