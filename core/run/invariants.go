package run

import "strings"

// Invariant is a read-only query over the database that counts the rows breaking one rule of runs; 0 is healthy. The box's
// self-check runs them after every deploy, and the tests run them on every state they make.
type Invariant struct {
	Name  string
	Rule  string
	Query string
}

func quoted(ss ...Status) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = "'" + string(s) + "'"
	}
	return strings.Join(q, ", ")
}

func quotedCauses() string {
	q := make([]string, len(Causes))
	for i, c := range Causes {
		q[i] = "'" + string(c) + "'"
	}
	return strings.Join(q, ", ")
}

// Invariants are the rules of the runs tables. That no run is running or stopping right after a start is a rule of Recover,
// proved by its tests: a database read while the box runs has live runs by design.
var Invariants = []Invariant{
	{
		Name: "runs.one_live_per_slot",
		Rule: "at most one run is running or stopping in each slot of a lane (a run without a slot is in slot 0)",
		Query: `SELECT count(*) FROM (SELECT lane FROM core_run WHERE status IN (` + quoted(Running, Stopping) + `)
			GROUP BY lane, COALESCE(slot, 0) HAVING count(*) > 1)`,
	},
	{
		Name:  "runs.person_slot_only_for_people",
		Rule:  "only a person's run holds the person slot of a lane",
		Query: `SELECT count(*) FROM core_run WHERE status IN (` + quoted(Running, Stopping) + `) AND slot = 1 AND priority <> 0`,
	},
	{
		Name:  "runs.ended_have_ended_at",
		Rule:  "a run has an end time exactly when it has ended",
		Query: `SELECT count(*) FROM core_run WHERE (status IN (` + quoted(Done, Partial, Failed, Stopped) + `)) <> (ended_at IS NOT NULL)`,
	},
	{
		Name:  "runs.waiting_for_only_while_waiting",
		Rule:  "a run says what it waits for exactly while it waits",
		Query: `SELECT count(*) FROM core_run WHERE (status = '` + string(Waiting) + `') <> (waiting_for IS NOT NULL)`,
	},
	{
		Name: "runs.known_status",
		Rule: "every run is in one of the eight run states, and every step in one of them or skipped",
		Query: `SELECT (SELECT count(*) FROM core_run WHERE status NOT IN (` + quoted(Statuses...) + `))
			+ (SELECT count(*) FROM core_run_step WHERE status NOT IN (` + quoted(StepStatuses...) + `))`,
	},
	{
		Name: "runs.done_ran_every_step",
		Rule: "a done run has no step that should have run and did not",
		Query: `SELECT count(*) FROM core_run r WHERE r.status = '` + string(Done) + `' AND EXISTS (SELECT 1 FROM core_run_step s WHERE s.run_id = r.id
			AND s.cause IS NOT NULL AND s.cause <> '` + string(CauseNotNeeded) + `')`,
	},
	{
		Name: "runs.ended_steps_closed",
		Rule: "no step of an ended run is running or waits for a turn, except the steps a stopped run keeps to be resumed",
		Query: `SELECT count(*) FROM core_run_step s JOIN core_run r ON r.id = s.run_id WHERE r.status IN (` + quoted(Done, Partial, Failed, Stopped) + `)
			AND (s.status IN (` + quoted(Running, Stopping) + `) OR (s.status IN (` + quoted(Queued, Waiting) + `) AND r.status <> '` + string(Stopped) + `'))`,
	},
	{
		Name: "runs.known_priority_slot_and_cause",
		Rule: "a run has one of the three priorities and holds a slot of its lane (0 or 1) only while it is live, and a step's cause is a known one",
		Query: `SELECT (SELECT count(*) FROM core_run WHERE priority NOT IN (0, 1, 2)
				OR (slot IS NOT NULL AND (slot NOT IN (0, 1) OR status NOT IN (` + quoted(Running, Stopping) + `))))
			+ (SELECT count(*) FROM core_run_step WHERE cause IS NOT NULL AND cause NOT IN (` + quotedCauses() + `))`,
	},
	{
		Name:  "runs.skipped_steps_have_a_cause",
		Rule:  "a skipped step says why it did not run: it has a cause",
		Query: `SELECT count(*) FROM core_run_step WHERE status = '` + string(Skipped) + `' AND cause IS NULL`,
	},
	{
		Name: "runs.progress_is_the_sum_of_steps",
		Rule: "a run with steps counts the work of its steps",
		Query: `SELECT count(*) FROM core_run r JOIN (SELECT run_id, sum(total) AS total, sum(done) AS done FROM core_run_step GROUP BY run_id) s
			ON s.run_id = r.id WHERE r.total <> s.total OR r.done <> s.done`,
	},
}
