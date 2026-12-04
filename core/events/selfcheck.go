package events

import "github.com/knt048/vedette/core/selfcheck"

// The rules of the event log are part of the box's self-check: an event a durable subscriber has not handled ten minutes after it
// was written (the subscriber fails on it, or does not run), a durable subscriber that has failed on every call for an hour (it gives
// its events up once it has failed for a day), and an event given up in the last week, are counted.
func init() {
	selfcheck.Register(selfcheck.Invariant{Name: "events.delivery_stalled", Query: `SELECT count(*) FROM core_event_log l
		WHERE l.at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-10 minutes')
		AND EXISTS (SELECT 1 FROM core_event_cursor c WHERE c.seq < l.seq AND instr(c.names, ',' || l.name || ',') > 0)`})
	selfcheck.Register(selfcheck.Invariant{Name: "events.reader_failing", Query: `SELECT count(*) FROM core_event_cursor
		WHERE failing_since < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 hour')`})
	selfcheck.Register(selfcheck.Invariant{Name: "events.given_up", Query: `SELECT coalesce(sum(skipped), 0) FROM core_event_cursor
		WHERE skipped_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-7 days')`})
}
