package run

// OnEnded sets the hook called after a run's end is recorded. Call it before Start.
func OnEnded(m *Manager, fn func(id string)) { m.ended = fn }

// RetryEvery is how often the dispatcher looks at the queue without being kicked.
const RetryEvery = retryEvery

// OrphanAfter is how long a run may say running with nothing executing it before it is reported.
const OrphanAfter = orphanAfter
