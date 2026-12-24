# core/health: contract

What worked and has turned bad is known: one episode per problem, told when a person should act.

## Parts

- `contract.go`: Problem, Check, Registry, Alert, Sink, end reasons. Modules register checks; `cmd/vedette` wires the Sink
  (notify) and the Box. This package imports no module.
- `catalogue.go`: every condition as data. A new condition is an entry here and a check in its module.

## Invariants

- HINV-1: core imports no module.
- HINV-2: a problem is (code, object id). At most one episode of it is open.
- HINV-3: the database is written on transitions only (seen first, opened, raised, told, ended), not on every pass.
- HINV-4: a check that is unknown, or returns an error, opens and ends nothing; the same for one Problem marked Unknown.
  Unknown for 30 minutes is itself a problem.
- HINV-5: only the check that opened an episode ends it by not reporting it, and only for a condition that ends by itself.
- HINV-6: an episode opens after its grace without a break. The start of the grace is stored. A gap of more than 5 minutes
  between passes (sleep, clock jump, restart) starts it again; restarts are counted on their own (box.restarting): a start is recorded as soon as the
  engine runs, not at the first pass, and a box with too many checks and tells at once, quiet time or not.
- HINV-7: nothing opens before setup is complete, or for 30 minutes after an update or a restore.
- HINV-8: a module or part that is off or gone ends its episodes silently. A restore ends all of them silently (restored).
- HINV-9: while a parent (box, internet, module) lasts, its children do not open and send nothing.
- HINV-10: an open alert with no incident, or whose message reached no channel, is tried again with backoff. When channels
  or alert settings start letting it through, what is open goes as one message.
- HINV-11: an incident a person closed is not opened or sent again until the episode has ended.
- HINV-12: only a recovery is told, and only to channels that got the problem.
- HINV-13: the pass itself is watched from outside it; when the database cannot be written, alerts go by Sink.SendDirect.
- HINV-14: a detail holds no secret; the technical lines are scrubbed, capped and bounded in age.
- HINV-15: an episode ends after two passes without its problem, and not during the quiet of HINV-7.
- HINV-16: a check that keeps what it knows in memory answers unknown until it can tell again after a start.
- HINV-17: the problems of accounts are shown to administrators only: in the system log and in their incidents (list, one, counts, handling); a report counts none of them.

## Tables (core module migrations)

- `core_health_episode`: the episodes, pending (no `opened_at`), open and ended. Ended ones: 365 days, at most 20,000 rows.
- `core_health_line`: technical warning and error lines, folded by module, level and message. 30 days, at most 2,000 rows.
- `core_health_state`: small values of the engine that must outlive a restart (last pass, starts, summaries sent).
