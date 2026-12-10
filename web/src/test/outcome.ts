// An `outcome` as the box answers it for a person's write (web/src/lib/outcome.ts), for tests: settled and nothing changed unless
// `over` says otherwise; `closed: ['CVE-…']` is the shorthand for a count with those ids.
import type { Outcome } from '@/lib/outcome'

type Ids = string[] | Outcome['closed']
const ids = (v: Ids | undefined) => (Array.isArray(v) ? { count: v.length, cves: v.slice(0, 5) } : v ?? { count: 0, cves: [] })

export function outcome(over: Omit<Partial<Outcome>, 'opened' | 'closed' | 'handled' | 'reopened' | 'questions'> & {
  opened?: Ids; closed?: Ids; handled?: Ids; reopened?: Ids; questions?: Partial<Outcome['questions']>
} = {}): Outcome {
  const { opened, closed, handled, reopened, questions, ...rest } = over
  const o: Outcome = {
    state: 'settled', since: '2026-12-10T09:21:00.000Z', devices: ['a-1'], opened: ids(opened), closed: ids(closed), handled: ids(handled), reopened: ids(reopened),
    questions: { open: 0, added: 0, removed: 0, asked_again: 0, reason: '', ...questions }, other_changes: false, ...rest,
  }
  const changed = o.opened.count + o.closed.count + o.handled.count + o.reopened.count + o.questions.added + o.questions.asked_again + (o.questions.removed ?? 0) > 0
  return o.state === 'settled' && !changed && o.unchanged_why === undefined ? { ...o, unchanged_why: 'Vedette matched the device again with the change; no finding or question changed.' } : o
}
