// What came of a person's write in the preview, as the box answers it (core/outcome): the findings and questions of every device
// before the write, then the difference after it. The preview matches in the request, so it is always settled; it changes nothing
// itself (no finding is touched to make a difference show).
import type { Outcome } from '@/lib/outcome'
import { findingsStore } from './stores'
import { isIgnored, questions, records } from '@/features/findings/modelMocks'

type State = 'open' | 'handled' | 'closed'
const HANDLED = new Set(['accepted', 'mitigated'])

/** Each finding by its id: its device, CVE and state, open, handled (accepted risk or mitigated: still affected) or closed. The
 *  preview keeps findings in two stores (the matcher's and the model's), each read by its own ids; a finding of an ignored device
 *  counts as closed (the lists leave it out, as the box closes it). */
function findings(): Map<string, { device: string; cve: string; state: State }> {
  const out = new Map<string, { device: string; cve: string; state: State }>()
  for (const r of records.get()) {
    out.set(`m:${r.id}`, { device: r.asset_id, cve: r.cve, state: r.state === 'open' ? (isIgnored(r.asset_id) ? 'closed' : 'open') : HANDLED.has(r.resolution ?? '') ? 'handled' : 'closed' })
  }
  for (const f of findingsStore.get()) {
    const open = f.status === 'suspected' || f.status === 'confirmed'
    out.set(`f:${f.id}`, { device: f.asset_id, cve: f.cve, state: open ? (isIgnored(f.asset_id) ? 'closed' : 'open') : HANDLED.has(f.status) ? 'handled' : 'closed' })
  }
  return out
}

/** The open questions by id, with their device and whether a person had answered them. */
const asked = () => new Map(questions.get().map((q) => [q.id, { device: q.asset_id, open: !q.answered && !isIgnored(q.asset_id), answered: !!q.answered, kind: q.kind }]))

/** What a question asks, in the box's words (findings questionWords). */
const REASON: Record<string, string> = {
  version_needed: 'which version the software runs', platform: 'which platform the device runs', package_release: 'which package release is installed',
  not_comparable: 'its version cannot be compared with the affected versions', no_range_data: 'the CVE names the product but gives no versions that decide this one',
  older_line: 'the vendor names fixes only for newer releases than the device\'s', nothing_to_check: 'Vedette knows no software or firmware the device runs',
}

/**
 * Starts a write's outcome: call it before the write, and the function it returns after, for the answer's `outcome`. `devices`: the
 * devices the person acts on (a device whose findings changed is added); `matched` false: nothing the matcher reads changed (a name),
 * known at the start or, given to the function it returns, at the end.
 */
export function startOutcome(devices: string[], matchedAtStart = true): (matchedNow?: boolean) => Outcome {
  const since = new Date().toISOString()
  const before = findings()
  const qBefore = asked()
  return (matchedNow?: boolean) => {
    const matched = matchedNow ?? matchedAtStart
    const after = findings()
    const qAfter = asked()
    const touched = new Set(devices)
    // what changed of each finding, once per device and CVE (the two stores hold one match twice); a finding a merge or split moved
    // to another device keeps its id and did not change
    const change = new Map<string, { cve: string; kind: 'opened' | 'closed' | 'handled' | 'reopened' }>()
    const note = (device: string, cve: string, kind: 'opened' | 'closed' | 'handled' | 'reopened') => { change.set(`${device}|${cve}`, { cve, kind }); touched.add(device) }
    for (const [id, a] of after) {
      const b = before.get(id)
      if (b?.state === a.state) continue
      if (a.state === 'open') note(a.device, a.cve, b ? 'reopened' : 'opened')
      else if (b?.state === 'open') note(a.device, a.cve, a.state === 'handled' ? 'handled' : 'closed')
    }
    for (const [id, b] of before) if (b.state === 'open' && !after.has(id)) note(b.device, b.cve, 'closed')
    const of = (k: string) => [...change.values()].filter((c) => c.kind === k).map((c) => c.cve)
    const opened = of('opened'), closed = of('closed'), handled = of('handled'), reopened = of('reopened')
    const mine = (d: string) => touched.has(d)
    let added = 0, removed = 0, again = 0
    const kinds: string[] = []
    for (const [id, q] of qAfter) {
      const was = qBefore.get(id)
      if (!q.open || was?.open) continue
      if (was?.answered) again++
      else added++
      kinds.push(q.kind)
      touched.add(q.device)
    }
    for (const [id, q] of qBefore) if (q.open && !qAfter.get(id)?.open) { removed++; touched.add(q.device) }
    const open = [...qAfter.values()].filter((q) => q.open && mine(q.device))
    const list = (l: string[]) => ({ count: l.length, cves: [...l].sort().slice(0, 5) })
    const main = kinds[0] ?? open[0]?.kind ?? ''
    const changed = opened.length + closed.length + handled.length + reopened.length + added + removed + again > 0
    const ignored = [...touched].some((d) => isIgnored(d))
    return {
      state: 'settled', since, devices: [...touched].sort(),
      opened: list(opened), closed: list(closed), handled: list(handled), reopened: list(reopened),
      questions: { open: open.length, added, removed, asked_again: again, reason: REASON[main] ?? (main ? main.replace(/_/g, ' ') : '') },
      other_changes: false,
      ...(changed ? {} : {
        unchanged_why: !matched ? 'Nothing Vedette matches on changed, so no finding or question changed.'
          : ignored ? 'The device is ignored, so Vedette does not match it.'
          : 'Vedette matched the device again with the change; no finding or question changed.',
      }),
    }
  }
}
