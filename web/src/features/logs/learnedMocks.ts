// Mock of what the box learned about devices it has no reader for. Six sample devices beside the usual sources, one per state:
// GATE has rules to check, EDGE looks like a FortiGate, AP-CTRL is read by learned rules, NAS has not been looked at yet and
// PRINTER was looked at without result, VPN is read by learned rules and has one more waiting. Made-up names and documentation addresses.
import { http, HttpResponse } from 'msw'
import { API, audit, body, currentUser, fail, guard } from '@/mocks/http'
import { collection, daysAgo, nowIso } from '@/mocks/db'
import type { LearnedDo, LearnedRule, LearnedView, LearnedWaiting, SourceKind } from './types'

type Sample = { id: string; kind: SourceKind; name: string; sender_ip: string }
export const LEARN_SOURCES: Sample[] = [
  { id: 'ls-gate', kind: 'syslog-generic', name: 'GATE', sender_ip: '192.168.10.40' },
  { id: 'ls-edge', kind: 'syslog-generic', name: 'EDGE', sender_ip: '192.168.10.41' },
  { id: 'ls-ap', kind: 'syslog-generic', name: 'AP-CTRL', sender_ip: '192.168.10.42' },
  { id: 'ls-nas', kind: 'syslog-generic', name: 'NAS', sender_ip: '192.168.10.43' },
  { id: 'ls-print', kind: 'syslog-generic', name: 'PRINTER', sender_ip: '192.168.10.44' },
  { id: 'ls-vpn', kind: 'syslog-generic', name: 'VPN', sender_ip: '192.168.10.45' },
]
/** The device types the box has no reader for. */
const NO_READER = new Set<SourceKind>(['syslog-generic', 'cef-leef'])

const empty: LearnedView = { learnable: true, like: null, ready: null, used: null, tried: null }
const rule = (over: Partial<LearnedRule> & Pick<LearnedRule, 'id' | 'type' | 'lines' | 'example'>): LearnedRule => ({ ok: false, others: [], ...over })
/** The rules the sample device GATE is learned to be read by. */
export const sampleRules = (): LearnedRule[] => [
  rule({ id: 'r-refused', type: 'signin', lines: 14, others: ['result=3', 'result=7'],
    example: { at: daysAgo(0, 1), text: 'gate01 auth: login user=anna src=192.168.10.105 result=1 (bad password)', account: 'anna', from: '192.168.10.105', object: '' } }),
  rule({ id: 'r-accepted', type: 'signin', ok: true, lines: 63,
    example: { at: daysAgo(0, 0.5), text: 'gate01 auth: login user=jonas src=192.168.10.108 result=0', account: 'jonas', from: '192.168.10.108', object: '' } }),
  rule({ id: 'r-added', type: 'account_added', lines: 2,
    example: { at: daysAgo(3), text: 'gate01 admin: marco@192.168.10.113 created user lea', account: 'marco', from: '192.168.10.113', object: 'lea' } }),
]

const seed = (): Record<string, LearnedView> => ({
  'ls-gate': { ...empty, ready: { at: daysAgo(0, 2), rules: sampleRules() }, tried: { at: daysAgo(0, 2), outcome: 'ready', lines: 118 } },
  'ls-edge': { ...empty, like: 'fortigate' },
  'ls-ap': { ...empty, used: { at: daysAgo(5), by: 'admin@acme.example', rules: sampleRules().slice(0, 2) } },
  'ls-vpn': { ...empty, used: { at: daysAgo(8), by: 'admin@acme.example', rules: sampleRules().slice(0, 2) }, ready: { at: daysAgo(0, 3), rules: sampleRules().slice(2) }, tried: { at: daysAgo(0, 3), outcome: 'ready', lines: 74 } },
  'ls-print': { ...empty, tried: { at: daysAgo(1), outcome: 'nothing', lines: 96 } },
})
export const learnedStore = collection<Record<string, LearnedView>>('logs_learned', seed, () => ({}))

/** The view of one source; a type that has a reader learns nothing. */
export function learnedOf(id: string, kind: SourceKind): LearnedView {
  if (!NO_READER.has(kind)) return { ...empty, learnable: false }
  return learnedStore.get()[id] ?? empty
}
export const learnedState = (id: string, kind: SourceKind) => {
  const v = learnedOf(id, kind)
  return v.like ? 'like' as const : v.used ? 'used' as const : v.ready ? 'ready' as const : 'none' as const
}

export const learnedHandlers = (list: () => { id: string; kind: SourceKind; name: string }[]) => [
  http.get(`${API}/logs/learned`, () => guard('viewer') ?? HttpResponse.json({
    items: list().flatMap((s): LearnedWaiting['items'] => {
      const v = learnedOf(s.id, s.kind)
      return v.like ? [{ source_id: s.id, name: s.name, state: 'like' as const, kind: v.like }] : v.ready ? [{ source_id: s.id, name: s.name, state: 'ready' as const, kind: null }] : []
    }),
  })),
  http.get(`${API}/logs/sources/:id/learned`, ({ params }) => {
    const denied = guard('viewer'); if (denied) return denied
    const s = list().find((x) => x.id === params.id)
    return s ? HttpResponse.json(learnedOf(s.id, s.kind)) : fail(404, 'not_found', 'This log source no longer exists.')
  }),
  http.post(`${API}/logs/sources/:id/learned`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = list().find((x) => x.id === params.id)
    if (!s) return fail(404, 'not_found', 'This log source no longer exists.')
    const b = await body<{ do: LearnedDo; rules?: string[] }>(request)
    const v = learnedOf(s.id, s.kind)
    let next: LearnedView
    if (b.do === 'use') {
      if (!v.ready) return fail(409, 'nothing_ready', 'There is nothing waiting to be used.')
      const rules = v.ready.rules.filter((r) => b.rules?.includes(r.id))
      if (!rules.length) return fail(400, 'bad_rules', 'Choose at least one.')
      next = { ...v, ready: null, used: { at: nowIso(), by: currentUser()!.email, rules: [...(v.used?.rules ?? []).filter((r) => !rules.some((x) => x.id === r.id)), ...rules] } }
    } else next = { ...v, ...(b.do === 'not_now' ? { ready: null } : b.do === 'stop' ? { used: null } : { like: null }) }
    learnedStore.update((m) => ({ ...m, [s.id]: next }))
    audit(`logs.learned_${b.do}`, s.name)
    return HttpResponse.json(next)
  }),
]
