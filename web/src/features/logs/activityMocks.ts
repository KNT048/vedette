// Mock of the diary (GET /logs/activity and what stands on it): a believable week of a small office in the words the box writes, with
// made-up names and documentation addresses, plus the steps of the sample incidents (notify/mocks.ts, accessStories).
import { http, HttpResponse } from 'msw'
import { API, audit, currentUser, fail, guard } from '@/mocks/http'
import { collection, daysAgo } from '@/mocks/db'
import { assetsStore } from '@/mocks/stores'
import { accessStories } from '@/features/notify/mocks'
import { ACTIVITY_GROUPS } from './contract'
import type { ActivityItem, KnownItem, LogEvent, SourceCoverage, SourceReads } from './types'

/** The incident that "This was not us" leads to in the sample. */
const STORY = 'st-0a0b0c0d-a1'
const SOURCE: Record<string, string> = { 'ls-1': 'FW-HQ', 'ls-2': 'RT-BACKUP', 'ls-3': 'SRV-AD', 'ls-4': 'SRV-FILE' }

type Row = Omit<ActivityItem, 'device' | 'source_name' | 'line'> & { raw: string | null }
type Spec = { day: number; at: string; src?: string; type?: string; ok?: boolean; who?: string; from?: string; n?: number; weighty?: boolean; text: string; detail?: string }

const quote = (s: string) => s.replace(/"/g, "'")
/** The line as a device of that kind writes it, near enough to read. */
function rawLine(src: string, r: Spec, ts: Date): string {
  const t = ts.toISOString().slice(0, 19)
  if (src === 'ls-1') return `date=${t.slice(0, 10)} time=${t.slice(11)} type="event" subtype="${r.type === 'signin' ? 'user' : 'system'}" action="${r.type ?? 'signin'}" status="${r.ok === false ? 'failed' : 'success'}"${r.who ? ` user="${quote(r.who)}"` : ''}${r.from ? ` srcip=${r.from}` : ''}`
  if (src === 'ls-2') return `system,info,account user ${r.who ?? '-'} ${r.ok === false ? 'login failure' : 'logged in'} from ${r.from ?? '-'} via winbox`
  // what the AI noticed is no line of its own: the step cites the transfer it read
  if (r.type === 'noticed') return `<14>${t} ${SOURCE[src] ?? src} MSWinEventLog 5156: The Windows Filtering Platform has permitted a connection. Source Address: ${r.from ?? '-'} Destination Address: 192.0.2.188 Destination Port: 443 Bytes Sent: 1932735283`
  const id = r.type === 'signin' ? (r.ok === false ? 4625 : 4624) : r.type === 'account_added' ? 4720 : 4732
  return `<14>${t} ${SOURCE[src] ?? src} MSWinEventLog ${id}: ${r.text}${r.who ? ` Account Name: ${r.who}` : ''}${r.from ? ` Source Network Address: ${r.from}` : ''}`
}

function seed(): Row[] {
  const specs: Spec[] = []
  const add = (s: Spec) => specs.push(s)
  // The ordinary week: people sign in, sign out and change small things.
  const people = [['anna', '203.0.113.24'], ['priya', '198.51.100.40'], ['jonas', '192.168.10.108'], ['marco', '192.168.10.113']] as const
  for (let d = 0; d < 6; d++) {
    add({ day: d, at: '08:04', who: 'anna', from: people[0][1], src: 'ls-1', type: 'signin', ok: true, text: 'anna signed in from 203.0.113.24 on FW-HQ (VPN)' })
    add({ day: d, at: '08:12', who: 'jonas', from: people[2][1], src: 'ls-3', type: 'signin', ok: true, text: 'jonas signed in from 192.168.10.108 on SRV-AD (server)' })
    add({ day: d, at: '17:41', who: 'anna', from: people[0][1], src: 'ls-1', type: 'signout', text: 'anna signed out from 203.0.113.24 on FW-HQ' })
    if (d % 2 === 0) add({ day: d, at: '09:30', who: 'priya', from: people[1][1], src: 'ls-1', type: 'signin', ok: true, text: 'priya signed in from 198.51.100.40 on FW-HQ (VPN)' })
    add({ day: d, at: '08:05', who: 'anna', from: people[0][1], src: 'ls-1', type: 'session', text: 'anna got the office address 10.212.134.200 through the VPN on FW-HQ' })
    if (d % 2 === 1) add({ day: d, at: '18:02', who: 'jonas', from: people[2][1], src: 'ls-3', type: 'signout', text: 'jonas signed out from 192.168.10.108 on SRV-AD' })
    if (d % 3 === 1) add({ day: d, at: '11:15', who: 'marco', from: people[3][1], src: 'ls-2', type: 'signin', ok: true, text: 'marco signed in from 192.168.10.113 on RT-BACKUP (administrator)' })
  }
  add({ day: 1, at: '14:20', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_added', weighty: true, text: 'marco from 192.168.10.113 added the account lea on SRV-AD' })
  add({ day: 1, at: '14:22', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_rights', text: 'marco from 192.168.10.113 set a new password for lea on SRV-AD' })
  add({ day: 2, at: '10:05', who: 'marco', from: '192.168.10.113', src: 'ls-1', type: 'settings_changed', n: 4, text: 'marco from 192.168.10.113 changed settings on FW-HQ (4 times)', detail: 'Edit firewall.policy 12' })
  add({ day: 3, at: '16:48', who: 'jonas', from: '192.168.10.108', src: 'ls-3', type: 'signin', ok: false, n: 2, text: '2 wrong passwords from 192.168.10.108 on SRV-AD for jonas' })
  add({ day: 4, at: '12:02', who: 'marco', from: '192.168.10.113', src: 'ls-2', type: 'settings_changed', text: 'marco from 192.168.10.113 changed settings on RT-BACKUP', detail: 'dhcp lease changed' })
  add({ day: 0, at: '09:41', who: 'marco', from: '192.168.10.113', src: 'ls-2', type: 'signin', ok: true, text: 'marco signed in from 192.168.10.113 on RT-BACKUP (administrator)' })
  add({ day: 2, at: '19:26', who: 'priya', from: '198.51.100.40', src: 'ls-1', type: 'signout', text: 'priya signed out from 198.51.100.40 on FW-HQ' })
  add({ day: 3, at: '07:58', who: 'priya', from: '198.51.100.40', src: 'ls-1', type: 'session', text: 'priya got the office address 10.212.134.201 through the VPN on FW-HQ' })
  add({ day: 4, at: '09:14', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_rights', text: 'marco from 192.168.10.113 set a new password for jonas on SRV-AD' })
  add({ day: 4, at: '15:33', src: 'ls-1', type: 'listed', from: '192.168.10.157', text: '192.168.10.157 connected to 192.0.2.95, listed by IPsum' })
  add({ day: 4, at: '18:10', src: 'ls-1', type: 'mgmt_changed', who: 'marco', from: '192.168.10.113', weighty: true, text: 'marco from 192.168.10.113 changed the DNS servers on FW-HQ', detail: 'Edit system.dns system.dns' })
  add({ day: 5, at: '08:55', src: 'ls-1', type: 'access_opened', who: 'marco', from: '192.168.10.113', weighty: true, text: 'marco from 192.168.10.113 changed what can be reached from outside on FW-HQ', detail: 'Edit firewall.vip mail' })

  const midnight = new Date()
  midnight.setHours(0, 0, 0, 0)
  return specs.map((s, i) => {
    const [h = 0, m = 0] = s.at.split(':').map(Number)
    let ts = midnight.getTime() - s.day * 864e5 + (h * 60 + m) * 60e3
    // a time of today that has not come yet is last week's, so no day shows the same row twice
    if (ts > Date.now()) ts -= 7 * 864e5
    const at = new Date(ts).toISOString()
    const n = s.n ?? 1
    const src = s.src ?? 'ls-1'
    return {
      id: `ev-${i + 1}`, at, first_at: n > 1 ? new Date(ts - 4 * 60e3).toISOString() : at, type: s.type ?? 'signin', ok: s.type === 'signin' ? s.ok ?? true : null, text: s.text, detail: s.detail ?? null,
      account: s.who ?? null, address: s.from ?? null, source_id: src, count: n, story: null, weighty: !!s.weighty, reported: false,
      raw: s.type === 'scan' || s.type === 'listed' ? null : rawLine(src, s, new Date(ts)),
    }
  })
}

export const rows = collection<Row[]>('logs_activity', seed, () => [])
/** The steps of the sample incidents, as rows: both pages tell the same stories, and a step's line is found here. */
const storyRows = (): Row[] => accessStories().flatMap(({ story, steps }) => steps.flatMap((t) => {
  const [n, src] = t.line?.split('.') ?? []
  if (!n || !src) return []
  const at = t.until ?? t.at, ok = t.type === 'signin' ? !t.text.includes('wrong password') : null
  return [{ id: `ev-${n}`, at, first_at: t.at, type: t.type, ok, text: t.text, detail: t.detail, account: t.account, address: t.address, source_id: src, count: t.count, story,
    weighty: t.level === 'high' || t.level === 'critical', reported: reported.get().includes(`ev-${n}`),
    raw: t.type === 'scan' ? null : rawLine(src, { day: 0, at: '', type: t.type, ok: ok ?? undefined, who: t.account ?? undefined, from: t.address ?? undefined, text: t.text }, new Date(at)) }]
}))
const reported = collection<string[]>('logs_reported', () => [])
const allRows = () => [...rows.get(), ...storyRows()]
const known = collection<KnownItem[]>('logs_known', () => [
  { id: 'k-1', kind: 'signin', source_id: 'ls-1', source_name: 'FW-HQ', account: 'anna', address: '203.0.113.24', device: null, until: daysAgo(-70), created_at: daysAgo(20), created_by: 'it@acme.example' },
  { id: 'k-2', kind: 'scan', source_id: 'ls-1', source_name: 'FW-HQ', account: null, address: '192.168.10.31', device: null, until: daysAgo(-50), created_at: daysAgo(40), created_by: 'admin@acme.example' },
  { id: 'k-3', kind: 'ai_data_leaving', source_id: 'ls-4', source_name: 'SRV-FILE', account: 'backup-svc', address: null, device: null, until: daysAgo(-60), created_at: daysAgo(30), created_by: 'it@acme.example' },
], () => [])

const deviceAt = (address: string | null) => {
  const a = address ? assetsStore.get().find((x) => x.ip === address) : undefined
  return a ? { id: a.id, name: a.hostname ?? a.ip } : null
}
const refOf = (r: Row) => (r.raw ? `${r.id.slice(3)}.${r.source_id}.${new Date(r.at).getTime()}` : null)
const item = ({ raw, ...r }: Row): ActivityItem => ({ ...r, device: deviceAt(r.address), source_name: SOURCE[r.source_id] ?? r.source_id, line: refOf({ ...r, raw }) })

const group = (r: Row) => (r.type === 'listed' || r.type === 'scan' ? 'connections' : r.type === 'signin' ? (r.ok === false ? 'refused' : 'signins') : r.type === 'signout' || r.type === 'session' ? 'signins' : 'changes')

/** What the box reads from a source, from the rows of its lines. */
export function coverageOf(sourceId: string, reads: SourceReads): SourceCoverage {
  const own = allRows().filter((r) => r.source_id === sourceId)
  const last = (f: (r: Row) => boolean) => own.filter(f).map((r) => r.at).sort().at(-1) ?? null
  const day = Date.now() - 86400e3
  return {
    reads, signin_at: last((r) => r.type === 'signin' && r.ok === true), refused_at: last((r) => r.type === 'signin' && r.ok === false), change_at: last((r) => group(r) === 'changes'),
    events_24h: own.filter((r) => new Date(r.at).getTime() >= day).reduce((n, r) => n + r.count, 0),
    over_24h: sourceId === 'ls-1' && own.length ? 120 : 0, learned: 'none',
  }
}

/** Stored lines that are no step and no row of the diary: the file reads behind what the AI noticed in the sample. */
export function citedLines(): { ref: string; at: string; source: string; source_id: string; raw: string }[] {
  const noticed = accessStories().find((x) => x.id === 'in-acc-noticed')?.steps[1]
  if (!noticed) return []
  return ['Payroll\\2026\\salaries.xlsx', 'Payroll\\2026\\bank-accounts.xlsx', 'Contracts\\customers.zip', 'Contracts\\price-list.xlsx'].map((file, i) => {
    const at = new Date(Date.parse(noticed.at) - (9 - i) * 60_000).toISOString()
    return { ref: `${901 + i}.ls-4.${Date.parse(at)}`, at, source: 'SRV-FILE', source_id: 'ls-4',
      raw: `<14>${at.slice(0, 19)} SRV-FILE MSWinEventLog 4663: An attempt was made to access an object. Account Name: jonas Object Name: D:\\Shares\\${file} Accesses: ReadData` }
  })
}

const WINDOW_DAYS: Record<string, number> = { '24h': 1, '7d': 7, '30d': 30 }

export const activityHandlers = [
  http.get(`${API}/logs/activity`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const p = new URL(request.url).searchParams
    const days = WINDOW_DAYS[p.get('window') ?? '']
    if (!days) return fail(400, 'bad_window', 'The time range must be 24h, 7d or 30d.')
    const type = p.get('type')
    if (type && !(ACTIVITY_GROUPS as readonly string[]).includes(type)) return fail(400, 'bad_type', 'Choose a kind from the list.')
    const story = p.get('story')
    const source = p.get('source')
    const q = (p.get('q') ?? '').trim().toLowerCase()
    const since = Date.now() - days * 864e5
    const found = allRows().filter((r) => (story ? r.story === story : new Date(r.at).getTime() >= since) && (!type || group(r) === type) && (!source || r.source_id === source)
      && (!q || [r.account, r.address, r.text, r.detail, deviceAt(r.address)?.name].some((v) => v?.toLowerCase().includes(q))))
      .sort((a, b) => b.at.localeCompare(a.at))
    const offset = Number(p.get('offset') ?? 0) || 0
    const limit = Math.min(200, Number(p.get('limit') ?? 50) || 50)
    return HttpResponse.json({ items: found.slice(offset, offset + limit).map(item), total: found.length, held_today: 0 })
  }),

  http.post(`${API}/logs/activity/:id/not-us`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = allRows().find((x) => x.id === params.id)
    if (!r) return fail(404, 'not_found', 'This activity is no longer kept.')
    if (r.reported) return fail(409, 'already_reported', 'This was already marked as not you.')
    if (r.story) reported.update((l) => [...l, r.id])
    // the box makes the incident by itself; the sample shows its first one for a row that had none
    rows.update((l) => l.map((x) => (x.id === r.id ? { ...x, reported: true, weighty: true, story: x.story ?? STORY } : x)))
    audit('logs.activity_not_us', r.text)
    return new HttpResponse(null, { status: 204 })
  }),

  http.get(`${API}/logs/lines`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const refs = (new URL(request.url).searchParams.get('refs') ?? '').split(',')
    if (refs.length > 50 || refs.some((x) => !/^\d+\.[A-Za-z0-9_-]+\.\d+$/.test(x))) return fail(400, 'bad_ref', 'That line reference is not valid.')
    const all = allRows()
    const cited = citedLines()
    const items: LogEvent[] = refs.flatMap((ref) => {
      const r = all.find((x) => refOf(x) === ref)
      const c = r ? undefined : cited.find((x) => x.ref === ref)
      const [ts, source_id, line] = r ? [r.at, r.source_id, r.raw] : [c?.at, c?.source_id, c?.raw]
      return ts && source_id && line ? [{ id: ref.split('.')[0]!, ts, source_id, source_name: SOURCE[source_id] ?? source_id, line, host: null, app: null, message: line }] : []
    })
    return HttpResponse.json({ items })
  }),

  http.get(`${API}/logs/known`, () => guard('viewer') ?? HttpResponse.json({ items: known.get() })),

  http.delete(`${API}/logs/known/:id`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const k = known.get().find((x) => x.id === params.id)
    if (!k) return fail(404, 'not_found', 'Not remembered any more.')
    known.update((l) => l.filter((x) => x.id !== k.id))
    audit('logs.known_delete', k.account ?? k.address ?? k.id, `by ${currentUser()?.email ?? ''}`)
    return new HttpResponse(null, { status: 204 })
  }),
]
