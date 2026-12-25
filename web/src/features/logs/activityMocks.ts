// Mock of the diary (GET /logs/activity and what stands on it): a believable week of a small office, with made-up names and
// documentation addresses. Story ids st-0a0b0c0d-a1 to -a7 are those of the sample incidents:
//   a1 somebody got in from the internet and added an administrator   a2 an administrator signed in from a new address
//   a3 a computer inside looked at many others                        a4 the addresses seen while a source was learned
//   a5 the VPN sign-in page being tried from the internet             a6 wrong passwords from a computer inside
//   a7 backups deleted and a service installed on a server
import { http, HttpResponse } from 'msw'
import { API, audit, currentUser, fail, guard } from '@/mocks/http'
import { collection, daysAgo } from '@/mocks/db'
import { assetsStore } from '@/mocks/stores'
import { ACTIVITY_GROUPS } from './contract'
import type { ActivityItem, KnownItem, LogEvent, SourceCoverage, SourceReads } from './types'

const STORY = 'st-0a0b0c0d-a'
const SOURCE: Record<string, string> = { 'ls-1': 'FW-HQ', 'ls-2': 'RT-BACKUP', 'ls-3': 'SRV-AD', 'ls-4': 'SRV-FILE' }

type Row = Omit<ActivityItem, 'device' | 'source_name' | 'line'> & { raw: string | null }
type Spec = { day: number; at: string; src?: string; type?: string; ok?: boolean; who?: string; from?: string; n?: number; story?: number; weighty?: boolean; text: string }

const quote = (s: string) => s.replace(/"/g, "'")
/** The line as a device of that kind writes it, near enough to read. */
function rawLine(src: string, r: Spec, ts: Date): string {
  const t = ts.toISOString().slice(0, 19)
  if (src === 'ls-1') return `date=${t.slice(0, 10)} time=${t.slice(11)} type="event" subtype="${r.type === 'signin' ? 'user' : 'system'}" action="${r.type ?? 'signin'}" status="${r.ok === false ? 'failed' : 'success'}"${r.who ? ` user="${quote(r.who)}"` : ''}${r.from ? ` srcip=${r.from}` : ''}`
  if (src === 'ls-2') return `system,info,account user ${r.who ?? '-'} ${r.ok === false ? 'login failure' : 'logged in'} from ${r.from ?? '-'} via winbox`
  const id = r.type === 'signin' ? (r.ok === false ? 4625 : 4624) : r.type === 'account_added' ? 4720 : 4732
  return `<14>${t} SRV-AD MSWinEventLog ${id}: ${r.text}${r.who ? ` Account Name: ${r.who}` : ''}${r.from ? ` Source Network Address: ${r.from}` : ''}`
}

function seed(): Row[] {
  const specs: Spec[] = []
  const add = (s: Spec) => specs.push(s)
  // The ordinary week: people sign in, sign out and change small things.
  const people = [['anna', '203.0.113.24'], ['priya', '198.51.100.40'], ['jonas', '192.168.10.108'], ['marco', '192.168.10.113']] as const
  for (let d = 0; d < 6; d++) {
    add({ day: d, at: '08:04', who: 'anna', from: people[0][1], src: 'ls-1', type: 'signin', ok: true, text: 'anna signed in to the VPN from 203.0.113.24.' })
    add({ day: d, at: '08:12', who: 'jonas', from: people[2][1], src: 'ls-3', type: 'signin', ok: true, text: 'jonas signed in to SRV-AD from 192.168.10.108.' })
    add({ day: d, at: '17:41', who: 'anna', from: people[0][1], src: 'ls-1', type: 'signout', text: 'anna signed out of the VPN.' })
    if (d % 2 === 0) add({ day: d, at: '09:30', who: 'priya', from: people[1][1], src: 'ls-1', type: 'signin', ok: true, story: 4, text: 'priya signed in to the VPN from 198.51.100.40.' })
    add({ day: d, at: '08:05', who: 'anna', from: people[0][1], src: 'ls-1', type: 'session', text: 'anna got an office address over the VPN.' })
    if (d % 2 === 1) add({ day: d, at: '18:02', who: 'jonas', from: people[2][1], src: 'ls-3', type: 'signout', text: 'jonas signed out of SRV-AD.' })
    if (d % 3 === 1) add({ day: d, at: '11:15', who: 'marco', from: people[3][1], src: 'ls-2', type: 'signin', ok: true, text: 'marco signed in to the management of RT-BACKUP from 192.168.10.113.' })
  }
  add({ day: 1, at: '14:20', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_added', weighty: true, text: 'marco added the account lea.' })
  add({ day: 1, at: '14:22', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_rights', text: 'marco set the password of lea.' })
  add({ day: 2, at: '10:05', who: 'marco', from: '192.168.10.113', src: 'ls-1', type: 'settings_changed', n: 4, text: 'marco changed the firewall rules of FW-HQ.' })
  add({ day: 3, at: '16:48', who: 'jonas', from: '192.168.10.108', src: 'ls-3', type: 'signin', ok: false, n: 2, text: 'jonas was refused a sign-in to SRV-AD.' })
  add({ day: 4, at: '12:02', who: 'marco', from: '192.168.10.113', src: 'ls-2', type: 'settings_changed', text: 'marco changed the DHCP settings of RT-BACKUP.' })
  add({ day: 0, at: '09:41', who: 'marco', from: '192.168.10.113', src: 'ls-2', type: 'signin', ok: true, text: 'marco signed in to the management of RT-BACKUP from 192.168.10.113.' })
  add({ day: 2, at: '19:26', who: 'priya', from: '198.51.100.40', src: 'ls-1', type: 'signout', text: 'priya signed out of the VPN.' })
  add({ day: 3, at: '07:58', who: 'priya', from: '198.51.100.40', src: 'ls-1', type: 'session', text: 'priya got an office address over the VPN.' })
  add({ day: 4, at: '09:14', who: 'marco', from: '192.168.10.113', src: 'ls-3', type: 'account_rights', text: 'marco reset the password of jonas.' })
  // a1: in from the internet, then an administrator of their own and the settings taken away.
  add({ day: 0, at: '02:07', src: 'ls-1', type: 'signin', ok: false, who: 'admin', from: '203.0.113.66', n: 9, story: 1, weighty: true, text: 'Refused sign-ins as admin to the VPN from 203.0.113.66.' })
  add({ day: 0, at: '02:11', src: 'ls-1', type: 'signin', ok: true, who: 'admin', from: '203.0.113.66', story: 1, weighty: true, text: 'admin signed in to the VPN from 203.0.113.66 after refused tries.' })
  add({ day: 0, at: '02:14', src: 'ls-1', type: 'account_added', who: 'admin', from: '203.0.113.66', story: 1, weighty: true, text: 'admin added the account support_tmp.' })
  add({ day: 0, at: '02:15', src: 'ls-1', type: 'account_rights', who: 'admin', from: '203.0.113.66', story: 1, weighty: true, text: 'admin made support_tmp an administrator.' })
  add({ day: 0, at: '02:19', src: 'ls-1', type: 'config_exported', who: 'support_tmp', from: '203.0.113.66', story: 1, weighty: true, text: 'support_tmp downloaded the settings of FW-HQ.' })
  add({ day: 0, at: '02:21', src: 'ls-1', type: 'logging_off', who: 'support_tmp', from: '203.0.113.66', story: 1, weighty: true, text: 'support_tmp switched logging off on FW-HQ.' })
  // a2: an administrator from somewhere new.
  add({ day: 1, at: '22:36', src: 'ls-1', type: 'signin', ok: true, who: 'marco', from: '198.51.100.23', story: 2, weighty: true, text: 'marco signed in to the management of FW-HQ from 198.51.100.23, an address not seen before.' })
  add({ day: 1, at: '22:40', src: 'ls-1', type: 'settings_changed', who: 'marco', from: '198.51.100.23', story: 2, text: 'marco changed the VPN settings of FW-HQ.' })
  // a3: a computer inside that looks at all the others.
  add({ day: 2, at: '13:50', src: 'ls-1', type: 'scan', from: '192.168.10.105', story: 3, weighty: true, text: '192.168.10.105 tried to reach 40 computers inside within 10 minutes.' })
  // a5: the sign-in page tried from the internet.
  add({ day: 0, at: '04:30', src: 'ls-1', type: 'signin', ok: false, who: 'administrator', from: '192.0.2.151', n: 38, story: 5, text: 'Refused sign-ins to the VPN from 192.0.2.151.' })
  add({ day: 1, at: '04:12', src: 'ls-1', type: 'signin', ok: false, who: 'root', from: '192.0.2.77', n: 21, story: 5, text: 'Refused sign-ins to the VPN from 192.0.2.77.' })
  add({ day: 2, at: '03:58', src: 'ls-1', type: 'signin', ok: false, who: 'test', from: '192.0.2.203', n: 17, story: 5, text: 'Refused sign-ins to the VPN from 192.0.2.203.' })
  // a6: wrong passwords from a computer inside.
  add({ day: 3, at: '09:02', src: 'ls-3', type: 'signin', ok: false, who: 'jonas', from: '192.168.10.157', n: 25, story: 6, weighty: true, text: 'Refused sign-ins to SRV-AD from 192.168.10.157.' })
  add({ day: 3, at: '09:20', src: 'ls-3', type: 'signin', ok: false, who: 'administrator', from: '192.168.10.157', n: 12, story: 6, weighty: true, text: 'Refused sign-ins as administrator to SRV-AD from 192.168.10.157.' })
  // a7: backups deleted.
  add({ day: 5, at: '23:41', src: 'ls-3', type: 'service_installed', who: 'svc_backup', from: '192.168.10.157', story: 7, weighty: true, text: 'svc_backup installed a new service on SRV-AD.' })
  add({ day: 5, at: '23:47', src: 'ls-3', type: 'backup_deleted', who: 'svc_backup', from: '192.168.10.157', story: 7, weighty: true, text: 'svc_backup deleted the backup copies on SRV-AD.' })
  add({ day: 4, at: '15:33', src: 'ls-1', type: 'listed', from: '192.168.10.157', text: '192.168.10.157 reached 45.148.10.95, which a threat list has.' })
  add({ day: 4, at: '18:10', src: 'ls-1', type: 'mgmt_changed', who: 'marco', from: '192.168.10.113', weighty: true, text: 'marco changed the DNS servers of FW-HQ.' })
  add({ day: 5, at: '08:55', src: 'ls-3', type: 'access_opened', who: 'marco', from: '192.168.10.113', weighty: true, text: 'marco opened Remote Desktop to SRV-AD from outside.' })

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
      id: `ev-${i + 1}`, at, first_at: n > 1 ? new Date(ts - 4 * 60e3).toISOString() : at, type: s.type ?? 'signin', ok: s.type === 'signin' ? s.ok ?? true : null, text: s.text,
      account: s.who ?? null, address: s.from ?? null, source_id: src, count: n, story: s.story ? `${STORY}${s.story}` : null, weighty: !!s.weighty, reported: false,
      raw: s.type === 'scan' || s.type === 'listed' ? null : rawLine(src, s, new Date(ts)),
    }
  })
}

const rows = collection<Row[]>('logs_activity', seed, () => [])
const known = collection<KnownItem[]>('logs_known', () => [
  { id: 'k-1', kind: 'signin', source_id: 'ls-1', source_name: 'FW-HQ', account: 'anna', address: '203.0.113.24', device: null, until: daysAgo(-70), created_at: daysAgo(20), created_by: 'it@acme.example' },
  { id: 'k-2', kind: 'scan', source_id: 'ls-1', source_name: 'FW-HQ', account: null, address: '192.168.10.31', device: null, until: daysAgo(-50), created_at: daysAgo(40), created_by: 'admin@acme.example' },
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
  const own = rows.get().filter((r) => r.source_id === sourceId)
  const last = (f: (r: Row) => boolean) => own.filter(f).map((r) => r.at).sort().at(-1) ?? null
  const day = Date.now() - 86400e3
  return {
    reads, signin_at: last((r) => r.type === 'signin' && r.ok === true), refused_at: last((r) => r.type === 'signin' && r.ok === false), change_at: last((r) => group(r) === 'changes'),
    events_24h: own.filter((r) => new Date(r.at).getTime() >= day).reduce((n, r) => n + r.count, 0),
    unread_24h: sourceId === 'ls-1' && own.length ? 14 : 0, over_24h: sourceId === 'ls-1' && own.length ? 120 : 0,
  }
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
    const found = rows.get().filter((r) => (story ? r.story === story : new Date(r.at).getTime() >= since) && (!type || group(r) === type) && (!source || r.source_id === source)
      && (!q || [r.account, r.address, r.text, deviceAt(r.address)?.name].some((v) => v?.toLowerCase().includes(q))))
      .sort((a, b) => b.at.localeCompare(a.at))
    const offset = Number(p.get('offset') ?? 0) || 0
    const limit = Math.min(200, Number(p.get('limit') ?? 50) || 50)
    return HttpResponse.json({ items: found.slice(offset, offset + limit).map(item), total: found.length })
  }),

  http.post(`${API}/logs/activity/:id/not-us`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const r = rows.get().find((x) => x.id === params.id)
    if (!r) return fail(404, 'not_found', 'This activity is no longer kept.')
    if (r.reported) return fail(409, 'already_reported', 'This was already marked as not you.')
    // the box makes the incident by itself; the sample shows its first one for a row that had none
    rows.update((l) => l.map((x) => (x.id === r.id ? { ...x, reported: true, weighty: true, story: x.story ?? `${STORY}1` } : x)))
    audit('logs.activity_not_us', r.text)
    return new HttpResponse(null, { status: 204 })
  }),

  http.get(`${API}/logs/lines`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const refs = (new URL(request.url).searchParams.get('refs') ?? '').split(',')
    if (refs.length > 50 || refs.some((x) => !/^\d+\.[A-Za-z0-9_-]+\.\d+$/.test(x))) return fail(400, 'bad_ref', 'That line reference is not valid.')
    const all = rows.get()
    const items: LogEvent[] = refs.flatMap((ref) => {
      const r = all.find((x) => refOf(x) === ref)
      return r?.raw ? [{ id: ref.split('.')[0]!, ts: r.at, source_id: r.source_id, source_name: SOURCE[r.source_id] ?? r.source_id, line: r.raw, host: null, app: null, message: r.raw }] : []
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
