// Mock API of the logs module (S-LOG-1/2/3). Log sources, the digest "new / spike / bad connections", event search, retention, SIEM forwarding.
// The log lines and digest are fixed sample data; the source device is looked up by IP in assetsStore (inventory). All text the user sees is English.
import { http, HttpResponse } from 'msw'
import { API, audit, body, fail, guard, IPV4_RE, NAME_RE } from '@/mocks/http'
import { assetsStore, boxInfo, modulesStore } from '@/mocks/stores'
import { collection, daysAgo, dataMode, newId, nowIso } from '@/mocks/db'
import { networkStore, spanStatusOf } from '@/mocks/network'
import { iocListed } from '@/features/feeds/sourcesMock'
import { activityHandlers, coverageOf } from './activityMocks'
import { CATALOG } from './catalog'
import { LEARN_SOURCES, learnedHandlers, learnedState, learnedStore } from './learnedMocks'
import { KEEP_HOURS } from './contract'
import { KIND_IDS } from './kinds'
import { syslogHeader } from './syslog'
import { SIEM_EVENTS } from './types'
import type { Digest, IocHit, EventWindow, LogEvent, LogMirror, LogSource, NewItem, Proto, SiemConfig, SiemInput, SourceInput, SourceKind, SourceStorage, SpikeItem, UnknownSender } from './types'

type Stored = Omit<LogSource, 'asset_id' | 'asset_name' | 'asset_via' | 'asset_matches' | 'state' | 'coverage' | 'kept_bytes' | 'oldest_line_at'>

const KEEP: SourceStorage = { save_lines: true, keep_hours: 720, max_bytes: null }
/** The sample devices without a reader, as sources; the running mock shows them, tests add them when they need them. */
export const learnSources = (): Stored[] => LEARN_SOURCES.map((s) => ({ ...s, proto: 'udp', port: 514, last_received: new Date(Date.now() - 60e3).toISOString(), lines_per_hour: 60, created_at: daysAgo(9), client_cert_sha256: null, ...KEEP }))
export const sources = collection<Stored[]>('logs_sources', () => [
  { id: 'ls-1', kind: 'fortigate', name: 'FW-HQ', sender_ip: '192.168.10.1', proto: 'udp', port: 514, last_received: new Date(Date.now() - 20e3).toISOString(), lines_per_hour: 1840, created_at: daysAgo(30), client_cert_sha256: null, ...KEEP },
  { id: 'ls-2', kind: 'mikrotik', name: 'RT-BACKUP', sender_ip: '192.168.10.2', proto: 'udp', port: 514, last_received: new Date(Date.now() - 120e3).toISOString(), lines_per_hour: 310, created_at: daysAgo(30), client_cert_sha256: null, ...KEEP },
  { id: 'ls-3', kind: 'windows', name: 'SRV-AD', sender_ip: '192.168.10.10', proto: 'udp', port: 514, last_received: new Date(Date.now() - 240e3).toISOString(), lines_per_hour: 95, created_at: daysAgo(20), client_cert_sha256: null, ...KEEP },
  { id: 'ls-4', kind: 'windows', name: 'SRV-FILE', sender_ip: '192.168.10.11', proto: 'udp', port: 514, last_received: daysAgo(3), lines_per_hour: 0, created_at: daysAgo(20), client_cert_sha256: null, ...KEEP },
  ...(import.meta.env.MODE === 'test' ? [] : learnSources()),
], () => [])
// IOC detections (S-LOG-2, S-LOG-4): metadata from a SPAN port (DNS query, TLS SNI, HTTP host, flow) or syslog matched against the feeds.
// Stored shape is read by the response module with peek('logs_ioc_hits'); like the box (INV-7) it does not hold the device: asset_id and
// asset_name are resolved from the inventory when the digest is read. Clean install: empty.
type StoredIoc = Omit<IocHit, 'asset_id' | 'asset_name'>
const iocHits = collection<StoredIoc[]>('logs_ioc_hits', () => {
  return [
    { id: 'b-1', ts: daysAgo(0, 0.2), src_ip: '192.168.10.105', dest: '185.220.101.47', dest_kind: 'ip', seen_via: 'span_flow', feeds: ['Tor exit list', 'IPsum'], confidence: 0.9, blocked: false, looked_up: false, listed_as: null },
    { id: 'b-2', ts: daysAgo(0, 1.6), src_ip: '192.168.10.20', dest: 'a7k2q.update-dsm-synology.com', dest_kind: 'domain', seen_via: 'span_dns', feeds: ['hagezi TIF'], confidence: 0.95, blocked: false, looked_up: true, listed_as: 'update-dsm-synology.com' },
    { id: 'b-3', ts: daysAgo(0, 3), src_ip: '192.168.10.157', dest: '45.148.10.95', dest_kind: 'ip', seen_via: 'syslog:FW-HQ', feeds: ['ET Open compromised', 'IPsum'], confidence: 0.6, blocked: true, looked_up: false, listed_as: null },
    ...sampleHits(),
  ]
}, () => [])

/** A week of a busy network: several devices reach the same listed addresses day after day (one hit per pair per day, as on the box). */
function sampleHits(): StoredIoc[] {
  const out: StoredIoc[] = []
  const srcs = ['192.168.10.105', '192.168.10.20', '192.168.10.157', '192.168.10.108', '192.168.10.113', '192.168.10.31']
  for (let d = 0; d < 40; d++) {
    const dest = `198.51.100.${10 + d}`
    for (let k = 0; k <= d % 3; k++) {
      const src = srcs[(d + k) % srcs.length]!
      for (let day = 1; day <= 1 + ((d + k) % 6); day++) {
        out.push({ id: `bs-${d}-${k}-${day}`, ts: daysAgo(day, (d % 11) + k + 1), src_ip: src, dest, dest_kind: 'ip', seen_via: k % 2 ? 'syslog:FW-HQ' : 'span_flow',
          feeds: d % 4 ? ['IPsum'] : ['IPsum', 'Feodo Tracker'], confidence: 0.5 + (d % 5) / 10, blocked: k % 2 === 1, looked_up: false, listed_as: null })
      }
    }
  }
  return out
}

/** GET /logs/bad-connections, as IocPairs builds it: the hits of the range grouped by source address and destination, the devices named
 *  from the inventory, then searched, ordered and paged. */
export function badConnections(p: URLSearchParams) {
  const w = p.get('window')
  if (w !== '24h' && w !== '7d') return null
  const feedsOff = modulesStore.get().find((m) => m.id === 'feeds')?.enabled === false
  const matching = !feedsOff && iocListed()
  if (feedsOff) return { items: [], total: 0, hits: 0, connections: 0, attempts: 0, lookups: 0, ioc_matching: matching }
  const since = Date.now() - (w === '24h' ? 1 : 7) * 86400e3
  const assets = assetsStore.get()
  const groups = new Map<string, StoredIoc[]>()
  for (const h of iocHits.get().filter((r) => new Date(r.ts).getTime() >= since)) {
    const k = `${h.src_ip}|${h.dest_kind}|${h.dest}`
    groups.set(k, [...(groups.get(k) ?? []), h])
  }
  const perDest = new Map<string, number>()
  for (const l of groups.values()) perDest.set(`${l[0]!.dest_kind}|${l[0]!.dest}`, (perDest.get(`${l[0]!.dest_kind}|${l[0]!.dest}`) ?? 0) + 1)
  const all = [...groups.values()].map((l) => {
    const h = l[0]!
    const a = assets.find((x) => x.ip === h.src_ip)
    const ts = l.map((x) => x.ts).sort()
    return {
      src_ip: h.src_ip, asset_id: a?.id ?? null, asset_name: a ? (a.hostname ?? a.ip) : null, dest: h.dest, dest_kind: h.dest_kind,
      listed_as: l.find((x) => x.listed_as)?.listed_as ?? null, hits: l.length, first_seen: ts[0]!, last_seen: ts.at(-1)!,
      feeds: [...new Set(l.flatMap((x) => x.feeds))].sort(), confidence: Math.max(...l.map((x) => x.confidence)),
      seen_via: [...new Set(l.map((x) => x.seen_via))].sort(), blocked: l.filter((x) => x.blocked).length, looked_up: l.filter((x) => x.looked_up).length,
      other_devices: (perDest.get(`${h.dest_kind}|${h.dest}`) ?? 1) - 1,
    }
  })
  const q = (p.get('q') ?? '').trim().toLowerCase()
  const shown = all.filter((r) => !q || [r.src_ip, r.dest, r.asset_name ?? '', r.listed_as ?? '', ...r.feeds].some((v) => v.toLowerCase().includes(q)))
  const byHits = p.get('sort') === 'hits'
  shown.sort((a, b) => (byHits ? b.hits - a.hits || b.last_seen.localeCompare(a.last_seen) : b.last_seen.localeCompare(a.last_seen) || b.hits - a.hits) || a.dest.localeCompare(b.dest) || a.src_ip.localeCompare(b.src_ip))
  const offset = Number(p.get('offset') ?? 0) || 0
  const limit = Math.min(200, Number(p.get('limit') ?? 200) || 200)
  const seen = all.map((r) => (r.hits > r.blocked + r.looked_up ? 'c' : r.blocked ? 'a' : 'l'))
  const n = (k: string) => seen.filter((x) => x === k).length
  return { items: shown.slice(offset, offset + limit), total: shown.length, hits: all.reduce((sum, r) => sum + r.hits, 0), connections: n('c'), attempts: n('a'), lookups: n('l'), ioc_matching: matching }
}
// Senders whose syslog the box dropped because no source declares them (S-LOG-1, FORBID-5): kept in memory on the box, so a clean install has none.
const unknownSenders = collection<UnknownSender[]>('logs_unknown_senders', () => [
  { ip: '192.168.10.3', proto: 'udp', count: 418, last_seen: new Date(Date.now() - 45e3).toISOString() },
], () => [])
const ignoredSenders = collection<{ ip: string; ignored_at: string }[]>('logs_ignored_senders', () => [], () => [])
/** Like the box: a sender a source now takes over the protocol it used is left out (a UDP source takes TCP too), as is an ignored
 *  address; the 10 seen most recently. */
function unknownView() {
  const declared = sources.get()
  const ignored = ignoredSenders.get()
  const items = unknownSenders.get().filter((u) => !ignored.some((i) => i.ip === u.ip) && !declared.some((s) => s.sender_ip === u.ip && (s.proto === u.proto || (s.proto === 'udp' && u.proto === 'tcp')))).sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, 10)
  return { items, ignored }
}
// The mirror port as a source: the card the network mock has as its SPAN port, with its own rules; saving is off until someone turns it on.
const mirrorKeep = collection<SourceStorage>('logs_mirror', () => ({ save_lines: false, keep_hours: 168, max_bytes: null }))
// The shared limit someone chose (bytes, null = automatic).
const storage = collection<{ max_bytes: number | null }>('logs_storage', () => ({ max_bytes: null }))
// A pause of storing (the disk nearly full for reasons other than the logs); null = lines are stored. A test sets it.
export const logsPausedStore = collection<{ since: string; lines_dropped: number } | null>('logs_paused', () => null)
const DISK = { total: 500e9, free: 212e9, floor: 20e9 }
// About what a line takes on disk.
const LINE_BYTES = 1100
/** What a source keeps: its rate since it was added, cut by its time and its limit. */
function keptOf(k: SourceStorage, linesPerHour: number, since: string | null) {
  const hours = since ? Math.min(k.keep_hours, (Date.now() - new Date(since).getTime()) / 3600e3) : 0
  const natural = linesPerHour * LINE_BYTES * hours
  const bytes = k.max_bytes === null ? natural : Math.min(natural, k.max_bytes)
  return { kept_bytes: Math.round(bytes), oldest_line_at: natural > 0 ? new Date(Date.now() - hours * (bytes / natural) * 3600e3).toISOString() : null }
}
function mirror(): LogMirror | null {
  const st = spanStatusOf()
  const card = networkStore.get().ifaces.find((i) => i.role === 'span')
  if (!card || modulesStore.get().find((m) => m.id === 'sensor-passive')?.enabled === false) return null
  const k = mirrorKeep.get()
  const lines = k.save_lines ? 900 : 0
  return { id: 'span', name: 'Mirror port (SPAN)', iface: card.name, state: st.verdict === 'ok' ? 'receiving' : 'silent', packets_per_s: st.packets_per_s, last_packet_at: st.last_packet_at, lines_per_hour: lines, ...k, ...keptOf(k, lines, daysAgo(0, 2)) }
}
function kept() {
  const { max_bytes } = storage.get()
  const all = sources.get().map(toSource)
  const m = mirror()
  const used = Math.round([...all, ...(m ? [m] : [])].reduce((n, s) => n + s.kept_bytes, 0) * 1.02)
  const auto = Math.min((used + DISK.free) * 0.7, used + DISK.free - DISK.floor)
  return {
    sources: all, mirror: m, max_bytes, auto_bytes: Math.round(auto), shared_bytes: Math.round(max_bytes === null ? auto : Math.min(max_bytes, auto)),
    logs_used_bytes: used, logs_bytes: Math.round(used * 1.02), disk_free_bytes: DISK.free, disk_total_bytes: DISK.total, disk_floor_bytes: DISK.floor,
    oldest_line_at: all.map((s) => s.oldest_line_at).filter((x): x is string => !!x).sort()[0] ?? null, space_cut: null, paused: logsPausedStore.get(),
  }
}
const siem = collection<Omit<SiemConfig, 'secret_last4' | 'secret_lost'> & { secret: string }>('logs_siem', () => ({
  enabled: false, format: 'syslog', host: '', port: 514, proto: 'udp', url: '', secret: '', events: ['findings', 'alerts'], last_test: null,
}))

// What a device must trust for the box's syslog TLS port: on a default box the box's own CA (the 8443 leaf is signed by it and re-issued
// on renewal), so the sample is that.
const BOX_TLS = {
  kind: 'box_ca' as const, issuer: 'CN=Vedette box CA', port: 6514,
  fingerprint_sha256: 'c3a1f0e29d4b7a86510e3fb2c8d94a7e61b05f3d2a98c47e0b1d6f5a3c2e8d91', subject: 'CN=Vedette box CA', not_after: daysAgo(-7000),
  pem: '-----BEGIN CERTIFICATE-----\nU2FtcGxlIGNlcnRpZmljYXRlIGZvciB0aGUgbW9jayBib3gu\n-----END CERTIFICATE-----\n',
}

const toSource = (stored: Stored): LogSource => {
  // the sample NAS keeps sending, so that the wrong-password test sees lines arrive that nothing reads
  const s = stored.id === 'ls-nas' ? { ...stored, last_received: nowIso() } : stored
  const a = assetsStore.get().find((x) => x.ip === s.sender_ip)
  const age = s.last_received ? Date.now() - new Date(s.last_received).getTime() : Infinity
  return { ...s, asset_id: a?.id ?? null, asset_name: a ? (a.hostname ?? a.ip) : null, asset_via: null, asset_matches: [], coverage: { ...coverageOf(s.id, CATALOG[s.kind].events), learned: learnedState(s.id, s.kind) }, ...keptOf(s, s.lines_per_hour, s.last_received && s.created_at), state: !s.last_received ? 'never' : age > 3600e3 ? 'silent' : 'receiving' }
}
const nameOf = (id: string) => sources.get().find((s) => s.id === id)?.name ?? id

// Sample events: generated once (seeded pseudo-random) and then stored, so a reload still shows the same lines.
type StoredEvent = Omit<LogEvent, 'host' | 'app' | 'message'>

function seedEvents(): StoredEvent[] {
  let seed = 20261106
  const rnd = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
  const pick = <T,>(l: T[]): T => l[Math.floor(rnd() * l.length)]!
  const pcs = Array.from({ length: 12 }, (_, i) => `192.168.10.${101 + i}`)
  const out: StoredEvent[] = []
  const add = (source_id: string, minutesAgo: number, line: string) => out.push({ id: newId('le'), ts: new Date(Date.now() - minutesAgo * 60e3).toISOString(), source_id, source_name: nameOf(source_id), line })
  for (let i = 0; i < 90; i++) {
    const m = Math.floor(rnd() * 7 * 24 * 60)
    const kind = rnd()
    if (kind < 0.5) {
      const deny = rnd() < 0.25
      add('ls-1', m, `type="traffic" subtype="forward" level="${deny ? 'warning' : 'notice'}" srcip=${pick(pcs)} dstip=${deny ? `45.${Math.floor(rnd() * 200)}.${Math.floor(rnd() * 200)}.${Math.floor(rnd() * 200)}` : pick(['142.250.66.78', '13.107.42.14', '157.240.15.35'])} dstport=${deny ? pick([23, 445, 3389]) : 443} action="${deny ? 'deny' : 'accept'}" policyid=${deny ? 0 : 3}`)
    } else if (kind < 0.7) {
      add('ls-2', m, `firewall,info input: in:ether1 out:(unknown 0), proto TCP (SYN), ${Math.floor(rnd() * 200)}.${Math.floor(rnd() * 200)}.${Math.floor(rnd() * 200)}.9:${40000 + Math.floor(rnd() * 20000)}->192.168.10.2:${pick([8291, 22, 8728])}, len 60`)
    } else {
      add('ls-3', m, pick([
        `4624: An account was successfully logged on. Account Name: ${pick(['accounts1', 'hr2', 'admin.it'])} Logon Type: ${pick([2, 3])} Source Network Address: ${pick(pcs)}`,
        `4625: An account failed to log on. Account Name: ${pick(['accounts1', 'administrator', 'sale3'])} Logon Type: 3 Source Network Address: ${pick(pcs)}`,
        '4634: An account was logged off.',
      ]))
    }
  }
  // The lines that match the digest, so a search by IP in the digest finds exactly those lines.
  add('ls-1', 12, 'type="traffic" subtype="forward" level="warning" srcip=192.168.10.105 dstip=185.220.101.47 dstport=443 action="accept" policyid=3')
  add('ls-1', 95, 'type="traffic" subtype="forward" level="warning" srcip=192.168.10.20 dstip=104.21.55.9 dstport=443 hostname="update-dsm-synology.com" action="accept" policyid=3')
  add('ls-1', 180, 'type="traffic" subtype="forward" level="warning" srcip=192.168.10.157 dstip=45.148.10.95 dstport=8080 action="accept" policyid=3')
  add('ls-3', 130, '4720: A user account was created. Subject Account Name: admin.it Target Account Name: support_tmp')
  return out.sort((a, b) => b.ts.localeCompare(a.ts))
}
const events = collection<StoredEvent[]>('logs_events', seedEvents, () => [])
// The box reads the syslog header of each line it lists.
const shown = (l: StoredEvent[]): LogEvent[] => l.map((e) => ({ ...e, ...syslogHeader(e.line) }))

function digest(): Digest {
  const lines = sources.get().reduce((n, s) => n + s.lines_per_hour * 24, 0)
  // Like the box (historyDays): whole days since the first line of the oldest source, at most 7. The mock has no first-line time: a source that
  // received something counts from when it was added.
  const history = Math.min(7, Math.max(0, ...sources.get().filter((s) => s.last_received).map((s) => Math.floor((Date.now() - new Date(s.created_at).getTime()) / 86400e3))))
  const feedsOff = modulesStore.get().find((m) => m.id === 'feeds')?.enabled === false // PRE-3: with Feeds off the list is empty (the page says why)
  const matching = !feedsOff && iocListed() // like the box: false when no switched-on feed lists an indicator
  // A clean install: no real logs yet so the digest is empty (the sample digest mentions IPs and devices that do not exist in this install).
  if (dataMode() === 'clean') return { generated_at: nowIso(), lines_24h: lines, baseline_days: 7, history_days: history, new: [], spikes: [], bad_connections: [], ioc_matching: matching }
  const fresh: NewItem[] = [
    { id: 'n-1', signature: 'Blocked access to port 3389 (Remote Desktop) from the Internet', source_id: 'ls-1', source_name: nameOf('ls-1'), count: 212, first_seen: daysAgo(0, 6), sample: 'type="traffic" level="warning" srcip=45.9.148.20 dstip=192.168.10.1 dstport=3389 action="deny"' },
    { id: 'n-2', signature: '4720: A new user account was created', source_id: 'ls-3', source_name: nameOf('ls-3'), count: 1, first_seen: daysAgo(0, 2), sample: 'Subject Account Name: admin.it Target Account Name: support_tmp' },
    { id: 'n-3', signature: 'Winbox login from a machine that never logged in before', source_id: 'ls-2', source_name: nameOf('ls-2'), count: 3, first_seen: daysAgo(0, 9), sample: 'system,info,account user admin logged in from 192.168.10.113 via winbox' },
  ]
  const spikes: SpikeItem[] = [
    { id: 's-1', signature: '4625: Failed logon (network type)', source_id: 'ls-3', source_name: nameOf('ls-3'), count: 340, baseline_per_day: 22, sample: 'Account Name: administrator Logon Type: 3 Source Network Address: 192.168.10.113' },
    { id: 's-2', signature: 'Blocked DNS to 8.8.8.8 (forcing internal DNS)', source_id: 'ls-1', source_name: nameOf('ls-1'), count: 96, baseline_per_day: 9, sample: 'type="traffic" srcip=192.168.10.108 dstip=8.8.8.8 dstport=53 action="deny"' },
  ]
  const assets = assetsStore.get()
  // Like the box (INV-7, iochits.go): the hits of the last 24 hours, newest first, at most 20, and the device resolved from the inventory when read, so
  // removing or renaming a device is reflected.
  const since = Date.now() - 86400e3
  const bad: IocHit[] = feedsOff ? [] : iocHits.get().filter((r) => new Date(r.ts).getTime() >= since).sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, 20)
    .map((r) => { const a = assets.find((x) => x.ip === r.src_ip); return { ...r, asset_id: a?.id ?? null, asset_name: a ? (a.hostname ?? a.ip) : null } })
  return { generated_at: nowIso(), lines_24h: lines, baseline_days: 7, history_days: history, new: fresh, spikes, bad_connections: bad, ioc_matching: matching }
}

function validateSource(b: Partial<SourceInput>, selfId?: string) {
  const name = String(b.name ?? '').trim()
  if (!KIND_IDS.includes(b.kind as SourceKind)) return fail(400, 'bad_kind', 'Choose a device type from the list.')
  if (!NAME_RE.test(name)) return fail(400, 'bad_name', 'The name may only contain letters without accents, digits, hyphens, dots or underscores, start with a letter or digit, and be at most 64 characters. Example: FW-HQ.')
  if (!IPV4_RE.test(String(b.sender_ip ?? ''))) return fail(400, 'bad_ip', 'The IP address of the sending device is not valid. Enter it like 192.168.10.1.')
  if (!CATALOG[b.kind as SourceKind].protos.includes(b.proto as Proto)) return fail(400, 'bad_proto', 'This device type cannot send logs with the chosen protocol. Pick another protocol from the list.')
  if (!Number.isInteger(b.port) || b.port! < 1 || b.port! > 65535) return fail(400, 'bad_port', 'The port must be a number from 1 to 65535. Usually 514 (UDP or TCP) or 6514 (TLS).')
  if (b.client_cert_sha256) {
    if (b.proto !== 'tls') return fail(400, 'bad_client_cert', 'Only a TLS source can have a client certificate, given as its SHA-256 fingerprint: 64 hexadecimal characters.')
    if (!/^[0-9a-f]{64}$/.test(b.client_cert_sha256)) return fail(400, 'bad_client_cert', 'Only a TLS source can have a client certificate, given as its SHA-256 fingerprint: 64 hexadecimal characters.')
  }
  if (sources.get().some((s) => s.id !== selfId && s.sender_ip === b.sender_ip)) return fail(409, 'duplicate', 'There is already a log source with this IP address. Edit that one instead of adding a new one: a UDP source also takes lines from its IP over TCP.')
  return null
}

const WINDOW_MS: Record<EventWindow, number> = { '1h': 3600e3, '24h': 86400e3, '7d': 7 * 86400e3 }

// The checks of the box (modules/logs/siem.go SetSiem), in its order: format, then the destination (URL or host, port, protocol, and an address
// that no SIEM may be at), then the events, then the signing key; a webhook with no saved key and none sent is refused last.
const SIEM_HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/
const NUMERIC_LABEL_RE = /^(0x[0-9a-f]+|[0-9]+)$/
const SIEM_METADATA = ['100.100.100.200', '192.0.0.192', 'fd00:ec2::254'] // cloud metadata endpoints that are not link-local
const BAD_HOST = 'The SIEM server must be an IP address or a domain name, for example 192.168.10.50 or siem.company.com.'
const BAD_URL = 'The webhook URL must start with https:// (or http:// on an internal network). Example: https://siem.company.com/hooks/vedette.'
// SYS-7: link-local, multicast, unspecified, broadcast and a metadata endpoint are never a destination; nor is Vedette itself: loopback
// and localhost on every port, the box's own address on Vedette's own ports. A name that is an address in disguise (2130706433, 0x7f.1) is
// not a host name. Names are resolved only on the box's socket.
const VEDETTE_PORTS = [514, 6514, 8443, 8444, 8765]
const OWN_TEXT = "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."
function siemHostProblem(raw: string, port: number) {
  const host = raw.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  const blocked = fail(400, 'blocked_host', 'The SIEM cannot be a link-local, multicast or unspecified address, or a cloud metadata service.')
  const own = fail(400, 'blocked_host', OWN_TEXT)
  if (IPV4_RE.test(host)) {
    const [a = 0, b = 0] = host.split('.').map(Number)
    if (a === 127 || (host === boxInfo().ip && VEDETTE_PORTS.includes(port))) return own
    return host === '0.0.0.0' || (a >= 224 && a <= 239) || (a === 169 && b === 254) || host === '255.255.255.255' || SIEM_METADATA.includes(host) ? blocked : null
  }
  if (host === '::1') return own
  if (host.includes(':')) return host === '::' || /^fe[89ab]/.test(host) || /^ff/.test(host) || SIEM_METADATA.includes(host) ? blocked : null
  if (NUMERIC_LABEL_RE.test(host.split('.').at(-1) ?? '')) return fail(400, 'bad_host', BAD_HOST)
  return host === 'localhost' || host.endsWith('.localhost') ? own : null
}
function validateSiem(b: Partial<SiemInput>, saved: { secret: string }) {
  if (!['syslog', 'cef', 'json'].includes(String(b.format))) return fail(400, 'bad_format', 'Choose a format: syslog, CEF or JSON webhook.')
  if (b.format === 'json') {
    const raw = String(b.url ?? '').trim()
    let u: URL | null = null
    try { u = new URL(raw) } catch { /* not a URL */ }
    // eslint-disable-next-line no-control-regex
    if (!u || raw.length > 2048 || !/^https?:$/.test(u.protocol) || u.hostname === '' || u.username || u.password || u.hash || u.port === '0' || /[^\x21-\x7e]/.test(raw)) return fail(400, 'bad_url', BAD_URL)
    const problem = siemHostProblem(u.hostname, Number(u.port || (u.protocol === 'http:' ? 80 : 443))); if (problem) return problem
  } else {
    const host = String(b.host ?? '').trim()
    if (host.length > 253 || !(IPV4_RE.test(host) || SIEM_HOST_RE.test(host))) return fail(400, 'bad_host', BAD_HOST)
    if (!Number.isInteger(b.port) || b.port! < 1 || b.port! > 65535) return fail(400, 'bad_port', 'The port must be a number from 1 to 65535.')
    if (!['udp', 'tcp', 'tls'].includes(String(b.proto))) return fail(400, 'bad_proto', 'Choose UDP, TCP or TLS.')
    const problem = siemHostProblem(host, b.port!); if (problem) return problem
  }
  const ev = Array.isArray(b.events) ? b.events : []
  if (ev.length === 0 || ev.length > SIEM_EVENTS.length || ev.some((e) => !SIEM_EVENTS.includes(e)) || new Set(ev).size !== ev.length) return fail(400, 'bad_events', 'Choose at least one event type to forward.')
  if (b.secret && [...b.secret].length < 16) return fail(400, 'bad_secret', 'The signing key needs at least 16 characters. Press Generate random if you want a random one.')
  // eslint-disable-next-line no-control-regex
  if (b.secret && (new TextEncoder().encode(b.secret).length > 512 || b.secret !== b.secret.trim() || /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/.test(b.secret))) {
    return fail(400, 'bad_secret', 'The signing key can be at most 512 bytes, with no control characters and no space at either end.')
  }
  if (b.format === 'json' && !b.secret && !saved.secret) return fail(400, 'secret_required', 'Enter the webhook signing key.')
  return null
}
const publicSiem = (c: ReturnType<typeof siem.get>): SiemConfig => { const { secret, ...rest } = c; return { ...rest, secret_last4: secret ? secret.slice(-4) : null, secret_lost: false } }

export const handlers = [
  ...activityHandlers,
  ...learnedHandlers(() => sources.get()),

  http.get(`${API}/logs/sources`, () => {
    const denied = guard('viewer'); if (denied) return denied
    return HttpResponse.json({ box: { ...boxInfo(), tls: BOX_TLS }, ...kept() })
  }),

  http.post(`${API}/logs/sources`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<SourceInput>(request)
    const bad = validateSource(b); if (bad) return bad
    const s: Stored = { id: newId('ls'), kind: b.kind!, name: b.name!.trim(), sender_ip: b.sender_ip!, proto: b.proto!, port: b.port!, last_received: null, lines_per_hour: 0, created_at: nowIso(), client_cert_sha256: b.client_cert_sha256 || null, ...KEEP }
    sources.update((l) => [...l, s])
    audit('logs.source_add', s.name, `${s.kind} ${s.sender_ip} ${s.proto}/${s.port}`)
    return HttpResponse.json(toSource(s), { status: 201 })
  }),

  http.put(`${API}/logs/sources/:id`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const id = String(params.id)
    if (!sources.get().some((s) => s.id === id)) return fail(404, 'not_found', 'No such log source.')
    const b = await body<SourceInput>(request)
    const bad = validateSource(b, id); if (bad) return bad
    const was = sources.get().find((s) => s.id === id)!.kind
    let out: Stored | undefined
    sources.update((l) => l.map((s) => (s.id === id ? (out = { ...s, kind: b.kind!, name: b.name!.trim(), sender_ip: b.sender_ip!, proto: b.proto!, port: b.port!, client_cert_sha256: b.client_cert_sha256 || null }) : s)))
    // what was learned was about the old type of device
    if (out!.kind !== was) learnedStore.update(({ [id]: _, ...rest }) => rest)
    audit('logs.source_edit', out!.name)
    return HttpResponse.json(toSource(out!))
  }),

  http.delete(`${API}/logs/sources/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = sources.get().find((x) => x.id === params.id)
    if (!s) return fail(404, 'not_found', 'No such log source.')
    sources.update((l) => l.filter((x) => x.id !== s.id))
    audit('logs.source_delete', s.name, 'logs already received are kept as long as the source kept them')
    return new HttpResponse(null, { status: 204 })
  }),

  http.get(`${API}/logs/unknown-senders`, () => guard('operator') ?? HttpResponse.json(unknownView())),

  http.post(`${API}/logs/unknown-senders/ignore`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ ip: string; ignore: boolean }>(request)
    if (!b.ip) return fail(400, 'invalid_ip', 'Enter an IP address.')
    const list = ignoredSenders.get()
    if (list.some((i) => i.ip === b.ip) !== b.ignore) {
      ignoredSenders.set(b.ignore ? [{ ip: b.ip, ignored_at: new Date().toISOString() }, ...list] : list.filter((i) => i.ip !== b.ip))
      audit(b.ignore ? 'logs.sender_ignore' : 'logs.sender_unignore', b.ip, '')
    }
    return HttpResponse.json(unknownView())
  }),

  http.get(`${API}/logs/digest`, () => {
    const denied = guard('viewer'); if (denied) return denied
    return HttpResponse.json(digest())
  }),

  http.get(`${API}/logs/bad-connections`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const r = badConnections(new URL(request.url).searchParams)
    return r ? HttpResponse.json(r) : fail(400, 'bad_window', 'The time range must be 24h or 7d.')
  }),

  http.get(`${API}/logs/events`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const p = new URL(request.url).searchParams
    const w = p.get('window') as EventWindow
    if (!(w in WINDOW_MS)) return fail(400, 'bad_window', 'The time range must be 1h, 24h or 7d.')
    const src = p.get('source') ?? ''
    const q = (p.get('q') ?? '').trim().slice(0, 200).toLowerCase()
    const since = Date.now() - WINDOW_MS[w]
    const all = events.get().filter((e) => new Date(e.ts).getTime() >= since && (!src || e.source_id === src) && (!q || e.line.toLowerCase().includes(q) || e.source_name.toLowerCase().includes(q)))
    // A keyword search answers 200 matches at most and, when older lines may remain, `next_cursor` (the id of the last line shown) that
    // `cursor` continues from; the real box also stops at a time budget, which a mock has no reason to imitate.
    const cursor = p.get('cursor')
    if (cursor && !q) return fail(400, 'bad_cursor', 'That search position is not valid. Search again from the start.')
    if (q) {
      const from = cursor ? all.findIndex((e) => e.id === cursor) + 1 : 0
      if (cursor && from === 0) return fail(400, 'bad_cursor', 'That search position is not valid. Search again from the start.')
      const page = all.slice(from, from + 200)
      const more = from + 200 < all.length
      return HttpResponse.json({ events: shown(page), total: page.length, next_cursor: more ? page[page.length - 1]!.id : null, ...(more ? { searched_back_to: page[page.length - 1]!.ts } : {}) })
    }
    return HttpResponse.json({ events: shown(all.slice(0, 200)), total: all.length, next_cursor: null })
  }),

  http.put(`${API}/logs/sources/:id/storage`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const id = String(params.id)
    const b = await body<SourceStorage>(request)
    if (!KEEP_HOURS.includes(b.keep_hours as SourceStorage['keep_hours'])) return fail(400, 'bad_keep', 'Lines can be kept for 24 hours, or 7, 30, 90 or 180 days.')
    const v = b.max_bytes ?? null
    if (v !== null && (!Number.isInteger(v) || v < 1e8 || v > 1e14)) return fail(400, 'bad_storage_limit', 'The storage limit of a source must be from 0.1 GB to 100,000 GB, or no limit.')
    const next: SourceStorage = { save_lines: b.save_lines === true, keep_hours: b.keep_hours!, max_bytes: v }
    const src = sources.get().find((s) => s.id === id)
    if (id === 'span') mirrorKeep.set(next)
    else if (!src) return fail(404, 'not_found', 'No such log source.')
    else sources.update((l) => l.map((s) => (s.id === id ? { ...s, ...next } : s)))
    audit('logs.source_storage', src?.name ?? 'Mirror port (SPAN)', next.save_lines ? `lines saved for ${next.keep_hours === 24 ? '24 hours' : `${next.keep_hours / 24} days`}, ${v === null ? 'no limit of its own' : `at most ${v / 1e9} GB`}` : 'lines not saved')
    return HttpResponse.json(next)
  }),

  http.put(`${API}/logs/storage-limit`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ max_bytes?: unknown }>(request)
    const v = b.max_bytes
    if (v !== null && (typeof v !== 'number' || !Number.isInteger(v) || v < 1e9 || v > 1e14)) return fail(400, 'bad_storage_limit', 'The shared limit must be from 1 GB to 100,000 GB, or automatic.')
    storage.set({ max_bytes: v })
    audit('logs.storage_limit', 'retention', v === null ? 'automatic' : `${v / 1e9} GB`)
    return HttpResponse.json({ max_bytes: v })
  }),

  http.get(`${API}/logs/siem`, () => {
    const denied = guard('admin'); if (denied) return denied
    return HttpResponse.json(publicSiem(siem.get()))
  }),

  http.put(`${API}/logs/siem`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<SiemInput>(request)
    const cur = siem.get()
    const bad = validateSiem(b, cur); if (bad) return bad
    const next = { ...cur, enabled: b.enabled === true, format: b.format!, host: b.format === 'json' ? '' : b.host!.trim(), port: b.format === 'json' ? 514 : b.port!, proto: b.format === 'json' ? 'udp' as const : b.proto!, url: b.format === 'json' ? b.url!.trim() : '', events: b.events!, secret: b.secret ? b.secret : cur.secret, last_test: null }
    siem.set(next)
    audit('logs.siem_save', b.format === 'json' ? next.url : `${next.host}:${next.port}`, `${next.format}, ${next.enabled ? 'on' : 'off'}`)
    return HttpResponse.json(publicSiem(next))
  }),

  http.post(`${API}/logs/siem/test`, () => {
    const denied = guard('admin'); if (denied) return denied
    const c = siem.get()
    const target = c.format === 'json' ? c.url : c.host
    if (!target) return fail(400, 'not_configured', 'No SIEM destination is saved. Enter and save the configuration before sending a test.')
    const unreachable = /\.(invalid|test)\b/.test(target)
    const result = unreachable
      ? { at: nowIso(), ok: false, detail: `Could not connect to ${target}. Check the name or IP address, the port and any firewall between the box and the SIEM.` }
      : { at: nowIso(), ok: true, detail: c.format === 'json' ? 'The destination returned HTTP 200.' : `Sent 1 test record to ${c.host}:${c.port}/${c.proto}.` }
    siem.set({ ...c, last_test: result })
    audit('logs.siem_test', target, result.ok ? 'ok' : 'failed')
    return HttpResponse.json(result)
  }),
]
