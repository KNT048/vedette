// Mock API for the inventory module. Assets live in the shared assetsStore; the module's own tables are prefixed inv_.
// An observation is never overwritten (ARCHITECTURE §4): a manual edit only adds one observation with the source "manual".
import { http, HttpResponse } from 'msw'
import kev from '@/mocks/fixtures/kev.json'
import { API, audit, body, CIDR_RE, currentUser, fail, guard, IPV4_RE } from '@/mocks/http'
import { assetsStore, boxInfo, installStore, isOn, findingsStore } from '@/mocks/stores'
import { closeNotInstalled, matchAssetToKev, rematchOs, reopenNotInstalled } from '@/mocks/match'
import { startOutcome } from '@/mocks/outcome'
import type { WithOutcome } from '@/lib/outcomeFollow'
import { collection, dataMode, daysAgo, newId, nowIso, peek } from '@/mocks/db'
import { boxAddress, networkStore, spanStatusOf } from '@/mocks/network'
import type { Asset, AssetKind, ObsSource, Software } from '@/lib/types'
import { OSQUERY_SCHEDULE } from './agentConfig'
import { linuxInstallScript, NO_BOX_ADDRESS, OSQUERY_VERSION, windowsInstallScript } from './installScripts'
import { sha256Hex } from './kinds'
import { hasOpenFindings } from './deviceQuery'
import { customEntry, findById, findCatalog, operatingSystemsOf, searchCatalog, type CatalogEntry } from './catalog'
import type {
  AddDeviceInput, AddDeviceResult, AgentNode, AgentReport, AgentToken, DeviceAddress, DeviceDetail, DeviceRow, DeviceSource, DevicesResponse, ImportResult,
  InventorySettings, KeepSeparateInput, MergeField, MergeInput, MergePreview, MergeSide, ObsField, Observation, OsqueryPackage, PossibleSame, RegularScan, SamePairs, Sensor, SettingsInput,
  DeviceSnmp, DeviceSnmpInput, SnmpAnswer, SnmpAuth, SnmpCheckResult, SnmpNotice, SnmpPriv, SnmpReason, SnmpResponse, SnmpVersion,
  DeviceSourceRow, DeviceSourcesView, SoftwareLine, SoftwareName, SplitInput, WazuhConnection, WazuhInput,
  DeviceState, Suggestion, AppliedIdentity, Replaced,
} from './types'
type ScanScope = NonNullable<DeviceRow['scan_scope']>
import { KINDS } from './types'
import { DeviceSource as DeviceSourceEnum } from './contract'
import { cidrRange, hasHostBits, isPrivateCidr, LOCAL_RANGE_NAMES, normalizeRange, overlapping } from './validate'
import { badUserName, declaredSoftwareOnly, nameOf, neverSeen } from './nameOf'
import { deviceRisk, exploitedFindingsOf } from '@/features/findings/modelMocks'
import { deviceCheck } from '@/features/findings/checkMocks'
import type { DeviceCheck } from '@/features/findings/types'

/** The device page's check carries what the data says of the device's software (findings DevicePairs); the lists carry none. */
const withPairs = (c: DeviceCheck | null): DeviceCheck | null => (c?.state === 'checked' ? {
  // the last full pass counted it before its last match (an event's match counts nothing)
  ...c, pairs: { named: 14, undecided: 3, outside_window: 6, as_of: new Date(new Date(c.checked_at ?? Date.now()).getTime() - 50 * 60_000).toISOString(),
    causes: [{ cause: 'rows_name_other_release', count: 2 }, { cause: 'list_incomplete', count: 1 }] },
} : c)
import { applyPlatform } from '@/features/findings/modelMocks'
import { DEVICE_STATUSES } from '@/lib/statusCodes'
import { actsAs, lookupType, TYPE_IDS } from '@/lib/deviceTypes'

// The box address Vedette puts into the agent configuration: Vedette serves both the UI and the API on https://<box IP>:8443 (TLS). When the IP is unknown, leave a clearly empty placeholder, never invent one.
const serverUrl = () => `https://${boxAddress() ?? NO_BOX_ADDRESS}:8443` // The Box address
const noBoxAddress = () => fail(404, 'no_box_address', "This box knows no address that other machines can reach, so an install script would point nowhere. Open Vedette at its network address; on a container-only install first set VEDETTE_BIND_IP to this machine's LAN address and VEDETTE_HOSTS to that address or a name for it. Then copy the command again.")
const FIELD_ORDER: ObsField[] = ['kind', 'hostname', 'mac', 'vendor', 'model', 'os']

const kevVulns = (kev as { vulns: { cve: string; vendor: string; product: string }[] }).vulns
const cvesFor = (keys: string[]) => kevVulns.filter((v) => keys.includes(`${v.vendor}|${v.product}`.toLowerCase())).map((v) => v.cve)

// ---- module tables ----
interface Meta { suspicious?: boolean; fragile_manual?: boolean; regular_scan?: RegularScan; approved_at?: string; scan_source?: 'on' | 'off'; snmp_source?: 'on' | 'off'; agent_source?: 'on' | 'off'; /** Reading the device's firmware (a printer's IPP read, once a day): unset is the default, which reads; 'off' stops it. */ ask_source?: 'on' | 'off'; ignored_at?: string; /** The preview's stand-in for the box's address checks: an included device paused (another device answered at its address, or only its agent reports it). */ scan_pause?: 'address_doubt' | 'agent_address' }
/** A device's network scan and SNMP reads, the default resolved (on for a device a sensor found, off for one added by hand). */
const sourceOf = (a: Asset, which: 'scan_source' | 'snmp_source'): 'on' | 'off' => {
  if (metaStore.get()[a.id]?.ignored_at) return 'off' // Off while ignored; the stored choice stays for when it is watched again
  const stored = metaStore.get()[a.id]?.[which]
  if (stored) return stored
  if (which === 'scan_source') return 'on'
  if (a.origin === 'manual') return 'off'
  // outside the LAN ranges a discovered device's default SNMP does not reach it; it shows off until a person turns it on
  if (IPV4_RE.test(a.ip) && !inList(a.ip, loadSettings().lan_ranges)) return 'off'
  return 'on'
}
export type StoredObs = Omit<Observation, 'current'>
// the sample data shows a device included one by one outside the networks and one whose inclusion is paused
export const metaStore = collection<Record<string, Meta>>('inv_meta', () => ({ 'a-seen01': { scan_source: 'on' }, 'a-seen03': { scan_source: 'on', scan_pause: 'address_doubt' } }), () => ({}))
const obsStore = collection<Record<string, StoredObs[]>>('inv_obs', () => ({}))
const notifyStore = collection<{ enabled: boolean }>('inv_notify', () => ({ enabled: true }))
type StoredSettings = Omit<InventorySettings, 'version'>
export const settingsStore = collection<StoredSettings>('inv_settings', () => ({
  lan_ranges: ['192.168.10.0/24', '192.168.20.0/24'],
  active: { enabled: true, days: [1, 2, 3, 4, 5, 6, 7], from: '22:00', to: '05:00', rate: 50, exclusions: [] },
  fragile_kinds: ['printer', 'camera', 'nvr', 'nas', 'ap', 'iot'], regular_scan_kinds: [],
  scope_confirmed_at: daysAgo(36), scope_confirmed_by: 'admin@acme.example',
}), () => ({
  // Fresh install: no network range yet, the scope is not confirmed so there is no active scan. The administrator declares it under Scans › Scan policy.
  lan_ranges: [],
  active: { enabled: false, days: [1, 2, 3, 4, 5, 6, 7], from: '22:00', to: '05:00', rate: 50, exclusions: [] },
  fragile_kinds: ['printer', 'camera', 'nvr', 'nas', 'ap', 'iot'], regular_scan_kinds: [],
  scope_confirmed_at: null, scope_confirmed_by: null,
}))
// Only the sensor of this box itself (multiple sites are not supported yet).
type StoredSensor = Omit<Sensor, 'interface' | 'interfaces' | 'span' | 'chosen' | 'span_status' | 'capture_error' | 'kernel_dropped' | 'identity_texts' | 'headers' | 'upnp_locations' | 'upnp_reads'>
/** What the sensor and the description reads counted (the heartbeat's drops, core's own counts): demo numbers while online, the
 *  heartbeat's zeros otherwise (core's own counts stay). */
export function sensorCounters(online: boolean): Pick<Sensor, 'identity_texts' | 'headers' | 'upnp_locations' | 'upnp_reads'> {
  const n = (v: number) => (online ? v : 0)
  return {
    identity_texts: { handed: 412, too_long: n(3), budget: n(0), proxy: n(1), off_link: n(2), conflict: n(0), unpaired: n(4), rejected: n(0) },
    headers: { handed: 57, budget: n(0), conflict: n(1), forwarded: n(9), multi_ip: n(0), proxy: n(0), server_offlink: n(14), unbound: n(2) },
    upnp_locations: { handed: 18, bad_location: n(1), not_root: n(96), off_link: n(0), rejected: n(0) },
    upnp_reads: { pending: 2, asked: 6, answered: 5, failed: { timeout: 1 }, not_asked: { fragile: 9, settling: 1 } },
  }
}
export const sensorsStore = collection<StoredSensor[]>('sp_sensor', () => [
  { id: 'sn-local', name: 'vedette-hq', status: 'online', last_seen: nowIso(), version: '0.1.0', devices_seen: 30 },
], () => [
  // Fresh install: the box's own sensor, no device seen yet.
  { id: 'sn-local', name: boxInfo().hostname, status: 'online', last_seen: nowIso(), version: '0.1.0', devices_seen: 0 },
])
/** Container-only install: the cards the sensor container reported in its heartbeat and the card the admin
 *  chose (null: the default card), SPAN or not. A clean install has not started the sensor yet (compose.sensors.yaml): no heartbeat, no card. */
type ReportedCard = { name: string; ipv4: string | null; link: boolean }
/** capture_error: what the sensor's heartbeat says about its capture; unset = it captures. A rootless container reports no_permission. */
export const containerSensorStore = collection<{ connected: boolean; cards: ReportedCard[]; chosen: string | null; span: boolean; capture_error?: Sensor['capture_error']; kernel_dropped?: number }>('sp_container', () => ({
  connected: true, chosen: null, span: false,
  cards: [{ name: 'eno1', ipv4: '192.168.10.20/24', link: true }, { name: 'eno2', ipv4: null, link: true }, { name: 'wlp2s0', ipv4: null, link: false }, { name: 'docker0', ipv4: '172.17.0.1/16', link: true }, { name: 'lo', ipv4: '127.0.0.1/8', link: true }],
}), () => ({ connected: false, cards: [], chosen: null, span: false }))
/** core/sensorlink VirtualIfaceName: a link that is not a network card. */
const VIRTUAL = /^(lo|veth|podman|cni|docker|br|virbr|vdh|bond|tun|tap|wg|dummy|vnet|macvtap|ifb|vedette)|[.@]/
/** GET /inventory/sensors on a container-only install: everything about the cards comes from the heartbeat; never_connected before the first one. */
function containerSensors() {
  const c = containerSensorStore.get()
  // Of the cards that are up with an address, the one wired card, else the one card; two candidates → none.
  // The backend counts only a global IPv4 (globalIPv4); the fixtures hold no link-local address.
  // Links that are not cards (sensorlink.VirtualIfaceName: loopback, container bridges, veth, VPN) are never the default nor listed.
  const cards = c.cards.filter((x) => !VIRTUAL.test(x.name))
  const withAddress = cards.filter((x) => x.link && x.ipv4)
  const wired = withAddress.filter((x) => !/^w[lw]/.test(x.name))
  const dflt = wired.length === 1 ? wired[0]!.name : wired.length === 0 && withAddress.length === 1 ? withAddress[0]!.name : null
  return sensorsStore.get().map((s) => ({
    ...s, status: c.connected ? s.status : 'never_connected' as const, last_seen: c.connected ? s.last_seen : null, version: c.connected ? s.version : null, devices_seen: c.connected ? s.devices_seen : 0,
    interface: c.chosen ?? dflt, interfaces: cards.map((x) => x.name).sort(), span: c.span, chosen: c.chosen !== null,
    span_status: c.span ? { verdict: 'ok' as const, packets_per_s: 140, other_macs: 12 } : { verdict: 'off' as const, packets_per_s: 0, other_macs: 0 },
    capture_error: c.connected ? (c.capture_error ?? null) : null, // only an online sensor's heartbeat says anything about now
    kernel_dropped: c.connected ? (c.kernel_dropped ?? 0) : 0,
    ...sensorCounters(c.connected),
  }))
}
const agentsStore = collection<AgentToken[]>('intake_agent_tokens', () => [
  { id: 'tk-osquery', name: 'osquery on SRV-AD and SRV-FILE', kind: 'osquery', last4: 'k3Pq', created_at: daysAgo(12), created_by: 'admin@example.test', last_received: daysAgo(0, 3), hosts: 2, expires_at: new Date(Date.now() + 5 * 864e5).toISOString(), device_id: null },
  { id: 'tk-old-unused', name: 'osquery install (never run)', kind: 'osquery', last4: 'u9Zx', created_at: daysAgo(3), created_by: 'admin@example.test', last_received: null, hosts: 0, expires_at: new Date(Date.now() - 2 * 864e5).toISOString(), device_id: null },
  // made two hours ago and not run yet: a token no machine enrolled with expires 24 hours after it was made
  { id: 'tk-web-new', name: 'osquery for the web servers', kind: 'osquery', last4: 'w7Mf', created_at: new Date(Date.now() - 2 * 3_600_000).toISOString(), created_by: 'admin@example.test', last_received: null, hosts: 0, expires_at: new Date(Date.now() + 22 * 3_600_000).toISOString(), device_id: null },
], () => [])
/** The token each machine enrolled with (by device id), when it is not the shared sample token: the box's node → token link. */
const nodeTokenStore = collection<Record<string, string>>('agent_node_token', () => ({}), () => ({}))
/** When a device's agent last enrolled under another token (by device id): the new record's enrolled_at, after its replaced one's. */
const nodeEnrolledStore = collection<Record<string, string>>('agent_node_enrolled', () => ({}), () => ({}))
/** The box counts a token's machines at read time (agent-intake INV-17): its node records. */
const withHosts = (l: AgentToken[]) => { const nodes = agentNodes(); return l.map((k) => ({ ...k, hosts: nodes.filter((n) => n.token_id === k.id).length })) }
const tokensNow = () => withHosts(agentsStore.get())
type StoredWazuh = WazuhConnection & { password: string }
// The box's CA certificate (mock: a fake value, embedded in the script the way the real one embeds the box's self-signed CA).
const MOCK_CA = '-----BEGIN CERTIFICATE-----\nMIIBmockVedetteBoxCA0000000000000000000000000000000000000000000000\n(mock certificate: the real box embeds its own CA here)\n-----END CERTIFICATE-----'
/** The five packages the real box serves, with the sizes and SHA-256 of deploy/osquery/PINS; the mock has no file to send. */
const V = OSQUERY_VERSION
const MOCK_PACKAGES: OsqueryPackage[] = [
  { file: `osquery_${V}-1.linux_amd64.deb`, platform: 'linux', format: 'deb', arch: 'x86_64', size: 29865994, sha256: 'c6a37aec1156712cce0fafeb01a3697a2b73a1863a2b39fc3473b07600aea68d' },
  { file: `osquery_${V}-1.linux_arm64.deb`, platform: 'linux', format: 'deb', arch: 'arm64', size: 27773414, sha256: '6a14f55b8be802e1e9b10108295ce7df82437e02161f28030ce71711fbf27a64' },
  { file: `osquery-${V}-1.linux.x86_64.rpm`, platform: 'linux', format: 'rpm', arch: 'x86_64', size: 29736325, sha256: 'e0ba6a45327a5abdfa42b4ae9f37637af5c4006d588061940668358f80d59244' },
  { file: `osquery-${V}-1.linux.aarch64.rpm`, platform: 'linux', format: 'rpm', arch: 'arm64', size: 27723013, sha256: 'e6cb11f99fde4329edfaf0000aa57997fe52365251848f9f47780e4446b8eea9' },
  { file: `osquery-${V}.msi`, platform: 'windows', format: 'msi', arch: 'x86_64', size: 20844544, sha256: '36cc35dea559270c48040d894adde22785150bd2fcfe8f2489b86ead4688b004' },
]
const installers = async () => {
  const box = serverUrl()
  const linux = linuxInstallScript(box, MOCK_CA)
  const windows = windowsInstallScript(box, MOCK_CA)
  return {
    osquery_version: OSQUERY_VERSION,
    linux: { url: `${box}/api/v1/install/osquery.sh`, sha256: await sha256Hex(linux), script: linux },
    windows: { url: `${box}/api/v1/install/osquery.ps1`, sha256: await sha256Hex(windows), script: windows },
    packages: MOCK_PACKAGES,
  }
}
const expired = (t: AgentToken) => t.expires_at !== null && new Date(t.expires_at).getTime() < Date.now()
const wazuhStore = collection<StoredWazuh | null>('intake_wazuh', () => null, () => null)

// ---- helpers ----
const rand = (n: number, alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789') => {
  const b = crypto.getRandomValues(new Uint8Array(n))
  return Array.from(b, (x) => alphabet[x % alphabet.length]).join('')
}
// eslint-disable-next-line no-control-regex
const LABEL_RE = /^[^<>\u0000-\u001f]{1,64}$/
const VERSION_RE = /^[\w.\-+() ]{1,40}$/u
const hasIp = (a: Asset) => a.ip !== '' && a.ip !== '—'
/** Reads the settings; a range stored with host bits ("10.142.0.5/24") is reduced to the network address. A range without /prefix is kept as is so the UI shows the error on that row and does not block other actions. */
/** A short hash of a string (FNV-1a), for the mock's versions. */
/** Who read a row, for a person (inventory readBy): how the device stated it, a network scan, or network traffic. */
function readBy(source: string): string {
  switch (source) {
    case 'agent': return 'its agent'
    case 'snmp': return 'its SNMP answer'
    case 'nmap': case 'scan': return 'a network scan'
    case 'passive': return 'network traffic'
  }
  return source
}

export function hashOf(s: string): string {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16).padStart(8, '0')
}
/** Version of the shared safety block (inventory INV-32, #860): names its values as the backend's SafetyVersion does,
 *  the discovery switch included; GET /scanning safety.version, GET /inventory/settings and GET /scans/config version. */
export function safetyVersion(): string {
  const st = settingsStore.get()
  return hashOf(JSON.stringify([st.lan_ranges, st.scope_confirmed_at, st.scope_confirmed_by, st.active, st.fragile_kinds, st.regular_scan_kinds, peek('scanning_check_rate') ?? null]))
}
export const SAFETY_CHANGED = 'These safety settings changed since you opened the page (another admin, another tab, or a range or exclusion added elsewhere). Review the current values and save again.'

function loadSettings(): StoredSettings {
  const cur = settingsStore.get()
  const next = [...new Set(cur.lan_ranges.map((r) => normalizeRange(r).value))]
  if (JSON.stringify(next) === JSON.stringify(cur.lan_ranges)) return cur
  const upd = { ...cur, lan_ranges: next }
  settingsStore.set(upd)
  return upd
}
const policyFragile = (kind: AssetKind) => (settingsStore.get().fragile_kinds as string[]).includes(actsAs(kind)) // a type acts as one of the 13 kinds

// ---- The box itself is the first device (S-INV-5) ----
export const BOX_ID = 'a-box'
const boxSoftware = (key: string, display: string, vendor: string, product: string, version: string, kev: string[]): Software => ({ id: `s-box-${key}`, display, vendor, product, version, kev, source: 'agent', confidence: 1 })
/** Packages on the box (dpkg), source "this box" (the box's own agent), confidence 1.0. The versions match the sample operating-system state in Settings, Updates. */
const BOX_SOFTWARE: Software[] = [
  boxSoftware('openssh', 'OpenSSH server', 'OpenBSD', 'OpenSSH', '9.6p1', ['openbsd|openssh']),
  boxSoftware('openssl', 'OpenSSL', 'OpenSSL', 'OpenSSL', '3.0.13', ['openssl|openssl']),
  boxSoftware('kernel', 'Linux kernel', 'Linux', 'Kernel', '6.8.0-71', ['linux|kernel']),
  boxSoftware('glibc', 'GNU C Library (libc6)', 'GNU', 'glibc', '2.39', ['gnu|glibc']),
  boxSoftware('curl', 'curl', 'Haxx', 'curl', '8.5.0', ['haxx|curl']),
  boxSoftware('caddy', 'Caddy web server (Vedette web interface)', 'Caddy', 'Caddy', '2.6.2', ['caddyserver|caddy']),
  boxSoftware('python3', 'Python 3 (OpenCanary)', 'Python', 'Python', '3.12.3', ['python|python']),
]
/** Makes sure the box is in the store, in sample data and in a fresh install alike; name and IP are taken from boxInfo() every time (read only). Call before every asset read/write of the module. */
export function ensureBox() {
  const info = boxInfo()
  const ip = info.ip ?? '—'
  const cur = assetsStore.get().find((x) => x.id === BOX_ID)
  if (cur) {
    if (cur.ip !== ip || cur.hostname !== info.hostname) assetsStore.update((l) => l.map((x) => (x.id === BOX_ID ? { ...x, ip, hostname: info.hostname } : x)))
    return
  }
  const now = nowIso()
  const seen = (v: string): Asset['os'] => ({ value: v, source: 'agent', confidence: 1, seen_at: now })
  const a: Asset = {
    id: BOX_ID, site: 'hq', ip, mac: null, hostname: info.hostname, kind: 'server',
    vendor: seen('Vedette'), model: seen('Security box (appliance)'), os: seen('Ubuntu 24.04.3 LTS'),
    software: BOX_SOFTWARE, services: [
      // the box lists its own listening ports, named by their program (vedette-host GET /v1/state/ports, inventory INV-3)
      { port: 22, proto: 'tcp', name: 'sshd', source: 'agent', confidence: 1 },
      { port: 8443, proto: 'tcp', name: 'vedette-core', source: 'agent', confidence: 1 },
    ],
    first_seen: dataMode() === 'sample' ? daysAgo(40) : now, last_seen: now, approved: true, fragile: false, origin: 'discovered',
  }
  assetsStore.update((l) => [a, ...l])
  matchAssetToKev(BOX_ID)
}
function allAssets(): Asset[] { ensureBox(); return assetsStore.get() }
// The box exists as soon as the mock starts, so the home page and Findings see findings on the box without opening Devices first. Tests call ensureBox themselves.
// Seeded after the module graph has loaded, not while it loads: the matcher it calls (mocks/match.ts) is in a cycle with this file, and
// run at load it read the exploited list before that module had defined it ("X is not iterable" when a clean install opened the preview).
if (import.meta.env.MODE !== 'test') queueMicrotask(ensureBox)

function derive(a: Asset): StoredObs[] {
  const out: StoredObs[] = []
  const push = (field: ObsField, value: string, source: ObsSource, confidence: number, seen_at: string) => out.push({ id: `${a.id}:${field}:${out.length}`, field, value, source, confidence, seen_at })
  const manual = a.origin === 'manual'
  const own = a.id === BOX_ID // the box knows itself: not a passive guess
  const [src, conf]: [ObsSource, number] = own ? ['agent', 1] : manual ? ['manual', 1] : ['passive', 0.7]
  if (a.hostname) push('hostname', a.hostname, src, conf, a.first_seen)
  if (a.mac) push('mac', a.mac, 'passive', 0.99, a.first_seen)
  for (const f of ['vendor', 'model', 'os'] as const) {
    const o = a[f]
    if (!o) continue
    push(f, o.value, o.source, o.confidence, o.seen_at)
    // An earlier sighting was weaker: proves the old value is not deleted when a new value arrives (sample data).
    if (f === 'os' && o.source !== 'passive' && o.source !== 'manual') push('os', 'Unknown OS (guessed from packet TTL)', 'passive', 0.2, new Date(new Date(o.seen_at).getTime() - 7 * 864e5).toISOString())
  }
  push('kind', a.kind, src, conf, a.first_seen)
  // A device a person adds by hand under a name SNMP_READS knows reads back what that device answers over SNMP (dev data).
  const read = manual && !own && a.hostname ? SNMP_READS[a.hostname.toLowerCase()] : undefined
  if (read) for (const [f, v] of Object.entries(read) as [ObsField, string][]) push(f, v, 'snmp', 0.9, daysAgo(0))
  for (const r of OS_READS[a.id] ?? []) push('os', r.value, r.source, r.confidence, daysAgo(r.days))
  return out
}
/** The OS readings of a sample device whose OS in use is a person's: the Junos switch set to FreeBSD by hand, which its SNMP answer
 *  states as JUNOS and a network scan's fingerprint reads as FreeBSD (dev data: the device page's OS conflict and its editor). */
const OS_READS: Record<string, { value: string; source: ObsSource; confidence: number; days: number }[]> = {
  'a-sw02': [{ value: 'JUNOS 15.1R7.9', source: 'snmp', confidence: 0.9, days: 0 }, { value: 'FreeBSD 11.X', source: 'nmap', confidence: 0.85, days: 2 }],
}
/** What a device of a given hand-entered host name answers over SNMP: `make dev` then shows the notice "Detected host name ...". */
export const SNMP_READS: Record<string, Partial<Record<ObsField, string>>> = {
  'edge-fw': { hostname: 'fw-edge-01', vendor: 'Fortinet', model: 'FortiGate-500E', os: 'FortiOS 7.2.13', kind: 'firewall' },
}

// INV-65 (modules/inventory/recog.go): what the texts a device said read as, offered to a person; nothing about the device changes.
// The sample data shows one (the unknown device that answers over SNMP); a test puts its own with `suggestionsStore`.
export const suggestionsStore = collection<Record<string, Suggestion[]>>('inv_suggestions', (): Record<string, Suggestion[]> => (import.meta.env.MODE === 'test' ? {} : {
  'a-unk02': [{ id: 'sysdescr', source_kind: 'sysdescr', heard_at: daysAgo(2), certainty: 0.85, os: 'Cisco IOS 15.0(2)SE11', os_confirmable: true }],
}), () => ({}))
const dismissedSuggestions = collection<Record<string, string[]>>('inv_suggestion_dismissed', () => ({}))
/** INV-73: the replaced notes a person hid (the id of the entry the note is about), and the OS notes by device (the mock lapses no OS
 *  by itself: a test or a demo puts one here). */
const hiddenReplaced = collection<string[]>('inv_replaced_hidden', () => [])
export const replacedOsStore = collection<Record<string, Replaced>>('inv_replaced_os', () => ({}))
const recogStore = collection<{ enabled: boolean }>('inv_recog', () => ({ enabled: true }))
// INV-67 (modules/inventory/applied.go): the window of each applying source's field: Recog applies the maker, model and type, the AI
// layer the maker and model; a test puts its own counts with `identityGatesStore`. A field is demoted at 3 rejections that are 5 % of its values in 30 days.
type IdentityGateRow = { source: 'recog' | 'ai', field: 'vendor' | 'model' | 'os' | 'kind', on: boolean, applied: number, rejected: number, window: number, limit: number, share: number, demoted: boolean, demoted_at?: string }
export const identityGatesStore = collection<IdentityGateRow[]>('inv_identity_gates', (): IdentityGateRow[] =>
  (['recog', 'ai'] as const).flatMap((source) => (['vendor', 'model', 'os', 'kind'] as const).map((field) => ({ source, field, on: source === 'recog' ? field !== 'os' : field === 'vendor' || field === 'model', applied: 0, rejected: 0, window: 30, limit: 3, share: 5, demoted: false }))))
const overBar = (g: IdentityGateRow) => g.rejected >= g.limit && g.rejected * 100 >= g.share * g.applied
// What Recog applied to a device from what it says (not confirmed); the page shows a field only where no source states it. The sample
// data has one (a printer heard on the network); a test puts its own with `appliedStore`. Not this moves a value to `rejectedApplied`.
export const appliedStore = collection<Record<string, AppliedIdentity>>('inv_applied', (): Record<string, AppliedIdentity> => (import.meta.env.MODE === 'test' ? {} : {
  'a-unk01': {
    vendor: { value: 'Brother', source: 'recog', value_key: 'brother', text_kind: 'mdns', certainty: 0.9, heard_at: daysAgo(1) },
    model: { value: 'DCP-T720DW', source: 'recog', value_key: 'dcpt720dw', text_kind: 'mdns', certainty: 0.9, heard_at: daysAgo(1) },
    kind: { value: 'printer', source: 'recog', value_key: 'printer', text_kind: 'mdns', certainty: 0.9, heard_at: daysAgo(1) },
  },
  // an access point whose LLDP announcement names its firmware: the version a person confirms on its "can't check" card (never matched as read)
  'a-ap01': {
    os: { value: 'UniFi AP firmware 6.6.77', source: 'recog', value_key: 'unifi ap firmware 6.6.77', text_kind: 'lldp', certainty: 0.85, heard_at: daysAgo(0, 3) },
  },
}))
const rejectedApplied = collection<Record<string, AppliedIdentity>>('inv_applied_rejected', () => ({}))
/** The applied values a device's page shows: Recog on, and only where no person or source states the field (a card's maker does not). */
function appliedOf(a: Asset): AppliedIdentity | undefined {
  if (!recogStore.get().enabled) return undefined
  const x = appliedStore.get()[a.id]
  if (!x) return undefined
  const demoted = (f: string) => identityGatesStore.get().some((g) => g.source === 'recog' && g.field === f && g.demoted)
  const out: AppliedIdentity = {}
  // a card's maker is below an applied one, unless the device's vouched announcement states it (basis stated)
  if (x.vendor && !demoted('vendor') && (!a.vendor || (a.vendor.source === 'nmap' || a.vendor.source === 'passive') && a.vendor.basis !== 'stated')) out.vendor = x.vendor
  if (x.model && !demoted('model') && !a.model) out.model = x.model
  if (x.kind && !demoted('kind') && (a.kind === 'unknown' || a.kind_source === 'nmap' || a.kind_source === 'scan')) out.kind = x.kind // over a network scan's guess too
  if (x.os && !demoted('os') && !a.os) out.os = x.os
  return Object.keys(out).length ? out : undefined
}
/** The suggestions of a device: each field only where no person and no source holds a value (nmap's guess and a passive hint are not
 *  statements), and not dismissed; a kind of text whose every field is held shows none. */
function suggestionsOf(a: Asset): Suggestion[] {
  if (!recogStore.get().enabled) return []
  const list = obsOf(a)
  const person = list.some((o) => o.field === 'os' && o.source === 'manual')
  const ap = appliedOf(a) // a value Recog applies is on the identity line already
  const held = {
    vendor: !!a.vendor || !!ap?.vendor, model: !!a.model || !!ap?.model, type: a.kind !== 'unknown' || !!ap?.kind,
    os: person || (!!a.os && a.os.source !== 'nmap' && !(a.os.source === 'passive' && !a.os.basis)),
  }
  const dismissed = dismissedSuggestions.get()[a.id] ?? []
  const out: Suggestion[] = []
  for (const s of suggestionsStore.get()[a.id] ?? []) {
    if (dismissed.includes(s.id)) continue
    const keep: Suggestion = { id: s.id, source_kind: s.source_kind, heard_at: s.heard_at, certainty: s.certainty, ...(s.os ? { os_confirmable: /[0-9]/.test(s.os) } : {}) }
    let any = false
    for (const f of ['vendor', 'model', 'os', 'type'] as const) {
      if (s[f] && !held[f]) { keep[f] = s[f]; any = true; held[f] = true }
    }
    // the product line is information: shown unless the device's maker, model or system already names it
    const named = `${a.vendor?.value ?? ''} ${a.model?.value ?? ''} ${a.os?.value ?? ''}`.toLowerCase()
    if (s.family && !named.includes(s.family.toLowerCase())) { keep.family = s.family; any = true }
    if (any) out.push(keep)
  }
  return out
}

// INV-47 (modules/inventory/detected.go): a value a person entered wins; a trusted source (agent, SNMP) that reads another one is a difference.
const keptStore = collection<Record<string, string[]>>('inv_detected_keep', () => ({}))
/** A keep holds for the pair (the person's value, the value read): the person's value of the field changed, so its keeps go. */
const forgetKept = (id: string, field: string) => keptStore.update((m) => ({ ...m, [id]: (m[id] ?? []).filter((k) => !k.startsWith(`${field}\u0000`)) }))
const DETECTED_FIELDS = ['hostname', 'vendor', 'model', 'os', 'kind'] as const
type DetectedField = (typeof DETECTED_FIELDS)[number]
const foldText = (v: string) => v.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, ' ').trim()
const MAKER_SUFFIX = ['inc', 'incorporated', 'corp', 'corporation', 'co', 'company', 'ltd', 'limited', 'llc', 'gmbh', 'sa', 'ag', 'plc', 'bv', 'pte', 'networks', 'network', 'technologies', 'technology', 'systems', 'communications']
const makerWords = (v: string) => { const w = foldText(v).split(' '); while (w.length > 1 && MAKER_SUFFIX.includes(w[w.length - 1]!)) w.pop(); return w.join(' ') }
function sameValue(field: DetectedField, a: string, b: string, makerOf = ''): boolean {
  if (field === 'hostname') { const x = a.trim().toLowerCase(), y = b.trim().toLowerCase(); return x === y || x.startsWith(`${y}.`) || y.startsWith(`${x}.`) || /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/.test(y) }
  if (field === 'vendor') return makerWords(a) === makerWords(b)
  if (field === 'model') { const x = foldText(a), y = foldText(b); return x.replace(/ /g, '') === y.replace(/ /g, '') || x === `${foldText(makerOf)} ${y}` || y === `${foldText(makerOf)} ${x}` }
  if (field === 'os') { // only a detected name that extends the entered one without being a version is asked about: a contradicted OS has its own block (INV-41)
    const x = foldText(a.replace(/^microsoft /i, '')), y = foldText(b.replace(/^microsoft /i, ''))
    if (x === y || x.startsWith(`${y} `) || !y.startsWith(`${x} `)) return true
    const w = y.slice(x.length + 1).split(' ')[0]!
    return w === 'build' || /^v?\d/.test(w)
  }
  return a.trim().toLowerCase() === b.trim().toLowerCase()
}
/** INV-41 (modules/inventory/corrections.go): the OS a person set, with what the sources read without it. A device added by hand
 *  whose OS comes from its declared software row has none: that OS is the row's (Observed.software_id). */
const sameOs = (a: string, b: string) => { const x = a.trim().toLowerCase(), y = b.trim().toLowerCase(); return x === y || x.startsWith(`${y} `) || y.startsWith(`${x} `) }
function osCorrectionOf(a: Asset): DeviceDetail['asset']['os_correction'] {
  const c = readOsCorrection(a)
  // a conflict the person kept their OS against says nothing until the sources read another value (inv_detected_keep)
  return c?.disagrees && c.detected && (keptStore.get()[a.id] ?? []).includes(`os\u0000${c.detected.value}`) ? { ...c, disagrees: false } : c
}
function readOsCorrection(a: Asset): DeviceDetail['asset']['os_correction'] {
  if (a.os?.software_id) return undefined
  const list = obsOf(a).filter((o) => o.field === 'os')
  const mine = list.filter((o) => o.source === 'manual').sort((x, y) => -compareObs(x, y))[0]
  if (!mine) return undefined
  const best = list.filter((o) => o.source !== 'manual' && o.source !== 'declared').sort((x, y) => -compareObs(x, y))[0]
  const detected = best ? { value: best.value, source: best.source, confidence: best.confidence, seen_at: best.seen_at, ...(osGuess(best) ? { basis: 'guess' as const } : {}) } : null
  return { value: mine.value, set_at: mine.seen_at, detected, disagrees: !!detected && !sameOs(detected.value, mine.value) }
}
const rows0 = (list: { field: string; value: string }[]) => list.find((o) => o.field === 'vendor')?.value ?? ''
function differsOf(a: Asset): NonNullable<DeviceDetail['detected_differs']> {
  const list = markCurrent(obsOf(a))
  const kept = keptStore.get()[a.id] ?? []
  const out: NonNullable<DeviceDetail['detected_differs']> = []
  for (const field of DETECTED_FIELDS) {
    const rows = list.filter((o) => o.field === field)
    const entered = rows.filter((o) => o.source === 'manual').sort((x, y) => -compareObs(x, y))[0]
    const detected = rows.filter((o) => o.source === 'agent' || o.source === 'snmp').sort((x, y) => -compareObs(x, y))[0]
    if (!entered || !detected || sameValue(field, entered.value, detected.value, rows0(list)) || kept.includes(`${field}\u0000${detected.value}`)) continue
    out.push({ field, entered: entered.value, detected: detected.value, source: detected.source, seen_at: detected.seen_at })
  }
  return out
}
/** The difference a person acts on: a detected difference, or a person's OS a source contradicts (its own block, osCorrectionOf). */
function differsFor(a: Asset, field: string, detected: unknown): NonNullable<DeviceDetail['detected_differs']>[number] | undefined {
  const d = differsOf(a).find((x) => x.field === field && x.detected === detected)
  if (d || field !== 'os') return d
  const c = osCorrectionOf(a) // a kept conflict is gone here, as a kept difference is
  return c?.disagrees && c.detected && c.detected.value === detected ? { field: 'os', entered: c.value, detected: c.detected.value, source: c.detected.source, seen_at: c.detected.seen_at } : undefined
}
function detectedChoice(request: Request, a: Asset, field: string, detected: unknown): Response | DetectedField {
  if (!(DETECTED_FIELDS as readonly string[]).includes(field)) return fail(400, 'bad_field', 'The field is one of hostname, vendor, model, os or kind.')
  if (!differsFor(a, field, detected)) return fail(409, 'detected_changed', 'The detected value is no longer different from yours, or it changed. Reload the page to see what the device reads now.')
  void request
  return field as DetectedField
}

function obsOf(a: Asset): StoredObs[] {
  if (!obsStore.get()[a.id]) obsStore.update((m) => ({ ...m, [a.id]: derive(a) }))
  return obsStore.get()[a.id]!
}
function addObs(a: Asset, field: ObsField, value: string, source: ObsSource, confidence: number) {
  const cur = obsOf(a)
  obsStore.update((m) => ({ ...m, [a.id]: [...cur, { id: `${a.id}:${field}:${cur.length}:${Date.now().toString(36)}`, field, value, source, confidence, seen_at: nowIso() }] }))
}
/** Source rank (DATA_MODEL §5.1 (2), ARCHITECTURE §4): manual > agent > snmp > nmap = scan > passive. Unknown sources rank lowest. */
const SOURCE_RANK: Record<string, number> = { manual: 5, agent: 4, snmp: 3, nmap: 2, scan: 2, passive: 1 }
const sourceRank = (s: string) => SOURCE_RANK[s] ?? 0
/** > 0 when `a` wins over `b`: source rank, then higher confidence, then newer seen_at, then smaller id (so the result is deterministic). */
export function compareObs(a: StoredObs, b: StoredObs): number {
  return sourceRank(a.source) - sourceRank(b.source)
    || a.confidence - b.confidence
    || new Date(a.seen_at).getTime() - new Date(b.seen_at).getTime()
    || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0)
}
/** Current value of each field = the winning observation by compareObs. Nothing is overwritten: weaker values stay in the list. */
export function markCurrent(list: StoredObs[]): Observation[] {
  const best = new Map<ObsField, StoredObs>()
  for (const o of list) {
    const b = best.get(o.field)
    if (!b || compareObs(o, b) > 0) best.set(o.field, o)
  }
  return list.map((o) => ({ ...o, current: best.get(o.field)?.id === o.id, ...(o.field === 'os' && osGuess(o) ? { basis: 'guess' as const } : {}) }))
}
/** A network scan's OS fingerprint (never the device's own NTLM answer, "(build …)"): a guess (inventory osBasis). */
const osGuess = (o: { source: ObsSource; value: string }) => o.source === 'nmap' && !o.value.includes('(build ')

/** A device with no vendor, model or OS (seen only by ARP) takes its current hostname and MAC instead (source "–"). */
function summaryOf(a: Asset): DeviceRow['summary'] {
  let f: { source: ObsSource; confidence: number }[] = [a.vendor, a.model, a.os].filter((x): x is NonNullable<typeof x> => x !== null)
  if (!f.length) f = markCurrent(obsOf(a)).filter((o) => o.current && (o.field === 'hostname' || o.field === 'mac'))
  if (!f.length) return null
  const top = f.reduce((m, x) => (x.confidence > m.confidence ? x : m))
  return { source: top.source, confidence: Math.min(...f.map((x) => x.confidence)) }
}
const findingsOf = (id: string) => findingsStore.get().filter((f) => f.asset_id === id).length
/** One gentle scan right after a fragile device, a device of unknown kind or one set to "never" is first seen (lowest speed, no service/OS detection); discovery never scans devices declared by hand or the box itself. */
const scanInfo = (a: Asset) => ({
  is_box: a.id === BOX_ID,
  first_scan_at: a.origin === 'discovered' && a.id !== BOX_ID && (a.fragile || a.kind === 'unknown' || metaStore.get()[a.id]?.regular_scan === 'never') ? new Date(new Date(a.first_seen).getTime() + 4 * 60_000).toISOString() : null,
  regular_scan: metaStore.get()[a.id]?.regular_scan ?? ('follow' as RegularScan),
  approved_at: metaStore.get()[a.id]?.approved_at ?? null, // A person's first approval
  scan_source: sourceOf(a, 'scan_source'),
  snmp_source: sourceOf(a, 'snmp_source'),
  ignored_at: metaStore.get()[a.id]?.ignored_at ?? null, // A person ignored it (known, not watched)
  scan_scope: scopeOf(a),
})
/** The local addresses (as the box's localnet): RFC 1918 and the shared range of 100.64.0.0/10. */
const LOCAL_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']
/** In the automatic scope as a device (inventory scanFacts.included): turned on, or never set and added by a person (by hand, or a found
 *  one no network holds). */
const included = (a: Pick<Asset, 'id' | 'ip' | 'origin' | 'approved'>) => {
  const stored = metaStore.get()[a.id]?.scan_source
  if (stored || a.id === BOX_ID || !IPV4_RE.test(a.ip) || !inList(a.ip, LOCAL_NETS)) return stored === 'on'
  return a.origin === 'manual' || (a.approved && !inList(a.ip, loadSettings().lan_ranges))
}
/** The device's place in the automatic scope, as the box's ScopeOf decides it: the box, ignored, no address, not local, excluded,
 *  turned off, then included (turned on, added by hand, or added and in no network; paused when its address is in doubt), inside or
 *  outside the networks. */
export function scopeOf(a: Pick<Asset, 'id' | 'ip' | 'origin' | 'approved'>): ScanScope {
  const st = loadSettings()
  const m = metaStore.get()[a.id]
  const ip = IPV4_RE.test(a.ip) ? a.ip : ''
  const inside = ip ? st.lan_ranges.find((r) => inList(ip, [r])) : undefined
  const at = (on: boolean, reason: ScanScope['reason']): ScanScope => ({ on, reason, ...(inside ? { inside_cidr: inside } : {}) })
  if (a.id === BOX_ID) return at(false, 'box')
  if (m?.ignored_at) return at(false, 'ignored')
  if (!ip) return at(false, 'no_ip')
  if (!inList(ip, LOCAL_NETS)) return at(false, 'not_local')
  if (inList(ip, st.active.exclusions)) return at(false, 'excluded')
  if (m?.scan_source === 'off') return at(false, 'turned_off')
  if (included(a)) return m?.scan_pause ? at(false, m.scan_pause) : at(true, inside ? 'included_inside' : 'included')
  return inside ? at(true, 'inside_network') : at(false, 'outside_networks')
}
// The box is always "just seen": it is the machine running Vedette.
/** INV-49: a private (randomised) Wi-Fi address: the locally administered bit is set and the prefix is not a stable virtual one (QEMU/KVM, Docker, VirtualBox). */
export const isPrivateMac = (mac: string | null) => !!mac && mac.length === 17 && (parseInt(mac.slice(0, 2), 16) & 2) !== 0 && !['52:54:00', '02:42', '0a:00:27'].some((p) => mac.toLowerCase().startsWith(p))
/** INV-49: not approved but held out of To review: a private-address device with no open service that has not stayed past a day. */
export const isQuiet = (a: Asset) => !a.approved && a.origin === 'discovered' && a.id !== BOX_ID && !metaStore.get()[a.id]?.suspicious && !metaStore.get()[a.id]?.ignored_at && isPrivateMac(a.mac)
  && a.services.length === 0 && new Date(a.last_seen).getTime() - new Date(a.first_seen).getTime() <= 24 * 3600_000
/** The one state rule (inventory stateSQL): ignored, added (approved), seen (quiet), else review. */
export const stateOf = (a: Asset): DeviceState => metaStore.get()[a.id]?.ignored_at ? 'ignored' : a.approved ? 'added' : isQuiet(a) ? 'seen' : 'review'
/** The wire shape adds the source of the kind and the rules' guess, only while the kind is unknown. */
const live = (a: Asset) => ({ ...a, private_mac: isPrivateMac(a.mac), state: stateOf(a), name: a.name ?? null, ...(a.id === BOX_ID ? { last_seen: nowIso() } : {}), kind_source: a.kind_source ?? (a.kind === 'unknown' ? null : a.origin === 'manual' ? 'manual' as const : 'nmap' as const), guess: a.kind === 'unknown' ? a.guess ?? null : null, os: a.os && osGuess(a.os) ? { ...a.os, basis: 'guess' as const } : a.os })
/** #849: what feeds a device, in the words of the Devices search. Agent data is osquery's when osquery reports the device (its node is
 * bound to it) and Wazuh's when the saved Wazuh connection delivered it (both when both do); not Wazuh's once that connection is gone. */
const DEVICE_SOURCES: readonly DeviceSource[] = DeviceSourceEnum.options
function sourcesOf(a: Asset): DeviceSource[] {
  const has = new Set<DeviceSource>()
  if (a.origin === 'manual') has.add('manual')
  for (const src of [...obsOf(a).map((o) => o.source), ...a.software.map((x) => x.source), ...a.services.map((x) => x.source)]) {
    if (src === 'passive' || src === 'snmp' || src === 'ask') has.add(src)
    else if (src === 'nmap' || src === 'scan') has.add('scan')
    else if (src === 'agent' && a.id !== BOX_ID) {
      const mark = agentFeedStore.get()[a.id]
      if (!mark || mark.osquery) has.add('osquery')
      if (mark?.wazuh && wazuhStore.get()) has.add('wazuh')
    }
  }
  if (appliedOf(a)) has.add('recog')
  return DEVICE_SOURCES.filter((x) => has.has(x))
}
/** The CSV's risk column, in the marker's words (inventory riskWords). */
const csvRisk = (r: DeviceRow['risk']) => {
  if (!r) return ''
  const words: Record<string, string> = { under_attack: `${r.count} active attack${r.count === 1 ? '' : 's'}`, exploited: `${r.count} exploited`, public_exploit: `${r.count} public exploit${r.count === 1 ? '' : 's'}`,
    critical_edge: `${r.count} critical on edge`, update_recommended: `${r.count} to update · none exploited`, possible: `${r.count} maybe affected` }
  return words[r.code] ?? ''
}
/** The asks of "I updated it: ask the agent now" by device (agent-intake INV-23), and how the backend times them. */
const reportAsks = new Map<string, number>()
const REPORT_WINDOW_MS = 15 * 60_000
const REPORT_COOLDOWN_MS = 10 * 60_000
/** The box's rule (agent-intake nodestate.go NodeHealth): quiet after three of the agent's own rhythm (the mock's agents keep the 5-minute
 *  config refresh), never reported when nothing was ever delivered. */
const RHYTHM_S = 300
const QUIET_AFTER_MS = 3 * RHYTHM_S * 1000
const agentOs = (a: Asset): 'windows' | 'linux' => (/windows/i.test(a.os?.value ?? '') || /windows/i.test(a.hostname ?? '') ? 'windows' : 'linux')
function agentStateOf(a: Asset): { state: 'reporting' | 'quiet'; quiet_since: string | null } {
  const quiet = Date.now() - Date.parse(a.last_seen) > QUIET_AFTER_MS
  return { state: quiet ? 'quiet' : 'reporting', quiet_since: quiet ? a.last_seen : null }
}
/** Agent records a person removed in Settings > Agents (by device id; the mock has one record per device). */
const removedNodes = collection<string[]>('agent_nodes_removed', () => [], () => [])
/** An osquery node is bound to the device: removing it asks whether to stop the agent. */
const hasAgentNode = (a: Asset) => a.id !== BOX_ID && sourcesOf(a).includes('osquery') && !removedNodes.get().includes(a.id)
/** The older record of a machine that enrolled again under another token: the box keeps it, replaced, until a person removes it or its
 *  token goes (agent-intake POST-1: an enroll under a new token does not delete the node of another token). */
type ReplacedNode = { id: string; asset: string; token_id: string; host: string; os: 'windows' | 'linux'; enrolled_at: string; last_seen: string }
const replacedNodes = collection<ReplacedNode[]>('agent_nodes_replaced', () => [], () => [])
function agentNodes(): AgentNode[] {
  const current: AgentNode[] = allAssets().filter(hasAgentNode).map((a) => ({
    id: `node-${a.id}`, token_id: nodeTokenStore.get()[a.id] ?? 'tk-osquery', host: a.hostname ?? a.ip, os: agentOs(a), ...agentStateOf(a),
    enrolled_at: nodeEnrolledStore.get()[a.id] ?? a.first_seen, last_seen: a.last_seen, last_result_at: a.last_seen, rhythm_s: RHYTHM_S, program: 'osquery' as const, outdated: false, replaced_by: null, device_id: a.id,
  }))
  const old: AgentNode[] = replacedNodes.get().map((r) => ({ id: r.id, token_id: r.token_id, host: r.host, os: r.os, state: 'replaced', quiet_since: null,
    enrolled_at: r.enrolled_at, last_seen: r.last_seen, last_result_at: r.last_seen, rhythm_s: RHYTHM_S, program: 'osquery' as const, outdated: false, replaced_by: `node-${r.asset}`, device_id: r.asset }))
  return [...current, ...old].sort((x, y) => Number(y.state === 'quiet') - Number(x.state === 'quiet') || x.host.localeCompare(y.host))
}
function agentReport(id: string): AgentReport | null {
  const a = allAssets().find((x) => x.id === id)
  if (!a) return null
  const none = { asked_at: null, ask_again_at: null, last_seen: null, stale: false, wazuh_interval_minutes: null, state: null, quiet_since: null, os: null, rhythm_s: null, program: null, outdated: false,
    off: a.id !== BOX_ID && metaStore.get()[a.id]?.agent_source === 'off' }
  if (a.id === BOX_ID) return { ...none, agent: 'box' }
  const src = sourcesOf(a)
  const asked = reportAsks.get(id)
  if (src.includes('osquery') && !removedNodes.get().includes(a.id)) {
    return { ...none, agent: 'osquery', program: 'osquery', last_seen: a.last_seen, ...agentStateOf(a), os: agentOs(a), stale: agentStateOf(a).state === 'quiet', rhythm_s: RHYTHM_S,
      asked_at: asked !== undefined && Date.now() - asked < REPORT_WINDOW_MS ? new Date(asked).toISOString() : null,
      ask_again_at: asked !== undefined && Date.now() - asked < REPORT_COOLDOWN_MS ? new Date(asked + REPORT_COOLDOWN_MS).toISOString() : null }
  }
  const w = wazuhStore.get()
  if (src.includes('wazuh') && w) {
    const pulled = w.last_sync ?? a.last_seen
    const quiet = Date.now() - Date.parse(pulled) > 3 * w.interval_minutes * 60_000
    return { ...none, agent: 'wazuh', wazuh_interval_minutes: w.interval_minutes, rhythm_s: w.interval_minutes * 60, last_seen: pulled,
      state: quiet ? 'quiet' : 'reporting', quiet_since: quiet ? pulled : null, stale: quiet }
  }
  return { ...none, agent: 'none' }
}
/** The device's software lines as the server builds them (one software line per product): the strongest source's value, the other
 *  readings under it, a person's entry or "not installed" mark. The mock store keeps one row per source and a person's correction as a
 *  row of its own (corrects); a line's id is its strongest row (a "not installed" mark: the mark, so Clear deletes it), which PATCH and
 *  DELETE reach. An also_seen id is that store row's id (the mock's findings name rows). */
const LINE_RANK: Record<string, number> = { agent: 6, manual: 5, snmp: 3, nmap: 2, scan: 2, passive: 1 }
const upstreamOf = (v: string) => (v.trim().split(/\s+/)[0] ?? '').toLowerCase().replace(/^\d+:/, '').replace(/-[^-]*$/, '').replace(/_p(\d*)/, 'p$1')
const sameRelease = (x: { version?: string | null; pkg_version?: string | null }, y: typeof x) => {
  const p = upstreamOf(x.pkg_version || x.version || ''), q = upstreamOf(y.pkg_version || y.version || '')
  return !!p && !!q && (p === q || (q.startsWith(p) && /^p\d*$/.test(q.slice(p.length))) || (p.startsWith(q) && /^p\d*$/.test(p.slice(q.length))))
}
/** The server's packageLine: a distribution package when the device runs a Linux distribution or a source read the line from a
 *  package database or with a package release (a person's own entry does not count). */
const DISTRO_RE = /\b(alpine|ubuntu|debian|raspbian|red ?hat|rhel|centos|rocky|almalinux|oracle linux|fedora|amazon linux|(open)?suse|sles)\b/i
const packageLine = (a: Asset, g: Software[]) => DISTRO_RE.test(a.os?.value ?? '') || g.some((o) => o.source !== 'manual' && (o.source === 'agent' || !!o.pkg_version))
/** A package release's own shape says it is one (pkgrel.Release): apk, a distribution's mark, a Debian epoch. */
const PKG_RELEASE_RE = /-r\d+$|ubuntu|[+~.-]deb\d|\.(el|fc)\d|^\d+:/i
export function linesOf(a: Asset): SoftwareLine[] {
  const groups = new Map<string, Software[]>()
  for (const s of a.software) { const k = `${s.vendor}|${s.product}`.toLowerCase(); groups.set(k, [...(groups.get(k) ?? []), s]) }
  const lines = [...groups.values()].map((g): SoftwareLine => {
    const corr = g.find((s) => s.corrects)
    const marked = corr?.not_installed ? corr : undefined
    const orig = corr ? g.find((s) => s.id === corr.corrects) : undefined
    // a "not installed" mark shows the row it marks; a person's newest correction is the line until an agent reads a newer release
    // (the server's resolver); else the strongest source (an agent, then a person's version)
    const entry = g.filter((x) => x.corrects && !x.not_installed).sort((x, y) => (y.set_at ?? '').localeCompare(x.set_at ?? ''))[0]
    const newer = (a?: string | null, b?: string | null) => !!a && !!b && a.localeCompare(b, 'en', { numeric: true }) > 0
    const outgrownBy = entry ? g.find((o) => o.source === 'agent' && newer(o.version, entry.version)) : undefined
    const outgrown = !!outgrownBy
    const top = marked ? (orig ?? marked) : entry && !outgrown ? entry : [...g].sort((x, y) => (LINE_RANK[y.source] ?? 0) - (LINE_RANK[x.source] ?? 0))[0]!
    const at = (x: Software) => x.set_at ?? nowIso()
    const also = g.filter((o) => o !== top && !o.not_installed).map((o) => ({ id: o.id, source: o.source, version: o.version ?? '', pkg_version: o.pkg_version ?? '', seen_at: at(o), same_release: sameRelease(top, o) }))
    const det = orig ?? null
    const disagrees = !!det && !marked && (det.version !== corr!.version || (det.pkg_version ?? null) !== (corr!.pkg_version ?? null))
    return {
      id: marked?.id ?? top.id, display: top.display, vendor: top.vendor, product: top.product, version: top.version, source: top.source, confidence: top.confidence,
      kev_cves: marked ? [] : cvesFor(top.kev), ...(top.pkg_version ? { pkg_version: top.pkg_version } : {}), packaged: top.source === 'agent', cpe: '',
      set_by: top.source === 'manual' ? (currentUser()?.email ?? '') : '', seen_at: at(top), not_installed: !!marked, also_seen: marked ? [] : also,
      differs: !marked && g.some((o) => o !== top && o !== det && !o.not_installed && o.source !== 'manual' && !sameRelease(top, o)), corrected: !marked && top === corr && disagrees,
      corrected_from: !marked && top === corr && disagrees && det ? { source: det.source, version: det.version ?? '', pkg_version: det.pkg_version ?? '' } : null, can_correct: true,
      package_line: packageLine(a, g),
      ...(!marked && g.some((x) => x.platform) ? { platform: platformLine(g.find((x) => x.platform)!.platform!) } : {}),
      // INV-73: the agent's newer release replaced the person's version: said once on the line until hidden
      ...(entry && outgrownBy && !hiddenReplaced.get().includes(entry.id) ? { replaced: { id: entry.id, entered: entry.version ?? '', entered_by: currentUser()?.email ?? '',
        entered_at: entry.set_at ?? nowIso(), reads: outgrownBy.version ?? '', source: 'agent', at: outgrownBy.set_at ?? nowIso() } } : {}),
      ...(corr ? { correction: { set_at: corr.set_at ?? nowIso(), set_by: currentUser()?.email ?? '', active: true, disagrees, ...(marked ? { not_installed: true } : {}),
        detected: det ? { id: det.id, display: det.display, version: det.version, pkg_version: det.pkg_version ?? null, source: det.source, seen_at: at(det) } : null } } : {}),
    }
  })
  return lines.sort((x, y) => x.display.localeCompare(y.display) || x.id.localeCompare(y.id))
}
/** The systems of findings' vocabulary, named in a sentence (core/platformid). */
const SYSTEM_NAMES: Record<string, string> = { linux: 'Linux', alpine: 'Alpine Linux', ubuntu: 'Ubuntu', debian: 'Debian', rhel: 'Red Hat Enterprise Linux or a rebuild of it', suse: 'SUSE', windows: 'Windows', macos: 'macOS', bsd: 'a BSD', junos: 'Juniper Junos OS' }
/** A person's answer about a line's system as the device page shows it (contract SoftwareLine.platform). */
const platformLine = (p: NonNullable<Software['platform']>): NonNullable<SoftwareLine['platform']> => ({
  ...(p.is ? { is: p.is } : { not_on: (p.not ?? []).map((id) => SYSTEM_NAMES[id] ?? id) }), by: p.by, at: p.at,
})
/** A line as the device list's matched_software and product carry it (contract Software). */
const listRowOf = (a: Asset) => linesOf(a).map((l) => {
  const top = a.software.find((s) => s.id === l.id) ?? a.software.find((s) => s.display === l.display)
  return { id: l.id, display: l.display, vendor: l.vendor, product: l.product, version: l.version, kev: l.not_installed ? [] : (top?.kev ?? []), source: l.source, confidence: l.confidence, not_installed: l.not_installed }
})
/** A row of the device list: no software lines and no ports, only how many (inventory devicelist.go); a hand-added device's first
 *  installed line by name (product); with a software filter (`words`), the lines that hold one of the words. */
const toRow = (a: Asset, words: string[] = []): DeviceRow => {
  const { software: _software, services, ...rest } = live(a)
  const lines = listRowOf(a)
  const holds = (s: { display: string; vendor: string; product: string }) => words.some((w) => `${s.display} ${s.vendor} ${s.product}`.toLowerCase().includes(w))
  return {
    ...rest, ...scanInfo(a), software_count: lines.length, service_count: services.length,
    product: a.origin === 'manual' ? lines.find((l) => !l.not_installed) ?? null : null,
    ...(words.length ? { matched_software: lines.filter(holds) } : {}),
    ...(appliedOf(a) ? { applied: appliedOf(a) } : {}), sources: sourcesOf(a), suspicious: !!metaStore.get()[a.id]?.suspicious, findings_count: findingsOf(a.id), risk: deviceRisk(a.id), check: deviceCheck(a), summary: summaryOf(a),
  }
}
/** The suggestions of the search's software: over the listed devices (inventory devicelist.go topNames): the 12 names most devices
 *  run, most first, then by name; declared software with no device left out. */
function topSoftware(assets: Asset[]): SoftwareName[] {
  const n = new Map<string, SoftwareName>()
  for (const a of assets) for (const k of new Set(listRowOf(a).map((l) => l.display.toLowerCase()))) {
    const label = a.software.find((s) => s.display.toLowerCase() === k)?.display ?? k
    n.set(k, { name: n.get(k)?.name ?? label, count: (n.get(k)?.count ?? 0) + 1 })
  }
  return [...n].sort((x, y) => y[1].count - x[1].count || (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0)).slice(0, 12).map(([, v]) => v)
}

/** #849: the Devices search, as the backend reads it (ParseDeviceFilter): ANDed filters, each list ORed, unknown words 400 bad_filter,
 * a boolean that is not true or false 400 invalid (the schema's enum). Returns the filter, or the error response. */
function deviceFilter(url: string): ((r: DeviceRow) => boolean) | Response {
  const p = new URL(url).searchParams
  const list = (k: string) => [...new Set((p.get(k) ?? '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean))]
  const bool = (k: string): boolean | null | 'bad' => { const v = p.get(k); return v === null || v === '' ? null : v === 'true' ? true : v === 'false' ? false : 'bad' }
  const approved = bool('approved'), fragile = bool('fragile'), hasFindings = bool('has_findings'), ignored = bool('ignored')
  for (const [k, v] of [['approved', approved], ['fragile', fragile], ['has_findings', hasFindings], ['ignored', ignored]] as const) if (v === 'bad') return fail(400, 'invalid', `The parameter "${k}" is not valid.`)
  const types = list('type'), sources = list('source')
  const badType = types.find((t) => !TYPE_IDS.includes(t))
  if (badType) return fail(400, 'bad_filter', `"${badType}" is not a device type. Use a type id such as server, switch, firewall or printer.`)
  const badSource = sources.find((x) => !DEVICE_SOURCES.includes(x as DeviceSource))
  if (badSource) return fail(400, 'bad_filter', `"${badSource}" is not a source. Use one of: ${DEVICE_SOURCES.join(', ')}.`)
  const risks = list('risk') // the device statuses, none (ParseDeviceSearch)
  const RISKS = [...DEVICE_STATUSES, 'none'] as string[]
  const badRisk = risks.find((x) => !RISKS.includes(x))
  if (badRisk) return fail(400, 'bad_filter', `"${badRisk}" is not a risk. Use one of: ${RISKS.join(', ')}.`)
  const q = (p.get('q') ?? '').trim().toLowerCase()
  if (q.length > 80) return fail(400, 'invalid', 'The parameter "q" is not valid.')
  // Whole bytes of a MAC, in the stored aa:bb:cc form, so a piece never matches across a byte boundary (as the backend's macFragment).
  const macLike = /^[0-9a-f]{2}([:-][0-9a-f]{2})+$/.test(q) || /^([0-9a-f]{4}\.)+[0-9a-f]{2}([0-9a-f]{2})?$/.test(q) || /^([0-9a-f]{2}){3,6}$/.test(q)
  const macBytes = (q.replace(/[:.-]/g, '').match(/../g) ?? []).join(':')
  // included: the devices whose network scan a person turned on (paused or excluded too); off: those the box does not scan by itself
  const scan = p.get('scan')
  if (scan !== null && scan !== '' && scan !== 'included' && scan !== 'off') return fail(400, 'invalid', 'The parameter "scan" is not valid.')
  return (r) =>
    (!scan || (scan === 'included' ? included(r) : r.scan_scope?.on === false))
    && (r.ignored_at !== null) === (ignored === true) // An ignored device only when asked for
    && (approved === null || r.approved === approved)
    && (fragile === null || r.fragile === fragile)
    && (hasFindings === null || hasOpenFindings(r) === hasFindings)
    && (!types.length || types.includes(r.kind) || types.includes(actsAs(r.kind)))
    && (!sources.length || r.sources.some((x) => sources.includes(x)))
    && (!risks.length || risks.includes(r.risk?.code ?? 'none'))
    && (!q || [r.name, r.hostname, r.ip, r.vendor?.value, r.model?.value, r.os?.value, r.origin === 'manual' ? r.product?.display ?? '' : ''].some((x) => (x ?? '').toLowerCase().includes(q))
      || (macLike && (r.mac ?? '').toLowerCase().includes(macBytes)))
}
const find = (id: string) => allAssets().find((x) => x.id === id)

// ---- possibly the same device (Merge / Keep separate). The mock offers rows of one host name (first label) where one is
// still waiting for review; the backend's rules (shared MAC, name or model with a private Wi-Fi address, never online together) are
// in modules/inventory/samedevice.go. ----
const separateStore = collection<string[]>('inv_separate', () => [])
/** Where a joined device went, by the id that is gone (inventory INV-76). */
export const movedStore = collection<Record<string, string>>('inv_moved', () => ({}))
const pairKey = (x: string, y: string) => (x < y ? `${x}|${y}` : `${y}|${x}`)
const label = (h: string | null) => (h ?? '').split('.')[0]!.toLowerCase()
function samePairs(): { a: Asset; b: Asset; why: string }[] {
  const list = allAssets().filter((a) => a.id !== BOX_ID && label(a.hostname).length >= 3)
  const out: { a: Asset; b: Asset; why: string }[] = []
  list.forEach((x, i) => list.slice(i + 1).forEach((y) => {
    if (label(x.hostname) !== label(y.hostname) || twoMachines(x, y) || separateStore.get().includes(pairKey(x.id, y.id))) return
    const [a, b] = (y.approved && !x.approved) || (x.approved === y.approved && y.first_seen < x.first_seen) ? [y, x] : [x, y]
    out.push({ a, b, why: `Same name "${(a.hostname ?? '').split('.')[0]}", never online at the same time, and a private Wi-Fi address (phones and laptops change it).` })
  }))
  const latest = (p: { a: Asset; b: Asset }) => (p.a.last_seen > p.b.last_seen ? p.a.last_seen : p.b.last_seen)
  return out.sort((p, q) => latest(q).localeCompare(latest(p)))
}
const sameRef = (a: Asset) => ({ id: a.id, name: nameOf(a, a.kind), approved: a.approved, last_seen: a.last_seen, never_seen: neverSeen(a) })
/** A device's addresses besides its main one (inventory INV-57): a merge keeps the merged device's address here, a split takes one out. */
export const addrStore = collection<Record<string, DeviceAddress[]>>('inv_addresses', () => ({}))
/** Every address of a device as the box lists them: the main one first, then the others. */
function addressesOf(a: Asset): DeviceAddress[] {
  const ip = a.ip && a.ip !== '—' ? a.ip : null
  const main: DeviceAddress[] = ip || a.mac ? [{ ip, mac: a.mac ?? null, main: true, source: hasAgent(a) ? 'agent' : a.origin === 'manual' ? 'manual' : 'passive', first_seen: a.first_seen, last_seen: a.last_seen, agent: hasAgent(a) }] : []
  return [...main, ...(addrStore.get()[a.id] ?? [])]
}
/** An agent reports from the device (its software or observations came from one): in this preview it reports from the main address. */
const hasAgent = (a: Asset) => a.id !== BOX_ID && (a.software.some((x) => x.source === 'agent') || obsOf(a).some((o) => o.source === 'agent'))
/** Two agents say two machines (the box's 409 not_same_device). */
function twoAgents(all: Asset[]) {
  const agents = all.filter(hasAgent)
  return agents.length > 1 ? `These are ${agents.length} machines: an agent reports from each of ${agents.map((a) => nameOf(a, a.kind)).join(' and ')}. Keep them separate; delete a device only when its machine is gone.` : ''
}

function possibleSameAs(id: string): PossibleSame[] {
  return samePairs().filter((p) => p.a.id === id || p.b.id === id).map((p) => {
    const other = p.a.id === id ? p.b : p.a
    return { ...sameRef(other), why: p.why, reason: 'rotating_name' as const, ignored: !!metaStore.get()[other.id]?.ignored_at }
  })
    .sort((p, q) => q.last_seen.localeCompare(p.last_seen)).slice(0, 5)
}
function pairRefusal(x: Asset | undefined, y: Asset | undefined, request: Request, what: string) {
  if (!x || !y) return notFound(request)
  if (x.id === BOX_ID || y.id === BOX_ID) return fail(409, 'box_device', `This is the Vedette box itself, so it cannot be ${what}. It is always its own device.`)
  return null
}
// A MAC with the locally administered bit clear was burned in by its maker: two different ones are two machines (backend strongConflict).
const burnedIn = (mac: string | null) => !!mac && (parseInt(mac.slice(0, 2), 16) & 2) === 0
function twoMachines(x: Asset, y: Asset) {
  return burnedIn(x.mac) && burnedIn(y.mac) && x.mac !== y.mac
    ? `These are two machines: each has its own hardware MAC address (${x.mac} and ${y.mac}). Keep them separate; delete a device only when its machine is gone.`
    : null
}
/** The refusals of a merge (and its preview): the same answers as the box. */
function mergeRefusal(into: string, from: string[], request: Request) {
  if (!from.length || from.length > 8 || from.includes(into) || new Set(from).size !== from.length) return fail(400, 'invalid', 'A device cannot be merged with itself. Pick the other device.')
  for (const f of from) { const refused = pairRefusal(find(into), find(f), request, 'merged with another device'); if (refused) return refused }
  return null
}
const NO_DEVICE = 'No such device. It may have been removed; go back to the list to see the remaining devices.'
const notFound = (_request?: Request) => fail(404, 'not_found', NO_DEVICE)

/** The scan choice of Add and Import: true turns the network scan of a device with a local IPv4 address on, false turns it off (both
 *  audited as the switch); left out, the default (on). Returns whether the device is in the automatic scans. */
function includeAdded(a: Asset, scan: boolean | undefined): boolean {
  if (scan === false) {
    metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], scan_source: 'off' } }))
    audit('inventory.set_source', a.hostname ?? a.id, 'network scan: off')
    return false
  }
  if (!IPV4_RE.test(a.ip) || !inList(a.ip, LOCAL_NETS)) return false
  if (scan === undefined) return true
  metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], scan_source: 'on' } }))
  audit('inventory.set_source', a.hostname ?? a.id, 'network scan: on')
  return true
}
function createManual(entry: CatalogEntry | null, o: { version?: string; name?: string; ip?: string; kind?: AssetKind; userName?: string; maker?: string; also?: { entry: CatalogEntry; version: string }[] }): Asset {
  const now = nowIso()
  const suggested = o.kind ?? entry?.kind ?? 'unknown'
  // A product with neither an IP nor a name is only a product ("(no device)"): no computer type for it; an appliance keeps its type.
  const kind: AssetKind = !o.ip && !o.name && ['pc', 'server', 'web'].includes(actsAs(suggested)) ? 'unknown' : suggested
  const a: Asset = {
    id: newId('a'), site: 'hq', ip: o.ip || '—', mac: null, hostname: o.name || null, name: o.userName || null, kind,
    vendor: entry || o.maker ? { value: entry?.vendor ?? o.maker!, source: 'manual', confidence: 1, seen_at: now } : null,
    model: null, os: null, services: [], first_seen: now, last_seen: now, approved: true, fragile: policyFragile(kind), origin: 'manual',
    software: entry ? [{ entry, version: o.version }, ...(o.also ?? [])].map((x) => ({ ...softwareOf(x.entry, x.version), set_at: now })) : [],
  }
  assetsStore.update((l) => [a, ...l])
  matchAssetToKev(a.id)
  return a
}
/** The products and versions a person declared on the device, for the export's last two columns ("; " between several; versions only when one is given). */
const declaredOf = (a: Asset): [string, string] => {
  const s = a.software.filter((x) => x.source === 'manual' && !x.not_installed)
  return [s.map((x) => `${x.vendor} ${x.product}`.trim().replaceAll(';', ',')).join('; '), s.some((x) => x.version) ? s.map((x) => x.version ?? '').join('; ') : '']
}
/** As exportProducts in Go: the first product the catalog finds is the device's, the others are added beside it; one it does not find, or a bad version, is left out with a note. */
function exportProducts(productCell: string, versionCell: string) {
  const products = productCell.split(';').slice(0, 20), versions = versionCell.split(';')
  const notes: string[] = productCell.split(';').length > 20 ? ['Added with its first 20 products only. Add the others on the device page.'] : []
  let main = '', mainVersion = ''
  const also: { entry: CatalogEntry; version: string }[] = []
  const seen = new Set<string>()
  products.forEach((raw, i) => {
    const p = raw.trim(), v = (versions[i] ?? '').trim()
    if (!p) return
    const e = [...p].length <= 64 ? findCatalog(p) : undefined
    if (!e) notes.push(`Added without "${p.slice(0, 40)}": it is not in the product list. Add it on the device page.`)
    else if (v && !VERSION_RE.test(v)) notes.push(`Added without "${p.slice(0, 40)}": its version "${v.slice(0, 20)}" is not a version. Add it on the device page.`)
    else if (seen.has(`${e.id}|${v}`)) return
    else if (!main) { main = p; mainVersion = v; seen.add(`${e.id}|${v}`) } else { also.push({ entry: e, version: v }); seen.add(`${e.id}|${v}`) }
  })
  return { main, mainVersion, also, notes }
}
const softwareOf = (e: CatalogEntry, version?: string): Software => ({ id: newId('s'), display: e.display, vendor: e.vendor, product: e.product, version: version || null, kev: e.kev, source: 'manual', confidence: 1 })

const bad = (status: number, code: string, message: string) => ({ status, code, message })
type AddCheck = { err: ReturnType<typeof bad> } | { err?: undefined; entry: CatalogEntry | undefined; version: string; name: string; ip: string }
/** Product: pick from the catalog (catalog_id) or type vendor + product by hand ("can't find the product?"). */
function resolveProduct(b: Partial<AddDeviceInput>): { entry?: CatalogEntry; err?: ReturnType<typeof bad> } {
  if (b.catalog_id) { const e = findById(b.catalog_id); return e ? { entry: e } : { err: bad(400, 'unknown_product', 'That product is not in the list. Pick one from the suggestions, or enter the vendor and product yourself.') } }
  const vendor = typeof b.vendor === 'string' ? b.vendor.trim() : ''
  const product = typeof b.product === 'string' ? b.product.trim() : ''
  if (!vendor && !product) return {}
  if (!vendor || !product) return { err: bad(400, 'incomplete_product', 'Enter both the vendor and the product, for example vendor "Fortinet" and product "FortiGate".') }
  if (!LABEL_RE.test(vendor) || !LABEL_RE.test(product)) return { err: bad(400, 'bad_product', 'Vendor and product are at most 64 characters each and cannot contain < or >.') }
  return { entry: customEntry(vendor, product) }
}
function validateAdd(_request: Request, b: Partial<AddDeviceInput>, requireProduct: boolean): AddCheck {
  const { entry, err } = resolveProduct(b)
  if (err) return { err }
  if (requireProduct && !entry) return { err: bad(400, 'unknown_product', 'Pick a product from the suggestions. Type a vendor or product name, for example "FortiGate".') }
  const version = typeof b.version === 'string' ? b.version.trim() : ''
  if (version && !VERSION_RE.test(version)) return { err: bad(400, 'bad_version', 'The version may only contain letters, digits, dots, hyphens and brackets, up to 40 characters. Example 7.2.5.') }
  const name = typeof b.name === 'string' ? b.name.trim() : ''
  if (name && !LABEL_RE.test(name)) return { err: bad(400, 'bad_name', 'The name is at most 64 characters and cannot contain < or >.') }
  const ip = typeof b.ip === 'string' ? b.ip.trim() : ''
  if (ip && !IPV4_RE.test(ip)) return { err: bad(400, 'bad_ip', 'That IP address is not valid. Enter something like 192.168.10.25, or leave it empty if unknown.') }
  if (ip) { const dup = allAssets().find((x) => x.ip === ip); if (dup) return { err: bad(409, 'duplicate_ip', `IP ${ip} is already in the list (${nameOf(dup, dup.kind)}). Open that device instead of adding a new one.`) } }
  return { entry, version, name, ip }
}

// ---- CSV ----
function csvCell(v: string | number | boolean | null | undefined): string {
  let s = v === null || v === undefined ? '' : String(v)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}` // guards against CSV injection when opened in Excel
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}
/** Vietnamese Excel often saves CSV separated by semicolons (or tabs): guess from the header row. */
function detectDelimiter(text: string): string {
  const first = text.split(/\r\n|\n|\r/).find((l) => l.trim()) ?? ''
  const count = (d: string) => first.split(d).length - 1
  return [';', '\t'].reduce((best, d) => (count(d) > count(best) ? d : best), ',')
}
/** As in the Go version: a stray / unclosed quote does not stop the read, it only marks the row (row index → reason) so the error is reported by row number. */
function parseCsv(text: string): { rows: string[][]; problems: Map<number, string> } {
  const delim = detectDelimiter(text)
  const rows: string[][] = []
  const problems = new Map<number, string>()
  let row: string[] = []
  let cell = ''
  let q = false, atStart = true, closed = false, openRow = 0
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++ } else { q = false; closed = true } } else cell += c
    } else if (c === '"' && atStart) { q = true; atStart = false; openRow = rows.length }
    else if (c === delim) { row.push(cell); cell = ''; atStart = true; closed = false }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; atStart = true; closed = false }
    else {
      if (c === '"' || closed) problems.set(rows.length, 'A double quote is in the wrong place in this row. Put a whole cell in quotes, or remove the stray quote.')
      atStart = false; cell += c
    }
  }
  if (q) problems.set(openRow, 'A double quote was opened and never closed, so this row runs into the rows below it. Close the quote or remove it.')
  if (cell !== '' || row.length) { row.push(cell); rows.push(row) }
  return { rows, problems }
}
/** Lowercase, every unusual character becomes "_": "IP Address" → ip_address. */
const fold = (s: string) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '')
const HEADER_ALIAS: Record<string, string> = {
  device: 'name', device_name: 'name', hostname: 'name', host_name: 'name', ip_address: 'ip', address: 'ip', software: 'product', application: 'product',
  product_name: 'product', ver: 'version', type: 'kind', device_type: 'kind',
}
/** Columns only the export writes (exportOnly in Go): a file with one is an export, whose software column is what the sources read, never a product, and whose row with only an IP is a device. */
const EXPORT_ONLY = ['origin', 'last_seen']
// The type as a person types it: id, UI label ("Wi-Fi (AP)", "IP phone") or alias (camera_recorder, notebook), like devicetypes.Lookup in Go.
const parseKind = (text: string): AssetKind | undefined => lookupType(text)
/** As rowShapeProblem in Go: more cells with text than columns, or a single cell holding the whole row separated by a character other than the header's; a short row is accepted. */
function rowShapeProblem(cells: string[], columns: number, delim: string): string {
  let n = cells.length
  while (n > 0 && !cells[n - 1]!.trim()) n--
  if (n > columns) return `This row has ${n} columns but the header has ${columns}. Check that every row uses the same separator (comma, semicolon or tab) as the header row.`
  if (cells.length === 1 && columns > 1 && [',', ';', '\t'].some((d) => d !== delim && cells[0]!.split(d).length - 1 >= columns - 1)) {
    return `This row is one cell but the header has ${columns} columns, and the row looks separated by a different character than the header. Use the same separator (comma, semicolon or tab) in every row.`
  }
  return ''
}
/** As ipNote in Go: a public IP or one outside the saved ranges is still added but with a note (Vedette does not scan it). */
function ipNote(ip: string, ranges: string[], included = false): string {
  const [a, b] = ip.split('.').map(Number) as [number, number]
  const priv = isPrivateCidr(`${ip}/32`) || (a === 169 && b === 254) || a === 127 // local networks incl. 100.64/10, link-local, loopback
  if (ranges.some((r) => { const c = cidrRange(r); const n = ip.split('.').reduce((x, y) => x * 256 + Number(y), 0); return n >= c.base && n < c.base + c.size })) return ''
  if (!priv) return `IP ${ip} is a public address. The device was added, but Vedette scans only local addresses.`
  if (ranges.length && included) return `IP ${ip} is outside your saved networks. The device was added and included in the automatic scans.`
  if (ranges.length) return `IP ${ip} is outside your saved networks. The device was added; Vedette scans it only when you include it or pick it.`
  return ''
}
const MAX_IMPORT_BYTES = 200_000
const MAX_IMPORT_ROWS = 500

function applyFragilePolicy() {
  const meta = metaStore.get()
  const kinds = settingsStore.get().fragile_kinds
  assetsStore.update((l) => l.map((a) => (meta[a.id]?.fragile_manual ? a : { ...a, fragile: (kinds as string[]).includes(actsAs(a.kind)) })))
}


const publicWazuh = ({ password: _p, ...rest }: StoredWazuh): WazuhConnection => rest
const wazuhAgentCount = () => Math.max(allAssets().filter((a) => a.kind === 'server' || a.kind === 'pc').length, 1)
/** Validates the Wazuh form the way the real server would; simulates the common errors: wrong address, unreachable, wrong password. */
function checkWazuhInput(b: Partial<WazuhInput>, prev: StoredWazuh | null): { status: number; code: string; message: string } | null {
  const url = typeof b.url === 'string' ? b.url.trim() : ''
  let u: URL | null = null
  try { u = new URL(url) } catch { /* not a URL */ }
  if (!u || u.protocol !== 'https:' || !u.hostname || u.username || u.password) return { status: 400, code: 'bad_url', message: 'Enter the Wazuh server API address starting with https://, for example https://wazuh-manager:55000. Do not put the user name or password in it.' }
  const user = typeof b.username === 'string' ? b.username.trim() : ''
  if (!/^[\w.@-]{1,64}$/.test(user)) return { status: 400, code: 'bad_username', message: 'Enter the read-only API user name (letters, digits, dot, dash, underscore; up to 64 characters).' }
  if (!b.password && !prev) return { status: 400, code: 'password_required', message: 'Enter the password of the read-only API user.' }
  if (b.password && b.password.length > 200) return { status: 400, code: 'bad_password', message: 'The password is too long (up to 200 characters).' }
  if (!(Number(b.interval_minutes) >= 5)) return { status: 400, code: 'bad_interval', message: 'The interval is at least 5 minutes. The Wazuh server answers slowly to frequent pulls.' }
  if (/unreachable|\.invalid$|(^|\.)down(\.|$)/i.test(u.hostname)) return { status: 502, code: 'wazuh_unreachable', message: `Could not reach ${u.origin}. Check the address and port (55000 by default) and that this box may connect to the Wazuh server.` }
  if (b.password === 'wrong') return { status: 422, code: 'wazuh_auth', message: 'Wazuh refused the user name or password. Check the read-only API user you created.' }
  return null
}
/** Simulates one agent/Wazuh report: up to 3 servers or computers receive software with the source "agent" (high confidence) and one operating-system observation. */
/** #849: which agents report each device, as the box tells them apart: osquery by its node bound to the device (agent_key), Wazuh by
 * the addresses its pull delivered to (intake_wazuh_agent). A device both report says both. Agent data of the sample fixtures with no
 * mark is osquery's. */
const agentFeedStore = collection<Record<string, { osquery?: true; wazuh?: true }>>('agent_feed', () => ({}), () => ({}))
function injectSample(feed: 'osquery' | 'wazuh'): { devices: number; software: number; ids: string[] } | { err: string } {
  const targets = allAssets().filter((a) => a.id !== BOX_ID && a.approved && (a.kind === 'server' || a.kind === 'pc')).slice(0, 3)
  if (!targets.length) return { err: 'There is no server or computer in the device list to match yet. Add a device first, then send sample data.' }
  let added = 0
  for (const a of targets) {
    const windows = /windows/i.test(a.os?.value ?? '') || /windows/i.test(a.hostname ?? '') || a.kind === 'pc'
    const picks = (windows ? ['Microsoft Office', 'Microsoft Edge'] : ['OpenSSH', 'Apache HTTP Server']).map((n) => findCatalog(n)).filter((e): e is CatalogEntry => !!e)
    const fresh = picks.filter((e) => !a.software.some((x) => x.product === e.product && x.vendor === e.vendor))
    const sw: Software[] = fresh.map((e, i) => ({ ...softwareOf(e, windows ? ['2021', '122.0'][i] : ['9.6p1', '2.4.58'][i]), source: 'agent' as const, confidence: 0.95 }))
    assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: [...x.software, ...sw] } : x)))
    matchAssetToKev(a.id)
    addObs(a, 'os', a.os?.value ?? (windows ? 'Windows Server 2019 (build 17763)' : 'Ubuntu 22.04.4 LTS'), 'agent', 0.95)
    added += sw.length
    agentFeedStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], [feed]: true } }))
  }
  return { devices: targets.length, software: added, ids: targets.map((a) => a.id) }
}

// ---- SNMP per device (S-INV-1; module sensor-active, table prefix sa_) ----
// Secrets live only in this store (the box encrypts them with core/secrets); every response goes through publicSnmp.
export interface StoredSnmp {
  device_id: string; read_from: string; read_from_default: boolean; version: SnmpVersion; username: string | null; auth: SnmpAuth | null; priv: SnmpPriv | null
  port: number; community?: string; auth_password?: string; priv_password?: string; secret_lost: boolean
  last_checked_at: string | null; last_answer_at: string | null; last_reason: SnmpReason | null; answer: SnmpAnswer | null; updated_at: string
}
export const snmpStore = collection<StoredSnmp[]>('sa_snmp_device', () => [{
  device_id: 'a-fw01', read_from: '192.168.10.1', read_from_default: true, version: 'v3', username: 'vedette-ro', auth: 'sha256', priv: 'aes128',
  auth_password: 'ro-auth-2fe8', priv_password: 'ro-priv-91c4', port: 161, secret_lost: false,
  last_checked_at: daysAgo(1), last_answer_at: daysAgo(1), last_reason: 'ok', answer: null, updated_at: daysAgo(30),
}], () => [])
/** what the move of the old credentials did, until a person dismisses it. */
const snmpNotices = collection<SnmpNotice[]>('sa_snmp_notice', () => [{
  id: 1, at: daysAgo(0), text: 'SNMP credential "Printers" (v2c, scope 192.168.10.40/29) was removed: it covered no device that had answered SNMP or had SNMP turned on. SNMP is now set up on each device\'s page (Devices › the device › SNMP).',
}], () => [])
/** #868: what the backend says about a device whose saved secret this box cannot open (restore without the key). */
const SNMP_LOST = 'The saved SNMP community or password of this device was not restored (the backup was restored without its decryption key, or the box key changed). Open Edit, enter it again and save.'
const PRINTABLE_RE = /^[\x20-\x7e]{1,64}$/
const SNMP_USER_RE = /^[A-Za-z0-9._@-]{1,64}$/
/** The last 4 characters only when the secret has 8 or more (a short one would be half shown). */
const last4 = (v: string | undefined) => (v && v.length >= 8 ? v.slice(-4) : '')
const snmpOff = () => fail(404, 'module_off', 'Active discovery is off, so SNMP is not used. An admin can turn it on in Settings, Modules.')
const ipInt = (ip: string) => cidrRange(`${ip}/32`).base
/** `ip` inside an address or CIDR range of `list`. */
const inList = (ip: string, list: string[]) => list.some((x) => { const r = cidrRange(x.includes('/') ? x : `${x}/32`); const n = ipInt(ip); const base = Math.floor(r.base / r.size) * r.size; return n >= base && n < base + r.size })
const deviceName = (a: Asset) => a.name ?? a.hostname ?? a.model?.value ?? a.vendor?.value ?? ''

/** The plain words the backend uses for each reason. `unavailable` carries the readiness message instead. */
const SNMP_MSG: Partial<Record<SnmpReason, (s: StoredSnmp, a: Asset) => string>> = {
  no_answer: (s) => `No answer from ${s.read_from} on UDP port ${s.port} within 2 s (sent twice). The device may not run SNMP there, may answer on another port or another address (set Read from to its management address), a firewall may drop UDP port ${s.port}, or the community is wrong: a device ignores a wrong community instead of saying so.`,
  auth_failed: () => 'The device did not accept the v3 user name or password (or the authentication or privacy algorithm differs).',
  unknown_user: () => 'The device does not know this v3 user name.',
  error: () => 'The device answered with an error, or with a message Vedette could not read.',
  not_approved: (_s, a) => `${deviceName(a) || 'This device'} is not approved yet. SNMP secrets are sent only to devices a person approved: approve it under Devices, To review, then check again.`,
  out_of_scope: (_s, a) => `${a.ip} is outside the LAN ranges: turn SNMP on for this device on its page (Sources), or save its SNMP settings again, to read it there. The LAN ranges are not widened for it.`,
  scanning_off: () => 'Active scanning is off under Scans › Advanced, so nothing is sent.',
  scope_not_confirmed: () => 'The scan scope commitment is not ticked under Scans › Scan policy, so nothing is sent.',
  declared_by_hand: () => 'This device was added by hand and its SNMP is not turned on (Sources): save its SNMP settings, or turn SNMP on, to read it.',
  snmp_off: () => 'SNMP is turned off for this device on its page (Sources), so nothing is sent.',
  excluded: (s) => `${s.read_from} is on the exclusion list under Scans › Scan policy: Vedette never touches it, not even with SNMP.`,
  box: () => 'This is the Vedette box itself (or one of its trap addresses): it is never probed.',
  regular_scan_never: () => 'This device is set to never be scanned.',
  moved: (s, a) => `${deviceName(a) || 'This device'} is now at ${a.ip}, but its SNMP reads go only to ${s.read_from}, the address it had when SNMP was set up. If it is still the same device, check on the device itself that ${a.ip} is its address now (a copied network card looks the same), then open Edit and set Read from to ${a.ip} (type the community or passwords again). Nothing is sent until then.`,
  secret_lost: () => SNMP_LOST,
}
/**
 * What a Check now on the SNMP of device `id` meets before anything is sent: an answer that is an error (no device, SNMP not set up, its secret
 * lost), else the device, its SNMP settings and why the box sends nothing now (null when it sends). The check and GET /runs/forecast
 * (scanning feature) both read it, as the box's CheckSNMP and its forecast share snmpCheckTarget and snmpRefusal.
 */
export function snmpCheckGate(id: string): { error: { status: number; code: string; message: string } } | { a: Asset; s: StoredSnmp; blocked: SnmpReason | null } {
  const a = allAssets().find((x) => x.id === id)
  if (!a) return { error: { status: 404, code: 'not_found', message: 'There is no device with this id.' } }
  const s = snmpStore.get().find((x) => x.device_id === a.id)
  if (!s) return { error: { status: 409, code: 'not_set_up', message: 'SNMP is not set up for this device: set it up first.' } }
  if (s.secret_lost) return { error: { status: 409, code: 'secret_lost', message: `${SNMP_LOST} Nothing was sent.` } }
  return { a, s, blocked: snmpBlocked(s, a) }
}
/** The box's words for a reason a Check now answers with, for the device `a` and its settings `s`. */
export const snmpReasonWords = (reason: SnmpReason, s: StoredSnmp, a: Asset): string => SNMP_MSG[reason]?.(s, a) ?? reason
/** Why the box sends nothing to this device now (DeviceSnmp.blocked), or null. */
function snmpBlocked(s: StoredSnmp, a: Asset): SnmpReason | null {
  const st = loadSettings()
  const meta = metaStore.get()[a.id]
  return s.secret_lost ? 'secret_lost'
    : !st.active.enabled ? 'scanning_off'
    : !st.scope_confirmed_at ? 'scope_not_confirmed'
    : a.id === BOX_ID ? 'box'
    : sourceOf(a, 'snmp_source') === 'off' ? (a.origin === 'manual' && !meta?.snmp_source ? 'declared_by_hand' : 'snmp_off')
    : !a.approved ? 'not_approved'
    : inList(a.ip, st.active.exclusions) || inList(s.read_from, st.active.exclusions) ? 'excluded'
    : !inList(a.ip, st.lan_ranges) && meta?.snmp_source !== 'on' ? 'out_of_scope'
    : meta?.regular_scan === 'never' ? 'regular_scan_never'
    : s.read_from_default && a.ip !== s.read_from ? 'moved'
    : null
}
function deviceSnmp(a: Asset): DeviceSnmp {
  const s = snmpStore.get().find((x) => x.device_id === a.id)
  const ip = hasIp(a) ? a.ip : null
  if (!s) {
    return { device_id: a.id, ip, state: 'not_set_up', read_from: null, read_from_default: true, version: null, username: null, auth: null, priv: null, port: null,
      secret_last4: '', priv_last4: '', secret_lost: false, last_checked_at: null, last_answer_at: null, last_reason: null, error: null, answer: null, blocked: null, updated_at: null }
  }
  const b = snmpBlocked(s, a)
  const state = s.last_reason === null ? 'waiting' : s.last_reason === 'ok' ? 'working' : 'not_answering'
  return {
    device_id: a.id, ip, state, read_from: s.read_from, read_from_default: s.read_from_default, version: s.version, username: s.username, auth: s.auth, priv: s.priv, port: s.port,
    secret_last4: last4(s.version === 'v2c' ? s.community : s.auth_password), priv_last4: last4(s.priv_password), secret_lost: s.secret_lost,
    last_checked_at: s.last_checked_at, last_answer_at: s.last_answer_at, last_reason: s.last_reason,
    error: state === 'not_answering' && s.last_reason ? (SNMP_MSG[s.last_reason]?.(s, a) ?? null) : null,
    answer: s.answer ?? (s.last_reason === 'ok' ? snmpAnswer(a) : null),
    blocked: b ? { reason: b, message: SNMP_MSG[b]?.(s, a) ?? b } : null, updated_at: s.updated_at,
  }
}

/** Checks a device's SNMP form like the backend (checkSNMP, checkReadFrom); prev is what is saved. */
function checkSnmp(a: Asset, b: Partial<DeviceSnmpInput>, prev: StoredSnmp | null): { err: ReturnType<typeof bad> } | { err?: undefined; value: Omit<StoredSnmp, 'last_checked_at' | 'last_answer_at' | 'last_reason' | 'answer' | 'updated_at'> } {
  let readFrom = a.ip
  if (typeof b.read_from === 'string' && b.read_from.trim() !== '') {
    readFrom = b.read_from.trim()
    if (!IPV4_RE.test(readFrom)) return { err: bad(400, 'bad_read_from', 'Read from is the IPv4 address the device answers SNMP on, for example 192.168.1.1.') }
    if (/^(0|127|22[4-9]|23\d|24\d|25[0-5])\./.test(readFrom) || readFrom.startsWith('169.254.')) return { err: bad(400, 'bad_read_from', `${readFrom} is a multicast, broadcast or reserved address, not the address of one device.`) }
    if (!isPrivateCidr(`${readFrom}/32`)) return { err: bad(400, 'read_from_not_local', `${readFrom} is not a local network address (${LOCAL_RANGE_NAMES}): SNMP reads stay on your own networks.`) }
  }
  if (allAssets().some((x) => x.id === BOX_ID && x.ip === readFrom)) return { err: bad(409, 'read_from_box', `${readFrom} is the Vedette box itself or one of its trap addresses: it is never read.`) }
  const taken = snmpStore.get().find((x) => x.device_id !== a.id && x.read_from === readFrom)
  if (taken) {
    const other = allAssets().find((x) => x.id === taken.device_id)
    return { err: bad(409, 'read_from_taken', `${readFrom} is already the SNMP read address of ${(other && deviceName(other)) || taken.device_id}. One address is read for one device: change it there first, or choose another address.`) }
  }
  const deflt = readFrom === a.ip
  if (b.copy_from) {
    if (b.copy_from === a.id) return { err: bad(400, 'copy_from_self', 'Choose another device to copy from.') }
    // a copied secret goes only to the device's own address; another read address needs the secret typed
    if (!deflt) return { err: bad(400, 'secret_required', `Copy from sends the saved community or passwords only to this device's own address (${a.ip}). To read it at ${readFrom}, type them instead of copying.`) }
    const src = snmpStore.get().find((x) => x.device_id === b.copy_from)
    if (!src) return { err: bad(404, 'copy_from_not_found', 'The device to copy from has no SNMP set up.') }
    if (src.secret_lost) return { err: bad(409, 'secret_lost', `${SNMP_LOST} Nothing was sent.`) }
    const { device_id: _d, read_from: _r, read_from_default: _rd, last_checked_at: _c, last_answer_at: _l, last_reason: _lr, answer: _a, updated_at: _u, ...rest } = src
    return { value: { ...rest, device_id: a.id, read_from: readFrom, read_from_default: deflt } }
  }
  if (b.version !== 'v2c' && b.version !== 'v3') return { err: bad(400, 'bad_version', 'Choose SNMP v2c or v3.') }
  const port = b.port ?? 161
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { err: bad(400, 'bad_port', 'The port is a number from 1 to 65535. Leave it empty for 161, the SNMP port.') }
  const moved = !!prev && prev.read_from !== readFrom
  const secret = (v: unknown, keep: string | undefined, what: string, min: number): { v?: string; err?: ReturnType<typeof bad> } => {
    if (v === undefined || v === '') {
      if (!keep) return { err: bad(400, 'secret_required', `Enter the ${what}.`) }
      if (moved) return { err: bad(400, 'secret_required', `SNMP reads would go to a new address (${readFrom} instead of ${prev?.read_from}). Type the ${b.version === 'v3' ? 'passwords' : 'community'} again to allow that.`) }
      if (prev?.secret_lost) return { err: bad(409, 'secret_lost', `${SNMP_LOST} Nothing was sent.`) }
      return { v: keep }
    }
    if (typeof v !== 'string' || v.length < min || !PRINTABLE_RE.test(v)) return { err: bad(400, 'bad_secret', `The ${what} must be ${min} to 64 printable ASCII characters (letters, digits, punctuation, spaces).`) }
    return { v }
  }
  const base = { device_id: a.id, read_from: readFrom, read_from_default: deflt, port, secret_lost: false }
  if (b.version === 'v2c') {
    const c = secret(b.community, prev?.version === 'v2c' ? prev.community : undefined, 'community', 1)
    if (c.err) return { err: c.err }
    return { value: { ...base, version: 'v2c', username: null, auth: null, priv: null, community: c.v } }
  }
  const username = typeof b.username === 'string' ? b.username.trim() : ''
  if (!SNMP_USER_RE.test(username)) return { err: bad(400, 'bad_user', 'Enter the SNMPv3 user name: letters, digits and . _ @ -, at most 64.') }
  if (b.auth !== 'sha' && b.auth !== 'sha256') return { err: bad(400, 'bad_auth', 'Choose SHA or SHA-256 for authentication.') }
  const priv = b.priv ?? 'aes128'
  if (priv !== 'aes128' && priv !== 'none') return { err: bad(400, 'bad_priv', 'Choose AES-128 or no privacy.') }
  const wasV3 = prev?.version === 'v3'
  const ap = secret(b.auth_password, wasV3 ? prev.auth_password : undefined, 'authentication password', 8)
  if (ap.err) return { err: ap.err }
  const pp = priv === 'aes128' ? secret(b.priv_password, wasV3 && prev.priv === 'aes128' ? prev.priv_password : undefined, 'privacy password', 8) : { v: undefined }
  if (pp.err) return { err: pp.err }
  return { value: { ...base, version: 'v3', username, auth: b.auth, priv, auth_password: ap.v, priv_password: pp.v } }
}
/** What the mock device says when it answers: the device it is (#849: the preview's answer for 192.168.10.1 must be the FortiGate the
 *  list shows, not some other box), with the sysDescr and enterprise number its maker uses; recording it changes nothing the list shows. */
const SNMP_VENDOR: Record<string, { oid: string; descr: (m: string, os: string) => string }> = {
  fortinet: { oid: '.1.3.6.1.4.1.12356.101.1.6005', descr: (m, os) => `${m.replace(/\s+/g, '-')} ${os.replace(/^FortiOS\s*/i, 'v')}` },
  cisco: { oid: '.1.3.6.1.4.1.9.6.1.95.24.1', descr: (m) => `${m}-4G 24-Port Gigabit PoE Managed Switch` },
  mikrotik: { oid: '.1.3.6.1.4.1.14988.1', descr: (m, os) => `${os} ${m}` },
  hp: { oid: '.1.3.6.1.4.1.11.2.3.9.1', descr: (m) => `HP ${m}` },
  juniper: { oid: '.1.3.6.1.4.1.2636.1.1.1.2.31', descr: (m, os) => `Juniper Networks, Inc. ${m.toLowerCase()} Ethernet Switch, kernel ${os}` },
}
const snmpAnswer = (a: Asset): SnmpAnswer => {
  const vendor = a.vendor?.value ?? ''
  const model = a.model?.value ?? ''
  const os = a.os?.value ?? ''
  const v = SNMP_VENDOR[vendor.toLowerCase().split(/\s+/)[0] ?? '']
  return {
    sys_descr: v ? v.descr(model, os) : [vendor, model, os].filter(Boolean).join(' '),
    sys_object_id: v?.oid ?? '.1.3.6.1.4.1.8072.3.2.10', sys_name: a.hostname ?? model,
    vendor, product: '', model, os, kind: a.kind === 'unknown' ? '' : a.kind, serial: '', firmware: '',
  }
}
/** Records an answer as source snmp: new observations (nothing overwritten), and the device's fields where snmp outranks what it had. */
function recordSnmp(a: Asset, ans: SnmpAnswer) {
  const conf = 0.9
  const now = nowIso()
  // an empty answer field says nothing: it is neither observed nor shown (#849)
  if (ans.sys_name) addObs(a, 'hostname', ans.sys_name, 'snmp', conf)
  if (ans.vendor) addObs(a, 'vendor', ans.vendor, 'snmp', conf)
  if (ans.model) addObs(a, 'model', ans.model, 'snmp', conf)
  if (ans.os) addObs(a, 'os', ans.os, 'snmp', conf)
  if (ans.kind) addObs(a, 'kind', ans.kind, 'snmp', conf)
  const wins = (cur: Asset['vendor']) => !cur || sourceRank('snmp') >= sourceRank(cur.source)
  const o = (value: string) => ({ value, source: 'snmp' as ObsSource, confidence: conf, seen_at: now })
  const patch: Partial<Asset> = {}
  if (ans.vendor && wins(a.vendor)) patch.vendor = o(ans.vendor)
  if (ans.model && wins(a.model)) patch.model = o(ans.model)
  if (ans.os && wins(a.os)) patch.os = o(ans.os)
  if (!a.hostname && ans.sys_name) patch.hostname = ans.sys_name
  if (a.kind === 'unknown' && KINDS.includes(ans.kind as AssetKind)) patch.kind = ans.kind as AssetKind
  assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, ...patch, last_seen: now } : x)))
  matchAssetToKev(a.id)
}

/** INV-41 (6): PATCH …/software/{sid} with `not_installed: true` (alone): a "not installed" correction of the reported row (or of the row
 *  a correction replaces) that holds what the source reads and matches nothing; findings closes what only that row produced
 *  (INV-6c). A row a person added is removed instead (DELETE). */
/** INV-60: a person's answer about the system a line runs on (a platform question's choice), sent alone; {} clears it. "not" adds to
 *  what they said before. Findings matches the line again with it (applyPlatform). Never the device's OS. */
function setPlatform(a: Asset, sid: string, b: { platform?: { is?: string; not?: string[]; replace?: boolean } } & Record<string, unknown>) {
  const bad = () => fail(400, 'bad_platform', 'Say the system the software runs on (up to 100 characters, no < or >), or the systems it does not run on.')
  if (Object.keys(b).some((k) => k !== 'platform')) return fail(400, 'bad_edit', 'The system the software runs on is sent alone.')
  const p = b.platform ?? {}
  const is = typeof p.is === 'string' ? p.is.trim() : ''
  const not = Array.isArray(p.not) ? p.not : []
  if ((is && not.length) || is.length > 100 || /[<>]/.test(is) || not.length > 16 || not.some((x) => typeof x !== 'string' || !/^[a-z][a-z0-9_]{0,19}$/.test(x))) return bad()
  const sw = a.software.find((s) => s.id === sid)
  if (!sw) return fail(404, 'not_found', 'No such software on this device.')
  if (a.software.some((c) => c.corrects === sw.id && c.not_installed)) return fail(400, 'bad_edit', 'This software is marked not installed: say what is installed before the system it runs on.')
  const prev = sw.platform
  // "not" adds to what was said before, unless replace (an Undo putting back exactly the answer before)
  const next = is ? { is } : not.length ? { not: [...new Set([...(prev && !prev.is && !p.replace ? prev.not ?? [] : []), ...not])].sort() } : null
  if (JSON.stringify(prev ? { is: prev.is, not: prev.not } : null) === JSON.stringify(next ? { is: next.is, not: next.not } : null)) {
    return HttpResponse.json({ ok: true, changed: false, outcome: startOutcome([a.id], false)() })
  }
  const done = startOutcome([a.id])
  const stored = next ? { ...next, by: currentUser()?.email ?? '', at: nowIso() } : undefined
  assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: x.software.map((s) => (s.id === sw.id ? { ...s, platform: stored } : s)) } : x)))
  applyPlatform(a.id, sw.id, next)
  audit('inventory.software_platform', `${nameOf(a, a.kind)}: ${sw.display}`, `${prev?.is ?? (prev?.not ? `not ${prev.not.join(', ')}` : 'none')} → ${next?.is ?? (next?.not ? `not ${next.not.join(', ')}` : 'none')}`)
  // the answer before, for an Undo ({platform: previous, replace: true}); null when there was none
  const previous = prev ? (prev.is ? { is: prev.is } : { not: prev.not ?? [] }) : null
  return HttpResponse.json({ ok: true, changed: true, previous, outcome: done() })
}

function notInstalled(a: Asset, sid: string, b: { version?: string; pkg_version?: string; catalog_id?: string; vendor?: string; product?: string }) {
  if (b.version !== undefined || b.pkg_version !== undefined || b.catalog_id || b.vendor || b.product) return fail(400, 'bad_edit', '"Not installed" takes no version, package release or product: send it alone.')
  const sw = a.software.find((s) => s.id === sid)
  if (!sw) return fail(404, 'not_found', 'No such software on this device.')
  if (sw.source === 'manual' && !sw.corrects) return fail(400, 'bad_edit', 'A person added this software: remove it instead (Not installed on a row a person added deletes it).')
  if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: it reads its own software, so a row cannot be marked not installed.')
  const orig = sw.corrects ? a.software.find((x) => x.id === sw.corrects) : sw
  const have = sw.corrects ? sw : a.software.find((c) => c.corrects === sw.id)
  if (have?.not_installed && (!orig || have.corrects === orig.id)) return HttpResponse.json({ ok: true, outcome: startOutcome([a.id], false)() }) // marked already: nothing changes, no audit row
  const done = startOutcome([a.id])
  const base = orig ?? have!
  const corr: Software = { ...base, id: have?.id ?? newId('s'), source: 'manual', confidence: 1, corrects: orig?.id ?? have!.corrects, set_at: nowIso(), not_installed: true }
  assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: have ? x.software.map((s) => (s.id === have.id ? corr : s)) : [...x.software, corr] } : x)))
  closeNotInstalled(a.id, base, currentUser()?.email ?? '')
  audit('inventory.mark_not_installed', `${nameOf(a, a.kind)}: ${base.display}`, `${[base.display, base.version].filter(Boolean).join(' ')} (${base.source}) → not installed`)
  return HttpResponse.json({ ok: true, outcome: done() })
}

/** GET /inventory/devices/{id}/sources: the three rows, as inventory DeviceSources decides them. */
/** When the box last read its own packages (its hourly read, or Check now): the agent row's last and next report. */
let boxReadAt = Date.now() - 20 * 60_000

function sourceRowsOf(a: Asset): DeviceSourcesView {
  const times = new Map<string, string>()
  const cls = (src: string) => (src === 'nmap' ? 'scan' : src)
  for (const o of obsOf(a)) times.set(cls(o.source), [times.get(cls(o.source)) ?? '', o.seen_at].sort().at(-1)!)
  for (const x of [...a.software, ...a.services]) if (!times.has(cls(x.source))) times.set(cls(x.source), 'set_at' in x && x.set_at ? x.set_at : a.last_seen)
  const dot = (state: DeviceSourceRow['state']): DeviceSourceRow['dot'] => (state === 'working' || state === 'reporting' ? 'green' : state === 'quiet' || state === 'never_reported' ? 'amber' : state === 'not_answering' || state === 'cert_changed' ? 'red' : 'grey')
  const row = (r: Omit<DeviceSourceRow, 'dot' | 'next_at' | 'refused'> & { next_at?: string | null; refused?: DeviceSourceRow['refused'] }): DeviceSourceRow => ({ ...r, next_at: r.next_at ?? null, refused: r.refused ?? null, dot: dot(r.state) })
  const ip = hasIp(a)
  const scanSwitch = sourceOf(a, 'scan_source')
  const self = a.id === BOX_ID ? 'box' as const : metaStore.get()[a.id]?.ignored_at ? 'ignored' as const : null // no switch, no button
  const scan = row({ source: 'scan', last_at: times.get('scan') ?? null, switch: self ? null : scanSwitch, agent: null, token: null,
    ...(self ? { state: self, action: null } : !isOn('sensor-active') ? { state: 'module_off', action: 'turn_on_module' } : scanSwitch === 'off' ? { state: 'off', action: null } : !ip ? { state: 'no_address', action: null }
      : times.has('scan') ? { state: 'working', action: null } : { state: 'waiting', action: 'scan_now' }) })
  const sn = isOn('sensor-active') && ip && a.approved ? deviceSnmp(a) : null
  const snmpSwitch = sourceOf(a, 'snmp_source')
  const snmp = row({ source: 'snmp', agent: null, token: null, last_at: sn?.last_answer_at ?? null, switch: !self && sn && sn.state !== 'not_set_up' ? snmpSwitch : null,
    ...(self ? { state: self, action: null } : !isOn('sensor-active') ? { state: 'module_off', action: 'turn_on_module' } : !ip ? { state: 'no_address', action: null } : !a.approved ? { state: 'not_approved', action: 'approve' }
      : sn!.state === 'not_set_up' ? { state: 'not_set_up', action: 'set_up' } : snmpSwitch === 'off' ? { state: 'off', action: 'check_now' }
      : { state: sn!.state === 'working' || sn!.state === 'not_answering' ? sn!.state : 'waiting', action: 'check_now' }) })
  const rep = isOn('agent-intake') ? agentReport(a.id) : null
  const agentKind = a.id === BOX_ID ? 'box' : rep?.agent ?? 'none'
  const agentSwitch = metaStore.get()[a.id]?.agent_source ?? 'on'
  const token = a.id === BOX_ID ? null : agentKind === 'osquery' ? tokensNow().find((t) => t.id === (nodeTokenStore.get()[a.id] ?? 'tk-osquery')) ?? null
    : tokensNow().filter((t) => t.device_id === a.id && (!t.expires_at || Date.parse(t.expires_at) > Date.now())).at(-1) ?? null
  const reads = agentKind === 'osquery' || agentKind === 'wazuh'
  const agent = row({ source: 'agent', switch: isOn('agent-intake') && a.id !== BOX_ID && (reads || agentSwitch === 'off') ? agentSwitch : null, agent: agentKind,
    token: isOn('agent-intake') && currentUser()?.role === 'admin' ? token : null,
    last_at: a.id === BOX_ID ? new Date(boxReadAt).toISOString() : rep?.last_seen ?? times.get('agent') ?? null,
    next_at: a.id === BOX_ID ? new Date(boxReadAt + 3_600_000).toISOString() : null,
    ...(a.id === BOX_ID ? { state: 'reporting', action: 'box_check' } : !isOn('agent-intake') ? { state: 'module_off', action: 'turn_on_module' }
      : agentSwitch === 'off' ? { state: 'off', action: reads ? 'check' : token ? 'show_setup' : 'create_token' }
      : agentKind === 'osquery' ? { state: rep?.state ?? 'reporting', action: rep?.state === 'never_reported' ? 'show_setup' : 'check' }
      : agentKind === 'wazuh' ? { state: rep?.state ?? 'reporting', action: 'check' } : token ? { state: 'waiting', action: 'show_setup' } : { state: 'none', action: 'create_token' }) })
  const fed = times.has('scan') || times.has('snmp') || times.has('agent')
  const manual = a.software.filter((x) => x.source === 'manual' && x.set_at).map((x) => x.set_at!).sort().at(-1) ?? (a.origin === 'manual' ? a.first_seen : null)
  // reading its firmware (a printer over IPP, any device's UPnP description); the listener's switch first, so the page never offers a
  // read that cannot go out
  const askSw = metaStore.get()[a.id]?.ask_source
  const askWhy = metaStore.get()[a.id]?.regular_scan === 'never' ? 'never' as const : scanSwitch === 'off' && askSw !== 'off' ? 'turned_off' as const
    : !settingsStore.get().active.enabled ? 'scanning_off' as const : null
  const ask = row({ source: 'ask', agent: null, token: null, last_at: null, switch: self || !isOn('sensor-active') || !ip ? null : askSw === 'off' ? 'off' : 'on',
    ...(self ? { state: self, action: null } : !isOn('sensor-active') ? { state: 'module_off', action: 'turn_on_module' } : !ip ? { state: 'no_address', action: null }
      : !isOn('sensor-passive') ? { state: 'listener_off', action: 'turn_on_listener' }
      // the rules the box reads before it asks (the backend's AskPolicy): never scanned, its network scan turned off, network discovery off
      : askWhy ? { state: 'not_asked', action: null, why: askWhy } : askSw === 'off' ? { state: 'off', action: null }
      : { state: a.kind === 'printer' ? 'waiting' : 'upnp_only', action: null }) })
  const rows = a.id === BOX_ID ? [scan, snmp, agent] : [scan, snmp, agent, ask]
  return { rows, only: fed ? null : times.has('passive') ? 'passive' : manual || a.origin === 'manual' ? 'manual' : null, manual_at: manual }
}

/** The sample's real-box shapes, read-only: open the app once with `?mock=big` (the findings sample's switch, kept for the browser
 *  tab; `?mock=` turns it off). 40 more devices: a very long name, 4-digit risk counts, devices quiet for hours, days and weeks. */
function bigMode(): boolean {
  if (typeof window === 'undefined' || typeof sessionStorage === 'undefined') return false
  const asked = new URLSearchParams(window.location.search).get('mock')
  if (asked !== null) sessionStorage.setItem('vedette.mock', asked)
  return sessionStorage.getItem('vedette.mock') === 'big'
}
function bigRows(rows: DeviceRow[]): DeviceRow[] {
  if (!bigMode()) return []
  const pc = rows.find((r) => r.state === 'added' && !r.is_box && /^PC-/.test(r.hostname ?? '')) ?? rows.find((r) => r.state === 'added' && !r.is_box)
  if (!pc) return []
  const hour = 3_600_000
  return Array.from({ length: 40 }, (_, i) => {
    const long = i === 0
    const name = long ? 'ACCOUNTING-FLOOR-3-WORKSTATION-WITH-A-VERY-LONG-HOSTNAME-0042' : `PC-FLOOR-${String(i).padStart(2, '0')}`
    const ago = i % 7 === 0 ? 21 * 24 * hour : i % 5 === 0 ? 3 * 24 * hour : i % 3 === 0 ? 5 * hour : 60_000
    return {
      ...pc, id: `mock-big-${i}`, name: null, hostname: name, ip: `10.20.31.${i + 10}`, mac: null,
      last_seen: new Date(Date.now() - ago).toISOString(),
      risk: long ? { code: 'exploited', count: 1234 } : i % 4 === 0 ? { code: 'update_recommended', count: 1000 + i * 37 } : i % 6 === 1 ? { code: 'possible', count: 2048 } : null,
    } as DeviceRow
  })
}

export const handlers = [
  // ---- Device list ----
  http.get(`${API}/inventory/devices`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const keep = deviceFilter(request.url)
    if (keep instanceof Response) return keep
    const p = new URL(request.url).searchParams
    if ((p.get('software') ?? '').length > 400) return fail(400, 'invalid', 'The parameter "software" is not valid.')
    const words = [...new Set((p.get('software') ?? '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean))]
    if (words.some((w) => w.length > 80)) return fail(400, 'bad_filter', 'Search software for at most 80 characters.')
    const assets = allAssets()
    const rows = [...assets.map((a) => toRow(a, words)), ...bigRows(assets.map((a) => toRow(a, words)))]
    const all = rows.filter((a) => a.ignored_at === null) // An ignored device is in no count but its own
    const kept = rows.filter((r) => keep(r) && (!words.length || !!r.matched_software?.length))
    const byId = new Map(assets.map((a) => [a.id, a]))
    const listed = (inList: (r: DeviceRow) => boolean) => kept.filter((r) => !declaredSoftwareOnly(r) && inList(r) && byId.has(r.id)).map((r) => byId.get(r.id)!)
    return HttpResponse.json({
      items: kept,
      top_software: { devices: topSoftware(listed((r) => r.state === 'added')), review: topSoftware(listed((r) => r.state !== 'added')) },
      counts: { all: all.length, pending: all.filter((a) => a.state === 'review').length, fragile: all.filter((a) => a.fragile).length, manual: all.filter((a) => a.origin === 'manual').length, ignored: rows.length - all.length },
      notify_new: notifyStore.get().enabled,
      notify_available: isOn('notify'),
      risk_unavailable: false,
    } satisfies DevicesResponse)
  }),

  http.get(`${API}/inventory/catalog`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const q = (new URL(request.url).searchParams.get('q') ?? '').slice(0, 80)
    const r = searchCatalog(q, 30)
    return HttpResponse.json({
      items: r.items.map((c) => ({ id: c.id, display: c.display, hint: c.hint, category: c.category, vendor: c.vendor, maker: c.maker, product: c.product, kind: c.kind, version_hint: c.version_hint, kev_cves: c.kev_count })),
      total: r.total,
    })
  }),

  // S-INV-2: at most 3 clicks — Declare a device, pick a suggestion, Add.
  http.post(`${API}/inventory/devices`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const input = await body<AddDeviceInput>(request)
    // scan=true includes the device in the automatic scans: administrators only, checked before anything is added
    if (input.scan === true && currentUser()?.role !== 'admin') return fail(403, 'forbidden', 'Only an administrator can turn on scanning for a device.')
    // only a maker (no catalogue pick, no product): the device gets that maker and no software line (inventory checkMakerOnly)
    const maker = !input.catalog_id && typeof input.vendor === 'string' && input.vendor.trim() && !(typeof input.product === 'string' && input.product.trim()) ? input.vendor.trim() : ''
    if (maker) {
      if (!LABEL_RE.test(maker)) return fail(400, 'bad_product', 'Vendor and product are at most 64 characters each and cannot contain < or >.')
      if (typeof input.version === 'string' && input.version.trim()) return fail(400, 'incomplete_product', 'A version needs the product it is of: enter the product too, or leave the version empty.')
    }
    const v = validateAdd(request, maker ? { name: input.name, ip: input.ip } : input, !maker)
    if (v.err) return fail(v.err.status, v.err.code, v.err.message)
    if (maker && !v.name && !v.ip) return fail(400, 'incomplete_product', 'Enter both the vendor and the product, for example vendor "Fortinet" and product "FortiGate", or give the device an address or a name.')
    const done = startOutcome([])
    const a = createManual(v.entry ?? null, { ...v, maker })
    const display = v.entry?.display ?? maker
    audit('inventory.add_manual', display, v.ip || undefined)
    includeAdded(a, input.scan)
    return HttpResponse.json({ id: a.id, display, kev_cves: v.entry?.kev_count ?? 0, outcome: done() } satisfies WithOutcome<AddDeviceResult>, { status: 201 })
  }),

  http.get(`${API}/inventory/devices/:id`, ({ params, request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const a = find(String(params.id))
    const into = movedStore.get()[String(params.id)]
    if (!a) return into && find(into) ? fail(404, 'not_found', NO_DEVICE, { merged_into: into }) : notFound(request)
    const software = linesOf(a)
    const observations = markCurrent(obsOf(a)).sort((x, y) => FIELD_ORDER.indexOf(x.field) - FIELD_ORDER.indexOf(y.field) || new Date(y.seen_at).getTime() - new Date(x.seen_at).getTime())
    // INV-46: the newest manual observation or manual software row; a device added by hand with neither: when it was added
    const manualAt = [...observations.filter((o) => o.source === 'manual').map((o) => o.seen_at), ...a.software.filter((s) => s.source === 'manual' && s.set_at).map((s) => s.set_at!)]
      .reduce<string | null>((m, t) => (!m || t > m ? t : m), null) ?? (a.origin === 'manual' ? a.first_seen : null)
    const correction = osCorrectionOf(a)
    const osNote = replacedOsStore.get()[a.id]
    const osReplaced = osNote && !correction && !hiddenReplaced.get().includes(osNote.id) ? { os_replaced: osNote } : {}
    return HttpResponse.json({ asset: { ...live(a), ...scanInfo(a), software, ...(correction ? { os_correction: correction } : {}), ...osReplaced }, suspicious: !!metaStore.get()[a.id]?.suspicious, findings_count: findingsOf(a.id), risk: deviceRisk(a.id), check: withPairs(deviceCheck(a)), risk_unavailable: false, observations, manual_at: manualAt, detected_differs: differsOf(a), suggestions: suggestionsOf(a), ...(appliedOf(a) ? { applied: appliedOf(a) } : {}), kinds: KINDS, possible_same: possibleSameAs(a.id), addresses: addressesOf(a), agent: hasAgentNode(a) && isOn('agent-intake') } satisfies DeviceDetail)
  }),

  http.get(`${API}/inventory/possible-same`, () => {
    const denied = guard('viewer'); if (denied) return denied
    return HttpResponse.json({ items: samePairs().map((p) => ({ a: sameRef(p.a), b: sameRef(p.b), why: p.why, reason: 'rotating_name' as const })) } satisfies SamePairs)
  }),

  http.get(`${API}/inventory/devices/:id/merge-preview`, ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const from = (new URL(request.url).searchParams.get('from') ?? '').split(',').map((x) => x.trim()).filter(Boolean)
    const into0 = String(params.id)
    if (!from.length || from.length > 8 || from.includes(into0) || new Set(from).size !== from.length) return fail(400, 'invalid', 'A device cannot be merged with itself. Pick the other device.')
    const ids = [into0, ...from]; const all = ids.map((x) => find(x))
    if (all.some((x) => !x)) return notFound(request)
    // the box and two agents are not a 409 here: the preview says why the merge would be refused
    const refusal = all.some((x) => x!.id === BOX_ID)
      ? { code: 'box_device' as const, message: 'This is the Vedette box itself, so it cannot be merged with another device. It is always its own device.' }
      : twoAgents(all as Asset[]) ? { code: 'not_same_device' as const, message: twoAgents(all as Asset[]) } : null
    const side = (a: Asset): MergeSide => ({ id: a.id, name: nameOf(a, a.kind), approved: a.approved, ignored: !!metaStore.get()[a.id]?.ignored_at, agent: hasAgent(a),
      addresses: addressesOf(a), software: a.software.length, open_ports: a.services.length, findings: findingsOf(a.id), risk: deviceRisk(a.id), last_seen: a.last_seen })
    const values = (f: MergeField['field']) => (all as Asset[]).map((a) => ({ device: a.id,
      value: f === 'name' ? nameOf(a, a.kind) : f === 'kind' ? (a.kind === 'unknown' ? '' : a.kind) : f === 'hostname' ? a.hostname ?? '' : a[f]?.value ?? '' })).filter((v) => v.value)
    // a type or OS only one of the devices states is a row too (missing names the others), as the box says it
    const differs = (['name', 'kind', 'os', 'vendor', 'model', 'hostname'] as const).map((f) => {
      const vals = values(f)
      const missing = f === 'kind' || f === 'os' ? ids.filter((x) => !vals.some((v) => v.device === x)) : []
      return { field: f, values: vals, kept: vals[0]?.value ?? (f === 'kind' ? 'unknown' : ''), choosable: f === 'name' || f === 'kind' || f === 'os', missing }
    }).filter((d) => { const n = new Set(d.values.map((v) => v.value.toLowerCase())).size; return n > 1 || (n === 1 && d.missing.length > 0) })
    const sides = (all as Asset[]).slice(1).map(side)
    const into = all[0]!
    return HttpResponse.json({
      into: side(into), from: sides, differs,
      moves: { addresses: sides.reduce((n, x) => n + x.addresses.length, 0), software_new: (all as Asset[]).slice(1).reduce((n, f) => n + f.software.filter((s) => !into.software.some((t) => t.product === s.product && t.vendor === s.vendor)).length, 0),
        software_shared: (all as Asset[]).slice(1).reduce((n, f) => n + f.software.filter((s) => into.software.some((t) => t.product === s.product && t.vendor === s.vendor)).length, 0),
        readings: sides.reduce((n, x) => n + x.software, 0), open_ports: sides.reduce((n, x) => n + x.open_ports, 0), findings: sides.reduce((n, x) => n + x.findings, 0),
        exploited: exploitedFindingsOf(sides.map((x) => x.id)) },
      refusal,
    } satisfies MergePreview)
  }),

  http.post(`${API}/inventory/devices/:id/merge`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<MergeInput>(request)
    const refused = mergeRefusal(String(params.id), b.from ?? [], request); if (refused) return refused
    const agents = twoAgents([String(params.id), ...(b.from ?? [])].map((x) => find(x)!))
    if (agents) return fail(409, 'not_same_device', agents)
    const done = startOutcome([String(params.id), ...(b.from ?? [])])
    for (const fromId of b.from ?? []) {
      const a = find(String(params.id))!; const f = find(fromId)!
      const notes = [a.notes, f.notes].filter((n) => n?.trim()).filter((n, i, l) => l.indexOf(n) === i).join('\n\n').slice(0, 2000) || undefined
      // every address of both stays (INV-57): the merged device's addresses are the kept device's others
      const theirs = addressesOf(f).map((x) => ({ ...x, main: false, source: 'merge' as const }))
      addrStore.update((m) => { const { [f.id]: _gone, ...rest } = m; return { ...rest, [a.id]: [...(rest[a.id] ?? []), ...theirs] } })
      assetsStore.update((l) => l.filter((x) => x.id !== f.id).map((x) => (x.id === a.id ? { ...x, approved: a.approved || f.approved, notes, software: [...x.software, ...f.software.filter((s) => !x.software.some((t) => t.product === s.product && t.vendor === s.vendor))] } : x)))
      obsStore.update((m) => { const { [f.id]: moved = [], ...rest } = m; return { ...rest, [a.id]: [...(rest[a.id] ?? []), ...moved] } })
      metaStore.update((m) => { const { [f.id]: gone, ...rest } = m; return a.approved || !f.approved ? rest : { ...rest, [a.id]: { ...rest[a.id], approved_at: gone?.approved_at, suspicious: false } } })
      findingsStore.update((l) => l.map((x) => (x.asset_id === f.id ? { ...x, asset_id: a.id } : x)))
      separateStore.update((l) => l.filter((k) => !k.split('|').includes(f.id)))
      movedStore.update((m) => ({ ...Object.fromEntries(Object.entries(m).map(([k, v]) => [k, v === f.id ? a.id : v])), [f.id]: a.id }))
      audit('inventory.merge', nameOf(a, a.kind), `${nameOf(f, f.kind)} is the same device: a person merged them`)
    }
    const f = b.fields ?? {}
    if (f.name || f.kind || f.os) {
      assetsStore.update((l) => l.map((x) => (x.id !== String(params.id) ? x : {
        ...x, ...(f.name ? { name: f.name } : {}), ...(f.kind ? { kind: f.kind, kind_source: 'manual' as const } : {}),
        ...(f.os ? { os: { value: f.os, source: 'manual' as const, confidence: 1, seen_at: nowIso() } } : {}),
      })))
      if (f.os) addObs(find(String(params.id))!, 'os', f.os, 'manual', 1)
    }
    return HttpResponse.json({ id: String(params.id), outcome: done() })
  }),

  http.post(`${API}/inventory/devices/:id/split`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<SplitInput>(request)
    const a = find(String(params.id)); if (!a) return notFound(request)
    if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: its addresses are its own.')
    const want = String(b.address ?? '').trim().toLowerCase()
    if (!/^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(want)) return fail(400, 'bad_address', 'Give one IPv4 address or MAC address of this device.')
    const others = addrStore.get()[a.id] ?? []
    let i = others.findIndex((x) => x.ip === want || x.mac === want)
    if (i < 0 && a.ip !== want && a.mac !== want) return fail(404, 'address_not_found', "This address is not one of this device's addresses. Reload the device page.")
    if (i < 0 && !others.length) return fail(409, 'only_address', 'This is the only address of the device: there is nothing to split it from.')
    if (i < 0 && hasAgent(a)) return fail(409, 'agent_address', "The device's agent reports from this address, so it stays with the agent's machine. Split off the other addresses.")
    const done = startOutcome([a.id])
    if (i < 0) {
      // the main address goes: the other address seen last becomes the main one
      const next = [...others].sort((x, y) => y.last_seen.localeCompare(x.last_seen))[0]!
      const old: DeviceAddress = { ip: a.ip !== '—' ? a.ip : null, mac: a.mac, main: false, source: 'passive', first_seen: a.first_seen, last_seen: a.last_seen, agent: false }
      assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, ip: next.ip ?? '—', mac: next.mac } : x)))
      addrStore.update((m) => ({ ...m, [a.id]: [old, ...others.filter((x) => x !== next)] }))
      i = 0
    }
    const current = addrStore.get()[a.id] ?? []
    const moved = current[i]!
    const now = nowIso()
    const n: Asset = { ...a, id: newId('a'), ip: moved.ip ?? '—', mac: moved.mac, hostname: null, name: null, kind: 'unknown', vendor: null, model: null, os: null, software: [], services: [], first_seen: moved.first_seen, last_seen: now, origin: 'discovered' }
    assetsStore.update((l) => [n, ...l])
    addrStore.update((m) => ({ ...m, [a.id]: current.filter((_, j) => j !== i) }))
    separateStore.update((l) => [...l, pairKey(a.id, n.id)])
    audit('inventory.split', nameOf(a, a.kind), `${want} split off as a device of its own: ${nameOf(n, n.kind)}`)
    return HttpResponse.json({ id: n.id, outcome: done() })
  }),

  http.post(`${API}/inventory/devices/:id/keep-separate`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<KeepSeparateInput>(request)
    if (b.other === String(params.id)) return fail(400, 'invalid', 'A device is always itself. Pick the other device.')
    const x = find(String(params.id)); const y = find(String(b.other ?? ''))
    const refused = pairRefusal(x, y, request, 'compared with another device'); if (refused) return refused
    const key = pairKey(x!.id, y!.id)
    if (!separateStore.get().includes(key)) {
      separateStore.update((l) => [...l, key])
      audit('inventory.keep_separate', nameOf(x!, x!.kind), `${nameOf(y!, y!.kind)} is another device`)
    }
    return HttpResponse.json({ ok: true })
  }),

  // The device's three source rows (network scan, SNMP, agent), decided as the server does (inventory DeviceSources).
  // The box's own agent reads its packages and ports now.
  http.post(`${API}/inventory/box/check`, () => {
    const denied = guard('operator'); if (denied) return denied
    const done = startOutcome([BOX_ID])
    boxReadAt = Date.now()
    return HttpResponse.json({ ...sourceRowsOf(find(BOX_ID)!), outcome: done() })
  }),

  http.get(`${API}/inventory/devices/:id/sources`, ({ params, request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    return HttpResponse.json(sourceRowsOf(a))
  }),

  // Turn the network scan or the SNMP reads of one device on or off.
  http.put(`${API}/inventory/devices/:id/sources`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const b = await body<{ scan?: string; snmp?: string; agent?: string; ask?: string }>(request)
    const ok = (v: unknown, def: boolean) => v === undefined || v === 'on' || v === 'off' || (def && v === 'default')
    if (!ok(b.scan, true) || !ok(b.snmp, true) || !ok(b.agent, false) || !ok(b.ask, true)) return fail(400, 'invalid', 'Each source is on, off or default (scan, snmp and ask).')
    if (b.scan === undefined && b.snmp === undefined && b.agent === undefined && b.ask === undefined) return fail(400, 'bad_source', 'Say which source to turn on or off: scan, snmp, agent or more than one.')
    if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: Vedette never scans or reads it on its own.')
    if (metaStore.get()[a.id]?.ignored_at && (b.scan === 'on' || b.snmp === 'on')) return fail(409, 'device_ignored', 'This device is ignored, so Vedette does not scan or read it. Stop ignoring it first.')
    const done = startOutcome([a.id], false) // the preview keeps what the agents read: no switch changes what is matched
    for (const [key, label, v] of [['scan_source', 'network scan', b.scan], ['snmp_source', 'SNMP', b.snmp]] as const) {
      if (v === undefined) continue
      const before = sourceOf(a, key)
      if (v === 'default') { // the stored choice cleared: the device's default again
        metaStore.update((m) => { const { [key]: _drop, ...rest } = m[a.id] ?? {}; void _drop; return { ...m, [a.id]: rest } })
        audit('inventory.set_source', a.hostname ?? a.id, `${label}: default`)
        continue
      }
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], [key]: v as 'on' | 'off' } }))
      if (before !== v) audit('inventory.set_source', a.hostname ?? a.id, `${label}: ${v}`)
    }
    if (b.agent !== undefined) { // the backend refuses the agents' data while off and drops what they read; the mock keeps the switch only
      const before = metaStore.get()[a.id]?.agent_source ?? 'on'
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], agent_source: b.agent as 'on' | 'off' } }))
      if (before !== b.agent) audit('inventory.set_source', a.hostname ?? a.id, `agent: ${b.agent}`)
    }
    if (b.ask !== undefined) {
      const before = metaStore.get()[a.id]?.ask_source
      metaStore.update((m) => { const { ask_source: _drop, ...rest } = m[a.id] ?? {}; void _drop; return { ...m, [a.id]: b.ask === 'default' ? rest : { ...rest, ask_source: b.ask as 'on' | 'off' } } })
      if (before !== metaStore.get()[a.id]?.ask_source) audit('inventory.set_source', a.hostname ?? a.id, `asking the device: ${b.ask}`)
    }
    return HttpResponse.json({ scan_source: sourceOf(a, 'scan_source'), snmp_source: sourceOf(a, 'snmp_source'), agent_source: metaStore.get()[a.id]?.agent_source ?? 'on',
      ask_source: metaStore.get()[a.id]?.ask_source === 'off' ? 'off' : 'on', outcome: done() })
  }),

  http.patch(`${API}/inventory/devices/:id`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const b = await body<{ name: string; kind: AssetKind; fragile: boolean; regular_scan: RegularScan; notes: string; os: string; vendor: string; model: string }>(request)
    const done = startOutcome([a.id])
    const patch: Partial<Asset> = {}
    let rematch = false
    if (b.os !== undefined) { // INV-41: a person's OS wins over every source and drives matching; empty clears it
      const os = typeof b.os === 'string' ? b.os.trim() : null
      if (os === null || os.length > 200 || /[<>]/.test(os)) return fail(400, 'bad_os', 'The operating system is at most 200 characters and cannot contain < or >.')
      const had = obsOf(a).filter((o) => o.field === 'os' && o.source === 'manual').sort((x, y) => -compareObs(x, y))[0]
      if (os ? had?.value !== os : !!had) { // the same OS again, or a clear with none set, changes nothing and matches nothing
        // one correction per device: the previous one goes, and with it what the person kept against a reading (the pair changed)
        obsStore.update((m) => ({ ...m, [a.id]: obsOf(a).filter((o) => !(o.field === 'os' && o.source === 'manual')) }))
        forgetKept(a.id, 'os')
        if (os) addObs(a, 'os', os, 'manual', 1)
        const best = markCurrent(obsOf(a)).find((o) => o.field === 'os' && o.current)
        patch.os = os ? { value: os, source: 'manual', confidence: 1, seen_at: nowIso() } : best ? { value: best.value, source: best.source, confidence: best.confidence, seen_at: best.seen_at } : null
        audit(os ? 'inventory.correct_os' : 'inventory.clear_os', nameOf(a, a.kind), os)
        rematch = true
      }
    }
    for (const field of ['vendor', 'model'] as const) { // INV-66: a person's maker or model wins over every source; empty clears it
      const raw = b[field]
      if (raw === undefined) continue
      const v = typeof raw === 'string' ? raw.trim() : null
      if (v === null || v.length > 100 || /[<>\p{Cc}\p{Cf}]/u.test(v)) return fail(400, `bad_${field}`, 'The maker and the model are at most 100 characters and cannot contain < or >, control characters or invisible characters.')
      const had = obsOf(a).filter((o) => o.field === field && o.source === 'manual').sort((x, y) => -compareObs(x, y))[0]
      if (v ? had?.value !== v : !!had) {
        obsStore.update((m) => ({ ...m, [a.id]: obsOf(a).filter((o) => !(o.field === field && o.source === 'manual')) }))
        forgetKept(a.id, field)
        if (v) addObs(a, field, v, 'manual', 1)
        const best = markCurrent(obsOf(a)).find((o) => o.field === field && o.current)
        patch[field] = v ? { value: v, source: 'manual', confidence: 1, seen_at: nowIso() } : best ? { value: best.value, source: best.source, confidence: best.confidence, seen_at: best.seen_at } : null
        audit(v ? `inventory.set_${field}` : `inventory.clear_${field}`, nameOf(a, a.kind), v)
        rematch = true
      }
    }
    if (b.name !== undefined) { // the name in Vedette, as the backend checks it (trimmed, at most 64 characters, no < or >; empty clears it)
      const n = typeof b.name === 'string' ? b.name.trim() : null
      if (n === null || badUserName(n)) return fail(400, 'bad_name', 'The name is at most 64 characters and cannot contain < or >, control characters or invisible characters.')
      if (n !== (a.name ?? '')) {
        const before = nameOf(a, a.kind)
        patch.name = n || null
        audit('inventory.rename', nameOf({ ...a, name: patch.name }, a.kind), `${before} → ${nameOf({ ...a, name: patch.name }, a.kind)}`)
      }
    }
    if (b.regular_scan !== undefined) {
      if (!['follow', 'allow', 'never'].includes(b.regular_scan)) return fail(400, 'bad_regular_scan', 'Regular scans must be: follow type setting, allow or never.')
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], regular_scan: b.regular_scan } }))
      audit('inventory.set_regular_scan', nameOf(a, a.kind), b.regular_scan)
    }
    if (b.kind !== undefined) {
      if (!KINDS.includes(b.kind)) return fail(400, 'bad_kind', `Device type must be one of: ${KINDS.join(', ')}.`)
      if (b.kind !== a.kind) {
        addObs(a, 'kind', b.kind, 'manual', 1)
        forgetKept(a.id, 'kind')
        patch.kind = b.kind
        if (!metaStore.get()[a.id]?.fragile_manual) patch.fragile = policyFragile(b.kind)
        audit('inventory.set_kind', nameOf(a, a.kind), `${a.kind} → ${b.kind}`)
      }
    }
    if (b.fragile !== undefined) {
      if (typeof b.fragile !== 'boolean') return fail(400, 'bad_fragile', 'fragile must be true or false.')
      patch.fragile = b.fragile
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], fragile_manual: true } }))
      audit('inventory.set_fragile', nameOf(a, a.kind), String(b.fragile))
    }
    if (b.notes !== undefined) {
      if (typeof b.notes !== 'string' || b.notes.length > 2000) return fail(400, 'bad_notes', 'Notes are at most 2000 characters.')
      patch.notes = b.notes
      audit('inventory.set_notes', nameOf(a, a.kind))
    }
    assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, ...patch } : x)))
    if (rematch) { matchAssetToKev(a.id); rematchOs(a.id) }
    return HttpResponse.json({ ok: true, outcome: done(rematch) }) // only a change of the OS in use is matched again (a type alone is not)
  }),

  http.delete(`${API}/inventory/devices/:id`, ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself, so it cannot be deleted. It is always the first device in the list. Its packages come from the box.')
    const agent = new URL(request.url).searchParams.get('agent')
    if (agent !== null && agent !== 'keep' && agent !== 'stop') return fail(400, 'invalid', 'agent is keep or stop.')
    if (agent === 'stop') { const admin = guard('admin'); if (admin) return admin }
    const node = hasAgentNode(a) && isOn('agent-intake') // with the Agents module off there is no choice
    const stop = node && agent === 'stop'
    if (stop) removedNodes.update((l) => [...l, a.id])
    assetsStore.update((l) => l.filter((x) => x.id !== a.id))
    metaStore.update((m) => { const { [a.id]: _gone, ...rest } = m; return rest })
    obsStore.update((m) => { const { [a.id]: _gone, ...rest } = m; return rest })
    // A finding tied to a deleted device makes no sense: remove them together so no orphan finding remains.
    const orphaned = findingsStore.get().filter((f) => f.asset_id === a.id).length
    if (orphaned) findingsStore.update((l) => l.filter((f) => f.asset_id !== a.id))
    const said = stop ? '; its agent was stopped' : node ? '; its agent was left running and adds the device back on its next report' : ''
    audit('inventory.delete', nameOf(a, a.kind), (orphaned ? `${a.id}; removed ${orphaned} findings of the device` : a.id) + said)
    return new HttpResponse(null, { status: 204 })
  }),
  // S-INV-3
  http.post(`${API}/inventory/devices/:id/approve`, ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, approved: true } : x)))
    metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], suspicious: false, approved_at: m[a.id]?.approved_at ?? (a.approved ? undefined : nowIso()) } }))
    audit('inventory.approve', nameOf(a, a.kind), a.id)
    return HttpResponse.json({ ok: true })
  }),

  // INV-47: use the detected value of a field (drops the entered one), or keep the entered one against it.
  http.post(`${API}/inventory/devices/:id/differs/:field/use`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const detected = (await body<{ detected: string }>(request)).detected
    const field = detectedChoice(request, a, String(params.field), detected)
    if (field instanceof Response) return field
    const d = differsFor(a, field, detected)!
    const done = startOutcome([a.id], field !== 'hostname')
    obsStore.update((m) => ({ ...m, [a.id]: obsOf(a).filter((o) => !(o.field === field && o.source === 'manual')) }))
    forgetKept(a.id, field)
    const read = { value: d.detected, source: d.source, confidence: 0.9, seen_at: d.seen_at }
    assetsStore.update((l) => l.map((x) => (x.id !== a.id ? x : field === 'hostname' ? { ...x, hostname: d.detected } : field === 'kind' ? { ...x, kind: d.detected as AssetKind } : { ...x, [field]: read })))
    audit('inventory.use_detected', nameOf(a, a.kind), `${field}: ${d.entered} → ${d.detected}`)
    if (field !== 'hostname') rematchOs(a.id) // the OS, model, maker and type feed matching
    return HttpResponse.json({ ok: true, outcome: done() })
  }),

  http.post(`${API}/inventory/devices/:id/differs/:field/keep`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const detected = (await body<{ detected: string }>(request)).detected
    const field = detectedChoice(request, a, String(params.field), detected)
    if (field instanceof Response) return field
    keptStore.update((m) => ({ ...m, [a.id]: [...(m[a.id] ?? []), `${field}\u0000${detected}`] }))
    audit('inventory.keep_entered', nameOf(a, a.kind), `${field}: kept your value, not ${detected}`)
    return HttpResponse.json({ ok: true })
  }),

  // INV-73: hide the note of a person's version a newer reading replaced; a second hide writes nothing.
  http.post(`${API}/inventory/devices/:id/replaced/:rid/dismiss`, ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const rid = String(params.rid)
    const note = linesOf(a).find((l) => l.replaced?.id === rid)?.replaced ?? (replacedOsStore.get()[a.id]?.id === rid ? replacedOsStore.get()[a.id] : undefined)
    if (!note && !hiddenReplaced.get().includes(rid)) return fail(404, 'not_found', 'No such note on this device.')
    if (note) {
      hiddenReplaced.update((l) => [...l, rid])
      audit('inventory.replaced_note_dismissed', nameOf(a, a.kind), `${note.entered} → ${note.reads}`)
    }
    return HttpResponse.json({ ok: true })
  }),

  // INV-65: Not this. The suggestion read from one kind of text is dismissed for the device; nothing about the device changes.
  http.post(`${API}/inventory/devices/:id/suggestions/:kind/dismiss`, ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const kind = String(params.kind)
    if (!(suggestionsStore.get()[a.id] ?? []).some((x) => x.id === kind)) return fail(404, 'not_found', 'There is no such suggestion.')
    dismissedSuggestions.update((m) => ({ ...m, [a.id]: [...new Set([...(m[a.id] ?? []), kind])] }))
    audit('inventory.suggestion_dismissed', nameOf(a, a.kind), kind)
    return HttpResponse.json({ ok: true, outcome: startOutcome([a.id], false)() })
  }),
  ...(['not-this', 'not-this/undo'] as const).map((op) => http.post(`${API}/inventory/devices/:id/identity/:field/${op}`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const field = String(params.field) as keyof AppliedIdentity
    if (!['vendor', 'model', 'os', 'kind'].includes(field)) return fail(400, 'bad_field', 'The field is the maker, the model, the system or the type.')
    const b = await body<{ source: 'recog' | 'ai'; value_key: string }>(request)
    const [from, to] = op === 'not-this' ? [appliedStore, rejectedApplied] : [rejectedApplied, appliedStore]
    const v = from.get()[a.id]?.[field]
    if (v && v.value_key === b.value_key) {
      from.update((m) => { const { [field]: _gone, ...rest } = m[a.id] ?? {}; return { ...m, [a.id]: rest } })
      to.update((m) => ({ ...m, [a.id]: { ...(m[a.id] ?? {}), [field]: v } }))
      identityGatesStore.update((rows) => rows.map((g) => {
        if (g.source !== b.source || g.field !== field) return g
        const next = { ...g, rejected: Math.max(0, g.rejected + (op === 'not-this' ? 1 : -1)) }
        return { ...next, demoted: overBar(next), demoted_at: overBar(next) ? g.demoted_at ?? nowIso() : undefined }
      }))
      audit(op === 'not-this' ? 'inventory.identity_rejected' : 'inventory.identity_reject_undone', nameOf(a, a.kind), `${field} ${v.value}, from Recog`)
    }
    return HttpResponse.json({ ok: true, outcome: startOutcome([a.id], false)() })
  })),
  http.get(`${API}/inventory/recog`, () => HttpResponse.json(recogStore.get())),
  http.get(`${API}/inventory/identity/gates`, () => HttpResponse.json({ items: identityGatesStore.get() })),
  http.post(`${API}/inventory/identity/gates/:source/:field/reset`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const rows = identityGatesStore.get()
    const before = rows.find((g) => g.source === params.source && g.field === params.field)
    if (!before) return fail(404, 'not_found', 'There is no such source or field of an identity.')
    const after: IdentityGateRow = { ...before, applied: 0, rejected: 0, demoted: false, demoted_at: undefined }
    identityGatesStore.set(rows.map((g) => (g === before ? after : g)))
    audit('inventory.identity_gate_reset', '-', `${before.source} ${before.field}: ${before.rejected} of its last ${before.applied} values were rejected`)
    return HttpResponse.json(after)
  }),
  http.put(`${API}/inventory/recog`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ enabled: boolean }>(request)
    recogStore.set({ enabled: !!b.enabled })
    audit('inventory.suggestions_switch', '-', b.enabled ? 'on' : 'off')
    return HttpResponse.json(recogStore.get())
  }),

  // Ignore a device that needs no watching (a staff phone), or stop ignoring it (back to To review).
  http.post(`${API}/inventory/devices/:id/ignore`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const b = await body<{ ignored: boolean }>(request)
    if (typeof b.ignored !== 'boolean') return fail(400, 'invalid', 'ignored must be true or false.')
    if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: it cannot be ignored.')
    const done = startOutcome([a.id])
    if (!!metaStore.get()[a.id]?.ignored_at === b.ignored) return HttpResponse.json({ ok: true, outcome: done() })
    if (b.ignored) {
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], ignored_at: nowIso() } })) // sources and the unknown mark stay
      // Its open findings close with a readable reason; what a person settled keeps its status
      const note = `Closed by Vedette: the device was ignored by ${currentUser()?.email ?? 'admin@example.com'}.`
      const ts = nowIso()
      findingsStore.update((l) => l.map((f) => (f.asset_id === a.id && (f.status === 'suspected' || f.status === 'confirmed')
        ? { ...f, status: 'not_relevant' as const, resolved_by: 'system', resolved_at: ts, resolution_note: note, history: [...f.history, { ts, user: 'system', action: 'not_relevant', note }] } : f)))
      audit('inventory.ignore', nameOf(a, a.kind), a.id)
    } else {
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], ignored_at: undefined, approved_at: undefined } }))
      assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, approved: false } : x)))
      // only what Ignore closed reopens (a person's later decision has the person in resolved_by)
      const ts = nowIso()
      findingsStore.update((l) => l.map((f) => (f.asset_id === a.id && f.status === 'not_relevant' && f.resolved_by === 'system' && (f.resolution_note ?? '').startsWith('Closed by Vedette: the device was ignored')
        ? { ...f, status: 'suspected' as const, resolved_by: null, resolved_at: null, resolution_note: null, history: [...f.history, { ts, user: 'system', action: 'reopened', note: 'The device is watched again, so Vedette reopened this finding it had closed when the device was ignored.' }] } : f)))
      matchAssetToKev(a.id)
      audit('inventory.unignore', nameOf(a, a.kind), a.id)
    }
    return HttpResponse.json({ ok: true, outcome: done() })
  }),

  http.post(`${API}/inventory/devices/:id/suspicious`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const b = await body<{ suspicious: boolean }>(request)
    if (typeof b.suspicious !== 'boolean') return fail(400, 'bad_flag', 'suspicious must be true or false.')
    metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], suspicious: b.suspicious } }))
    audit(b.suspicious ? 'inventory.mark_suspicious' : 'inventory.unmark_suspicious', nameOf(a, a.kind), a.id)
    return HttpResponse.json({ ok: true })
  }),

  http.post(`${API}/inventory/devices/:id/software`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const v = validateAdd(request, { ...(await body<AddDeviceInput>(request)), ip: '' }, true)
    if (v.err) return fail(v.err.status, v.err.code, v.err.message)
    const dup = a.software.find((s) => s.product === v.entry!.product && s.vendor === v.entry!.vendor && (s.display === v.entry!.display || !v.version))
    if (dup) {
      return dup.source !== 'manual' && dup.version
        ? fail(409, 'duplicate_software', `${dup.display} ${dup.version} is already on this device, read by ${readBy(dup.source)}: its findings follow that version. To correct it, edit the version on that row.`)
        : fail(409, 'duplicate_software', `${v.entry!.display} is already on this device. To change the version, remove it and add it again.`)
    }
    const done = startOutcome([a.id])
    const sw: Software = { ...softwareOf(v.entry!, v.version), set_at: nowIso() }
    assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: [...x.software, sw] } : x)))
    matchAssetToKev(a.id)
    audit('inventory.add_software', `${nameOf(a, a.kind)}: ${sw.display}`)
    return HttpResponse.json({ kev_cves: v.entry!.kev_count, outcome: done() }, { status: 201 })
  }),

  // INV-41: a row a person declared changes in place; a row a sensor or agent reported is corrected (a manual row that replaces
  // it for matching, created once, then edited). version and/or pkg_version (the bare release or the line `apk info -e -v` prints).
  http.patch(`${API}/inventory/devices/:id/software/:sid`, async ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const b = await body<{ version?: string; pkg_version?: string; catalog_id?: string; vendor?: string; product?: string; not_installed?: boolean; platform?: { is?: string; not?: string[] } }>(request)
    if (b.platform !== undefined) return setPlatform(a, String(params.sid), b)
    if (b.not_installed === true) return notInstalled(a, String(params.sid), b)
    if (b.version === undefined && b.pkg_version === undefined) return fail(400, 'bad_edit', 'Nothing to change: give a version or a package release.')
    const version = typeof b.version === 'string' ? b.version.trim() : b.version === undefined ? undefined : null
    if (version === null || (version && !/^[A-Za-z0-9_.\-+() ]{1,40}$/.test(version))) return fail(400, 'bad_version', 'The version may only contain letters, digits, dots, hyphens and brackets, up to 40 characters. Example 7.2.5.')
    const pkg = typeof b.pkg_version === 'string' ? b.pkg_version.trim() : b.pkg_version === undefined ? undefined : null
    if (pkg === null || (pkg && !/^[A-Za-z0-9.:+~_-]{1,100}$/.test(pkg))) return fail(400, 'bad_pkg_version', 'The package release may only contain letters, digits and . : + ~ _ -, up to 100 characters, as the package manager prints it. Example 10.2_p1-r1.')
    const sw = a.software.find((s) => s.id === params.sid)
    if (!sw) return fail(404, 'not_found', 'No such software on this device.')
    const line = linesOf(a).find((l) => l.id === sw.id || a.software.find((c) => c.corrects === sw.id)?.id === l.id)
    if (pkg && line && !line.package_line && !PKG_RELEASE_RE.test(pkg)) {
      return fail(400, 'not_a_package', `${sw.display} on this device is not a distribution package, so it has no package release. Give its version as the vendor writes it instead.`)
    }
    if (version === '' && !pkg && sw.source !== 'manual' && sw.version) { // a version-less entry never hides what a source reads
      const day = new Date((sw as { seen_at?: string }).seen_at ?? nowIso()).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
      return fail(409, 'version_read', `${sw.display} ${sw.version} is read by ${readBy(sw.source)} on ${day}; Vedette uses what it reads. To change it, type the version the device really runs, or turn that source off for this device.`)
    }
    const cur = sw.source === 'manual' ? sw : a.software.find((c) => c.corrects === sw.id)
    if (cur && (version === undefined || (version || null) === cur.version) && (pkg === undefined || (pkg || null) === (cur.pkg_version ?? null))) {
      return HttpResponse.json({ ok: true, changed: false, outcome: startOutcome([a.id], false)() }) // nothing changes: nothing written, nothing matched again
    }
    const done = startOutcome([a.id])
    const next = (s: Software): Software => ({ ...s, not_installed: false, ...(version !== undefined ? { version: version || null } : {}), ...(pkg !== undefined ? { pkg_version: pkg || null } : {}) })
    if (sw.source === 'manual') {
      assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: x.software.map((s) => (s.id === sw.id ? { ...next(s), set_at: nowIso() } : s)) } : x)))
    } else {
      const have = a.software.find((c) => c.corrects === sw.id)
      const corr: Software = have ? { ...next(have), set_at: nowIso() } : { ...next(sw), id: newId('s'), source: 'manual', confidence: 1, corrects: sw.id, set_at: nowIso() }
      assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: have ? x.software.map((s) => (s.id === have.id ? corr : s)) : [...x.software, corr] } : x)))
    }
    matchAssetToKev(a.id)
    reopenNotInstalled(a.id) // a person now says what is installed (INV-41 (6))
    audit(sw.source === 'manual' && !sw.corrects ? 'inventory.set_software_version' : 'inventory.correct_software', `${nameOf(a, a.kind)}: ${sw.display}`,
      [version !== undefined ? `version ${version || 'none'}` : '', pkg !== undefined ? `package ${pkg || 'none'}` : ''].filter(Boolean).join(', '))
    return HttpResponse.json({ ok: true, changed: true, outcome: done() })
  }),

  http.delete(`${API}/inventory/devices/:id/software/:sid`, ({ params, request }) => {
    const denied = guard('operator'); if (denied) return denied
    const a = find(String(params.id))
    if (!a) return notFound(request)
    const sw = a.software.find((s) => s.id === params.sid)
    if (!sw) return fail(404, 'not_found', 'No such software on this device.')
    if (sw.source !== 'manual') return fail(400, 'not_manual', 'Only manually declared software can be removed. Software seen by a sensor or agent updates on the next scan.')
    const done = startOutcome([a.id])
    assetsStore.update((l) => l.map((x) => (x.id === a.id ? { ...x, software: x.software.filter((s) => s.id !== sw.id) } : x)))
    if (sw.corrects) { // clearing a correction (INV-41): the reported row matches again; findings closed for "Not installed" reopen
      matchAssetToKev(a.id)
      reopenNotInstalled(a.id)
      audit('inventory.clear_software_correction', `${nameOf(a, a.kind)}: ${sw.display}`, 'back to detected')
    } else audit('inventory.remove_software', `${nameOf(a, a.kind)}: ${sw.display}`)
    return HttpResponse.json({ outcome: done() })
  }),

  http.put(`${API}/inventory/notify-new`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<{ enabled: boolean }>(request)
    if (typeof b.enabled !== 'boolean') return fail(400, 'bad_flag', 'enabled must be true or false.')
    notifyStore.set({ enabled: b.enabled })
    audit('inventory.notify_new', b.enabled ? 'on' : 'off')
    return HttpResponse.json({ enabled: b.enabled })
  }),

  // ---- CSV ----
  http.get(`${API}/inventory/export.csv`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    const keep = deviceFilter(request.url)
    if (keep instanceof Response) return keep
    // name is the host name; name_in_vedette the name a person gave the device (#929): import reads both back
    // product and version: the product a person declared (the first line whose value is a person's), what an import adds again
    const head = ['name', 'ip', 'mac', 'kind', 'vendor', 'model', 'os', 'software', 'approved', 'fragile', 'origin', 'source', 'confidence', 'last_seen', 'name_in_vedette', 'risk', 'product', 'version', 'not_confirmed']
    const lines = allAssets().filter((a) => keep(toRow(a))).map((a) => {
      const s = summaryOf(a)
      const ap = appliedOf(a) // maker and model as the row shows them; the type stays the confirmed one (an import reads it back)
      const unconfirmed = (['vendor', 'model', 'os', 'kind'] as const).flatMap((f) => (ap?.[f] ? [`${f}: ${ap[f]!.value}`] : [])).join('; ')
      return [a.hostname ?? '', hasIp(a) ? a.ip : '', a.mac ?? '', a.kind, ap?.vendor?.value ?? a.vendor?.value, ap?.model?.value ?? a.model?.value, a.os?.value, a.software.map((x) => `${x.display}${x.version ? ` ${x.version}` : ''}`).join('; '), a.approved ? 'yes' : 'no', a.fragile ? 'yes' : 'no', a.origin, s?.source, s ? s.confidence.toFixed(2) : '', a.last_seen, a.name ?? '', csvRisk(toRow(a).risk), ...declaredOf(a), unconfirmed].map(csvCell).join(',')
    })
    audit('inventory.export', 'devices.csv', `${lines.length} rows`)
    return new HttpResponse(`﻿${[head.join(','), ...lines].join('\r\n')}\r\n`, { headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename=vedette-devices.csv' } })
  }),

  http.get(`${API}/inventory/import-template.csv`, () => {
    const denied = guard('viewer'); if (denied) return denied
    const text = 'name,ip,product,version,kind\r\nBranch firewall,192.168.30.1,FortiGate,7.2.5,firewall\r\nCompany website,,WordPress,6.5.2,web\r\n'
    return new HttpResponse(`﻿${text}`, { headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename=vedette-devices-template.csv' } })
  }),

  http.post(`${API}/inventory/import`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<{ filename: string; size: number; text: string; scan?: boolean }>(request)
    // scan=true includes every imported device with a local address: administrators only, nothing is imported otherwise
    if (b.scan === true && currentUser()?.role !== 'admin') return fail(403, 'forbidden', 'Only an administrator can turn on scanning for the imported devices.')
    if (typeof b.text !== 'string' || !b.text.trim()) return fail(400, 'empty_file', 'The file is empty. Download the template, fill in your devices and choose it again.')
    if (b.text.length > MAX_IMPORT_BYTES) return fail(400, 'too_large', `The file is too large (max ${MAX_IMPORT_BYTES / 1000} KB). Split it into smaller files.`)
    const csvText = b.text.replace(/^\uFEFF/, '')
    const delim = detectDelimiter(csvText)
    const { rows: table, problems } = parseCsv(csvText)
    const hi = table.findIndex((r) => r.some((c) => c.trim())) // skip the empty lines at the top of the file
    if (problems.has(hi)) return fail(400, 'bad_header', problems.get(hi)!)
    const isExport = EXPORT_ONLY.every((k) => (table[hi] ?? []).some((h) => fold(h) === k))
    const header = (table[hi] ?? []).map((h) => { const k = fold(h); return isExport && k === 'software' ? k : HEADER_ALIAS[k] ?? k })
    if (!header.includes('name') && !header.includes('name_in_vedette') && !header.includes('product')) return fail(400, 'bad_header', 'The first row must be column headers with at least a name or product column. Download the template to see the format.')
    const data = table.slice(hi + 1)
    if (!problems.size && !data.some((r) => r.some((c) => c.trim()))) return fail(400, 'no_rows', 'No device rows were found below the column headers. Add at least one row and choose the file again.')
    if (data.length > MAX_IMPORT_ROWS) return fail(400, 'too_many_rows', `At most ${MAX_IMPORT_ROWS} rows per import. This file has ${data.length} rows.`)
    const res: ImportResult = { created: 0, ids: [], included: 0, included_outside: 0, skipped: 0, errors: [], notes: [] }
    const ranges = loadSettings().lan_ranges
    const seenIps = new Set<string>()
    // as noIPKey in Go: a device without an IP is told apart by its host name, else the name a person gave it, else its product
    const seenNoIp = new Set<string>()
    let declaredCount = 0
    const noIp = new Set(allAssets().filter((a) => !hasIp(a)).flatMap((a) => a.hostname ? [`name:${a.hostname.toLowerCase()}`] : a.name ? [`user:${a.name.toLowerCase()}`] : a.software.map((x) => `product:${`${x.vendor}|${x.product}`.toLowerCase()}`)))
    data.forEach((cells, i) => {
      const line = hi + i + 2
      if (!problems.has(hi + 1 + i) && cells.every((c) => !c.trim())) return
      // Excel turns off formulas with a leading ' (see csvCell on export): drop it again on import.
      const err = (message: string) => { res.errors.push({ line, message }); res.skipped++ }
      if (problems.has(hi + 1 + i)) return err(problems.get(hi + 1 + i)!)
      const shape = rowShapeProblem(cells, header.length, delim)
      if (shape) return err(shape)
      const cell = (k: string) => (cells[header.indexOf(k)] ?? '').trim().replace(/^'(?=[=+\-@])/, '')
      const declared = isExport && header.includes('product') ? exportProducts(cell('product'), cell('version')) : null
      if (declared) {
        const room = Math.max(MAX_IMPORT_ROWS * 2 - declaredCount, 0)
        if (declared.also.length > room) { declared.also = declared.also.slice(0, room); declared.notes.push('Added with only some of its products: the file declares too many. Add the others on the device page.') }
        declaredCount += declared.also.length
        if (!declared.main && declared.notes.length && !cell('name') && !cell('name_in_vedette') && !cell('ip')) return err(declared.notes[0]!.replace('Added without', 'Not added:'))
      }
      const get = (k: string) => declared && k === 'product' ? declared.main : declared && k === 'version' ? declared.mainVersion : cell(k)
      const notes = declared?.notes ?? []
      // an export made before it had a product column: the product a person declared is only in the software column
      if (isExport && !header.includes('product') && get('origin') === 'manual' && get('software') !== '') notes.push('Added without its product: this export has no product column. Add the product on the device page.')
      const productText = get('product')
      const entry = productText ? findCatalog(productText) : undefined
      const systems = productText && !entry ? operatingSystemsOf(productText) : []
      if (systems.length) return err(`Product "${productText.slice(0, 40)}" could be ${systems.slice(0, -1).join(', ')} or ${systems.at(-1)}. Name the distribution, for example ${systems[0]}.`)
      if (productText && !entry) return err(`Product "${productText.slice(0, 40)}" not recognised. Use a name from the product list of "Add device", for example FortiGate, Synology, WordPress.`)
      const userName = get('name_in_vedette')
      if (badUserName(userName)) return err('The name is at most 64 characters and cannot contain < or >, control characters or invisible characters.')
      if (!productText && !get('name') && !userName && !(isExport && get('ip'))) {
        // as onlyMAC in Go: an import cannot add a device by its card alone; the network adds it again when it sees it
        if (isExport && get('mac')) return err('This device has only a MAC address (no IP, name or product), which an import cannot add. Vedette adds it again when the network sees it.')
        return err('This row has neither name nor product. At least one is needed.')
      }
      const kindText = get('kind')
      const kind = kindText ? parseKind(kindText) : undefined
      if (kindText && !kind) return err(`Type "${kindText.slice(0, 20)}" is not a device type. Use a type the device page lists, for example router, switch, server, laptop, printer, camera, ip_phone or unknown.`)
      const v = validateAdd(request, { catalog_id: entry?.id, version: get('version'), name: get('name'), ip: get('ip') }, false)
      if (v.err) return err(v.err.message)
      if (v.ip) { if (seenIps.has(v.ip)) return err(`IP ${v.ip} appears twice in the file.`); seenIps.add(v.ip) }
      else {
        // Importing a file that was just exported: a device without an IP must not be duplicated.
        const [key, what] = v.name ? [`name:${v.name.toLowerCase()}`, `named "${v.name.slice(0, 40)}"`] : userName ? [`user:${userName.toLowerCase()}`, `named "${userName.slice(0, 40)}"`]
          : entry ? [`product:${`${entry.vendor}|${entry.product}`.toLowerCase()}`, `with only "${entry.display.slice(0, 40)}"`] : ['', '']
        if (key && (noIp.has(key) || seenNoIp.has(key))) return err(`A device ${what} (no IP yet) is already in the list. Add an IP to this row if it is a different device.`)
        if (key) seenNoIp.add(key)
      }
      const made = createManual(entry ?? null, { version: v.version, name: v.name, ip: v.ip, kind, userName, also: declared?.also })
      res.ids.push(made.id)
      res.created++
      if (includeAdded(made, b.scan)) {
        res.included++
        if (!inList(made.ip, ranges)) res.included_outside++
      }
      for (const message of notes) res.notes.push({ line, message })
      const note = v.ip ? ipNote(v.ip, ranges, b.scan !== false) : ''
      if (note) res.notes.push({ line, message: note })
    })
    audit('inventory.import', b.filename ? String(b.filename).slice(0, 80) : 'csv', `${res.created} devices, ${res.errors.length} errors`)
    return HttpResponse.json(res)
  }),

  // ---- Scope and sensor (admin) ----
  http.get(`${API}/inventory/settings`, () => {
    const denied = guard('admin'); if (denied) return denied
    return HttpResponse.json({ ...loadSettings(), version: safetyVersion() })
  }),

  http.put(`${API}/inventory/settings`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<SettingsInput>(request)
    if (b.version && b.version !== safetyVersion()) return fail(409, 'safety_changed', SAFETY_CHANGED)
    const adjusted: { from: string; to: string }[] = []
    // "10.142.0.5/24" is reduced to "10.142.0.0/24" (the response says what was changed); an address without /prefix is rejected below, not guessed.
    const ranges = Array.isArray(b.lan_ranges) ? [...new Set(b.lan_ranges.map((x) => { const raw = String(x).trim(); const n = normalizeRange(raw); if (n.value !== raw) adjusted.push({ from: raw, to: n.value }); return n.value }))] : null
    if (!ranges) return fail(400, 'bad_ranges', 'The list of network ranges is missing.')
    if (ranges.length > 16) return fail(400, 'too_many_ranges', 'At most 16 network ranges.')
    for (const r of ranges) {
      if (IPV4_RE.test(r)) return fail(400, 'no_prefix', `"${r}" has no prefix length. Add it so Vedette scans the right size of network, for example ${r}/24 or ${r}/25.`)
      if (!CIDR_RE.test(r)) return fail(400, 'bad_cidr', `"${r.slice(0, 30)}" is not a valid network range. Enter something like 192.168.10.0/24.`)
      if (hasHostBits(r)) return fail(400, 'host_bits', `Range ${r} is not written correctly: the address part must be the first address of the range. Use ${cidrRange(r).network}.`)
      if (!isPrivateCidr(r)) return fail(400, 'public_range', `${r} is not an internal range (${LOCAL_RANGE_NAMES}). To scan public addresses, add them under External exposure after verifying ownership.`)
      const clash = overlapping(r, ranges)
      if (clash) return fail(400, 'overlap_range', `Range ${r} overlaps ${clash}. Keep the larger range and drop the smaller one.`)
    }
    const act = b.active
    if (!act || typeof act.enabled !== 'boolean') return fail(400, 'bad_active', 'Active scan settings are missing.')
    if (!Array.isArray(act.days) || act.days.some((d) => !Number.isInteger(d) || d < 1 || d > 7)) return fail(400, 'bad_days', 'Scan days must be Monday to Sunday.')
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(act.from) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(act.to)) return fail(400, 'bad_time', 'Time must look like 23:00.')
    if (act.from === act.to) return fail(400, 'bad_window', 'Start and end time cannot be the same.')
    if (!Number.isInteger(act.rate) || act.rate < 1 || act.rate > 1000) return fail(400, 'bad_rate', 'Scan rate is 1 to 1000 packets per second.')
    const excl = Array.isArray(act.exclusions) ? act.exclusions.map((x) => String(x).trim()) : []
    for (const x of excl) if ((!IPV4_RE.test(x) && !CIDR_RE.test(x)) || (CIDR_RE.test(x) && hasHostBits(x))) return fail(400, 'bad_exclusion', `Exclusion "${x.slice(0, 30)}" is not valid. Enter an IP (192.168.10.10) or a valid range (192.168.10.0/28).`)
    if (act.enabled && act.days.length === 0) return fail(400, 'no_days', 'Choose at least one day for the scan window, or turn active scanning off.')
    if (act.enabled && b.scope_confirmed !== true) return fail(400, 'scope_not_confirmed', 'Tick the confirmation that these network ranges belong to your company and you are allowed to scan them. Vedette only scans within the confirmed scope.')
    const kinds = Array.isArray(b.fragile_kinds) ? b.fragile_kinds : null
    if (!kinds || kinds.some((k) => !KINDS.includes(k))) return fail(400, 'bad_kinds', 'The list of fragile device types is not valid.')
    const regular = Array.isArray(b.regular_scan_kinds) ? b.regular_scan_kinds : []
    if (regular.some((k) => !KINDS.includes(k))) return fail(400, 'bad_kinds', 'The list of device types for regular scans is not valid.')
    const prev = loadSettings()
    const confirmedNow = b.scope_confirmed === true
    const next: StoredSettings = {
      lan_ranges: ranges, fragile_kinds: [...new Set(kinds)], regular_scan_kinds: [...new Set(regular)].filter((k) => kinds.includes(k)),
      active: { enabled: act.enabled, days: [...new Set(act.days)].sort(), from: act.from, to: act.to, rate: act.rate, exclusions: [...new Set(excl)] },
      scope_confirmed_at: confirmedNow ? (prev.scope_confirmed_at && sameSet(prev.lan_ranges, ranges) ? prev.scope_confirmed_at : nowIso()) : null,
      scope_confirmed_by: confirmedNow ? (prev.scope_confirmed_at && sameSet(prev.lan_ranges, ranges) ? prev.scope_confirmed_by : (currentUser()?.email ?? null)) : null,
    }
    settingsStore.set(next)
    applyFragilePolicy()
    audit('inventory.settings', 'scan scope', `${ranges.length} ranges, active scanning ${act.enabled ? 'on' : 'off'}`)
    return HttpResponse.json({ ...next, adjusted, version: safetyVersion() })
  }),

  http.get(`${API}/inventory/sensors`, () => {
    const denied = guard('admin'); if (denied) return denied
    if (installStore.get().kind === 'container') return HttpResponse.json({ sensors: containerSensors() })
    // SPAN and the listening port are owned by Settings → Box network; the sensor row only reflects them.
    const net = networkStore.get()
    const st = spanStatusOf(net)
    const spanOn = net.span.enabled && !!net.span.interface
    const mgmt = net.ifaces.find((i) => i.role === 'management')?.name ?? null
    return HttpResponse.json({ sensors: sensorsStore.get().map((s) => ({ ...s, interface: spanOn ? net.span.interface : mgmt, interfaces: net.ifaces.map((i) => i.name), span: spanOn, chosen: spanOn, span_status: { verdict: st.verdict, packets_per_s: st.packets_per_s, other_macs: st.other_macs }, capture_error: null, kernel_dropped: 0, ...sensorCounters(s.status === 'online') })) })
  }),

  // Only a container-only install chooses the card here; an appliance sets it in Settings → Box network.
  http.patch(`${API}/inventory/sensors/:id`, async ({ request, params }) => {
    const denied = guard('admin'); if (denied) return denied
    if (!sensorsStore.get().some((s) => s.id === params.id)) return fail(404, 'not_found', 'No such sensor. This box has one sensor, sn-local.')
    if (installStore.get().kind !== 'container') return fail(409, 'set_in_box_network', 'On this box the card the sensor listens on is chosen in Settings → Box network.')
    const b = await body<{ interface?: unknown; span?: unknown }>(request)
    if (typeof b.span !== 'boolean' || (b.interface !== null && (typeof b.interface !== 'string' || b.interface.length > 15))) return fail(400, 'invalid', 'Give interface (a card name or null) and span (true or false).')
    const c = containerSensorStore.get()
    const name = b.interface === '' ? null : b.interface as string | null
    if (name && !c.connected) return fail(400, 'bad_interface', 'The sensor has not reported its network cards in the last 90 seconds; check that it runs, wait for its next heartbeat (30 s) and try again.')
    if (name && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(name)) return fail(400, 'bad_interface', `"${name}" is not an interface name.`)
    if (name && VIRTUAL.test(name)) return fail(400, 'bad_interface', `"${name}" is not a network card (loopback, container, bridge or VPN link).`)
    const card = name ? c.cards.find((x) => x.name === name) : undefined
    if (b.span && !name) return fail(400, 'bad_interface', 'A SPAN port needs an interface.')
    if (name && !card) return fail(400, 'bad_interface', `"${name}" is not an interface of this box.`)
    if (b.span && card?.ipv4) return fail(400, 'bad_interface', `"${name}" has an IP address; a SPAN port has none.`)
    containerSensorStore.set({ ...c, chosen: name, span: b.span })
    audit('sensor.interface_set', String(params.id), `interface="${name ?? ''}" span=${b.span}`)
    return HttpResponse.json(containerSensors().find((s) => s.id === params.id))
  }),


  // ---- Agent (S-INV-4) ----
  http.get(`${API}/inventory/agents`, async () => {
    const denied = guard('admin'); if (denied) return denied
    const w = wazuhStore.get()
    return HttpResponse.json({ install: await installers(), tokens: tokensNow(), nodes: agentNodes(), server_url: serverUrl(), wazuh: w ? publicWazuh(w) : null })
  }),

  // Public (not secret): the script is served by the box; the SHA-256 shown in the UI is computed over exactly this content.
  // No script pinned to the placeholder address: it would pass its SHA-256 check and then fail on every server.
  http.get(`${API}/install/osquery.sh`, () => serverUrl().includes(NO_BOX_ADDRESS) ? noBoxAddress() : new HttpResponse(linuxInstallScript(serverUrl(), MOCK_CA), { headers: { 'Content-Type': 'text/x-shellscript; charset=utf-8' } })),
  http.get(`${API}/install/osquery.ps1`, () => serverUrl().includes(NO_BOX_ADDRESS) ? noBoxAddress() : new HttpResponse(windowsInstallScript(serverUrl(), MOCK_CA), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })),

  // The install script asks for status with a token in a header (never in the URL). The token allows only this and osquery enrolment.
  http.post(`${API}/intake/osquery/status`, async ({ request }) => {
    const m = /^Bearer (vdt_osquery_[a-z0-9]{32})$/.exec(request.headers.get('authorization') ?? '')
    const t = m ? tokensNow().find((x) => x.last4 === m[1]!.slice(-4)) : undefined
    if (!t) return fail(403, 'invalid_token', 'This enrollment token is not valid. Create a new one in Vedette.')
    if (expired(t)) return fail(403, 'token_expired', 'This enrollment token has expired. Create a new one in Vedette.')
    // The mock keeps no nodes: a named machine counts as enrolled when the token has any machine (the real box matches the name under the token).
    const b = await body<{ host_identifier?: string }>(request)
    const named = typeof b?.host_identifier === 'string' && b.host_identifier.trim().length > 0 && !/[\u0000-\u001f\u007f]/.test(b.host_identifier)
    return HttpResponse.json({ enrolled: t.last_received !== null, hosts: t.hosts, ...(named ? { host_last_seen: t.hosts > 0 ? new Date().toISOString() : null } : {}) })
  }),

  // osquery TLS remote API: machine to machine, no GUI calls these; the mock answers with the real shapes so the contract tests and OpenAPI cover them.
  // Credential failures are HTTP 200 + node_invalid (osquery does not handle HTTP errors). The mock keeps no nodes: a node key is "mock-node-" + token last4.
  http.post(`${API}/intake/osquery/enroll`, async ({ request }) => {
    const b = await body<{ enroll_secret?: string }>(request)
    const m = /^vdt_osquery_[a-z0-9]{32}$/.test(b.enroll_secret ?? '') ? (b.enroll_secret as string).slice(-4) : null
    const t = m ? agentsStore.get().find((x) => x.last4 === m) : undefined
    if (!t || expired(t)) return HttpResponse.json({ node_invalid: true })
    return HttpResponse.json({ node_key: `mock-node-${t.last4}`, node_invalid: false })
  }),
  http.post(`${API}/intake/osquery/config`, async ({ request }) => {
    const b = await body<{ node_key?: string }>(request)
    if (!/^mock-node-/.test(b.node_key ?? '')) return HttpResponse.json({ node_invalid: true })
    return HttpResponse.json({ ...JSON.parse(OSQUERY_SCHEDULE), node_invalid: false })
  }),
  http.post(`${API}/intake/osquery/log`, async ({ request }) => {
    const b = await body<{ node_key?: string }>(request)
    return HttpResponse.json({ node_invalid: !/^mock-node-/.test(b.node_key ?? '') })
  }),
  http.get(`${API}/intake/ca.pem`, () => new HttpResponse(`${MOCK_CA}\n`, { headers: { 'Content-Type': 'application/x-pem-file' } })),
  // The mock has no package files: only SHA256SUMS exists (with the pinned hashes); the five package names of the real box answer 404 here
  // (they are binaries of 20 to 30 MB).
  http.get(`${API}/install/osquery/:file`, ({ params }) => {
    if (params.file !== 'SHA256SUMS') return fail(404, 'not_found', 'The mock box ships no osquery package files.')
    return new HttpResponse(MOCK_PACKAGES.map((p) => `${p.sha256}  ${p.file}`).join('\n') + '\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Disposition': 'attachment; filename="SHA256SUMS"' } })
  }),

  http.post(`${API}/inventory/agents/tokens`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ name: string; kind?: string; expires_in_days?: number; device_id?: string }>(request)
    const name = String(b.name ?? '').trim()
    if (!LABEL_RE.test(name)) return fail(400, 'bad_name', 'Name the token so you remember which machines use it, up to 64 characters. Example "osquery on SRV-AD".')
    if (b.kind !== undefined && b.kind !== 'osquery') return fail(400, 'bad_kind', 'Only osquery uses a token. To use Wazuh, connect its API instead.')
    const days = b.expires_in_days === undefined ? 7 : Number(b.expires_in_days)
    if (!Number.isInteger(days) || days < 0 || days > 365) return fail(400, 'bad_expiry', 'Choose how long the token works: 1 to 365 days, or 0 for no expiry.')
    if (b.device_id !== undefined) {
      if (!allAssets().some((x) => x.id === b.device_id)) return fail(404, 'not_found', 'No such device.')
      if (b.device_id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: it reads its own packages and needs no agent.')
    }
    const secret = `vdt_osquery_${rand(32, 'abcdefghijkmnpqrstuvwxyz23456789')}`
    const token: AgentToken = { id: newId('tk'), name, kind: 'osquery', last4: secret.slice(-4), created_at: nowIso(), created_by: 'admin@example.test', last_received: null, hosts: 0, expires_at: days === 0 ? null : new Date(Date.now() + days * 864e5).toISOString(), device_id: b.device_id ?? null }
    agentsStore.update((l) => [...l, token])
    audit('inventory.agent_token_create', name, `osquery, ${days === 0 ? 'no expiry' : `expires in ${days} days`}`)
    return HttpResponse.json({ token, secret }, { status: 201 })
  }),

  http.delete(`${API}/inventory/agents/nodes/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const n = agentNodes().find((x) => x.id === params.id)
    if (!n) return fail(404, 'not_found', 'No such agent.')
    if (n.state === 'replaced') replacedNodes.update((l) => l.filter((r) => r.id !== n.id))
    else removedNodes.update((l) => [...l, n.id.replace(/^node-/, '')])
    audit('inventory.agent_node_remove', n.host)
    return new HttpResponse(null, { status: 204 })
  }),
  http.post(`${API}/inventory/agents/tokens/remove-unused`, () => {
    const denied = guard('admin'); if (denied) return denied
    const fresh = (x: AgentToken) => Date.now() - Date.parse(x.created_at) < 3_600_000
    const gone = new Set(tokensNow().filter((x) => x.hosts === 0 && !fresh(x)).map((x) => x.id))
    agentsStore.update((l) => l.filter((x) => !gone.has(x.id)))
    audit('inventory.agent_tokens_remove_unused', 'unused tokens', `${gone.size} removed`)
    return HttpResponse.json({ removed: gone.size })
  }),
  http.delete(`${API}/inventory/agents/tokens/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const t = agentsStore.get().find((x) => x.id === params.id)
    if (!t) return fail(404, 'not_found', 'No such token.')
    // the foreign key takes the token's machine records with it: each agent is refused on its next call; data received stays
    const nodes = agentNodes().filter((n) => n.token_id === t.id && n.state !== 'replaced').map((n) => n.id.replace(/^node-/, ''))
    removedNodes.update((l) => [...l, ...nodes])
    replacedNodes.update((l) => l.filter((r) => r.token_id !== t.id))
    agentsStore.update((l) => l.filter((x) => x.id !== t.id))
    audit('inventory.agent_token_revoke', t.name)
    return new HttpResponse(null, { status: 204 })
  }),

  // "I updated it: ask the agent now" (S-MIT-1, agent-intake INV-23): which agent reads the device, and the open ask (15 min, or until
  // the list comes; the mock has no agent, so the window alone ends it). A new ask within 10 minutes of the last one: 429.
  http.get(`${API}/inventory/agents/devices/:id/report`, ({ params }) => {
    const denied = guard('viewer'); if (denied) return denied
    const r = agentReport(String(params.id))
    return r ? HttpResponse.json(r) : fail(404, 'not_found', 'No such device.')
  }),
  http.post(`${API}/inventory/agents/devices/:id/report`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const id = String(params.id)
    const r = agentReport(id)
    if (!r) return fail(404, 'not_found', 'No such device.')
    if (r.off) return fail(409, 'agent_off', 'The agent is turned off for this device, so Vedette takes none of its data. Turn it on first.')
    if (r.agent !== 'osquery') return fail(409, 'cannot_ask', 'Vedette cannot ask this device\'s agent to report now: only an osquery agent enrolled with this box can be asked.')
    if (r.asked_at) return HttpResponse.json(r)
    const last = reportAsks.get(id)
    if (last !== undefined && Date.now() - last < REPORT_COOLDOWN_MS) {
      const wait = Math.ceil((REPORT_COOLDOWN_MS - (Date.now() - last)) / 1000)
      const mins = Math.ceil(wait / 60)
      return HttpResponse.json({ error: { code: 'rate_limited', message: `Vedette asked this agent less than 10 minutes ago and its list came. Ask again in ${mins} ${mins === 1 ? 'minute' : 'minutes'}.`, retry_after: wait } }, { status: 429, headers: { 'Retry-After': String(wait) } })
    }
    reportAsks.set(id, Date.now())
    audit('inventory.agent_report_now', id, 'osquery node')
    return HttpResponse.json(agentReport(id))
  }),

  // PREVIEW ONLY: the real build gets reports from agents. Here one report is simulated so the person can see the effect.
  http.post(`${API}/inventory/agents/tokens/:id/sample-data`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const t = agentsStore.get().find((x) => x.id === params.id)
    if (!t) return fail(404, 'not_found', 'No such token.')
    if (expired(t)) return fail(403, 'token_expired', 'This enrollment token has expired. Create a new one and run the install command again.')
    const before = new Map(agentNodes().filter((n) => n.state !== 'replaced').map((n) => [n.id.replace(/^node-/, ''), n]))
    const r = injectSample('osquery')
    if ('err' in r) return fail(409, 'no_devices', r.err)
    // the machines enroll with this token as the box sees it: a new record under the token; a machine that had a record under
    // another token keeps that one as replaced (same token: a repair, the same record)
    const moved = r.ids.flatMap((id) => { const n = before.get(id); return n && n.token_id !== t.id ? [{ id: `${n.id}-${n.token_id}`, asset: id, token_id: n.token_id, host: n.host, os: n.os, enrolled_at: n.enrolled_at, last_seen: nowIso() }] : [] })
    replacedNodes.update((l) => [...l.filter((x) => !moved.some((m) => m.id === x.id)), ...moved])
    nodeTokenStore.update((m) => ({ ...m, ...Object.fromEntries(r.ids.map((id) => [id, t.id])) }))
    nodeEnrolledStore.update((m) => ({ ...m, ...Object.fromEntries(moved.map((x) => [x.asset, nowIso()])) }))
    removedNodes.update((l) => l.filter((id) => !r.ids.includes(id)))
    agentsStore.update((l) => l.map((x) => (x.id === t.id ? { ...x, last_received: nowIso() } : x)))
    audit('inventory.agent_enroll', t.name, `sample data: ${r.devices} devices, ${r.software} software`)
    return HttpResponse.json({ devices: r.devices, software: r.software })
  }),

  http.post(`${API}/inventory/agents/wazuh/test`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<WazuhInput>(request)
    const bad = checkWazuhInput(b, wazuhStore.get())
    if (bad) return fail(bad.status, bad.code, bad.message)
    return HttpResponse.json({ ok: true as const, version: '4.9.2', agents: wazuhAgentCount() })
  }),

  http.put(`${API}/inventory/agents/wazuh`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<Partial<WazuhInput>>(request)
    const prev = wazuhStore.get()
    const bad = checkWazuhInput(b, prev)
    if (bad) return fail(bad.status, bad.code, bad.message)
    const password = b.password ? b.password : prev!.password
    const conn: StoredWazuh = {
      url: (b.url ?? '').trim().replace(/\/+$/, ''), username: (b.username ?? '').trim(), password, password_last4: password.slice(-4), interval_minutes: Number(b.interval_minutes),
      // the check just passed: 'never' until the first pull, else 'connected' (the next pull says more), as the backend does
      status: prev?.last_sync ? 'connected' : 'never', last_sync: prev?.last_sync ?? null, agents: prev?.agents ?? 0, packages: prev?.packages ?? 0, error: null,
    }
    wazuhStore.set(conn)
    audit('inventory.wazuh_connect', conn.url, `user ${conn.username}, every ${conn.interval_minutes} min`)
    return HttpResponse.json(publicWazuh(conn))
  }),

  http.delete(`${API}/inventory/agents/wazuh`, () => {
    const denied = guard('admin'); if (denied) return denied
    if (!wazuhStore.get()) return fail(404, 'not_found', 'Wazuh is not connected.')
    wazuhStore.set(null)
    audit('inventory.wazuh_disconnect', 'Wazuh')
    return new HttpResponse(null, { status: 204 })
  }),

  http.post(`${API}/inventory/agents/wazuh/sample-data`, () => {
    const denied = guard('admin'); if (denied) return denied
    const w = wazuhStore.get()
    if (!w) return fail(404, 'not_found', 'Connect Wazuh first.')
    const r = injectSample('wazuh')
    if ('err' in r) return fail(409, 'no_devices', r.err)
    wazuhStore.set({ ...w, status: 'connected', last_sync: nowIso(), agents: r.devices, packages: r.software * 40 + 120, error: null })
    audit('inventory.wazuh_sample_data', w.url, `${r.devices} devices, ${r.software} software`)
    return HttpResponse.json({ devices: r.devices, software: r.software })
  }),
  // ---- SNMP per device (S-INV-1): routes of sensor-active, 404 while it is off ----
  http.get(`${API}/inventory/snmp`, () => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    const devices = snmpStore.get().flatMap((s) => {
      const a = allAssets().find((x) => x.id === s.device_id)
      if (!a) return []
      const d = deviceSnmp(a)
      return [{ device_id: a.id, name: deviceName(a), ip: d.ip, read_from: s.read_from, version: s.version, username: s.username, port: s.port,
        state: d.state as Exclude<DeviceSnmp['state'], 'not_set_up'>, last_answer_at: s.last_answer_at, blocked: d.blocked }]
    }).sort((x, y) => x.name.localeCompare(y.name))
    return HttpResponse.json({ ready: true, message: null, devices, notices: snmpNotices.get() } satisfies SnmpResponse)
  }),

  http.post(`${API}/inventory/snmp/notices/dismiss`, () => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    snmpNotices.set([])
    return HttpResponse.json({ ok: true })
  }),

  http.get(`${API}/inventory/snmp/devices/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    const a = allAssets().find((x) => x.id === params.id)
    if (!a) return fail(404, 'not_found', 'There is no device with this id.')
    return HttpResponse.json(deviceSnmp(a))
  }),

  http.put(`${API}/inventory/snmp/devices/:id`, async ({ params, request }) => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    const a = allAssets().find((x) => x.id === params.id)
    if (!a) return fail(404, 'not_found', 'There is no device with this id.')
    if (a.id === BOX_ID) return fail(409, 'box_device', 'This is the Vedette box itself: it is never read with SNMP.')
    if (!hasIp(a)) return fail(409, 'no_ip', 'This device has no address yet: SNMP can be set up once a sensor has seen its address.')
    if (metaStore.get()[a.id]?.ignored_at) return fail(409, 'device_ignored', 'This device is ignored, so Vedette does not scan or read it. Stop ignoring it first.')
    const prev = snmpStore.get().find((x) => x.device_id === a.id) ?? null
    const b = await body<DeviceSnmpInput>(request)
    const v = checkSnmp(a, b, prev)
    if (v.err) return fail(v.err.status, v.err.code, v.err.message)
    const reset = !prev || prev.read_from !== v.value.read_from || prev.version !== v.value.version
    const s: StoredSnmp = { ...v.value, updated_at: nowIso(), last_checked_at: reset ? null : prev.last_checked_at, last_answer_at: reset ? null : prev.last_answer_at,
      last_reason: reset ? null : prev.last_reason, answer: reset ? null : prev.answer }
    snmpStore.update((l) => [...l.filter((x) => x.device_id !== a.id), s])
    // saving is the person's consent: the device's SNMP source is turned on
    if (metaStore.get()[a.id]?.snmp_source !== 'on') {
      metaStore.update((m) => ({ ...m, [a.id]: { ...m[a.id], snmp_source: 'on' } }))
      audit('inventory.set_source', deviceName(a) || a.ip, 'SNMP: on')
    }
    audit('inventory.snmp_set', deviceName(a) || a.ip, `${s.version}, read from ${s.read_from}, port ${s.port}${b.copy_from ? `, copied from ${b.copy_from}` : ''}`)
    return HttpResponse.json(deviceSnmp(a))
  }),

  http.delete(`${API}/inventory/snmp/devices/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    const s = snmpStore.get().find((x) => x.device_id === params.id)
    if (!s) return fail(404, 'not_found', 'This device has no SNMP set up.')
    snmpStore.update((l) => l.filter((x) => x.device_id !== s.device_id))
    audit('inventory.snmp_remove', String(params.id), `${s.version}, read from ${s.read_from}`)
    return new HttpResponse(null, { status: 204 })
  }),

  // Mock device: the community "public" or any v3 user gets an answer; any other community gets none (a device ignores a wrong one).
  http.post(`${API}/inventory/snmp/devices/:id/check`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    if (!isOn('sensor-active')) return snmpOff()
    const gate = snmpCheckGate(String(params.id))
    if ('error' in gate) return fail(gate.error.status, gate.error.code, gate.error.message)
    const { a, s, blocked } = gate
    const reason: SnmpReason = blocked ?? (s.version === 'v3' || s.community === 'public' ? 'ok' : 'no_answer')
    let answer: SnmpAnswer | null = null
    if (reason === 'ok') {
      answer = snmpAnswer(a)
      recordSnmp(a, answer)
    }
    if (!blocked) {
      const now = nowIso()
      snmpStore.update((l) => l.map((x) => (x.device_id === a.id ? { ...x, last_checked_at: now, last_reason: reason, ...(answer ? { last_answer_at: now, answer } : {}) } : x)))
    }
    audit('inventory.snmp_check', deviceName(a) || a.ip, `${s.read_from}: ${reason}`)
    const message = reason === 'ok' ? `${s.read_from} answered on UDP port ${s.port}. What it said is now on this device in the inventory, with source SNMP.` : (SNMP_MSG[reason]?.(s, a) ?? reason)
    return HttpResponse.json({ ok: reason === 'ok', reason, message, answer, snmp: deviceSnmp(allAssets().find((x) => x.id === a.id) ?? a) } satisfies SnmpCheckResult)
  }),
]

function sameSet(a: string[], b: string[]) { return a.length === b.length && a.every((x) => b.includes(x)) }

// Shared inside the mock layer: the scan module reads the network ranges and scope confirmation from here.
export { settingsStore as inventorySettingsStore }
