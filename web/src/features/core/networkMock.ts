// Mock API: box network and SPAN (S-CORE-8). The real box applies every change through `vedette-host` (root, fixed command list, local socket); the web app never runs a shell.
import { http, HttpResponse } from 'msw'
import { API, audit, body, fail, guard } from '@/mocks/http'
import { assetsStore } from '@/mocks/stores'
import { dataMode, peek } from '@/mocks/db'
import { boxAddress, CONFIRM_SECONDS, networkStore, SILENT_DEVICES, settlePending, spanStatusOf, type IfaceRole, type Management, type NetStore, type SpanConfig } from '@/mocks/network'
import { boxAddressProblem, filterProblem, normaliseBoxAddress, normaliseFilter, ntpProblem, staticProblem, type FilterType } from './networkRules'

const ROLES: IfaceRole[] = ['management', 'span', 'unused']

/** Honeypot addresses (the enabled Trap IPs), read across modules without seeding (same pattern as emailChannelReady). Unseeded sample data has the seeded ones. */
function decoyIps(): string[] {
  const list = peek<{ ip: string; enabled: boolean }[]>('hp_trap_ips')
  if (list) return list.filter((x) => x.enabled).map((x) => x.ip)
  return dataMode() === 'sample' ? ['192.168.10.240', '192.168.10.241', '192.168.10.242'] : []
}

/** How every link of the box starts (the box: its Box address and -listen port, 8443 on an appliance); null when it knows no address. */
const linkBase = () => { const a = boxAddress(); return a ? `https://${a}:8443` : null }

export function networkView() {
  const s = networkStore.get()
  const m = s.mgmt
  return {
    interfaces: s.ifaces.map(({ hears: _h, ...i }) => ({ ...i, address: i.role === 'management' && m.address && m.prefix ? `${m.address}/${m.prefix}` : null, span_block: i.role === 'management' ? 'The box reaches its network through it.' : null })),
    management: m, box_address: { address: s.box_address || null, default: m.address, previous: s.box_previous ?? [], link_base: linkBase(), self_signed: true }, span: s.span, span_status: spanStatusOf(s), span_os: s.span_os ? { owner: null, ...s.span_os } : null, update_notice: s.update_notice ?? false, ntp: s.ntp, default_ntp: 'pool.ntp.org', decoy_ips: decoyIps(),
    pending: s.pending ? { expires_at: s.pending.expires_at, previous_address: s.pending.previous.address, window_s: CONFIRM_SECONDS, reboot_at: s.pending.reboot_at ?? null } : null,
    unmanaged: s.unmanaged ?? null,
    managed: s.managed ? { ...s.managed, dns_fixed: s.managed.dns_fixed ?? false } : null,
    management_drift: s.management_drift ?? null,
  }
}
const ok = () => HttpResponse.json(networkView())
const guardRead = () => { const d = guard('viewer'); if (d) return d; if (settlePending()) audit('network.management_reverted', 'management interface', 'not confirmed in time'); return null }
/** A change of the management address goes through the host's netplan; a box whose network is set outside Vedette refuses it, naming where
 *  it is set. NTP is chrony's and the SPAN port a networkd file of the host's (net.span): both still save. */
function backendRefusal() {
  const u = networkStore.get().unmanaged
  if (!u) return null
  if (u.reason === 'left') return fail(409, 'net_backend_unsupported', "This machine carries /etc/vedette-leave-network, so Vedette keeps its network as it is: it does not change its management card, its DNS servers or Vedette's own network file. The time servers and the Box address are still set here.")
  const where = u.reason === 'foreign_netplan' && u.files.length ? `in ${u.files.join(', ')}`
    : u.reason === 'no_netplan' ? 'by the server\'s own network tools'
    : u.reason === 'ifupdown' ? 'by ifupdown (/etc/network/interfaces)'
    : u.reason === 'network_manager' ? 'by NetworkManager'
    : 'outside Vedette'
  return fail(409, 'net_backend_unsupported', `This box's network is set ${where}, not by Vedette, so Vedette shows it and does not change it. Change it there.`)
}
const lease = (m: Management) => (m.address ? m.address.replace(/\d+$/, '131') : '192.168.1.131')

type Body = { roles: Record<string, IfaceRole> }
type MgmtBody = { mode: 'dhcp' | 'static'; address: string; prefix: number; gateway: string; dns: string[]; confirm: boolean }

export const networkHandlers = [
  http.get(`${API}/core/network`, () => guardRead() ?? ok()),
  http.get(`${API}/core/network/span/status`, () => guardRead() ?? HttpResponse.json(spanStatusOf())),

  http.put(`${API}/core/network/interfaces`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    const roles = (await body<Body>(request)).roles
    if (!roles || typeof roles !== 'object' || s.ifaces.some((i) => !ROLES.includes(roles[i.name] as IfaceRole)) || Object.keys(roles).length !== s.ifaces.length) return fail(400, 'invalid_roles', 'Give a role (management, span or unused) for every interface.')
    const mgmt = s.ifaces.filter((i) => roles[i.name] === 'management')
    if (mgmt.length !== 1) return fail(409, 'management_count', `Exactly one interface must be the management interface; you set ${mgmt.length}. The management interface is the one you reach this page through.`)
    const cur = s.ifaces.find((i) => i.role === 'management')!
    if (mgmt[0]!.name !== cur.name) return fail(409, 'management_fixed', `${cur.name} is the management interface and you are using this page through it. It cannot be changed here; set the management address instead.`)
    const spans = s.ifaces.filter((i) => roles[i.name] === 'span')
    if (spans.length > 1) return fail(409, 'span_count', 'Only one interface can capture mirrored traffic. Set the others to unused.')
    const spanName = spans[0]?.name ?? null
    const next: NetStore = { ...s, ifaces: s.ifaces.map((i) => ({ ...i, role: roles[i.name]! })), span: { ...s.span, interface: spanName, enabled: spanName ? s.span.enabled : false } }
    networkStore.set(next)
    audit('network.interfaces', 'interface roles', s.ifaces.map((i) => `${i.name}=${roles[i.name]}`).join(', '))
    return ok()
  }),

  http.put(`${API}/core/network/management`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    { const refused = backendRefusal(); if (refused) return refused }
    if (s.pending) return fail(409, 'change_pending', 'A change is waiting for confirmation. Confirm it from the new address or cancel it first.')
    if (s.management_drift?.restorable) return fail(409, 'management_drifted', 'The network file Vedette keeps was changed outside Vedette. Restore it first, then change the settings.')
    const b = await body<MgmtBody>(request)
    let next: Management
    if (b.mode === 'dhcp') {
      if (b.address !== undefined || b.prefix !== undefined || b.gateway !== undefined || b.dns !== undefined) return fail(400, 'dhcp_no_static', 'With DHCP the address, gateway and DNS come from your DHCP server. Remove the static fields.')
      next = s.mgmt.mode === 'dhcp' ? s.mgmt : { mode: 'dhcp', address: lease(s.mgmt), prefix: s.mgmt.prefix ?? 24, gateway: s.mgmt.gateway, dns: s.mgmt.dns }
    } else if (b.mode === 'static') {
      const fixed = !!s.managed?.dns_fixed
      const problem = staticProblem(b, fixed)
      if (problem) return fail(400, problem.code, problem.message)
      if (fixed && b.dns?.length && b.dns.join() !== s.mgmt.dns.join()) return fail(412, 'dns_not_settable', 'On this box the file /etc/resolv.conf sets the DNS servers, so Vedette keeps them as they are. Leave the DNS servers as shown, or empty.')
      const ip = b.address!
      if (ip !== s.mgmt.address && (assetsStore.get().some((a) => a.ip === ip) || decoyIps().includes(ip))) return fail(409, 'ip_in_use', `${ip} is already used by a device in the inventory or by a decoy. Pick a free address.`)
      next = { mode: 'static', address: ip, prefix: Number(b.prefix), gateway: b.gateway!, dns: fixed ? s.mgmt.dns : b.dns! }
    } else return fail(400, 'invalid_mode', 'The mode must be dhcp or static.')
    const m = s.mgmt
    const moves = next.mode !== m.mode || next.address !== m.address || next.prefix !== m.prefix || next.gateway !== m.gateway
    if (!moves) { networkStore.set({ ...s, mgmt: next }); if (next.dns.join() !== m.dns.join()) audit('network.dns', 'management interface', next.dns.join(', ')); return ok() }
    if (b.confirm !== true) {
      // With DHCP the box does not know the new address until the server answers: new_ip is null and the page says where to look.
      const where = next.mode === 'static' ? `Open https://${next.address}:8443` : 'Find the new address your DHCP server gives the box, open it on port 8443'
      return HttpResponse.json({ error: { code: 'confirm_required', message: `This changes the address you use to reach the box. ${where} within ${CONFIRM_SECONDS / 60} minutes and confirm, or the box returns to the old settings. You will need to sign in again at the new address.`, new_ip: next.mode === 'static' ? next.address : null } }, { status: 409 })
    }
    // Before it takes the address the box asks the network whether anybody answers for it (ARP probe).
    if (next.mode === 'static' && next.address && SILENT_DEVICES.includes(next.address)) return fail(409, 'address_conflict', 'Another device already uses this address.')
    networkStore.set({ ...s, mgmt: next, pending: { previous: m, expires_at: new Date(Date.now() + CONFIRM_SECONDS * 1000).toISOString() } })
    audit('network.management', 'management interface', `${m.mode} ${m.address ?? '-'} -> ${next.mode} ${next.address}, waiting for confirmation`)
    return ok()
  }),

  http.post(`${API}/core/network/management/confirm`, () => {
    const denied = guard('admin'); if (denied) return denied
    const reverted = settlePending()
    const s = networkStore.get()
    if (!s.pending) return fail(409, 'nothing_pending', reverted ? 'The time to confirm ran out and the box went back to the old settings. Make the change again.' : 'No management change is waiting for confirmation.')
    networkStore.set({ ...s, pending: null })
    audit('network.management_confirmed', 'management interface', s.mgmt.address ?? 'dhcp')
    return ok()
  }),

  http.post(`${API}/core/network/management/revert`, () => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    if (!s.pending) return fail(409, 'nothing_pending', 'No management change is waiting for confirmation.')
    networkStore.set({ ...s, mgmt: s.pending.previous, pending: null })
    audit('network.management_reverted', 'management interface', 'cancelled by administrator')
    return ok()
  }),

  // The host writes its recorded file back; nothing is applied, so there is no window. The shas are the page's own view.
  // The recorded network files (managed.changed): Restore writes them back, Keep records the files as they are; both clear the change.
  http.post(`${API}/core/network/recorded/restore`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ expected?: string; found?: string }>(request)
    const s = networkStore.get()
    if (s.pending) return fail(409, 'change_pending', 'A change is waiting for confirmation. Confirm it from the new address or cancel it first.')
    const c = s.managed?.changed
    if (!s.managed || !c || c.expected !== b.expected) return fail(409, 'net_record_changed', 'The settings Vedette recorded for this box changed since you opened this page. Reload the page and look again.')
    if (c.found !== b.found) return fail(409, 'net_file_changed', 'The network files changed since you opened this page. Reload the page and look again.')
    if (!c.restorable) return fail(409, 'net_restore_runtime_differs', 'The box already runs the changed settings, so Vedette will not write the old ones back.')
    const keep = c.files.filter((f) => f.restore === 'keep')
    networkStore.set({ ...s, managed: { ...s.managed, changed: keep.length ? { ...c, files: keep, restorable: false, why: 'keep_only' } : null } })
    audit('network.files_restored', 'network files', c.files.map((f) => f.path).join(', '))
    return ok()
  }),
  http.post(`${API}/core/network/recorded/keep`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ found?: string }>(request)
    const s = networkStore.get()
    if (s.pending) return fail(409, 'change_pending', 'A change is waiting for confirmation. Confirm it from the new address or cancel it first.')
    const c = s.managed?.changed
    if (!s.managed || !c || c.found !== b.found) return fail(409, 'net_file_changed', 'The network files changed since you opened this page. Reload the page and look again.')
    networkStore.set({ ...s, managed: { ...s.managed, changed: null } })
    audit('network.files_kept', 'network files', c.files.map((f) => f.path).join(', '))
    return ok()
  }),
  http.post(`${API}/core/network/management/restore`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ expected_sha?: string; found_sha?: string }>(request)
    const s = networkStore.get()
    if (s.pending) return fail(409, 'change_pending', 'A change is waiting for confirmation. Confirm it from the new address or cancel it first.')
    const x = s.management_drift
    if (!x || x.expected_sha !== b.expected_sha) return fail(409, 'net_record_changed', 'The settings Vedette recorded for this box changed since you opened this page. Reload the page and look again.')
    if (x.found_sha !== (b.found_sha ?? '')) return fail(409, 'net_file_changed', 'The network file changed since you opened this page. Reload the page and look again.')
    if (!x.restorable) return fail(409, 'net_backend_unsupported', 'Another network file is present. Vedette will not write its file next to it.')
    networkStore.set({ ...s, management_drift: null })
    audit('network.management_restored', 'management interface', x.state)
    return ok()
  }),

  http.post(`${API}/core/network/span/reapply`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    const body = (await request.json().catch(() => null)) as { anyway?: boolean } | null
    if (!s.span.enabled || !s.span.interface) return fail(409, 'span_not_saved', 'SPAN capture is not saved on, so there is nothing to set up again.')
    if (body?.anyway && s.span_os?.reason !== 'role_vm' && s.span_os?.reason !== 'role_container') return fail(409, 'span_card_in_use', `${s.span.interface} cannot be used anyway: only a card that a virtual machine or a container network uses can.`)
    networkStore.set({ ...s, span_os: { status: 'ok', reason: null, card: s.span.interface, mac: null, since: new Date().toISOString(), owner: s.span_os?.owner ?? null, action: null } })
    audit('network.span_reapply', 'SPAN capture', body?.anyway ? `${s.span.interface} (anyway)` : s.span.interface)
    return ok()
  }),

  http.post(`${API}/core/network/span/release`, () => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    if (!s.unmanaged) return fail(409, 'span_network_managed', 'On this box the SPAN card is set together with the rest of the box\'s network, so there is nothing to stop managing here.')
    networkStore.set({ ...s, span_os: { status: 'released', reason: null, card: s.span.interface, mac: null, since: new Date().toISOString(), owner: null, action: 'manage_again' } })
    audit('network.span_released', 'SPAN capture', s.span.interface ?? '')
    return ok()
  }),

  http.post(`${API}/core/network/notice/dismiss`, () => {
    const denied = guard('admin'); if (denied) return denied
    networkStore.set({ ...networkStore.get(), update_notice: false })
    return ok()
  }),

  http.put(`${API}/core/network/span`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const s = networkStore.get()
    const b = await body<SpanConfig>(request)
    const x = b.extract
    const headers = typeof x?.headers === 'boolean' ? x.headers : s.span.extract.headers // left out by an older client: the stored value stays
    if (typeof b.enabled !== 'boolean' || !x || ((['dns', 'tls_sni', 'http_host', 'flows'] as const).some((k) => typeof x[k] !== 'boolean') || !['boolean', 'undefined'].includes(typeof x.headers)) || !Array.isArray(b.filters)) return fail(400, 'invalid_span', 'The SPAN settings are incomplete.')
    const iface = b.interface === null || b.interface === undefined ? null : s.ifaces.find((i) => i.name === b.interface)
    if (b.interface && !iface) return fail(400, 'bad_interface', `Network interface must be one of: ${s.ifaces.map((i) => i.name).join(', ')}.`)
    if (iface?.role === 'management') return fail(409, 'span_on_management', `${iface.name} is the management interface. SPAN needs its own port: it listens with no IP address, and mirrored packets would reach your management network.`)
    if (b.enabled && !iface) return fail(400, 'no_interface', 'Choose the port that receives the mirrored traffic before turning SPAN on.')
    if (b.enabled && !(x.dns || x.tls_sni || x.http_host || x.flows || headers)) return fail(400, 'nothing_selected', 'Choose at least one thing to read from the mirrored traffic, or turn SPAN off.')
    for (const f of b.filters) { const p = filterProblem(f?.type, f?.value); if (p) return fail(400, 'bad_filter', p) }
    const filters = b.filters.map((f) => ({ type: f.type as FilterType, value: normaliseFilter(f.type as FilterType, f.value) }))
    if (new Set(filters.map((f) => `${f.type}:${f.value}`)).size !== filters.length) return fail(400, 'bad_filter', 'A filter is listed twice.')
    if (filters.length > 50) return fail(400, 'bad_filter', 'At most 50 filters.')
    const cpu = b.cpu_percent, mem = b.memory_mb
    if (!Number.isInteger(cpu) || cpu! < 5 || cpu! > 50) return fail(400, 'bad_limit', 'The CPU cap must be a whole number from 5 to 50 percent.')
    if (!Number.isInteger(mem) || mem! < 128 || mem! > 2048) return fail(400, 'bad_limit', 'The memory cap must be a whole number from 128 to 2048 MB.')
    const name = iface?.name ?? null
    networkStore.set({ ...s, ifaces: s.ifaces.map((i) => (i.role === 'management' ? i : { ...i, role: i.name === name ? 'span' : 'unused' })), span: { enabled: b.enabled, interface: name, extract: { dns: x.dns, tls_sni: x.tls_sni, http_host: x.http_host, flows: x.flows, headers }, filters, cpu_percent: cpu!, memory_mb: mem! } })
    audit('network.span', 'SPAN capture', `${b.enabled ? `on, ${name}` : 'off'}, ${filters.length} filters`)
    return ok()
  }),

  http.put(`${API}/core/network/ntp`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ mode: 'default' | 'custom'; servers: string[] }>(request)
    if (b.mode === 'default') {
      if (b.servers && b.servers.length) return fail(400, 'default_no_servers', 'The default pool takes no server list. Choose "your own servers" to enter some.')
      networkStore.update((s) => ({ ...s, ntp: { mode: 'default', servers: [] } }))
    } else if (b.mode === 'custom') {
      const servers = (b.servers ?? []).map((x) => String(x).trim().toLowerCase())
      const p = ntpProblem(servers)
      if (p) return fail(400, 'bad_ntp', p)
      networkStore.update((s) => ({ ...s, ntp: { mode: 'custom', servers } }))
    } else return fail(400, 'invalid_mode', 'The mode must be default or custom.')
    audit('network.ntp', 'NTP servers', b.mode === 'default' ? 'default pool' : b.servers!.join(', '))
    return ok()
  }),

  // The host name or IPv4 address every link of the box carries; '' = the management address. The real box re-issues its certificate with it.
  // Review M1: the saved address a change replaces stays answering (previous) until "forget"; at most 8, the oldest goes.
  http.put(`${API}/core/network/box-address`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ address?: unknown }>(request)
    if (typeof b.address !== 'string') return fail(400, 'invalid', 'The field "address" is missing or has a value that is not allowed. Fix it and try again.') // the schema's answer, as the box gives it
    const address = normaliseBoxAddress(b.address)
    const p = boxAddressProblem(address)
    if (p) return fail(400, 'bad_box_address', p)
    networkStore.update((s) => {
      const old = s.box_address || ''
      let previous = [...(s.box_previous ?? [])]
      if (old && old !== address && !previous.includes(old)) previous.push(old)
      previous = previous.filter((x) => x !== address).slice(-8)
      return { ...s, box_address: address || null, box_previous: previous }
    })
    audit('network.box_address', 'box address', address || 'default (the management address)')
    return ok()
  }),

  http.post(`${API}/core/network/box-address/forget`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ address?: unknown }>(request)
    const address = typeof b.address === 'string' ? normaliseBoxAddress(b.address) : ''
    const s = networkStore.get()
    if (!(s.box_previous ?? []).includes(address)) return fail(404, 'not_found', 'The box does not answer to that earlier address.')
    networkStore.set({ ...s, box_previous: (s.box_previous ?? []).filter((x) => x !== address) })
    audit('network.box_address_forget', 'box address', address)
    return ok()
  }),
]
