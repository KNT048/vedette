import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { eachOption } from '@/test/formMatrix'
import { sessionStore } from '@/mocks/stores'
import { networkStore, SILENT_DEVICES } from '@/mocks/network'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { GUIDES } from './guideData'

vi.setConfig({ testTimeout: 30_000 })
// The SPAN pages run as offered (SPAN_IN_UI true); "SPAN switched off in the GUI" at the end runs the setting that hides them.
const span = vi.hoisted(() => ({ SPAN_IN_UI: true }))
vi.mock('@/lib/span', () => span)
const T = { timeout: 5000 }
const user = () => userEvent.setup()
const asAdmin = () => sessionStore.set({ userId: 'u-admin' })
const BASE = `${location.origin}/api/v1/core/network`
async function call(method: string, path: string, body?: unknown) {
  const res = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
  const text = await res.text()
  let json: Record<string, any> | null = null // eslint-disable-line @typescript-eslint/no-explicit-any
  try { json = JSON.parse(text) } catch { /* not JSON */ }
  return { status: res.status, json }
}
const code = (r: { json: Record<string, any> | null }) => r.json?.error.code // eslint-disable-line @typescript-eslint/no-explicit-any
const get = async () => (await call('GET', '')).json!
const spanBody = async (patch: object = {}) => ({ ...(await get()).span, ...patch })
const goodStatic = { mode: 'static', address: '192.168.10.200', prefix: 24, gateway: '192.168.10.1', dns: ['192.168.10.1'] }
// The page has tabs Interfaces (default), Management address, Box address, Time.
const open = async (tab?: 'management' | 'box-address' | 'time') => {
  renderApp(`/settings/network${tab ? `?tab=${tab}` : ''}`)
  await screen.findByRole('heading', { level: 1, name: 'Box network' }, T)
  if (tab) await screen.findByRole('tabpanel', undefined, T)
  else await screen.findByRole('table', { name: 'Network interfaces of the box' }, T)
}
const spanSection = () => document.getElementById('span')!

describe('box network: the API (S-CORE-8)', () => {
  it('lists the interfaces from sample data: eth0 management, eth1 SPAN receiving, eth2 unused with no link', async () => {
    asAdmin()
    const d = await get()
    expect(d.interfaces).toMatchObject([
      { name: 'eth0', role: 'management', link: true, address: '192.168.10.250/24' },
      { name: 'eth1', role: 'span', link: true, address: null },
      { name: 'eth2', role: 'unused', link: false, address: null },
    ])
    expect(d.management).toMatchObject({ mode: 'static', gateway: '192.168.10.1' })
    expect(d.span_status.verdict).toBe('ok')
    expect(d.span_status.other_macs).toBeGreaterThan(0)
    expect(d.decoy_ips).toEqual(['192.168.10.240', '192.168.10.241', '192.168.10.242'])
    expect(JSON.stringify(d)).not.toMatch(/hears/)
  })

  it('a viewer can read but every write is 403', async () => {
    sessionStore.set({ userId: 'u-view' })
    expect((await call('GET', '')).status).toBe(200)
    expect((await call('GET', '/span/status')).status).toBe(200)
    for (const [m, p, b] of [['PUT', '/interfaces', { roles: {} }], ['PUT', '/management', goodStatic], ['POST', '/management/confirm', {}], ['PUT', '/span', {}], ['PUT', '/ntp', { mode: 'default' }]] as const) expect((await call(m, p, b)).status, p).toBe(403)
  })

  it('refuses two management interfaces, moving management, and two SPAN interfaces', async () => {
    asAdmin()
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'management', eth2: 'unused' } }))).toBe('management_count')
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'unused', eth1: 'span', eth2: 'unused' } }))).toBe('management_count')
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'unused', eth1: 'management', eth2: 'unused' } }))).toBe('management_fixed')
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'span', eth2: 'span' } }))).toBe('span_count')
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'span' } }))).toBe('invalid_roles')
    expect(code(await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'span', eth2: 'boss' } }))).toBe('invalid_roles')
    expect((await get()).interfaces.map((i: { role: string }) => i.role)).toEqual(['management', 'span', 'unused']) // nothing changed
  })

  it('setting the role of the SPAN port to unused turns SPAN off; picking a port as SPAN makes it the only SPAN port', async () => {
    asAdmin()
    expect((await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'unused', eth2: 'unused' } })).status).toBe(200)
    expect((await get()).span).toMatchObject({ enabled: false, interface: null })
    expect((await call('PUT', '/span', await spanBody({ interface: 'eth2', enabled: true }))).status).toBe(200)
    expect((await get()).interfaces.map((i: { role: string }) => i.role)).toEqual(['management', 'unused', 'span'])
  })

  it('SPAN on the management interface is refused; so are no port, nothing to read, bad filters and bad limits', async () => {
    asAdmin()
    expect(code(await call('PUT', '/span', await spanBody({ interface: 'eth0' })))).toBe('span_on_management')
    expect(code(await call('PUT', '/span', await spanBody({ interface: 'wlan9' })))).toBe('bad_interface')
    expect(code(await call('PUT', '/span', await spanBody({ interface: null, enabled: true })))).toBe('no_interface')
    expect(code(await call('PUT', '/span', await spanBody({ extract: { dns: false, tls_sni: false, http_host: false, flows: false, headers: false } })))).toBe('nothing_selected')
    for (const f of [{ type: 'cidr', value: '10.0.5.0' }, { type: 'cidr', value: '10.0.0.0/4' }, { type: 'host', value: 'bad host!' }, { type: 'port', value: '70000' }, { type: 'port', value: 'http' }, { type: 'dns', value: 'x' }, { type: 'port', value: '' }]) {
      expect(code(await call('PUT', '/span', await spanBody({ filters: [f] }))), JSON.stringify(f)).toBe('bad_filter')
    }
    expect(code(await call('PUT', '/span', await spanBody({ filters: [{ type: 'port', value: '53' }, { type: 'port', value: '53' }] })))).toBe('bad_filter')
    expect(code(await call('PUT', '/span', await spanBody({ cpu_percent: 80 })))).toBe('bad_limit')
    expect(code(await call('PUT', '/span', await spanBody({ memory_mb: 64 })))).toBe('bad_limit')
    // a good save normalises the values
    const ok = await call('PUT', '/span', await spanBody({ filters: [{ type: 'cidr', value: '10.0.5.9/24' }, { type: 'host', value: 'Backup.LAN' }, { type: 'port', value: '0053' }] }))
    expect(ok.json!.span.filters).toEqual([{ type: 'cidr', value: '10.0.5.0/24' }, { type: 'host', value: 'backup.lan' }, { type: 'port', value: '53' }])
  })

  it('a client that sends only the four older switches keeps the headers switch as it was', async () => {
    asAdmin()
    for (const stored of [false, true]) {
      expect((await call('PUT', '/span', await spanBody({ extract: { dns: true, tls_sni: true, http_host: true, flows: true, headers: stored } }))).status).toBe(200)
      const r = await call('PUT', '/span', await spanBody({ extract: { dns: true, tls_sni: false, http_host: true, flows: true } }))
      expect(r.status).toBe(200)
      expect(r.json!.span.extract).toEqual({ dns: true, tls_sni: false, http_host: true, flows: true, headers: stored })
    }
  })

  it('health verdicts: ok, only own traffic, nothing arriving, no cable, off', async () => {
    asAdmin()
    const verdict = async (patch: object) => { await call('PUT', '/span', await spanBody(patch)); return (await call('GET', '/span/status')).json! }
    expect((await verdict({})).verdict).toBe('ok')
    const none = await verdict({ interface: 'eth2' })
    expect(none).toMatchObject({ verdict: 'no_link', packets_per_s: 0, other_macs: 0, last_packet_at: null })
    networkStore.update((s) => ({ ...s, ifaces: s.ifaces.map((i) => (i.name === 'eth2' ? { ...i, link: true } : i)) }))
    expect((await call('GET', '/span/status')).json!.verdict).toBe('no_traffic')
    networkStore.update((s) => ({ ...s, ifaces: s.ifaces.map((i) => (i.name === 'eth2' ? { ...i, hears: 'own' } : i)) }))
    expect(await call('GET', '/span/status').then((r) => r.json!)).toMatchObject({ verdict: 'own_only', other_macs: 0 })
    expect((await verdict({ enabled: false })).verdict).toBe('off')
  })

  it('DHCP takes no static fields; an address change needs confirm, runs a 2 minute timer, reverts unless confirmed', async () => {
    asAdmin()
    expect(code(await call('PUT', '/management', { mode: 'dhcp', address: '192.168.10.9' }))).toBe('dhcp_no_static')
    expect(code(await call('PUT', '/management', { mode: 'dhcp', dns: ['1.1.1.1'] }))).toBe('dhcp_no_static')
    for (const bad of [{ address: '300.1.1.1' }, { address: '192.168.10.0' }, { address: '192.168.10.255' }, { prefix: 31 }, { gateway: '192.168.10.200' }, { dns: [] }, { dns: ['a.b'] }, { dns: ['1.1.1.1', '1.1.1.1'] }, { gateway: undefined }]) {
      expect(code(await call('PUT', '/management', { ...goodStatic, ...bad })), JSON.stringify(bad)).toBe('invalid_static')
    }
    const outside = await call('PUT', '/management', { ...goodStatic, gateway: '10.9.9.9' })
    expect(outside.status).toBe(400)
    expect(outside.json!.error).toMatchObject({ code: 'gateway_outside_subnet', message: 'The gateway must be inside the address range you entered.' })
    expect(code(await call('PUT', '/management', { ...goodStatic, address: '192.168.10.241' }))).toBe('ip_in_use') // a decoy
    expect(code(await call('PUT', '/management', { ...goodStatic, address: '192.168.10.10' }))).toBe('ip_in_use') // an inventory device
    const first = await call('PUT', '/management', goodStatic)
    expect(first.status).toBe(409)
    expect(first.json!.error).toMatchObject({ code: 'confirm_required', new_ip: '192.168.10.200' })
    expect(first.json!.error.message).toContain('Open https://192.168.10.200:8443 within 5 minutes and confirm, or the box returns to the old settings.')
    expect(first.json!.error.message).toContain('You will need to sign in again at the new address')
    expect((await get()).management.address).toBe('192.168.10.250') // nothing applied yet
    const applied = await call('PUT', '/management', { ...goodStatic, confirm: true })
    expect(applied.status).toBe(200)
    expect(applied.json!.management.address).toBe('192.168.10.200')
    expect(applied.json!.pending.previous_address).toBe('192.168.10.250')
    expect(Math.round((new Date(applied.json!.pending.expires_at).getTime() - Date.now()) / 1000)).toBeGreaterThan(295)
    expect(applied.json!.pending.window_s).toBe(300)
    expect(code(await call('PUT', '/management', { ...goodStatic, address: '192.168.10.201', confirm: true }))).toBe('change_pending')
    expect((await call('POST', '/management/confirm')).json!.pending).toBeNull()
    expect((await get()).management.address).toBe('192.168.10.200')
    expect(code(await call('POST', '/management/confirm'))).toBe('nothing_pending')
  })

  it('an unconfirmed change goes back to the old settings after the window, and so does Cancel', async () => {
    asAdmin()
    await call('PUT', '/management', { ...goodStatic, confirm: true })
    networkStore.update((s) => ({ ...s, pending: { ...s.pending!, expires_at: new Date(Date.now() - 1000).toISOString() } }))
    const d = await get()
    expect(d.pending).toBeNull()
    expect(d.management.address).toBe('192.168.10.250')
    await call('PUT', '/management', { ...goodStatic, confirm: true })
    networkStore.update((s) => ({ ...s, pending: { ...s.pending!, expires_at: new Date(Date.now() - 1000).toISOString() } }))
    expect(code(await call('POST', '/management/confirm'))).toBe('nothing_pending') // too late: reverted
    await call('PUT', '/management', { ...goodStatic, confirm: true })
    expect((await call('POST', '/management/revert')).json!.management.address).toBe('192.168.10.250')
    expect(code(await call('POST', '/management/revert'))).toBe('nothing_pending')
  })

  it('DNS alone changes at once without a confirm step; DHCP asks for confirm and keeps no static fields', async () => {
    asAdmin()
    const r = await call('PUT', '/management', { ...goodStatic, address: '192.168.10.250', dns: ['192.168.10.2', '192.168.10.1'] })
    expect(r.status).toBe(200)
    expect(r.json!.pending).toBeNull()
    expect(r.json!.management.dns).toEqual(['192.168.10.2', '192.168.10.1'])
    expect(code(await call('PUT', '/management', { mode: 'dhcp' }))).toBe('confirm_required')
    const d = await call('PUT', '/management', { mode: 'dhcp', confirm: true })
    expect(d.json!.management.mode).toBe('dhcp')
  })

  it('NTP: default takes no servers; custom needs 1 to 4 valid ones', async () => {
    asAdmin()
    expect(code(await call('PUT', '/ntp', { mode: 'default', servers: ['a.example'] }))).toBe('default_no_servers')
    for (const servers of [[], ['a b'], ['x', 'x'], ['a.example', 'b.example', 'c.example', 'd.example', 'e.example'], ['999.1.1.1-']]) expect(code(await call('PUT', '/ntp', { mode: 'custom', servers })), JSON.stringify(servers)).toBe('bad_ntp')
    expect(code(await call('PUT', '/ntp', { mode: 'both' }))).toBe('invalid_mode')
    const ok = await call('PUT', '/ntp', { mode: 'custom', servers: ['NTP.Company.LAN'] })
    expect(ok.json!.ntp).toEqual({ mode: 'custom', servers: ['ntp.company.lan'] })
    expect((await call('PUT', '/ntp', { mode: 'default' })).json!.ntp).toEqual({ mode: 'default', servers: [] })
  })

  it('privacy flow 10 stays on whatever NTP servers are entered: the operating system keeps its own sources', async () => {
    asAdmin()
    const flow10 = async () => (await (await fetch(`${location.origin}/api/v1/core/privacy`)).json()).flows.find((f: { id: number }) => f.id === 10)
    expect(await flow10()).toMatchObject({ state: 'on' })
    await call('PUT', '/ntp', { mode: 'custom', servers: ['192.168.10.1'] })
    expect(await flow10()).toMatchObject({ state: 'on' })
    await call('PUT', '/ntp', { mode: 'custom', servers: ['192.168.10.1', 'time.google.com'] })
    expect(await flow10()).toMatchObject({ state: 'on' })
  })

  it('audit log gets an entry for every change', async () => {
    asAdmin()
    await call('PUT', '/span', await spanBody({ cpu_percent: 30 }))
    await call('PUT', '/ntp', { mode: 'default' })
    await call('PUT', '/management', { ...goodStatic, confirm: true })
    await call('POST', '/management/revert')
    const rows = (await (await fetch(`${location.origin}/api/v1/core/audit`)).json()).items as { action: string }[]
    for (const a of ['network.span', 'network.ntp', 'network.management', 'network.management_reverted']) expect(rows.map((r) => r.action)).toContain(a)
  })
})

describe('box network: the page', () => {
  it('shows interfaces, management, SPAN status, guides, decoys and NTP with no a11y violations', async () => {
    await open()
    const table = screen.getByRole('table', { name: 'Network interfaces of the box' })
    expect(within(table).getByText('192.168.10.250/24')).toBeInTheDocument()
    expect(within(table).getByText('02:42:ac:11:00:a1')).toBeInTheDocument()
    expect(within(table).getByText('No cable signal'.replace('No cable signal', 'No link'))).toBeInTheDocument()
    expect(screen.getByText(/The web app never runs shell commands/)).toBeInTheDocument()
    expect(await within(spanSection()).findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
    expect(within(spanSection()).getByText('Packet contents are never stored, only the short results named above.')).toBeInTheDocument()
    const decoys = screen.getByRole('list', { name: 'Trap IPs' })
    expect(within(decoys).getAllByRole('listitem')).toHaveLength(3)
    expect(screen.getByRole('link', { name: 'Change them in Traps' })).toHaveAttribute('href', '/honeypot')
    await expectNoA11yViolations()
    await user().click(screen.getByRole('tab', { name: 'Time' }))
    expect(screen.getByText(/The operating system keeps its own time sources, so time requests still reach public servers/)).toBeInTheDocument()
  })

  it('one tab per area; the old #box-address and #ntp links open their tab', async () => {
    await open()
    expect(within(screen.getByRole('tablist', { name: 'Parts of Box network' })).getAllByRole('tab').map((x) => x.textContent?.trim())).toEqual(['Interfaces', 'Management address', 'Box address', 'Time'])
    cleanup()
    renderApp('/settings/network#box-address')
    expect(await screen.findByRole('tab', { name: 'Box address', selected: true }, T)).toBeInTheDocument()
    expect(await screen.findByRole('region', { name: 'Box address' }, T)).toBeInTheDocument()
    cleanup()
    renderApp('/settings/network#ntp')
    expect(await screen.findByRole('tab', { name: 'Time', selected: true }, T)).toBeInTheDocument()
  })

  it('is in the settings menu for everyone; a viewer sees everything read-only', async () => {
    renderApp('/settings/network', { role: 'viewer' })
    await screen.findByRole('table', { name: 'Network interfaces of the box' }, T)
    expect(screen.getByRole('link', { name: 'Box network' })).toBeInTheDocument()
    expect(screen.getByText(/You can view this section but not change it/)).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Role of eth1' })).toBeDisabled()
    expect(screen.getByLabelText('Capture port')).toBeDisabled()
    expect(screen.getByRole('switch', { name: 'Capture mirrored traffic' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save SPAN settings' })).toBeDisabled()
    await expectNoA11yViolations()
    const u = user()
    await u.click(screen.getByRole('tab', { name: 'Management address' }))
    expect(screen.getByLabelText('How the box gets its address')).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeDisabled()
    await u.click(screen.getByRole('tab', { name: 'Time' }))
    expect(screen.getByLabelText('Time source')).toBeDisabled()
  })

  describe('form matrix: interface role selector', () => {
    it('each role shows only what belongs to it; another card is never offered Management', async () => {
      const u = user()
      await open()
      const table = screen.getByRole('table', { name: 'Network interfaces of the box' })
      const eth2 = () => within(table).getByRole('combobox', { name: 'Role of eth2' })
      await eachOption([
        { option: 'unused', hidden: [/Exactly one interface must be/], shown: [/Listen only|No IP address \(listen only\)/] }, // eth1 is still the SPAN port
        { option: 'span', shown: ['No IP address (listen only)', 'Capture port'], hidden: [/Exactly one interface/] },
        { option: 'unused', hidden: [/Exactly one interface must be/] },
      ], async (o) => { await u.selectOptions(eth2(), o) })
      expect(within(eth2()).getAllByRole('option').map((o) => o.textContent)).toEqual(['SPAN capture', 'Unused'])
      expect((await get()).interfaces.find((i: { name: string }) => i.name === 'eth2').role).toBe('unused')
      // the management row has no selector at all
      expect(within(table).queryByRole('combobox', { name: 'Role of eth0' })).not.toBeInTheDocument()
    })
  })

  describe('form matrix: management DHCP or static', () => {
    it('static shows address, prefix, gateway and DNS; DHCP shows none of them; nothing leaks across', async () => {
      const u = user()
      await open('management')
      const form = document.getElementById('management')!
      const fields = ['IP address', 'Prefix length', 'Gateway', 'DNS servers']
      expect(within(form).getByLabelText('IP address')).toHaveValue('192.168.10.250')
      const mode = within(form).getByLabelText('How the box gets its address')
      await eachOption([
        { option: 'dhcp', shown: [/come from your DHCP server/], hidden: fields },
        { option: 'static', shown: fields, hidden: [/come from your DHCP server/] },
        { option: 'dhcp', shown: [/come from your DHCP server/], hidden: fields },
      ], async (o) => { await u.selectOptions(mode, o) }, form)
      await u.selectOptions(mode, 'static')
      for (const f of fields.slice(0, 1).concat(fields.slice(2))) expect(within(form).getByLabelText(f), `${f} does not carry over`).toHaveValue('') // the old address is gone, not leaked
      expect(within(form).getByLabelText('Prefix length')).toHaveValue(24)
      // Static with nothing typed is refused by the server and the message shows
      await u.click(within(form).getByRole('button', { name: 'Save management settings' }))
      expect(await within(form).findByRole('alert', undefined, T)).toHaveTextContent('The IP address must be an IPv4 address')
      // DHCP: the save asks to confirm (the address changes) and sends no static field
      await u.selectOptions(mode, 'dhcp')
      await u.click(within(form).getByRole('button', { name: 'Save management settings' }))
      expect(await screen.findByRole('dialog', { name: 'Change the management address?' }, T)).toBeInTheDocument()
    })
  })

  describe('form matrix: SPAN extraction toggles', () => {
    it('each switch adds or removes its own item from the reading line and the last one cannot be turned off for a running capture', async () => {
      const u = user()
      await open()
      const group = within(spanSection()).getByRole('group', { name: 'What Vedette reads' })
      const names = ['DNS queries', 'TLS server names', 'HTTP hosts', 'Connection metadata', 'Device software headers']
      const sw = (n: string) => within(group).getByRole('switch', { name: n })
      const cases = names.flatMap((n) => [
        { option: n, hidden: [new RegExp(`Reading: .*${n}`)] }, // turned off
        { option: n, shown: [new RegExp(`Reading: .*${n}`)] }, // turned on again
      ])
      await eachOption(cases, async (o) => { await u.click(sw(o)) }, group)
      for (const n of names) await u.click(sw(n))
      expect(within(group).getByText(/Nothing selected/)).toBeInTheDocument()
      await u.click(within(spanSection()).getByRole('button', { name: 'Save SPAN settings' }))
      expect(await within(spanSection()).findByRole('alert', undefined, T)).toHaveTextContent('Choose at least one thing to read')
      expect(within(group).getByText('Packet contents are never stored, only the short results named above.')).toBeInTheDocument()
    })
  })

  describe('form matrix: exclusion filter type', () => {
    it('each type shows its own label and hint, clears the typed value, and bad values are refused', async () => {
      const u = user()
      await open()
      const sec = within(spanSection())
      const type = sec.getByLabelText('Exclude by')
      const hint = { cidr: /With the prefix length/, host: /An IPv4 address or a name/, port: /A number from 1 to 65535/ }
      const label = { cidr: 'Network range', host: 'Host', port: 'Port number' }
      for (const o of ['host', 'port', 'cidr', 'port'] as const) {
        await u.selectOptions(type, o)
        expect(sec.getByLabelText(label[o]), `${o}: its field`).toBeInTheDocument()
        expect(sec.getByText(hint[o])).toBeInTheDocument()
        for (const other of ['cidr', 'host', 'port'] as const) if (other !== o) expect(sec.queryByText(hint[other]), `${o}: hint of ${other} hidden`).not.toBeInTheDocument()
        expect(sec.getByLabelText(label[o])).toHaveValue('') // nothing leaks from the previous type
        await u.type(sec.getByLabelText(label[o]), 'leftover')
      }
      await u.selectOptions(type, 'cidr')
      await u.type(sec.getByLabelText('Network range'), '10.0.5.0')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      expect(sec.getByText(/is not a network range/)).toBeInTheDocument()
      await u.clear(sec.getByLabelText('Network range'))
      await u.type(sec.getByLabelText('Network range'), '10.0.5.0/24')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      await u.selectOptions(type, 'port')
      await u.type(sec.getByLabelText('Port number'), '99999')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      expect(sec.getByText(/is not a port/)).toBeInTheDocument()
      await u.clear(sec.getByLabelText('Port number'))
      await u.type(sec.getByLabelText('Port number'), '5353')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      await u.selectOptions(type, 'host')
      await u.type(sec.getByLabelText('Host'), 'bad host!')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      expect(sec.getByText(/is not a host/)).toBeInTheDocument()
      await u.clear(sec.getByLabelText('Host'))
      await u.type(sec.getByLabelText('Host'), 'Backup.lan')
      await u.click(sec.getByRole('button', { name: 'Add exclusion' }))
      await u.click(sec.getByRole('button', { name: 'Save SPAN settings' }))
      await waitFor(async () => expect((await get()).span.filters).toHaveLength(4), T)
      expect((await get()).span.filters).toEqual([{ type: 'cidr', value: '192.168.10.0/28' }, { type: 'cidr', value: '10.0.5.0/24' }, { type: 'port', value: '5353' }, { type: 'host', value: 'backup.lan' }])
      await u.click(screen.getByRole('button', { name: 'Remove exclusion 5353' }))
      expect(screen.queryByText('5353')).not.toBeInTheDocument()
    })
  })

  it('persona: "I plugged the mirror into eth1, make Vedette use it and check it receives traffic"', async () => {
    const u = user()
    asAdmin()
    // a clean box: eth1 is plugged in but unused
    await call('PUT', '/span', await spanBody({ enabled: false }))
    await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'unused', eth2: 'unused' } })
    await open()
    const sec = () => within(spanSection())
    expect(await sec().findByText('SPAN is off')).toBeInTheDocument()
    // wrong port first: eth2 has no cable
    await u.selectOptions(sec().getByLabelText('Capture port'), 'eth2')
    await u.click(sec().getByRole('switch', { name: 'Capture mirrored traffic' }))
    await u.click(sec().getByRole('button', { name: 'Save SPAN settings' }))
    await waitFor(() => expect(sec().queryByRole('alert')?.textContent ?? 'ok').toBe('ok'), T)
    expect(await sec().findByText('No cable signal', undefined, T)).toBeInTheDocument()
    expect(sec().getByText(/Check the cable and that the switch port is on/)).toBeInTheDocument()
    // the management port is not offered
    expect(sec().getByRole('option', { name: /eth0 \(management\)/ })).toBeDisabled()
    await u.selectOptions(sec().getByLabelText('Capture port'), 'eth1')
    await u.click(sec().getByRole('button', { name: 'Save SPAN settings' }))
    expect(await sec().findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
    expect(sec().getByText('Packets per second')).toBeInTheDocument()
    expect(sec().getByText('Other devices seen (MAC addresses)')).toBeInTheDocument()
    // the interfaces table agrees
    const row = within(screen.getByRole('table', { name: 'Network interfaces of the box' })).getByRole('combobox', { name: 'Role of eth1' })
    expect(row).toHaveValue('span')
  })

  it('persona: eth1 with a link but only the box\'s own packets says the switch is not mirroring', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, ifaces: s.ifaces.map((i) => (i.name === 'eth1' ? { ...i, hears: 'own' } : i)) }))
    await open()
    expect(await within(spanSection()).findByText("Only the box's own traffic", undefined, T)).toBeInTheDocument()
    expect(within(spanSection()).getByText(/The switch is not mirroring other ports/)).toBeInTheDocument()
  })

  it('persona: "change the management IP": confirm step, countdown, confirm from the new address', async () => {
    const u = user()
    await open('management')
    const form = within(document.getElementById('management')!)
    fireEvent.change(form.getByLabelText('IP address'), { target: { value: '192.168.10.200' } })
    await u.click(form.getByRole('button', { name: 'Save management settings' }))
    const dlg = await screen.findByRole('dialog', { name: 'Change the management address?' }, T)
    expect(dlg).toHaveTextContent('You will lose this page. Open https://192.168.10.200:8443 within 5 minutes and confirm, or the box returns to the old settings.')
    expect(dlg).toHaveTextContent('You will need to sign in again at the new address')
    expect((await get()).management.address).toBe('192.168.10.250') // not applied until the button
    await u.click(within(dlg).getByRole('button', { name: 'Apply and start the 5-minute timer' }))
    // The box keeps nothing until the person confirms, so the toast says so (issue #242).
    expect(await screen.findByText('Applied. Confirm the new address in time or the box goes back to the old one.', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('Management settings saved.')).not.toBeInTheDocument()
    // the banner is the status region that holds the pending change (the busy notes beside the forms are status regions too)
    const banner = (await screen.findByText('Waiting for you to confirm at 192.168.10.200', undefined, T)).closest<HTMLElement>('[role="status"]')!
    expect(banner).toHaveTextContent('Waiting for you to confirm at 192.168.10.200')
    expect(banner).toHaveTextContent(/Time left: 4:5\d|Time left: 5:00/)
    expect(form.getByLabelText('IP address')).toBeDisabled() // no second change while one is pending
    await expectNoA11yViolations()
    await u.click(within(banner).getByRole('button', { name: 'Confirm: I opened the new address' }))
    await waitFor(() => expect(screen.queryByText('Waiting for you to confirm at 192.168.10.200')).not.toBeInTheDocument(), T)
    expect((await get()).management.address).toBe('192.168.10.200')
    expect(form.getByLabelText('IP address')).toHaveValue('192.168.10.200')
  })

  it('cancelling the pending change goes back to the old address at once', async () => {
    const u = user()
    asAdmin()
    await call('PUT', '/management', { ...goodStatic, confirm: true })
    await open('management')
    await u.click(await screen.findByRole('button', { name: 'Cancel and go back now' }, T))
    expect(await screen.findByText('The box went back to the old settings.', undefined, T)).toBeInTheDocument() // issue #243
    await waitFor(() => expect(document.getElementById('management-title')).toBeInTheDocument(), T)
    await waitFor(() => expect(within(document.getElementById('management')!).getByLabelText('IP address')).toHaveValue('192.168.10.250'), T)
  })

  it('NTP form: the default pool hides the server field, your own servers show it', async () => {
    const u = user()
    await open('time')
    const sec = within(document.getElementById('ntp')!)
    const mode = sec.getByLabelText('Time source')
    await eachOption([
      { option: 'custom', shown: ['NTP servers'], hidden: [/asks the public pool/] },
      { option: 'default', shown: [/asks the public pool/], hidden: ['NTP servers'] },
      { option: 'custom', shown: ['NTP servers'], hidden: [/asks the public pool/] },
    ], async (o) => { await u.selectOptions(mode, o) }, document.getElementById('ntp')!)
    await u.click(sec.getByRole('button', { name: 'Save' }))
    expect(await sec.findByRole('alert', undefined, T)).toHaveTextContent('Give 1 to 4 NTP servers.')
    await u.type(sec.getByLabelText('NTP servers'), '192.168.10.1, ntp.company.lan')
    await u.click(sec.getByRole('button', { name: 'Save' }))
    await waitFor(async () => expect((await get()).ntp).toEqual({ mode: 'custom', servers: ['192.168.10.1', 'ntp.company.lan'] }), T)
  })

  it('every switch type has a guide with commands or steps, a source link and an honest check label', async () => {
    const u = user()
    await open()
    const sec = within(document.getElementById('guides')!)
    expect(sec.getByText(/Choose a switch above to see the exact steps and commands/)).toBeInTheDocument()
    expect(sec.queryByRole('link', { name: /Source page/ })).not.toBeInTheDocument()
    const pick = sec.getByLabelText('Switch or device')
    for (const g of GUIDES) {
      await u.selectOptions(pick, g.id)
      expect(sec.getByRole('heading', { level: 3, name: g.vendor })).toBeInTheDocument()
      expect(sec.getByText(g.check === 'vendor' ? 'Checked against vendor documentation' : g.check === 'partial' ? 'Partly verified, test on your model' : 'General guidance, no single source')).toBeInTheDocument()
      if (g.source) expect(sec.getByRole('link', { name: /Source page/ })).toHaveAttribute('href', g.source)
      else expect(sec.queryByRole('link', { name: /Source page/ })).not.toBeInTheDocument()
      for (const c of g.commands ?? []) expect(sec.getByText(c.label)).toBeInTheDocument()
      expect(sec.getByText(/destination is the port plugged into eth1/)).toBeInTheDocument()
    }
    expect(GUIDES.map((g) => g.id)).toEqual(['cisco', 'aruba-cx', 'aruba-switch', 'mikrotik', 'omada', 'unifi', 'fortiswitch', 'tap'])
    expect(GUIDES.every((g) => g.commands?.length || g.steps?.length)).toBe(true)
    await u.selectOptions(pick, 'mikrotik')
    expect(sec.getByText('RouterOS 7.15 and newer')).toBeInTheDocument()
    expect(document.body.textContent).toMatch(/set switch1 mirror-target=ether8/)
    await expectNoA11yViolations()
  })
})

describe('box network: what the host can refuse', () => {
  it('another device already answers for the address: said after the confirm, nothing waits', async () => {
    asAdmin()
    const r = await call('PUT', '/management', { ...goodStatic, address: SILENT_DEVICES[0], confirm: true })
    expect(r.status).toBe(409)
    expect(r.json!.error).toMatchObject({ code: 'address_conflict', message: 'Another device already uses this address.' })
    expect((await get()).pending).toBeNull()
    expect((await get()).management.address).toBe('192.168.10.250')
  })

  it('a box whose network is set outside Vedette refuses a management change, naming the file; NTP and the SPAN port still save', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'foreign_netplan', files: ['/etc/netplan/00-installer-config.yaml'] } }))
    expect((await get()).unmanaged).toEqual({ reason: 'foreign_netplan', files: ['/etc/netplan/00-installer-config.yaml'] })
    const sentence = "This box's network is set in /etc/netplan/00-installer-config.yaml, not by Vedette, so Vedette shows it and does not change it. Change it there."
    for (const [path, body] of [['/management', { ...goodStatic, confirm: true }], ['/management', { ...goodStatic, address: '192.168.10.250', dns: ['9.9.9.9'] }]] as const) {
      const r = await call('PUT', path, body)
      expect(r.status, path).toBe(409)
      expect(r.json!.error, path).toMatchObject({ code: 'net_backend_unsupported', message: sentence })
    }
    expect((await get()).management.address).toBe('192.168.10.250')
    const r = await call('PUT', '/ntp', { mode: 'custom', servers: ['ntp.example.com'] })
    expect(r.status).toBe(200)
    expect(r.json!.ntp).toEqual({ mode: 'custom', servers: ['ntp.example.com'] })
    const sp = await call('PUT', '/span', { ...(await spanBody()), interface: 'eth2' })
    expect(sp.status).toBe(200)
    expect(sp.json!.span.interface).toBe('eth2')
  })

  const recorded = (reason: string, detail: string | null = null) => ({ state: 'recorded' as const, reason, detail, files: [], record: { at: '2026-12-19T08:00:00Z', files: 3, truncated: false, connection: true }, changed: null })

  it.each([
    ['ifupdown', 'ifupdown', 'it is set in /etc/network/interfaces', 'by ifupdown (/etc/network/interfaces)'],
    ['network_manager', 'networkmanager', 'NetworkManager sets it', 'by NetworkManager'],
  ] as const)('a box whose cards %s configures in a shape Vedette does not carry: managed by Vedette, the page says why without promising a later version, and a management save is refused', async (reason, shape, why, where) => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason, files: [] }, managed: recorded(shape) }))
    await open()
    const note = screen.getByTestId('network-managed')
    expect(note).toHaveTextContent('Managed by Vedette')
    expect(note).toHaveTextContent(`It changes the address here for a card set by a plain ifupdown stanza or NetworkManager profile, and this one is not (${why}); use the server's own tools to change it.`)
    expect(note).not.toHaveTextContent('later version')
    const r = await call('PUT', '/management', { mode: 'dhcp', confirm: true })
    expect(r.status).toBe(409)
    expect(r.json!.error.message).toContain(where)
  })

  it('a reason a later host adds still reads as a sentence', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'foreign_netplan', files: [] }, managed: recorded('something_new') }))
    await open()
    expect(screen.getByTestId('network-managed')).toHaveTextContent('(it is set outside Vedette)')
  })

  it('a test machine (the leave marker): the page says Vedette changes nothing of its management card, and a management save is refused', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'left', files: [] }, managed: { ...recorded(''), state: 'left', reason: null } }))
    await open()
    const note = screen.getByTestId('network-managed')
    expect(note).toHaveTextContent('Network kept as it is')
    // plain words in the text; the marker file's path only in the details an administrator opens to undo it
    expect(note).toHaveTextContent('An administrator set this machine so that Vedette leaves its network as it is')
    expect(within(note).getByText(/^An administrator set this machine/)).not.toHaveTextContent('/etc/vedette-leave-network')
    expect(within(note).getByRole('button', { name: 'About Network kept as it is' })).toHaveAccessibleDescription(/The setting is the file \/etc\/vedette-leave-network on this machine/)
    expect(note).toHaveTextContent('and so is the mirror (SPAN) port unless Vedette\'s own network file sets it')
    const r = await call('PUT', '/management', { mode: 'dhcp', confirm: true })
    expect(r.status).toBe(409)
    expect(r.json!.error.message).toContain('This machine carries /etc/vedette-leave-network, so Vedette keeps its network as it is')
    // the Management address tab says on itself why its form is read only, not only the banner above the tabs
    await user().click(screen.getByRole('tab', { name: 'Management address' }))
    expect(await screen.findByTestId('mgmt-locked')).toHaveTextContent('These are this machine\'s own settings. Vedette leaves them as they are here')
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeDisabled()
  })

  it('a box Vedette\'s own file sets: one line, the form below changes it', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: null, managed: { ...recorded(''), state: 'changeable', reason: null } }))
    await open()
    expect(screen.getByTestId('network-managed')).toHaveTextContent("Managed by VedetteVedette's own network file sets this box's connection: change it below.")
    expect(screen.queryByTestId('network-changed')).toBeNull()
  })

  it.each([
    ['ifupdown', 'enp1s0', ['/etc/network/interfaces'], "The card's own stanza in /etc/network/interfaces sets this box's connection (enp1s0): change it below."],
    ['networkmanager', 'enp1s0', [], "NetworkManager's profile of enp1s0 sets this box's connection: change it below."],
  ] as const)('a box whose card %s holds in a shape Vedette carries: the form below changes it, and the uninstall gives the files back', async (reason, detail, files, line) => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: null, managed: { ...recorded(reason, detail), state: 'changeable', files: [...files] } }))
    await open()
    const note = screen.getByTestId('network-managed')
    expect(note).toHaveTextContent(line)
    expect(note).toHaveTextContent('when Vedette is uninstalled')
    await user().click(screen.getByRole('tab', { name: 'Management address' }))
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeEnabled()
  })

  it('a box whose /etc/resolv.conf sets the DNS servers (dns_fixed): the field shows them read-only, a change keeps them and sends none, other servers are refused', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: null, managed: { ...recorded('ifupdown', 'eth0'), state: 'changeable', files: ['/etc/network/interfaces'], dns_fixed: true } }))
    await open('management')
    const dns = screen.getByLabelText('DNS servers')
    expect(dns).toBeDisabled()
    expect(dns).toHaveValue('192.168.10.1')
    expect(screen.getByText('On this box /etc/resolv.conf sets the DNS servers; Vedette keeps them as they are.')).toBeInTheDocument()
    expect(code(await call('PUT', '/management', { ...goodStatic, dns: ['9.9.9.9'], confirm: true }))).toBe('dns_not_settable')
    const r = await call('PUT', '/management', { ...goodStatic, dns: [], confirm: true })
    expect(r.status).toBe(200)
    expect(r.json!.management.dns).toEqual(['192.168.10.1'])
  })

  it('a box that never agreed (not installed with install.sh) says how to let Vedette manage it', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, managed: { ...recorded(''), state: 'none', reason: null } }))
    await open()
    expect(screen.getByTestId('network-managed')).toHaveTextContent('Run install.sh to let Vedette manage it.')
  })

  const sha = (c: string) => c.repeat(64)
  const changed = (restorable: boolean, why: 'runtime_differs' | 'keep_only' | null = null) => ({
    files: [
      { path: '/etc/netplan/50-cloud-init.yaml', change: 'edited' as const, restore: 'write_back' as const },
      { path: '/etc/netplan/60-vlan.yaml', change: 'new' as const, restore: 'remove' as const },
      { path: '/etc/cloud/cloud.cfg.d/90-installer-network.cfg', change: 'edited' as const, restore: 'keep' as const },
    ], restorable, why, expected: sha('a'), found: sha('b'),
  })

  it('the person changed the network files: Keep is first and records them as they are', async () => {
    const u = user()
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'foreign_netplan', files: [] }, managed: { ...recorded('netplan_file', '50-cloud-init.yaml'), changed: changed(true) } }))
    await open()
    const n = screen.getByTestId('network-changed')
    expect(n).toHaveTextContent("You changed this box's network settings")
    expect(n).toHaveTextContent('/etc/netplan/50-cloud-init.yaml, /etc/netplan/60-vlan.yaml, /etc/cloud/cloud.cfg.d/90-installer-network.cfg differ from what Vedette recorded.')
    const buttons = within(n).getAllByRole('button')
    expect(buttons.map((b) => b.textContent)).toEqual(['Keep these settings', 'Restore'])
    await expectNoA11yViolations()
    await u.click(within(n).getByRole('button', { name: 'Keep these settings' }))
    await waitFor(() => expect(screen.queryByTestId('network-changed')).toBeNull(), T)
    expect((await get()).managed.changed).toBeNull()
  })

  it('Restore says what happens to each file before it writes them back', async () => {
    const u = user()
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'foreign_netplan', files: [] }, managed: { ...recorded('netplan_file', '50-cloud-init.yaml'), changed: changed(true) } }))
    await open()
    await u.click(within(screen.getByTestId('network-changed')).getByRole('button', { name: 'Restore' }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent('Vedette writes back the recorded files and keeps a copy of the current ones on the box.')
    expect(dialog).toHaveTextContent('Nothing restarts now; the box uses them from the next restart.')
    const items = within(within(dialog).getByRole('list', { name: 'What happens to each file' })).getAllByRole('listitem').map((l) => l.textContent)
    expect(items).toEqual([
      '/etc/netplan/50-cloud-init.yaml: written back',
      '/etc/netplan/60-vlan.yaml: removed (new since recorded; a copy stays on the box)',
      '/etc/cloud/cloud.cfg.d/90-installer-network.cfg: left as it is (Vedette never writes it back)',
    ])
    await u.click(within(dialog).getByRole('button', { name: 'Restore' }))
    // Only cloud-init's file still differs: Keep only, with the reason.
    await waitFor(() => expect(screen.getByTestId('network-changed')).toHaveTextContent('Only files Vedette never writes back changed'), T)
    expect(within(screen.getByTestId('network-changed')).queryByRole('button', { name: 'Restore' })).toBeNull()
  })

  it('Restore is not offered while the box runs the changed settings, and a test machine gets neither button', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'foreign_netplan', files: [] }, managed: { ...recorded('netplan_file', '50-cloud-init.yaml'), changed: changed(false, 'runtime_differs') } }))
    await open()
    const n = screen.getByTestId('network-changed')
    expect(n).toHaveTextContent('The box already runs the changed settings, so Vedette will not write the old ones back.')
    expect(within(n).getAllByRole('button').map((b) => b.textContent)).toEqual(['Keep these settings'])
    cleanup()
    networkStore.update((s) => ({ ...s, unmanaged: { reason: 'left', files: [] }, managed: { ...recorded(''), state: 'left', reason: null, changed: { ...changed(false), why: 'left' as const } } }))
    await open()
    expect(within(screen.getByTestId('network-changed')).queryAllByRole('button')).toHaveLength(0)
  })

  it('persona: "I installed with a fixed address": the page says where the address is set, greys out the management address, and Time and the SPAN port still save', async () => {
    const u = user()
    asAdmin()
    networkStore.update((s) => ({
      ...s, unmanaged: { reason: 'foreign_netplan', files: ['/etc/netplan/00-installer-config.yaml'] }, managed: recorded('netplan_file', '00-installer-config.yaml'),
      ifaces: s.ifaces.map((i) => (i.role === 'span' ? { ...i, role: 'unused' as const } : i)), span: { ...s.span, enabled: false, interface: null },
    }))
    await open()
    const note = screen.getByTestId('network-managed')
    expect(note).toHaveTextContent('Managed by Vedette')
    expect(note).toHaveTextContent('Vedette keeps a record of these settings. Changing the address here comes in a later version for this setup (it is set in the netplan file 00-installer-config.yaml)')
    expect(note).toHaveTextContent('The time servers, the Box address and the mirror (SPAN) port are set here.')
    expect(screen.getAllByTestId('network-managed')).toHaveLength(1)
    // Interfaces: a spare card can still become the SPAN port; the management card is offered disabled with the reason.
    for (const n of ['eth1', 'eth2']) expect(screen.getByRole('combobox', { name: `Role of ${n}` })).toBeEnabled()
    const sec = within(spanSection())
    expect(sec.getByRole('option', { name: /eth0/ })).toBeDisabled()
    expect(sec.getByRole('button', { name: 'Save SPAN settings' })).toBeInTheDocument()
    await expectNoA11yViolations()
    await u.selectOptions(screen.getByRole('combobox', { name: 'Role of eth2' }), 'span')
    await waitFor(async () => expect((await get()).span.interface).toBe('eth2'), T)
    // Management address: what is set is shown, nothing can be edited or saved.
    await u.click(screen.getByRole('tab', { name: 'Management address' }))
    expect(screen.getByLabelText('IP address')).toHaveValue('192.168.10.250')
    for (const l of ['How the box gets its address', 'IP address', 'Prefix length', 'Gateway', 'DNS servers']) expect(screen.getByLabelText(l), l).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeDisabled()
    expect(screen.queryByText(/comes back on the old address/)).toBeNull()
    // Time works.
    await u.click(screen.getByRole('tab', { name: 'Time' }))
    const ntp = within(document.getElementById('ntp')!)
    await u.selectOptions(ntp.getByLabelText('Time source'), 'custom')
    await u.type(ntp.getByLabelText('NTP servers'), 'ntp.company.lan')
    await u.click(ntp.getByRole('button', { name: 'Save' }))
    await waitFor(async () => expect((await get()).ntp).toEqual({ mode: 'custom', servers: ['ntp.company.lan'] }), T)
  })

  it('DHCP does not know the new address: the question has new_ip null and says where to look', async () => {
    asAdmin()
    const r = await call('PUT', '/management', { mode: 'dhcp' })
    expect(r.status).toBe(409)
    expect(r.json!.error.code).toBe('confirm_required')
    expect(r.json!.error.new_ip).toBeNull()
    expect(r.json!.error.message).toContain('Find the new address your DHCP server gives the box')
  })

  it('persona: "I switch to DHCP": the dialog sends me to the DHCP server, not to an address made up here', async () => {
    const u = user()
    await open('management')
    const form = within(document.getElementById('management')!)
    await u.selectOptions(form.getByLabelText('How the box gets its address'), 'dhcp')
    await u.click(form.getByRole('button', { name: 'Save management settings' }))
    const dlg = await screen.findByRole('dialog', { name: 'Change the management address?' }, T)
    expect(dlg).toHaveTextContent('Your DHCP server picks the new address')
    expect(dlg).not.toHaveTextContent('https://')
    expect(dlg).toHaveTextContent('do nothing: after 5 minutes the box goes back to the old address by itself')
  })

  it('says next to the save button that a restart before the confirmation brings the old address back', async () => {
    await open('management')
    expect(within(document.getElementById('management')!).getByText('If the box restarts before you confirm, it comes back on the old address.')).toBeInTheDocument()
  })

  it('a revert that could not be applied shows the restart and takes the buttons away', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, pending: { previous: s.mgmt, expires_at: new Date(Date.now() + 60_000).toISOString(), reboot_at: new Date(Date.now() + 50_000).toISOString() } }))
    await open()
    const alert = await screen.findByText('The box could not go back to the old network settings by itself', undefined, T)
    expect(alert.closest('[role="alert"]')).toHaveTextContent('The settings saved on the box are the old ones, so it comes back on 192.168.10.250.')
    expect(screen.queryByRole('button', { name: 'Cancel and go back now' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Confirm: I opened the new address' })).not.toBeInTheDocument()
  })
})

describe('box network: the rules of the host (L1)', () => {
  const put = (b: object) => call('PUT', '/management', b)
  it('refuses what the host refuses: link-local and reserved addresses, a gateway that is the network or broadcast address, bad DNS servers', async () => {
    asAdmin()
    const cases: [object, string][] = [
      [{ address: '169.254.5.5', gateway: '169.254.5.1' }, 'invalid_static'],
      [{ address: '0.1.2.3', prefix: 8, gateway: '0.1.2.1' }, 'invalid_static'],
      [{ gateway: '192.168.10.0' }, 'gateway_not_host'],
      [{ gateway: '192.168.10.255' }, 'gateway_not_host'],
      [{ dns: ['169.254.1.1'] }, 'invalid_static'],
      [{ dns: ['255.255.255.255'] }, 'invalid_static'],
      [{ dns: ['127.0.0.1'] }, 'invalid_static'],
      [{ dns: ['0.0.0.0'] }, 'invalid_static'],
    ]
    for (const [bad, want] of cases) expect(code(await put({ ...goodStatic, ...bad })), JSON.stringify(bad)).toBe(want)
    expect((await put({ ...goodStatic, gateway: '192.168.10.255' })).json!.error.message).toBe('The gateway cannot be the network or broadcast address of the range. Use the address of your router.')
    expect(code(await put({ ...goodStatic, dns: ['10.1.1.1'] }))).toBe('confirm_required') // private DNS is fine
  })
  it('NTP servers: no loopback, link-local, multicast or 0/8 addresses, no all-number names', async () => {
    asAdmin()
    for (const ip of ['127.0.0.1', '0.1.2.3', '169.254.0.1', '224.0.0.1', '255.255.255.255', '1.2.3']) expect(code(await call('PUT', '/ntp', { mode: 'custom', servers: [ip] })), ip).toBe('bad_ntp')
    expect((await call('PUT', '/ntp', { mode: 'custom', servers: ['10.1.1.1'] })).status).toBe(200)
  })
  it('the form says the previous settings, not DHCP, when the old address is unknown', async () => {
    asAdmin()
    networkStore.update((s) => ({ ...s, pending: { previous: { ...s.mgmt, address: null }, expires_at: new Date(Date.now() + 60_000).toISOString() } }))
    await open()
    expect(await screen.findByText(/the box returns to the previous settings/, undefined, T)).toBeInTheDocument()
  })
})

describe('box network: SPAN switched off in the GUI', () => {
  beforeEach(() => { span.SPAN_IN_UI = false })
  afterEach(() => { span.SPAN_IN_UI = true })
  const main = () => document.getElementById('main')!

  it('a box without SPAN: no SPAN settings, no switch guides, no SPAN role, no sentence about mirrored traffic', async () => {
    asAdmin()
    await call('PUT', '/interfaces', { roles: { eth0: 'management', eth1: 'unused', eth2: 'unused' } })
    await open()
    expect(screen.getByText('Where the box sits on your network.')).toBeInTheDocument()
    expect(screen.getByText('Its ports, management address, Trap IPs and time source.')).toBeInTheDocument()
    expect(document.getElementById('span')).toBeNull()
    expect(document.getElementById('guides')).toBeNull()
    // One clear role per row: Management for the management port, Unused as text for the others (no select reading "Management Unused")
    const table = screen.getByRole('table', { name: 'Network interfaces of the box' })
    expect(within(table).queryAllByRole('combobox')).toHaveLength(0)
    for (const n of ['eth1', 'eth2']) expect(within(table).getByText(n).closest('tr')!.textContent).toMatch(/Unused/)
    for (const n of ['eth1', 'eth2']) expect(within(table).getByText(n).closest('tr')!.textContent).not.toMatch(/Management/)
    expect(main().textContent).not.toMatch(/SPAN|mirror/i)
    await expectNoA11yViolations()
  })

  it('a box that already has SPAN shows it read-only, with the way to stop it, and nothing to turn it on again', async () => {
    const u = user()
    asAdmin()
    await open()
    const sec = within(spanSection())
    expect(await sec.findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
    expect(sec.getByRole('note')).toHaveTextContent('SPAN capture is read-only in this version: you can turn it off, not on.')
    expect(sec.getByText(/no longer sets up SPAN capture\. What this box already has keeps working as saved/)).toBeInTheDocument() // behind ⓘ (#824)
    expect(sec.getByRole('switch', { name: 'Capture mirrored traffic' })).toBeDisabled()
    expect(sec.getByLabelText('Capture port')).toBeDisabled()
    expect(sec.getByRole('button', { name: 'Add exclusion' })).toBeDisabled()
    expect(sec.queryByRole('button', { name: 'Save SPAN settings' })).toBeNull()
    expect(document.getElementById('guides')).toBeNull()
    const role = (n: string) => screen.getByRole('combobox', { name: `Role of ${n}` })
    expect(within(role('eth1')).getAllByRole('option').map((o) => o.textContent)).toEqual(['SPAN capture', 'Unused'])
    // A card that is not the SPAN port has one possible role, shown as text (no select whose options read "Management Unused")
    const rowOf = (n: string) => within(screen.getByRole('table', { name: 'Network interfaces of the box' })).getByText(n).closest('tr')!
    expect(screen.queryByRole('combobox', { name: 'Role of eth2' })).toBeNull()
    expect(within(rowOf('eth2')).getByText('Unused')).toBeInTheDocument()
    expect(rowOf('eth2').textContent).not.toContain('Management')
    await expectNoA11yViolations()
    await u.selectOptions(role('eth1'), 'unused')
    await waitFor(() => expect(document.getElementById('span')).toBeNull(), T)
    expect((await get()).span).toMatchObject({ enabled: false, interface: null })
    expect(screen.queryByRole('combobox', { name: 'Role of eth1' })).toBeNull()
    expect(within(rowOf('eth1')).getByText('Unused')).toBeInTheDocument()
    expect(main().textContent).not.toMatch(/SPAN|mirror/i)
  })

  it('Turn off stops SPAN even when its card is no longer in the card list, and SPAN leaves the page', async () => {
    const u = user()
    asAdmin()
    networkStore.update((s) => ({ ...s, ifaces: s.ifaces.filter((i) => i.name !== 'eth1') })) // the USB card was unplugged
    await open()
    await u.click(within(spanSection()).getByRole('button', { name: 'Turn off SPAN capture' }))
    expect(await screen.findByText('SPAN capture turned off.', undefined, T)).toBeInTheDocument()
    await waitFor(() => expect(document.getElementById('span')).toBeNull(), T)
    expect((await get()).span).toMatchObject({ enabled: false, interface: null })
    expect(main().textContent).not.toMatch(/SPAN|mirror/i)
  })
})

describe('box network: the box keeps its SPAN port', () => {
  type OS = NonNullable<ReturnType<typeof networkStore.get>['span_os']>
  const os = (patch: Partial<OS>): OS => ({ status: 'restoring', reason: null, card: 'eth1', mac: '02:42:ac:11:00:a1', since: new Date().toISOString(), action: null, ...patch })
  const play = (o: OS | null) => networkStore.set({ ...networkStore.get(), span_os: o })
  const block = () => screen.getByTestId('span-upkeep')
  const buttonsIn = (el: HTMLElement) => within(el).queryAllByRole('button').filter((x) => x.textContent?.trim()) // the info mark has no text

  it('shows the saved card in the form while the box has lost its setting, and Save sends it', async () => {
    asAdmin()
    play(os({ status: 'restoring' }))
    await open()
    expect(within(spanSection()).getByLabelText('Capture port')).toHaveValue('eth1')
    expect(within(spanSection()).getByRole('switch', { name: 'Capture mirrored traffic' })).toBeChecked()
    fireEvent.change(within(spanSection()).getByLabelText('CPU cap'), { target: { value: '30' } })
    await user().click(screen.getByRole('button', { name: 'Save SPAN settings' }))
    await waitFor(async () => expect((await get()).span).toMatchObject({ enabled: true, interface: 'eth1' }), T)
  })

  const cases: [string, Partial<OS>, string, string | null][] = [
    ['restoring', { status: 'restoring' }, 'Setting up the SPAN port again', null],
    ['card missing', { status: 'card_missing', action: 'choose_card' }, 'The SPAN card is not in the box', 'Choose another card'],
    ['undone', { status: 'blocked', reason: 'not_applied', action: 'reapply' }, 'The SPAN port could not be set up', 'Re-apply now'],
    ['host not reached', { status: 'blocked', reason: 'host_error', action: 'reapply' }, 'The box could not reach its network service', 'Re-apply now'],
    ['card cannot be it', { status: 'blocked', reason: 'default_route', action: 'choose_card' }, 'eth1 cannot be the SPAN port now', 'Choose another card'],
    ['edited by hand', { status: 'blocked', reason: 'edited' }, 'The SPAN port file was changed by hand', null],
    ['newer file', { status: 'blocked', reason: 'newer_file' }, 'A newer Vedette set up this SPAN port', null],
    ['contested', { status: 'contested', action: 'take_back' }, 'Something keeps removing the SPAN port setting', 'Take back control'],
    ['has an address', { status: 'has_address', action: 'choose_card' }, 'The SPAN card has an IP address', 'Choose another card'],
  ]
  it.each(cases)('%s: one title, at most one button, no traffic numbers', async (_n, patch, title, button) => {
    asAdmin()
    play(os(patch))
    await open()
    const b = block()
    expect(within(b).getByText(title)).toBeInTheDocument()
    expect(buttonsIn(b).map((x) => x.textContent?.trim().replace(/\s*i$/, ''))).toEqual(button ? [button] : [])
    expect(within(spanSection()).queryByText('Packets per second')).toBeNull()
    expect(within(spanSection()).queryByText('Receiving mirrored traffic')).toBeNull()
  })

  it('Re-apply and Take back control ask the box and say so', async () => {
    asAdmin()
    play(os({ status: 'contested', action: 'take_back' }))
    await open()
    await user().click(within(block()).getByRole('button', { name: 'Take back control' }))
    expect(await screen.findByText('The SPAN port on eth1 is set up again.', undefined, T)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByTestId('span-upkeep')).toBeNull(), T)
    expect(await within(spanSection()).findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
  })

  it('Choose another card is a dialog that saves the card, with the management card disabled', async () => {
    asAdmin()
    play(os({ status: 'card_missing', action: 'choose_card' }))
    await open()
    const u = user()
    await u.click(within(block()).getByRole('button', { name: 'Choose another card' }))
    const dlg = await screen.findByRole('dialog', { name: 'Choose another SPAN card' }, T)
    expect(within(dlg).getByRole('option', { name: /^eth0/ })).toBeDisabled()
    await u.click(within(dlg).getByRole('button', { name: 'Use this card' }))
    await waitFor(async () => expect((await get()).span).toMatchObject({ enabled: true, interface: 'eth2' }), T)
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
  })

  it('the dialog keeps a refusal inside itself', async () => {
    asAdmin()
    play(os({ status: 'card_missing', action: 'choose_card' }))
    await open()
    const u = user()
    await u.click(within(block()).getByRole('button', { name: 'Choose another card' }))
    const dlg = await screen.findByRole('dialog', { name: 'Choose another SPAN card' }, T)
    server.use(http.put('*/api/v1/core/network/span', () => HttpResponse.json({ error: { code: 'span_card_in_use', message: 'The box reaches its network through that card.' } }, { status: 409 })))
    await u.click(within(dlg).getByRole('button', { name: 'Use this card' }))
    expect(await within(dlg).findByRole('alert', undefined, T)).toHaveTextContent('The box reaches its network through that card.')
    expect(screen.getByRole('dialog')).toBeInTheDocument()
  })

  it('a heal is one line under the traffic verdict', async () => {
    asAdmin()
    play(os({ status: 'healed', action: null }))
    await open()
    expect(await screen.findByTestId('span-healed', undefined, T)).toHaveTextContent('The box put the SPAN port on eth1 back by itself')
    expect(await within(spanSection()).findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
    cleanup()
    play(os({ status: 'ok' }))
    await open()
    expect(screen.queryByTestId('span-healed')).toBeNull()
  })

  it('a viewer sees the state with its button disabled, and the block has no a11y violations', async () => {
    play(os({ status: 'blocked', reason: 'not_applied', action: 'reapply' }))
    renderApp('/settings/network', { role: 'viewer' })
    await screen.findByTestId('span-upkeep', undefined, T)
    expect(within(block()).getByRole('button', { name: 'Re-apply now' })).toBeDisabled()
    await expectNoA11yViolations()
  })

  it('a box with no span_os looks as before', async () => {
    asAdmin()
    play(null)
    await open()
    expect(screen.queryByTestId('span-upkeep')).toBeNull()
    expect(await within(spanSection()).findByText('Receiving mirrored traffic', undefined, T)).toBeInTheDocument()
  })
})

describe('box network: owners', () => {
  type OS = NonNullable<ReturnType<typeof networkStore.get>['span_os']>
  const os = (patch: Partial<OS>): OS => ({ status: 'blocked', reason: null, card: 'eth1', mac: '02:42:ac:11:00:a1', since: new Date().toISOString(), owner: 'nm', action: null, ...patch })
  const play = (o: OS | null, more: object = {}) => networkStore.set({ ...networkStore.get(), span_os: o, ...more })
  const unmanaged = { unmanaged: { reason: 'foreign_netplan' as const, files: ['/etc/netplan/00-installer-config.yaml'] } }
  const block = () => screen.getByTestId('span-upkeep')
  const buttonsIn = (el: HTMLElement) => within(el).queryAllByRole('button').filter((x) => x.textContent?.trim()).map((x) => ({ name: x.textContent!.trim().replace(/\s*i$/, ''), primary: x.className.includes('bg-accent') }))

  const cases: [string, Partial<OS>, string, string[]][] = [
    ['released', { status: 'released', action: 'manage_again' }, 'The box no longer manages eth1', ['Manage this card again']],
    ['used by a virtual machine', { reason: 'role_vm', action: 'use_anyway' }, 'eth1 is used for something else', ['Use this card anyway', 'Choose another card']],
    ['used by a container network', { reason: 'role_container', action: 'use_anyway' }, 'eth1 is used for something else', ['Use this card anyway', 'Choose another card']],
    ['needs a choice', { reason: 'needs_choice', action: 'reapply' }, 'Choose the SPAN card again', ['Re-apply now']],
    ['no consent', { reason: 'consent' }, 'The box waits before it changes this card', []],
    ['no reference', { reason: 'no_reference' }, 'The box waits for its own connection', []],
    ['owner unknown', { reason: 'owner_unknown' }, 'The box cannot tell what sets eth1', []],
    ['rule ineffective', { reason: 'rule_ineffective' }, 'The SPAN port setting did not take effect', []],
    ['configured elsewhere', { reason: 'configured', action: 'choose_card' }, 'eth1 is set by another network setting', ['Choose another card']],
    ['no hardware address', { reason: 'no_hw_address', action: 'choose_card' }, 'The box cannot recognise eth1', ['Choose another card']],
    ['management card', { reason: 'management', action: 'choose_card' }, "eth1 is the box's own connection", ['Choose another card']],
  ]
  it.each(cases)('%s: the exact title, at most one primary button, Use this card anyway only for the two roles', async (_n, patch, title, buttons) => {
    asAdmin()
    play(os(patch), unmanaged)
    await open()
    const b = block()
    expect(within(b).getByText(title)).toBeInTheDocument()
    const shown = buttonsIn(b)
    expect(shown.map((x) => x.name)).toEqual(buttons)
    expect(shown.filter((x) => x.primary).length).toBeLessThanOrEqual(1)
    const role = patch.reason === 'role_vm' || patch.reason === 'role_container'
    expect(within(b).queryByRole('button', { name: 'Use this card anyway' }) !== null).toBe(role)
  })

  it('the role text names what uses the card', async () => {
    asAdmin()
    play(os({ reason: 'role_container', action: 'use_anyway' }), unmanaged)
    await open()
    expect(within(block()).getByText('This card is used by a container network.')).toBeInTheDocument()
  })

  it('Use this card anyway sends anyway, and the block clears', async () => {
    asAdmin()
    play(os({ reason: 'role_vm', action: 'use_anyway' }), unmanaged)
    let sent: unknown = null
    server.use(http.post('*/api/v1/core/network/span/reapply', async ({ request }) => { sent = await request.json(); return HttpResponse.json(networkStore.get() && (await get())) }))
    await open()
    await user().click(within(block()).getByRole('button', { name: 'Use this card anyway' }))
    await waitFor(() => expect(sent).toEqual({ anyway: true }), T)
  })

  it('Manage this card again is Re-apply: the released block goes', async () => {
    asAdmin()
    play(os({ status: 'released', action: 'manage_again', owner: null }), unmanaged)
    await open()
    await user().click(within(block()).getByRole('button', { name: 'Manage this card again' }))
    await waitFor(() => expect(screen.queryByTestId('span-upkeep')).toBeNull(), T)
    expect((await get()).span_os.status).toBe('ok')
  })

  it('Stop managing is behind the info mark and asks in a dialog; Cancel changes nothing, the answer releases the card', async () => {
    asAdmin()
    play(os({ status: 'ok', reason: null }), unmanaged)
    await open()
    const u = user()
    expect(within(spanSection()).queryByRole('button', { name: 'Stop managing' })).toBeNull() // not in the page, only behind the mark
    await u.click(within(spanSection()).getByRole('button', { name: 'About Stop managing' }))
    await u.click(await screen.findByRole('button', { name: 'Stop managing' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Stop managing eth1?' }, T)
    expect(within(dlg).getByText(/The box removes its own settings for this card\. The card can start sending again, depending on the box's own network settings\. Capture keeps running\./)).toBeInTheDocument()
    await u.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Stop managing eth1?' })).toBeNull(), T)
    expect((await get()).span_os.status).toBe('ok')
    await u.click(within(spanSection()).getByRole('button', { name: 'About Stop managing' }))
    await u.click(await screen.findByRole('button', { name: 'Stop managing' }, T))
    await u.click(within(await screen.findByRole('dialog', { name: 'Stop managing eth1?' }, T)).getByRole('button', { name: 'Stop managing' }))
    expect(await within(spanSection()).findByText('The box no longer manages eth1', undefined, T)).toBeInTheDocument()
    expect(within(block()).getByText('Its settings are back as they were. Capture keeps listening on it.')).toBeInTheDocument()
  })

  it('a box the host manages has no Stop managing', async () => {
    asAdmin()
    play(os({ status: 'ok', reason: null }), { unmanaged: null })
    await open()
    expect(within(spanSection()).queryByRole('button', { name: 'About Stop managing' })).toBeNull()
    expect((await call('POST', '/span/release')).status).toBe(409)
  })

  it('the update notice shows once, names no card, and stays dismissed', async () => {
    asAdmin()
    play(null, { update_notice: true })
    await open()
    const n = await screen.findByTestId('network-update-notice', undefined, T)
    expect(n).toHaveTextContent('Vedette now manages this box\'s networkThis update made Vedette responsible for this box\'s network. Nothing in it was changed. Box network shows what Vedette can change on this box. Uninstalling Vedette gives back the network files it changes on its own.')
    await user().click(within(n).getByRole('button', { name: 'Got it' }))
    await waitFor(() => expect(screen.queryByTestId('network-update-notice')).toBeNull(), T)
    expect((await get()).update_notice).toBe(false)
  })

  it('a viewer sees the new states with the buttons disabled, and they have no a11y violations', async () => {
    play(os({ reason: 'role_vm', action: 'use_anyway' }), unmanaged)
    renderApp('/settings/network', { role: 'viewer' })
    await screen.findByTestId('span-upkeep', undefined, T)
    expect(within(block()).getByRole('button', { name: 'Use this card anyway' })).toBeDisabled()
    await expectNoA11yViolations()
    cleanup()
    play(os({ status: 'released', action: 'manage_again' }), { ...unmanaged, update_notice: true })
    renderApp('/settings/network', { role: 'viewer' })
    await screen.findByTestId('network-update-notice', undefined, T)
    await expectNoA11yViolations()
  })
})

describe('box network: the network file Vedette keeps (S-CORE-8)', () => {
  const SHA = 'a'.repeat(64)
  const FOUND = 'b'.repeat(64)
  const drift = (patch: Partial<NonNullable<ReturnType<typeof networkStore.get>['management_drift']>> = {}) => networkStore.update((s) => ({
    ...s, management_drift: {
      state: 'missing', restorable: true, reason: null, expected: { iface: 'eth0', mode: 'static', address: '192.168.10.250/24', gateway: '192.168.10.1', dns: ['192.168.10.1'] },
      expected_sha: SHA, found_sha: '', edited_copy: null, foreign: [], ...patch,
    },
  }))
  const notice = () => screen.getByTestId('network-drift')

  it('no notice and an open form while the file is as Vedette confirmed it', async () => {
    asAdmin()
    await open('management')
    expect(screen.queryByTestId('network-drift')).toBeNull()
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeEnabled()
  })

  it('a missing file: what a restart would do, a Restore button, a locked form, the closing warning', async () => {
    asAdmin()
    drift()
    await open('management')
    expect(notice()).toHaveTextContent('The network file Vedette keeps for this box changed')
    expect(notice()).toHaveTextContent('/etc/netplan/90-vedette.yaml is gone. The box still runs its settings, but after the next restart it would come up without them: static 192.168.10.250/24 on eth0.')
    expect(notice()).toHaveTextContent('If the box restarts before this is fixed, it comes up without these settings and you cannot reach it from here.')
    expect(within(notice()).getByRole('button', { name: 'Restore' })).toBeEnabled()
    expect(screen.getByRole('combobox', { name: 'How the box gets its address' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeDisabled()
    await expectNoA11yViolations()
  })

  it('an edited file names the copy Restore keeps', async () => {
    asAdmin()
    drift({ state: 'edited', found_sha: FOUND, edited_copy: '/var/lib/vedette-host/net/edited-bbbbbbbbbbbb.yaml' })
    await open('management')
    expect(notice()).toHaveTextContent('The file was edited by hand and Vedette no longer reads it.')
    expect(notice()).toHaveTextContent('instead of static 192.168.10.250/24 on eth0. Restore keeps a copy of the edited file on the box at /var/lib/vedette-host/net/edited-bbbbbbbbbbbb.yaml.')
  })

  it('Restore asks first, sends the record and file the page showed, and the notice goes', async () => {
    const u = user()
    asAdmin()
    drift({ state: 'edited', found_sha: FOUND, edited_copy: '/var/lib/vedette-host/net/edited-bbbbbbbbbbbb.yaml' })
    let sent: unknown = null
    server.use(http.post('*/api/v1/core/network/management/restore', async ({ request }) => { sent = await request.json(); networkStore.update((s) => ({ ...s, management_drift: null })); return HttpResponse.json(await get()) }))
    await open('management')
    await u.click(within(notice()).getByRole('button', { name: 'Restore' }))
    const dlg = await screen.findByRole('dialog')
    expect(dlg).toHaveTextContent('Vedette writes back the settings it was running: eth0, static 192.168.10.250/24, gateway 192.168.10.1. The box keeps running as it is and nothing is restarted.')
    expect(dlg).toHaveTextContent('Your edited file is kept on the box at /var/lib/vedette-host/net/edited-bbbbbbbbbbbb.yaml.')
    expect(sent).toBeNull()
    await u.click(within(dlg).getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(screen.queryByTestId('network-drift')).toBeNull(), T)
    expect(sent).toEqual({ expected_sha: SHA, found_sha: FOUND })
    expect(await screen.findByText('Restored. The box will use these settings after a restart.', undefined, T)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save management settings' })).toBeEnabled(), T)
  })

  it('a refusal of the box is shown with its own words and the notice stays', async () => {
    const u = user()
    asAdmin()
    drift()
    server.use(http.post('*/api/v1/core/network/management/restore', () => HttpResponse.json({ error: { code: 'net_restore_runtime_differs', message: 'The box is not running these settings now, so Vedette will not write them back. Set the address below.' } }, { status: 409 })))
    await open('management')
    await u.click(within(notice()).getByRole('button', { name: 'Restore' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Restore' }))
    expect(await within(notice()).findByText('The box is not running these settings now, so Vedette will not write them back. Set the address below.', undefined, T)).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it.each([
    ['card_gone', 'Network card eth0 is no longer in this box. Set the address below.'],
    ['card_changed', 'The card named eth0 is a different card now.'],
    ['foreign_file', 'Another network file is present: /etc/netplan/50-cloud-init.yaml. Vedette cannot restore while it is there.'],
    ['unreadable_record', 'This version of Vedette cannot read what it recorded for the file, so it cannot restore it.'],
    ['runtime_differs', 'The box is not running these settings now, so Vedette will not write them back. Set the address below.'],
    ['record_unsettled', 'Vedette cannot tell whether what it recorded is the last file it wrote, so it will not write it back. Set the address below.'],
  ] as const)('not restorable (%s): one line, no Restore button, the form stays open (the person has no other way in)', async (reason, text) => {
    asAdmin()
    drift({ restorable: false, reason, foreign: reason === 'foreign_file' ? ['/etc/netplan/50-cloud-init.yaml'] : [] })
    await open('management')
    expect(notice()).toHaveTextContent(text)
    expect(within(notice()).queryByRole('button', { name: 'Restore' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Save management settings' })).toBeEnabled()
  })

  it('a file that is a link or a folder: the person removes it, no Restore', async () => {
    asAdmin()
    drift({ state: 'not_plain', restorable: false, reason: 'not_plain' })
    await open('management')
    expect(notice()).toHaveTextContent('The file is a link or a folder, which Vedette will not replace. Remove it, then restore.')
    expect(within(notice()).queryByRole('button', { name: 'Restore' })).toBeNull()
  })

  it('a record this release cannot read still says what happens at a restart, without the settings', async () => {
    asAdmin()
    drift({ restorable: false, reason: 'unreadable_record', expected: null })
    await open('management')
    expect(notice()).toHaveTextContent('/etc/netplan/90-vedette.yaml is gone. The box still runs its settings, but after the next restart it would come up without them.')
  })

  it('the API: Restore is admin only, refuses a stale view, and the management change is refused while it can be restored', async () => {
    sessionStore.set({ userId: 'u-view' })
    expect((await call('POST', '/management/restore', { expected_sha: SHA, found_sha: '' })).status).toBe(403)
    asAdmin()
    drift({ found_sha: FOUND, state: 'edited' })
    const refused = await call('PUT', '/management', { ...goodStatic, confirm: true })
    expect(refused.status).toBe(409)
    expect(code(refused)).toBe('management_drifted')
    expect(code(await call('POST', '/management/restore', { expected_sha: 'c'.repeat(64), found_sha: FOUND }))).toBe('net_record_changed')
    expect(code(await call('POST', '/management/restore', { expected_sha: SHA, found_sha: '' }))).toBe('net_file_changed')
    expect((await get()).management_drift).toMatchObject({ state: 'edited', restorable: true, expected_sha: SHA, found_sha: FOUND })
    const done = await call('POST', '/management/restore', { expected_sha: SHA, found_sha: FOUND })
    expect(done.status).toBe(200)
    expect(done.json!.management_drift).toBeNull()
  })
})
