import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { http, HttpResponse } from 'msw'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { server } from '@/test/server'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { toggleFilter } from '@/test/filters'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { checkMuted, checkWindow } from '@/features/findings/checkMocks'
import { appliedStore, ensureBox, metaStore, snmpStore } from './mocks'
import { checkPoll, snmpWaitPoll } from './api'
import { isComputer, pageBadge, snmpWay, unmatchedLine, versionTarget, waysOf } from './CheckState'
import { windowsProductName } from './osChoices'
import { windowsBuildOnly, windowsVersion } from './validate'
import { clearsOf } from '@/features/findings/rest'
import type { StepRest } from '@/features/findings/types'
import type { DeviceDetail, DeviceRow } from './types'

// Every device says where its check stands (checked, checking, can't check, waiting for the data): a device never checked, or that
// Vedette cannot check, never reads like a clean one, on the Devices list, the device page and Home.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
const now = new Date().toISOString()
const obs = (value: string, source: 'passive' | 'nmap' | 'snmp' = 'passive') => ({ value, source, confidence: 0.8, seen_at: now })
const dev = (p: Partial<Asset> & { id: string }): Asset => ({
  site: 'hq', ip: '192.0.2.10', mac: '70:4c:a5:00:10:01', hostname: null, kind: 'unknown', vendor: null, model: null, os: null, software: [], services: [],
  first_seen: now, last_seen: now, approved: true, fragile: false, origin: 'discovered', ...p,
})
const line = (id: string, display: string, version: string | null) =>
  ({ id, display, vendor: 'Hikvision', product: 'IP Camera firmware', version, source: 'passive', confidence: 0.5, kev: [] }) as unknown as Asset['software'][number]

// a camera whose model is known and whose firmware version is not; a card maker alone; a phone; a camera with a firmware version
const CAM = dev({ id: 'a-chk-cam', ip: '192.0.2.11', mac: '70:4c:a5:00:10:11', hostname: 'CAM-YARD', kind: 'camera', vendor: obs('Hikvision'), model: obs('DS-2CD2043G2'), software: [line('s-chk-cam', 'Hikvision camera', null)] })
const BARE = dev({ id: 'a-chk-bare', ip: '192.0.2.12', mac: '70:4c:a5:00:10:12', hostname: 'odd-box', vendor: obs('Fortinet', 'nmap'), services: [{ port: 22, proto: 'tcp', name: 'ssh', source: 'nmap', confidence: 0.8 }] as Asset['services'] })
const PHONE = dev({ id: 'a-chk-phone', ip: '192.0.2.13', mac: '70:4c:a5:00:10:13', hostname: 'Pixel-9', kind: 'smartphone' })
const AP = dev({ id: 'a-chk-ap', ip: '192.0.2.14', mac: '70:4c:a5:00:10:14', hostname: 'AP-YARD', kind: 'ap', vendor: obs('Ubiquiti'), model: obs('U6 Lite') })

beforeEach(() => {
  ensureBox()
  sessionStore.set({ userId: 'u-admin' })
  checkWindow.ms = 0
  checkMuted.set({})
  assetsStore.update((l) => [...l.filter((a) => !a.id.startsWith('a-chk')), CAM, BARE, PHONE, AP])
})
afterEach(() => { checkWindow.ms = 0; checkPoll.page = 3_000 })

const get = async <R,>(path: string) => (await (await fetch(`${location.origin}/api/v1${path}`)).json()) as R

describe('the badge order of the device page (findings > checking > possible > can\'t check > clean)', () => {
  const check = (state: 'checking' | 'checked' | 'cannot_check' | 'waiting_data', muted = false) => ({ state, checked_at: null, late: false, muted, reason: state === 'cannot_check' ? 'version_unknown' as const : null })
  it('findings are never hidden by a check that runs; checking comes before possible; a hidden can\'t-check marker leaves none', () => {
    const exploited = { code: 'exploited' as const, count: 2 }
    const possible = { code: 'possible' as const, count: 3 }
    expect(pageBadge(exploited, null, check('checking'))).toEqual(exploited)
    expect(pageBadge(possible, null, check('checking'))).toEqual({ code: 'checking', count: 0 })
    expect(pageBadge(possible, null, check('waiting_data'))).toEqual({ code: 'checking', count: 0 })
    expect(pageBadge(possible, null, check('cannot_check'))).toEqual(possible)
    expect(pageBadge(null, null, check('cannot_check'))).toEqual({ code: 'cannot_check', count: 0 })
    expect(pageBadge(null, null, check('cannot_check', true))).toBeNull()
    expect(pageBadge(null, null, check('checked'))).toBeNull()
    // the summary not in yet: the badge the device read carried stands
    expect(pageBadge(undefined, { code: 'cannot_check', count: 0 }, check('cannot_check'))).toEqual({ code: 'cannot_check', count: 0 })
  })
})

describe('what to do, by what the device is', () => {
  const a = (p: Partial<DeviceDetail['asset']>) => ({ ...CAM, origin: 'discovered', is_box: false, ignored_at: null, ...p }) as unknown as DeviceDetail['asset']
  // only actions that can work for the device: SNMP and a scan need an address (the dead end: "turn on SNMP" on a device with no
  // IP). The agent is not a way of this list: the card offers it apart, only while the Sources row says no agent reports
  const guess = (kind: string) => ({ kind, confidence: 0.5, evidence: 'x', alternatives: [] })
  it.each([
    ['a phone Vedette knows nothing of: only Don\'t ask', { kind: 'smartphone' }, 'nothing_known', []],
    ['a phone whose model is known: its version', { kind: 'smartphone' }, 'version_unknown', ['version']],
    ['a camera with an address: firmware, SNMP, a scan', { kind: 'camera' }, 'version_unknown', ['version', 'snmp', 'scan']],
    ['a camera with no address: its firmware only', { kind: 'camera', ip: '' }, 'version_unknown', ['version']],
    ['a printer shown as "—" (no address): its firmware only', { kind: 'printer', ip: '—' }, 'version_unknown', ['version']],
    ['an access point: firmware, SNMP, a scan', { kind: 'ap' }, 'version_unknown', ['version', 'snmp', 'scan']],
    ['a workstation: its OS, a scan, never the agent', { kind: 'workstation' }, 'nothing_known', ['version', 'scan']],
    ['a computer with no address: its software typed', { kind: 'pc', ip: '' }, 'nothing_known', ['version']],
    ['a server: its version, a scan', { kind: 'server' }, 'version_unknown', ['version', 'scan']],
    ['a management card (iLO): SNMP, never the agent', { kind: 'bmc' }, 'version_unknown', ['version', 'snmp', 'scan']],
    ['an unknown device the rules take for a camera: no agent', { kind: 'unknown', guess: guess('camera') }, 'nothing_known', ['version', 'snmp', 'scan']],
    ['an unknown device the rules take for a switch (an iLO seen as one): no agent', { kind: 'unknown', guess: guess('switch') }, 'version_unknown', ['version', 'snmp', 'scan']],
    ['an unknown device with nothing guessed: its software and a scan', { kind: 'unknown' }, 'nothing_known', ['version', 'scan']],
    ['an unknown device that runs Windows: no agent either', { kind: 'unknown', os: obs('Microsoft Windows 11 Pro') }, 'version_unknown', ['version', 'scan']],
    ['an unknown device on BusyBox: no agent', { kind: 'unknown', os: obs('Linux (BusyBox)') }, 'version_unknown', ['version', 'scan']],
  ] as const)('%s', (_, asset, reason, ways) => {
    expect(waysOf(a(asset as Partial<DeviceDetail['asset']>), reason)).toEqual(ways)
  })
  it('Type the version opens the line with no version, else the OS a source read (filled in, a person confirms), else the software form searched for its model', () => {
    const d = (asset: Partial<DeviceDetail['asset']>, applied?: DeviceDetail['applied']) => ({ asset: a(asset), applied }) as unknown as DeviceDetail
    expect(versionTarget(d({}))).toMatchObject({ kind: 'line', sw: { id: 's-chk-cam' } })
    const reading = { value: 'UniFi AP firmware 6.6.77', source: 'recog' as const, value_key: 'x', text_kind: 'lldp' as const, certainty: 0.9, heard_at: now }
    expect(versionTarget(d({ software: [] }, { os: reading }))).toEqual({ kind: 'os', reading })
    expect(versionTarget(d({ software: [], vendor: obs('Ubiquiti'), model: obs('U6 Lite') } as Partial<DeviceDetail['asset']>))).toEqual({ kind: 'add', seed: 'Ubiquiti U6 Lite', maker: 'Ubiquiti' })
    // a Mac whose model is known and its OS not: the OS, never "Add its firmware" for "Mac14,2"
    expect(versionTarget(d({ kind: 'laptop', software: [], vendor: obs('Apple'), model: obs('Mac14,2') } as Partial<DeviceDetail['asset']>))).toEqual({ kind: 'os', empty: true })
    // every line has a version Vedette cannot match: the software form, the version it read filled in
    const fw = { ...line('s-chk-fw', 'Ubiquiti firmware', '6.7.57.15670'), vendor: 'Ubiquiti', product: 'Ubiquiti firmware' }
    expect(versionTarget(d({ kind: 'ap', software: [fw], vendor: obs('Ubiquiti'), model: obs('U6-Lite') } as unknown as Partial<DeviceDetail['asset']>)))
      .toEqual({ kind: 'add', seed: 'Ubiquiti U6-Lite', maker: 'Ubiquiti', version: '6.7.57.15670' })
  })
  it('of many lines with no version, Type the version opens the one the box says waits for its version, never the first one a CVE does not need', () => {
    const d = (asset: Partial<DeviceDetail['asset']>) => ({ asset: a(asset) }) as unknown as DeviceDetail
    const pc = d({ kind: 'laptop', software: [line('s-dec', 'Bandicam MPEG-1 Decoder', null), line('s-bat', 'BatteryBar', null), line('s-sync', 'Syncthing', null), line('s-chr', 'Chrome', '159.0')] } as unknown as Partial<DeviceDetail['asset']>)
    expect(versionTarget(pc, ['s-sync'])).toMatchObject({ kind: 'line', sw: { id: 's-sync' } })
    // a waiting line a person cannot correct, or one gone from the page, falls back to the next one the box names, then to the first line
    expect(versionTarget(pc, ['s-gone', 's-bat'])).toMatchObject({ kind: 'line', sw: { id: 's-bat' } })
    expect(versionTarget(pc, [])).toMatchObject({ kind: 'line', sw: { id: 's-dec' } })
  })
  it('what the card names of a version no data names: the line with its version, else the OS shown with one (never a fingerprint\'s guess)', () => {
    const d = (software: Asset['software']) => ({ asset: a({ software } as unknown as Partial<DeviceDetail['asset']>) }) as unknown as DeviceDetail
    expect(unmatchedLine(d([line('s1', 'Ubiquiti firmware', '6.7.57.15670')]))).toEqual({ display: 'Ubiquiti firmware', version: '6.7.57.15670' })
    expect(unmatchedLine(d([line('s1', 'Ubiquiti firmware', '6.7.57.15670'), line('s2', 'Hikvision camera', null)]))).toBeUndefined()
    expect(unmatchedLine(d([line('s1', 'FortiGate', 'latest')]))).toBeUndefined() // a version that does not compare is no version
    expect(unmatchedLine(d([]))).toBeUndefined()
    const os = (value: string, source: 'passive' | 'nmap') => ({ asset: a({ software: [], os: obs(value, source) } as unknown as Partial<DeviceDetail['asset']>) }) as unknown as DeviceDetail
    expect(unmatchedLine(os('Ubiquiti UniFi AP firmware 6.7.57.15670', 'passive'))).toEqual({ display: 'Ubiquiti UniFi AP firmware', version: '6.7.57.15670' })
    expect(unmatchedLine(os('Linux 4.15', 'nmap'))).toBeUndefined()
    expect(unmatchedLine(os('Linux', 'passive'))).toBeUndefined()
  })
})

describe('the check card\'s SNMP line reads the SNMP row the Sources card shows', () => {
  it.each([
    ['not set up: offer it', 'not_set_up', 'turnOn'],
    ['turned off: offer it again', 'off', 'turnOn'],
    ['set up, no read yet: waiting, never "turn on SNMP"', 'waiting', 'waiting'],
    ['set up, no answer: says so', 'not_answering', 'notAnswering'],
    ['answers with no version: says so', 'working', 'answers'],
    ['cannot work (no address): no SNMP line', 'no_address', null],
    ['module off: no SNMP line', 'module_off', null],
  ] as const)('%s', (_, state, way) => {
    expect(snmpWay({ state })).toBe(way)
  })
  it('no SNMP line while the row is not known (loading, or its read failed): never "turn on SNMP" by default; blocked when the box will not read it', () => {
    expect(snmpWay(undefined)).toBeNull()
    expect(snmpWay({ state: 'waiting' }, true)).toBe('blocked')
    expect(snmpWay({ state: 'not_answering' }, true)).toBe('notAnswering') // blocked speaks only while nothing was read
  })

  const snmpOn = (extra: Partial<Parameters<typeof snmpStore.set>[0][number]> = {}) => {
    modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: true } : m)))
    metaStore.update((m) => ({ ...m, [CAM.id]: { ...m[CAM.id], snmp_source: 'on' } }))
    snmpStore.update((l) => [...l.filter((x) => x.device_id !== CAM.id), {
      device_id: CAM.id, read_from: CAM.ip, read_from_default: true, version: 'v2c', username: null, auth: null, priv: null, port: 161, community: 'public-ro-1234',
      secret_lost: false, last_checked_at: null, last_answer_at: null, last_reason: null, answer: null, updated_at: now, ...extra }])
  }
  const snmpOff = () => {
    snmpStore.update((l) => l.filter((x) => x.device_id !== CAM.id))
    metaStore.update((m) => ({ ...m, [CAM.id]: { ...m[CAM.id], snmp_source: undefined } }))
  }
  let moduleWas = false
  beforeEach(() => { moduleWas = modulesStore.get().find((m) => m.id === 'sensor-active')?.enabled ?? false })
  afterEach(() => {
    snmpOff(); snmpWaitPoll.ms = 120_000; snmpWaitPoll.since.clear()
    modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: moduleWas } : m)))
  })

  it('while the sources cannot be read, no SNMP line: never a "turn on SNMP" the row did not say', async () => {
    snmpOn()
    server.use(http.get(`${location.origin}/api/v1/inventory/devices/${CAM.id}/sources`, () => HttpResponse.json({ error: { code: 'internal', message: 'x' } }, { status: 500 })))
    renderApp(`/devices/${CAM.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await new Promise((r) => setTimeout(r, 300))
    expect(within(card).queryByTestId('check-snmp')).toBeNull()
    expect(within(card).queryByRole('link', { name: 'turn on SNMP' })).toBeNull()
  })

  it('SNMP set up but its secret is gone: the card says the box does not read it now (the reason Sources shows), not "no read yet"', async () => {
    snmpOn({ secret_lost: true })
    renderApp(`/devices/${CAM.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-snmp')).toHaveTextContent('SNMP is set up, but Vedette does not read this device now. See why'), T)
    expect(within(card).getByTestId('check-snmp')).not.toHaveTextContent('no read yet')
  })

  it('a row that stays waiting is read again only for a while, then the page stops asking', async () => {
    snmpOn()
    checkPoll.page = 50
    snmpWaitPoll.ms = 400
    let reads = 0
    const count = ({ request }: { request: Request }) => { if (new URL(request.url).pathname.endsWith(`/devices/${CAM.id}/sources`)) reads++ }
    server.events.on('request:start', count)
    try {
      renderApp(`/devices/${CAM.id}`, { role: 'operator' })
      const card = await screen.findByTestId('check-card', undefined, T)
      await waitFor(() => expect(within(card).getByTestId('check-snmp')).toHaveTextContent('SNMP is on: no read yet.'), T)
      await waitFor(() => expect(reads).toBeGreaterThan(3), T) // it polls while waiting
      await new Promise((r) => setTimeout(r, 700)) // past the bound
      const after = reads
      await new Promise((r) => setTimeout(r, 500))
      expect(reads).toBe(after) // and then stops
    } finally {
      server.events.removeListener('request:start', count)
    }
  })

  it('SNMP turned on for a camera: the card says it waits for the first read, then that the device does not answer, as Sources does', async () => {
    const was = modulesStore.get().find((m) => m.id === 'sensor-active')?.enabled ?? false
    try {
      modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: true } : m)))
      checkPoll.page = 200
      // set up from its page turns its SNMP on (this test address is outside the LAN ranges, where it is off by default)
      metaStore.update((m) => ({ ...m, [CAM.id]: { ...m[CAM.id], snmp_source: 'on' } }))
      const set = (last_reason: 'no_answer' | null) => snmpStore.update((l) => [...l.filter((x) => x.device_id !== CAM.id), {
        device_id: CAM.id, read_from: CAM.ip, read_from_default: true, version: 'v2c', username: null, auth: null, priv: null, port: 161, community: 'public-ro-1234',
        secret_lost: false, last_checked_at: last_reason ? now : null, last_answer_at: null, last_reason, answer: null, updated_at: now }])
      set(null)
      renderApp(`/devices/${CAM.id}`, { role: 'operator' })
      const card = await screen.findByTestId('check-card', undefined, T)
      await waitFor(() => expect(within(card).getByTestId('check-snmp')).toHaveTextContent('SNMP is on: no read yet. Check now'), T)
      expect(within(card).queryByRole('link', { name: 'turn on SNMP' })).toBeNull()
      // the read comes back with no answer: the card follows the same row, with no reload
      set('no_answer')
      await waitFor(() => expect(within(card).getByTestId('check-snmp')).toHaveTextContent('SNMP is on, but the device does not answer.'), T)
      expect(within(card).getByRole('link', { name: 'Check its SNMP settings' })).toHaveAttribute('href', expect.stringContaining('#sources'))
    } finally {
      snmpStore.update((l) => l.filter((x) => x.device_id !== CAM.id))
      metaStore.update((m) => ({ ...m, [CAM.id]: { ...m[CAM.id], snmp_source: undefined } }))
      modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: was } : m)))
    }
  })
})

describe('Devices list: every device says where its check stands', () => {
  it('a version no data names reads "Can\'t match yet" in the list as on its page, from the one reason the box sends (never "Version unknown")', async () => {
    const LOBBY = dev({ id: 'a-chk-lobby', ip: '192.0.2.18', mac: '70:4c:a5:00:10:18', hostname: 'AP-LOBBY', kind: 'ap', vendor: obs('Ubiquiti'), model: obs('U6-Lite'),
      software: [{ ...line('s-chk-lobby', 'Ubiquiti firmware', '6.7.57.15670'), vendor: 'Ubiquiti', product: 'Ubiquiti firmware' }] })
    assetsStore.update((l) => [...l, LOBBY])
    const row = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items.find((d) => d.id === LOBBY.id)!
    expect([row.check?.state, row.check?.reason]).toEqual(['cannot_check', 'not_matched'])
    renderApp('/devices')
    const table = await screen.findByRole('table', { name: 'Device list' }, T)
    await waitFor(() => expect(within(table).getByRole('link', { name: /^Can't match yet: open the device/ })).toHaveAttribute('href', `/devices/${LOBBY.id}`), T)
    expect(within(table).queryByRole('link', { name: /^Version unknown: open the device AP-LOBBY/ })).toBeNull()
  })

  it('Version unknown (amber), Not checked (grey), a green tick when checked clean, a spinner beside findings checked again, Checking, Waiting for data, a hidden marker quietly', async () => {
    const real = await get<{ items: DeviceRow[] }>('/inventory/devices')
    const at = new Date(Date.now() - 5 * 60_000).toISOString()
    const red = real.items.find((d) => d.risk?.code === 'exploited')!
    const clean = real.items.find((d) => d.check?.state === 'checked' && !d.risk)!
    const patch: Record<string, Partial<DeviceRow>> = {
      [red.id]: { check: { state: 'checking', checked_at: at, late: false, muted: false, reason: null } },
      [PHONE.id]: { risk: { code: 'checking', count: 0 }, check: { state: 'waiting_data', checked_at: null, late: false, muted: false, reason: null } },
      [AP.id]: { risk: null, check: { state: 'cannot_check', checked_at: at, late: false, muted: true, reason: 'version_unknown' } },
      [BARE.id]: { risk: { code: 'checking', count: 0 }, check: { state: 'checking', checked_at: at, late: true, muted: false, reason: null } },
    }
    server.use(http.get(`${location.origin}/api/v1/inventory/devices`, () => HttpResponse.json({ ...real, items: real.items.map((d) => ({ ...d, ...patch[d.id] })) })))
    renderApp('/devices')
    const table = await screen.findByRole('table', { name: 'Device list' }, T)
    const row = (name: string) => within(table).getAllByRole('row').find((r) => within(r).queryByRole('link', { name }))!
    await waitFor(() => expect(within(row('CAM-YARD')).getByRole('link', { name: /^Version unknown: open the device/ })).toHaveAttribute('href', `/devices/${CAM.id}`), T)
    expect(row('CAM-YARD').querySelector('[data-detail="version_unknown"]')).not.toBeNull()
    // a late check: the same badge code, worded "Check is late", never an endless spinner
    expect(within(row('odd-box')).getByText('Check is late')).toBeInTheDocument()
    expect(row('odd-box').querySelector('[data-detail="late"]')).not.toBeNull()
    expect(within(row('Pixel-9')).getByText('Waiting for data')).toBeInTheDocument()
    expect(within(row('AP-YARD')).getByText('Not checked')).toHaveAttribute('data-risk', 'muted')
    // a device with findings keeps its findings badge while it is checked again, with a spinner beside it
    const redRow = within(table).getAllByRole('row').find((r) => r.querySelector(`a[href="/devices/${red.id}?tab=findings&status=exploited"]`))!
    expect(within(redRow).getByTestId('rechecking')).toHaveTextContent('Checking again')
    // a device that cannot be checked while its badge says what was found (maybe affected): a mark says it too
    const both = real.items.find((d) => d.check?.state === 'cannot_check' && !d.check.muted && d.risk && d.risk.code !== 'cannot_check' && !patch[d.id])!
    const bothRow = within(table).getAllByRole('row').find((r) => r.querySelector(`a[href^="/devices/${both.id}"]`))!
    expect(within(bothRow).getByTestId('cannot-check-mark')).toHaveTextContent(/Version unknown|Not checked/)
    // a clean device that was checked says so, it does not read like one never checked ("–")
    const cleanRow = within(table).getAllByRole('row').find((r) => r.querySelector(`a[href="/devices/${clean.id}"]`))!
    expect(cleanRow.querySelector('[data-risk="checked"]')).toHaveTextContent('Checked') // a word, not a bare tick
    await expectNoA11yViolations()
  })

  it('"Can\'t check" is one set everywhere: the filter, Home\'s count and its link, a device whose badge is a finding badge included', async () => {
    const user = userEvent.setup()
    const rows = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items
    const cannot = rows.filter((d) => d.check?.state === 'cannot_check' && !d.check.muted)
    // the sample has can't-check devices whose badge says something else (maybe affected, older build only)
    expect(cannot.some((d) => d.risk && d.risk.code !== 'cannot_check')).toBe(true)
    const o = await get<{ devices: { check: { cannot_check: number } } }>('/findings/overview')
    expect(o.devices.check.cannot_check).toBe(cannot.length)
    renderApp('/devices')
    const table = await screen.findByRole('table', { name: 'Device list' }, T)
    await toggleFilter(user, new RegExp(`^Can't check ${cannot.length}$`))
    await waitFor(() => expect(within(table).getAllByRole('row')).toHaveLength(cannot.length + 1), T)
    for (const d of cannot) expect(within(table).getAllByRole('row').some((r) => r.querySelector(`a[href="/devices/${d.id}"]`))).toBe(true)
  })
})

describe('Device page: the check card, the Findings tab and the summary line', () => {
  it('a device that cannot be checked never says "No open findings": its card says why and what to do', async () => {
    renderApp(`/devices/${CAM.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Vedette can\'t check this device yet')
    expect(card).toHaveTextContent('Known: Hikvision DS-2CD2043G2. Missing: which version it runs.')
    expect(within(card).getByRole('link', { name: 'turn on SNMP' })).toHaveAttribute('href', expect.stringContaining('#sources'))
    // the card is the Findings tab's own content, where the findings would be: never a banner over the page
    expect(document.getElementById('device-findings')).toContainElement(card)
    expect(screen.queryByText('No open findings')).toBeNull()
    expect(screen.queryByTestId('checked-when')).toBeNull()
    await expectNoA11yViolations()
  })

  it('one line waits for its version while another has one: the card names that line, never the device, and Type the version opens it', async () => {
    const user = userEvent.setup()
    const FW = dev({ id: 'a-chk-fw', ip: '192.0.2.17', mac: '70:4c:a5:00:10:17', hostname: 'FW-EDGE', kind: 'firewall', vendor: obs('Fortinet'), model: obs('FortiGate 60F'),
      software: [{ ...line('s-chk-fos', 'FortiOS', '7.2.5'), vendor: 'Fortinet', product: 'FortiOS' }, { ...line('s-chk-ems', 'FortiClient EMS', null), vendor: 'Fortinet', product: 'FortiClient EMS' }] })
    assetsStore.update((l) => [...l, FW])
    const real = await get<Record<string, unknown>>(`/inventory/devices/${FW.id}`)
    // the box: a line waits for its version, so the device cannot be checked (whatever its other lines found)
    server.use(http.get(`${location.origin}/api/v1/inventory/devices/${FW.id}`, () => HttpResponse.json({ ...real, check: { state: 'cannot_check', checked_at: now, late: false, muted: false, reason: 'version_unknown' } })))
    renderApp(`/devices/${FW.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Known: FortiClient EMS. Missing: which version it runs.')
    expect(card).not.toHaveTextContent('FortiGate 60F')
    await user.click(within(card).getByRole('button', { name: 'Type the version' }))
    expect(await screen.findByRole('dialog', undefined, T)).toHaveTextContent('FortiClient EMS')
  })

  it('a device that cannot be checked and has CVEs nothing decided: never "No open findings"; the not-checked state and the link to them', async () => {
    const nvr = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items.find((d) => d.check?.state === 'cannot_check' && d.risk?.code === 'possible')!
    renderApp(`/devices/${nvr.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(document.getElementById('device-findings')).toContainElement(card)
    expect(screen.queryByText('No open findings')).toBeNull()
    expect(screen.getByRole('link', { name: '4 are not decided yet, not counted as open' })).toHaveAttribute('href', expect.stringContaining('tab=possible'))
  })

  it('a firmware the page shows with its version: the card never says the version is missing; Pick its product opens the form with that version filled in', async () => {
    const user = userEvent.setup()
    const U6 = dev({ id: 'a-chk-u6', ip: '192.0.2.17', mac: '70:4c:a5:00:10:17', hostname: 'U6-LOBBY', kind: 'ap', vendor: obs('Ubiquiti'), model: obs('U6-Lite'),
      os: obs('Ubiquiti UniFi AP firmware 6.7.57.15670'), software: [{ ...line('s-chk-u6', 'Ubiquiti firmware', '6.7.57.15670'), vendor: 'Ubiquiti', product: 'Ubiquiti firmware' }] })
    assetsStore.update((l) => [...l, U6])
    renderApp(`/devices/${U6.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Known: Ubiquiti firmware 6.7.57.15670. Vedette can\'t match that product yet.')
    expect(card).not.toHaveTextContent(/Missing|no version/)
    expect(screen.getByRole('main').querySelector('[data-detail="not_matched"]')).toHaveTextContent('Can\'t match yet')
    expect(screen.queryByText('Version unknown')).toBeNull()
    expect(document.getElementById('device-findings')).toContainElement(card)
    await user.click(within(card).getByRole('button', { name: 'Pick its product' }))
    const dialog = await screen.findByRole('dialog', { name: 'Pick its product' }, T)
    expect(within(dialog).getByRole('textbox', { name: /^Version/ })).toHaveValue('6.7.57.15670')
    // "Ubiquiti U6-Lite" names no product: the maker is searched instead, so the person has a list to pick from
    await waitFor(() => expect(within(dialog).getByRole('combobox')).toHaveValue('Ubiquiti'), T)
  })

  it('the header never says the first fix clears a CVE it leaves to another fix: "clears 1 of 3", as the By-fix card says', async () => {
    type Block = { fix: { version: string | null } & Record<string, unknown>; findings: { rest_fix: unknown; cve: string; id: string }[]; rest: unknown[]; cause: string; cause_rest: boolean }
    type Cards = { items: { device: { id: string }; blocks: Block[] }[] }
    const real = await get<Cards>('/findings/devices?limit=100')
    const card = real.items.find((c) => c.blocks[0] && c.blocks[0].fix.version && c.blocks[0].findings.length > 0)!
    const b0 = card.blocks[0]!
    const row = b0.findings[0]!
    const other = { ...b0.fix, key: 'other', version: '99.1' }
    // three rows: the release fixes the first; two need another release
    const block: Block = { ...b0, findings: [{ ...row, rest_fix: null }, { ...row, id: `${row.id}-2`, cve: 'CVE-2026-000002', rest_fix: other }, { ...row, id: `${row.id}-3`, cve: 'CVE-2026-000003', rest_fix: other }],
      rest: [{ fix: other, findings: 2 }], cause: row.cve, cause_rest: false }
    server.use(http.get(`${location.origin}/api/v1/findings/devices`, () => HttpResponse.json({ ...real, items: real.items.map((c) => (c.device.id === card.device.id ? { ...c, blocks: [block, ...c.blocks.slice(1)] } : c)) })))
    renderApp(`/devices/${card.device.id}`, { role: 'operator' })
    expect(await screen.findByText(/This update clears 1 of 3\./, undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(/clears 3 CVEs/)).toBeNull()
    // the one count both read: what is not left to another fix
    expect(clearsOf(3, block.rest as StepRest[])).toEqual({ cleared: 1, total: 3 })
    expect(clearsOf(2, [{ fix: other, findings: 5 }] as unknown as StepRest[])).toEqual({ cleared: 0, total: 2 })
  })

  it('a device Vedette knows nothing about: grey, and a phone gets only Don\'t ask', async () => {
    renderApp(`/devices/${PHONE.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Vedette doesn\'t know what runs on it')
    expect(within(card).getByRole('button', { name: 'Don\'t ask' })).toBeEnabled()
    expect(within(card).queryByRole('button', { name: /version|Add|Check/ })).toBeNull()
    expect(within(card).queryByRole('link')).toBeNull()
  })

  it('typing the version shows Checking, then the device is checked, with no reload', async () => {
    const user = userEvent.setup()
    checkPoll.page = 200
    renderApp(`/devices/${CAM.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    checkWindow.ms = 1200 // the mock's match takes a moment from here on
    await user.click(within(card).getByRole('button', { name: 'Type the version' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    await user.type(within(dialog).getByRole('textbox', { name: /^Version/ }), '5.7.3')
    await user.click(within(dialog).getByRole('button', { name: 'Save version' }))
    await user.click(await within(dialog).findByRole('button', { name: 'Done' }, T))
    expect(await screen.findByTestId('check-progress', undefined, T)).toHaveTextContent('Checking against exploited CVEs…')
    expect(screen.queryByTestId('check-card')).toBeNull()
    expect(await screen.findByTestId('checked-when', undefined, T)).toHaveTextContent(/^Checked /)
    expect(screen.queryByTestId('check-progress')).toBeNull()
    expect(screen.getByTestId('check-status')).toHaveTextContent(/^Checked /) // a screen reader hears the result
  })

  it('a version a source read is offered filled in, with where it comes from; a person still confirms it', async () => {
    const user = userEvent.setup()
    appliedStore.set({ [AP.id]: { os: { value: 'UniFi AP firmware 6.6.77', source: 'recog', value_key: 'unifi', text_kind: 'lldp', certainty: 0.85, heard_at: now } } })
    renderApp(`/devices/${AP.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(within(card).getByTestId('check-reading')).toHaveTextContent('It reads UniFi AP firmware 6.6.77 from its LLDP announcement, not confirmed.')
    // the reading is the version: the card never says the version is missing beside it
    expect(card).toHaveTextContent('Known: Ubiquiti U6 Lite.')
    expect(card).not.toHaveTextContent(/Missing|no version/)
    await user.click(within(card).getByRole('button', { name: 'Confirm the version' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    expect(within(dialog).getAllByRole('textbox').some((x) => (x as HTMLInputElement).value === 'UniFi AP firmware 6.6.77')).toBe(true)
    appliedStore.set({})
  })

  it('Don\'t ask hides the marker (a light mute, never ignore): the card says so quietly, Show again brings it back', async () => {
    const user = userEvent.setup()
    renderApp(`/devices/${BARE.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await user.click(within(card).getByRole('button', { name: 'Don\'t ask' }))
    await waitFor(() => expect(screen.getByTestId('check-card')).toHaveTextContent('Not checked'), T)
    // one quiet line, not a card: no title, no explanation on screen
    expect(screen.getByTestId('check-card').tagName).toBe('P')
    expect(screen.getByTestId('check-card')).not.toHaveTextContent('Vedette')
    const row = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items.find((d) => d.id === BARE.id)!
    expect([row.risk, row.check?.state, row.check?.muted, row.ignored_at ?? null]).toEqual([null, 'cannot_check', true, null])
    await user.click(within(screen.getByTestId('check-card')).getByRole('button', { name: 'Show again' }))
    await waitFor(() => expect(screen.getByTestId('check-card')).toHaveTextContent('Vedette doesn\'t know what runs on it'), T)
  })

  it('no card on a device that can be checked, nor on one not added yet (the box sends it no check state)', async () => {
    assetsStore.update((l) => [...l, dev({ id: 'a-chk-ok', ip: '192.0.2.15', mac: '70:4c:a5:00:10:15', hostname: 'CAM-OK', kind: 'camera', software: [line('s-chk-ok', 'Hikvision camera', '5.7.3')] }),
      dev({ id: 'a-chk-new', ip: '192.0.2.16', mac: '70:4c:a5:00:10:16', hostname: 'CAM-NEW', kind: 'camera', approved: false, model: obs('DS-2CD2043G2') })])
    for (const id of ['a-chk-ok', 'a-chk-new']) {
      const { unmount } = renderApp(`/devices/${id}`, { role: 'operator' })
      expect(await screen.findByRole('heading', { level: 1 }, T)).toBeInTheDocument()
      expect(screen.queryByTestId('check-card')).toBeNull()
      unmount()
    }
  })

  it('a viewer sees the card with its actions off and the reason', async () => {
    renderApp(`/devices/${CAM.id}`, { role: 'viewer' })
    const card = await screen.findByTestId('check-card', undefined, T)
    for (const name of ['Type the version', 'Don\'t ask']) expect(within(card).getByRole('button', { name })).toBeDisabled()
  })
})

describe('a computer Vedette has read nothing installed on: its system name alone checks nothing', () => {
  const PC = dev({ id: 'a-chk-win', ip: '192.0.2.18', mac: '70:4c:a5:00:10:18', hostname: 'DESKTOP-5PH', kind: 'pc', vendor: obs('Intel Corporate'), os: obs('Microsoft Windows 11', 'snmp') })
  const LINUX = dev({ id: 'a-chk-ubu', ip: '192.0.2.19', mac: '70:4c:a5:00:10:19', hostname: 'srv-01', kind: 'server', os: obs('Ubuntu 24.04 LTS', 'snmp') })
  // the sample box starts with the agent module off
  beforeEach(() => {
    assetsStore.update((l) => [...l, PC, LINUX])
    modulesStore.update((l) => l.map((m) => (m.id === 'agent-intake' ? { ...m, enabled: true } : m)))
  })

  it('Windows: the agent first, else the build typed; no product to pick, no scan, nothing searched for the network card\'s maker', async () => {
    const user = userEvent.setup()
    renderApp(`/devices/${PC.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Known: Microsoft Windows 11. To check Windows, Vedette needs its full build: the agent reads it, or winver shows it.')
    expect(await within(card).findByRole('button', { name: 'Install osquery' }, T)).toBeEnabled()
    expect(within(card).queryByRole('button', { name: /Pick its product|Check this device now/ })).toBeNull()
    await expectNoA11yViolations()
    await user.click(within(card).getByRole('button', { name: 'Type the build' }))
    const dialog = await screen.findByRole('dialog', { name: 'Type its Windows build' }, T)
    await waitFor(() => expect(within(dialog).getByRole('combobox')).toHaveValue('Windows 11'), T)
    expect(within(dialog).getByRole('textbox', { name: /^Version/ })).toHaveValue('')
    expect(dialog).toHaveTextContent('Run winver on the machine')
  })

  it('the agent install opens for this device; a person who cannot make a token sees it off with why', async () => {
    const user = userEvent.setup()
    const admin = renderApp(`/devices/${PC.id}`, { role: 'admin' })
    await user.click(await within(await screen.findByTestId('check-card', undefined, T)).findByRole('button', { name: 'Install osquery' }, T))
    expect(await screen.findByRole('dialog', { name: /^Install osquery on/ }, T)).toBeInTheDocument()
    admin.unmount()
    renderApp(`/devices/${PC.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(await within(card).findByRole('button', { name: 'Install osquery' }, T)).toBeDisabled()
  })

  it('another system: its installed software, typed or read by the agent; a scan stays', async () => {
    renderApp(`/devices/${LINUX.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(await within(card).findByRole('button', { name: 'Install osquery' }, T)).toBeEnabled()
    expect(card).toHaveTextContent('Known: Ubuntu 24.04 LTS. To check it, Vedette needs the software installed on it: the agent reads that.')
    expect(within(card).getByRole('button', { name: 'Add what runs on it' })).toBeEnabled()
    expect(card).not.toHaveTextContent(/can't match that product/)
  })

  it('a machine whose agent already reports is never told to install one', async () => {
    const real = await get<{ rows: { source: string }[] }>(`/inventory/devices/${PC.id}/sources`)
    server.use(http.get(`${location.origin}/api/v1/inventory/devices/${PC.id}/sources`, () =>
      HttpResponse.json({ ...real, rows: real.rows.map((r) => (r.source === 'agent' ? { ...r, agent: 'osquery', state: 'reporting', action: 'check' } : r)) })))
    renderApp(`/devices/${PC.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByRole('button', { name: 'Type the build' })).toBeEnabled(), T)
    expect(within(card).queryByRole('button', { name: /osquery|agent setup/ })).toBeNull()
  })

  it('the OS dialog says before the save that the name alone will not let the device be checked', async () => {
    const user = userEvent.setup()
    const BLANK = dev({ id: 'a-chk-blank', ip: '192.0.2.20', mac: '70:4c:a5:00:10:20', hostname: 'pc-blank', kind: 'pc' })
    assetsStore.update((l) => [...l, BLANK])
    renderApp(`/devices/${BLANK.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await user.click(within(card).getByRole('button', { name: 'Add its OS' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    await user.click(within(dialog).getByRole('radio', { name: /Choose from the list/ }))
    await user.selectOptions(within(dialog).getByRole('combobox', { name: /System/ }), 'Windows')
    await user.selectOptions(within(dialog).getByRole('combobox', { name: /Release|Version/ }), '11')
    expect(within(dialog).getByTestId('os-needs-more')).toHaveTextContent('it also needs the full Windows build')
  })

  it('a Mac known by its maker or model alone is offered no agent: there is none for macOS', async () => {
    const MAC = dev({ id: 'a-chk-mac', ip: '192.0.2.22', mac: '70:4c:a5:00:10:22', hostname: 'mac-01', kind: 'laptop', vendor: obs('Apple, Inc.'), model: obs('Mac14,2') })
    assetsStore.update((l) => [...l, MAC])
    renderApp(`/devices/${MAC.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    // the Windows PC's card shows the agent in the same box, so the rows are read by the time the card settles
    await waitFor(() => expect(within(card).getByRole('button', { name: 'Add its OS' })).toBeEnabled(), T)
    await expect(within(card).findByRole('button', { name: 'Install osquery' }, { timeout: 1000 })).rejects.toThrow()
  })

  it('a Windows build read over the network waits for its monthly revision: Type the build opens that line, never a product', async () => {
    const user = userEvent.setup()
    const NET = dev({ id: 'a-chk-ntlm', ip: '192.0.2.23', mac: '70:4c:a5:00:10:23', hostname: 'pc-ntlm', kind: 'pc',
      software: [{ ...line('s-chk-ntlm', 'Windows (build 26100)', '10.0.26100'), vendor: 'microsoft', product: 'Windows (build 26100)', source: 'nmap' }] })
    assetsStore.update((l) => [...l, NET])
    renderApp(`/devices/${NET.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('Known: Windows (build 26100). To check Windows, Vedette needs its full build')
    expect(await within(card).findByRole('button', { name: 'Install osquery' }, T)).toBeEnabled()
    expect(within(card).queryByRole('button', { name: /firmware|Pick its product|Check this device now/ })).toBeNull()
    await user.click(within(card).getByRole('button', { name: 'Type the build' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    expect(dialog).toHaveTextContent('Run winver on the machine')
    expect(within(dialog).getByRole('textbox', { name: /^Version/ })).toHaveValue('10.0.26100')
  })

  it('a computer whose software no data names keeps the name and version read in the product form', () => {
    const server = { asset: { ...LINUX, vendor: obs('Intel Corporate'), software: [line('s-acme', 'Acme httpd', '3.2')] } } as unknown as DeviceDetail
    expect(versionTarget(server)).toEqual({ kind: 'add', seed: 'Acme httpd', version: '3.2' })
  })

  it('a product a person already picked is never asked to be picked again', async () => {
    const PAN = dev({ id: 'a-chk-picked', ip: '192.0.2.21', mac: '70:4c:a5:00:10:21', hostname: 'AP-PICKED', kind: 'ap',
      software: [{ ...line('s-chk-picked', 'Ubiquiti firmware', '6.7.57'), vendor: 'Ubiquiti', product: 'Ubiquiti firmware', source: 'manual' }] })
    assetsStore.update((l) => [...l, PAN])
    renderApp(`/devices/${PAN.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    expect(card).toHaveTextContent('You picked Ubiquiti firmware 6.7.57.')
    expect(within(card).getByRole('button', { name: 'Edit your pick' })).toBeEnabled()
    expect(within(card).queryByRole('button', { name: 'Pick its product' })).toBeNull()
  })

  it('what a computer is, the Windows product searched, and the build as winver shows it', () => {
    const a = (p: Record<string, unknown>) => ({ ...PC, vendor: null, os: null, ...p }) as unknown as DeviceDetail['asset']
    expect(isComputer(a({ kind: 'pc' }))).toBe(true)
    expect(isComputer(a({ kind: 'unknown', os: obs('Microsoft Windows 10') }))).toBe(true)
    expect(isComputer(a({ kind: 'unknown', os: obs('Linux (BusyBox)') }))).toBe(false)
    expect(isComputer(a({ kind: 'unknown', os: obs('Linux 5.15') }))).toBe(false)
    for (const os of ['Alpine Linux 3.22', 'Oracle Linux 9', 'Amazon Linux 2023', 'openSUSE Leap 16']) expect(isComputer(a({ kind: 'unknown', os: obs(os) })), os).toBe(true)
    expect(windowsBuildOnly('Windows 11 23H2 / Server 2022', '10.0.22631')).toBe(true)
    expect(windowsBuildOnly('Windows 11', '10.0.22631.4460')).toBe(false)
    expect(windowsVersion('Windows (build 26100)', '26100.7092')).toBe('10.0.26100.7092')
    expect(isComputer(a({ kind: 'firewall', os: obs('FortiOS') }))).toBe(false)
    expect(isComputer(a({ kind: 'bmc' }))).toBe(false)
    expect(['Microsoft Windows 11', 'Microsoft Windows', 'Microsoft Windows Server 2022', 'Ubuntu 24.04'].map(windowsProductName)).toEqual(['Windows 11', 'Windows', 'Windows Server 2022', undefined])
    expect(windowsVersion('Windows 11', '26100.7092')).toBe('10.0.26100.7092')
    expect(windowsVersion('Windows Server 2022', '20348.3453')).toBe('10.0.20348.3453')
    expect(windowsVersion('Windows 11', '23H2')).toBe('23H2')
    expect(windowsVersion('Windows Admin Center', '26100.1')).toBe('26100.1')
    expect(windowsVersion('nginx', '26100.7092')).toBe('26100.7092')
  })
})

describe('Home: the clean claim names its scope', () => {
  it('with devices Vedette cannot check, no "All clear": one line of the check states, the can\'t-check part a link to them, and no second total that would disagree with the tile\'s', async () => {
    const o = await get<{ devices: { total: number; check: { checked: number; checking: number; cannot_check: number; muted: number } } }>('/findings/overview')
    const c = o.devices.check
    expect(c.cannot_check).toBeGreaterThanOrEqual(4)
    expect(c.checked + c.checking + c.cannot_check + c.muted).not.toBe(o.devices.total) // the box is in devices.total, not in the check counts
    renderApp('/')
    const line = await screen.findByTestId('home-coverage', undefined, T)
    const want = [`${c.checked} checked`, c.checking ? `${c.checking} checking` : '', `${c.cannot_check} can't check yet`, c.muted ? `${c.muted} not asked` : ''].filter(Boolean).join(' · ')
    expect(line).toHaveTextContent(new RegExp(`^${want}$`))
    expect(line).not.toHaveTextContent(/ of \d/) // never "8 of 28" under the tile's "7 of 29"
    const fix = within(line).getByRole('link')
    expect(fix).toHaveTextContent(`${c.cannot_check} can't check yet`)
    expect(fix).toHaveAttribute('href', '/devices?q=check%3Acannot_check')
    expect(fix).toHaveClass('link') // visibly a link
    expect(screen.queryByText('All clear')).toBeNull()
  })

  it('every state with devices is one part of the line; a part with none is left out', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, devices: { ...real.devices, check: { checked: 8, checking: 2, cannot_check: 20, muted: 3 } } })))
    renderApp('/')
    expect(await screen.findByTestId('home-coverage', undefined, T)).toHaveTextContent(/^8 checked · 2 checking · 20 can't check yet · 3 not asked$/)
  })

  it('Calm headline: scoped to the checked devices, with how many cannot be checked and Show them', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 6, checking: 0, cannot_check: 38, muted: 0 } } })))
    renderApp('/')
    expect(await screen.findByText('Not every device checked', undefined, T)).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/on the checked devices$/)
    expect(screen.getByText(/^38 devices can't be checked yet/)).toBeInTheDocument()
    expect(screen.getByTestId('home-cannot-check')).toHaveAttribute('href', '/devices?q=check%3Acannot_check')
    expect(screen.queryByText('All clear')).toBeNull()
    // the headline says the 38: the Devices tile keeps the checked part and leaves that one out (each fact once per page)
    const line = await screen.findByTestId('home-coverage', undefined, T)
    expect(line).toHaveTextContent(/^6 checked$/)
    expect(within(line).queryByRole('link')).toBeNull()
    expect(screen.getAllByText(/38/).filter((x) => /can't/.test(x.textContent ?? ''))).toHaveLength(1)
  })

  it('a first fix as the headline: the Devices tile says the can\'t-check part itself, a link to those devices', async () => {
    const real = await get<Record<string, unknown> & { first: unknown[]; devices: Record<string, unknown> }>('/findings/overview')
    expect(real.first.length).toBeGreaterThan(0)
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, devices: { ...real.devices, check: { checked: 6, checking: 1, cannot_check: 38, muted: 0 } } })))
    renderApp('/')
    const line = await screen.findByTestId('home-coverage', undefined, T)
    expect(line).toHaveTextContent(/^6 checked · 1 checking · 38 can't check yet$/)
    expect(within(line).getByRole('link')).toHaveTextContent('38 can\'t check yet')
  })

  it('devices a person chose not to be asked about are not checked either: no "All clear", the summary names the scope', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 6, checking: 0, cannot_check: 0, muted: 3 } } })))
    renderApp('/')
    expect(await screen.findByText('Not every device checked', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('All clear')).toBeNull()
    expect(screen.getByText('6 checked · 3 not checked, you chose not to be asked')).toBeInTheDocument()
    // the headline says both counts: the Devices tile says neither again
    expect(screen.queryByTestId('home-coverage')).toBeNull()
    expect(screen.queryByText(/not asked/)).toBeNull()
  })

  it('devices still checking: the headline says how many, the Devices tile keeps only the checked part', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 8, checking: 2, cannot_check: 0, muted: 0 } } })))
    renderApp('/')
    expect(await screen.findByText('Vedette is still checking 2 devices.', undefined, T)).toBeInTheDocument()
    expect(await screen.findByTestId('home-coverage', undefined, T)).toHaveTextContent(/^8 checked$/)
    expect(screen.queryByText(/2 checking/)).toBeNull()
  })

  it('every device checked: All clear stays', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 12, checking: 0, cannot_check: 0, muted: 0 } } })))
    renderApp('/')
    expect(await screen.findByText('All clear', undefined, T)).toBeInTheDocument()
    expect(screen.getByTestId('home-coverage')).toHaveTextContent(/^12 checked$/)
    expect(within(screen.getByTestId('home-coverage')).queryByRole('link')).toBeNull()
  })
})

describe('Add forms ask the version', () => {
  it('left empty, the device is added and the outcome says it cannot be checked until a version is known', async () => {
    const user = userEvent.setup()
    renderApp(`/devices/${PHONE.id}?tab=software`, { role: 'operator' })
    await user.click(await screen.findByRole('button', { name: 'Add software' }, T))
    const dialog = await screen.findByRole('dialog', undefined, T)
    expect(dialog).toHaveTextContent('Leave it empty if you don\'t know it: Vedette then marks its version unknown until you add it.')
    await user.type(within(dialog).getByRole('combobox'), 'FortiGate')
    await user.click(await within(dialog).findByRole('option', { name: /FortiGate/ }, T))
    await user.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(await screen.findByText(/Without its version Vedette can't check it yet/, undefined, T)).toBeInTheDocument()
  })
})

describe('Undo of "Don\'t ask"', () => {
  it('a refused undo is said', async () => {
    const user = userEvent.setup()
    const nvr = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items.find((d) => d.check?.state === 'cannot_check' && !d.check.muted)!
    renderApp(`/devices/${nvr.id}`, { role: 'operator' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await user.click(within(card).getByRole('button', { name: "Don't ask" }))
    const undo = await screen.findByRole('button', { name: 'Undo' }, T)
    server.use(http.post('*/api/v1/findings/devices/:id/check-mute', () => HttpResponse.json({ error: { code: 'server_busy', message: 'The box is busy.' } }, { status: 503 })))
    await user.click(undo)
    expect(await screen.findByText('The box is busy.', undefined, T)).toBeInTheDocument()
  })
})
