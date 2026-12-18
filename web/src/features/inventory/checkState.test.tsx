import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { http, HttpResponse } from 'msw'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { server } from '@/test/server'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { toggleFilter } from '@/test/filters'
import { assetsStore, sessionStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { checkMuted, checkWindow } from '@/features/findings/checkMocks'
import { appliedStore, ensureBox } from './mocks'
import { checkPoll } from './api'
import { pageBadge, versionTarget, waysOf } from './CheckState'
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
  it('a phone gets no action to take (only Don\'t ask); network gear gets SNMP; a computer the agent; a scan needs an address', () => {
    expect(waysOf(a({ kind: 'smartphone' }), 'nothing_known')).toEqual([])
    expect(waysOf(a({ kind: 'camera' }), 'version_unknown')).toEqual(['version', 'snmp', 'scan'])
    expect(waysOf(a({ kind: 'workstation' }), 'nothing_known')).toEqual(['version', 'agent', 'scan'])
    expect(waysOf(a({ kind: 'camera', ip: '' }), 'version_unknown')).toEqual(['version', 'snmp'])
  })
  it('Type the version opens the line with no version, else the OS a source read (filled in, a person confirms), else the software form searched for its model', () => {
    const d = (asset: Partial<DeviceDetail['asset']>, applied?: DeviceDetail['applied']) => ({ asset: a(asset), applied }) as unknown as DeviceDetail
    expect(versionTarget(d({}))).toMatchObject({ kind: 'line', sw: { id: 's-chk-cam' } })
    const reading = { value: 'UniFi AP firmware 6.6.77', source: 'recog' as const, value_key: 'x', text_kind: 'lldp' as const, certainty: 0.9, heard_at: now }
    expect(versionTarget(d({ software: [] }, { os: reading }))).toEqual({ kind: 'os', reading })
    expect(versionTarget(d({ software: [], vendor: obs('Ubiquiti'), model: obs('U6 Lite') } as Partial<DeviceDetail['asset']>))).toEqual({ kind: 'add', seed: 'Ubiquiti U6 Lite' })
  })
})

describe('Devices list: every device says where its check stands', () => {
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
    expect(await screen.findByText('No findings until Vedette knows a version', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('No open findings')).toBeNull()
    expect(screen.queryByTestId('checked-when')).toBeNull()
    await expectNoA11yViolations()
  })

  it('a device that cannot be checked and has CVEs to review: never "No open findings"; the not-checked state and the review link', async () => {
    const nvr = (await get<{ items: DeviceRow[] }>('/inventory/devices')).items.find((d) => d.check?.state === 'cannot_check' && d.risk?.code === 'possible')!
    renderApp(`/devices/${nvr.id}`, { role: 'operator' })
    expect(await screen.findByText('No findings until Vedette knows a version', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('No open findings')).toBeNull()
    expect(screen.getByRole('link', { name: /needs? review/ })).toHaveAttribute('href', expect.stringContaining('tab=possible'))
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
    await waitFor(() => expect(screen.getByTestId('check-card')).toHaveTextContent('Not checked: you chose not to be asked'), T)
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

describe('Home: the clean claim names its scope', () => {
  it('with devices Vedette cannot check, no "All clear": the checked devices only, how many cannot be checked and the way to them; "N of M devices checked" counts the added devices, not the box', async () => {
    const o = await get<{ devices: { total: number; check: { checked: number; checking: number; cannot_check: number; muted: number } } }>('/findings/overview')
    const c = o.devices.check
    const m = c.checked + c.checking + c.cannot_check + c.muted
    expect(c.cannot_check).toBeGreaterThanOrEqual(4)
    expect(m).not.toBe(o.devices.total) // the box is in devices.total, not in the check counts
    renderApp('/')
    const line = await screen.findByTestId('home-coverage', undefined, T)
    expect(line).toHaveTextContent(`${c.checked} of ${m} devices checked`)
    expect(line).toHaveAttribute('href', '/devices?q=check%3Acannot_check')
    expect(line).toHaveClass('link') // visibly a link
    expect(screen.queryByText('All clear')).toBeNull()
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
  })

  it('devices a person chose not to be asked about are not checked either: no "All clear", the summary names the scope', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 6, checking: 0, cannot_check: 0, muted: 3 } } })))
    renderApp('/')
    expect(await screen.findByText('Not every device checked', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('All clear')).toBeNull()
    expect(screen.getByText('6 checked · 3 not checked, you chose not to be asked')).toBeInTheDocument()
  })

  it('every device checked: All clear stays', async () => {
    const real = await get<Record<string, unknown> & { devices: Record<string, unknown> }>('/findings/overview')
    server.use(http.get(`${location.origin}/api/v1/findings/overview`, () => HttpResponse.json({ ...real, first: [], devices: { ...real.devices, check: { checked: 12, checking: 0, cannot_check: 0, muted: 0 } } })))
    renderApp('/')
    expect(await screen.findByText('All clear', undefined, T)).toBeInTheDocument()
    expect(screen.getByTestId('home-coverage')).toHaveTextContent('12 of 12 devices checked')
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
