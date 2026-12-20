import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { checkMuted, checkWindow } from '@/features/findings/checkMocks'
import { ensureBox, metaStore, settingsStore } from './mocks'

// A printer Vedette cannot check: the box reads its firmware version over IPP by default; its check card says where the read stands,
// says why when the network listener or network discovery is off (with a link to that switch), and every device the box reads has the
// administrator's off switch on its Sources.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
const now = new Date().toISOString()
const PRN: Asset = {
  id: 'a-ask-prn', site: 'hq', ip: '192.0.2.40', mac: '70:4c:a5:00:10:40', hostname: 'BRN-OFFICE', kind: 'printer',
  vendor: { value: 'Brother', source: 'passive', confidence: 0.4, seen_at: now }, model: { value: 'DCP-T720DW', source: 'passive', confidence: 0.4, seen_at: now },
  os: null, software: [], services: [], first_seen: now, last_seen: now, approved: true, fragile: true, origin: 'discovered',
} as unknown as Asset

const setModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
let was: Record<string, boolean> = {}
let discovery = true

beforeEach(() => {
  ensureBox()
  sessionStore.set({ userId: 'u-admin' })
  checkWindow.ms = 0
  checkMuted.set({})
  assetsStore.update((l) => [...l.filter((a) => a.id !== PRN.id), PRN])
  metaStore.update((m) => { const { [PRN.id]: _drop, ...rest } = m; void _drop; return rest })
  was = Object.fromEntries(modulesStore.get().map((m) => [m.id, m.enabled]))
  setModule('sensor-active', true)
  setModule('sensor-passive', true)
  discovery = settingsStore.get().active.enabled
  settingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: true } }))
})
afterEach(() => {
  for (const [id, on] of Object.entries(was)) setModule(id, on)
  settingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: discovery } }))
  assetsStore.update((l) => l.filter((a) => a.id !== PRN.id))
})

describe('the check card of a printer: reading its firmware version', () => {
  it('a printer is read by default: the card says so and offers nothing to click', async () => {
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The box reads this printer\'s firmware version soon, then once a day.'), T)
    expect(within(card).queryByRole('button', { name: /allow/i })).toBeNull()
  })

  it('a printer that stated its firmware: the card says which version and from where, and SNMP only as more detail', async () => {
    const real = await (await fetch(`${location.origin}/api/v1/inventory/devices/${PRN.id}/sources`)).json() as { rows: { source: string; state: string }[] }
    const hours5 = new Date(Date.now() - 5 * 3600_000).toISOString()
    const rows = real.rows.map((r) => (r.source === 'ask' ? { ...r, state: 'working', dot: 'green', said: '1.23:7FC5', last_at: hours5 } : r.source === 'snmp' ? { ...r, state: 'not_set_up' } : r))
    server.use(http.get('*/api/v1/inventory/devices/:id/sources', () => HttpResponse.json({ ...real, rows })))
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The printer itself states firmware 1.23:7FC5: the box read it 5 hours ago.'), T)
    expect(within(card).getByTestId('check-snmp')).toHaveTextContent('SNMP can add more detail: turn on SNMP')
    expect(card).not.toHaveTextContent('Or let Vedette read it')
  })

  it('an admin turns it off on the Sources row; the card then says so and links to that switch', async () => {
    const user = userEvent.setup()
    renderApp(`/devices/${PRN.id}?tab=checks`, { role: 'admin' })
    const sw = await screen.findByRole('switch', { name: 'Read this device\'s firmware once a day' }, T)
    expect(sw).toBeChecked()
    await user.click(sw)
    await waitFor(() => expect(metaStore.get()[PRN.id]?.ask_source).toBe('off'), T)
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('An admin turned off the firmware read of this device.'), T)
  })

  it('with the network listener off: the card says why and links to its switch', async () => {
    setModule('sensor-passive', false)
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('Reading its firmware needs the network listener, which is off.'), T)
    expect(within(card).getByRole('link', { name: 'Turn it on' })).toHaveAttribute('href', '/settings/modules#module-sensor-passive')
  })

  it('a printer the rules will not let the box read: the card says why', async () => {
    metaStore.update((m) => ({ ...m, [PRN.id]: { ...m[PRN.id], regular_scan: 'never' } }))
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The box does not read this device\'s firmware: it is set to never be scanned.'), T)
  })

  it('a device that is not a printer has no such line', async () => {
    assetsStore.update((l) => l.map((a) => (a.id === PRN.id ? { ...a, kind: 'camera' } : a)))
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await new Promise((r) => setTimeout(r, 300))
    expect(within(card).queryByTestId('check-ask')).toBeNull()
  })

  it('with network discovery off: the card says the box does not read it and links to that switch', async () => {
    settingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: false } }))
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The box does not read this device\'s firmware: network discovery is off for the box.'), T)
    expect(within(card).getByRole('link', { name: 'Turn on network discovery' })).toHaveAttribute('href', '/scans?tab=engines#engine-nmap-discovery-switch')
  })

  it('a device that is not a printer has the Firmware read row with the admin\'s off switch (its UPnP description)', async () => {
    const user = userEvent.setup()
    assetsStore.update((l) => l.map((a) => (a.id === PRN.id ? { ...a, kind: 'camera' } : a)))
    renderApp(`/devices/${PRN.id}?tab=checks`, { role: 'admin' })
    const sw = await screen.findByRole('switch', { name: 'Read this device\'s firmware once a day' }, T)
    const row = sw.closest('li')!
    expect(row).toHaveAttribute('data-source', 'ask')
    expect(row).toHaveTextContent('Reads its UPnP description, if it announces one')
    expect(sw).toBeChecked()
    await user.click(sw)
    await waitFor(() => expect(metaStore.get()[PRN.id]?.ask_source).toBe('off'), T)
  })

  it('a viewer sees the switch locked', async () => {
    assetsStore.update((l) => l.map((a) => (a.id === PRN.id ? { ...a, kind: 'camera' } : a)))
    renderApp(`/devices/${PRN.id}?tab=checks`, { role: 'viewer' })
    expect(await screen.findByRole('switch', { name: 'Read this device\'s firmware once a day' }, T)).toBeDisabled()
  })
})
