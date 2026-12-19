import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import type { Asset } from '@/lib/types'
import { checkMuted, checkWindow } from '@/features/findings/checkMocks'
import { ensureBox, metaStore } from './mocks'

// A printer Vedette cannot check: its check card offers to read its firmware version over IPP (an administrator's switch), says when
// the network listener is off instead of offering a read that cannot go out, and says where the read stands once allowed.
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
})
afterEach(() => { for (const [id, on] of Object.entries(was)) setModule(id, on) })

describe('the check card of a printer: reading its firmware version', () => {
  it('a printer is read by default: the card says so and offers nothing to click', async () => {
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The box reads this printer\'s firmware version within a minute, then once a day.'), T)
    expect(within(card).queryByRole('button', { name: /allow/i })).toBeNull()
  })

  it('an admin turns it off on the Sources row; the card then says so and links to that switch', async () => {
    const user = userEvent.setup()
    renderApp(`/devices/${PRN.id}?tab=checks`, { role: 'admin' })
    const sw = await screen.findByRole('switch', { name: 'Read this printer\'s firmware once a day' }, T)
    expect(sw).toBeChecked()
    await user.click(sw)
    await waitFor(() => expect(metaStore.get()[PRN.id]?.ask_source).toBe('off'), T)
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('An admin turned off the firmware read of this printer.'), T)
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
    await waitFor(() => expect(within(card).getByTestId('check-ask')).toHaveTextContent('The box does not read this printer\'s firmware: it is set to never be scanned.'), T)
  })

  it('a device that is not a printer has no such line', async () => {
    assetsStore.update((l) => l.map((a) => (a.id === PRN.id ? { ...a, kind: 'camera' } : a)))
    renderApp(`/devices/${PRN.id}`, { role: 'admin' })
    const card = await screen.findByTestId('check-card', undefined, T)
    await new Promise((r) => setTimeout(r, 300))
    expect(within(card).queryByTestId('check-ask')).toBeNull()
  })
})
