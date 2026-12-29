import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { BOX_ID, ensureBox, inventorySettingsStore, metaStore } from './mocks'

// The device page's one Scanning block: the switch "Scan automatically" shows the effective value the server decided (scan_scope)
// with one reason line, so the page never guesses the scope from the ranges itself.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())
const T = { timeout: 5000 }
const confirmed = () => {
  modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' ? { ...m, enabled: true } : m)))
  inventorySettingsStore.update((st) => ({ ...st, active: { ...st.active, enabled: true }, scope_confirmed_at: st.scope_confirmed_at ?? '2026-11-01T00:00:00.000Z' }))
}
const block = async () => screen.findByRole('region', { name: 'Scanning' }, T)
const line = async () => within(await block()).findByTestId('scope-line', undefined, T)
const sw = () => screen.getByRole('switch', { name: 'Scan automatically' })
const put = (id: string, scan: 'on' | 'off') => fetch(`${location.origin}/api/v1/inventory/devices/${id}/sources`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scan }) })

describe('device page: the Scanning block says whether Vedette scans the device by itself, and why', () => {
  it('the box itself: no switch, and the check slot says it is never scanned', async () => {
    renderApp(`/devices/${BOX_ID}?tab=checks`)
    expect(await screen.findByText('The Vedette box itself is never part of a network scan.', undefined, T)).toBeInTheDocument()
    expect(within(await block()).queryByRole('switch', { name: 'Scan automatically' })).toBeNull()
  })

  it('a discovered device inside a network: on, with the network it is inside', async () => {
    confirmed()
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('On: inside 192.168.10.0/24')
    expect(sw()).toBeChecked()
  })

  it('turned off: off even inside a network; turned on again it is included, also inside the network', async () => {
    confirmed()
    sessionStore.set({ userId: 'u-admin' })
    expect((await put('a-srvad', 'off')).status).toBe(200)
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('Off: turned off, not scanned automatically even inside a network')
    await userEvent.click(sw())
    await vi.waitFor(async () => expect(await line()).toHaveTextContent('On: included as a device, also inside 192.168.10.0/24'), T)
    expect(metaStore.get()['a-srvad']?.scan_source).toBe('on')
  })

  it('added, outside every network: on by default', async () => {
    confirmed()
    assetsStore.update((l) => l.map((x) => (x.id === 'a-srvad' ? { ...x, ip: '192.168.99.9', approved: true } : x)))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent(/^On: included as a device$/)
    expect(sw()).toBeChecked()
  })

  it('added without an address: on, scanned once it has one', async () => {
    confirmed()
    assetsStore.update((l) => l.map((x) => (x.id === 'a-srvad' ? { ...x, ip: '—', approved: true } : x)))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('On: scanned once it has an IP address')
    expect(sw()).toBeChecked()
  })

  it('not added yet, outside every network: off, and turning it on includes it', async () => {
    confirmed()
    assetsStore.update((l) => l.map((x) => (x.id === 'a-srvad' ? { ...x, ip: '192.168.99.9', approved: false } : x)))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('Off: outside your networks. Add the device or turn this on to include it.')
    await userEvent.click(sw())
    await vi.waitFor(async () => expect(await line()).toHaveTextContent(/^On: included as a device$/), T)
  })

  it('not a local address: off, and the switch cannot change it', async () => {
    confirmed()
    assetsStore.update((l) => l.map((x) => (x.id === 'a-srvad' ? { ...x, ip: '203.0.113.9' } : x)))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('Off: not a local address')
    expect(sw()).toBeDisabled()
  })

  it('included but known only by an address another device answered at: paused, with what to do', async () => {
    confirmed()
    metaStore.update((m) => ({ ...m, 'a-srvad': { ...m['a-srvad'], scan_source: 'on', scan_pause: 'address_doubt' } }))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    expect(await line()).toHaveTextContent('Paused: another device answered at this address. Merge the two, or remove this device and add it again.')
    expect(sw()).toBeChecked()
  })

  it('in the scope while scanning was never turned on: the block says it is not scanned yet and offers the fix', async () => {
    inventorySettingsStore.update((st) => ({ ...st, active: { ...st.active, enabled: false }, scope_confirmed_at: null }))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const box = await within(await block()).findByTestId('scope-box', undefined, T)
    expect(box).toHaveTextContent('Not scanned yet: active scanning is off.')
    expect(within(box).getByRole('link', { name: 'Turn it on: Advanced, Network discovery' })).toBeInTheDocument()
  })

  it('an operator reads the switch but cannot move it', async () => {
    confirmed()
    renderApp('/devices/a-srvad?tab=checks', { role: 'operator' })
    expect(await line()).toHaveTextContent('On: inside 192.168.10.0/24')
    expect(sw()).toBeDisabled()
  })
})
