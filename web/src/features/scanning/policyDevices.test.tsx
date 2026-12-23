import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore } from '@/mocks/stores'
import { inventorySettingsStore, metaStore } from '@/features/inventory/mocks'

// Scans › Scan policy: networks are optional, and the devices included one by one have their own list (the same switch as the device
// page's "Scan automatically"), with Add devices (and their first check) and Remove.
const T = { timeout: 5000 }
const POLICY = '/scans?tab=policy'
const devices = async () => screen.findByRole('region', { name: 'Devices' }, T)
afterEach(() => server.events.removeAllListeners())

function capture() {
  const sent: { path: string; body: Record<string, unknown> }[] = []
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'GET') return
    const path = new URL(request.url).pathname
    if (path.endsWith('/sources') || path.endsWith('/nmap-discovery/run')) sent.push({ path, body: await request.clone().json() as Record<string, unknown> })
  })
  return sent
}

describe('Scan policy: the devices included one by one', () => {
  it('lists the included devices: where they are, follows the device or by address, paused, also inside a network', async () => {
    metaStore.set({ 'a-srvad': { scan_source: 'on' }, 'a-seen03': { scan_source: 'on', scan_pause: 'address_doubt' } })
    assetsStore.update((l) => l.map((a) => (a.id === 'a-seen03' ? { ...a, mac: null } : a)))
    renderApp(POLICY, { role: 'admin' })
    const region = await devices()
    const srv = (await within(region).findByRole('link', { name: 'SRV-AD' }, T)).closest('[data-testid="policy-device"]') as HTMLElement
    expect(srv).toHaveTextContent('192.168.10.10')
    expect(srv).toHaveTextContent('follows the device')
    expect(srv).toHaveTextContent('Also inside 192.168.10.0/24')
    const guest = within(region).getByRole('link', { name: 'guest-laptop' }).closest('[data-testid="policy-device"]') as HTMLElement
    expect(guest).toHaveTextContent('by address')
    expect(within(guest).getByText('Paused')).toBeInTheDocument()
    expect(guest).toHaveTextContent('Paused: another device answered at this address')
  })

  it('no network is a valid scope: the Networks list says what happens without one; the tick says what saving without it does', async () => {
    inventorySettingsStore.update((s) => ({ ...s, lan_ranges: [] }))
    renderApp(POLICY, { role: 'admin' })
    expect(await screen.findByText('No automatic network scanning. Vedette scans only devices you add, include or pick.', undefined, T)).toBeInTheDocument()
    // unticking says what saving without it does
    await userEvent.click(screen.getByRole('checkbox', { name: /I confirm these network/ }))
    expect(screen.getByText('Saving without the tick stops every active scan, picks and SNMP included.')).toBeInTheDocument()
  })

  it('Add devices: search, tick, include; "Scan them now too" runs their first check', async () => {
    metaStore.set({})
    const sent = capture()
    renderApp(POLICY, { role: 'admin' })
    await userEvent.click(within(await devices()).getByRole('button', { name: 'Add devices' }))
    const dlg = await screen.findByRole('dialog', { name: 'Add devices to the automatic scans' })
    await userEvent.type(within(dlg).getByLabelText('Search devices'), 'SRV-AD')
    await userEvent.click(await within(dlg).findByRole('checkbox', { name: /SRV-AD/ }, T))
    expect(within(dlg).getByRole('checkbox', { name: 'Scan them now too' })).toBeChecked()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Include 1 device' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([
      { path: '/api/v1/inventory/devices/a-srvad/sources', body: { scan: 'on' } },
      { path: '/api/v1/scanning/engines/nmap-discovery/run', body: { targets: ['a-srvad'] } },
    ])
    expect(await within(await devices()).findByRole('link', { name: 'SRV-AD' }, T)).toBeInTheDocument()
  })

  it('Remove: asks first, says what it does to a device inside a network, and turns its network scan off', async () => {
    metaStore.set({ 'a-srvad': { scan_source: 'on' } })
    const sent = capture()
    renderApp(POLICY, { role: 'admin' })
    await userEvent.click(await within(await devices()).findByRole('button', { name: 'Remove SRV-AD from the automatic scans' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Remove SRV-AD from the automatic scans?' })
    expect(dlg).toHaveTextContent('still scanned automatically inside 192.168.10.0/24')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Remove from automatic scans' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([{ path: '/api/v1/inventory/devices/a-srvad/sources', body: { scan: 'default' } }])
    await waitFor(async () => expect(within(await devices()).queryByRole('link', { name: 'SRV-AD' })).toBeNull(), T)
  })

  it('Remove: an added device no network holds is listed without a stored choice, and removing it turns its scans off', async () => {
    metaStore.set({})
    assetsStore.update((l) => l.map((a) => (a.id === 'a-srvad' ? { ...a, ip: '10.77.0.9', approved: true } : a)))
    const sent = capture()
    renderApp(POLICY, { role: 'admin' })
    await userEvent.click(await within(await devices()).findByRole('button', { name: 'Remove SRV-AD from the automatic scans' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Remove SRV-AD from the automatic scans?' })
    expect(dlg).toHaveTextContent('Vedette stops scanning it by itself.')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Remove from automatic scans' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([{ path: '/api/v1/inventory/devices/a-srvad/sources', body: { scan: 'off' } }])
    await waitFor(async () => expect(within(await devices()).queryByRole('link', { name: 'SRV-AD' })).toBeNull(), T)
  })

  it('Add a device by address opens the Add device dialog', async () => {
    renderApp(POLICY, { role: 'admin' })
    await userEvent.click(within(await devices()).getByRole('button', { name: 'Add a device by address' }))
    expect(await screen.findByRole('dialog', { name: 'Add a device' }, T)).toBeInTheDocument()
  })

  it('an operator reads the list; no add or remove', async () => {
    metaStore.set({ 'a-srvad': { scan_source: 'on' } })
    renderApp(POLICY, { role: 'operator' })
    const region = await devices()
    expect(await within(region).findByRole('link', { name: 'SRV-AD' }, T)).toBeInTheDocument()
    expect(within(region).queryByRole('button', { name: 'Add devices' })).toBeNull()
    expect(within(region).queryByRole('button', { name: /^Remove / })).toBeNull()
  })
})
