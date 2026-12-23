import { afterEach, describe, expect, it } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { makeQueryClient } from '@/app/App'
import { server } from '@/test/server'
import { assetsStore, sessionStore } from '@/mocks/stores'
import { inventorySettingsStore, metaStore } from '@/features/inventory/mocks'
import { ScanNowButton } from './ScanNow'
import { ScanPickDialog, type PickChoice } from './ScanPickDialog'
import type { ScanFacts } from './canScan'

// The one consent dialog of a person's pick: who needs consent (with why), who is never scanned, the commitment's tick, and what
// each button sends (the run with override, the inclusion afterwards, the rest only).
const T = { timeout: 4000 }

function renderHere(node: React.ReactNode) {
  sessionStore.set({ userId: 'u-admin' })
  const router = createMemoryRouter([{ path: '*', element: node }], { initialEntries: ['/devices'] })
  return render(<QueryClientProvider client={makeQueryClient()}><RouterProvider router={router} /></QueryClientProvider>)
}

/** The writes the page sends: the nmap run and the per-device sources switch. */
function capture() {
  const sent: { path: string; body: Record<string, unknown> }[] = []
  server.events.on('request:start', async ({ request }) => {
    const path = new URL(request.url).pathname
    if (request.method === 'GET') return
    if (path.endsWith('/scanning/engines/nmap-discovery/run') || path.endsWith('/sources') || path.endsWith('/scanning/safety')) sent.push({ path, body: await request.clone().json() as Record<string, unknown> })
  })
  return sent
}
afterEach(() => server.events.removeAllListeners())

const facts = (id: string, over: Partial<ScanFacts> = {}): ScanFacts => ({ id, is_box: false, ip: '192.168.10.50', regular_scan: 'follow', label: id, scan_scope: { on: true, reason: 'inside_network', inside_cidr: '192.168.10.0/24' }, ...over })
/** A device outside the networks in the sample data, so the server agrees with the page. */
const outside = () => {
  const pc = assetsStore.get().find((a) => a.id === 'a-pc01')!
  assetsStore.update((l) => [...l, { ...pc, id: 'a-far1', ip: '10.30.0.9', mac: '02:00:00:00:00:09', hostname: 'FAR-ONE', fragile: true, approved: false }])
}

describe('the consent dialog of a person\'s pick', () => {
  it('a pick that needs nothing runs at once, no dialog', async () => {
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-web01']} devices={[facts('a-web01')]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Check this device now' }, T))
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(sent[0]!.body).toEqual({ targets: ['a-web01'] })
  })

  it('groups the devices: outside the automatic scans with why, never scanned with why (never scan links to its page), and the rest scanned as usual', async () => {
    outside()
    renderHere(<ScanNowButton targets={['a-web01', 'a-far1', 'a-box', 'a-nas02', 'a-srvad']} label="Scan selected (5)" devices={[
      facts('a-web01'),
      facts('a-far1', { label: 'FAR-ONE', ip: '10.30.0.9', fragile: true, scan_scope: { on: false, reason: 'outside_networks' } }),
      facts('a-box', { label: 'Vedette box', is_box: true, scan_scope: { on: false, reason: 'box' } }),
      facts('a-nas02', { label: 'NAS-PHOTOS', regular_scan: 'never' }),
      facts('a-srvad', { label: 'SRV-AD', scan_scope: { on: false, reason: 'turned_off', inside_cidr: '192.168.10.0/24' } }),
    ]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Scan selected (5)' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Scan 5 selected devices' })
    const consent = within(dlg).getByTestId('pick-consent')
    expect(within(consent).getByText('FAR-ONE').closest('li')).toHaveTextContent('outside your networks')
    expect(within(consent).getByText('SRV-AD').closest('li')).toHaveTextContent('automatic scans turned off')
    const blocked = within(dlg).getByTestId('pick-blocked')
    expect(within(blocked).getByText('Vedette box').closest('li')).toHaveTextContent('the Vedette box itself')
    const never = within(blocked).getByText('NAS-PHOTOS').closest('li') as HTMLElement
    expect(never).toHaveTextContent('Regular scans set to Never')
    expect(within(never).getByRole('link', { name: 'Change it on its page' })).toHaveAttribute('href', '/devices/a-nas02?tab=overview#scan-settings')
    expect(within(dlg).getByTestId('pick-go')).toHaveTextContent('1 other device is scanned as usual.')
    expect(within(dlg).getByText(/stay gentle/)).toBeInTheDocument() // a fragile device among the ones asked about
    for (const name of ['Scan once', 'Scan and include in automatic scans', "Don't scan these"]) expect(within(dlg).getByRole('button', { name })).toBeEnabled()
  })

  it('Scan once sends the devices that need consent with override, and changes nothing on them', async () => {
    outside()
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-web01', 'a-far1']} label="Scan selected (2)" devices={[facts('a-web01'), facts('a-far1', { label: 'FAR-ONE', ip: '10.30.0.9', scan_scope: { on: false, reason: 'outside_networks' } })]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Scan selected (2)' }, T))
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Scan once' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(sent).toEqual([{ path: '/api/v1/scanning/engines/nmap-discovery/run', body: { targets: ['a-web01', 'a-far1'], override: ['a-far1'] } }])
    expect(metaStore.get()['a-far1']?.scan_source).toBeUndefined()
  })

  it('Scan and include sends the run with override, then turns their network scan on (a paused device needs no switch)', async () => {
    outside()
    metaStore.update((m) => ({ ...m, 'a-srvad': { scan_source: 'on', scan_pause: 'agent_address' } }))
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-far1', 'a-srvad']} label="Scan selected (2)" devices={[
      facts('a-far1', { label: 'FAR-ONE', ip: '10.30.0.9', scan_scope: { on: false, reason: 'outside_networks' } }),
      facts('a-srvad', { label: 'SRV-AD', scan_scope: { on: false, reason: 'agent_address', inside_cidr: '192.168.10.0/24' } }),
    ]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Scan selected (2)' }, T))
    const dlg = await screen.findByRole('dialog')
    expect(within(dlg).getByTestId('pick-consent')).toHaveTextContent('paused: its address comes only from its agent')
    expect(within(dlg).queryByRole('button', { name: "Don't scan these" })).toBeNull() // nothing else would go
    await userEvent.click(within(dlg).getByRole('button', { name: 'Scan and include in automatic scans' }))
    await waitFor(() => expect(sent).toHaveLength(2))
    expect(sent[0]).toEqual({ path: '/api/v1/scanning/engines/nmap-discovery/run', body: { targets: ['a-far1', 'a-srvad'], override: ['a-far1', 'a-srvad'] } })
    expect(sent[1]).toEqual({ path: '/api/v1/inventory/devices/a-far1/sources', body: { scan: 'on' } })
    await waitFor(() => expect(metaStore.get()['a-far1']?.scan_source).toBe('on'))
  })

  it('a device the page did not know needs consent: the server\'s needs_consent answer opens the dialog with it', async () => {
    outside()
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-far1']} />) // no facts: the server decides
    await userEvent.click(await screen.findByRole('button', { name: 'Check this device now' }, T))
    const dlg = await screen.findByRole('dialog', { name: 'Check this device now' })
    expect(within(dlg).getByTestId('pick-consent')).toHaveTextContent('outside your networks')
    await userEvent.click(within(dlg).getByRole('button', { name: 'Scan once' }))
    await waitFor(() => expect(sent).toHaveLength(2))
    expect(sent[1]!.body).toEqual({ targets: ['a-far1'], override: ['a-far1'] })
  })

  it('more than 64 devices: the dialog says so and keeps the buttons that would send too many off', async () => {
    const ids = Array.from({ length: 70 }, (_, i) => `a-x${i}`)
    renderHere(<ScanNowButton targets={ids} label="Scan selected (70)" devices={ids.map((id, i) => facts(id, i === 0 ? { scan_scope: { on: false, reason: 'turned_off' } } : {}))} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Scan selected (70)' }, T))
    const dlg = await screen.findByRole('dialog')
    expect(within(dlg).getByText('One run takes at most 64 devices; this would send 70. Untick some devices first.')).toBeInTheDocument()
    expect(within(dlg).getByRole('button', { name: 'Scan once' })).toBeDisabled()
    expect(within(dlg).getByRole('button', { name: "Don't scan these" })).toBeDisabled() // 69 is still more than 64
  })

  it('the commitment not given: the tick is in the dialog, and the scan waits for it', async () => {
    inventorySettingsStore.update((s) => ({ ...s, scope_confirmed_at: null, scope_confirmed_by: null }))
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-web01']} devices={[facts('a-web01')]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Check this device now' }, T))
    const dlg = await screen.findByRole('dialog')
    const scan = within(dlg).getByRole('button', { name: 'Scan 1 device' })
    expect(scan).toBeDisabled()
    await userEvent.click(within(within(dlg).getByTestId('pick-scope')).getByRole('checkbox'))
    await userEvent.click(scan)
    await waitFor(() => expect(sent.some((x) => x.path.endsWith('/nmap-discovery/run'))).toBe(true))
    expect(inventorySettingsStore.get().scope_confirmed_at).not.toBeNull()
  })

  it('an operator (vulnerability checks): the devices that need consent are named for an admin, with no consent button; the rest still runs', async () => {
    const runs: PickChoice[] = []
    renderHere(<ScanPickDialog open onOpenChange={() => {}} mode="vuln" count={3} go={['a-web01', 'a-srv']} max={200} gentle={false} canConsent={false}
      consent={[{ id: 'a-far1', label: 'FAR-ONE', ip: '10.30.0.9', why: 'outside your networks' }]} blocked={[]}
      onRun={async (c) => { runs.push(c) }} />)
    const dlg = await screen.findByRole('dialog', { name: 'Run vulnerability checks' })
    expect(within(dlg).getByTestId('pick-consent')).toHaveTextContent('FAR-ONE')
    expect(dlg).toHaveTextContent('An admin can confirm these')
    for (const name of ['Scan once', 'Scan and include in automatic scans', "Don't scan these"]) expect(within(dlg).queryByRole('button', { name })).toBeNull()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Scan the other 2' }))
    await waitFor(() => expect(runs).toEqual([{ consent: false, include: false, picked: [] }]))
  })

  it('Close cancels: nothing is sent', async () => {
    outside()
    const sent = capture()
    renderHere(<ScanNowButton targets={['a-far1']} devices={[facts('a-far1', { scan_scope: { on: false, reason: 'outside_networks' } })]} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Check this device now' }, T))
    await screen.findByRole('dialog')
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(sent).toEqual([])
  })
})
