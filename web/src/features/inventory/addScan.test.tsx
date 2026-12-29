import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore } from '@/mocks/stores'
import { inventorySettingsStore, metaStore, scopeOf } from './mocks'

// "Scan this device automatically" where devices are added: ticked for an administrator (only an administrator may include devices),
// the first check asked for right after the save, and the outcome says when it comes; an operator reads that it is scanned and who can turn that off.
const T = { timeout: 5000 }
afterEach(() => server.events.removeAllListeners())
/** The devices included by the add or the import (the sample data includes two of its own), in the order they were stored. */
const SAMPLE = new Set(['a-seen01', 'a-seen03'])
const included = () => Object.keys(metaStore.get()).filter((id) => metaStore.get()[id]?.scan_source === 'on' && !SAMPLE.has(id))

function capture() {
  const sent: { path: string; body: Record<string, unknown> }[] = []
  server.events.on('request:start', async ({ request }) => {
    if (request.method === 'GET') return
    const path = new URL(request.url).pathname
    if (path.endsWith('/inventory/devices') || path.endsWith('/inventory/import') || path.endsWith('/nmap-discovery/run')) sent.push({ path, body: await request.clone().json() as Record<string, unknown> })
  })
  return sent
}

async function addByAddress(user: ReturnType<typeof userEvent.setup>, ip: string) {
  await user.type(screen.getByLabelText('IP address'), ip)
  await user.type(await screen.findByRole('combobox', { name: 'Product it runs' }), 'fortigate')
  await user.click((await screen.findAllByRole('option', { name: /FortiGate/ }, T))[0]!)
}

describe('Add a device by address: Scan this device automatically', () => {
  it('an administrator: ticked; the add includes it and its first check is asked for at once, and the outcome says so', async () => {
    const user = userEvent.setup()
    const sent = capture()
    renderApp('/devices?add=manual', { role: 'admin' })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    expect(within(dlg).getByRole('checkbox', { name: 'Scan this device automatically' })).toBeChecked()
    await addByAddress(user, '192.168.30.9')
    await user.click(within(dlg).getByRole('button', { name: 'Add' }))
    expect(await screen.findByText(/Vedette is checking it now; if this page closes first, its first check comes in the next scan window\./, undefined, T)).toBeInTheDocument()
    const add = sent.find((x) => x.path.endsWith('/inventory/devices'))!
    expect(add.body).toMatchObject({ ip: '192.168.30.9', scan: true })
    const run = sent.find((x) => x.path.endsWith('/nmap-discovery/run'))!
    expect(run.body).toEqual({ targets: included() })
  })

  it('unticked: the device is kept out of the automatic scans and no check is asked for', async () => {
    const user = userEvent.setup()
    const sent = capture()
    renderApp('/devices?add=manual', { role: 'admin' })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    await user.click(within(dlg).getByRole('checkbox', { name: 'Scan this device automatically' }))
    expect(within(dlg).getByText('Not scanned automatically. You can still check it from its page.')).toBeInTheDocument()
    await addByAddress(user, '192.168.30.10')
    await user.click(within(dlg).getByRole('button', { name: 'Add' }))
    await screen.findByText(/^Added 192\.168\.30\.10, running FortiGate/, undefined, T)
    expect(sent.find((x) => x.path.endsWith('/inventory/devices'))!.body).toMatchObject({ scan: false })
    expect(sent.some((x) => x.path.endsWith('/nmap-discovery/run'))).toBe(false)
    expect(scopeOf(assetsStore.get().find((a) => a.ip === '192.168.30.10')!)).toMatchObject({ on: false, reason: 'turned_off' })
  })

  it('an address that is not local unticks it with why', async () => {
    const user = userEvent.setup()
    renderApp('/devices?add=manual', { role: 'admin' })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    await user.type(within(dlg).getByLabelText('IP address'), '203.0.113.7')
    const box = within(dlg).getByRole('checkbox', { name: 'Scan this device automatically' })
    expect(box).not.toBeChecked()
    expect(box).toBeDisabled()
    expect(within(dlg).getByText('Not a local address: Vedette scans only addresses on your own network.')).toBeInTheDocument()
  })

  it('the box cannot scan yet: the line says why, with the fix', async () => {
    inventorySettingsStore.update((s) => ({ ...s, active: { ...s.active, enabled: false }, scope_confirmed_at: null, scope_confirmed_by: null }))
    renderApp('/devices?add=manual', { role: 'admin' })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    const field = within(dlg).getByTestId('scan-on-add')
    expect(await within(field).findByText(/Vedette cannot scan yet: network discovery is off\./, undefined, T)).toBeInTheDocument()
    expect(within(field).getByRole('link', { name: 'Turn it on: Advanced, Network discovery' })).toBeInTheDocument()
  })

  it('an operator: no checkbox, a line that says it is scanned automatically; the add sends no scan and the device is in the scans', async () => {
    const user = userEvent.setup()
    const sent = capture()
    renderApp('/devices?add=manual', { role: 'operator' })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    expect(within(dlg).queryByRole('checkbox', { name: 'Scan this device automatically' })).toBeNull()
    expect(within(dlg).getByText('Vedette scans it automatically. An admin can turn that off.')).toBeInTheDocument()
    await addByAddress(user, '192.168.30.11')
    await user.click(within(dlg).getByRole('button', { name: 'Add' }))
    await screen.findByText(/^Added 192\.168\.30\.11, running FortiGate/, undefined, T)
    expect(sent.find((x) => x.path.endsWith('/inventory/devices'))!.body).not.toHaveProperty('scan')
    expect(scopeOf(assetsStore.get().find((a) => a.ip === '192.168.30.11')!)).toMatchObject({ on: true })
  })
})

describe('CSV import: Scan the imported devices now and in automatic scans', () => {
  async function importFile(user: ReturnType<typeof userEvent.setup>, content: string, role: 'admin' | 'operator' = 'admin', untick = false) {
    renderApp('/devices?add=csv', { role })
    const dlg = await screen.findByRole('dialog', { name: 'Add a device' }, T)
    if (untick) await user.click(within(dlg).getByRole('checkbox', { name: 'Scan the imported devices now and in automatic scans' }))
    await user.upload(await screen.findByLabelText('Choose a CSV file', undefined, T), new File([content], 'devices.csv', { type: 'text/csv' }))
    return dlg
  }
  const rows = (n: number, net = '192.168.20', from = 100) => ['name,ip,product', ...Array.from({ length: n }, (_, i) => `D${i},${net}.${from + i},FortiGate`)].join('\n')

  it('ticked for an administrator: the first 64 included devices are checked now, in file order; the result says how many now, later, included and outside', async () => {
    const user = userEvent.setup()
    const sent = capture()
    // 66 inside the networks and 4 outside them (included one by one)
    const csv = [rows(66), ...Array.from({ length: 4 }, (_, i) => `F${i},10.50.0.${i + 1},FortiGate`)].join('\n')
    const dlg = await importFile(user, csv)
    expect(await within(dlg).findByTestId('import-scan', undefined, { timeout: 15_000 })).toHaveTextContent('64 queued now, 6 in the next scan window · 70 included, 4 outside your networks')
    const imp = sent.find((x) => x.path.endsWith('/inventory/import'))!
    expect(imp.body).toMatchObject({ scan: true })
    const run = sent.find((x) => x.path.endsWith('/nmap-discovery/run'))!
    const targets = run.body.targets as string[]
    expect(targets).toHaveLength(64)
    expect(included()).toHaveLength(70)
    expect(targets).toEqual(included().slice(0, 64))
  }, 30_000)

  it('unticked: nothing is included and no check is asked for', async () => {
    const user = userEvent.setup()
    const sent = capture()
    const dlg = await importFile(user, rows(3), 'admin', true)
    await within(dlg).findByText(/Added 3 devices/, undefined, T)
    expect(sent.find((x) => x.path.endsWith('/inventory/import'))!.body).toMatchObject({ scan: false })
    expect(sent.some((x) => x.path.endsWith('/nmap-discovery/run'))).toBe(false)
    expect(within(dlg).queryByTestId('import-scan')).toBeNull()
  })

  it('an operator: no checkbox, and the import sends no scan', async () => {
    const user = userEvent.setup()
    const sent = capture()
    const dlg = await importFile(user, rows(2, '192.168.20', 200), 'operator')
    await within(dlg).findByText(/Added 2 devices/, undefined, T)
    expect(within(dlg).getByText('Vedette scans it automatically. An admin can turn that off.')).toBeInTheDocument()
    await waitFor(() => expect(sent.find((x) => x.path.endsWith('/inventory/import'))!.body).not.toHaveProperty('scan'))
  })
})
