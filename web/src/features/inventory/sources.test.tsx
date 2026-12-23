import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { modulesStore, sessionStore } from '@/mocks/stores'
import { ensureBox } from './mocks'

// issue #829 ("the device came from a scan, I added it, then I could not add SNMP to it; can I add osquery later, or both?").
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const enableModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
const api = async (method: string, path: string, body?: unknown) => {
  sessionStore.set({ userId: 'u-admin' })
  return fetch(`${location.origin}/api/v1/inventory${path}`, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
}
const sources = async () => screen.findByRole('list', { name: 'Sources' }, T)
/** The row of one source, once the server's rows are drawn. */
const row = async (src: 'snmp' | 'agent') => {
  const list = await sources()
  return vi.waitFor(() => { const li = list.querySelector<HTMLElement>(`li[data-source="${src}"]`); expect(li).not.toBeNull(); return li! }, T)
}
const sw = (li: HTMLElement) => within(li).getByRole('switch')
/** The device's network scan switch: the Scanning block's "Scan automatically" (no longer a Sources row). */
const scanSwitch = () => screen.getByRole('switch', { name: 'Scan automatically' })

describe('Device page: Sources, three rows from the server', () => {
  it('SNMP and agent, each with its state and one button; the network scan is the Scanning block, not a row; passive listening is not a row; no a11y violations', async () => {
    enableModule('agent-intake', true)
    const user = userEvent.setup()
    const { container } = renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const list = await sources()
    expect(scanSwitch()).toBeChecked()
    expect(await row('snmp')).toHaveTextContent('Not set up')
    expect(within(await row('snmp')).getByRole('button', { name: 'Set up' })).toHaveTextContent('Set up')
    expect(within(await row('snmp')).queryByRole('switch')).toBeNull() // no switch before SNMP has settings
    const agent = await row('agent')
    expect(agent).toHaveTextContent('No agent')
    // the third: reading its firmware, every device but the box has it (its UPnP description for a device that is not a printer)
    expect(within(list).getAllByRole('listitem')).toHaveLength(3)
    expect(list.querySelector('li[data-source="ask"]')).not.toBeNull()
    expect(list.querySelector('li[data-source="scan"]')).toBeNull()
    expect(within(list).queryByText('Passive listening')).toBeNull()
    // no explanation-only text under the rows: what a source is sits behind its info icon
    expect(screen.queryByText(/set up the new one first, then stop the old one/)).toBeNull()
    await expectNoA11yViolations(container)
    await user.click(within(agent).getByRole('button', { name: 'Create agent token' }))
    expect(await screen.findByRole('dialog', { name: 'Install osquery on SRV-AD' }, T)).toBeInTheDocument()
  })

  it('the box\'s own agent is a row like any agent: reporting, its last and next report, and Check now reads it at once', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-box?tab=checks', { role: 'operator' })
    await sources()
    expect(await row('snmp')).toHaveTextContent('Not needed')
    expect((await sources()).querySelector('li[data-source="scan"]')).toBeNull()
    const agent = await row('agent')
    expect(agent).toHaveTextContent('Reporting (this box)')
    expect(agent).toHaveTextContent(/last report 20 minutes ago/)
    expect(agent).toHaveTextContent(/next report in 40 minutes/)
    await user.click(within(agent).getByRole('button', { name: 'Check now' }))
    expect(await screen.findByText(/^The box read its packages and open ports again\. /, undefined, T)).toBeInTheDocument()
    await waitFor(async () => expect(await row('agent')).toHaveTextContent(/next report in (60 minutes|1 hour)/), T)
  })

  it('the firmware read says when it last read the device and when its next daily read is due', async () => {
    const grey = { dot: 'grey', last_at: null, switch: null, action: null, agent: null, token: null, next_at: null, refused: null }
    const last = new Date(Date.now() - 3_600_000).toISOString()
    const next = new Date(Date.now() + 23 * 3_600_000).toISOString()
    server.use(http.get('*/api/v1/inventory/devices/a-srvad/sources', () => HttpResponse.json({ only: null, manual_at: null, rows: [
      { ...grey, source: 'snmp', state: 'not_set_up' }, { ...grey, source: 'agent', state: 'none', agent: 'none' },
      { ...grey, source: 'ask', state: 'working', dot: 'green', switch: 'on', last_at: last, next_at: next, said: '1.21' },
    ] })))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const list = await sources()
    const ask = await vi.waitFor(() => { const li = list.querySelector<HTMLElement>('li[data-source="ask"]'); expect(li).not.toBeNull(); return li! }, T)
    expect(ask).toHaveTextContent(/last read 1 hour ago/)
    expect(ask).toHaveTextContent(/next read in 23 hours/)
    expect(ask).not.toHaveTextContent(/report/)
  })

  it('a firmware read already due shows no next time in the past', async () => {
    const grey = { dot: 'grey', last_at: null, switch: null, action: null, agent: null, token: null, next_at: null, refused: null }
    server.use(http.get('*/api/v1/inventory/devices/a-srvad/sources', () => HttpResponse.json({ only: null, manual_at: null, rows: [
      { ...grey, source: 'snmp', state: 'not_set_up' }, { ...grey, source: 'agent', state: 'none', agent: 'none' },
      { ...grey, source: 'ask', state: 'working', dot: 'green', switch: 'on', last_at: new Date(Date.now() - 50 * 3_600_000).toISOString(),
        next_at: new Date(Date.now() - 2 * 3_600_000).toISOString(), said: '1.21' },
    ] })))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const list = await sources()
    const ask = await vi.waitFor(() => { const li = list.querySelector<HTMLElement>('li[data-source="ask"]'); expect(li).not.toBeNull(); return li! }, T)
    expect(ask).toHaveTextContent(/last read/)
    expect(ask).not.toHaveTextContent(/next read/)
  })

  it('an agent installed before the box\'s certificate changed: the row says it cannot connect, since when, and offers the install command again', async () => {
    enableModule('agent-intake', true)
    const user = userEvent.setup()
    const since = new Date(Date.now() - 3 * 3_600_000).toISOString()
    const grey = { dot: 'grey', last_at: null, switch: null, action: null, agent: null, token: null, next_at: null, refused: null }
    server.use(http.get('*/api/v1/inventory/devices/a-srvad/sources', () => HttpResponse.json({ only: null, manual_at: null, rows: [
      { ...grey, source: 'scan', state: 'off' }, { ...grey, source: 'snmp', state: 'not_set_up' },
      { ...grey, source: 'agent', state: 'cert_changed', dot: 'red', agent: 'none', action: 'create_token', refused: { since, last: new Date().toISOString(), count: 412 } },
    ] })))
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const agent = await row('agent')
    await waitFor(() => expect(agent).toHaveAttribute('data-state', 'cert_changed'), T)
    expect(agent).toHaveTextContent('Re-enrol needed')
    expect(within(agent).getByText('Re-enrol needed')).toHaveAttribute('title', expect.stringMatching(/^Can't connect: the box's certificate changed \(a reinstall or a data purge\) and this agent still trusts the old one; 412 refused connections, the first 3 hours ago\. Install it again\.$/))
    await user.click(within(agent).getByRole('button', { name: 'Create agent token' }))
    expect(await screen.findByRole('dialog', { name: 'Install osquery on SRV-AD' }, T)).toBeInTheDocument()
  })

  it('a module that is off: the row says so and offers to turn it on; a person who is not an administrator is told who can', async () => {
    enableModule('agent-intake', false)
    renderApp('/devices/a-nas02?tab=checks', { role: 'admin' })
    const agent = await row('agent')
    await vi.waitFor(() => expect(agent).toHaveAttribute('data-state', 'module_off'), T)
    expect(agent).toHaveTextContent('Module off')
    expect(agent).not.toHaveTextContent(/last report/)
    expect(within(agent).getByRole('button', { name: 'Turn on Agents' })).toBeInTheDocument()
    cleanup()
    renderApp('/devices/a-nas02?tab=checks', { role: 'operator' })
    const snmp = await row('snmp')
    expect(within(snmp).getByRole('button', { name: 'Set up' })).toBeDisabled()
    expect(within(await row('agent')).queryByRole('button', { name: 'Turn on Agents' })).toBeNull()
  })

  it('a product declared with no address or name is shown as declared software, not as a device without an IP', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const res = await fetch(`${location.origin}/api/v1/inventory/devices`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ catalog_id: 'microsoft-office-desktop' }) })
    expect(res.status).toBe(201)
    const { id } = (await res.json()) as { id: string }
    renderApp(`/devices/${id}?tab=checks`, { role: 'admin' })
    expect(await screen.findByText('Declared software, no device', undefined, T)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Sources' })).toBeNull()
  })
})

// A user request (a FortiGate added by hand: "I should still be able to add other checks later like osquery or SNMP; let the user toggle
// each part on/off"): each active source is switched per device; a hand-added device starts with its network scan on and SNMP not set up.
describe('Device page: Sources switches', () => {
  const addByHand = async (ip: string) => {
    const r = await api('POST', '/devices', { catalog_id: 'fortigate', ip })
    expect(r.status).toBe(201)
    return ((await r.json()) as { id: string }).id
  }

  it('a device added by hand starts scanned automatically, SNMP not set up, one line "Added by hand"; setting SNMP up turns that source on only', async () => {
    enableModule('agent-intake', true)
    const id = await addByHand('192.168.10.77')
    renderApp(`/devices/${id}?tab=checks`, { role: 'admin' })
    await sources()
    expect(scanSwitch()).toBeChecked()
    expect(screen.getByTestId('scope-line')).toHaveTextContent('On: included as a device, also inside 192.168.10.0/24')
    expect(within(await row('snmp')).queryByRole('switch')).toBeNull()
    expect(await screen.findByTestId('sources-only', {}, T)).toHaveTextContent(/^Manual/)
    cleanup()

    // with settings of its own, the switch is drawn, on (saving them was the consent)
    expect((await api('PUT', `/snmp/devices/${id}`, { version: 'v2c', community: 'ro-community-1' })).status).toBe(200)
    renderApp(`/devices/${id}?tab=checks`, { role: 'admin' })
    await vi.waitFor(async () => expect(sw(await row('snmp'))).toBeChecked(), T)
    expect(await row('snmp')).not.toHaveTextContent('Not set up')
    expect(scanSwitch()).toBeChecked() // that source only
    const d = (await (await api('GET', `/devices/${id}`)).json()) as { asset: { scan_source: string; snmp_source: string } }
    expect(d.asset).toMatchObject({ scan_source: 'on', snmp_source: 'on' })
  })

  it('a device with SNMP settings whose switch a person turned off shows the switch off, and turns it on again', async () => {
    const user = userEvent.setup()
    expect((await api('PUT', '/snmp/devices/a-nas02', { version: 'v2c', community: 'ro-community-2' })).status).toBe(200)
    expect((await api('PUT', '/devices/a-nas02/sources', { snmp: 'off' })).status).toBe(200)
    renderApp('/devices/a-nas02?tab=checks', { role: 'admin' })
    await vi.waitFor(async () => expect(sw(await row('snmp'))).not.toBeChecked(), T)
    expect(await row('snmp')).toHaveTextContent('Off')
    await user.click(sw(await row('snmp')))
    // settings are saved, so turning it on reads the device at once in the Check now dialog
    await screen.findByRole('dialog', { name: /^SNMP of / }, T)
    await user.keyboard('{Escape}')
    await vi.waitFor(async () => expect(sw(await row('snmp'))).toBeChecked(), T)
  })

  it('turns the automatic scans of a discovered device off and on again (the Scanning block)', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-nas02?tab=checks', { role: 'admin' })
    await sources()
    expect(scanSwitch()).toBeChecked()
    await user.click(scanSwitch())
    await vi.waitFor(() => expect(screen.getByTestId('scope-line')).toHaveTextContent('Off: turned off'), T)
    expect(((await (await api('GET', '/devices/a-nas02')).json()) as { asset: { scan_source: string } }).asset.scan_source).toBe('off')
    await user.click(scanSwitch())
    await vi.waitFor(() => expect(scanSwitch()).toBeChecked(), T)
  })

  it('the agent switch: off refuses the device\'s agent data (the row reads Off), on takes it again', async () => {
    enableModule('agent-intake', true)
    const user = userEvent.setup()
    renderApp('/devices/a-fw01?tab=checks', { role: 'admin' })
    await vi.waitFor(async () => expect(sw(await row('agent'))).toBeChecked(), T)
    await user.click(sw(await row('agent')))
    await vi.waitFor(async () => expect(await row('agent')).toHaveAttribute('data-state', 'off'), T)
    expect(sw(await row('agent'))).not.toBeChecked()
    await user.click(sw(await row('agent')))
    await vi.waitFor(async () => expect(sw(await row('agent'))).toBeChecked(), T)
    expect(await row('agent')).not.toHaveAttribute('data-state', 'off')
  })

  it('a viewer sees the switches locked and no SNMP settings', async () => {
    renderApp('/devices/a-nas02?tab=checks', { role: 'viewer' })
    await sources()
    expect(scanSwitch()).toBeDisabled()
    expect(within(await row('snmp')).queryByRole('switch')).toBeNull()
    expect(within(await row('snmp')).getByRole('button', { name: 'Set up' })).toBeDisabled()
  })
})

// the mock of the per-device SNMP API answers as the box does: never a secret, only its last 4 characters; Copy from copies on
// the box; saving turns the device's SNMP source on.
describe('SNMP per device, the mock API', () => {
  it('sets up, copies and checks a device without ever answering a secret', async () => {
    const empty = (await (await api('GET', '/snmp/devices/a-nas02')).json()) as { state: string; ip: string }
    expect(empty).toMatchObject({ state: 'not_set_up', ip: '192.168.10.21' })
    const put = await api('PUT', '/snmp/devices/a-nas02', { version: 'v2c', community: 's3cret-community' })
    const body = await put.text()
    expect(put.status).toBe(200)
    expect(body).not.toContain('s3cret')
    expect(JSON.parse(body)).toMatchObject({ state: 'waiting', read_from: '192.168.10.21', read_from_default: true, secret_last4: 'nity' })
    const bad = await api('PUT', '/snmp/devices/a-nas02', { version: 'v2c', community: 'x', read_from: '224.0.0.1' })
    expect(bad.status).toBe(400)
    const list = await (await api('GET', '/snmp')).text()
    expect(list).not.toContain('s3cret')
    const copyElsewhere = await api('PUT', '/snmp/devices/a-nas01', { copy_from: 'a-nas02', read_from: '192.168.10.99' })
    expect(copyElsewhere.status).toBe(400) // a copied secret goes only to the device's own address
    const copy = await api('PUT', '/snmp/devices/a-nas01', { copy_from: 'a-nas02' })
    const copyBody = await copy.text()
    expect(copy.status).toBe(200)
    expect(copyBody).not.toContain('s3cret')
    expect(JSON.parse(copyBody)).toMatchObject({ read_from: '192.168.10.20', secret_last4: 'nity' })
    const taken = await api('PUT', '/snmp/devices/a-sw01', { version: 'v2c', community: 'public', read_from: '192.168.10.20' })
    expect(taken.status).toBe(409)
    const d = (await (await api('GET', '/devices/a-nas02')).json()) as { asset: { snmp_source: string } }
    expect(d.asset.snmp_source).toBe('on')
    const check = (await (await api('POST', '/snmp/devices/a-nas02/check')).json()) as { ok: boolean; reason: string; snmp: { state: string } }
    expect(check.reason).toBe('no_answer') // the mock device answers only the community "public"
    expect(check.snmp.state).toBe('not_answering')
  })
})
