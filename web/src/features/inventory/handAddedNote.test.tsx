import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { ensureBox } from './mocks'

// A device added by hand is scanned automatically like any other: its page never says it is left out, and the Scanning block says it is on.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const NOTE = /Off: added by hand/g
const FRAGILE_INFO = 'Vedette scans a fragile device gently once when it first sees it, then does not scan it again (unless regular scans are allowed below).'
const IDENT = 'Device check: ports, services, software'
const VULN = 'Safe check: does a known exploit work'

const addDevice = (over: Record<string, unknown>) => {
  const pc = assetsStore.get().find((a) => a.id === 'a-pc01')!
  assetsStore.update((l) => [...l, { ...pc, id: 'a-hand1', ip: '192.168.10.241', mac: null, hostname: 'switch-01', services: [], software: [], ...over }])
}
const noRuns = () => server.use(http.get('*/api/v1/scans/runs', () => HttpResponse.json({ engine_busy: false, items: [] })))
const fragileHint = () => screen.getByRole('switch', { name: 'Fragile (one gentle scan only)' }).closest('dd') as HTMLElement
const notes = () => document.body.textContent?.match(NOTE)?.length ?? 0

describe('the device page of a device added by hand', () => {
  it('scanned automatically by default; the fragile row explains fragile; Last checks keeps its check', async () => {
    sessionStore.set({ userId: 'u-admin' })
    modulesStore.update((l) => l.map((m) => (m.id === 'sensor-active' || m.id === 'scan' ? { ...m, enabled: true } : m)))
    noRuns()
    addDevice({ origin: 'manual' })
    renderApp('/devices/a-hand1?tab=checks', { role: 'admin' })
    const block = await screen.findByRole('region', { name: 'Scanning' }, T)
    expect(await within(block).findByTestId('scope-line', undefined, T)).toHaveTextContent('On: included as a device, also inside 192.168.10.0/24')
    expect(screen.getByRole('switch', { name: 'Scan automatically' })).toBeChecked()

    // the fragile row says what fragile means, not why the device is not scanned
    expect(fragileHint()).not.toHaveTextContent(/added by hand/i)

    // Last checks: the check is there (a pick reaches it with consent); the rows only say nothing ran
    const checks = await screen.findByRole('region', { name: 'Last checks' }, T)
    expect(await within(checks).findByRole('button', { name: 'Check this device now' }, T)).toBeInTheDocument()
    expect(within(checks).getByRole('group', { name: IDENT })).toHaveTextContent('Never')
    expect(within(checks).getByRole('group', { name: VULN })).toHaveTextContent('Never')
    expect(screen.queryByText(/never be scanned in the inventory/)).toBeNull()
  })

  it('the Services tab names the check, without the reason', async () => {
    addDevice({ origin: 'manual' })
    renderApp('/devices/a-hand1?tab=services')
    const tip = await screen.findByRole('button', { name: 'About No open port seen yet' }, T)
    expect(tip).toHaveAccessibleDescription(/press Check this device now under Last checks on the Overview tab/)
    expect(notes()).toBe(0)
  })

  it('a discovered device keeps its fragile line and its InfoTip', async () => {
    addDevice({})
    renderApp('/devices/a-hand1?tab=checks')
    await screen.findByRole('switch', { name: 'Fragile (one gentle scan only)' }, T)
    expect(screen.getByRole('button', { name: 'About Fragile (one gentle scan only)' })).toBeInTheDocument()
    expect(fragileHint()).not.toHaveTextContent(FRAGILE_INFO)
    expect(notes()).toBe(0)
  })
})
