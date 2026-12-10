import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { modulesStore, sessionStore } from '@/mocks/stores'
import { ensureBox } from './mocks'

// What reports on a machine is named (osquery, or the Vedette reporter where osquery does not run), and an outdated reporter, which
// cannot be asked to report now, says "Update needed" with one sentence: on the disabled ask, the device's Sources and the 409 answer.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const OUTDATED = 'This machine runs an older Vedette reporter, which cannot be asked to report now. Run the install command on the machine again to update it (the same command and token, or a new token for this machine); it then reports within five minutes of an ask.'
const agentsOn = () => modulesStore.update((l) => l.map((m) => (m.id === 'agent-intake' ? { ...m, enabled: true } : m)))
const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
/** The agent report of FW-HQ (a-fw01, whose OpenSSH line an agent reads). */
const report = (over: Record<string, unknown> = {}) => ({ agent: 'osquery', asked_at: null, ask_again_at: null, last_seen: ago(0), state: 'reporting', quiet_since: null, rhythm_s: 3600,
  off: false, os: 'linux', stale: false, wazuh_interval_minutes: null, program: 'reporter', outdated: true, ...over })
const serveReport = (over: Record<string, unknown> = {}) => server.use(http.get('*/api/v1/inventory/agents/devices/a-fw01/report', () => HttpResponse.json(report(over))))

describe('Agents tab: the program and an outdated reporter', () => {
  it('names the program of each machine, marks an outdated reporter Update needed, and shows the reporter\'s own commands', async () => {
    agentsOn()
    sessionStore.set({ userId: 'u-admin' })
    const real = await (await fetch(`${location.origin}/api/v1/inventory/agents`)).json()
    const tok = { id: 'tk-r', name: 'servers', kind: 'osquery', last4: 'tk-r', created_at: ago(400), created_by: null, last_received: ago(1), hosts: 3, expires_at: null, device_id: null }
    const node = (id: string, host: string, program: string, outdated: boolean, state = 'reporting') => ({ id, token_id: 'tk-r', host, os: 'linux', state, enrolled_at: ago(300), last_seen: state === 'quiet' ? ago(20) : ago(0),
      last_result_at: ago(1), quiet_since: state === 'quiet' ? ago(20) : null, rhythm_s: 300, program, outdated })
    server.use(http.get('*/api/v1/inventory/agents', () => HttpResponse.json({ ...real, tokens: [tok],
      nodes: [node('n1', 'ALPINE-01', 'reporter', true), node('n2', 'UBUNTU-02', 'osquery', false), node('n3', 'ARCH-03', 'reporter', false, 'quiet')] })))
    renderApp('/devices/setup?tab=agents')
    const machines = await screen.findByRole('table', { name: 'Machines with an osquery agent' }, T)
    const row = (host: string) => within(machines).getByText(host).closest('tr')!
    expect(row('ALPINE-01')).toHaveTextContent('LinuxVedette reporter')
    expect(row('UBUNTU-02')).toHaveTextContent('Linuxosquery')
    expect(within(machines).queryByText('reporter')).toBeNull() // never the raw value
    expect(within(row('ALPINE-01')).getByText('Update needed')).toBeInTheDocument()
    expect(row('ALPINE-01')).toHaveTextContent('Older Vedette reporter: run the install command on this machine again (Show setup) to update it.')
    expect(within(row('UBUNTU-02')).queryByText('Update needed')).toBeNull()
    expect(within(row('ARCH-03')).queryByText('Update needed')).toBeNull()
    // a quiet reporter gets the reporter's commands, not osquery's service
    expect(row('ARCH-03')).toHaveTextContent('cat /var/lib/vedette-reporter/last-run')
    expect(row('ARCH-03')).toHaveTextContent('/usr/local/sbin/vedette-reporter --now')
    expect(row('ARCH-03')).not.toHaveTextContent('osqueryd')
  })
})

describe('Device page: an outdated reporter', () => {
  it('Sources names the reporter, says Update needed, why and what to do, and offers Show setup', async () => {
    agentsOn()
    serveReport()
    const user = userEvent.setup()
    renderApp('/devices/a-fw01?tab=checks', { role: 'admin' })
    const list = await screen.findByRole('list', { name: 'Sources' }, T)
    const agent = list.querySelector('li[data-source="agent"]') as HTMLElement
    await waitFor(() => expect(agent).toHaveTextContent('Reporting (Vedette reporter)'), T)
    expect(within(agent).getByText('Update needed')).toBeInTheDocument()
    const line = await screen.findByTestId('agent-outdated', undefined, T)
    expect(line).toHaveTextContent(OUTDATED)
    await user.click(within(line).getByRole('button', { name: 'Show setup' }))
    expect(await screen.findByRole('dialog', { name: /^Agent setup of FW-HQ/ }, T)).toBeInTheDocument()
  })

  it('an osquery agent is named osquery and asks for nothing', async () => {
    agentsOn()
    serveReport({ program: 'osquery', outdated: false, rhythm_s: 300 })
    renderApp('/devices/a-fw01?tab=checks', { role: 'admin' })
    const list = await screen.findByRole('list', { name: 'Sources' }, T)
    const agent = list.querySelector('li[data-source="agent"]') as HTMLElement
    await waitFor(() => expect(agent).toHaveTextContent('Reporting (osquery)'), T)
    expect(within(agent).queryByText('Update needed')).toBeNull()
    expect(screen.queryByTestId('agent-outdated')).toBeNull()
  })

  it('Ask the agent now is disabled with its reason', async () => {
    agentsOn()
    serveReport()
    const user = userEvent.setup()
    renderApp('/devices/a-fw01?tab=software', { role: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'Actions for OpenSSH' }, T))
    const item = await screen.findByRole('menuitem', { name: /^Ask the agent now/ }, T)
    expect(item).toHaveAttribute('aria-disabled', 'true')
    expect(item).toHaveTextContent('Update the reporter first')
    expect(item).toHaveAttribute('title', OUTDATED)
  })

  it('a 409 reporter_outdated answer says the same sentence, never the code', async () => {
    agentsOn()
    serveReport({ outdated: false }) // the page read it before the box learnt the reporter's version
    server.use(http.post('*/api/v1/inventory/agents/devices/a-fw01/report', () => HttpResponse.json({ error: { code: 'reporter_outdated', message: 'reporter_outdated' } }, { status: 409 })))
    const user = userEvent.setup()
    renderApp('/devices/a-fw01?tab=software', { role: 'admin' })
    await user.click(await screen.findByRole('button', { name: 'Actions for OpenSSH' }, T))
    await user.click(await screen.findByRole('menuitem', { name: 'Ask the agent now' }, T))
    expect(await screen.findByText(OUTDATED, undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('reporter_outdated')).toBeNull()
  })
})

describe('Finding page: I updated it on a device with an outdated reporter', () => {
  it('the ask is disabled, with the sentence and a link to the device\'s agent', async () => {
    agentsOn()
    const line = (id: string, display: string, version: string) => ({ id, display, version, vendor: 'oracle', product: 'jre', source: 'agent', kev_cves: ['CVE-2026-114938'] })
    server.use(
      http.get('*/api/v1/inventory/devices/a-pc01', () => HttpResponse.json({ asset: { id: 'a-pc01', is_box: false, software: [line('s-j8', 'Java 8 Update 491 (64-bit)', '8.0.4910')] } })),
      http.get('*/api/v1/inventory/agents/devices/a-pc01/report', () => HttpResponse.json(report())),
    )
    renderApp('/findings/fv-pc01-java8-1')
    const header = (await screen.findByRole('heading', { level: 1 }, T)).closest('header')!
    expect(await within(header).findByRole('button', { name: 'I updated it: ask the agent now' }, T)).toBeDisabled()
    const note = within(header).getByTestId('agent-outdated')
    expect(note).toHaveTextContent(OUTDATED)
    expect(within(note).getByRole('link', { name: 'Open the device\'s agent' })).toHaveAttribute('href', '/devices/a-pc01?tab=checks#device-agent')
  })
})
