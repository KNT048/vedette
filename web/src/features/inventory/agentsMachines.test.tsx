import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { fmtDate } from '@/lib/format'
import { modulesStore, sessionStore } from '@/mocks/stores'
import { ensureBox } from './mocks'

// A reinstall of the agent (a new token, the same machine) leaves the old record replaced: the Agents tab shows one row per machine
// once the new install has reported, the old record under "Show replaced (n)". The record that replaced it is the one the box names
// (replaced_by: the same address and network card), never one picked by name: the reinstall enrolled under another name here, and
// another machine enrolled later under the old record's name.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const enableModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
const tok = (id: string, name: string) => ({ id, name, kind: 'osquery', last4: id.slice(-4), created_at: ago(400), created_by: null, last_received: ago(1), hosts: 1,
  expires_at: new Date(Date.now() + 864e5).toISOString(), device_id: null })
const node = (id: string, host: string, token: string, state: string, enrolled: number, reported: boolean, replacedBy: string | null = null) => ({ id, token_id: token, host,
  os: 'linux', state, enrolled_at: ago(enrolled), last_seen: ago(0), last_result_at: reported ? ago(0) : null, quiet_since: null, rhythm_s: 300, program: 'osquery',
  outdated: false, replaced_by: replacedBy, device_id: `dev-${id}` })

async function serve(newReported: boolean) {
  sessionStore.set({ userId: 'u-admin' })
  const real = await (await fetch(`${location.origin}/api/v1/inventory/agents`)).json()
  const reinstalled = node('n-new', 'bn340.lan', 'tk-b', 'reporting', 50, newReported) // the reinstall, two days ago, under another name
  const twin = node('n-twin', 'BN340', 'tk-c', 'reporting', 1, true) // another machine, later, under the old record's name
  server.use(
    http.get('*/api/v1/inventory/agents', () => HttpResponse.json({ ...real, tokens: [tok('tk-a', 'first install'), tok('tk-b', 'second install'), tok('tk-c', 'servers')],
      nodes: [node('n-live', 'LIVE-03', 'tk-c', 'reporting', 300, true), reinstalled, twin, node('n-old', 'BN340', 'tk-a', 'replaced', 240, true, 'n-new')] })),
    http.delete('*/api/v1/inventory/agents/nodes/:id', () => new HttpResponse(null, { status: 204 })),
  )
  return reinstalled
}

describe('Agents tab: a reinstalled machine is one row', () => {
  it('once the new install reported, the old record leaves the list for a muted line under Show replaced, with Remove', async () => {
    enableModule('agent-intake', true)
    const reinstalled = await serve(true)
    const user = userEvent.setup()
    renderApp('/devices/setup?tab=agents')
    const machines = await screen.findByRole('table', { name: 'Machines with an osquery agent' }, T)
    expect(within(machines).getAllByText('BN340')).toHaveLength(1) // the other machine of that name
    expect(within(machines).getByText('bn340.lan')).toBeInTheDocument()
    expect(within(machines).queryByText('Replaced')).toBeNull()
    expect(within(machines).getByText('LIVE-03')).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Older records of reinstalled machines' })).toBeNull()
    const toggle = screen.getByRole('button', { name: 'Show replaced (1)' })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    await user.click(toggle)
    const old = await screen.findByRole('list', { name: 'Older records of reinstalled machines' }, T)
    const item = within(old).getByRole('listitem')
    expect(item).toHaveTextContent(`BN340 · Linux · replaced by a newer install on ${fmtDate(reinstalled.enrolled_at)} · Token first install ••••tk-a`)
    expect(within(item).getByRole('button', { name: 'Remove the record of BN340' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Hide replaced (1)' }))
    await waitFor(() => expect(screen.queryByRole('list', { name: 'Older records of reinstalled machines' })).toBeNull(), T)
  })

  it('until the new install reports, both rows show and the old one says it is being replaced, whatever else reported under its name', async () => {
    enableModule('agent-intake', true)
    await serve(false)
    renderApp('/devices/setup?tab=agents')
    const machines = await screen.findByRole('table', { name: 'Machines with an osquery agent' }, T)
    expect(within(machines).getAllByText('BN340')).toHaveLength(2)
    expect(within(machines).getByText('bn340.lan')).toBeInTheDocument()
    const old = within(machines).getByText('Replaced').closest('tr')!
    expect(old).toHaveTextContent('first install')
    expect(old).toHaveTextContent(/Being replaced: a newer install of this machine enrolled .+ and has not reported yet\./)
    expect(within(old).getByRole('button', { name: 'Remove the record of BN340' })).toBeInTheDocument()
    expect(within(old).queryByRole('button', { name: /^(Show setup|Remove the agent token)/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /^Show replaced/ })).toBeNull()
  })
})
