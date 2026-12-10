import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, modulesStore, sessionStore } from '@/mocks/stores'
import { ensureBox } from './mocks'

// Show setup again: the token was shown once, so the command that runs as copied comes from a new token; the command for a saved
// token carries a word a shell parses (never `<TOKEN>`, a redirect in sh), marked, and copying it says what to replace.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const OSQ = 'osquery on SRV-AD and SRV-FILE' // seeded token, in use by the sample's machine FW-HQ (Linux)
const PLACEHOLDER = 'PASTE_YOUR_TOKEN_HERE'
const enableModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
const setOs = (id: string, os: string) => assetsStore.update((l) => l.map((a) => (a.id === id ? { ...a, os: { value: os, source: 'nmap', confidence: 1, seen_at: new Date().toISOString() } } : a)))
type Token = { id: string; name: string; last4: string; device_id: string | null }
const tokens = async () => {
  sessionStore.set({ userId: 'u-admin' })
  return ((await (await fetch(`${location.origin}/api/v1/inventory/agents`)).json()) as { tokens: Token[] }).tokens
}
/** Every text the page hands to the clipboard (userEvent.setup() installs the clipboard this spies on). */
const copied = () => {
  const out: string[] = []
  vi.spyOn(navigator.clipboard, 'writeText').mockImplementation(async (s: string) => { out.push(s) })
  return out
}
// The setup page re-mounts its sections once right after first paint: click again with a fresh query until the dialog shows.
const openSetup = async (user: ReturnType<typeof userEvent.setup>, host: string) => {
  const machines = await screen.findByRole('table', { name: 'Machines with an osquery agent' }, T)
  await waitFor(async () => { await user.click(within(machines).getByRole('button', { name: `Show setup for ${host}` })); screen.getByRole('dialog') }, { timeout: 8000 })
  return screen.findByRole('dialog', { name: `Set up ${OSQ}` }, T)
}

describe('Show setup again hands out commands that run', () => {
  it('no copied command carries a <…> placeholder; the saved-token commands mark PASTE_YOUR_TOKEN_HERE and Copy says to replace it', async () => {
    enableModule('agent-intake', true)
    const user = userEvent.setup()
    const out = copied()
    renderApp('/devices/setup?tab=agents')
    const dialog = await openSetup(user, 'FW-HQ')
    for (const platform of ['Linux', 'Windows']) {
      await user.click(within(dialog).getByRole('button', { name: platform }))
      for (const b of within(dialog).getAllByRole('button', { name: 'Copy' })) await user.click(b)
    }
    expect(out.length).toBeGreaterThan(6)
    for (const c of out) expect(c).not.toMatch(/<[A-Za-z_]+>/)
    // the one-line install and the enroll-secret step of each system carry the placeholder, as a word sh and PowerShell parse
    const withToken = out.filter((c) => c.includes(PLACEHOLDER))
    expect(withToken.some((c) => c.includes(`--token ${PLACEHOLDER};`))).toBe(true)
    expect(withToken.some((c) => c.includes(`-Token '${PLACEHOLDER}'`))).toBe(true)
    expect(withToken.some((c) => c.includes(`echo '${PLACEHOLDER}' | sudo tee /etc/osquery/enroll.secret`))).toBe(true)
    expect(withToken.some((c) => c.includes(`-Value '${PLACEHOLDER}'`))).toBe(true)
    // marked where it stands, named above each such block, and copying one says so
    expect(within(dialog).getAllByText(PLACEHOLDER, { selector: 'mark' }).length).toBeGreaterThanOrEqual(2)
    expect(within(dialog).getAllByText('Replace PASTE_YOUR_TOKEN_HERE with the token you saved').length).toBeGreaterThanOrEqual(2)
    expect((await screen.findAllByText(/^Copied with PASTE_YOUR_TOKEN_HERE in it/, undefined, T)).length).toBeGreaterThan(0)
  })

  it('New token for this machine makes one in one click and shows the full command with it, ready to run', async () => {
    enableModule('agent-intake', true)
    const user = userEvent.setup()
    const out = copied()
    const before = (await tokens()).length
    renderApp('/devices/setup?tab=agents')
    const dialog = await openSetup(user, 'FW-HQ')
    await user.click(within(dialog).getByRole('button', { name: 'New token for this machine' }))
    const secret = (await within(dialog).findByText(/^vdt_osquery_/, undefined, T)).textContent!
    const all = await tokens()
    expect(all).toHaveLength(before + 1)
    expect(all.find((k) => k.last4 === secret.slice(-4))!.name).toBe('FW-HQ') // named after the machine of the row
    const line = within(dialog).getByLabelText('Linux shell')
    expect(line.textContent).toContain(`--token ${secret};`)
    // no command is left with the placeholder (the readable install script names it, as the word it answers)
    expect(within(dialog).queryAllByText(PLACEHOLDER, { selector: 'mark' })).toHaveLength(0)
    expect(within(dialog).queryByText('Replace PASTE_YOUR_TOKEN_HERE with the token you saved')).toBeNull()
    await user.click(within(line.parentElement!).getByRole('button', { name: 'Copy' }))
    expect(out.at(-1)).toContain(`--token ${secret};`)
    expect(screen.queryByText(/^Copied with PASTE_YOUR_TOKEN_HERE/)).toBeNull()
  })

  it('on a device page, the new token is the device\'s and its command carries it', async () => {
    enableModule('agent-intake', true)
    setOs('a-srvad', 'Ubuntu 22.04 LTS')
    sessionStore.set({ userId: 'u-admin' })
    const r = await fetch(`${location.origin}/api/v1/inventory/agents/tokens`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'SRV-AD', kind: 'osquery', device_id: 'a-srvad' }) })
    expect(r.status).toBe(201)
    const user = userEvent.setup()
    renderApp('/devices/a-srvad?tab=checks', { role: 'admin' })
    const list = await screen.findByRole('list', { name: 'Sources' }, T)
    await user.click(await within(list).findByRole('button', { name: 'Show setup' }, T))
    const setup = await screen.findByRole('dialog', { name: 'Agent setup of SRV-AD' }, T)
    await waitFor(() => expect(setup.textContent).toContain(`--token ${PLACEHOLDER}`), T)
    await user.click(within(setup).getByRole('button', { name: 'New token for this machine' }))
    const secret = (await within(setup).findByText(/^vdt_osquery_/, undefined, T)).textContent!
    expect(within(setup).getByLabelText('Linux shell').textContent).toContain(`--token ${secret};`)
    expect((await tokens()).find((k) => k.last4 === secret.slice(-4))!.device_id).toBe('a-srvad')
  })
})
