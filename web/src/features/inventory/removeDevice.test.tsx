import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderApp } from '@/test/render'
import { assetsStore, modulesStore } from '@/mocks/stores'

// Removing a device (S-INV-3) deletes it and everything known about it; nothing keeps it out (seen again it is a new device in To
// review). A device seen in the last 24 hours steers to Ignore, with "Remove anyway" second. A device whose osquery agent reports asks
// what happens to the agent, and says what each choice does.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
const enableModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
const HOURS = 3600 * 1000
/** Sets when the sensors last saw device id (the dialog's primary button follows it). */
const seen = (id: string, agoMs: number) => assetsStore.update((l) => l.map((a) => (a.id === id ? { ...a, origin: 'discovered' as const, last_seen: new Date(Date.now() - agoMs).toISOString() } : a)))

async function openRemove(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'More' }, T))
  await user.click(await screen.findByRole('menuitem', { name: 'Remove from list' }, T))
  return screen.findByRole('dialog', undefined, T)
}

describe('removing a device', () => {
  it('an administrator stops the agent with the device, and the dialog says a shared token enrols it again', async () => {
    const user = userEvent.setup()
    enableModule('agent-intake', true)
    seen('a-fw01', 3 * 24 * HOURS)
    renderApp('/devices/a-fw01', { role: 'admin' })
    const dialog = await openRemove(user)
    const choice = within(dialog).getByTestId('delete-agent-choice')
    expect(within(choice).getByRole('radio', { name: /Remove and stop its agent/ })).toBeChecked()
    expect(choice).toHaveTextContent('enrols again by itself within minutes')
    await user.click(within(dialog).getByRole('button', { name: 'Remove and stop its agent' }))
    await waitFor(() => expect(assetsStore.get().some((a) => a.id === 'a-fw01')).toBe(false), T)
  })

  it('an operator can only remove the device and leave its agent running, and the dialog says it comes back', async () => {
    const user = userEvent.setup()
    enableModule('agent-intake', true)
    seen('a-fw01', 3 * 24 * HOURS)
    renderApp('/devices/a-fw01', { role: 'operator' })
    const dialog = await openRemove(user)
    const choice = within(dialog).getByTestId('delete-agent-choice')
    expect(within(choice).getByRole('radio', { name: /Remove and stop its agent/ })).toBeDisabled()
    expect(within(choice).getByRole('radio', { name: /Remove only/ })).toBeChecked()
    expect(choice).toHaveTextContent('adds the device back on its next report')
    await user.click(within(dialog).getByRole('button', { name: 'Remove from list' }))
    await waitFor(() => expect(assetsStore.get().some((a) => a.id === 'a-fw01')).toBe(false), T)
  })

  it('a device seen in the last 24 hours makes Ignore the primary button, with Remove anyway second', async () => {
    const user = userEvent.setup()
    seen('a-pc02', 3 * 60 * 1000)
    renderApp('/devices/a-pc02', { role: 'admin' })
    const dialog = await openRemove(user)
    expect(dialog).toHaveTextContent(/Seen .*: removing it brings it back under To review the next time it is seen\. Ignore keeps it known and stops watching it\./)
    const buttons = within(dialog).getAllByRole('button').map((b) => b.textContent)
    expect(buttons.indexOf('Remove anyway')).toBeGreaterThan(-1)
    expect(buttons.indexOf('Ignore')).toBeGreaterThan(buttons.indexOf('Remove anyway'))
    expect(within(dialog).queryByRole('button', { name: 'Remove from list' })).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Remove anyway' }))
    await waitFor(() => expect(assetsStore.get().some((a) => a.id === 'a-pc02')).toBe(false), T)
  })

  it('Ignore in the dialog moves to the Ignore confirmation instead of removing', async () => {
    const user = userEvent.setup()
    seen('a-pc02', 60 * 1000)
    renderApp('/devices/a-pc02', { role: 'admin' })
    const dialog = await openRemove(user)
    await user.click(within(dialog).getByRole('button', { name: 'Ignore' }))
    await waitFor(() => expect(screen.getByRole('dialog')).not.toBe(dialog), T)
    expect(assetsStore.get().some((a) => a.id === 'a-pc02')).toBe(true)
  })

  it('a device not seen for days has Remove as the primary button', async () => {
    const user = userEvent.setup()
    seen('a-pc02', 3 * 24 * HOURS)
    renderApp('/devices/a-pc02', { role: 'admin' })
    const dialog = await openRemove(user)
    expect(dialog).not.toHaveTextContent('Seen ')
    expect(dialog).toHaveTextContent('comes back as a new device under To review')
    expect(within(dialog).queryByRole('button', { name: 'Ignore' })).toBeNull()
    expect(within(dialog).getByRole('button', { name: 'Remove from list' })).toBeInTheDocument()
  })

  it('a device with no card address says it comes back at every network sweep', async () => {
    const user = userEvent.setup()
    assetsStore.update((l) => l.map((a) => (a.id === 'a-pc02' ? { ...a, mac: null, origin: 'discovered' as const, last_seen: new Date(Date.now() - 5 * 24 * HOURS).toISOString() } : a)))
    renderApp('/devices/a-pc02', { role: 'admin' })
    const dialog = await openRemove(user)
    expect(dialog).toHaveTextContent('comes back at every network sweep')
  })

  it('with the Agents module off, nothing reports for the agent: no choice', async () => {
    const user = userEvent.setup()
    enableModule('agent-intake', false)
    seen('a-fw01', 3 * 24 * HOURS)
    renderApp('/devices/a-fw01', { role: 'admin' })
    const dialog = await openRemove(user)
    expect(within(dialog).queryByTestId('delete-agent-choice')).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Remove from list' }))
    await waitFor(() => expect(assetsStore.get().some((a) => a.id === 'a-fw01')).toBe(false), T)
  })

  it('a refused removal says why inside the dialog, which stays open; reopened, it starts clean', async () => {
    const user = userEvent.setup()
    server.use(http.delete('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ error: { code: 'busy', message: 'The box is merging this device; try again in a minute.' } }, { status: 409 })))
    seen('a-pc02', 3 * 24 * HOURS)
    renderApp('/devices/a-pc02', { role: 'admin' })
    let dialog = await openRemove(user)
    await user.click(within(dialog).getByRole('button', { name: 'Remove from list' }))
    expect(await within(dialog).findByRole('alert', undefined, T)).toHaveTextContent('The box is merging this device; try again in a minute.')
    expect(screen.getByRole('dialog')).toBe(dialog)
    expect(assetsStore.get().some((a) => a.id === 'a-pc02')).toBe(true)
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    dialog = await openRemove(user)
    expect(within(dialog).queryByRole('alert')).toBeNull()
  })

  it('a device with no agent asks nothing about one', async () => {
    const user = userEvent.setup()
    seen('a-pc02', 3 * 24 * HOURS)
    renderApp('/devices/a-pc02', { role: 'admin' })
    const dialog = await openRemove(user)
    expect(within(dialog).queryByTestId('delete-agent-choice')).toBeNull()
  })
})
