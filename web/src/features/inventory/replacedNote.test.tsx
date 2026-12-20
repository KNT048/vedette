import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, screen, within } from '@testing-library/react'
import { renderApp } from '@/test/render'
import { assetsStore } from '@/mocks/stores'
import { ensureBox, replacedOsStore } from './mocks'

// INV-73: a version or OS a person entered that a newer reading replaced is said once, on its row (or at the OS): what they gave, when,
// what replaced it and who reads it, with Set a version (the row's version dialog) and a hide button that removes it for good.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const D = (days: number) => new Date(Date.now() - days * 864e5).toISOString()

const addDevice = () => {
  const pc = assetsStore.get().find((a) => a.id === 'a-pc01')!
  const ssh = { display: 'OpenSSH', vendor: 'OpenBSD', product: 'OpenSSH', kev: ['openbsd|openssh'] }
  assetsStore.update((l) => [...l, {
    ...pc, id: 'a-repl', ip: '192.168.10.242', hostname: 'srv-repl', services: [], software: [
      { ...ssh, id: 's-repl-agent', version: '10.2p1', source: 'agent' as const, confidence: 0.95, set_at: D(1) },
      { ...ssh, id: 's-repl-entry', version: '9.6p1', source: 'manual' as const, confidence: 1, corrects: 's-repl-agent', set_at: D(5) },
    ],
  }])
}

describe('a value a person entered that a newer reading replaced', () => {
  it('is said once on the row; Set a version opens the version dialog; hide removes it for good', async () => {
    addDevice()
    renderApp('/devices/a-repl?tab=software', { role: 'operator' })
    const note = await screen.findByTestId('replaced-version', undefined, T)
    expect(note).toHaveTextContent(/^Your version 9\.6p1 \(set .+\) was replaced on .+: the agent reports 10\.2p1\./)
    expect(screen.getAllByTestId('replaced-version')).toHaveLength(1)

    fireEvent.click(within(note).getByRole('button', { name: 'Set a version' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))

    fireEvent.click(within(note).getByRole('button', { name: 'Hide this note' }))
    await vi.waitFor(() => expect(screen.queryByTestId('replaced-version')).toBeNull(), T)
    const res = await fetch(`${location.origin}/api/v1/inventory/devices/a-repl`)
    const body = await res.json() as { asset: { software: { replaced?: unknown }[] } }
    expect(body.asset.software.some((l) => l.replaced)).toBe(false)
  })

  it('at the OS, names who set it to anyone else; a viewer reads it without the actions', async () => {
    addDevice()
    replacedOsStore.set({ 'a-repl': { id: '41', entered: 'Ubuntu 22.04', entered_by: 'anna@example.test', entered_at: D(9), reads: 'Ubuntu 24.04', source: 'agent', at: D(2) } })
    renderApp('/devices/a-repl', { role: 'viewer' })
    const note = await screen.findByTestId('replaced-os', undefined, T)
    expect(note).toHaveTextContent(/^The OS Ubuntu 22\.04 \(set by anna@example\.test, .+\) was replaced on .+: the agent reports Ubuntu 24\.04\./)
    expect(within(note).getByRole('button', { name: 'Set the OS' })).toBeDisabled()
    expect(within(note).getByRole('button', { name: 'Hide this note' })).toBeDisabled()
  })
})
