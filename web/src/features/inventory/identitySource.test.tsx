import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, auditStore, sessionStore } from '@/mocks/stores'
import { appliedStore, ensureBox, identityGatesStore } from './mocks'
import type { AppliedValue } from './types'

// INV-67: a maker, model or type Recog applied from what the device says shows on its page as one short line, not confirmed, with Not
// this (a toast with Undo); the row's Edit opens the field's editor with the value typed in; the list shows it and finds it by source:recog; a field
// people turned back into suggestions is on the Recog card, with Reset for an admin.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const ID = 'a-unk02' // its maker is the network card's (nmap): an applied maker shows above it; no model, type unknown
const v = (value: string, value_key: string): AppliedValue => ({ value, source: 'recog', value_key, text_kind: 'sysdescr', certainty: 1, heard_at: new Date(Date.now() - 864e5).toISOString() })
const apply = () => appliedStore.set({ [ID]: { vendor: v('Fortinet', 'fortinet'), model: v('FortiGate-60F', 'fortigate60f'), kind: v('firewall', 'firewall') } })

describe('an applied identity on the device page', () => {
  it('shows each applied value as one line, from where, not confirmed', async () => {
    sessionStore.set({ userId: 'u-admin' })
    apply()
    renderApp(`/devices/${ID}`, { role: 'admin' })
    expect(await screen.findByTestId('applied-model', undefined, T)).toHaveTextContent(/^FortiGate-60F · from its SNMP description, not confirmed/)
    expect(screen.getByTestId('applied-vendor')).toHaveTextContent(/^Fortinet · from its SNMP description, not confirmed/)
    expect(screen.getByTestId('applied-kind')).toHaveTextContent(/^Firewall · from its SNMP description, not confirmed/)
    expect(screen.getByText('Firewall (not confirmed)')).toBeVisible() // the header says it the same way, not "(likely)"
  })

  it('a maker read from an LLDP announcement its card vouches for reads as announced, as the model and OS of that announcement do', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const heard = new Date(Date.now() - 864e5).toISOString()
    assetsStore.set(assetsStore.get().map((x) => (x.id === ID ? { ...x, os: { value: 'JUNOS 15.1R7.9', source: 'passive' as const, confidence: 0.5, seen_at: heard, basis: 'stated' as const } } : x)))
    appliedStore.set({ [ID]: { vendor: { ...v('Juniper', 'juniper'), text_kind: 'lldp' } } })
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const maker = await screen.findByTestId('applied-vendor', undefined, T)
    expect(maker).toHaveTextContent(/^JuniperAnnounced by the device \(LLDP\)/)
    expect(maker).not.toHaveTextContent('not confirmed')
    expect(within(maker).getByRole('button', { name: 'Not this: Juniper' })).toBeVisible()
  })

  it('the editor says the applied value is not confirmed and where it came from', async () => {
    sessionStore.set({ userId: 'u-admin' })
    apply()
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await screen.findByTestId('applied-vendor', undefined, T)
    await user.click(screen.getByRole('button', { name: 'Edit maker' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    expect(within(dialog).getByText('Vedette reads: Fortinet, not confirmed, from its SNMP description.')).toBeVisible()
  })

  it('Not this withdraws it with a toast that offers Undo, and Undo brings it back', async () => {
    sessionStore.set({ userId: 'u-admin' })
    apply()
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await screen.findByTestId('applied-model', undefined, T)).getByRole('button', { name: 'Not this: FortiGate-60F' }))
    expect(await screen.findByText('Hidden guess: FortiGate-60F.', undefined, T)).toBeVisible()
    await vi.waitFor(() => expect(screen.queryByTestId('applied-model')).toBeNull(), T)
    expect(auditStore.get().some((e) => e.action === 'inventory.identity_rejected')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Undo' })) // no pointer events: sonner's swipe handler needs setPointerCapture, which jsdom lacks
    expect(await screen.findByText('Guess back: FortiGate-60F.', undefined, T)).toBeVisible()
    expect(await screen.findByTestId('applied-model', undefined, T)).toHaveTextContent('FortiGate-60F')
  })

  it('the row\'s Edit opens the field\'s editor with the applied value typed in', async () => {
    sessionStore.set({ userId: 'u-admin' })
    apply()
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await screen.findByTestId('applied-model', undefined, T)
    await user.click(screen.getByRole('button', { name: 'Edit model' }))
    const dialog = await screen.findByRole('dialog', undefined, T)
    expect(within(dialog).getByRole('textbox', { name: 'Model' })).toHaveValue('FortiGate-60F')
  })

  it('a viewer sees the line and cannot use Not this', async () => {
    sessionStore.set({ userId: 'u-viewer' })
    apply()
    renderApp(`/devices/${ID}`, { role: 'viewer' })
    const line = await screen.findByTestId('applied-model', undefined, T)
    expect(within(line).getByRole('button', { name: 'Not this: FortiGate-60F' })).toBeDisabled()
  })
})

describe('an applied identity in the list', () => {
  it('shows the applied model under the name and is found by source:recog', async () => {
    apply()
    renderApp('/devices?q=source:recog', { role: 'admin' })
    expect(await screen.findByText('Fortinet FortiGate-60F', undefined, T)).toBeVisible()
    await vi.waitFor(() => expect(screen.getAllByRole('row').length).toBe(2), T) // the header and the one device
    const row = screen.getAllByRole('row')[1]!
    expect(within(row).getAllByText('not confirmed')[0]).toHaveAttribute('title', 'From its SNMP description')
    // the sources say where the value came from in the page's words, never the engine's name, and no confidence for it
    expect(row).toHaveTextContent('SNMP description')
    expect(row).not.toHaveTextContent(/Recog|low confidence/)
  })
})

describe('the Recog card', () => {
  it('lists a field people turned back into suggestions, and an admin resets it', async () => {
    sessionStore.set({ userId: 'u-admin' })
    identityGatesStore.update((rows) => rows.map((g) => (g.source === 'recog' && g.field === 'model' ? { ...g, applied: 3, rejected: 3, demoted: true, demoted_at: new Date().toISOString() } : g)))
    renderApp('/settings/privacy', { role: 'admin' })
    const card = await screen.findByTestId('recog-demoted', undefined, T)
    // the switch and its demoted fields show without opening the folded panel of the page
    expect(screen.getByRole('heading', { name: 'Identify devices from what they say' })).toBeVisible()
    expect(card.closest('details')).toBeNull()
    expect(card).toHaveTextContent('Model from what devices say: suggestions only (3 of 3 marked wrong).')
    await userEvent.setup().click(within(card).getByRole('button', { name: 'Reset: Model from what devices say' }))
    expect(await screen.findByText('Model from what devices say applies again.', undefined, T)).toBeVisible()
    await vi.waitFor(() => expect(screen.queryByTestId('recog-demoted')).toBeNull(), T)
  })
})
