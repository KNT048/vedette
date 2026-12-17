import { beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, auditStore, sessionStore } from '@/mocks/stores'
import { ensureBox, suggestionsStore } from './mocks'
import type { Suggestion } from './types'

// INV-65: what the texts a device said about itself read as is offered on its page. Nothing about the device changes until a person
// confirms, and Confirm is the identity editor's own request (PATCH os, kind), so what it leaves behind is what typing leaves.
vi.setConfig({ testTimeout: 30_000 })
beforeEach(() => ensureBox())

const T = { timeout: 5000 }
const ID = 'a-unk02'
const snmp = (over: Partial<Suggestion> = {}): Suggestion => ({ id: 'sysdescr', source_kind: 'sysdescr', heard_at: new Date(Date.now() - 2 * 864e5).toISOString(), certainty: 0.85, os: 'Cisco IOS 15.0(2)SE11', type: 'switch', ...over })
const suggest = (...s: Suggestion[]) => suggestionsStore.update((m) => ({ ...m, [ID]: s }))
const card = (id = 'sysdescr') => screen.findByTestId(`suggestion-${id}`, undefined, T)

describe('a suggestion on the device page', () => {
  it('says what was read, from where and how long ago, and offers Confirm, Edit first and Not this; the device is unchanged', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ vendor: 'Cisco', model: 'Catalyst 2960' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card()
    expect(c).toHaveTextContent('Possibly') // 85 % sure
    expect(c).toHaveTextContent(/From its SNMP description, heard 2 days ago\./)
    expect(within(c).getByTestId('suggestion-os')).toHaveTextContent('Cisco IOS 15.0(2)SE11')
    expect(within(c).getByTestId('suggestion-type')).toHaveTextContent('Switch')
    // the maker is a nmap-read value of this device: a source holds the field, so it is not offered
    expect(within(c).queryByTestId('suggestion-vendor')).toBeNull()
    expect(within(c).getByTestId('suggestion-model')).toHaveTextContent('Catalyst 2960')
    for (const name of ['Confirm', 'Edit first', 'Not this']) expect(within(c).getByRole('button', { name })).toBeEnabled()
    // nothing is saved: the device's own OS row still reads nothing
    expect(assetsStore.get().find((a) => a.id === ID)!.os ?? null).toBeNull()
    expect(screen.getByTestId('device-kind')).toHaveTextContent('Unknown')
  })

  it('says Likely when the fingerprint is sure', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ certainty: 1 }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    expect(await card()).toHaveTextContent(/^Likely/)
  })

  it('Confirm sets the OS and the type as a person would: the card goes, the audit log says who', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp())
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card()).getByRole('button', { name: 'Confirm' }))
    await vi.waitFor(() => expect(screen.queryByTestId('suggestion-sysdescr')).toBeNull(), T)
    const a = assetsStore.get().find((x) => x.id === ID)!
    expect(a.os?.value).toBe('Cisco IOS 15.0(2)SE11')
    expect(a.os?.source).toBe('manual')
    expect(a.kind).toBe('switch')
    expect(screen.getByTestId('device-kind')).toHaveTextContent('Switch')
    expect(auditStore.get().some((e) => e.action === 'inventory.correct_os')).toBe(true)
  })

  it('Not this hides it for this device, and it stays hidden after a reload', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp())
    const first = renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card()).getByRole('button', { name: 'Not this' }))
    await vi.waitFor(() => expect(screen.queryByTestId('suggestion-sysdescr')).toBeNull(), T)
    expect(auditStore.get().some((e) => e.action === 'inventory.suggestion_dismissed')).toBe(true)
    first.unmount()
    renderApp(`/devices/${ID}`, { role: 'admin' })
    await screen.findByTestId('device-kind', undefined, T)
    expect(screen.queryByTestId('suggestion-sysdescr')).toBeNull()
  })

  it('Edit first opens the OS editor with the suggested system typed in; nothing is saved until Save', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp())
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card()).getByRole('button', { name: 'Edit first' }))
    const typed = await screen.findByDisplayValue('Cisco IOS 15.0(2)SE11', undefined, T)
    expect(typed).toBeVisible()
    expect(assetsStore.get().find((x) => x.id === ID)!.os ?? null).toBeNull()
  })

  it('shows no field a person or a source already states', async () => {
    sessionStore.set({ userId: 'u-admin' })
    // a-sw01 states its OS over SNMP and has a type: both of the suggestion's fields are held
    suggestionsStore.update((m) => ({ ...m, 'a-sw01': [snmp()] }))
    renderApp('/devices/a-sw01', { role: 'admin' })
    await screen.findByTestId('device-kind', undefined, T)
    expect(screen.queryByTestId('suggestion-sysdescr')).toBeNull()
  })

  it('a viewer reads it and cannot act on it', async () => {
    sessionStore.set({ userId: 'u-view' })
    suggest(snmp())
    renderApp(`/devices/${ID}`, { role: 'viewer' })
    const c = await card()
    for (const name of ['Confirm', 'Edit first', 'Not this']) expect(within(c).getByRole('button', { name })).toBeDisabled()
  })

  it('a suggestion of the maker and model alone has nothing to confirm', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, type: undefined, vendor: 'Brother', model: 'HL-L2321D', source_kind: 'dhcp60', id: 'dhcp60' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('dhcp60')
    expect(c).toHaveTextContent('HL-L2321D')
    expect(within(c).queryByRole('button', { name: 'Confirm' })).toBeNull()
    expect(within(c).getByRole('button', { name: 'Not this' })).toBeEnabled()
  })
})
