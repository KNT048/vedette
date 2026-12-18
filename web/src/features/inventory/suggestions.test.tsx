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
const snmp = (over: Partial<Suggestion> = {}): Suggestion => ({ id: 'sysdescr', source_kind: 'sysdescr', heard_at: new Date(Date.now() - 2 * 864e5).toISOString(), certainty: 0.85, os: 'Cisco IOS 15.0(2)SE11', os_confirmable: true, ...over })
const suggest = (...s: Suggestion[]) => suggestionsStore.update((m) => ({ ...m, [ID]: s }))
const card = (id = 'sysdescr') => screen.findByTestId(`suggestion-${id}`, undefined, T)

describe('a suggestion on the device page', () => {
  it('says what was read, from where and how long ago, and offers Confirm, Edit first and Not this; the device is unchanged', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ vendor: 'Cisco', model: 'Catalyst 2960', type: 'switch' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card()
    expect(c).toHaveTextContent('Possibly') // 85 % sure
    expect(c).toHaveTextContent(/From its SNMP description, heard 2 days ago\./)
    expect(within(c).getByTestId('suggestion-os')).toHaveTextContent('Cisco IOS 15.0(2)SE11')
    expect(within(c).getByTestId('suggestion-type')).toHaveTextContent('Switch')
    // the maker is a nmap-read value of this device: a source holds the field, so it is not offered
    expect(within(c).queryByTestId('suggestion-vendor')).toBeNull()
    expect(within(c).getByTestId('suggestion-model')).toHaveTextContent('Catalyst 2960')
    for (const name of ['Confirm suggestion', 'Edit first', 'Not this']) expect(within(c).getByRole('button', { name })).toBeEnabled()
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
    suggest(snmp({ type: 'switch' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card()).getByRole('button', { name: 'Confirm suggestion' }))
    await vi.waitFor(() => expect(screen.queryByTestId('suggestion-sysdescr')).toBeNull(), T)
    const a = assetsStore.get().find((x) => x.id === ID)!
    expect(a.os?.value).toBe('Cisco IOS 15.0(2)SE11')
    expect(a.os?.source).toBe('manual')
    expect(a.kind).toBe('switch')
    expect(screen.getByTestId('device-kind')).toHaveTextContent('Switch')
    expect(auditStore.get().some((e) => e.action === 'inventory.correct_os')).toBe(true)
  })

  it('every field has its own tick: a right system never drags a wrong type along', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ type: 'router' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    const c = await card()
    await user.click(within(c).getByRole('checkbox', { name: 'Confirm the Type' }))
    await user.click(within(c).getByRole('button', { name: 'Confirm suggestion' }))
    await vi.waitFor(() => expect(assetsStore.get().find((x) => x.id === ID)!.os?.value).toBe('Cisco IOS 15.0(2)SE11'), T)
    expect(assetsStore.get().find((x) => x.id === ID)!.kind).toBe('unknown') // the type was unticked: nothing was saved for it
    // what was left is still offered, as its own suggestion of the one value
    const left = await card()
    expect(within(left).queryByTestId('suggestion-os')).toBeNull()
    expect(within(left).getByTestId('suggestion-type')).toHaveTextContent('Router')
  })

  it('Confirm sends the maker and the model a person could type: they win over what a source read', async () => {
    sessionStore.set({ userId: 'u-admin' })
    assetsStore.update((l) => l.map((x) => (x.id === ID ? { ...x, vendor: null, model: null } : x)))
    suggest(snmp({ os: undefined, os_confirmable: undefined, vendor: 'Fortinet, Inc.', model: 'FortiGate 60F', source_kind: 'sysobjid', id: 'sysobjid' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card('sysobjid')).getByRole('button', { name: 'Confirm suggestion' }))
    await vi.waitFor(() => expect(screen.queryByTestId('suggestion-sysobjid')).toBeNull(), T)
    const a = assetsStore.get().find((x) => x.id === ID)!
    expect([a.vendor?.value, a.vendor?.source, a.model?.value, a.model?.source]).toEqual(['Fortinet, Inc.', 'manual', 'FortiGate 60F', 'manual'])
    expect(auditStore.get().some((e) => e.action === 'inventory.set_vendor')).toBe(true)
    expect(auditStore.get().some((e) => e.action === 'inventory.set_model')).toBe(true)
  })

  it('a system without a version is information: no tick, and nothing to confirm when it is all there is', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: 'Linux', os_confirmable: false, type: undefined }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card()
    expect(within(c).getByTestId('suggestion-os')).toHaveTextContent('Linux')
    expect(within(c).queryByRole('checkbox')).toBeNull()
    expect(within(c).queryByRole('button', { name: 'Confirm suggestion' })).toBeNull()
    expect(c).toHaveTextContent('shown for information only')
  })

  it('the maker and the model have their own editors', async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/devices/a-sw01', { role: 'admin' })
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Edit model' }, T))
    const dialog = await screen.findByRole('dialog', undefined, T)
    const input = within(dialog).getByRole('textbox', { name: 'Model' })
    await user.clear(input)
    await user.type(input, 'CBS350-48P')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await vi.waitFor(() => expect(assetsStore.get().find((x) => x.id === 'a-sw01')!.model?.value).toBe('CBS350-48P'), T)
    expect(assetsStore.get().find((x) => x.id === 'a-sw01')!.model?.source).toBe('manual')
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

  it('Not this says it covers any version of the system, on the card and after the click', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp())
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    const c = await card()
    expect(within(c).getByTestId('suggestion-any-version')).toHaveTextContent('Not this hides this card, and Cisco IOS in any version.')
    await user.click(within(c).getByRole('button', { name: 'Not this' }))
    // one short line: the toast says what was hidden, and nothing about findings when none changed
    expect(await screen.findByText('Hidden: Cisco IOS, any version.', undefined, T)).toBeVisible()
  })

  it('Not this of a card without a system says one short line', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, os_confirmable: undefined, type: 'switch' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    await user.click(within(await card()).getByRole('button', { name: 'Not this' }))
    expect(await screen.findByText('Hidden for this device.', undefined, T)).toBeVisible()
  })

  it('Wrong version opens the OS editor; what the person saves is the device OS, theirs', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ type: 'switch' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const user = userEvent.setup()
    const wrong = within(await card()).getByRole('button', { name: 'Wrong version' })
    expect(wrong).toHaveAttribute('title', 'Type the right version; yours wins.')
    await user.click(wrong)
    const input = await screen.findByDisplayValue('Cisco IOS 15.0(2)SE11', undefined, T)
    await user.clear(input)
    await user.type(input, 'Cisco IOS 15.2(7)E3')
    await user.click(within(await screen.findByRole('dialog', undefined, T)).getByRole('button', { name: 'Save' }))
    await vi.waitFor(() => expect(assetsStore.get().find((x) => x.id === ID)!.os?.value).toBe('Cisco IOS 15.2(7)E3'), T)
    expect(assetsStore.get().find((x) => x.id === ID)!.os?.source).toBe('manual')
  })

  it('a suggestion with no system has no Wrong version and no any-version note', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, os_confirmable: undefined, type: 'switch' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card()
    expect(within(c).queryByRole('button', { name: 'Wrong version' })).toBeNull()
    expect(within(c).queryByTestId('suggestion-any-version')).toBeNull()
  })

  it('a system without a version has no Wrong version and its note says it hides the card', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: 'Linux', os_confirmable: false }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card()
    expect(within(c).queryByRole('button', { name: 'Wrong version' })).toBeNull()
    expect(within(c).getByTestId('suggestion-any-version')).toHaveTextContent('Not this hides this card and Linux on this device.')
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
    for (const name of ['Confirm suggestion', 'Edit first', 'Not this']) expect(within(c).getByRole('button', { name })).toBeDisabled()
  })

  it('a suggestion of the maker and model alone is confirmable too', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, type: undefined, vendor: 'Brother', model: 'HL-L2321D', source_kind: 'dhcp60', id: 'dhcp60' }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('dhcp60')
    expect(c).toHaveTextContent('HL-L2321D')
    expect(within(c).getByRole('button', { name: 'Confirm suggestion' })).toBeEnabled()
    expect(within(c).getByRole('button', { name: 'Not this' })).toBeEnabled()
  })

  it('the product line and the scan texts: information with no tick, a source in words, Confirm sends nothing of the line', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, os_confirmable: undefined, type: undefined, vendor: 'Brother', source_kind: 'httpserver', id: 'httpserver', family: 'HL series', certainty: 0.8 }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('httpserver')
    expect(c).toHaveTextContent(/From its web server's replies \(their Server line\), heard 2 days ago\./)
    expect(within(c).getByTestId('suggestion-family')).toHaveTextContent('Product line')
    expect(within(c).getByTestId('suggestion-family')).toHaveTextContent('HL series')
    expect(within(c).queryByRole('checkbox', { name: /product line/i })).toBeNull()
    expect(c).not.toHaveTextContent('A system without a version')
  })

  it('a product line alone has nothing to confirm', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ os: undefined, os_confirmable: undefined, type: undefined, source_kind: 'sysobjid', id: 'sysobjid', family: 'FortiGate', certainty: 0.9 }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('sysobjid')
    expect(c).toHaveTextContent('Likely')
    expect(within(c).queryByRole('button', { name: 'Confirm suggestion' })).toBeNull()
    expect(within(c).getByRole('button', { name: 'Not this' })).toBeEnabled()
  })

  it('a system its web requests name is information only: said as "Seems to run", no Confirm, no Edit first', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest({ id: 'webua', source_kind: 'webua', heard_at: new Date(Date.now() - 864e5).toISOString(), certainty: 0.5, os: 'Microsoft Windows', os_confirmable: false })
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('webua')
    expect(c).toHaveTextContent('Seems to run Microsoft Windows (from the web requests it made).')
    expect(c).toHaveTextContent(/Heard yesterday\./)
    expect(c).not.toHaveTextContent('Possibly')
    expect(within(c).queryByRole('button', { name: 'Confirm suggestion' })).toBeNull()
    expect(within(c).queryByRole('button', { name: 'Edit first' })).toBeNull()
    expect(within(c).getByRole('button', { name: 'Not this' })).toBeEnabled()
  })

  it('a phone call\'s user agent is named in words', async () => {
    sessionStore.set({ userId: 'u-admin' })
    suggest(snmp({ id: 'sipua', source_kind: 'sipua', os: undefined, os_confirmable: undefined, vendor: 'Grandstream', model: 'GXP1610', certainty: 0.8 }))
    renderApp(`/devices/${ID}`, { role: 'admin' })
    const c = await card('sipua')
    expect(c).toHaveTextContent(/From what its phone software called itself in a call, heard 2 days ago\./)
    expect(within(c).getByRole('button', { name: 'Confirm suggestion' })).toBeEnabled()
  })
})
