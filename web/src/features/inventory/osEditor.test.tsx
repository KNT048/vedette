import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, findingsStore } from '@/mocks/stores'
import type { FindingRow } from '@/features/findings/types'
import { ensureBox } from './mocks'
import { findingsChange, matchedSince, outcomePoll, resultText, type IdentityResult } from './identityOutcome'

// The device's OS on the device page (INV-41): the OS in use and where it comes from, a person's OS against what the device states,
// and the Edit dialog that picks a value a source read, types another or goes back to what Vedette detects. A dialog stays open on
// what its save did; a one-click action says it in the status line under the field. The sample Junos switch (a-sw02) has "FreeBSD"
// set by hand; its SNMP answer states JUNOS 15.1R7.9 and a network scan's fingerprint reads FreeBSD 11.X. Its BIND flaw opens when
// the OS in use is Junos again and closes when a person's OS says otherwise; a match that changes nothing leaves the findings as they
// were, as on the box.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
const keep = { ...outcomePoll }
beforeEach(() => { ensureBox(); outcomePoll.reads = 3; outcomePoll.ms = 20 })
afterEach(() => { Object.assign(outcomePoll, keep); server.events.removeAllListeners() })

const LATE = 'Saved. Vedette has not shown what this changed for the findings yet.'
const osRow = async () => (await screen.findByText('OS or firmware', { selector: 'dt' }, T)).nextElementSibling as HTMLElement
const asset = (id: string) => assetsStore.get().find((a) => a.id === id)!
const openEditor = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('button', { name: 'Edit OS or firmware' }, T))
  return screen.findByRole('dialog', { name: 'OS or firmware' }, T)
}
const patches = () => {
  const sent: unknown[] = []
  server.events.on('request:start', async ({ request }) => { if (request.method === 'PATCH') sent.push(await request.clone().json()) })
  return sent
}

describe('the device OS: what is in use and where it comes from', () => {
  it('a person\'s OS says so, and when the device states another one the two stand side by side', async () => {
    const { container } = renderApp('/devices/a-sw02')
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD$/), T)
    expect(row).toHaveTextContent(/Set by hand on \d/)
    expect(within(row).getByTestId('os-conflict')).toHaveTextContent('You set FreeBSD; the device states JUNOS 15.1R7.9 over SNMP.')
    expect(within(row).getByRole('button', { name: 'Use detected' })).toBeEnabled()
    expect(within(row).getByRole('button', { name: 'Keep mine' })).toBeEnabled()
    expect(within(row).getByRole('status')).toBeEmptyDOMElement() // the status line is there before anything is said in it
    await expectNoA11yViolations(container)
  })

  it('an OS a source reads shows that source, with no conflict line', async () => {
    renderApp('/devices/a-rt02')
    const row = await osRow()
    expect(row).toHaveTextContent(/^RouterOS 7\.14\s*SNMP\s*\(high confidence\)$/)
    expect(screen.queryByTestId('os-conflict')).toBeNull()
  })

  it('a viewer sees the OS, its source and the conflict, and no edit', async () => {
    renderApp('/devices/a-sw02', { role: 'viewer' })
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('os-conflict')).toBeInTheDocument(), T)
    expect(screen.queryByRole('button', { name: 'Edit OS or firmware' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Edit device type' })).toBeNull()
    expect(within(row).queryByRole('button', { name: 'Use detected' })).toBeNull()
    expect(within(row).queryByRole('button', { name: 'Keep mine' })).toBeNull()
  })

  it('Keep mine keeps the person\'s OS and the conflict goes quiet, also after a reload', async () => {
    const user = userEvent.setup()
    const first = renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Keep mine' }, T))
    await waitFor(() => expect(within(row).queryByTestId('os-conflict')).toBeNull(), T)
    const status = within(row).getByRole('status')
    expect(status).toHaveTextContent('Keeping your value. This notice shows again if the detected value changes.')
    await waitFor(() => expect(status).toHaveFocus(), T)
    expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD$/)
    first.unmount()
    renderApp('/devices/a-sw02')
    await waitFor(async () => expect(within(await osRow()).getByTestId('device-os')).toHaveTextContent(/^FreeBSD$/), T)
    expect(screen.queryByTestId('os-conflict')).toBeNull()
  })
})

describe('a kept OS conflict', () => {
  it('holds only while the person\'s OS stays: another OS of theirs asks about the reading again', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Keep mine' }, T))
    await waitFor(() => expect(within(row).queryByTestId('os-conflict')).toBeNull(), T)
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(LATE), T)
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(within(row).getByTestId('os-conflict')).toHaveTextContent('You set FreeBSD 11.X; the device states JUNOS 15.1R7.9 over SNMP.'), T)
  })
})

describe('the OS editor', () => {
  it('offers what Vedette detects, each value a source read with its source, the person\'s own and another one; it says the OS is used everywhere', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    const detected = within(dialog).getByRole('radio', { name: 'What Vedette detects' })
    expect(detected).not.toBeChecked()
    expect(detected).toHaveAccessibleDescription(/^JUNOS 15\.1R7\.9 · SNMP · seen /)
    expect(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' })).toHaveAccessibleDescription(/^Network scan guess · seen /)
    const mine = within(dialog).getByRole('radio', { name: 'FreeBSD' })
    expect(mine).toBeChecked()
    expect(mine).toHaveAccessibleDescription(/^Set by hand on \d/)
    expect(within(dialog).getByRole('radio', { name: 'Another system' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('Used on every page and to match vulnerabilities until you go back to what Vedette detects.')
    await user.click(detected)
    expect(dialog).not.toHaveTextContent('Used on every page')
  })

  it('picking a value a source read sets it; a match that changes no finding shows nothing, and the dialog says only what is known', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    // the dialog stays open on the result: first the check, then what is known
    expect(await within(dialog).findByTestId('dialog-result', undefined, T)).toHaveTextContent(/^Saved\./)
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(LATE), T)
    expect(sent).toEqual([{ os: 'FreeBSD 11.X' }])
    expect(asset('a-sw02').os?.value).toBe('FreeBSD 11.X')
    expect(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' })).toBeDisabled()
    expect(within(dialog).queryByRole('button', { name: 'Save' })).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD 11\.X$/), T)
    expect(within(row).getByRole('status')).toHaveTextContent(LATE)
  })

  it('"What Vedette detects" clears the person\'s OS: back to what the device states, and the result names what the match opened', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'What Vedette detects' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Saved\. 1 finding opened\. See findings$/), T)
    expect(within(dialog).getByRole('link', { name: 'See findings' })).toHaveAttribute('href', expect.stringContaining('tab=findings'))
    expect(sent).toEqual([{ os: '' }])
    expect(findingsStore.get().filter((f) => f.asset_id === 'a-sw02' && f.status === 'suspected').map((f) => f.cve)).toEqual(['CVE-2015-5477'])
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^JUNOS 15\.1R7\.9\s*SNMP/), T)
    expect(within(row).queryByTestId('os-conflict')).toBeNull()
  })

  it('Use detected on the conflict line goes back in one click and says it under the field; setting FreeBSD again closes what was opened', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Use detected' }, T))
    const status = within(row).getByRole('status')
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. 1 finding opened.'), T)
    await waitFor(() => expect(status).toHaveFocus(), T)
    const dialog = await openEditor(user)
    expect(within(dialog).getByRole('radio', { name: 'What Vedette detects' })).toBeChecked()
    expect(status).toBeEmptyDOMElement() // while the dialog is open it says the result itself
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Saved\. 1 finding closed\./), T)
  })

  it('a save that fails leaves the result of the one before to finish', async () => {
    outcomePoll.reads = 2
    outcomePoll.ms = 1500
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Use detected' }, T))
    const status = within(row).getByRole('status')
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. Checking what this changes…'), T)
    server.use(http.patch('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ error: { code: 'bad_os', message: 'The operating system cannot contain control characters.' } }, { status: 400 })))
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByRole('alert', undefined, T)).toHaveTextContent('The operating system cannot contain control characters.')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. 1 finding opened.'), { timeout: 8000 })
  })

  it('a typed system is checked before it is sent; a refusal stays in the dialog with the box\'s words', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'Another system' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByText('Type the system the device runs.')).toBeInTheDocument()
    await user.type(within(dialog).getByRole('textbox', { name: 'System' }), 'Junos <b>')
    expect(within(dialog).getByText('At most 200 characters, without < or >.')).toBeInTheDocument()
    await user.clear(within(dialog).getByRole('textbox', { name: 'System' }))
    await user.type(within(dialog).getByRole('textbox', { name: 'System' }), 'Junos OS 21.4R3')
    server.use(http.patch('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ error: { code: 'bad_os', message: 'The operating system cannot contain control characters.' } }, { status: 400 })))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByRole('alert', undefined, T)).toHaveTextContent('The operating system cannot contain control characters.')
    expect(screen.getByRole('dialog', { name: 'OS or firmware' })).toBeInTheDocument()
    expect(asset('a-sw02').os?.value).toBe('FreeBSD')
  })

  it('saving what is already in use changes nothing and sends nothing', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([])
    expect(within(await osRow()).getByRole('status')).toBeEmptyDOMElement()
  })
})

describe('the type editor', () => {
  it('a device of unknown type: Save with no type picked sends nothing, and Unknown is never offered as a person\'s type', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-unk02')
    await user.click(await screen.findByRole('button', { name: 'Edit device type' }, T))
    const dialog = await screen.findByRole('dialog', { name: 'Device type' }, T)
    const select = within(dialog).getByRole('combobox', { name: 'Type' })
    expect(select).toHaveValue('')
    expect(within(select).queryByRole('option', { name: 'Unknown' })).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([])
    expect(asset('a-unk02').kind).toBe('unknown')
  })

  it('Save on the type a source reads sends nothing', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-nas01')
    await user.click(await screen.findByRole('button', { name: 'Edit device type' }, T))
    const dialog = await screen.findByRole('dialog', { name: 'Device type' }, T)
    expect(within(dialog).getByRole('radio', { name: 'NAS' })).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([])
  })
})

describe('what a match did', () => {
  const f = (id: string, status: FindingRow['status'], last_seen = '2026-12-01T00:00:00Z') => ({ id, status, last_seen }) as FindingRow
  it('counts closed and opened findings, a gone open finding as closed and a reopened one as opened', () => {
    expect(findingsChange([f('a', 'suspected'), f('b', 'confirmed'), f('c', 'not_relevant')], [f('a', 'not_relevant'), f('c', 'suspected'), f('d', 'suspected')])).toEqual({ closed: 2, opened: 2 })
    expect(findingsChange([f('a', 'suspected')], [f('a', 'suspected')])).toEqual({ closed: 0, opened: 0 })
  })
  it('a match shows only by a finding that is new, gone or changed', () => {
    expect(matchedSince([f('a', 'suspected')], [f('a', 'suspected')])).toBe(false)
    expect(matchedSince([f('a', 'suspected')], [f('a', 'suspected', '2026-12-02T00:00:01Z')])).toBe(true)
    expect(matchedSince([f('a', 'suspected')], [f('a', 'not_relevant')])).toBe(true)
    expect(matchedSince([], [f('a', 'suspected')])).toBe(true)
    expect(matchedSince([], [])).toBe(false)
  })
  it('says what is known: the check, the change, nothing changed, or that nothing has shown yet', async () => {
    const { default: i18n } = await import('@/lib/i18n')
    const t = i18n.getFixedT('en', 'inventory') as unknown as (k: string, o?: Record<string, unknown>) => string
    const r = (state: IdentityResult['state'], change?: IdentityResult['change']): IdentityResult => ({ field: 'os', seq: 1, lead: 'Saved.', state, change })
    expect(resultText(t, r('plain'))).toBe('Saved.')
    expect(resultText(t, r('checking'))).toBe('Saved. Checking what this changes…')
    expect(resultText(t, r('done', { closed: 2, opened: 1 }))).toBe('Saved. 2 findings closed, 1 opened.')
    expect(resultText(t, r('done', { closed: 0, opened: 0 }))).toBe('Saved. No finding changed.')
    expect(resultText(t, r('late'))).toBe(LATE)
  })
})
