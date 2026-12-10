import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, findingsStore } from '@/mocks/stores'
import type { FindingRow } from '@/features/findings/types'
import { ensureBox } from './mocks'
import { findingsChange, matchedSince, outcomePoll } from './identityOutcome'

// The device's OS on the device page (INV-41): the OS in use and where it comes from, a person's OS against what the device states,
// and the Edit dialog that picks a value a source read, types another or goes back to what Vedette detects. After a save the page says
// what the match that followed did to the findings. The sample Junos switch (a-sw02) has "FreeBSD" set by hand; its SNMP answer
// states JUNOS 15.1R7.9 and a network scan's fingerprint reads FreeBSD 11.X.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
const keep = { ...outcomePoll }
beforeEach(() => { ensureBox(); outcomePoll.reads = 3; outcomePoll.ms = 20 })
afterEach(() => { Object.assign(outcomePoll, keep) })

const osRow = async () => (await screen.findByText('OS or firmware', { selector: 'dt' }, T)).nextElementSibling as HTMLElement
const asset = (id: string) => assetsStore.get().find((a) => a.id === id)!
const openEditor = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('button', { name: 'Edit OS or firmware' }, T))
  return screen.findByRole('dialog', { name: 'OS or firmware' }, T)
}

describe('the device OS: what is in use and where it comes from', () => {
  it('a person\'s OS says so, and when the device states another one the two stand side by side', async () => {
    const { container } = renderApp('/devices/a-sw02')
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD$/), T)
    expect(row).toHaveTextContent(/Set by hand on \d/)
    expect(within(row).getByTestId('os-conflict')).toHaveTextContent('You set FreeBSD; the device states JUNOS 15.1R7.9 over SNMP.')
    expect(within(row).getByRole('button', { name: 'Use detected' })).toBeEnabled()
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
    await user.click(within(dialog).getByRole('radio', { name: 'What Vedette detects' }))
    expect(dialog).not.toHaveTextContent('Used on every page')
  })

  it('picking a value a source read sets it; when the match does not show in time the page says the findings are still being matched', async () => {
    const user = userEvent.setup()
    const sent: unknown[] = []
    server.events.on('request:start', async ({ request }) => { if (request.method === 'PATCH' && request.url.endsWith('/inventory/devices/a-sw02')) sent.push(await request.clone().json()) })
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([{ os: 'FreeBSD 11.X' }])
    expect(asset('a-sw02').os?.value).toBe('FreeBSD 11.X')
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD 11\.X$/), T)
    // the switch has no finding before or after: nothing shows that the match ran, so nothing is claimed about it
    expect(await within(row).findByText('Saved. Findings for SW-ACCESS are still being matched; they update on this page.', undefined, T)).toBeInTheDocument()
    server.events.removeAllListeners()
  })

  it('"What Vedette detects" clears the person\'s OS: back to what the device states, and the result names what the match opened', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'What Vedette detects' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^JUNOS 15\.1R7\.9\s*SNMP/), T)
    expect(within(row).queryByTestId('os-conflict')).toBeNull()
    const result = await within(row).findByText(/^Saved\. 1 finding opened\.$/, undefined, T)
    expect(result.closest('p')).toHaveAttribute('role', 'status')
    expect(within(row).getByRole('link', { name: 'See findings' })).toHaveAttribute('href', expect.stringContaining('tab=findings'))
    expect(findingsStore.get().filter((f) => f.asset_id === 'a-sw02' && f.status === 'suspected').map((f) => f.cve)).toEqual(['CVE-2015-5477'])
  })

  it('Use detected on the conflict line goes back in one click; setting the scan\'s FreeBSD again closes what the match opened', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Use detected' }, T))
    expect(await within(row).findByText('The OS is now JUNOS 15.1R7.9. 1 finding opened.', undefined, T)).toBeInTheDocument()
    const dialog = await openEditor(user)
    expect(within(dialog).getByRole('radio', { name: 'What Vedette detects' })).toBeChecked()
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(row).findByText('Saved. 1 finding closed.', undefined, T)).toBeInTheDocument()
  })

  it('a change the match takes without changing any finding says so', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-srvad') // one open finding (Windows), which the match keeps
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'Another system' }))
    await user.type(within(dialog).getByRole('textbox', { name: 'System' }), 'Windows Server 2016 (1607)')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    const row = await osRow()
    expect(await within(row).findByText('Saved. No finding changed.', undefined, T)).toBeInTheDocument()
    expect(asset('a-srvad').os?.value).toBe('Windows Server 2016 (1607)')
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
    let patched = 0
    server.events.on('request:start', ({ request }) => { if (request.method === 'PATCH') patched++ })
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(patched).toBe(0)
    expect(screen.queryByText(/^Saved\./)).toBeNull()
    server.events.removeAllListeners()
  })
})

describe('what a match did', () => {
  const f = (id: string, status: FindingRow['status'], last_seen = '2026-12-01T00:00:00Z') => ({ id, status, last_seen }) as FindingRow
  it('counts closed and opened findings, a gone open finding as closed and a reopened one as opened', () => {
    expect(findingsChange([f('a', 'suspected'), f('b', 'confirmed'), f('c', 'not_relevant')], [f('a', 'not_relevant'), f('c', 'suspected'), f('d', 'suspected')])).toEqual({ closed: 2, opened: 2 })
    expect(findingsChange([f('a', 'suspected')], [f('a', 'suspected')])).toEqual({ closed: 0, opened: 0 })
  })
  it('a match shows by a changed finding or a newer last match after the save, never by an older one', () => {
    const since = Date.parse('2026-12-02T00:00:00Z')
    expect(matchedSince([f('a', 'suspected')], [f('a', 'suspected')], since)).toBe(false)
    expect(matchedSince([f('a', 'suspected')], [f('a', 'suspected', '2026-12-02T00:00:01Z')], since)).toBe(true)
    expect(matchedSince([], [f('a', 'suspected')], since)).toBe(true)
    expect(matchedSince([], [], since)).toBe(false)
  })
})
