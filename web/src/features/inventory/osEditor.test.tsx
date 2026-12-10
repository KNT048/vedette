import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore, findingsStore } from '@/mocks/stores'
import { outcome } from '@/test/outcome'
import { ensureBox } from './mocks'
import { FOLLOW_POLL } from '@/lib/outcomeFollow'

// The device's OS on the device page (INV-41): the OS in use and where it comes from, a person's OS against what the device states,
// and the Edit dialog that picks a value a source read, types another or goes back to what Vedette detects. A dialog stays open on
// what its save did, from the box's answer (it matches the device in the request); a one-click action says it in the status line
// under the field. The sample Junos switch (a-sw02) has "FreeBSD" set by hand; its SNMP answer states JUNOS 15.1R7.9 and a network
// scan's fingerprint reads FreeBSD 11.X. Its BIND flaw opens when the OS in use is Junos again and closes when a person's OS says
// otherwise; a match that changes nothing says so.
vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
beforeEach(() => { ensureBox() })
afterEach(() => { server.events.removeAllListeners() })

const NOTHING = 'Saved. Vedette matched the device again with the change; no finding or question changed.'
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
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(NOTHING), T)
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
    expect(within(dialog).getByRole('radio', { name: 'Choose from the list' })).toBeInTheDocument()
    expect(within(dialog).getByRole('radio', { name: 'A system not in the list' })).toBeInTheDocument()
    expect(within(dialog).getByTestId('os-now')).toHaveTextContent(/^In use: FreeBSD · Set by hand on \d/)
    // the person's FreeBSD against what the switch states over SNMP: said before the save
    expect(within(dialog).getByTestId('os-overrides')).toHaveTextContent('The device states JUNOS 15.1R7.9 over SNMP; your choice overrides that on every page and for every finding of this device.')
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    expect(within(dialog).getByTestId('os-overrides')).toBeInTheDocument()
    await user.click(detected)
    expect(within(dialog).queryByTestId('os-overrides')).toBeNull()
    expect(dialog).not.toHaveTextContent('Used on every page')
  })

  it('a system from the list: it starts on the system in use, a release from the list or typed, said as it will be stored; the same system as the device states is no conflict', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'Choose from the list' }))
    const family = within(dialog).getByRole('combobox', { name: 'System' })
    expect(family).toHaveValue('freebsd') // the person's FreeBSD
    expect(within(dialog).getByRole('combobox', { name: 'Release' })).toHaveValue('')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByText('Choose the release.')).toBeInTheDocument()
    expect(sent).toEqual([])
    await user.selectOptions(family, 'junos')
    const release = within(dialog).getByRole('textbox', { name: 'Release' })
    expect(release).toHaveAccessibleDescription('For example 15.1R7.9')
    await user.type(release, '21.4R3 <b>')
    expect(within(dialog).getByText('Letters, digits and . _ ( ) + / - only, at most 40 characters.')).toBeInTheDocument()
    await user.clear(release)
    await user.type(release, '21.4R3')
    expect(within(dialog).getByTestId('os-will-be')).toHaveTextContent('Vedette stores it as JUNOS 21.4R3.')
    expect(within(dialog).queryByTestId('os-overrides')).toBeNull() // Junos, as the switch states: another release is no other system
    expect(dialog).toHaveTextContent('Used on every page and for every finding of this device until you go back to what Vedette detects.')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await within(dialog).findByTestId('dialog-result', undefined, T)
    expect(sent).toEqual([{ os: 'JUNOS 21.4R3' }])
  })

  it('the list starting on what Vedette detects pins nothing: Save sends nothing and the OS keeps following its sources', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-rt02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'Choose from the list' }))
    expect(within(dialog).getByTestId('os-will-be')).toHaveTextContent('RouterOS 7.14 is what Vedette detects: nothing is pinned, and it keeps following its sources.')
    expect(dialog).not.toHaveTextContent('Used on every page')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    expect(sent).toEqual([])
    // a person's OS and the list on what the sources detect: Save goes back to them ("")
    const user2 = userEvent.setup()
    cleanup()
    renderApp('/devices/a-sw02')
    const d2 = await openEditor(user2)
    await user2.click(within(d2).getByRole('radio', { name: 'Choose from the list' }))
    await user2.selectOptions(within(d2).getByRole('combobox', { name: 'System' }), 'junos')
    await user2.type(within(d2).getByRole('textbox', { name: 'Release' }), '15.1R7.9')
    expect(within(d2).getByTestId('os-will-be')).toHaveTextContent('JUNOS 15.1R7.9 is what Vedette detects: Save goes back to following its sources.')
    await user2.click(within(d2).getByRole('button', { name: 'Save' }))
    await within(d2).findByTestId('dialog-result', undefined, T)
    expect(sent).toEqual([{ os: '' }])
  })

  it('a release from a list: Ubuntu writes its name as the device states it; another release is typed', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'Choose from the list' }))
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'System' }), 'ubuntu')
    const release = within(dialog).getByRole('combobox', { name: 'Release' })
    expect(release).toHaveValue('') // another family: its release is the person's pick, never a default
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(within(dialog).getByText('Choose the release.')).toBeInTheDocument()
    expect(sent).toEqual([])
    await user.selectOptions(release, '24.04 LTS')
    expect(within(dialog).getByTestId('os-will-be')).toHaveTextContent('Vedette stores it as Ubuntu 24.04 LTS.')
    expect(within(dialog).getByTestId('os-overrides')).toBeInTheDocument()
    await user.selectOptions(release, 'Another release…')
    await user.type(within(dialog).getByRole('textbox', { name: 'Release, as the vendor writes it' }), '23.10')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await within(dialog).findByTestId('dialog-result', undefined, T)
    expect(sent).toEqual([{ os: 'Ubuntu 23.10' }])
  })

  it('picking a value a source read sets it; a match that changes nothing says so, with the box\'s reason', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    // the dialog stays open on the box's answer
    expect(await within(dialog).findByTestId('dialog-result', undefined, T)).toHaveTextContent(NOTHING)
    expect(within(dialog).getByTestId('dialog-result')).toHaveAttribute('data-tone', 'warn')
    expect(sent).toEqual([{ os: 'FreeBSD 11.X' }])
    expect(asset('a-sw02').os?.value).toBe('FreeBSD 11.X')
    expect(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' })).toBeDisabled()
    expect(within(dialog).queryByRole('button', { name: 'Save' })).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull(), T)
    const row = await osRow()
    await waitFor(() => expect(within(row).getByTestId('device-os')).toHaveTextContent(/^FreeBSD 11\.X$/), T)
    expect(within(row).getByRole('status')).toHaveTextContent(NOTHING)
  })

  it('"What Vedette detects" clears the person\'s OS: back to what the device states, and the result names what the match opened', async () => {
    const user = userEvent.setup()
    const sent = patches()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'What Vedette detects' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Saved\. 1 new finding \(CVE-2015-5477\)\. See findings$/), T)
    expect(within(dialog).getByRole('link', { name: 'CVE-2015-5477' })).toHaveAttribute('href', '/cve/CVE-2015-5477')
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
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. 1 new finding (CVE-2015-5477). See findings'), T)
    await waitFor(() => expect(status).toHaveFocus(), T)
    const dialog = await openEditor(user)
    expect(within(dialog).getByRole('radio', { name: 'What Vedette detects' })).toBeChecked()
    expect(status).toBeEmptyDOMElement() // while the dialog is open it says the result itself
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Saved\. 1 finding closed \(CVE-2015-5477\)\./), T)
  })

  it('a save that fails leaves the result of the one before', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const row = await osRow()
    await user.click(await within(row).findByRole('button', { name: 'Use detected' }, T))
    const status = within(row).getByRole('status')
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. 1 new finding (CVE-2015-5477).'), T)
    server.use(http.patch('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ error: { code: 'bad_os', message: 'The operating system cannot contain control characters.' } }, { status: 400 })))
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'FreeBSD 11.X' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByRole('alert', undefined, T)).toHaveTextContent('The operating system cannot contain control characters.')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(status).toHaveTextContent('The OS is now JUNOS 15.1R7.9. 1 new finding (CVE-2015-5477).'), T)
  })

  it('a match still running when the box answered: the dialog says so, and the line under the OS and the page say the same result once it settled', async () => {
    const user = userEvent.setup()
    const fast = FOLLOW_POLL.fast
    FOLLOW_POLL.fast = 20
    let settled = false
    let reads = 0
    server.use(
      http.patch('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ ok: true, outcome: outcome({ state: 'pending', devices: ['a-sw02'], follow: { after: 7, other_changes: false } }) })),
      http.get('*/api/v1/findings/outcome', () => {
        reads++
        return HttpResponse.json(settled ? outcome({ devices: ['a-sw02'], opened: ['CVE-2015-5477'] }) : outcome({ state: 'pending', devices: ['a-sw02'] }))
      }),
    )
    try {
      renderApp('/devices/a-sw02')
      const dialog = await openEditor(user)
      await user.click(within(dialog).getByRole('radio', { name: 'What Vedette detects' }))
      await user.click(within(dialog).getByRole('button', { name: 'Save' }))
      expect(await within(dialog).findByTestId('dialog-result', undefined, T)).toHaveTextContent('Saved. Vedette is still matching this device with the change.')
      await user.click(within(dialog).getByRole('button', { name: 'Done' }))
      const last = await screen.findByTestId('last-change', undefined, T)
      const status = within(await osRow()).getByRole('status')
      await waitFor(() => expect(last).toHaveTextContent(/^Your last change \(.+\)Vedette is still matching this device with the change\.$/), T)
      expect(status).toHaveTextContent('Saved. Vedette is still matching this device with the change.')
      settled = true
      await waitFor(() => expect(last).toHaveTextContent(/^Your last change \(.+\)1 new finding \(CVE-2015-5477\)\./), T)
      await waitFor(() => expect(status).toHaveTextContent('Saved. 1 new finding (CVE-2015-5477).'), T)
      // one read at a time: the page's line reads it, the line under the field shows the same answer
      const n = reads
      await new Promise((r) => setTimeout(r, 100))
      expect(reads).toBe(n)
    } finally {
      FOLLOW_POLL.fast = fast
    }
  })

  it('a typed system is checked before it is sent; a refusal stays in the dialog with the box\'s words', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02')
    const dialog = await openEditor(user)
    await user.click(within(dialog).getByRole('radio', { name: 'A system not in the list' }))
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
