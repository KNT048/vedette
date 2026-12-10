// A finding whose CVE the vendor's own record lists only on other hardware than the model the device states: its page and drawer say
// what is listed, the model and why Vedette keeps it open. When only a person can rule it out, they offer "Not relevant" with that
// evidence as the note; when the device may be affected (shared hardware, NVD's rows), they say so and offer nothing. The device's
// lists tag the rows a person may rule out and offer at once only those a stated model alone keeps open, never one exploited or under
// attack here; the box leaves out any that became so before it writes, and the result says how many.
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HeldLine } from '@/components/common/status'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import type { FindingRecord } from '@/mocks/seed/findings'
import { records, unhandled } from './modelMocks'
import type { OtherHardware } from './types'

const T = { timeout: 8000 }
const AT = '2026-12-01T08:00:00.000Z'
const KEV = { layer: 2 as const, source: 'cisa-kev', name: 'CISA KEV', date: '2026-11-20', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', detail: null, due: null }
const ATTACK = { layer: 1 as const, source: 'ids', name: 'Intrusion alert', date: '2026-12-01', url: null, detail: null, due: null }
const POC = { layer: 3 as const, source: 'github-poc', name: 'GitHub', date: '2026-11-28', url: 'https://github.example.com/sample/poc', detail: '3 independent authors', due: null }

/** The sample Junos switch (SW-ACCESS) states its model EX2300-24P. */
const hw = (kept: OtherHardware['kept'], listed = ['SRX Series', 'MX Series'], vendor = 'Juniper'): OtherHardware => ({ vendor, listed, model: 'EX2300-24P', kept })

/** An open Junos OS finding on `asset`, of CVE-2026-1337<n>; exploited (layer 2) or with a public exploit (layer 3) when its hardware
 *  note says so, unless `layer` says otherwise. */
function finding(n: number, other: OtherHardware | null, asset = 'a-sw02', layer?: FindingRecord['layer']): FindingRecord {
  const l = layer ?? (other?.kept === 'exploited' ? 2 : other?.kept === 'exploit_signal' ? 3 : 5)
  return {
    id: `fv-hw-${asset}-${n}`, asset_id: asset, cve: `CVE-2026-1337${n}`, software: { id: `s-hw-${asset}`, name: 'Junos OS', version: '15.1R7.9' },
    verified: 'device', basis: 'device_version', verified_by: null, verified_at: AT,
    fix: { key: 'juniper:junos|unknown|', kind: 'unknown', product: 'Junos OS', version: null, ref: null, url: null },
    ...unhandled, layer: l, urgency_at: AT, reasons: l === 1 ? [ATTACK] : l === 2 ? [KEV] : l === 3 ? [POC] : [], internet: null, first_seen: AT, last_seen: AT, reopened: null, events: [],
    other_hardware: other,
  }
}
const add = (...rs: FindingRecord[]) => records.update((l) => [...l, ...rs])
const stored = (id: string) => records.get().find((r) => r.id === id)!

/** The bodies of POST /findings/handle sent while it listens. */
function handleBodies() {
  const sent: Promise<Record<string, unknown>>[] = []
  const on = ({ request }: { request: Request }) => { if (request.method === 'POST' && new URL(request.url).pathname.endsWith('/findings/handle')) sent.push(request.clone().json()) }
  server.events.on('request:start', on)
  return { all: () => Promise.all(sent), stop: () => server.events.removeListener('request:start', on) }
}

const ASK = 'If that is its model, mark it not relevant.'
/** Each reason: its sentence, and whether a person is asked to rule it out (the invitation and Not relevant…) or told it may be affected. */
const KEPT: [OtherHardware['kept'], string, boolean][] = [
  ['exploited', 'This device states its model as EX2300-24P. The CVE is on an exploited list, or exploited or under attack here, so Vedette never rules it out on a model: you decide, one finding at a time.', true],
  ['exploit_signal', 'This device states its model as EX2300-24P. A public exploit or another exploitation signal names this CVE, so Vedette never rules it out on a model: you decide, one finding at a time.', true],
  ['shared_hardware', 'This device states its model as EX2300-24P. A line listed shares this model\'s hardware, so a flaw listed for it may be in this device: it may be affected.', false],
  ['nvd_may_cover', 'This device states its model as EX2300-24P. NVD lists this version as affected on every device, or on hardware this model may be, so this device may be affected.', false],
  ['hybrid_model', 'This device states its model as EX2300-24P. Its line is built on another line\'s hardware, so Vedette does not rule hardware out by its name: you decide, one finding at a time.', true],
  ['unverified', 'This device states its model as EX2300-24P. Vedette takes a model as proof only from a recent SNMP answer of one chassis that also states this OS version; this one is not.', true],
  ['same_series', 'This device states its model as EX2300-24P. Some of the hardware listed has the same letters, and Vedette does not tell such names apart.', true],
  ['nvd_unread', 'This device states its model as EX2300-24P. NVD\'s rows for this version were read before Vedette kept their hardware; the next full read of NVD decides.', true],
]

describe('a finding listed only for other hardware: its page', () => {
  it.each(KEPT.filter(([, , ask]) => !ask))('kept %s: says the device may be affected, and invites no one to close it', async (kept, why) => {
    add(finding(1, hw(kept)))
    renderApp('/findings/fv-hw-a-sw02-1')
    const notice = await screen.findByTestId('other-hardware', {}, T)
    expect(notice).toHaveTextContent('Juniper lists CVE-2026-13371 only on SRX Series and MX Series')
    expect(notice).toHaveTextContent(why)
    expect(notice).not.toHaveTextContent(ASK)
    expect(within(notice).queryByRole('button', { name: /not relevant/ })).toBeNull()
    expect(screen.getAllByRole('button', { name: 'Close…' }).length).toBeGreaterThan(0) // the page's own Close stays
  })

  it.each(KEPT.filter(([, , ask]) => ask))('kept %s: says what the vendor lists, the model and why it stays open, and opens Not relevant with that evidence', async (kept, why) => {
    add(finding(1, hw(kept)))
    renderApp('/findings/fv-hw-a-sw02-1')
    const notice = await screen.findByTestId('other-hardware', {}, T)
    expect(notice).toHaveTextContent('Juniper lists CVE-2026-13371 only on SRX Series and MX Series')
    expect(notice).toHaveTextContent(`${why} ${ASK}`)
    await userEvent.click(within(notice).getByRole('button', { name: 'Mark CVE-2026-13371 not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: CVE-2026-13371' }, T)
    expect(within(dlg).getByRole('radio', { name: /^Not relevant/ })).toBeChecked()
    expect(within(dlg).getAllByRole('radio')).toHaveLength(1)
    expect(within(dlg).getByRole('textbox')).toHaveValue('Juniper lists CVE-2026-13371 only on SRX Series and MX Series. This device\'s model is EX2300-24P.')
    if (kept !== 'exploited') return
    // one exploited finding at a time, from its own page: the person's handling, with the evidence as its note, never left out as exploited
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: 'Mark not relevant' }))
      await waitFor(() => expect(stored('fv-hw-a-sw02-1').state).toBe('handled'), T)
      expect(await sent.all()).toEqual([expect.not.objectContaining({ exclude_exploited: expect.anything() })])
    } finally { sent.stop() }
    expect(stored('fv-hw-a-sw02-1')).toMatchObject({ resolution: 'not_relevant', via: 'person', note: 'Juniper lists CVE-2026-13371 only on SRX Series and MX Series. This device\'s model is EX2300-24P.' })
    await waitFor(() => expect(screen.queryByTestId('other-hardware')).toBeNull(), T) // handled: no notice any more
  })

  it('names the vendor generically when the catalogue names none; a viewer reads it but cannot mark it', async () => {
    add(finding(1, hw('unverified', ['SRX Series'], '')))
    renderApp('/findings/fv-hw-a-sw02-1', { role: 'viewer' })
    const notice = await screen.findByTestId('other-hardware', {}, T)
    expect(notice).toHaveTextContent('The vendor lists CVE-2026-13371 only on SRX Series')
    expect(within(notice).getByRole('button', { name: 'Mark CVE-2026-13371 not relevant on SW-ACCESS' })).toBeDisabled()
  })
})

describe('findings listed only for other hardware: the device\'s lists', () => {
  /** SW-ACCESS: one exploited and two other CVEs listed only for other hardware, and one of its own. */
  const sample = () => add(finding(0, hw('exploited', ['SRX Series'])), finding(1, hw('unverified', ['SRX Series'])), finding(2, hw('same_series', ['EX4100 Series', 'EX4400 Series'])), finding(3, null))

  it('the device page offers every one but the exploited at once, with the evidence as the note; the exploited one is marked from its drawer', async () => {
    sample()
    renderApp('/devices/a-sw02?tab=findings&status=all')
    const notice = await screen.findByTestId('other-hardware-device', {}, T)
    expect(notice).toHaveTextContent('Juniper lists 3 of this device\'s CVEs only on other hardware')
    expect(notice).toHaveTextContent('This device states its model as EX2300-24P; each finding says why Vedette keeps it open. If that is its model, mark them not relevant. 1 needs deciding on its own: open it.')
    // each row says what is listed, briefly; the sentence is the notice's
    const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    for (const b of within(list).queryAllByRole('button').filter((x) => x.getAttribute('aria-expanded') === 'false')) await userEvent.click(b)
    const tags = await within(list).findAllByTestId('other-hardware-tag', {}, T)
    expect(tags.map((x) => x.textContent).sort()).toEqual(['Listed only for EX4100 Series+1', 'Listed only for SRX Series', 'Listed only for SRX Series'])
    expect(screen.queryAllByTestId('other-hardware-line')).toHaveLength(0) // the notice says it once on the device's own page

    await userEvent.click(within(notice).getByRole('button', { name: 'Mark 2 findings listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(dlg).toHaveTextContent('Acts on 2 findings (2 CVEs) on one device: SW-ACCESS.')
    expect(within(dlg).getAllByRole('checkbox').map((c) => within(dlg).getByText((_, el) => el?.tagName === 'LABEL' && el.getAttribute('for') === c.id).textContent)).toEqual(['CVE-2026-13371', 'CVE-2026-13372'])
    const note = 'Juniper lists these CVEs only on other hardware: SRX Series, EX4100 Series, and EX4400 Series. This device\'s model is EX2300-24P.'
    expect(within(dlg).getByRole('textbox')).toHaveValue(note)
    expect(within(dlg).getByRole('radio', { name: /^Not relevant/ })).toBeChecked()
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close 2 findings' }))
    await waitFor(() => expect(stored('fv-hw-a-sw02-1').state).toBe('handled'), T)
    for (const id of ['fv-hw-a-sw02-1', 'fv-hw-a-sw02-2']) expect(stored(id)).toMatchObject({ resolution: 'not_relevant', note })
    expect(stored('fv-hw-a-sw02-0').state).toBe('open') // the exploited one is never marked in bulk
    expect(stored('fv-hw-a-sw02-3').state).toBe('open')

    // now only the exploited one: no bulk action, and its drawer offers Not relevant for it alone
    await waitFor(() => expect(screen.getByTestId('other-hardware-device')).toHaveTextContent('Juniper lists 1 of this device\'s CVEs only on other hardware'), T)
    expect(screen.getByTestId('other-hardware-device')).toHaveTextContent('If that is its model, mark it not relevant. 1 needs deciding on its own: open it.')
    expect(within(screen.getByTestId('other-hardware-device')).queryByRole('button')).toBeNull()
    for (const b of within(list).queryAllByRole('button').filter((x) => x.getAttribute('aria-expanded') === 'false')) await userEvent.click(b)
    await userEvent.click(await waitFor(() => { const r = within(list).getAllByRole('button').find((b) => b.textContent?.startsWith('CVE-2026-13370')); if (!r) throw new Error('row'); return r }, T))
    const drawer = await screen.findByRole('dialog', {}, T)
    const inDrawer = await within(drawer).findByTestId('other-hardware', {}, T)
    expect(inDrawer).toHaveTextContent('Juniper lists CVE-2026-13370 only on SRX Series')
    expect(inDrawer).toHaveTextContent('The CVE is on an exploited list, or exploited or under attack here, so Vedette never rules it out on a model')
    expect(within(inDrawer).getByRole('button', { name: 'Mark CVE-2026-13370 not relevant on SW-ACCESS' })).toBeEnabled()
  })

  it('Findings by device: the device\'s line offers the ones not exploited; nothing when only exploited ones are listed', async () => {
    sample()
    const { unmount } = renderApp('/findings?tab=open&group=device&status=all')
    await userEvent.click(await screen.findByRole('button', { name: 'Show or hide the findings of SW-ACCESS' }, T))
    const line = await screen.findByTestId('other-hardware-line', {}, T)
    const bar = line.parentElement!
    expect(line).toHaveTextContent('3 listed only for other hardware')
    expect(bar).toHaveTextContent('1 needs deciding on its own: open it.')
    await userEvent.click(within(bar).getByRole('button', { name: 'Mark 2 findings listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(within(dlg).getAllByRole('checkbox')).toHaveLength(2)
    expect(dlg).not.toHaveTextContent('CVE-2026-13370')
    unmount()

    records.update((l) => l.filter((r) => r.id !== 'fv-hw-a-sw02-1' && r.id !== 'fv-hw-a-sw02-2'))
    renderApp('/findings?tab=open&group=device&status=all')
    await userEvent.click(await screen.findByRole('button', { name: 'Show or hide the findings of SW-ACCESS' }, T))
    const only = await screen.findByTestId('other-hardware-line', {}, T)
    expect(only.parentElement).toHaveTextContent('1 listed only for other hardware1 needs deciding on its own: open it.')
    expect(within(only.parentElement!).queryByRole('button', { name: /not relevant/ })).toBeNull()
  })

  it('Findings by fix: a fix on two devices asks which device, and the dialog lists that device\'s rows only', async () => {
    add(finding(1, hw('unverified', ['SRX Series'])), finding(2, hw('nvd_unread', ['MX Series'])), finding(4, hw('exploited', ['SRX Series'])),
      finding(6, hw('nvd_may_cover', ['PTX Series'])), finding(5, hw('unverified', ['QFX Series']), 'a-sw01'))
    renderApp('/findings?tab=open&status=all')
    const fix = await waitFor(() => { const b = screen.getAllByRole('button').find((x) => x.getAttribute('aria-expanded') === 'false' && /Junos OS/.test(x.textContent ?? '')); if (!b) throw new Error('fix row'); return b }, T)
    await userEvent.click(fix)
    const line = await screen.findByTestId('other-hardware-line', {}, T)
    expect(line).toHaveTextContent('4 listed only for other hardware')
    await userEvent.click(within(line.parentElement!).getByRole('button', { name: 'Mark not relevant on…' }))
    expect(await screen.findByRole('menuitem', { name: 'Mark 1 finding listed only for other hardware not relevant on SW-CORE' }, T)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('menuitem', { name: 'Mark 2 findings listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(dlg).toHaveTextContent('Acts on 2 findings (2 CVEs) on one device: SW-ACCESS.')
    expect(dlg).toHaveTextContent('CVE-2026-13371')
    expect(dlg).toHaveTextContent('CVE-2026-13372')
    expect(dlg).not.toHaveTextContent('CVE-2026-13374') // exploited
    expect(dlg).not.toHaveTextContent('CVE-2026-13375') // another device
    expect(dlg).not.toHaveTextContent('CVE-2026-13376') // the device may be affected: not offered, not counted
    expect(within(dlg).getByRole('textbox')).toHaveValue('Juniper lists these CVEs only on other hardware: SRX Series and MX Series. This device\'s model is EX2300-24P.')
  })
})

describe('findings listed only for other hardware: what bulk never offers', () => {
  it('a row under attack here (whatever its reason says) and a row the device may be affected by are not in the bulk dialog', async () => {
    add(finding(1, hw('unverified', ['SRX Series']), 'a-sw02', 1), finding(2, hw('shared_hardware', ['QFX5100 Series'])), finding(3, hw('unverified', ['SRX Series'])),
      finding(4, hw('exploit_signal', ['MX Series'])), finding(5, hw('hybrid_model', ['MX Series'])))
    renderApp('/devices/a-sw02?tab=findings&status=all')
    const notice = await screen.findByTestId('other-hardware-device', {}, T)
    // the device may be affected by the shared-hardware one: not counted, no invitation
    expect(notice).toHaveTextContent('Juniper lists 4 of this device\'s CVEs only on other hardware')
    expect(notice).toHaveTextContent('If that is its model, mark them not relevant. 3 need deciding one at a time: open each one.')
    const list = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    for (const b of within(list).queryAllByRole('button').filter((x) => x.getAttribute('aria-expanded') === 'false')) await userEvent.click(b)
    await within(list).findAllByTestId('other-hardware-tag', {}, T)
    const tagged = within(list).getAllByTestId('other-hardware-tag').map((x) => /CVE-\d{4}-\d+/.exec(x.closest('.lt-row')!.textContent!)![0]).sort()
    expect(tagged).toEqual(['CVE-2026-13371', 'CVE-2026-13373', 'CVE-2026-13374', 'CVE-2026-13375']) // none on the shared-hardware row

    await userEvent.click(within(notice).getByRole('button', { name: 'Mark 1 finding listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(dlg).toHaveTextContent('Acts on 1 finding (1 CVE) on one device: SW-ACCESS.')
    for (const cve of ['CVE-2026-13371', 'CVE-2026-13372', 'CVE-2026-13374', 'CVE-2026-13375']) expect(dlg).not.toHaveTextContent(cve)
    expect(within(dlg).getByRole('textbox')).toHaveValue('Juniper lists CVE-2026-13373 only on SRX Series. This device\'s model is EX2300-24P.')
  })

  it('a bulk close asks the box to leave out what became exploited meanwhile, and says how many it left out', async () => {
    add(finding(1, hw('unverified', ['SRX Series'])), finding(2, hw('same_series', ['EX4100 Series'])))
    renderApp('/devices/a-sw02?tab=findings&status=all')
    await userEvent.click(within(await screen.findByTestId('other-hardware-device', {}, T)).getByRole('button', { name: 'Mark 2 findings listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    // while the dialog is open, the CVE lands on an exploited list
    records.update((l) => l.map((r) => (r.id === 'fv-hw-a-sw02-2' ? { ...r, layer: 2, reasons: [KEV] } : r)))
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: 'Close 2 findings' }))
      expect(await screen.findByText('Closed 1 finding: Not relevant. 1 skipped: exploited, open it to decide.', {}, T)).toBeInTheDocument()
      expect(await sent.all()).toEqual([expect.objectContaining({ ids: ['fv-hw-a-sw02-1', 'fv-hw-a-sw02-2'], resolution: 'not_relevant', exclude_exploited: true })])
    } finally { sent.stop() }
    expect(stored('fv-hw-a-sw02-1').state).toBe('handled')
    expect(stored('fv-hw-a-sw02-2').state).toBe('open') // exploited by the time it was written: a person decides it on its own
  })

  it('a row with a public exploit since its note was written (its reason still one the model alone keeps) is not in the bulk dialog', async () => {
    add(finding(1, hw('same_series', ['EX4100 Series']), 'a-sw02', 3), finding(2, hw('unverified', ['SRX Series'])))
    renderApp('/devices/a-sw02?tab=findings&status=all')
    const notice = await screen.findByTestId('other-hardware-device', {}, T)
    await userEvent.click(within(notice).getByRole('button', { name: 'Mark 1 finding listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(dlg).toHaveTextContent('CVE-2026-13372')
    expect(dlg).not.toHaveTextContent('CVE-2026-13371')
  })

  it('when every row became exploited meanwhile, it says nothing was closed', async () => {
    add(finding(3, hw('unverified', ['SRX Series'])))
    renderApp('/devices/a-sw02?tab=findings&status=all')
    await userEvent.click(within(await screen.findByTestId('other-hardware-device', {}, T)).getByRole('button', { name: 'Mark 1 finding listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    records.update((l) => l.map((r) => (r.id === 'fv-hw-a-sw02-3' ? { ...r, layer: 2, reasons: [KEV] } : r)))
    await userEvent.click(within(dlg).getByRole('button', { name: 'Close 1 finding' }))
    expect(await screen.findByText('Nothing closed: 1 is exploited now, open it to decide.', {}, T)).toBeInTheDocument()
    expect(stored('fv-hw-a-sw02-3').state).toBe('open')
  })
})

describe('other hardware: the note and the held line', () => {
  it('names at most a few hardware, and the prefilled note never passes the box\'s 500 characters', async () => {
    const seven = ['A1 Series', 'B2 Series', 'C3 Series', 'D4 Series', 'E5 Series', 'F6 Series', 'G7 Series']
    const long = Array.from({ length: 32 }, (_, i) => `${'Z'.repeat(190)}${i}`)
    add(finding(1, hw('unverified', seven)), finding(2, hw('unverified', long)), finding(3, hw('unverified', long)))
    const { unmount } = renderApp('/findings/fv-hw-a-sw02-1')
    const notice = await screen.findByTestId('other-hardware', {}, T)
    expect(notice).toHaveTextContent('Juniper lists CVE-2026-13371 only on A1 Series, B2 Series, C3 Series, D4 Series, E5 Series, and 2 more')
    await userEvent.click(within(notice).getByRole('button', { name: /^Mark CVE-2026-13371 not relevant/ }))
    expect(within(await screen.findByRole('dialog', {}, T)).getByRole('textbox'))
      .toHaveValue('Juniper lists CVE-2026-13371 only on A1 Series, B2 Series, C3 Series, D4 Series, E5 Series, and 2 more. This device\'s model is EX2300-24P.')
    unmount()

    records.update((l) => l.filter((r) => r.id !== 'fv-hw-a-sw02-1'))
    renderApp('/devices/a-sw02?tab=findings&status=all')
    await userEvent.click(within(await screen.findByTestId('other-hardware-device', {}, T)).getByRole('button', { name: /^Mark 2 findings/ }))
    const note = (within(await screen.findByRole('dialog', {}, T)).getByRole('textbox') as HTMLTextAreaElement).value
    expect(note.length).toBe(500)
    expect(note.startsWith('Juniper lists these CVEs only on other hardware: ')).toBe(true)
    expect(note.endsWith('…')).toBe(true)
  })

  it('a held finding says the vendor lists it only on other hardware', () => {
    render(<HeldLine held={{ cause: 'hardware_unproved', at: '2026-11-24T04:08:00Z', note: null, version: null }} />)
    expect(screen.getByTestId('held-line')).toHaveTextContent('Kept open: no longer seen, but the vendor lists it only on other hardware than the model this device states, which is not proof (24 Nov 2026)')
  })
})
