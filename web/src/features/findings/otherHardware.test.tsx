// A finding whose CVE the vendor's own record lists only on other hardware than the model the device states: its page and drawer say
// what is listed, the model and why Vedette keeps it open, and offer "Not relevant" with that evidence as the note; the device's lists
// tag each such row and offer the findings that are not exploited at once, one device at a time. An exploited one is never offered in
// bulk.
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HeldLine } from '@/components/common/status'
import { renderApp } from '@/test/render'
import type { FindingRecord } from '@/mocks/seed/findings'
import { records, unhandled } from './modelMocks'
import type { OtherHardware } from './types'

const T = { timeout: 8000 }
const AT = '2026-12-01T08:00:00.000Z'
const KEV = { layer: 2 as const, source: 'cisa-kev', name: 'CISA KEV', date: '2026-11-20', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', detail: null, due: null }

/** The sample Junos switch (SW-ACCESS) states its model EX2300-24P. */
const hw = (kept: OtherHardware['kept'], listed = ['SRX Series', 'MX Series'], vendor = 'Juniper'): OtherHardware => ({ vendor, listed, model: 'EX2300-24P', kept })

/** An open Junos OS finding on `asset`, of CVE-2026-1337<n>; exploited (layer 2) when its hardware note says so. */
function finding(n: number, other: OtherHardware | null, asset = 'a-sw02', layer?: FindingRecord['layer']): FindingRecord {
  const l = layer ?? (other?.kept === 'exploited' ? 2 : 5)
  return {
    id: `fv-hw-${asset}-${n}`, asset_id: asset, cve: `CVE-2026-1337${n}`, software: { id: `s-hw-${asset}`, name: 'Junos OS', version: '15.1R7.9' },
    verified: 'device', basis: 'device_version', verified_by: null, verified_at: AT,
    fix: { key: 'juniper:junos|unknown|', kind: 'unknown', product: 'Junos OS', version: null, ref: null, url: null },
    ...unhandled, layer: l, urgency_at: AT, reasons: l === 2 ? [KEV] : [], internet: null, first_seen: AT, last_seen: AT, reopened: null, events: [],
    other_hardware: other,
  }
}
const add = (...rs: FindingRecord[]) => records.update((l) => [...l, ...rs])
const stored = (id: string) => records.get().find((r) => r.id === id)!

const KEPT: [OtherHardware['kept'], string][] = [
  ['exploited', 'This device states its model as EX2300-24P. The CVE is exploited, so Vedette never rules it out on a model: you decide, one finding at a time.'],
  ['shared_hardware', 'This device states its model as EX2300-24P. Its line and a line listed are built on the same hardware, so the name does not rule it out.'],
  ['unverified', 'This device states its model as EX2300-24P, but not in a recent SNMP answer that gave its OS version, so Vedette does not take it as proof.'],
  ['same_series', 'This device states its model as EX2300-24P. Some of the hardware listed has the same letters, and Vedette does not tell such names apart.'],
  ['nvd_lists', 'This device states its model as EX2300-24P. NVD lists this version as affected without naming its hardware, or naming hardware this model may be.'],
]

describe('a finding listed only for other hardware: its page', () => {
  it.each(KEPT)('kept %s: says what the vendor lists, the model and why it stays open, and opens Not relevant with that evidence', async (kept, why) => {
    add(finding(1, hw(kept)))
    renderApp('/findings/fv-hw-a-sw02-1')
    const notice = await screen.findByTestId('other-hardware', {}, T)
    expect(notice).toHaveTextContent('Juniper lists CVE-2026-13371 only on SRX Series and MX Series')
    expect(notice).toHaveTextContent(`${why} If that is its model, mark it not relevant.`)
    await userEvent.click(within(notice).getByRole('button', { name: 'Mark CVE-2026-13371 not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: CVE-2026-13371' }, T)
    expect(within(dlg).getByRole('radio', { name: /^Not relevant/ })).toBeChecked()
    expect(within(dlg).getAllByRole('radio')).toHaveLength(1)
    expect(within(dlg).getByRole('textbox')).toHaveValue('Juniper lists CVE-2026-13371 only on SRX Series and MX Series. This device\'s model is EX2300-24P.')
    if (kept !== 'exploited') return
    // one exploited finding at a time, from its own page: the person's handling, with the evidence as its note
    await userEvent.click(within(dlg).getByRole('button', { name: 'Mark not relevant' }))
    await waitFor(() => expect(stored('fv-hw-a-sw02-1').state).toBe('handled'), T)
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
    expect(notice).toHaveTextContent('This device states its model as EX2300-24P; each finding says why Vedette keeps it open. If that is its model, mark them not relevant. 1 is exploited: open it to decide.')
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
    expect(within(screen.getByTestId('other-hardware-device')).queryByRole('button')).toBeNull()
    for (const b of within(list).queryAllByRole('button').filter((x) => x.getAttribute('aria-expanded') === 'false')) await userEvent.click(b)
    await userEvent.click(await waitFor(() => { const r = within(list).getAllByRole('button').find((b) => b.textContent?.startsWith('CVE-2026-13370')); if (!r) throw new Error('row'); return r }, T))
    const drawer = await screen.findByRole('dialog', {}, T)
    const inDrawer = await within(drawer).findByTestId('other-hardware', {}, T)
    expect(inDrawer).toHaveTextContent('Juniper lists CVE-2026-13370 only on SRX Series')
    expect(inDrawer).toHaveTextContent('The CVE is exploited, so Vedette never rules it out on a model')
    expect(within(inDrawer).getByRole('button', { name: 'Mark CVE-2026-13370 not relevant on SW-ACCESS' })).toBeEnabled()
  })

  it('Findings by device: the device\'s line offers the ones not exploited; nothing when only exploited ones are listed', async () => {
    sample()
    const { unmount } = renderApp('/findings?tab=open&group=device&status=all')
    await userEvent.click(await screen.findByRole('button', { name: 'Show or hide the findings of SW-ACCESS' }, T))
    const line = await screen.findByTestId('other-hardware-line', {}, T)
    const bar = line.parentElement!
    expect(line).toHaveTextContent('3 listed only for other hardware')
    expect(bar).toHaveTextContent('1 is exploited: open it to decide.')
    await userEvent.click(within(bar).getByRole('button', { name: 'Mark 2 findings listed only for other hardware not relevant on SW-ACCESS' }))
    const dlg = await screen.findByRole('dialog', { name: 'Not relevant: listed for other hardware' }, T)
    expect(within(dlg).getAllByRole('checkbox')).toHaveLength(2)
    expect(dlg).not.toHaveTextContent('CVE-2026-13370')
    unmount()

    records.update((l) => l.filter((r) => r.id !== 'fv-hw-a-sw02-1' && r.id !== 'fv-hw-a-sw02-2'))
    renderApp('/findings?tab=open&group=device&status=all')
    await userEvent.click(await screen.findByRole('button', { name: 'Show or hide the findings of SW-ACCESS' }, T))
    const only = await screen.findByTestId('other-hardware-line', {}, T)
    expect(only.parentElement).toHaveTextContent('1 listed only for other hardware1 is exploited: open it to decide.')
    expect(within(only.parentElement!).queryByRole('button', { name: /not relevant/ })).toBeNull()
  })

  it('Findings by fix: a fix on two devices asks which device, and the dialog lists that device\'s rows only', async () => {
    add(finding(1, hw('unverified', ['SRX Series'])), finding(2, hw('nvd_lists', ['MX Series'])), finding(4, hw('exploited', ['SRX Series'])),
      finding(5, hw('unverified', ['QFX Series']), 'a-sw01'))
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
    expect(within(dlg).getByRole('textbox')).toHaveValue('Juniper lists these CVEs only on other hardware: SRX Series and MX Series. This device\'s model is EX2300-24P.')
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
    render(<HeldLine held={{ cause: 'hardware_unproved', at: '2026-11-24T04:08:00Z' }} />)
    expect(screen.getByTestId('held-line')).toHaveTextContent('Kept open: no longer seen, but the vendor lists it only on other hardware than the model this device states, which is not proof (24 Nov 2026)')
  })
})
