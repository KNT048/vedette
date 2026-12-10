// What came of a person's write, in words (docs/UI.md §8, Action result): one sentence from the box's `outcome`, never a guess.
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import i18n from 'i18next'
import { outcome } from '@/test/outcome'
import { combineOutcomes, outcomeResult, outcomeText } from './ActionResult'

const t = i18n.t.bind(i18n)
const device = { id: 'a-1', name: 'core-1' }

describe('outcome words', () => {
  it('says what closed, opened and what is asked, with the first CVE ids', () => {
    const o = outcome({ closed: { count: 7, cves: ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4', 'CVE-5'] }, opened: ['CVE-9'], questions: { added: 1, reason: 'which platform the device runs' } })
    expect(outcomeText(t, o, { said: 'Version 3.2 saved.' })).toEqual({
      text: 'Version 3.2 saved. 7 findings closed (CVE-1, CVE-2, CVE-3, CVE-4, CVE-5 and 2 more); 1 new finding (CVE-9); 1 new question for you: which platform the device runs.',
      tone: 'warn', // something new to look at
    })
    expect(outcomeText(t, outcome({ closed: ['CVE-1'] })).tone).toBe('ok')
    expect(outcomeText(t, outcome({ handled: ['CVE-1'], reopened: ['CVE-2'] })).text).toBe('1 finding now handled as an accepted risk or mitigated (CVE-1); 1 handled finding opened again (CVE-2).')
  })

  it('nothing changed: the box\'s reason, as a warning', () => {
    expect(outcomeText(t, outcome(), { said: 'Saved.' })).toEqual({ text: 'Saved. Vedette matched the device again with the change; no finding or question changed.', tone: 'warn' })
    expect(outcomeText(t, outcome({ unchanged_why: '' })).text).toBe('No finding or question changed.')
    // an action whose point is not the findings says nothing of a match that changed nothing
    expect(outcomeText(t, outcome(), { said: 'SNMP on for core-1.', quiet: true })).toEqual({ text: 'SNMP on for core-1.', tone: 'ok' })
  })

  it('the write\'s own answer is not said twice; other changes are named', () => {
    expect(outcomeText(t, outcome({ questions: { removed: 1 } }), { said: 'Saved: CVE-1 doesn\'t affect core-1.', own: { answered: 1 } }))
      .toEqual({ text: 'Saved: CVE-1 doesn\'t affect core-1.', tone: 'ok' })
    expect(outcomeText(t, outcome({ closed: ['CVE-1'], questions: { removed: 2 } }), { own: { answered: 1 } }).text).toBe('1 finding closed (CVE-1); 1 question no longer asked.')
    expect(outcomeText(t, outcome({ closed: ['CVE-1'], other_changes: true })).text)
      .toBe('1 finding closed (CVE-1). The counts include other changes made to the device at the same time (by a sensor, an agent or another person).')
  })

  it('still matching: where the result will show; failed, off and unknown say so honestly', () => {
    expect(outcomeText(t, outcome({ state: 'pending', closed: ['CVE-1'] }), { said: 'Saved.', device }).text)
      .toBe('Saved. Vedette is still matching core-1 with the change; the result will show on its page. So far: 1 finding closed (CVE-1).')
    expect(outcomeText(t, outcome({ state: 'pending', devices: ['a-1', 'a-2'] })).text)
      .toBe('Vedette is still matching 2 devices with the change; the result will show on each device\'s page.')
    expect(outcomeText(t, outcome({ state: 'pending' }), { device, here: true }).text).toBe('Vedette is still matching this device with the change.')
    expect(outcomeText(t, outcome({ state: 'failed', failed_why: 'Matching the device again failed. The change is saved; the hourly match pass matches it again.' })))
      .toEqual({ text: 'Matching the device again failed. The change is saved; the hourly match pass matches it again.', tone: 'warn' })
    expect(outcomeText(t, outcome({ state: 'findings_off' })).text).toBe('The change is saved. Findings are off, so no device was matched with it.')
    expect(outcomeText(t, outcome({ state: 'unknown' })).text).toMatch(/^The change is saved\. Vedette cannot tell whether the device was matched/)
    // an older box answers no outcome: the write's own sentence
    expect(outcomeText(t, undefined, { said: 'Saved.' })).toEqual({ text: 'Saved.', tone: 'ok' })
  })

  it('in a dialog the CVE ids and the device are links', () => {
    const r = outcomeResult(t, outcome({ state: 'pending', closed: ['CVE-2026-1'] }), { device })
    render(<MemoryRouter>{r.text}</MemoryRouter>)
    expect(screen.getByRole('link', { name: 'core-1' })).toHaveAttribute('href', '/devices/a-1')
    expect(screen.getByRole('link', { name: 'CVE-2026-1' })).toHaveAttribute('href', '/cve/CVE-2026-1')
    expect(screen.getByTestId('outcome')).toHaveTextContent('Vedette is still matching core-1 with the change; the result will show on its page. So far: 1 finding closed (CVE-2026-1).')
    expect(r.plain).toBe('Vedette is still matching core-1 with the change; the result will show on its page. So far: 1 finding closed (CVE-2026-1).')
  })

  it('several answers made as one action are one outcome: counts added, the least settled state', () => {
    const o = combineOutcomes([outcome({ closed: ['CVE-1'], questions: { removed: 1 } }), undefined, outcome({ state: 'pending', closed: ['CVE-2'], questions: { removed: 1 }, follow: { after: 9, other_changes: false } })])!
    expect(o).toMatchObject({ state: 'pending', closed: { count: 2, cves: ['CVE-1', 'CVE-2'] }, questions: { removed: 2 }, follow: { after: 9, other_changes: false } })
    expect(o.unchanged_why).toBeUndefined()
    expect(combineOutcomes([undefined])).toBeUndefined()
    expect(combineOutcomes([outcome(), outcome()])!.unchanged_why).toMatch(/no finding or question changed/)
  })
})
