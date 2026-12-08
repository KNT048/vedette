// The one date control (replaces <input type="date">): the app's date words, typed input, the calendar's keyboard, min and max.
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expectNoA11yViolations } from '@/test/render'
import { Field } from './input'
import { DateField, parseDay } from './date-field'

function Harness({ initial = '', min, max, required, onValue }: { initial?: string; min?: string; max?: string; required?: boolean; onValue?: (v: string) => void }) {
  const [v, setV] = useState(initial)
  return (
    <>
      <Field label="Until" htmlFor="d" hint="A day"><DateField id="d" value={v} min={min} max={max} required={required} onChange={(x) => { setV(x); onValue?.(x) }} /></Field>
      <output data-testid="value">{v}</output>
      <button type="button">elsewhere</button>
    </>
  )
}
const box = () => screen.getByRole('textbox', { name: 'Until' })
const value = () => screen.getByTestId('value').textContent

describe('parseDay', () => {
  it('reads the usual ways of writing a day, day first, and refuses what is not a real day', () => {
    const now = '2026-12-08'
    for (const [text, want] of [
      ['8 Dec 2026', '2026-12-08'], ['8 December 2026', '2026-12-08'], ['Dec 8, 2026', '2026-12-08'], ['2026-12-08', '2026-12-08'],
      ['8/12/2026', '2026-12-08'], ['8.12.2026', '2026-12-08'], ['30 Sept 2026', '2026-09-30'], ['8 dec', '2026-12-08'], ['today', '2026-12-08'],
      ['29 Feb 2028', '2028-02-29'],
    ] as const) expect(parseDay(text, now), text).toBe(want)
    for (const text of ['31 Feb 2026', '2026-13-01', '8 De 2026', 'soon', '12/31/2026', '8 Dec 26']) expect(parseDay(text, now), text).toBeNull()
    // while typing only a complete day with a four-digit year counts
    expect(parseDay('8 Dec 2', now, true)).toBeNull()
    expect(parseDay('8 Dec', now, true)).toBeNull()
    expect(parseDay('8 Dec 2026', now, true)).toBe('2026-12-08')
  })
})

describe('DateField', () => {
  it('shows the day as the app writes it, never the browser\'s mm/dd/yyyy, and is tied to its Field', async () => {
    render(<Harness initial="2026-12-08" />)
    expect(box()).toHaveValue('8 Dec 2026')
    expect(box()).toHaveAttribute('type', 'text')
    expect(box()).toHaveAccessibleDescription('A day')
    expect(screen.getByRole('button', { name: 'Change the date, 8 Dec 2026' })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a typed full day counts at once; a part counts on Enter; one it cannot read goes back when the field is left', async () => {
    const u = userEvent.setup()
    render(<Harness initial="2026-12-08" />)
    await u.clear(box())
    await u.type(box(), '3 Jan 2027')
    expect(value()).toBe('2027-01-03')
    await u.clear(box())
    await u.type(box(), 'jan 5{Enter}')
    expect(value()).toMatch(/^\d{4}-01-05$/)
    await u.clear(box())
    await u.type(box(), 'next week')
    await u.click(screen.getByRole('button', { name: 'elsewhere' }))
    expect(value()).toMatch(/^\d{4}-01-05$/)
    expect(box().getAttribute('value')).toMatch(/^5 Jan \d{4}$/)
    // emptied: no day
    await u.clear(box())
    await u.tab()
    expect(value()).toBe('')
  })

  it('a typed day outside min and max moves to the nearest edge', async () => {
    const u = userEvent.setup()
    render(<Harness initial="2026-12-10" min="2026-12-09" max="2027-12-08" />)
    await u.clear(box())
    await u.type(box(), '1 Dec 2026')
    await u.tab()
    expect(value()).toBe('2026-12-09')
    await u.clear(box())
    await u.type(box(), '1 Jan 2030{Enter}')
    expect(value()).toBe('2027-12-08')
  })

  it('the calendar: the chosen day has focus; arrows, Page Down and Enter choose; days outside min/max cannot be chosen', async () => {
    const u = userEvent.setup()
    render(<Harness initial="2026-12-08" min="2026-12-05" required />)
    await u.click(screen.getByRole('button', { name: 'Change the date, 8 Dec 2026' }))
    const cal = await screen.findByRole('dialog', { name: 'Calendar' })
    expect(within(cal).getByRole('grid', { name: 'December 2026' })).toBeInTheDocument()
    expect(within(cal).getByRole('button', { name: 'Tuesday, 8 December 2026' })).toHaveFocus()
    expect(within(cal).getByRole('gridcell', { selected: true })).toHaveTextContent('8')
    expect(within(cal).queryByRole('button', { name: 'Clear' })).toBeNull() // required: no Clear
    await u.keyboard('{ArrowRight}{ArrowDown}')
    expect(within(cal).getByRole('button', { name: 'Wednesday, 16 December 2026' })).toHaveFocus()
    await u.keyboard('{PageDown}')
    expect(within(cal).getByRole('grid', { name: 'January 2027' })).toBeInTheDocument()
    await u.keyboard('{Enter}')
    expect(value()).toBe('2027-01-16')
    expect(screen.queryByRole('dialog', { name: 'Calendar' })).toBeNull()
    // the earliest day: the calendar cannot go before it, and a day before it is not chosen
    await u.click(screen.getByRole('button', { name: 'Change the date, 16 Jan 2027' }))
    await u.keyboard('{PageUp}')
    expect(screen.getByRole('button', { name: 'Previous month' })).toBeDisabled()
    const before = screen.getByRole('button', { name: 'Thursday, 3 December 2026' })
    expect(before).toHaveAttribute('aria-disabled', 'true')
    await u.click(before)
    expect(value()).toBe('2027-01-16')
    await u.keyboard('{Escape}')
    expect(screen.queryByRole('dialog', { name: 'Calendar' })).toBeNull()
  })

  it('Alt+↓ opens the calendar from the field; Clear empties an optional day', async () => {
    const u = userEvent.setup()
    render(<Harness initial="2026-12-08" />)
    await u.click(box())
    await u.keyboard('{Alt>}{ArrowDown}{/Alt}')
    const cal = await screen.findByRole('dialog', { name: 'Calendar' })
    await u.click(within(cal).getByRole('button', { name: 'Clear' }))
    expect(value()).toBe('')
    expect(box()).toHaveValue('')
  })
})
