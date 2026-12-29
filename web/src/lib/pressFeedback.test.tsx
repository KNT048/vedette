import { useState } from 'react'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { installPressFeedback } from './pressFeedback'

// A press on a long form answers out of view: the page goes to the answer. jsdom lays nothing out, so the test says where things are.
const place = (el: Element, top: number) => { el.getBoundingClientRect = () => ({ top, bottom: top + 20, height: 20, left: 0, right: 100, width: 100, x: 0, y: top, toJSON: () => ({}) }) }

function Form({ answer, at }: { answer: 'alert' | 'field'; at: number }) {
  const [bad, setBad] = useState(false)
  return (
    <main>
      <form onSubmit={(e) => { e.preventDefault(); setTimeout(() => setBad(true), 5) }}>
        {bad && answer === 'alert' ? <p role="alert" ref={(el) => { if (el) place(el, at) }}>Refused by the box</p> : null}
        <input aria-label="Name" aria-invalid={bad && answer === 'field' ? true : undefined} ref={(el) => { if (el) place(el, at) }} />
        <button type="submit">Save</button>
      </form>
    </main>
  )
}

describe('a press is answered in sight', () => {
  let stop: () => void
  const scroll = vi.spyOn(Element.prototype, 'scrollIntoView')
  beforeEach(() => { scroll.mockClear(); stop = installPressFeedback() })
  afterEach(() => stop())

  it('scrolls to a refusal that appears above the window', async () => {
    render(<Form answer="alert" at={-900} />)
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(scroll).toHaveBeenCalledTimes(1))
    expect(scroll.mock.contexts[0]).toBe(screen.getByRole('alert'))
  })

  it('leaves the page alone when the refusal is in view', async () => {
    render(<Form answer="alert" at={100} />)
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await screen.findByRole('alert')
    await new Promise((r) => { setTimeout(r, 20) })
    expect(scroll).not.toHaveBeenCalled()
  })

  it('goes to the wrong field, puts the focus there, and does so again when the same mistake is sent again', async () => {
    render(<Form answer="field" at={3000} />)
    const save = screen.getByRole('button', { name: 'Save' })
    fireEvent.click(save)
    await waitFor(() => expect(screen.getByLabelText('Name')).toHaveFocus())
    expect(scroll).toHaveBeenCalledTimes(1)
    save.focus()
    fireEvent.click(save)
    await waitFor(() => expect(scroll).toHaveBeenCalledTimes(2))
    expect(screen.getByLabelText('Name')).toHaveFocus()
  })

  it('never moves the page once the person went on', async () => {
    render(<Form answer="alert" at={-900} />)
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    fireEvent.keyDown(document.body, { key: 'a' })
    await screen.findByRole('alert')
    await new Promise((r) => { setTimeout(r, 20) })
    expect(scroll).not.toHaveBeenCalled()
  })
})
