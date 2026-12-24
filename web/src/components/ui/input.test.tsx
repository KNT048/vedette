// docs/UI.md §8 (review r1 M6): a Field ties its hint or error to the control it labels.
import { useState } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CopyButton, Field, Input, Select, cancelProps, copyText, useBlurCheck } from './input'

describe('Field aria', () => {
  it('the hint describes the input; no aria-invalid without an error', () => {
    render(<Field label="Name" htmlFor="n" hint="As on the label"><Input id="n" /></Field>)
    const box = screen.getByRole('textbox', { name: 'Name' })
    expect(box).toHaveAccessibleDescription('As on the label')
    expect(box).not.toHaveAttribute('aria-invalid')
  })
  it('an error replaces the hint and marks the control invalid', () => {
    render(<Field label="Port" htmlFor="p" hint="1 to 65535" error="Use a number"><Select id="p"><option>1</option></Select></Field>)
    const box = screen.getByRole('combobox', { name: 'Port' })
    expect(box).toHaveAccessibleDescription('Use a number')
    expect(box).toHaveAttribute('aria-invalid', 'true')
  })
  it("the call site's description is kept and the error added (once), its aria-invalid wins; a second control is left alone", () => {
    render(<Field label="IP" htmlFor="ip" error="Bad"><Input id="ip" aria-describedby="own ip-error" aria-invalid={false} /><Input id="other" aria-label="Other" /><p id="own">Own words</p></Field>)
    const ip = screen.getByRole('textbox', { name: 'IP' })
    expect(ip).toHaveAttribute('aria-describedby', 'own ip-error')
    expect(ip).toHaveAccessibleDescription('Own words Bad')
    expect(ip).toHaveAttribute('aria-invalid', 'false')
    expect(screen.getByRole('textbox', { name: 'Other' })).not.toHaveAttribute('aria-describedby')
  })
})

function Port() {
  const [v, setV] = useState('')
  const check = useBlurCheck(v, (x) => (/^\d+$/.test(x) ? null : 'Use a number'))
  return (
    <>
      <Field label="Port" htmlFor="p" error={check.error ?? undefined}><Input id="p" value={v} onBlur={check.onBlur} onChange={(e) => setV(e.target.value)} /></Field>
      <button type="button" {...cancelProps}>Cancel</button>
      <button type="button">Other</button>
    </>
  )
}

describe('useBlurCheck', () => {
  it('says nothing while typed the first time, speaks on leaving, stops as soon as it is right, waits for the next leave', async () => {
    const user = userEvent.setup()
    render(<Port />)
    const box = screen.getByRole('textbox', { name: 'Port' })
    await user.type(box, 'x')
    expect(box).not.toHaveAttribute('aria-invalid')
    await user.tab({ shift: false }) // Tab onto Cancel is leaving for Cancel
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus()
    expect(box).not.toHaveAttribute('aria-invalid')
    await user.click(box)
    await user.click(screen.getByRole('button', { name: 'Cancel' })) // a press on Cancel does not even move the focus
    expect(box).toHaveFocus()
    await user.click(screen.getByRole('button', { name: 'Other' }))
    expect(box).toHaveAccessibleDescription('Use a number')
    await user.clear(box)
    expect(box).not.toHaveAttribute('aria-invalid') // empty is submit's to say
    await user.type(box, '8')
    await user.type(box, 'y')
    expect(box).not.toHaveAttribute('aria-invalid')
    await user.click(screen.getByRole('button', { name: 'Other' }))
    expect(box).toHaveAttribute('aria-invalid', 'true')
    await user.type(box, '{Backspace}')
    expect(box).not.toHaveAttribute('aria-invalid')
  })
})

describe('copying', () => {
  const clipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard')
  afterEach(() => {
    if (clipboard) Object.defineProperty(navigator, 'clipboard', clipboard)
    else delete (navigator as { clipboard?: unknown }).clipboard
    delete (document as { execCommand?: unknown }).execCommand
  })
  const plainHttp = (copies: boolean) => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    const got: string[] = []
    // the browser's part: execCommand('copy') raises the copy event
    document.execCommand = vi.fn(() => {
      if (!copies) return false
      const e = new Event('copy', { cancelable: true }) as ClipboardEvent
      Object.defineProperty(e, 'clipboardData', { value: { setData: (_: string, v: string) => got.push(v) } })
      document.dispatchEvent(e)
      return true
    })
    return got
  }

  it('on plain http, without navigator.clipboard, the copy event carries the text', async () => {
    const got = plainHttp(true)
    expect(await copyText('10.0.0.1')).toBe(true)
    expect(got).toEqual(['10.0.0.1'])
  })

  it('a refusal is said, never shown as copied', async () => {
    plainHttp(false)
    const user = userEvent.setup()
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    render(<CopyButton value="x" label="Copy IP address" />)
    await user.click(screen.getByRole('button', { name: 'Copy IP address' }))
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Could not copy'))
  })
})
