import { useState } from 'react'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { SecretInput } from './secret-input'

function Form() {
  const [value, setValue] = useState('')
  return <><label htmlFor="s">Token</label><SecretInput id="s" value={value} autoComplete="new-password" onChange={(e) => setValue(e.target.value)} /></>
}

describe('SecretInput', () => {
  it('shows only what was typed, keeps the autocomplete, and masks again once emptied', async () => {
    const user = userEvent.setup()
    render(<Form />)
    const field = screen.getByLabelText('Token')
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    await user.type(field, 'abc')
    expect(field).toHaveAttribute('type', 'password')
    await user.click(screen.getByRole('button', { name: 'Show what you typed' }))
    expect(field).toHaveAttribute('type', 'text')
    expect(field).toHaveAttribute('spellcheck', 'false')
    expect(field).toHaveAttribute('autocomplete', 'new-password')
    expect(field).toHaveFocus()
    await user.click(screen.getByRole('button', { name: 'Hide what you typed' }))
    expect(field).toHaveAttribute('type', 'password')
    await user.click(screen.getByRole('button', { name: 'Show what you typed' }))
    await user.clear(field)
    await user.type(field, 'd')
    expect(field).toHaveAttribute('type', 'password')
  })
})
